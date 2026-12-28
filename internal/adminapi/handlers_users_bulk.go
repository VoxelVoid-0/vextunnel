package adminapi

import (
	"context"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

// BulkUsersRequest defines the payload for POST /v1/users/bulk.
type BulkUsersRequest struct {
	Action          string   `json:"action"`
	Usernames       []string `json:"usernames"`
	Days            int      `json:"days,omitempty"`
	GroupName       string   `json:"group_name,omitempty"`
	AllowedInbounds []string `json:"allowed_inbounds,omitempty"`
}

// BulkUsersResponse summarizes the committed result of a bulk user action.
type BulkUsersResponse struct {
	Status           string `json:"status"`
	Action           string `json:"action"`
	Affected         int    `json:"affected"`
	SkippedUnlimited *int   `json:"skipped_unlimited,omitempty"`
	KickedSessions   int    `json:"kicked_sessions"`
}

func (s *Server) handleBulkUsers(w http.ResponseWriter, r *http.Request) {
	var req BulkUsersRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}

	action := strings.ToLower(strings.TrimSpace(req.Action))
	switch action {
	case store.BulkActionEnable,
		store.BulkActionDisable,
		store.BulkActionExtendExpiry,
		store.BulkActionResetTraffic,
		store.BulkActionChangeGroup,
		store.BulkActionChangeInbounds,
		store.BulkActionKick,
		store.BulkActionDelete:
	default:
		writeError(w, http.StatusBadRequest, "unsupported bulk action")
		return
	}

	names, errMsg := validateAndDedupBulkUsernames(req.Usernames)
	if errMsg != "" {
		writeError(w, http.StatusBadRequest, errMsg)
		return
	}

	ctx := r.Context()
	now := s.now().UTC()
	clientIP := auditClientIP(ctx)

	var (
		res    store.BulkUserResult
		kicked int
		err    error
	)

	switch action {
	case store.BulkActionEnable:
		res, err = s.opts.Store.BulkEnableUsers(ctx, names, now, clientIP)
		if err != nil {
			s.handleStoreError(w, "bulk enable users", err)
			return
		}
		// Strictly post-commit accounting sync.
		if s.opts.Accounting != nil {
			for i := range res.MatchedUsers {
				s.opts.Accounting.SyncUser(&res.MatchedUsers[i])
			}
		}

	case store.BulkActionDisable:
		res, err = s.opts.Store.BulkDisableUsers(ctx, names, now, clientIP)
		if err != nil {
			s.handleStoreError(w, "bulk disable users", err)
			return
		}
		// Strictly post-commit session termination & RAM state sync.
		if s.opts.Accounting != nil {
			for i := range res.MatchedUsers {
				kicked += s.opts.Accounting.KickUser(res.MatchedUsers[i].Username)
				s.opts.Accounting.SyncUser(&res.MatchedUsers[i])
			}
		}

	case store.BulkActionExtendExpiry:
		if req.Days < 1 || req.Days > store.MaxBulkExtendDays {
			writeError(w, http.StatusBadRequest, "days must be between 1 and 3650")
			return
		}
		res, err = s.opts.Store.BulkExtendExpiry(ctx, names, req.Days, now, clientIP)
		if err != nil {
			s.handleStoreError(w, "bulk extend expiry", err)
			return
		}
		// Strictly post-commit accounting sync.
		if s.opts.Accounting != nil {
			for i := range res.MatchedUsers {
				s.opts.Accounting.SyncUser(&res.MatchedUsers[i])
			}
		}

	case store.BulkActionResetTraffic:
		persistTx := func(c context.Context) error {
			var txErr error
			res, txErr = s.opts.Store.BulkResetTraffic(c, names, now, clientIP)
			return txErr
		}
		if s.opts.Accounting != nil {
			err = s.opts.Accounting.ResetUsersQuotaBatch(ctx, names, persistTx)
		} else {
			err = persistTx(ctx)
		}
		if err != nil {
			s.handleStoreError(w, "bulk reset traffic", err)
			return
		}
		// Strictly post-commit (and post-flushMu) accounting sync.
		if s.opts.Accounting != nil {
			for i := range res.MatchedUsers {
				s.opts.Accounting.SyncUser(&res.MatchedUsers[i])
			}
		}

	case store.BulkActionChangeGroup:
		groupName := strings.TrimSpace(req.GroupName)
		if utf8.RuneCountInString(groupName) > store.MaxGroupNameRunes {
			writeError(w, http.StatusBadRequest, "group_name must be <= 64 characters")
			return
		}
		res, err = s.opts.Store.BulkChangeGroup(ctx, names, groupName, now, clientIP)
		if err != nil {
			s.handleStoreError(w, "bulk change group", err)
			return
		}

	case store.BulkActionChangeInbounds:
		normInb, valErr := s.validateAllowedInbounds(req.AllowedInbounds)
		if valErr != nil {
			writeError(w, http.StatusBadRequest, valErr.Error())
			return
		}
		res, err = s.opts.Store.BulkChangeInbounds(ctx, names, normInb, now, clientIP)
		if err != nil {
			s.handleStoreError(w, "bulk change inbounds", err)
			return
		}
		// Strictly post-commit accounting sync & selective inbound session revocation.
		if s.opts.Accounting != nil {
			for i := range res.MatchedUsers {
				u := &res.MatchedUsers[i]
				s.opts.Accounting.SyncUser(u)
				kicked += s.opts.Accounting.KickDisallowedInbounds(u.Username, u)
			}
		}

	case store.BulkActionKick:
		res, err = s.opts.Store.BulkRecordKick(ctx, names, now, clientIP)
		if err != nil {
			s.handleStoreError(w, "bulk kick users", err)
			return
		}
		// Strictly post-commit session termination.
		if s.opts.Accounting != nil {
			for i := range res.MatchedUsers {
				kicked += s.opts.Accounting.KickUser(res.MatchedUsers[i].Username)
			}
		}

	case store.BulkActionDelete:
		res, err = s.opts.Store.BulkDeleteUsers(ctx, names, now, clientIP)
		if err != nil {
			s.handleStoreError(w, "bulk delete users", err)
			return
		}
		// Strictly post-commit session termination and cached state cleanup.
		if s.opts.Accounting != nil {
			for i := range res.MatchedUsers {
				kicked += s.opts.Accounting.DeleteUserState(res.MatchedUsers[i].Username)
			}
		}
	}

	resp := BulkUsersResponse{
		Status:         "ok",
		Action:         action,
		Affected:       res.Affected,
		KickedSessions: kicked,
	}
	if action == store.BulkActionExtendExpiry {
		skipped := res.SkippedUnlimited
		resp.SkippedUnlimited = &skipped
	}
	writeJSON(w, http.StatusOK, resp)
}

func validateAndDedupBulkUsernames(raw []string) ([]string, string) {
	if len(raw) == 0 {
		return nil, "at least one username is required"
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		name := strings.TrimSpace(item)
		if !validUsernameRe.MatchString(name) {
			return nil, "invalid username in bulk list"
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
		if len(out) > store.MaxBulkUsers {
			return nil, "at most 200 unique usernames per bulk request"
		}
	}
	if len(out) == 0 {
		return nil, "at least one username is required"
	}
	return out, ""
}
