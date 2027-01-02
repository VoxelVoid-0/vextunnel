package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/warp"
)

type warpCFAPI interface {
	Register(ctx context.Context) (warp.Config, error)
	ApplyLicense(ctx context.Context, cfg warp.Config, licenseKey string) (warp.Config, error)
	Rotate(ctx context.Context, current warp.Config) (warp.Config, string, error)
}

func (s *Server) warpCFClient() warpCFAPI {
	if s.warpCF != nil {
		return s.warpCF
	}
	return warp.NewCFClient(nil)
}

func (s *Server) requireWARP(w http.ResponseWriter) *warp.Manager {
	if s.opts.WARP == nil {
		writeError(w, http.StatusServiceUnavailable, "warp manager unavailable")
		return nil
	}
	return s.opts.WARP
}

func (s *Server) warpInboundIDs() []string {
	cfg := s.inboundConfigSnapshot()
	resolvedIDs, _ := cfg.ResolveInboundIDs()
	var ids []string
	for i, ln := range s.opts.Listeners {
		if ln.EffectiveEgress() != config.EgressWARP {
			continue
		}
		if id := resolvedInboundID(ln, resolvedIDs, i); id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

func (s *Server) warpUsersImpact(ctx context.Context) (int, []string) {
	if s.opts.Store == nil {
		return 0, nil
	}
	warpCount, preview, _, err := s.opts.Store.ListActiveWARPEgressUsers(ctx, s.now().UTC(), store.MaxWARPUsersPreview)
	if err != nil {
		s.logger.Warn("list active warp egress users failed", "err", err)
		return 0, nil
	}
	return warpCount, preview
}

func (s *Server) buildWARPStatus(ctx context.Context) warp.Status {
	inbounds := s.warpInboundIDs()
	usersCount, usersPreview := s.warpUsersImpact(ctx)
	var st warp.Status
	if s.opts.WARP == nil {
		st = (warp.Config{RoutingMode: warp.RoutingModeInbounds}).ToStatus(warp.StateNotConfigured, "", "", nil, inbounds)
	} else {
		st = s.opts.WARP.Status(inbounds)
	}
	st.WARPUsersCount = usersCount
	if len(usersPreview) > 0 {
		st.WARPUsersPreview = usersPreview
	}
	return st
}

func (s *Server) persistAndApplyWARP(w http.ResponseWriter, r *http.Request, mgr *warp.Manager, cfg warp.Config, auditEvent, auditDetail string) bool {
	if err := mgr.SaveToStore(r.Context(), s.opts.Store, cfg); err != nil {
		if errors.Is(err, warp.ErrInvalidConfig) {
			writeError(w, http.StatusBadRequest, err.Error())
		} else {
			s.handleStoreError(w, auditEvent, err)
		}
		return false
	}
	applyErr := mgr.ApplyConfig(r.Context(), cfg)
	_ = s.opts.Store.RecordAudit(r.Context(), auditEvent, "", auditClientIP(r.Context()), auditDetail)
	if applyErr != nil {
		s.logger.Warn("warp apply config failed", "event", auditEvent, "config", cfg, "err", applyErr)
		writeError(w, http.StatusBadGateway, applyErr.Error())
		return false
	}
	return true
}

func parseManualReserved(req warp.ManualImportRequest) ([3]uint8, error) {
	var out [3]uint8
	switch {
	case len(req.Reserved) > 0:
		if len(req.Reserved) != 3 {
			return out, fmt.Errorf("reserved must contain exactly 3 bytes, got %d", len(req.Reserved))
		}
		copy(out[:], req.Reserved)
		return out, nil
	case strings.TrimSpace(req.ClientID) != "":
		return warp.DecodeReserved(req.ClientID)
	case strings.TrimSpace(req.ReservedRaw) != "":
		return warp.DecodeReserved(req.ReservedRaw)
	default:
		return out, nil
	}
}

func decodeOptionalJSONBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Body == nil || r.ContentLength == 0 {
		return true
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return true
		}
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return false
		}
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeError(w, http.StatusBadRequest, "request body must contain a single JSON object")
		return false
	}
	return true
}

func cloneStringSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	return append([]string(nil), in...)
}
