package webadmin

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/VoxelVoid-0/vextunnel/internal/portal"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

const (
	maxPortalTitleRunes  = 64
	maxPortalNoticeRunes = 280
	svgDataURIPrefix     = "data:image/svg+xml;base64,"
)

type portalSettingsResponse struct {
	Title            string `json:"title"`
	Notice           string `json:"notice"`
	DefaultTitle     string `json:"default_title"`
	TitleOverride    string `json:"title_override"`
	NoticeOverride   string `json:"notice_override"`
	ExposeViaIngress bool   `json:"expose_via_ingress"`
	PortalEnabled    bool   `json:"portal_enabled"`
	PublicHost       string `json:"public_host,omitempty"`
	PublicBaseURL    string `json:"public_base_url,omitempty"`
}

type vlessQRItem struct {
	ID        string `json:"id"`
	InboundID string `json:"inbound_id,omitempty"`
	Label     string `json:"label"`
	Transport string `json:"transport"`
	URI       string `json:"uri"`
	QRDataURI string `json:"qr_data_uri"`
}

type userQRResponse struct {
	Username     string        `json:"username"`
	SubURL       string        `json:"sub_url"`
	SubQRDataURI string        `json:"sub_qr_data_uri,omitempty"`
	VLESSURIs    []string      `json:"vless_uris,omitempty"`
	VLESSQRs     []vlessQRItem `json:"vless_qrs"`
}

func (s *Server) handleGetPortalSettings(w http.ResponseWriter, r *http.Request) {
	resp, err := s.readPortalSettings(r.Context())
	if err != nil {
		s.logger.Error("webadmin get portal settings failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handlePutPortalSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Title  string `json:"title"`
		Notice string `json:"notice"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	title := strings.TrimSpace(req.Title)
	notice := strings.TrimSpace(req.Notice)
	if utf8.RuneCountInString(title) > maxPortalTitleRunes || utf8.RuneCountInString(notice) > maxPortalNoticeRunes {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("title max %d chars and notice max %d chars", maxPortalTitleRunes, maxPortalNoticeRunes))
		return
	}
	ctx := r.Context()
	if err := saveOrDeleteSetting(ctx, s.opts.Store, portal.SettingPortalTitle, title); err != nil {
		s.logger.Error("webadmin save portal title failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if err := saveOrDeleteSetting(ctx, s.opts.Store, portal.SettingPortalNotice, notice); err != nil {
		s.logger.Error("webadmin save portal notice failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	_ = s.opts.Store.RecordAudit(ctx, "webadmin_portal_settings_update", "", ipString(s.resolveClientIP(r)),
		fmt.Sprintf("title_set=%v notice_set=%v", title != "", notice != ""))
	s.handleGetPortalSettings(w, r)
}

func (s *Server) readPortalSettings(ctx context.Context) (portalSettingsResponse, error) {
	titleOverride, err := readOptionalSetting(ctx, s.opts.Store, portal.SettingPortalTitle)
	if err != nil {
		return portalSettingsResponse{}, err
	}
	noticeOverride, err := readOptionalSetting(ctx, s.opts.Store, portal.SettingPortalNotice)
	if err != nil {
		return portalSettingsResponse{}, err
	}
	defaultTitle := strings.TrimSpace(s.opts.Portal.Title)
	if defaultTitle == "" {
		defaultTitle = "VexTunnel"
	}
	effTitle, effNotice := portal.ResolvePortalBranding(ctx, s.opts.Store, defaultTitle, "")

	return portalSettingsResponse{
		Title:            effTitle,
		Notice:           effNotice,
		DefaultTitle:     defaultTitle,
		TitleOverride:    titleOverride,
		NoticeOverride:   noticeOverride,
		ExposeViaIngress: s.opts.ExposeViaIngress,
		PortalEnabled:    s.opts.Portal.Enabled,
		PublicHost:       s.opts.Portal.PublicHost,
		PublicBaseURL:    s.opts.Portal.PublicBaseURL,
	}, nil
}

func saveOrDeleteSetting(ctx context.Context, st *store.Store, key, val string) error {
	if val == "" {
		return st.DeleteSetting(ctx, key)
	}
	return st.UpsertSetting(ctx, key, val)
}

func readOptionalSetting(ctx context.Context, st *store.Store, key string) (string, error) {
	val, err := st.GetSetting(ctx, key)
	if err != nil {
		if errors.Is(err, store.ErrSettingNotFound) {
			return "", nil
		}
		return "", err
	}
	return strings.TrimSpace(val), nil
}

func (s *Server) handleUserQR(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	if !validVPNUsernameRe.MatchString(name) {
		writeError(w, http.StatusBadRequest, "invalid username")
		return
	}
	ctx := r.Context()
	u, err := s.opts.Store.GetUser(ctx, name)
	if err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			writeError(w, http.StatusNotFound, "user not found")
			return
		}
		s.logger.Error("webadmin user qr lookup failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	portalTitle, _ := portal.ResolvePortalBranding(ctx, s.opts.Store, s.opts.Portal.Title, "")
	subURL := s.opts.Portal.SubURL(u.SubToken)
	var subQRDataURI string
	if subURL != "" {
		if svg, qrErr := portal.RenderQRSVG(subURL); qrErr == nil {
			subQRDataURI = encodeSVGDataURI(svg)
		} else {
			s.logger.Warn("webadmin sub qr render failed", "username", u.Username, "err", qrErr)
		}
	}

	links := portal.BuildVLESSURIs(*u, s.opts.Portal.PublicHost, portalTitle, s.opts.VLESS, s.opts.Listeners)
	vlessURIs := make([]string, 0, len(links))
	vlessQRs := make([]vlessQRItem, 0, len(links))
	for _, link := range links {
		vlessURIs = append(vlessURIs, link.URI)
		svg, qrErr := portal.RenderQRSVG(link.URI)
		if qrErr != nil {
			s.logger.Warn("webadmin vless qr render failed", "username", u.Username, "id", link.ID, "err", qrErr)
			continue
		}
		vlessQRs = append(vlessQRs, vlessQRItem{
			ID:        link.ID,
			InboundID: link.InboundID,
			Label:     link.Label,
			Transport: link.Transport,
			URI:       link.URI,
			QRDataURI: encodeSVGDataURI(svg),
		})
	}

	writeJSON(w, http.StatusOK, userQRResponse{
		Username:     u.Username,
		SubURL:       subURL,
		SubQRDataURI: subQRDataURI,
		VLESSURIs:    vlessURIs,
		VLESSQRs:     vlessQRs,
	})
}

func encodeSVGDataURI(svg string) string {
	return svgDataURIPrefix + base64.StdEncoding.EncodeToString([]byte(svg))
}
