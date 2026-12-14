package webadmin

import (
	"bytes"
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
)

//go:embed static/*
var staticFS embed.FS

type uiAssets struct {
	loginTmpl *template.Template
	appTmpl   *template.Template
	stylesCSS template.CSS
	appJS     template.JS
}

type loginTemplateData struct {
	Nonce    string
	BootJSON template.JS
}

type appTemplateData struct {
	Nonce     string
	StylesCSS template.CSS
	BootJSON  template.JS
	AppJS     template.JS
}

type loginBootPayload struct {
	BasePath string `json:"base_path"`
}

type appBootPayload struct {
	BasePath  string `json:"base_path"`
	CSRFToken string `json:"csrf_token"`
	Username  string `json:"username"`
}

func loadUIAssets() (*uiAssets, error) {
	loginRaw, err := fs.ReadFile(staticFS, "static/login.html")
	if err != nil {
		return nil, fmt.Errorf("webadmin: read static/login.html: %w", err)
	}
	indexRaw, err := fs.ReadFile(staticFS, "static/index.html")
	if err != nil {
		return nil, fmt.Errorf("webadmin: read static/index.html: %w", err)
	}
	cssRaw, err := fs.ReadFile(staticFS, "static/styles.css")
	if err != nil {
		return nil, fmt.Errorf("webadmin: read static/styles.css: %w", err)
	}
	jsRaw, err := fs.ReadFile(staticFS, "static/app.js")
	if err != nil {
		return nil, fmt.Errorf("webadmin: read static/app.js: %w", err)
	}

	loginTmpl, err := template.New("login.html").Parse(string(loginRaw))
	if err != nil {
		return nil, fmt.Errorf("webadmin: parse static/login.html: %w", err)
	}
	appTmpl, err := template.New("index.html").Parse(string(indexRaw))
	if err != nil {
		return nil, fmt.Errorf("webadmin: parse static/index.html: %w", err)
	}

	return &uiAssets{
		loginTmpl: loginTmpl,
		appTmpl:   appTmpl,
		stylesCSS: template.CSS(cssRaw),
		appJS:     template.JS(jsRaw),
	}, nil
}

func newCSPNonce() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

func formatStrictCSP(nonce string) string {
	return fmt.Sprintf(
		"default-src 'none'; script-src 'nonce-%s'; style-src 'nonce-%s'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
		nonce, nonce,
	)
}

func marshalSafeJSONScript(v any) (template.JS, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(true)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return template.JS(bytes.TrimSpace(buf.Bytes())), nil
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}

	nonce, err := newCSPNonce()
	if err != nil {
		s.logger.Error("webadmin csp nonce generation failed", "err", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Security-Policy", formatStrictCSP(nonce))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Cache-Control", "no-store")

	sess, authed := s.authenticateRequest(w, r)
	var out bytes.Buffer
	if !authed {
		bootJSON, jsonErr := marshalSafeJSONScript(loginBootPayload{BasePath: s.basePath})
		if jsonErr != nil {
			s.logger.Error("webadmin marshal login boot failed", "err", jsonErr)
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		if err := s.ui.loginTmpl.Execute(&out, loginTemplateData{
			Nonce:    nonce,
			BootJSON: bootJSON,
		}); err != nil {
			s.logger.Error("webadmin render login failed", "err", err)
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(out.Bytes())
		}
		return
	}

	username, _, initialized, err := s.loadCredentialsLive(r.Context())
	if err != nil || !initialized {
		s.logger.Error("webadmin load credentials for ui failed", "err", err)
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}

	bootJSON, err := marshalSafeJSONScript(appBootPayload{
		BasePath:  s.basePath,
		CSRFToken: s.csrfTokenForSession(sess.TokenHash),
		Username:  username,
	})
	if err != nil {
		s.logger.Error("webadmin marshal app boot failed", "err", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	if err := s.ui.appTmpl.Execute(&out, appTemplateData{
		Nonce:     nonce,
		StylesCSS: s.ui.stylesCSS,
		BootJSON:  bootJSON,
		AppJS:     s.ui.appJS,
	}); err != nil {
		s.logger.Error("webadmin render app failed", "err", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(out.Bytes())
	}
}
