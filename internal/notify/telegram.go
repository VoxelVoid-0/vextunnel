package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"
)

type telegramPayload struct {
	ChatID                string `json:"chat_id"`
	Text                  string `json:"text"`
	DisableWebPagePreview bool   `json:"disable_web_page_preview"`
}

func newHTTPClient(timeout time.Duration) *http.Client {
	dialTimeout := min(timeout, 5*time.Second)
	dialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _ string, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", addr)
		},
		TLSHandshakeTimeout:   dialTimeout,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (d *Dispatcher) sendTelegram(ctx context.Context, ev Event) error {
	payload := telegramPayload{
		ChatID:                d.tgChatID,
		Text:                  formatTelegramText(ev),
		DisableWebPagePreview: true,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("notify: marshal telegram payload: %w", err)
	}

	endpoint := fmt.Sprintf("%s/bot%s/sendMessage", d.tgAPIBase, d.tgToken)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New(Redact(err.Error(), d.tgToken))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "VexTunnel/2.0")

	resp, err := d.client.Do(req)
	if err != nil {
		return errors.New(Redact(err.Error(), d.tgToken))
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("telegram api returned status %d", resp.StatusCode)
	}
	return nil
}

func (d *Dispatcher) sendWebhook(ctx context.Context, ev Event) error {
	body, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("notify: marshal webhook payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.webhookURL, bytes.NewReader(body))
	if err != nil {
		return errors.New(Redact(err.Error(), d.webhookURL, d.webhookSecret))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "VexTunnel/2.0")
	if d.webhookSecret != "" {
		mac := hmac.New(sha256.New, []byte(d.webhookSecret))
		_, _ = mac.Write(body)
		req.Header.Set("X-VexTunnel-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}

	resp, err := d.client.Do(req)
	if err != nil {
		return errors.New(Redact(err.Error(), d.webhookURL, d.webhookSecret))
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}
	return nil
}

func formatTelegramText(ev Event) string {
	var b strings.Builder
	sev := strings.ToUpper(strings.TrimSpace(ev.Severity))
	if sev == "" {
		sev = "INFO"
	}
	fmt.Fprintf(&b, "[%s] %s\n%s", sev, ev.Subject, ev.Message)
	if len(ev.Metadata) > 0 {
		keys := make([]string, 0, len(ev.Metadata))
		for k := range ev.Metadata {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "\n%s: %s", k, ev.Metadata[k])
		}
	}
	return b.String()
}
