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
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

// ChannelTestResult reports the outcome of a synchronous SendTest probe for one channel.
type ChannelTestResult struct {
	Channel    string `json:"channel"`
	OK         bool   `json:"ok"`
	StatusCode int    `json:"status_code,omitempty"`
	Error      string `json:"error,omitempty"`
}

type telegramPayload struct {
	ChatID                string `json:"chat_id"`
	Text                  string `json:"text"`
	ParseMode             string `json:"parse_mode,omitempty"`
	DisableWebPagePreview bool   `json:"disable_web_page_preview"`
}

func newHTTPClient(timeout time.Duration) *http.Client {
	dialTimeout := min(timeout, 5*time.Second)
	safeDialer := security.NewSafeDialer(dialTimeout)
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _ string, addr string) (net.Conn, error) {
			return safeDialer.DialContext(ctx, "tcp4", addr)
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

func (d *Dispatcher) sendTelegramWithConfig(ctx context.Context, cfg RuntimeConfig, ev Event) (int, error) {
	chatID := cfg.EffectiveAlertChatID()
	if chatID == "" {
		return 0, ErrNoChannelsConfigured
	}

	htmlPayload := telegramPayload{
		ChatID:                chatID,
		Text:                  FormatTelegramHTML(ev),
		ParseMode:             "HTML",
		DisableWebPagePreview: true,
	}
	statusCode, respBody, err := d.postTelegramMessage(ctx, cfg, htmlPayload)
	if err == nil {
		return statusCode, nil
	}
	if isTelegramEntityParseError(statusCode, respBody) {
		d.logger.Warn("telegram HTML parse failed, retrying as plain text",
			"event", ev.Type,
			"status", statusCode,
			"detail", Redact(strings.TrimSpace(string(respBody)), cfg.TelegramBotToken),
		)
		plainPayload := telegramPayload{
			ChatID:                chatID,
			Text:                  formatTelegramText(ev),
			DisableWebPagePreview: true,
		}
		retryStatus, _, retryErr := d.postTelegramMessage(ctx, cfg, plainPayload)
		return retryStatus, retryErr
	}
	return statusCode, err
}

func (d *Dispatcher) postTelegramMessage(ctx context.Context, cfg RuntimeConfig, payload telegramPayload) (int, []byte, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, fmt.Errorf("notify: marshal telegram payload: %w", err)
	}

	endpoint := fmt.Sprintf("%s/bot%s/sendMessage", cfg.TelegramAPIBase, cfg.TelegramBotToken)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, nil, errors.New(Redact(err.Error(), cfg.TelegramBotToken))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "VexTunnel/2.0")

	resp, err := d.client.Do(req)
	if err != nil {
		return 0, nil, errors.New(Redact(err.Error(), cfg.TelegramBotToken))
	}
	defer resp.Body.Close()
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, respBytes, fmt.Errorf("telegram api returned status %d", resp.StatusCode)
	}
	return resp.StatusCode, respBytes, nil
}

func (d *Dispatcher) sendWebhookWithConfig(ctx context.Context, cfg RuntimeConfig, ev Event) (int, error) {
	isDiscord := IsDiscordWebhookURL(cfg.WebhookURL)
	var (
		body []byte
		err  error
	)
	if isDiscord {
		body, err = FormatDiscordPayload(ev)
	} else {
		body, err = json.Marshal(ev)
	}
	if err != nil {
		return 0, fmt.Errorf("notify: marshal webhook payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return 0, errors.New(Redact(err.Error(), cfg.WebhookURL, cfg.WebhookSecret))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "VexTunnel/2.0")
	if !isDiscord && cfg.WebhookSecret != "" {
		mac := hmac.New(sha256.New, []byte(cfg.WebhookSecret))
		_, _ = mac.Write(body)
		req.Header.Set("X-VexTunnel-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}

	resp, err := d.client.Do(req)
	if err != nil {
		return 0, errors.New(Redact(err.Error(), cfg.WebhookURL, cfg.WebhookSecret))
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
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

func (d *Dispatcher) deliver(ev Event) {
	cfg := d.ConfigSnapshot()
	if !cfg.Enabled {
		return
	}
	hasTG := cfg.HasTelegram() && !ev.SkipTelegram
	hasWebhook := cfg.HasWebhook()
	if !hasTG && !hasWebhook {
		return
	}

	if hasTG {
		reqCtx, cancel := context.WithTimeout(d.workerCtx, d.timeout)
		_, err := d.sendTelegramWithConfig(reqCtx, cfg, ev)
		cancel()
		if err != nil {
			d.failed.Add(1)
			d.logger.Warn("telegram notification delivery failed", "event", ev.Type, "err", err.Error())
		} else {
			d.delivered.Add(1)
		}
	}

	if hasWebhook {
		reqCtx, cancel := context.WithTimeout(d.workerCtx, d.timeout)
		_, err := d.sendWebhookWithConfig(reqCtx, cfg, ev)
		cancel()
		if err != nil {
			d.failed.Add(1)
			d.logger.Warn("webhook notification delivery failed", "event", ev.Type, "err", err.Error())
		} else {
			d.delivered.Add(1)
		}
	}
}

// SendTest synchronously sends a test alert to all configured channels,
// bypassing cooldown and enforcing a 1-request-per-5s rate limit and 10s timeout.
func (d *Dispatcher) SendTest(ctx context.Context) ([]ChannelTestResult, error) {
	if d == nil {
		return nil, ErrDispatcherClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}

	cfg := d.ConfigSnapshot()
	hasTG := cfg.HasTelegram()
	hasWH := cfg.HasWebhook()
	if !hasTG && !hasWH {
		return nil, ErrNoChannelsConfigured
	}

	now := d.now()
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil, ErrDispatcherClosed
	}
	if !d.lastTestAt.IsZero() && now.Sub(d.lastTestAt) < TestAlertRateLimit {
		d.mu.Unlock()
		return nil, ErrTestRateLimited
	}
	d.lastTestAt = now
	d.mu.Unlock()

	ev := Event{
		Type:      EventTest,
		Severity:  "ok",
		Subject:   "VexTunnel test alert",
		Message:   "Test notification triggered from VexTunnel Web Panel.",
		Timestamp: now.UTC(),
		Metadata:  map[string]string{"source": "webadmin"},
	}

	reqCtx, cancel := context.WithTimeout(ctx, maxRequestTimeout)
	defer cancel()

	results := make([]ChannelTestResult, 0, 2)
	if hasTG {
		statusCode, err := d.sendTelegramWithConfig(reqCtx, cfg, ev)
		res := ChannelTestResult{Channel: "telegram", OK: err == nil, StatusCode: statusCode}
		if err != nil {
			res.Error = Redact(err.Error(), cfg.TelegramBotToken, cfg.WebhookURL, cfg.WebhookSecret)
			d.failed.Add(1)
		} else {
			d.delivered.Add(1)
		}
		results = append(results, res)
	}

	if hasWH {
		chName := "webhook"
		if IsDiscordWebhookURL(cfg.WebhookURL) {
			chName = "discord"
		}
		statusCode, err := d.sendWebhookWithConfig(reqCtx, cfg, ev)
		res := ChannelTestResult{Channel: chName, OK: err == nil, StatusCode: statusCode}
		if err != nil {
			res.Error = Redact(err.Error(), cfg.TelegramBotToken, cfg.WebhookURL, cfg.WebhookSecret)
			d.failed.Add(1)
		} else {
			d.delivered.Add(1)
		}
		results = append(results, res)
	}

	return results, nil
}

// Redact replaces secrets and sensitive URL components with "[REDACTED]".
func Redact(s string, secrets ...string) string {
	out := s
	for _, sec := range secrets {
		if sec == "" {
			continue
		}
		out = strings.ReplaceAll(out, sec, "[REDACTED]")
		if u, err := url.Parse(sec); err == nil && u.Scheme != "" && u.Host != "" {
			sanitized := u.Scheme + "://" + u.Host + u.Path
			if u.RawQuery != "" || u.User != nil {
				out = strings.ReplaceAll(out, sec, sanitized+"?[REDACTED]")
			}
			if u.Path != "" && u.Path != "/" {
				out = strings.ReplaceAll(out, u.Path, "/[REDACTED]")
			}
		}
	}
	return out
}
