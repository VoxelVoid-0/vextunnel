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
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

var errPermanentDelivery = errors.New("notify: permanent delivery error")

type redactedError struct {
	msg   string
	cause error
}

func (e *redactedError) Error() string { return e.msg }
func (e *redactedError) Unwrap() error { return e.cause }

func newRedactedError(cause, rawErr error, secrets ...string) error {
	return &redactedError{
		msg:   Redact(rawErr.Error(), secrets...),
		cause: cause,
	}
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
		return 0, newRedactedError(errPermanentDelivery, err, cfg.WebhookURL, cfg.WebhookSecret)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "VexTunnel/2.0")
	if !isDiscord {
		ts := ev.Timestamp
		if ts.IsZero() {
			ts = d.now().UTC()
		}
		req.Header.Set("X-VexTunnel-Event", string(ev.Type))
		req.Header.Set("X-VexTunnel-Timestamp", strconv.FormatInt(ts.UTC().Unix(), 10))
		if cfg.WebhookSecret != "" {
			mac := hmac.New(sha256.New, []byte(cfg.WebhookSecret))
			_, _ = mac.Write(body)
			req.Header.Set("X-VexTunnel-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		}
	}

	resp, err := d.client.Do(req)
	if err != nil {
		return 0, newRedactedError(err, err, cfg.WebhookURL, cfg.WebhookSecret)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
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
		d.deliverWithRetry("telegram", ev, func(reqCtx context.Context) (int, error) {
			return d.sendTelegramWithConfig(reqCtx, cfg, ev)
		})
	}
	if hasWebhook {
		d.deliverWithRetry("webhook", ev, func(reqCtx context.Context) (int, error) {
			return d.sendWebhookWithConfig(reqCtx, cfg, ev)
		})
	}
}

func (d *Dispatcher) deliverWithRetry(channel string, ev Event, sendFn func(context.Context) (int, error)) {
	var (
		lastErr  error
		attempts int
	)
	for attempt := 0; attempt <= len(d.retryBackoffs); attempt++ {
		if d.workerCtx.Err() != nil {
			if lastErr == nil {
				lastErr = d.workerCtx.Err()
			}
			break
		}
		if attempt > 0 {
			delay := d.retryBackoffs[attempt-1]
			if delay > 0 {
				timer := time.NewTimer(delay)
				select {
				case <-d.workerCtx.Done():
					timer.Stop()
					if lastErr == nil {
						lastErr = d.workerCtx.Err()
					}
					d.failed.Add(1)
					d.logger.Warn(channel+" notification delivery failed", "event", ev.Type, "attempts", attempts, "err", lastErr.Error())
					return
				case <-timer.C:
				}
			}
		}

		attempts++
		reqCtx, cancel := context.WithTimeout(d.workerCtx, d.timeout)
		statusCode, err := sendFn(reqCtx)
		cancel()
		if err == nil {
			d.delivered.Add(1)
			return
		}
		lastErr = err
		if !isRetryableDelivery(statusCode, err) || d.workerCtx.Err() != nil {
			break
		}
	}

	d.failed.Add(1)
	d.logger.Warn(channel+" notification delivery failed", "event", ev.Type, "attempts", attempts, "err", lastErr.Error())
}

func isRetryableDelivery(statusCode int, err error) bool {
	if err == nil {
		return false
	}
	if statusCode >= 500 && statusCode <= 599 {
		return true
	}
	if statusCode != 0 {
		return false
	}
	if errors.Is(err, security.ErrBlockedAddress) ||
		errors.Is(err, security.ErrBlockedPort) ||
		errors.Is(err, security.ErrInvalidTarget) ||
		errors.Is(err, ErrNoChannelsConfigured) ||
		errors.Is(err, errPermanentDelivery) {
		return false
	}
	return true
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

func (d *Dispatcher) pruneCooldownLocked(now time.Time, globalCooldown time.Duration) {
	for k, entry := range d.lastSent {
		ttl := globalCooldown
		if entry.override > ttl {
			ttl = entry.override
		}
		if now.Sub(entry.sentAt) >= ttl {
			delete(d.lastSent, k)
		}
	}
	if len(d.lastSent) < maxCooldownEntries {
		return
	}
	var oldestKey string
	var oldestTS time.Time
	first := true
	for k, entry := range d.lastSent {
		if first || entry.sentAt.Before(oldestTS) {
			first = false
			oldestKey = k
			oldestTS = entry.sentAt
		}
	}
	if !first {
		delete(d.lastSent, oldestKey)
	}
}
