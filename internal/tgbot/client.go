package tgbot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/notify"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

const (
	defaultTelegramAPIBase = "https://api.telegram.org"

	dialTimeout       = 10 * time.Second
	rpcTimeout        = 15 * time.Second
	callbackTimeout   = 10 * time.Second
	drainPollTimeout  = 10 * time.Second
	longPollTimeout   = 35 * time.Second
	longPollWaitSec   = 25
	maxAPIRespBytes   = 256 << 10
	maxTelegramRunes  = 4000
	defaultUpdatesCap = 50
)

type tgClient struct {
	httpClient *http.Client
	baseURL    string
	token      string
	logger     *slog.Logger
}

func newBotHTTPClient() *http.Client {
	safeDialer := security.NewSafeDialer(dialTimeout)
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _ string, addr string) (net.Conn, error) {
			return safeDialer.DialContext(ctx, "tcp4", addr)
		},
		TLSHandshakeTimeout:   dialTimeout,
		ResponseHeaderTimeout: 0, // Enforced per-call via context.WithTimeout for 25s long-poll
		MaxIdleConns:          4,
		IdleConnTimeout:       60 * time.Second,
	}
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (c *tgClient) doJSON(ctx context.Context, method string, timeout time.Duration, payload any) (int, []byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var bodyReader io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, fmt.Errorf("tgbot: marshal %s payload: %w", method, err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	endpoint := fmt.Sprintf("%s/bot%s/%s", c.baseURL, c.token, method)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bodyReader)
	if err != nil {
		return 0, nil, errors.New(notify.Redact(err.Error(), c.token))
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "VexTunnel/2.0")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, nil, errors.New(notify.Redact(err.Error(), c.token))
	}
	defer resp.Body.Close()

	respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxAPIRespBytes))
	if readErr != nil {
		return resp.StatusCode, nil, errors.New(notify.Redact(readErr.Error(), c.token))
	}
	return resp.StatusCode, respBytes, nil
}

func (c *tgClient) getMe(ctx context.Context) (BotInfo, error) {
	status, body, err := c.doJSON(ctx, "getMe", rpcTimeout, nil)
	if err != nil {
		return BotInfo{}, err
	}
	info, err := decodeAPIEnvelope[BotInfo]("getMe", status, body)
	if err != nil {
		return BotInfo{}, redactErr(err, c.token)
	}
	return info, nil
}

type getUpdatesRequest struct {
	Offset         int64    `json:"offset,omitempty"`
	Limit          int      `json:"limit"`
	Timeout        int      `json:"timeout"`
	AllowedUpdates []string `json:"allowed_updates"`
}

func (c *tgClient) getUpdates(ctx context.Context, offset int64, timeoutSec int) ([]Update, error) {
	reqTimeout := drainPollTimeout
	if timeoutSec > 0 {
		reqTimeout = longPollTimeout
	}
	req := getUpdatesRequest{
		Offset:         offset,
		Limit:          defaultUpdatesCap,
		Timeout:        timeoutSec,
		AllowedUpdates: []string{"message", "callback_query"},
	}
	status, body, err := c.doJSON(ctx, "getUpdates", reqTimeout, req)
	if err != nil {
		return nil, err
	}
	updates, err := decodeAPIEnvelope[[]Update]("getUpdates", status, body)
	if err != nil {
		return nil, redactErr(err, c.token)
	}
	return updates, nil
}

type sendMessageRequest struct {
	ChatID                int64                 `json:"chat_id"`
	Text                  string                `json:"text"`
	ParseMode             string                `json:"parse_mode,omitempty"`
	DisableWebPagePreview bool                  `json:"disable_web_page_preview"`
	ReplyMarkup           *InlineKeyboardMarkup `json:"reply_markup,omitempty"`
}

func (c *tgClient) sendMessageHTML(ctx context.Context, chatID int64, htmlText, plainFallback string, markup *InlineKeyboardMarkup) error {
	req := sendMessageRequest{
		ChatID:                chatID,
		Text:                  htmlText,
		ParseMode:             "HTML",
		DisableWebPagePreview: true,
		ReplyMarkup:           markup,
	}
	status, body, err := c.doJSON(ctx, "sendMessage", rpcTimeout, req)
	if err == nil {
		_, err = decodeAPIEnvelope[json.RawMessage]("sendMessage", status, body)
	}
	if err == nil {
		return nil
	}
	if isEntityParseError(err) {
		if c.logger != nil {
			c.logger.Warn("telegram bot sendMessage HTML parse failed, retrying plain text",
				"err", notify.Redact(err.Error(), c.token))
		}
		fallback := strings.TrimSpace(plainFallback)
		if fallback == "" {
			fallback = truncateRunes(htmlText, maxTelegramRunes)
		}
		plainReq := sendMessageRequest{
			ChatID:                chatID,
			Text:                  truncateRunes(fallback, maxTelegramRunes),
			DisableWebPagePreview: true,
			ReplyMarkup:           markup,
		}
		pStatus, pBody, pErr := c.doJSON(ctx, "sendMessage", rpcTimeout, plainReq)
		if pErr != nil {
			return pErr
		}
		_, pErr = decodeAPIEnvelope[json.RawMessage]("sendMessage", pStatus, pBody)
		return redactErr(pErr, c.token)
	}
	return redactErr(err, c.token)
}

type editMessageTextRequest struct {
	ChatID                int64                 `json:"chat_id"`
	MessageID             int64                 `json:"message_id"`
	Text                  string                `json:"text"`
	ParseMode             string                `json:"parse_mode,omitempty"`
	DisableWebPagePreview bool                  `json:"disable_web_page_preview"`
	ReplyMarkup           *InlineKeyboardMarkup `json:"reply_markup,omitempty"`
}

func (c *tgClient) editMessageHTML(ctx context.Context, chatID, messageID int64, htmlText, plainFallback string, markup *InlineKeyboardMarkup) error {
	req := editMessageTextRequest{
		ChatID:                chatID,
		MessageID:             messageID,
		Text:                  htmlText,
		ParseMode:             "HTML",
		DisableWebPagePreview: true,
		ReplyMarkup:           markup,
	}
	status, body, err := c.doJSON(ctx, "editMessageText", rpcTimeout, req)
	if err == nil {
		_, err = decodeAPIEnvelope[json.RawMessage]("editMessageText", status, body)
	}
	if err == nil || isMessageNotModifiedError(err) {
		return nil
	}
	if isEntityParseError(err) {
		if c.logger != nil {
			c.logger.Warn("telegram bot editMessageText HTML parse failed, retrying plain text",
				"err", notify.Redact(err.Error(), c.token))
		}
		fallback := strings.TrimSpace(plainFallback)
		if fallback == "" {
			fallback = truncateRunes(htmlText, maxTelegramRunes)
		}
		plainReq := editMessageTextRequest{
			ChatID:                chatID,
			MessageID:             messageID,
			Text:                  truncateRunes(fallback, maxTelegramRunes),
			DisableWebPagePreview: true,
			ReplyMarkup:           markup,
		}
		pStatus, pBody, pErr := c.doJSON(ctx, "editMessageText", rpcTimeout, plainReq)
		if pErr != nil {
			return pErr
		}
		_, pErr = decodeAPIEnvelope[json.RawMessage]("editMessageText", pStatus, pBody)
		if isMessageNotModifiedError(pErr) {
			return nil
		}
		return redactErr(pErr, c.token)
	}
	return redactErr(err, c.token)
}

type answerCallbackRequest struct {
	CallbackQueryID string `json:"callback_query_id"`
	Text            string `json:"text,omitempty"`
	ShowAlert       bool   `json:"show_alert,omitempty"`
}

func (c *tgClient) answerCallback(ctx context.Context, callbackID, text string, showAlert bool) error {
	if strings.TrimSpace(callbackID) == "" {
		return nil
	}
	req := answerCallbackRequest{
		CallbackQueryID: callbackID,
		Text:            truncateRunes(text, 190),
		ShowAlert:       showAlert,
	}
	status, body, err := c.doJSON(ctx, "answerCallbackQuery", callbackTimeout, req)
	if err != nil {
		return err
	}
	_, err = decodeAPIEnvelope[json.RawMessage]("answerCallbackQuery", status, body)
	return redactErr(err, c.token)
}

func redactErr(err error, token string) error {
	if err == nil {
		return nil
	}
	var ae *apiError
	if errors.As(err, &ae) {
		ae.Description = notify.Redact(ae.Description, token)
		return ae
	}
	return errors.New(notify.Redact(err.Error(), token))
}
