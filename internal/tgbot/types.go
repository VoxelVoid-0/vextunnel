package tgbot

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Update represents a Telegram Bot API update (message or callback_query).
type Update struct {
	UpdateID      int64          `json:"update_id"`
	Message       *Message       `json:"message,omitempty"`
	CallbackQuery *CallbackQuery `json:"callback_query,omitempty"`
}

// Message represents an incoming Telegram message.
type Message struct {
	MessageID int64   `json:"message_id"`
	From      *TGUser `json:"from,omitempty"`
	Chat      Chat    `json:"chat"`
	Date      int64   `json:"date"`
	Text      string  `json:"text,omitempty"`
}

// Chat identifies the Telegram chat where a message occurred.
type Chat struct {
	ID   int64  `json:"id"`
	Type string `json:"type"`
}

// TGUser identifies the Telegram actor who sent a message or pressed a button.
type TGUser struct {
	ID        int64  `json:"id"`
	IsBot     bool   `json:"is_bot,omitempty"`
	Username  string `json:"username,omitempty"`
	FirstName string `json:"first_name,omitempty"`
}

// CallbackQuery represents an inline keyboard button click.
type CallbackQuery struct {
	ID      string   `json:"id"`
	From    *TGUser  `json:"from,omitempty"`
	Message *Message `json:"message,omitempty"`
	Data    string   `json:"data,omitempty"`
}

// InlineKeyboardMarkup defines a grid of inline callback buttons.
type InlineKeyboardMarkup struct {
	InlineKeyboard [][]InlineKeyboardButton `json:"inline_keyboard"`
}

// InlineKeyboardButton defines a single inline callback button.
// CallbackData MUST be <= 64 bytes per Telegram Bot API limits.
type InlineKeyboardButton struct {
	Text         string `json:"text"`
	CallbackData string `json:"callback_data,omitempty"`
}

// BotInfo represents the result of Telegram getMe.
type BotInfo struct {
	ID        int64  `json:"id"`
	Username  string `json:"username"`
	FirstName string `json:"first_name"`
}

type apiResponse[T any] struct {
	OK          bool   `json:"ok"`
	Result      T      `json:"result"`
	ErrorCode   int    `json:"error_code,omitempty"`
	Description string `json:"description,omitempty"`
}

type pendingWizard struct {
	PlanID    int64
	PlanName  string
	ExpiresAt time.Time
}

type deleteConfirm struct {
	UserID    int64
	Username  string
	Nonce     string
	ExpiresAt time.Time
}

type apiError struct {
	Method      string
	StatusCode  int
	ErrorCode   int
	Description string
}

func (e *apiError) Error() string {
	code := e.StatusCode
	if e.ErrorCode > 0 {
		code = e.ErrorCode
	}
	if e.Description != "" {
		return fmt.Sprintf("tgbot: %s failed (status %d): %s", e.Method, code, e.Description)
	}
	return fmt.Sprintf("tgbot: %s failed (status %d)", e.Method, code)
}

func isConflictError(err error) bool {
	var ae *apiError
	if !errors.As(err, &ae) {
		return false
	}
	return ae.StatusCode == http.StatusConflict || ae.ErrorCode == http.StatusConflict
}

func isEntityParseError(err error) bool {
	var ae *apiError
	if !errors.As(err, &ae) {
		return false
	}
	if ae.StatusCode != http.StatusBadRequest && ae.ErrorCode != http.StatusBadRequest {
		return false
	}
	lower := strings.ToLower(ae.Description)
	return strings.Contains(lower, "parse entities") ||
		strings.Contains(lower, "can't parse") ||
		strings.Contains(lower, "find end of the entity")
}

func isMessageNotModifiedError(err error) bool {
	var ae *apiError
	if !errors.As(err, &ae) {
		return false
	}
	if ae.StatusCode != http.StatusBadRequest && ae.ErrorCode != http.StatusBadRequest {
		return false
	}
	return strings.Contains(strings.ToLower(ae.Description), "message is not modified")
}

func decodeAPIEnvelope[T any](method string, statusCode int, body []byte) (T, error) {
	var env apiResponse[T]
	if err := json.Unmarshal(body, &env); err != nil {
		var zero T
		if statusCode < 200 || statusCode >= 300 {
			return zero, &apiError{
				Method:      method,
				StatusCode:  statusCode,
				Description: strings.TrimSpace(string(body)),
			}
		}
		return zero, fmt.Errorf("tgbot: decode %s response: %w", method, err)
	}
	if statusCode < 200 || statusCode >= 300 || !env.OK {
		var zero T
		return zero, &apiError{
			Method:      method,
			StatusCode:  statusCode,
			ErrorCode:   env.ErrorCode,
			Description: env.Description,
		}
	}
	return env.Result, nil
}
