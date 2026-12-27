package tgbot

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/notify"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

type recordedDocUpload struct {
	ChatID    string
	Caption   string
	ParseMode string
	Filename  string
	Data      []byte
}

type recordedCall struct {
	Method string
	Body   map[string]any
	Raw    string
	Doc    *recordedDocUpload
}

type mockTGServer struct {
	srv *httptest.Server

	mu              sync.Mutex
	botUsername     string
	queuedUpdates   []Update
	drainUpdates    []Update
	conflictLeft    int
	errorLeft       int
	errorBody       string
	htmlParseFails  int
	sendDocErr      string
	calls           []recordedCall
	getUpdatesCount int
	activePolls     atomic.Int32
	maxConcurrent   atomic.Int32
	notifyCh        chan string
}

func newMockTGServer(t *testing.T) *mockTGServer {
	t.Helper()
	m := &mockTGServer{
		botUsername: "vex_test_bot",
		notifyCh:    make(chan string, 128),
	}
	m.srv = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockTGServer) handle(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	method := ""
	if len(parts) >= 2 {
		method = parts[1]
	}

	if method == "sendDocument" {
		m.handleSendDocument(w, r)
		return
	}

	rawBytes, _ := io.ReadAll(r.Body)
	var body map[string]any
	if len(rawBytes) > 0 {
		_ = json.Unmarshal(rawBytes, &body)
	}

	m.mu.Lock()
	m.calls = append(m.calls, recordedCall{Method: method, Body: body, Raw: string(rawBytes)})
	m.mu.Unlock()

	select {
	case m.notifyCh <- method:
	default:
	}

	w.Header().Set("Content-Type", "application/json")

	switch method {
	case "getMe":
		m.mu.Lock()
		uname := m.botUsername
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":     true,
			"result": BotInfo{ID: 999, Username: uname, FirstName: "VexTest"},
		})

	case "getUpdates":
		cur := m.activePolls.Add(1)
		for {
			prev := m.maxConcurrent.Load()
			if cur <= prev || m.maxConcurrent.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer m.activePolls.Add(-1)

		var offset int64
		if v, ok := body["offset"].(float64); ok {
			offset = int64(v)
		}

		m.mu.Lock()
		m.getUpdatesCount++
		if m.conflictLeft > 0 {
			m.conflictLeft--
			m.mu.Unlock()
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":          false,
				"error_code":  409,
				"description": "Conflict: terminated by other getUpdates request",
			})
			return
		}
		if m.errorLeft > 0 {
			m.errorLeft--
			desc := m.errorBody
			m.mu.Unlock()
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":          false,
				"error_code":  401,
				"description": desc,
			})
			return
		}

		var out []Update
		if offset == -1 {
			out = append([]Update(nil), m.drainUpdates...)
			m.drainUpdates = nil
		} else {
			for _, u := range m.queuedUpdates {
				if u.UpdateID >= offset {
					out = append(out, u)
				}
			}
			m.queuedUpdates = nil
		}
		m.mu.Unlock()

		if len(out) == 0 && offset != -1 {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(15 * time.Millisecond):
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":     true,
			"result": out,
		})

	case "sendMessage", "editMessageText":
		m.mu.Lock()
		if m.htmlParseFails > 0 {
			if pm, _ := body["parse_mode"].(string); pm == "HTML" {
				m.htmlParseFails--
				m.mu.Unlock()
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok":          false,
					"error_code":  400,
					"description": "Bad Request: can't parse entities: Can't find end of the entity",
				})
				return
			}
		}
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"message_id": 42}})

	case "answerCallbackQuery":
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})

	default:
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error_code": 404, "description": "not found"})
	}
}

func (m *mockTGServer) handleSendDocument(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	mr, err := r.MultipartReader()
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error_code": 400, "description": "expected multipart/form-data: " + err.Error()})
		return
	}
	doc := &recordedDocUpload{}
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error_code": 400, "description": "multipart read error: " + err.Error()})
			return
		}
		data, _ := io.ReadAll(p)
		switch p.FormName() {
		case "chat_id":
			doc.ChatID = string(data)
		case "caption":
			doc.Caption = string(data)
		case "parse_mode":
			doc.ParseMode = string(data)
		case "document":
			doc.Filename = p.FileName()
			doc.Data = data
		}
	}

	m.mu.Lock()
	m.calls = append(m.calls, recordedCall{Method: "sendDocument", Doc: doc})
	errDesc := m.sendDocErr
	m.mu.Unlock()

	select {
	case m.notifyCh <- "sendDocument":
	default:
	}

	if errDesc != "" {
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error_code": 502, "description": errDesc})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"message_id": 77}})
}

func (m *mockTGServer) enqueue(updates ...Update) {
	m.mu.Lock()
	m.queuedUpdates = append(m.queuedUpdates, updates...)
	m.mu.Unlock()
}

func (m *mockTGServer) callsByMethod(method string) []recordedCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []recordedCall
	for _, c := range m.calls {
		if c.Method == method {
			out = append(out, c)
		}
	}
	return out
}

func (m *mockTGServer) resetCalls() {
	m.mu.Lock()
	m.calls = nil
	m.mu.Unlock()
}

func waitForCondition(t *testing.T, timeout time.Duration, fn func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", desc)
}

func openBotTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "tgbot.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestFailClosedAuthGate(t *testing.T) {
	t.Parallel()

	st := openBotTestStore(t)
	mock := newMockTGServer(t)

	const adminID int64 = 777001
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

	cfg := notify.DefaultRuntimeConfig()
	cfg.BotEnabled = true
	cfg.TelegramBotToken = "123456:TEST_TOKEN_AUTH"
	cfg.AdminChatID = adminID
	cfg.TelegramAPIBase = mock.srv.URL

	bot := New(Options{
		Config:      cfg,
		BaseURL:     mock.srv.URL,
		Store:       st,
		HTTPClient:  mock.srv.Client(),
		BackoffBase: 10 * time.Millisecond,
		BackoffMax:  40 * time.Millisecond,
		Now:         func() time.Time { return now },
		Logger:      discardLogger(),
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bot.Start(ctx)
	defer func() { _ = bot.Stop(context.Background()) }()

	waitForCondition(t, 2*time.Second, func() bool {
		return bot.Status().State == notify.BotStateActive
	}, "bot active")

	// Inject unauthorized / group / channel / spoofed updates BEFORE one valid admin update.
	mock.enqueue(
		// 1. Wrong private user ID
		Update{UpdateID: 1, Message: &Message{MessageID: 1, Date: now.Unix(), Text: "/menu", Chat: Chat{ID: 999999, Type: "private"}, From: &TGUser{ID: 999999}}},
		// 2. Spoofed chat.id == adminID, wrong from.id
		Update{UpdateID: 2, Message: &Message{MessageID: 2, Date: now.Unix(), Text: "/status", Chat: Chat{ID: adminID, Type: "private"}, From: &TGUser{ID: 888888}}},
		// 3. Group chat with negative ID
		Update{UpdateID: 3, Message: &Message{MessageID: 3, Date: now.Unix(), Text: "/menu", Chat: Chat{ID: -10012345, Type: "group"}, From: &TGUser{ID: adminID}}},
		// 4. Supergroup chat
		Update{UpdateID: 4, Message: &Message{MessageID: 4, Date: now.Unix(), Text: "/menu", Chat: Chat{ID: -10099999, Type: "supergroup"}, From: &TGUser{ID: adminID}}},
		// 5. Channel message (no From)
		Update{UpdateID: 5, Message: &Message{MessageID: 5, Date: now.Unix(), Text: "/menu", Chat: Chat{ID: -10055555, Type: "channel"}}},
		// 6. Unauthorized callback query
		Update{UpdateID: 6, CallbackQuery: &CallbackQuery{ID: "cb-unauth", From: &TGUser{ID: 111111}, Message: &Message{MessageID: 6, Chat: Chat{ID: adminID, Type: "private"}}, Data: "m:st"}},
		// 7. Group callback query
		Update{UpdateID: 7, CallbackQuery: &CallbackQuery{ID: "cb-grp", From: &TGUser{ID: adminID}, Message: &Message{MessageID: 7, Chat: Chat{ID: -10012345, Type: "group"}}, Data: "m:st"}},
		// 8. Valid private admin message (acts as fence)
		Update{UpdateID: 8, Message: &Message{MessageID: 8, Date: now.Unix(), Text: "/menu", Chat: Chat{ID: adminID, Type: "private"}, From: &TGUser{ID: adminID}}},
	)

	waitForCondition(t, 2*time.Second, func() bool {
		return len(mock.callsByMethod("sendMessage")) >= 1
	}, "valid admin reply sent")

	// Give a small beat to ensure no extra unauthorized replies were sent.
	time.Sleep(30 * time.Millisecond)

	sends := mock.callsByMethod("sendMessage")
	if len(sends) != 1 {
		t.Fatalf("expected exactly 1 sendMessage (only valid private admin), got %d", len(sends))
	}
	if chatID, _ := sends[0].Body["chat_id"].(float64); int64(chatID) != adminID {
		t.Fatalf("reply chat_id = %v, want %d", sends[0].Body["chat_id"], adminID)
	}
	if answers := mock.callsByMethod("answerCallbackQuery"); len(answers) != 0 {
		t.Fatalf("expected 0 answerCallbackQuery for unauthorized/group callbacks, got %d", len(answers))
	}
}

func TestPreBootBacklogDrainAndTimestampGuard(t *testing.T) {
	t.Parallel()

	st := openBotTestStore(t)
	mock := newMockTGServer(t)

	const adminID int64 = 777002
	bootTime := time.Date(2026, 12, 27, 15, 0, 0, 0, time.UTC)

	// Stale pre-boot update returned when offset=-1 drain runs.
	mock.mu.Lock()
	mock.drainUpdates = []Update{
		{
			UpdateID: 500,
			Message: &Message{
				MessageID: 50,
				Date:      bootTime.Add(-10 * time.Minute).Unix(),
				Text:      "/status",
				Chat:      Chat{ID: adminID, Type: "private"},
				From:      &TGUser{ID: adminID},
			},
		},
	}
	mock.mu.Unlock()

	cfg := notify.DefaultRuntimeConfig()
	cfg.BotEnabled = true
	cfg.TelegramBotToken = "123456:TEST_TOKEN_DRAIN"
	cfg.AdminChatID = adminID
	cfg.TelegramAPIBase = mock.srv.URL

	bot := New(Options{
		Config:      cfg,
		BaseURL:     mock.srv.URL,
		Store:       st,
		HTTPClient:  mock.srv.Client(),
		BackoffBase: 10 * time.Millisecond,
		BackoffMax:  40 * time.Millisecond,
		Now:         func() time.Time { return bootTime },
		Logger:      discardLogger(),
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bot.Start(ctx)
	defer func() { _ = bot.Stop(context.Background()) }()

	waitForCondition(t, 2*time.Second, func() bool {
		return len(mock.callsByMethod("getUpdates")) >= 2
	}, "drain + first long-poll")

	// Verify first getUpdates used offset=-1 and second used offset=501.
	polls := mock.callsByMethod("getUpdates")
	if got, _ := polls[0].Body["offset"].(float64); int64(got) != -1 {
		t.Fatalf("drain getUpdates offset = %v, want -1", polls[0].Body["offset"])
	}
	if got, _ := polls[1].Body["offset"].(float64); int64(got) != 501 {
		t.Fatalf("post-drain getUpdates offset = %v, want 501", polls[1].Body["offset"])
	}
	if len(mock.callsByMethod("sendMessage")) != 0 {
		t.Fatalf("pre-boot drained update should not trigger sendMessage")
	}

	// Now send a stale-dated update (bootUnix - 30s) followed by a fresh update.
	mock.enqueue(
		Update{UpdateID: 501, Message: &Message{MessageID: 51, Date: bootTime.Add(-30 * time.Second).Unix(), Text: "/status", Chat: Chat{ID: adminID, Type: "private"}, From: &TGUser{ID: adminID}}},
		Update{UpdateID: 502, Message: &Message{MessageID: 52, Date: bootTime.Unix(), Text: "/menu", Chat: Chat{ID: adminID, Type: "private"}, From: &TGUser{ID: adminID}}},
	)

	waitForCondition(t, 2*time.Second, func() bool {
		return len(mock.callsByMethod("sendMessage")) >= 1
	}, "fresh post-boot menu reply")

	sends := mock.callsByMethod("sendMessage")
	if len(sends) != 1 {
		t.Fatalf("expected 1 sendMessage (stale-dated update dropped), got %d", len(sends))
	}
	txt, _ := sends[0].Body["text"].(string)
	if !strings.Contains(txt, "VexTunnel Admin Bot") {
		t.Fatalf("expected /menu reply, got %q", txt)
	}
}

func TestConflict409BackoffAndRecovery(t *testing.T) {
	t.Parallel()

	st := openBotTestStore(t)
	mock := newMockTGServer(t)
	mock.mu.Lock()
	mock.conflictLeft = 2
	mock.mu.Unlock()

	cfg := notify.DefaultRuntimeConfig()
	cfg.BotEnabled = true
	cfg.TelegramBotToken = "123456:TEST_TOKEN_409"
	cfg.AdminChatID = 777003
	cfg.TelegramAPIBase = mock.srv.URL

	bot := New(Options{
		Config:      cfg,
		BaseURL:     mock.srv.URL,
		Store:       st,
		HTTPClient:  mock.srv.Client(),
		BackoffBase: 20 * time.Millisecond,
		BackoffMax:  80 * time.Millisecond,
		Logger:      discardLogger(),
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bot.Start(ctx)
	defer func() { _ = bot.Stop(context.Background()) }()

	waitForCondition(t, 2*time.Second, func() bool {
		return bot.Status().State == notify.BotStateConflict
	}, "409 conflict state observed")

	waitForCondition(t, 2*time.Second, func() bool {
		return bot.Status().State == notify.BotStateActive
	}, "recovery to active state after 409 clears")

	stSnap := bot.Status()
	if stSnap.BotUsername != "vex_test_bot" || stSnap.LastPollAt == nil || stSnap.LastError != "" {
		t.Fatalf("unexpected recovered status: %+v", stSnap)
	}
}

func TestReconfigureLifecycleZeroGoroutineLeaks(t *testing.T) {
	st := openBotTestStore(t)
	mock := newMockTGServer(t)

	cfg := notify.DefaultRuntimeConfig()
	cfg.BotEnabled = false
	cfg.TelegramBotToken = "123456:TOKEN_A"
	cfg.AdminChatID = 777004
	cfg.TelegramAPIBase = mock.srv.URL

	bot := New(Options{
		Config:      cfg,
		BaseURL:     mock.srv.URL,
		Store:       st,
		HTTPClient:  mock.srv.Client(),
		BackoffBase: 10 * time.Millisecond,
		BackoffMax:  30 * time.Millisecond,
		Logger:      discardLogger(),
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bot.Start(ctx)

	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	for i := 0; i < 6; i++ {
		next := cfg
		next.BotEnabled = true
		next.TelegramBotToken = "123456:TOKEN_" + string(rune('A'+i))
		bot.Reconfigure(next)

		waitForCondition(t, 2*time.Second, func() bool {
			return bot.Status().State == notify.BotStateActive
		}, "bot active after reconfigure")

		// No-op reconfigure (non-bot field changed) must not disrupt active poller.
		next.CooldownSec = 100 + i
		bot.Reconfigure(next)

		// Disable cleanly.
		off := next
		off.BotEnabled = false
		bot.Reconfigure(off)
		if got := bot.Status().State; got != notify.BotStateOff {
			t.Fatalf("status after disable = %q, want off", got)
		}
	}

	if err := bot.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if mock.maxConcurrent.Load() > 1 {
		t.Fatalf("detected overlapping getUpdates pollers: maxConcurrent=%d", mock.maxConcurrent.Load())
	}

	runtime.GC()
	time.Sleep(40 * time.Millisecond)
	afterGoroutines := runtime.NumGoroutine()
	if afterGoroutines > baseGoroutines+4 {
		t.Fatalf("possible goroutine leak: before=%d after=%d", baseGoroutines, afterGoroutines)
	}
}

func TestHTMLFallbackAndTokenRedaction(t *testing.T) {
	t.Parallel()

	st := openBotTestStore(t)
	mock := newMockTGServer(t)

	const secretToken = "987654:SUPER_SECRET_BOT_TOKEN_XYZ"
	const adminID int64 = 777005
	now := time.Date(2026, 12, 27, 16, 0, 0, 0, time.UTC)

	// Force one 401 error containing the raw secret token, then succeed and force 1 HTML parse failure.
	mock.mu.Lock()
	mock.errorLeft = 1
	mock.errorBody = "Unauthorized for /bot" + secretToken + "/getUpdates"
	mock.htmlParseFails = 1
	mock.mu.Unlock()

	cfg := notify.DefaultRuntimeConfig()
	cfg.BotEnabled = true
	cfg.TelegramBotToken = secretToken
	cfg.AdminChatID = adminID
	cfg.TelegramAPIBase = mock.srv.URL

	bot := New(Options{
		Config:      cfg,
		BaseURL:     mock.srv.URL,
		Store:       st,
		HTTPClient:  mock.srv.Client(),
		BackoffBase: 15 * time.Millisecond,
		BackoffMax:  40 * time.Millisecond,
		Now:         func() time.Time { return now },
		Logger:      discardLogger(),
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bot.Start(ctx)
	defer func() { _ = bot.Stop(context.Background()) }()

	waitForCondition(t, 2*time.Second, func() bool {
		return bot.Status().State == notify.BotStateError
	}, "error state observed")

	if errMsg := bot.Status().LastError; strings.Contains(errMsg, secretToken) {
		t.Fatalf("BotStatus.LastError leaked raw bot token: %q", errMsg)
	}

	waitForCondition(t, 2*time.Second, func() bool {
		return bot.Status().State == notify.BotStateActive
	}, "recovered to active")

	mock.enqueue(Update{
		UpdateID: 1,
		Message:  &Message{MessageID: 1, Date: now.Unix(), Text: "/menu", Chat: Chat{ID: adminID, Type: "private"}, From: &TGUser{ID: adminID}},
	})

	waitForCondition(t, 2*time.Second, func() bool {
		return len(mock.callsByMethod("sendMessage")) >= 2
	}, "HTML send + plain-text retry")

	sends := mock.callsByMethod("sendMessage")
	if pm, _ := sends[0].Body["parse_mode"].(string); pm != "HTML" {
		t.Fatalf("first sendMessage parse_mode = %q, want HTML", pm)
	}
	if pm, _ := sends[1].Body["parse_mode"].(string); pm != "" {
		t.Fatalf("retry sendMessage parse_mode = %q, want empty plain text", pm)
	}
}
