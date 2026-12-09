package adminapi

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultLogBufferCapacity is the default ring buffer capacity for daemon logs.
	DefaultLogBufferCapacity = 200
	// DefaultLogListLimit is the default number of entries returned by GET /v1/logs.
	DefaultLogListLimit = 50
	// MaxLogListLimit is the maximum number of entries returned by GET /v1/logs.
	MaxLogListLimit = 200
)

var sensitiveLogKeyTokens = []string{
	"password",
	"passwd",
	"passphrase",
	"token",
	"secret",
	"authorization",
	"api_key",
	"apikey",
	"private_key",
	"cookie",
	"credential",
}

// LogEntry represents a structured daemon log record stored in memory.
type LogEntry struct {
	Time  time.Time      `json:"time"`
	Level string         `json:"level"`
	Msg   string         `json:"msg"`
	Attrs map[string]any `json:"attrs,omitempty"`
}

// LogBuffer is a bounded, lock-safe in-memory ring buffer for recent slog entries.
type LogBuffer struct {
	mu      sync.Mutex
	entries []LogEntry
	head    int
	count   int
}

// NewLogBuffer creates a LogBuffer holding at most capacity entries.
func NewLogBuffer(capacity int) *LogBuffer {
	if capacity <= 0 {
		capacity = DefaultLogBufferCapacity
	}
	return &LogBuffer{
		entries: make([]LogEntry, capacity),
	}
}

// Add appends an entry to the ring buffer, overwriting the oldest entry when full.
func (b *LogBuffer) Add(entry LogEntry) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.entries) == 0 {
		return
	}
	b.entries[b.head] = cloneLogEntry(entry)
	b.head = (b.head + 1) % len(b.entries)
	if b.count < len(b.entries) {
		b.count++
	}
}

// Recent returns up to limit most recent entries in chronological order (oldest to newest).
func (b *LogBuffer) Recent(limit int) []LogEntry {
	if b == nil || limit <= 0 {
		return []LogEntry{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.count == 0 {
		return []LogEntry{}
	}
	n := min(limit, b.count)
	capLen := len(b.entries)
	start := (b.head - n + capLen) % capLen

	out := make([]LogEntry, 0, n)
	for i := 0; i < n; i++ {
		idx := (start + i) % capLen
		out = append(out, cloneLogEntry(b.entries[idx]))
	}
	return out
}

// Handler returns a slog.Handler that tees structured logs into b and forwards to next.
func (b *LogBuffer) Handler(next slog.Handler) slog.Handler {
	return &teeLogHandler{
		buf:  b,
		next: next,
	}
}

type scopedAttr struct {
	prefix string
	attr   slog.Attr
}

type teeLogHandler struct {
	buf    *LogBuffer
	next   slog.Handler
	attrs  []scopedAttr
	groups []string
}

func (h *teeLogHandler) Enabled(ctx context.Context, level slog.Level) bool {
	if h.next != nil {
		return h.next.Enabled(ctx, level)
	}
	return true
}

func (h *teeLogHandler) Handle(ctx context.Context, r slog.Record) error {
	ts := r.Time.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	attrs := make(map[string]any, len(h.attrs)+r.NumAttrs())
	for _, sa := range h.attrs {
		flattenAttr(attrs, sa.prefix, sa.attr)
	}
	recPrefix := strings.Join(h.groups, ".")
	r.Attrs(func(a slog.Attr) bool {
		flattenAttr(attrs, recPrefix, a)
		return true
	})
	if len(attrs) == 0 {
		attrs = nil
	}

	h.buf.Add(LogEntry{
		Time:  ts,
		Level: r.Level.String(),
		Msg:   r.Message,
		Attrs: attrs,
	})

	if h.next != nil {
		return h.next.Handle(ctx, r)
	}
	return nil
}

func (h *teeLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	nextHandler := h.next
	if nextHandler != nil {
		nextHandler = nextHandler.WithAttrs(attrs)
	}
	if len(attrs) == 0 {
		return &teeLogHandler{
			buf:    h.buf,
			next:   nextHandler,
			attrs:  h.attrs,
			groups: h.groups,
		}
	}
	clonedAttrs := slices.Clone(h.attrs)
	prefix := strings.Join(h.groups, ".")
	for _, a := range attrs {
		clonedAttrs = append(clonedAttrs, scopedAttr{prefix: prefix, attr: a})
	}
	return &teeLogHandler{
		buf:    h.buf,
		next:   nextHandler,
		attrs:  clonedAttrs,
		groups: h.groups,
	}
}

func (h *teeLogHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	nextHandler := h.next
	if nextHandler != nil {
		nextHandler = nextHandler.WithGroup(name)
	}
	clonedGroups := append(slices.Clone(h.groups), name)
	return &teeLogHandler{
		buf:    h.buf,
		next:   nextHandler,
		attrs:  h.attrs,
		groups: clonedGroups,
	}
}

func flattenAttr(dst map[string]any, prefix string, a slog.Attr) {
	val := a.Value.Resolve()
	if a.Equal(slog.Attr{}) {
		return
	}
	key := a.Key
	if val.Kind() == slog.KindGroup {
		subPrefix := prefix
		if key != "" {
			if subPrefix != "" {
				subPrefix += "." + key
			} else {
				subPrefix = key
			}
		}
		for _, sub := range val.Group() {
			flattenAttr(dst, subPrefix, sub)
		}
		return
	}
	if key == "" {
		return
	}
	fullKey := key
	if prefix != "" {
		fullKey = prefix + "." + key
	}
	if isSensitiveLogKey(fullKey) {
		dst[fullKey] = "[REDACTED]"
		return
	}
	dst[fullKey] = sanitizeLogValue(val)
}

func sanitizeLogValue(v slog.Value) any {
	switch v.Kind() {
	case slog.KindString:
		return v.String()
	case slog.KindInt64:
		return v.Int64()
	case slog.KindUint64:
		return v.Uint64()
	case slog.KindFloat64:
		return v.Float64()
	case slog.KindBool:
		return v.Bool()
	case slog.KindDuration:
		return v.Duration().String()
	case slog.KindTime:
		return v.Time().UTC().Format(time.RFC3339Nano)
	default:
		if raw := v.Any(); raw != nil {
			if err, ok := raw.(error); ok {
				return err.Error()
			}
		}
		return fmt.Sprint(v.Any())
	}
}

func isSensitiveLogKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	for _, tok := range sensitiveLogKeyTokens {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func cloneLogEntry(entry LogEntry) LogEntry {
	out := entry
	if entry.Attrs != nil {
		out.Attrs = maps.Clone(entry.Attrs)
	}
	return out
}
