package webadmin

import (
	"crypto/subtle"
	"strings"
	"sync"
	"time"
)

const (
	preAuthChallengeTTL         = 5 * time.Minute
	preAuthChallengeMaxAttempts = 5
	pending2FASetupTTL          = 10 * time.Minute
	maxPreAuthChallenges        = 1024
	maxPending2FASetups         = 256
)

type preAuthChallenge struct {
	username  string
	clientIP  string
	createdAt time.Time
	expiresAt time.Time
	attempts  int
}

type pending2FASetup struct {
	sessionTokenHash string
	secret           string
	createdAt        time.Time
	expiresAt        time.Time
}

// challengeStore manages short-lived in-memory 2FA login challenges and
// session-bound 2FA enrollment tokens with automatic expiry cleanup.
type challengeStore struct {
	mu           sync.Mutex
	now          func() time.Time
	preAuth      map[string]*preAuthChallenge
	pendingSetup map[string]*pending2FASetup
}

func newChallengeStore(nowFn func() time.Time) *challengeStore {
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &challengeStore{
		now:          nowFn,
		preAuth:      make(map[string]*preAuthChallenge),
		pendingSetup: make(map[string]*pending2FASetup),
	}
}

func (c *challengeStore) createPreAuth(username, clientIP string) (string, int, error) {
	token, err := generateSessionToken()
	if err != nil {
		return "", 0, err
	}
	now := c.now().UTC()
	key := sha256Hex(token)

	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneExpiredLocked(now)
	if len(c.preAuth) >= maxPreAuthChallenges {
		c.evictOldestPreAuthLocked()
	}
	c.preAuth[key] = &preAuthChallenge{
		username:  username,
		clientIP:  clientIP,
		createdAt: now,
		expiresAt: now.Add(preAuthChallengeTTL),
	}
	return token, int(preAuthChallengeTTL.Seconds()), nil
}

func (c *challengeStore) inspectPreAuth(token, clientIP string) (string, bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return "", false
	}
	now := c.now().UTC()
	key := sha256Hex(token)

	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneExpiredLocked(now)
	entry, ok := c.preAuth[key]
	if !ok {
		return "", false
	}
	if !now.Before(entry.expiresAt) || entry.attempts >= preAuthChallengeMaxAttempts {
		delete(c.preAuth, key)
		return "", false
	}
	if subtle.ConstantTimeCompare([]byte(entry.clientIP), []byte(clientIP)) != 1 {
		return "", false
	}
	return entry.username, true
}

func (c *challengeStore) recordPreAuthFailure(token string) (attempts int, burned bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return 0, false
	}
	now := c.now().UTC()
	key := sha256Hex(token)

	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneExpiredLocked(now)
	entry, ok := c.preAuth[key]
	if !ok {
		return 0, false
	}
	entry.attempts++
	if entry.attempts >= preAuthChallengeMaxAttempts {
		delete(c.preAuth, key)
		return entry.attempts, true
	}
	return entry.attempts, false
}

func (c *challengeStore) consumePreAuth(token string) bool {
	token = strings.TrimSpace(token)
	if token == "" {
		return false
	}
	key := sha256Hex(token)

	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.preAuth[key]; !ok {
		return false
	}
	delete(c.preAuth, key)
	return true
}

func (c *challengeStore) createPendingSetup(sessionTokenHash, secret string) (string, error) {
	token, err := generateSessionToken()
	if err != nil {
		return "", err
	}
	now := c.now().UTC()
	key := sha256Hex(token)

	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneExpiredLocked(now)
	// Replace any existing pending setup for the same session.
	for k, existing := range c.pendingSetup {
		if subtle.ConstantTimeCompare([]byte(existing.sessionTokenHash), []byte(sessionTokenHash)) == 1 {
			delete(c.pendingSetup, k)
		}
	}
	if len(c.pendingSetup) >= maxPending2FASetups {
		c.evictOldestPendingSetupLocked()
	}
	c.pendingSetup[key] = &pending2FASetup{
		sessionTokenHash: sessionTokenHash,
		secret:           secret,
		createdAt:        now,
		expiresAt:        now.Add(pending2FASetupTTL),
	}
	return token, nil
}

func (c *challengeStore) peekPendingSetup(setupToken, sessionTokenHash string) (string, bool) {
	setupToken = strings.TrimSpace(setupToken)
	if setupToken == "" || sessionTokenHash == "" {
		return "", false
	}
	now := c.now().UTC()
	key := sha256Hex(setupToken)

	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneExpiredLocked(now)
	entry, ok := c.pendingSetup[key]
	if !ok {
		return "", false
	}
	if !now.Before(entry.expiresAt) {
		delete(c.pendingSetup, key)
		return "", false
	}
	if subtle.ConstantTimeCompare([]byte(entry.sessionTokenHash), []byte(sessionTokenHash)) != 1 {
		return "", false
	}
	return entry.secret, true
}

func (c *challengeStore) deletePendingSetup(setupToken string) {
	setupToken = strings.TrimSpace(setupToken)
	if setupToken == "" {
		return
	}
	key := sha256Hex(setupToken)
	c.mu.Lock()
	delete(c.pendingSetup, key)
	c.mu.Unlock()
}

func (c *challengeStore) pruneExpiredLocked(now time.Time) {
	for k, e := range c.preAuth {
		if !now.Before(e.expiresAt) {
			delete(c.preAuth, k)
		}
	}
	for k, e := range c.pendingSetup {
		if !now.Before(e.expiresAt) {
			delete(c.pendingSetup, k)
		}
	}
}

func (c *challengeStore) evictOldestPreAuthLocked() {
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, e := range c.preAuth {
		if first || e.createdAt.Before(oldestTime) {
			first = false
			oldestKey = k
			oldestTime = e.createdAt
		}
	}
	if !first {
		delete(c.preAuth, oldestKey)
	}
}

func (c *challengeStore) evictOldestPendingSetupLocked() {
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, e := range c.pendingSetup {
		if first || e.createdAt.Before(oldestTime) {
			first = false
			oldestKey = k
			oldestTime = e.createdAt
		}
	}
	if !first {
		delete(c.pendingSetup, oldestKey)
	}
}
