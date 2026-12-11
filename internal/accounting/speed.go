package accounting

import "sync"

// UserLiveMetrics holds a point-in-time live telemetry snapshot for a single user.
type UserLiveMetrics struct {
	Username       string `json:"username"`
	LiveUpBPS      int64  `json:"live_up_bps"`
	LiveDownBPS    int64  `json:"live_down_bps"`
	PendingUp      int64  `json:"pending_up_bytes"`
	PendingDown    int64  `json:"pending_down_bytes"`
	ActiveSessions int    `json:"active_sessions"`
	ActiveDevices  int    `json:"active_devices"`
	ActiveVLESS    int    `json:"active_vless_streams"`
	ActiveUDP      int    `json:"active_udp_streams"`
	LastTouchUnix  int64  `json:"last_touch_unix"`
}

// sampleSpeeds advances the 3-sample rolling 1-second speed window for all tracked
// users and updates per-user and global LiveUpBPS/LiveDownBPS gauges.
func (m *Manager) sampleSpeeds() {
	if m == nil {
		return
	}
	var totalUpDelta, totalDownDelta int64

	m.mu.Lock()
	for _, uState := range m.users {
		upDelta := uState.WindowUpBytes.Swap(0)
		downDelta := uState.WindowDownBytes.Swap(0)
		totalUpDelta = saturatingAdd(totalUpDelta, upDelta)
		totalDownDelta = saturatingAdd(totalDownDelta, downDelta)

		idx := uState.sampleIdx
		uState.upSamples[idx] = upDelta
		uState.downSamples[idx] = downDelta
		uState.sampleIdx = (idx + 1) % speedWindowSamples

		var upSum, downSum int64
		for i := 0; i < speedWindowSamples; i++ {
			upSum = saturatingAdd(upSum, uState.upSamples[i])
			downSum = saturatingAdd(downSum, uState.downSamples[i])
		}
		uState.LiveUpBPS.Store(upSum / speedWindowSamples)
		uState.LiveDownBPS.Store(downSum / speedWindowSamples)
	}

	gIdx := m.globalSampleIdx
	m.globalUpSamples[gIdx] = totalUpDelta
	m.globalDownSamples[gIdx] = totalDownDelta
	m.globalSampleIdx = (gIdx + 1) % speedWindowSamples

	var gUpSum, gDownSum int64
	for i := 0; i < speedWindowSamples; i++ {
		gUpSum = saturatingAdd(gUpSum, m.globalUpSamples[i])
		gDownSum = saturatingAdd(gDownSum, m.globalDownSamples[i])
	}
	m.globalUpBPS.Store(gUpSum / speedWindowSamples)
	m.globalDownBPS.Store(gDownSum / speedWindowSamples)
	m.mu.Unlock()
}

// GlobalUpBPS returns the current rolling 3-second global upload speed in bytes/sec.
func (m *Manager) GlobalUpBPS() int64 {
	if m == nil {
		return 0
	}
	return m.globalUpBPS.Load()
}

// GlobalDownBPS returns the current rolling 3-second global download speed in bytes/sec.
func (m *Manager) GlobalDownBPS() int64 {
	if m == nil {
		return 0
	}
	return m.globalDownBPS.Load()
}

// ActiveTCPConns returns the current number of active tracked TCP/WebSocket sessions.
func (m *Manager) ActiveTCPConns() int64 {
	if m == nil {
		return 0
	}
	return m.activeTCPConns.Load()
}

// ActiveUDPStreams returns the current number of active UDP relay streams across all users.
func (m *Manager) ActiveUDPStreams() int64 {
	if m == nil {
		return 0
	}
	return m.activeUDPStreams.Load()
}

// AcquireUDPStream atomically reserves a UDP stream slot for sess's user up to
// maxPerUser (defaulting to Manager's maxStreamsPerUser when <= 0).
func (m *Manager) AcquireUDPStream(sess *Session, maxPerUser int) (release func(), ok bool) {
	if m == nil || sess == nil || sess.user == nil || sess.closed.Load() {
		return nil, false
	}
	if maxPerUser <= 0 {
		maxPerUser = m.maxStreamsPerUser
	}
	limit := int32(maxPerUser)

	for {
		cur := sess.user.ActiveUDP.Load()
		if cur >= limit {
			return nil, false
		}
		if sess.user.ActiveUDP.CompareAndSwap(cur, cur+1) {
			break
		}
	}
	m.activeUDPStreams.Add(1)

	var once sync.Once
	release = func() {
		once.Do(func() {
			sess.user.ActiveUDP.Add(-1)
			m.activeUDPStreams.Add(-1)
		})
	}
	return release, true
}

// UserLiveMetrics returns a point-in-time live telemetry snapshot for username.
func (m *Manager) UserLiveMetrics(username string) UserLiveMetrics {
	out := UserLiveMetrics{Username: username}
	if m == nil || username == "" {
		return out
	}

	m.mu.Lock()
	uState := m.users[username]
	list := m.sessions[username]
	if len(list) > 0 {
		out.ActiveSessions = len(list)
		out.ActiveDevices = countDeviceSlots(list)
		out.ActiveVLESS = countVLESSStreams(list)
	}
	m.mu.Unlock()

	if uState != nil {
		out.LiveUpBPS = uState.LiveUpBPS.Load()
		out.LiveDownBPS = uState.LiveDownBPS.Load()
		out.PendingUp = uState.PendingUp.Load()
		out.PendingDown = uState.PendingDown.Load()
		out.ActiveUDP = int(uState.ActiveUDP.Load())
		out.LastTouchUnix = uState.LastTouchUnix.Load()
	}
	return out
}

// AllUserLiveMetrics returns a map of live telemetry snapshots for every tracked user.
func (m *Manager) AllUserLiveMetrics() map[string]UserLiveMetrics {
	out := make(map[string]UserLiveMetrics)
	if m == nil {
		return out
	}

	m.mu.Lock()
	for username, uState := range m.users {
		list := m.sessions[username]
		out[username] = UserLiveMetrics{
			Username:       username,
			LiveUpBPS:      uState.LiveUpBPS.Load(),
			LiveDownBPS:    uState.LiveDownBPS.Load(),
			PendingUp:      uState.PendingUp.Load(),
			PendingDown:    uState.PendingDown.Load(),
			ActiveSessions: len(list),
			ActiveDevices:  countDeviceSlots(list),
			ActiveVLESS:    countVLESSStreams(list),
			ActiveUDP:      int(uState.ActiveUDP.Load()),
			LastTouchUnix:  uState.LastTouchUnix.Load(),
		}
	}
	m.mu.Unlock()
	return out
}
