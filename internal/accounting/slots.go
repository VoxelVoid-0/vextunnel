package accounting

import (
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
)

// SessionProto identifies the tunnel protocol of an active session or stream.
type SessionProto string

const (
	// ProtoSSH represents an SSH tunnel connection.
	ProtoSSH SessionProto = "ssh"
	// ProtoVLESSTCP represents a VLESS stream over TLS/TCP.
	ProtoVLESSTCP SessionProto = "vless_tcp"
	// ProtoVLESSWS represents a VLESS stream over WebSocket.
	ProtoVLESSWS SessionProto = "vless_ws"
)

// IsVLESS reports whether p is a VLESS transport stream.
func (p SessionProto) IsVLESS() bool {
	return p == ProtoVLESSTCP || p == ProtoVLESSWS
}

func (m *Manager) shouldFlushOnIdleDisconnectLocked(username string) bool {
	nowUnix := m.now().Unix()
	uState := m.users[username]
	if uState == nil {
		return true
	}
	if uState.lastDisconnectFlushUnix == 0 || nowUnix-uState.lastDisconnectFlushUnix >= disconnectFlushCooldownSec {
		uState.lastDisconnectFlushUnix = nowUnix
		return true
	}
	return false
}

func updatePersistedMonotonic(dst *atomic.Int64, candidate int64) {
	for {
		cur := dst.Load()
		if candidate <= cur {
			return
		}
		if dst.CompareAndSwap(cur, candidate) {
			return
		}
	}
}

func parseClientIP(raw string) netip.Addr {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return netip.Addr{}
	}
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		return addr.Unmap()
	}
	if host, _, err := net.SplitHostPort(trimmed); err == nil {
		if addr, err := netip.ParseAddr(host); err == nil {
			return addr.Unmap()
		}
	}
	return netip.Addr{}
}

// admitDeviceSlot evaluates logical device slot limits and per-user VLESS stream
// limits on a copy of active, returning the remaining active list and any evicted
// sessions without mutating the caller's slice on failure.
func admitDeviceSlot(
	active []*Session,
	addr netip.Addr,
	proto SessionProto,
	maxDev int,
	maxStreams int,
	policy MultiLoginPolicy,
) (remaining []*Session, evicted []*Session, err error) {
	work := append([]*Session(nil), active...)

	addsSlot := wouldAddDeviceSlot(work, addr, proto)
	if policy == PolicyUniqueIP && addr.IsValid() && hasSameIP(work, addr) {
		addsSlot = false
	}
	if addsSlot && countDeviceSlotsWithPolicy(work, policy) >= maxDev {
		switch policy {
		case PolicyKickOldest:
			for countDeviceSlotsWithPolicy(work, policy) >= maxDev && len(work) > 0 {
				var stepEvicted []*Session
				work, stepEvicted = evictOldestDeviceSlot(work)
				evicted = append(evicted, stepEvicted...)
			}
		default:
			return nil, nil, ErrMaxDevicesReached
		}
	}

	if proto.IsVLESS() && countVLESSStreams(work) >= maxStreams {
		return nil, nil, ErrMaxStreamsReached
	}
	return work, evicted, nil
}

// countDeviceSlots computes logical device slots across active sessions:
//   - Each ProtoSSH session counts as 1 logical device slot.
//   - All VLESS streams sharing a ClientIP share 1 logical device slot (and share
//     the slot of an active ProtoSSH session from that same ClientIP).
func countDeviceSlots(list []*Session) int {
	return countDeviceSlotsWithPolicy(list, PolicyKickOldest)
}

func countDeviceSlotsWithPolicy(list []*Session, policy MultiLoginPolicy) int {
	if len(list) == 0 {
		return 0
	}
	type ipCounts struct {
		ssh   int
		vless int
	}
	var invalidIPSSH int
	var hasInvalidIPVLESS bool
	byIP := make(map[netip.Addr]ipCounts, len(list))

	for _, s := range list {
		if !s.ClientIP.IsValid() {
			if s.Proto.IsVLESS() {
				hasInvalidIPVLESS = true
			} else {
				invalidIPSSH++
			}
			continue
		}
		c := byIP[s.ClientIP]
		if s.Proto.IsVLESS() {
			c.vless++
		} else {
			c.ssh++
		}
		byIP[s.ClientIP] = c
	}

	slots := invalidIPSSH
	if hasInvalidIPVLESS && invalidIPSSH == 0 {
		slots++
	}
	for _, c := range byIP {
		if policy == PolicyUniqueIP {
			if c.ssh > 0 || c.vless > 0 {
				slots++
			}
			continue
		}
		if c.ssh > 0 {
			slots += c.ssh
		} else if c.vless > 0 {
			slots++
		}
	}
	return slots
}

func wouldAddDeviceSlot(list []*Session, addr netip.Addr, proto SessionProto) bool {
	var sshForIP, vlessForIP int
	for _, s := range list {
		if s.ClientIP == addr {
			if s.Proto.IsVLESS() {
				vlessForIP++
			} else {
				sshForIP++
			}
		}
	}
	if proto.IsVLESS() {
		// VLESS shares an existing SSH or VLESS slot for the same ClientIP.
		return sshForIP == 0 && vlessForIP == 0
	}
	// ProtoSSH shares a VLESS-only slot on the same valid ClientIP (combo SSH+VLESS),
	// otherwise each SSH session consumes 1 slot.
	if addr.IsValid() && sshForIP == 0 && vlessForIP > 0 {
		return false
	}
	return true
}

func evictOldestDeviceSlot(list []*Session) (remaining []*Session, evicted []*Session) {
	if len(list) == 0 {
		return nil, nil
	}
	oldest := list[0]
	targetIP := oldest.ClientIP

	var sshForIP int
	for _, s := range list {
		if s.ClientIP == targetIP && !s.Proto.IsVLESS() {
			sshForIP++
		}
	}

	// When targetIP has multiple SSH sessions, evicting the oldest SSH session on
	// targetIP reduces its logical device count by 1 while keeping newer sessions.
	if (!oldest.Proto.IsVLESS() && (!targetIP.IsValid() || sshForIP > 1)) ||
		(oldest.Proto.IsVLESS() && sshForIP > 1) {
		removedOne := false
		for _, s := range list {
			if !removedOne && s.ClientIP == targetIP && !s.Proto.IsVLESS() {
				evicted = append(evicted, s)
				removedOne = true
				continue
			}
			remaining = append(remaining, s)
		}
		return remaining, evicted
	}

	// Otherwise targetIP occupies exactly 1 logical device slot (either VLESS-only
	// or 1 SSH + N VLESS sharing that IP): evict all sessions belonging to targetIP.
	for _, s := range list {
		if s.ClientIP == targetIP {
			evicted = append(evicted, s)
		} else {
			remaining = append(remaining, s)
		}
	}
	return remaining, evicted
}

func countVLESSStreams(list []*Session) int {
	n := 0
	for _, s := range list {
		if s.Proto.IsVLESS() {
			n++
		}
	}
	return n
}

func hasSameIP(list []*Session, ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	for _, s := range list {
		if s.ClientIP == ip {
			return true
		}
	}
	return false
}

func formatClientIP(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	return ip.Unmap().String()
}

func formatEvictedIPs(evicted []*Session) string {
	var first netip.Addr
	var extra []string
	for _, s := range evicted {
		if s == nil || !s.ClientIP.IsValid() {
			continue
		}
		ip := s.ClientIP.Unmap()
		if !first.IsValid() {
			first = ip
			continue
		}
		if ip == first {
			continue
		}
		sStr := ip.String()
		dup := false
		for _, existing := range extra {
			if existing == sStr {
				dup = true
				break
			}
		}
		if !dup {
			extra = append(extra, sStr)
		}
	}
	if !first.IsValid() {
		return ""
	}
	if len(extra) == 0 {
		return first.String()
	}
	return first.String() + "," + strings.Join(extra, ",")
}
