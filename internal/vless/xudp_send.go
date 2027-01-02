package vless

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

const xudpTorrentWarnThrottle = 10 * time.Second

func (ms *muxStream) warnTorrentBlocked(target netip.AddrPort, reason string, nowNano int64) {
	if ms.lastTorrentWarnNano != 0 && nowNano >= ms.lastTorrentWarnNano && nowNano-ms.lastTorrentWarnNano < int64(xudpTorrentWarnThrottle) {
		return
	}
	ms.lastTorrentWarnNano = nowNano
	ms.srv.logger.Warn("blocked p2p/bittorrent udp datagram on vless xudp",
		"event", "torrent_blocked",
		"proto", "vless_xudp",
		"username", ms.username,
		"ip", ms.clientIP.String(),
		"inbound", ms.inboundID,
		"egress", ms.inboundEgress,
		"reason", reason,
		"target", target.String(),
	)
}

func (ms *muxStream) sendDatagram(sub *muxSubSession, dst netip.AddrPort, payload []byte, nowNano int64) error {
	if err := ms.srv.router.ValidateUDPPayload(payload); err != nil {
		if errors.Is(err, security.ErrBlockedTorrent) {
			ms.warnTorrentBlocked(dst, "payload", nowNano)
		}
		return nil
	}

	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			if err := ms.ensureSubEntry(sub, dst, nowNano); err != nil {
				if ms.ctx.Err() != nil {
					return ms.ctx.Err()
				}
				ms.closeSubSession(sub.sessionID)
				return ms.sendEnd(sub.sessionID, MuxOptError)
			}
			ms.touchSubRoute(sub, dst, nowNano)
		}
		_, err := sub.entry.conn.WriteToUDPAddrPort(payload, dst)
		if err == nil || isTransientUDPErr(err) {
			return nil
		}
		if ms.ctx.Err() != nil {
			return ms.ctx.Err()
		}
		if errors.Is(err, net.ErrClosed) && attempt == 0 {
			sub.entry = nil
			continue
		}
		return nil
	}
	return nil
}

func (ms *muxStream) resolveAndValidateTarget(target MuxTarget, nowNano int64) (netip.AddrPort, error) {
	if target.Port == 0 {
		return netip.AddrPort{}, ErrInvalidAddress
	}
	var ip netip.Addr
	switch target.AddrType {
	case AtypIPv4, AtypIPv6:
		ip = target.IP.Unmap()
	case AtypDomain:
		if lit, err := netip.ParseAddr(target.Host); err == nil {
			ip = lit.Unmap()
		} else if ip, err = ms.srv.dnsCache.LookupIPv4(ms.ctx, target.Host); err != nil {
			return netip.AddrPort{}, err
		}
	default:
		return netip.AddrPort{}, ErrInvalidAddress
	}
	if !ip.IsValid() || !ip.Is4() {
		return netip.AddrPort{}, fmt.Errorf("%w: non-ipv4 udp destination", security.ErrBlockedAddress)
	}
	if err := ms.srv.validateUDPTarget(ip, target.Port); err != nil {
		if errors.Is(err, security.ErrBlockedTorrent) {
			ms.warnTorrentBlocked(netip.AddrPortFrom(ip, target.Port), "port", nowNano)
		}
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(ip, target.Port), nil
}

func (ms *muxStream) evictOldestSubSession() {
	var victimID uint16
	var victimLast int64
	var victimSeq uint64
	found := false
	for sid, sub := range ms.subs {
		if !found || sub.lastActive < victimLast || (sub.lastActive == victimLast && sub.lastSeq < victimSeq) {
			found, victimID, victimLast, victimSeq = true, sid, sub.lastActive, sub.lastSeq
		}
	}
	if found {
		ms.closeSubSession(victimID)
	}
}

func (ms *muxStream) closeSubSession(sessionID uint16) {
	if sub, ok := ms.subs[sessionID]; ok {
		delete(ms.subs, sessionID)
		ms.detachSub(sub)
	}
}

func (ms *muxStream) rebindSubPoolIfChanged(sub *muxSubSession, target MuxTarget) {
	desired := ms.resolveTargetEgress(target)
	if desired == sub.egress && sub.pool != nil {
		return
	}
	ms.detachSub(sub)
	sub.entry = nil
	sub.egress = desired
	sub.pool = ms.getOrAcquirePool(desired)
}

func (ms *muxStream) cleanup() {
	for sid, sub := range ms.subs {
		delete(ms.subs, sid)
		ms.detachSub(sub)
	}
	for egress, pool := range ms.pools {
		delete(ms.pools, egress)
		ms.srv.xudpReg.releaseUserPool(ms.username, egress, pool)
	}
}

func (ms *muxStream) detachSub(sub *muxSubSession) {
	if sub.entry == nil {
		return
	}
	sub.entry.detach(ms, sub.sessionID)
	if !sub.hasGlobalID {
		sub.entry.close()
	}
}
