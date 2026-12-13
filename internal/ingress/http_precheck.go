package ingress

import (
	"bufio"
	"errors"
	"strings"
)

type httpPrecheck struct {
	isHTTP         bool
	method         string
	target         string
	hasUpgrade     bool
	hasUpgradeWS   bool
	hasExpect100   bool
	isBrowserProbe bool
	cfConnectingIP string
	wsKey          string
	wsProtocol     string
}

func inspectInitialHTTPHeader(bc *BufferedConn, maxBytes int) (httpPrecheck, []byte, error) {
	var pre httpPrecheck
	if maxBytes <= 0 {
		maxBytes = DefaultMaxHeaderBytes
	}

	raw := make([]byte, 0, 512)
	firstLine := true

	for {
		lineBytes, err := bc.ReadSlice('\n')
		if len(lineBytes) > 0 {
			raw = append(raw, lineBytes...)
		}
		if errors.Is(err, bufio.ErrBufferFull) || len(raw) > maxBytes {
			return pre, raw, ErrHeaderTooLarge
		}
		if err != nil {
			return pre, raw, err
		}

		line := strings.TrimRight(string(lineBytes), "\r\n")
		if firstLine {
			firstLine = false
			method, target, ok := parsePrecheckRequestLine(line)
			if !ok {
				return pre, raw, nil
			}
			pre.isHTTP = true
			pre.method = method
			pre.target = target
			continue
		}

		if line == "" {
			return pre, raw, nil
		}

		key, val, ok := strings.Cut(line, ":")
		if !ok {
			pre.isHTTP = false
			return pre, raw, nil
		}
		applyPrecheckHeader(&pre, strings.TrimSpace(key), strings.TrimSpace(val))
	}
}

func parsePrecheckRequestLine(line string) (string, string, bool) {
	parts := strings.SplitN(line, " ", 3)
	if len(parts) != 3 {
		return "", "", false
	}
	method := strings.ToUpper(strings.TrimSpace(parts[0]))
	target := strings.TrimSpace(parts[1])
	proto := strings.ToUpper(strings.TrimSpace(parts[2]))
	if method == "" || target == "" || !strings.HasPrefix(proto, "HTTP/") {
		return "", "", false
	}
	return method, target, true
}

func applyPrecheckHeader(pre *httpPrecheck, key, val string) {
	lowerKey := strings.ToLower(key)
	switch {
	case lowerKey == "upgrade":
		if val != "" {
			pre.hasUpgrade = true
			for _, tok := range strings.Split(val, ",") {
				if strings.EqualFold(strings.TrimSpace(tok), "websocket") {
					pre.hasUpgradeWS = true
					break
				}
			}
		}
	case lowerKey == "expect":
		if strings.EqualFold(val, "100-continue") {
			pre.hasExpect100 = true
		}
	case lowerKey == "accept":
		if strings.Contains(strings.ToLower(val), "text/html") {
			pre.isBrowserProbe = true
		}
	case lowerKey == "cf-connecting-ip":
		pre.cfConnectingIP = val
	case lowerKey == "sec-websocket-key":
		pre.wsKey = val
	case lowerKey == "sec-websocket-protocol":
		pre.wsProtocol = val
	case strings.HasPrefix(lowerKey, "sec-fetch-"):
		pre.isBrowserProbe = true
	}
}
