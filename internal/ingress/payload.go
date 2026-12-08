package ingress

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	// DefaultPreAuthTimeout is the initial deadline applied on Accept before SSH handoff.
	DefaultPreAuthTimeout = 10 * time.Second
	// DefaultMaxHeaderBytes caps cumulative HTTP header bytes read during pre-auth.
	DefaultMaxHeaderBytes = 8192
	// DefaultMaxHeaderBlocks caps split payload blocks (e.g., 100-continue + GET-).
	DefaultMaxHeaderBlocks = 4

	wsAcceptGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

var (
	// ErrHeaderTooLarge is returned when pre-auth HTTP headers exceed the cap.
	ErrHeaderTooLarge = errors.New("ingress: HTTP header exceeds max size")
	// ErrInvalidHTTP is returned when the pre-auth HTTP payload is malformed.
	ErrInvalidHTTP = errors.New("ingress: malformed HTTP payload")
	// ErrNonWSPayloadRejected is returned when a non-WebSocket payload is disallowed.
	ErrNonWSPayloadRejected = errors.New("ingress: non-WebSocket payload rejected")
)

// PayloadOptions configures the raw HTTP payload parser.
type PayloadOptions struct {
	AllowNonWSPayloads bool
	Send100Continue    bool
	MaxHeaderBytes     int
	MaxHeaderBlocks    int
}

// PayloadResult summarizes relevant metadata extracted from the HTTP payload(s).
type PayloadResult struct {
	CFConnectingIP string
	HasWSKey       bool
	HasCFRay       bool
	Upgraded       bool
	Method         string
}

type parsedHeaderBlock struct {
	method         string
	upgradeWS      bool
	expect100      bool
	wsKey          string
	cfConnectingIP string
	hasCFRay       bool
}

// HandleHTTPPayload parses one or more raw HTTP header blocks (including Android
// VPN quirks like Expect: 100-continue and GET-) without consuming pipelined
// SSH-2 bytes that follow the final \r\n\r\n terminator.
func HandleHTTPPayload(conn *BufferedConn, opts PayloadOptions) (PayloadResult, error) {
	maxBytes := opts.MaxHeaderBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxHeaderBytes
	}
	maxBlocks := opts.MaxHeaderBlocks
	if maxBlocks <= 0 {
		maxBlocks = DefaultMaxHeaderBlocks
	}

	var res PayloadResult
	totalRead := 0

	for block := 1; block <= maxBlocks; block++ {
		blk, n, err := readHeaderBlock(conn, maxBytes-totalRead)
		totalRead += n
		if err != nil {
			return res, err
		}

		res.Method = blk.method
		if blk.cfConnectingIP != "" {
			res.CFConnectingIP = blk.cfConnectingIP
		}
		if blk.wsKey != "" {
			res.HasWSKey = true
		}
		if blk.hasCFRay {
			res.HasCFRay = true
		}

		if blk.upgradeWS {
			if err := writeUpgradeResponse(conn, blk.wsKey); err != nil {
				return res, err
			}
			res.Upgraded = true
			return res, nil
		}

		if blk.expect100 && block < maxBlocks {
			if opts.Send100Continue {
				if _, err := io.WriteString(conn, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
					return res, fmt.Errorf("write 100-continue: %w", err)
				}
			}
			continue
		}

		if opts.AllowNonWSPayloads && isAllowedNonWSMethod(blk.method) {
			resp := "HTTP/1.1 101 Switching Protocols\r\n\r\n"
			if blk.method == "CONNECT" {
				resp = "HTTP/1.1 200 Connection Established\r\n\r\n"
			}
			if _, err := io.WriteString(conn, resp); err != nil {
				return res, fmt.Errorf("write non-ws response: %w", err)
			}
			return res, nil
		}

		_, _ = io.WriteString(conn, "HTTP/1.1 426 Upgrade Required\r\nConnection: close\r\n\r\n")
		return res, ErrNonWSPayloadRejected
	}

	return res, ErrInvalidHTTP
}

func readHeaderBlock(conn *BufferedConn, remaining int) (parsedHeaderBlock, int, error) {
	var blk parsedHeaderBlock
	readBytes := 0
	firstLine := true

	for {
		lineBytes, err := conn.ReadSlice('\n')
		readBytes += len(lineBytes)
		if errors.Is(err, bufio.ErrBufferFull) || readBytes > remaining {
			return blk, readBytes, ErrHeaderTooLarge
		}
		if err != nil {
			return blk, readBytes, err
		}

		line := strings.TrimRight(string(lineBytes), "\r\n")
		if firstLine {
			firstLine = false
			method, ok := parseRequestLineMethod(line)
			if !ok {
				return blk, readBytes, ErrInvalidHTTP
			}
			blk.method = method
			continue
		}

		if line == "" {
			return blk, readBytes, nil
		}

		key, val, ok := strings.Cut(line, ":")
		if !ok {
			return blk, readBytes, ErrInvalidHTTP
		}
		applyHeader(&blk, strings.TrimSpace(key), strings.TrimSpace(val))
	}
}

func parseRequestLineMethod(line string) (string, bool) {
	parts := strings.SplitN(line, " ", 3)
	if len(parts) != 3 {
		return "", false
	}
	method := strings.ToUpper(strings.TrimSpace(parts[0]))
	target := strings.TrimSpace(parts[1])
	proto := strings.ToUpper(strings.TrimSpace(parts[2]))
	if method == "" || target == "" || !strings.HasPrefix(proto, "HTTP/") {
		return "", false
	}
	return method, true
}

func applyHeader(blk *parsedHeaderBlock, key, val string) {
	switch strings.ToLower(key) {
	case "upgrade":
		for _, tok := range strings.Split(val, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "websocket") {
				blk.upgradeWS = true
				break
			}
		}
	case "sec-websocket-key":
		blk.wsKey = val
	case "expect":
		if strings.EqualFold(val, "100-continue") {
			blk.expect100 = true
		}
	case "cf-connecting-ip":
		blk.cfConnectingIP = val
	case "cf-ray":
		if val != "" {
			blk.hasCFRay = true
		}
	}
}

func writeUpgradeResponse(w io.Writer, wsKey string) error {
	if wsKey == "" {
		_, err := io.WriteString(w, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		return err
	}
	accept := computeWebSocketAccept(wsKey)
	_, err := fmt.Fprintf(
		w,
		"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
		accept,
	)
	return err
}

func computeWebSocketAccept(key string) string {
	sum := sha1.Sum([]byte(key + wsAcceptGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func isAllowedNonWSMethod(method string) bool {
	return method == "GET" || method == "GET-" || method == "CONNECT"
}
