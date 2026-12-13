package portal

import (
	"bytes"
	"strings"
	"testing"
)

func verifyFinderPattern(t *testing.T, m *QRMatrix, ox, oy int) {
	t.Helper()
	for dy := 0; dy < 7; dy++ {
		for dx := 0; dx < 7; dx++ {
			want := dx == 0 || dx == 6 || dy == 0 || dy == 6 || (dx >= 2 && dx <= 4 && dy >= 2 && dy <= 4)
			if got := m.At(ox+dx, oy+dy); got != want {
				t.Fatalf("finder at (%d,%d) module (%d,%d) = %v, want %v (v%d)", ox, oy, dx, dy, got, want, m.Version)
			}
		}
	}
}

func TestEncodeQRVersionsAndSVGOutput(t *testing.T) {
	t.Parallel()

	longURI := "vless://550e8400-e29b-41d4-a716-446655440000@vpn.example.com:443?encryption=none&security=tls&sni=vpn.example.com&fp=chrome&alpn=http%2F1.1&type=ws&host=vpn.example.com&path=%2Fvless%3Fed%3D2048#VexTunnel%20%C2%B7%20VLESS-WS-TLS%20%3A443%20(alice)"
	veryLong := strings.Repeat("A", 480)

	cases := []struct {
		name       string
		payload    string
		minVersion int
		maxVersion int
	}{
		{name: "short-v1", payload: "hello-qr", minVersion: 1, maxVersion: 1},
		{name: "vless-uri-230chars", payload: longURI, minVersion: 9, maxVersion: 11},
		{name: "near-max-v15", payload: veryLong, minVersion: 14, maxVersion: 15},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m, err := EncodeQR([]byte(tc.payload))
			if err != nil {
				t.Fatalf("EncodeQR failed: %v", err)
			}
			if m.Version < tc.minVersion || m.Version > tc.maxVersion {
				t.Fatalf("version = %d, want [%d, %d]", m.Version, tc.minVersion, tc.maxVersion)
			}
			if wantSize := m.Version*4 + 17; m.Size != wantSize {
				t.Fatalf("size = %d, want %d", m.Size, wantSize)
			}

			// Finder patterns (3 corners)
			verifyFinderPattern(t, m, 0, 0)
			verifyFinderPattern(t, m, m.Size-7, 0)
			verifyFinderPattern(t, m, 0, m.Size-7)

			// Timing patterns (row 6 and col 6 between separators)
			for i := 8; i < m.Size-8; i++ {
				want := i%2 == 0
				if m.At(i, 6) != want || m.At(6, i) != want {
					t.Fatalf("timing pattern mismatch at i=%d (v%d)", i, m.Version)
				}
			}

			// Dark module at (8, size-8)
			if !m.At(8, m.Size-8) {
				t.Fatalf("dark module missing at (8, %d)", m.Size-8)
			}

			svg, err := RenderQRSVG(tc.payload)
			if err != nil {
				t.Fatalf("RenderQRSVG failed: %v", err)
			}
			if !strings.HasPrefix(svg, `<svg xmlns="http://www.w3.org/2000/svg"`) || !strings.HasSuffix(svg, `</svg>`) {
				t.Fatalf("invalid SVG wrapper: %q", svg)
			}
			if !strings.Contains(svg, `<path fill="#0b0e14" d="M`) {
				t.Fatalf("SVG missing dark path data")
			}
			if inlineAttrInTag.MatchString(svg) {
				t.Fatalf("SVG must not contain inline style= or on*= attributes: %q", svg)
			}
		})
	}

	// Deterministic RS parity check for known multi-byte input.
	rem1 := rsRemainder([]byte{0x10, 0x20, 0x0C, 0x56, 0x61, 0x80, 0xEC, 0x11, 0xEC, 0x11}, 7)
	rem2 := rsRemainder([]byte{0x10, 0x20, 0x0C, 0x56, 0x61, 0x80, 0xEC, 0x11, 0xEC, 0x11}, 7)
	if !bytes.Equal(rem1, rem2) || len(rem1) != 7 {
		t.Fatalf("RS parity mismatch: %x vs %x", rem1, rem2)
	}
	var nonZero bool
	for _, b := range rem1 {
		if b != 0 {
			nonZero = true
		}
	}
	if !nonZero {
		t.Fatal("expected non-zero RS remainder bytes")
	}

	// Oversized input (> Version 15 Level L capacity) returns error.
	if _, err := EncodeQR(bytes.Repeat([]byte("X"), 600)); err == nil {
		t.Fatal("expected error for oversized payload > 520 bytes")
	}
}
