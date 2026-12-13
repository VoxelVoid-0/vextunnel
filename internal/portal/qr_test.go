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

func readQRFormatCopies(m *QRMatrix) (copy1, copy2 int) {
	bit := func(x, y int) int {
		if m.At(x, y) {
			return 1
		}
		return 0
	}

	// Copy 1 (top-left): bits 14..9 at (0..5,8), bit 8 at (7,8), bit 7 at (8,8),
	// bit 6 at (8,7), bits 5..0 at (8,5..0).
	for i := 0; i <= 5; i++ {
		copy1 |= bit(i, 8) << (14 - i)
	}
	copy1 |= bit(7, 8) << 8
	copy1 |= bit(8, 8) << 7
	copy1 |= bit(8, 7) << 6
	for i := 9; i < 15; i++ {
		copy1 |= bit(8, 14-i) << (14 - i)
	}

	// Copy 2 (bottom-left vertical bits 8..14 at (8, size-7..size-1) and
	// top-right horizontal bits 0..7 at (size-1..size-8, 8)).
	for i := 0; i < 8; i++ {
		copy2 |= bit(m.Size-1-i, 8) << i
	}
	for i := 0; i < 7; i++ {
		copy2 |= bit(8, m.Size-7+i) << (8 + i)
	}
	return copy1, copy2
}

func TestQRFormatInfoBothCopiesMatchBCH(t *testing.T) {
	t.Parallel()

	payloads := []struct {
		name string
		data string
	}{
		{"v1-short", "hello-qr"},
		{"v3-medium", "vless://550e8400-e29b-41d4-a716-446655440000@vpn.example.com:443"},
		{"v7-version-info", strings.Repeat("vextunnel-v2.2.0-", 8)},
		{"v10-vless-uri", "vless://550e8400-e29b-41d4-a716-446655440000@vpn.example.com:443?encryption=none&security=tls&sni=vpn.example.com&fp=chrome&alpn=http%2F1.1&type=ws&host=vpn.example.com&path=%2Fvless%3Fed%3D2048#VexTunnel%20%C2%B7%20VLESS-WS-TLS%20%3A443%20(alice)"},
		{"v15-near-max", strings.Repeat("Q", 490)},
	}

	for _, tc := range payloads {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m, err := EncodeQR([]byte(tc.data))
			if err != nil {
				t.Fatalf("EncodeQR(%s): %v", tc.name, err)
			}
			c1, c2 := readQRFormatCopies(m)
			if c1 != c2 {
				t.Fatalf("v%d format info mismatch: copy1=0x%04x (%015b) != copy2=0x%04x (%015b)", m.Version, c1, c1, c2, c2)
			}
			unmasked := c1 ^ 0x5412
			ecLevel := (unmasked >> 13) & 0x3
			mask := (unmasked >> 10) & 0x7
			if ecLevel != 0b01 {
				t.Fatalf("v%d unexpected EC level bits %02b, want 01 (Level L)", m.Version, ecLevel)
			}
			want := qrFormatInfoBits(mask)
			if c1 != want || c2 != want {
				t.Fatalf("v%d mask=%d format bits got (0x%04x, 0x%04x), want 0x%04x", m.Version, mask, c1, c2, want)
			}
		})
	}

	// Verify all 8 masks explicitly place MSB bit 14 at (8, size-1) and bit 8 at (8, size-7).
	const size = 29
	for mask := 0; mask < 8; mask++ {
		grid := make([]bool, size*size)
		placeFormatInfo(grid, mask, size)
		m := &QRMatrix{Version: 3, Size: size, modules: grid}
		want := qrFormatInfoBits(mask)
		c1, c2 := readQRFormatCopies(m)
		if c1 != want || c2 != want {
			t.Fatalf("mask=%d got copy1=0x%04x copy2=0x%04x, want 0x%04x", mask, c1, c2, want)
		}
		if gotMSB := m.At(8, size-1); gotMSB != (((want >> 14) & 1) == 1) {
			t.Fatalf("mask=%d (8, size-1) MSB mismatch: got %v", mask, gotMSB)
		}
		if gotBit8 := m.At(8, size-7); gotBit8 != (((want >> 8) & 1) == 1) {
			t.Fatalf("mask=%d (8, size-7) bit 8 mismatch: got %v", mask, gotBit8)
		}
	}
}
