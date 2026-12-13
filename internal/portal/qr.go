package portal

import (
	"fmt"
	"strconv"
	"strings"
)

// QRMatrix holds a rendered ISO/IEC 18004 QR code module grid (true = dark).
type QRMatrix struct {
	Version int
	Size    int
	modules []bool
}

// At reports whether module (x, y) is dark.
func (m *QRMatrix) At(x, y int) bool {
	if m == nil || x < 0 || y < 0 || x >= m.Size || y >= m.Size {
		return false
	}
	return m.modules[y*m.Size+x]
}

// RenderQRSVG encodes text as a Byte-mode QR code (Level L, V1..V15) and returns an inline SVG.
func RenderQRSVG(text string) (string, error) {
	m, err := EncodeQR([]byte(text))
	if err != nil {
		return "", err
	}
	const quiet = 4
	total := m.Size + quiet*2
	var path strings.Builder
	path.Grow(m.Size * m.Size * 2)

	for y := 0; y < m.Size; y++ {
		x := 0
		for x < m.Size {
			if !m.At(x, y) {
				x++
				continue
			}
			run := 1
			for x+run < m.Size && m.At(x+run, y) {
				run++
			}
			path.WriteByte('M')
			path.WriteString(strconv.Itoa(x + quiet))
			path.WriteByte(' ')
			path.WriteString(strconv.Itoa(y + quiet))
			path.WriteByte('h')
			path.WriteString(strconv.Itoa(run))
			path.WriteString("v1h-")
			path.WriteString(strconv.Itoa(run))
			path.WriteByte('z')
			x += run
		}
	}

	dim := strconv.Itoa(total)
	return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ` + dim + ` ` + dim +
		`" class="qr-svg" role="img" aria-label="VLESS QR Code" shape-rendering="crispEdges">` +
		`<rect width="` + dim + `" height="` + dim + `" fill="#ffffff"/>` +
		`<path fill="#0b0e14" d="` + path.String() + `"/></svg>`, nil
}

// EncodeQR encodes raw bytes into an ISO/IEC 18004 Byte-mode QR matrix (Level L, V1..15).
func EncodeQR(data []byte) (*QRMatrix, error) {
	spec, err := selectQRVersion(len(data))
	if err != nil {
		return nil, err
	}
	dataCW := encodeByteDataCodewords(data, spec)
	finalBits := interleaveCodewords(dataCW, spec)

	size := spec.version*4 + 17
	grid := make([]bool, size*size)
	fnMask := make([]bool, size*size)

	placeFunctionPatterns(grid, fnMask, spec, size)
	placeDataBits(grid, fnMask, finalBits, size)

	bestPenalty := -1
	var bestGrid []bool

	for mask := 0; mask < 8; mask++ {
		cand := make([]bool, len(grid))
		copy(cand, grid)
		applyMask(cand, fnMask, mask, size)
		placeFormatInfo(cand, mask, size)
		p := scoreQRPenalty(cand, size)
		if bestPenalty < 0 || p < bestPenalty {
			bestPenalty = p
			bestGrid = cand
		}
	}
	return &QRMatrix{Version: spec.version, Size: size, modules: bestGrid}, nil
}

func selectQRVersion(byteLen int) (qrVersionSpec, error) {
	for _, spec := range qrLevelLSpecs {
		countBits := 8
		if spec.version >= 10 {
			countBits = 16
		}
		capBytes := (spec.totalDataCodewords()*8 - 4 - countBits) / 8
		if byteLen <= capBytes {
			return spec, nil
		}
	}
	return qrVersionSpec{}, fmt.Errorf("portal: qr payload length %d exceeds max version 15 capacity", byteLen)
}

func encodeByteDataCodewords(data []byte, spec qrVersionSpec) []byte {
	totalCW := spec.totalDataCodewords()
	totalBits := totalCW * 8
	bits := make([]byte, 0, totalBits)
	appendBits := func(val, count int) {
		for i := count - 1; i >= 0; i-- {
			bits = append(bits, byte((val>>i)&1))
		}
	}
	appendBits(0b0100, 4) // Byte mode
	countBits := 8
	if spec.version >= 10 {
		countBits = 16
	}
	appendBits(len(data), countBits)
	for _, b := range data {
		appendBits(int(b), 8)
	}
	term := totalBits - len(bits)
	if term > 4 {
		term = 4
	}
	for i := 0; i < term; i++ {
		bits = append(bits, 0)
	}
	for len(bits)%8 != 0 {
		bits = append(bits, 0)
	}
	out := make([]byte, 0, totalCW)
	for i := 0; i < len(bits); i += 8 {
		var b byte
		for j := 0; j < 8; j++ {
			b = (b << 1) | bits[i+j]
		}
		out = append(out, b)
	}
	pads := [2]byte{0xEC, 0x11}
	for i := 0; len(out) < totalCW; i++ {
		out = append(out, pads[i%2])
	}
	return out
}

func interleaveCodewords(dataCW []byte, spec qrVersionSpec) []byte {
	totalBlocks := spec.g1Blocks + spec.g2Blocks
	dataBlocks := make([][]byte, totalBlocks)
	ecBlocks := make([][]byte, totalBlocks)
	offset := 0
	maxDataLen := 0
	for b := 0; b < totalBlocks; b++ {
		n := spec.g1DataCW
		if b >= spec.g1Blocks {
			n = spec.g2DataCW
		}
		if n > maxDataLen {
			maxDataLen = n
		}
		block := dataCW[offset : offset+n]
		dataBlocks[b] = block
		ecBlocks[b] = rsRemainder(block, spec.ecPerBlock)
		offset += n
	}

	outCW := make([]byte, 0, len(dataCW)+totalBlocks*spec.ecPerBlock)
	for col := 0; col < maxDataLen; col++ {
		for b := 0; b < totalBlocks; b++ {
			if col < len(dataBlocks[b]) {
				outCW = append(outCW, dataBlocks[b][col])
			}
		}
	}
	for col := 0; col < spec.ecPerBlock; col++ {
		for b := 0; b < totalBlocks; b++ {
			outCW = append(outCW, ecBlocks[b][col])
		}
	}
	bits := make([]byte, 0, len(outCW)*8+7)
	for _, b := range outCW {
		for i := 7; i >= 0; i-- {
			bits = append(bits, (b>>i)&1)
		}
	}
	return bits
}

func setFunc(grid, fnMask []bool, size, x, y int, dark bool) {
	if x < 0 || y < 0 || x >= size || y >= size {
		return
	}
	idx := y*size + x
	grid[idx] = dark
	fnMask[idx] = true
}

func placeFunctionPatterns(grid, fnMask []bool, spec qrVersionSpec, size int) {
	placeFinder := func(ox, oy int) {
		for dy := -1; dy <= 7; dy++ {
			for dx := -1; dx <= 7; dx++ {
				x, y := ox+dx, oy+dy
				if x < 0 || y < 0 || x >= size || y >= size {
					continue
				}
				dark := false
				if dx >= 0 && dx <= 6 && dy >= 0 && dy <= 6 {
					if dx == 0 || dx == 6 || dy == 0 || dy == 6 || (dx >= 2 && dx <= 4 && dy >= 2 && dy <= 4) {
						dark = true
					}
				}
				setFunc(grid, fnMask, size, x, y, dark)
			}
		}
	}
	placeFinder(0, 0)
	placeFinder(size-7, 0)
	placeFinder(0, size-7)

	for i := 8; i < size-8; i++ {
		dark := i%2 == 0
		setFunc(grid, fnMask, size, i, 6, dark)
		setFunc(grid, fnMask, size, 6, i, dark)
	}

	for _, cy := range spec.align {
		for _, cx := range spec.align {
			if (cx <= 8 && cy <= 8) || (cx >= size-9 && cy <= 8) || (cx <= 8 && cy >= size-9) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					dark := dx == -2 || dx == 2 || dy == -2 || dy == 2 || (dx == 0 && dy == 0)
					setFunc(grid, fnMask, size, cx+dx, cy+dy, dark)
				}
			}
		}
	}

	setFunc(grid, fnMask, size, 8, size-8, true) // dark module
	reserveFormatArea(fnMask, size)
	if spec.version >= 7 {
		placeVersionInfo(grid, fnMask, spec.version, size)
	}
}

func reserveFormatArea(fnMask []bool, size int) {
	for i := 0; i <= 8; i++ {
		if i != 6 {
			fnMask[8*size+i] = true
			fnMask[i*size+8] = true
		}
	}
	for i := 0; i < 8; i++ {
		fnMask[8*size+(size-1-i)] = true
		fnMask[(size-1-i)*size+8] = true
	}
}

func placeVersionInfo(grid, fnMask []bool, version, size int) {
	rem := version
	for i := 0; i < 12; i++ {
		rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
	}
	bits := (version << 12) | rem
	for i := 0; i < 18; i++ {
		dark := ((bits >> i) & 1) == 1
		a := size - 11 + i%3
		b := i / 3
		setFunc(grid, fnMask, size, a, b, dark)
		setFunc(grid, fnMask, size, b, a, dark)
	}
}

func placeDataBits(grid, fnMask []bool, bits []byte, size int) {
	bitIdx := 0
	upward := true
	for right := size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for step := 0; step < size; step++ {
			y := step
			if upward {
				y = size - 1 - step
			}
			for dx := 0; dx < 2; dx++ {
				x := right - dx
				idx := y*size + x
				if fnMask[idx] {
					continue
				}
				if bitIdx < len(bits) {
					grid[idx] = bits[bitIdx] == 1
					bitIdx++
				}
			}
		}
		upward = !upward
	}
}

func applyMask(grid, fnMask []bool, mask, size int) {
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			idx := y*size + x
			if fnMask[idx] {
				continue
			}
			var invert bool
			switch mask {
			case 0:
				invert = (x+y)%2 == 0
			case 1:
				invert = y%2 == 0
			case 2:
				invert = x%3 == 0
			case 3:
				invert = (x+y)%3 == 0
			case 4:
				invert = (y/2+x/3)%2 == 0
			case 5:
				invert = (x*y)%2+(x*y)%3 == 0
			case 6:
				invert = ((x*y)%2+(x*y)%3)%2 == 0
			case 7:
				invert = ((x+y)%2+(x*y)%3)%2 == 0
			}
			if invert {
				grid[idx] = !grid[idx]
			}
		}
	}
}

func placeFormatInfo(grid []bool, mask, size int) {
	data := (0b01 << 3) | mask // ECC Level L = 01
	rem := data
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	bits := ((data << 10) | rem) ^ 0x5412

	for i := 0; i <= 5; i++ {
		grid[8*size+i] = ((bits >> (14 - i)) & 1) == 1
	}
	grid[8*size+7] = ((bits >> 8) & 1) == 1
	grid[8*size+8] = ((bits >> 7) & 1) == 1
	grid[7*size+8] = ((bits >> 6) & 1) == 1
	for i := 9; i < 15; i++ {
		grid[(14-i)*size+8] = ((bits >> (14 - i)) & 1) == 1
	}

	for i := 0; i < 8; i++ {
		grid[8*size+(size-1-i)] = ((bits >> i) & 1) == 1
	}
	for i := 0; i < 7; i++ {
		grid[(size-7+i)*size+8] = ((bits >> (14 - i)) & 1) == 1
	}
}
