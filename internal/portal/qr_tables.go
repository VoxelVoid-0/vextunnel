package portal

type qrVersionSpec struct {
	version    int
	g1Blocks   int
	g1DataCW   int
	g2Blocks   int
	g2DataCW   int
	ecPerBlock int
	align      []int
}

// ISO/IEC 18004 Versions 1..15, Error Correction Level L (supports up to 520 raw bytes).
var qrLevelLSpecs = [15]qrVersionSpec{
	{version: 1, g1Blocks: 1, g1DataCW: 19, g2Blocks: 0, g2DataCW: 0, ecPerBlock: 7, align: nil},
	{version: 2, g1Blocks: 1, g1DataCW: 34, g2Blocks: 0, g2DataCW: 0, ecPerBlock: 10, align: []int{6, 18}},
	{version: 3, g1Blocks: 1, g1DataCW: 55, g2Blocks: 0, g2DataCW: 0, ecPerBlock: 15, align: []int{6, 22}},
	{version: 4, g1Blocks: 1, g1DataCW: 80, g2Blocks: 0, g2DataCW: 0, ecPerBlock: 20, align: []int{6, 26}},
	{version: 5, g1Blocks: 1, g1DataCW: 108, g2Blocks: 0, g2DataCW: 0, ecPerBlock: 26, align: []int{6, 30}},
	{version: 6, g1Blocks: 2, g1DataCW: 68, g2Blocks: 0, g2DataCW: 0, ecPerBlock: 18, align: []int{6, 34}},
	{version: 7, g1Blocks: 2, g1DataCW: 78, g2Blocks: 0, g2DataCW: 0, ecPerBlock: 20, align: []int{6, 22, 38}},
	{version: 8, g1Blocks: 2, g1DataCW: 97, g2Blocks: 0, g2DataCW: 0, ecPerBlock: 24, align: []int{6, 24, 42}},
	{version: 9, g1Blocks: 2, g1DataCW: 116, g2Blocks: 0, g2DataCW: 0, ecPerBlock: 30, align: []int{6, 26, 46}},
	{version: 10, g1Blocks: 2, g1DataCW: 68, g2Blocks: 2, g2DataCW: 69, ecPerBlock: 18, align: []int{6, 28, 50}},
	{version: 11, g1Blocks: 4, g1DataCW: 81, g2Blocks: 0, g2DataCW: 0, ecPerBlock: 20, align: []int{6, 30, 54}},
	{version: 12, g1Blocks: 2, g1DataCW: 92, g2Blocks: 2, g2DataCW: 93, ecPerBlock: 24, align: []int{6, 32, 58}},
	{version: 13, g1Blocks: 4, g1DataCW: 107, g2Blocks: 0, g2DataCW: 0, ecPerBlock: 26, align: []int{6, 34, 62}},
	{version: 14, g1Blocks: 3, g1DataCW: 115, g2Blocks: 1, g2DataCW: 116, ecPerBlock: 30, align: []int{6, 26, 46, 66}},
	{version: 15, g1Blocks: 5, g1DataCW: 87, g2Blocks: 1, g2DataCW: 88, ecPerBlock: 22, align: []int{6, 26, 48, 70}},
}

func (s qrVersionSpec) totalDataCodewords() int {
	return s.g1Blocks*s.g1DataCW + s.g2Blocks*s.g2DataCW
}

var gfExp, gfLog = initGFTables()

func initGFTables() ([512]byte, [256]byte) {
	var exp [512]byte
	var log [256]byte
	x := 1
	for i := 0; i < 255; i++ {
		exp[i] = byte(x)
		exp[i+255] = byte(x)
		log[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d
		}
	}
	return exp, log
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func rsGeneratorPoly(ecCount int) []byte {
	poly := []byte{1}
	for i := 0; i < ecCount; i++ {
		root := gfExp[i]
		next := make([]byte, len(poly)+1)
		for j, coef := range poly {
			next[j] ^= coef
			next[j+1] ^= gfMul(coef, root)
		}
		poly = next
	}
	return poly
}

func rsRemainder(data []byte, ecCount int) []byte {
	gen := rsGeneratorPoly(ecCount)
	rem := make([]byte, ecCount)
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem, rem[1:])
		rem[ecCount-1] = 0
		for j := 0; j < ecCount; j++ {
			rem[j] ^= gfMul(gen[j+1], factor)
		}
	}
	return rem
}

func scoreQRPenalty(grid []bool, size int) int {
	penalty := 0
	// N1: 5+ consecutive same-color modules in rows and columns.
	for y := 0; y < size; y++ {
		penalty += runPenaltyLine(grid, size, y, true)
	}
	for x := 0; x < size; x++ {
		penalty += runPenaltyLine(grid, size, x, false)
	}
	// N2: 2x2 same-color blocks.
	for y := 0; y < size-1; y++ {
		for x := 0; x < size-1; x++ {
			c := grid[y*size+x]
			if grid[y*size+x+1] == c && grid[(y+1)*size+x] == c && grid[(y+1)*size+x+1] == c {
				penalty += 3
			}
		}
	}
	// N3: 1:1:3:1:1 pattern with 4-module light margin.
	for y := 0; y < size; y++ {
		penalty += finderPatternPenalty(grid, size, y, true)
	}
	for x := 0; x < size; x++ {
		penalty += finderPatternPenalty(grid, size, x, false)
	}
	// N4: dark module balance.
	dark := 0
	for _, m := range grid {
		if m {
			dark++
		}
	}
	total := size * size
	diff := dark*100/total - 50
	if diff < 0 {
		diff = -diff
	}
	penalty += (diff / 5) * 10
	return penalty
}

func runPenaltyLine(grid []bool, size, fixed int, isRow bool) int {
	pen := 0
	runLen := 0
	var last bool
	for i := 0; i < size; i++ {
		var cur bool
		if isRow {
			cur = grid[fixed*size+i]
		} else {
			cur = grid[i*size+fixed]
		}
		if i > 0 && cur == last {
			runLen++
		} else {
			if runLen >= 5 {
				pen += 3 + (runLen - 5)
			}
			last = cur
			runLen = 1
		}
	}
	if runLen >= 5 {
		pen += 3 + (runLen - 5)
	}
	return pen
}

func finderPatternPenalty(grid []bool, size, fixed int, isRow bool) int {
	pen := 0
	at := func(i int) bool {
		if isRow {
			return grid[fixed*size+i]
		}
		return grid[i*size+fixed]
	}
	for i := 0; i <= size-11; i++ {
		if at(i) && !at(i+1) && at(i+2) && at(i+3) && at(i+4) && !at(i+5) && at(i+6) &&
			!at(i+7) && !at(i+8) && !at(i+9) && !at(i+10) {
			pen += 40
		}
		if !at(i) && !at(i+1) && !at(i+2) && !at(i+3) &&
			at(i+4) && !at(i+5) && at(i+6) && at(i+7) && at(i+8) && !at(i+9) && at(i+10) {
			pen += 40
		}
	}
	return pen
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

func qrFormatInfoBits(mask int) int {
	data := (0b01 << 3) | (mask & 0x7) // ECC Level L = 01
	rem := data
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	return ((data << 10) | rem) ^ 0x5412
}

func placeFormatInfo(grid []bool, mask, size int) {
	bits := qrFormatInfoBits(mask)

	// Copy 1: top-left around finder pattern (ISO/IEC 18004 §7.9 Figure 25).
	for i := 0; i <= 5; i++ {
		grid[8*size+i] = ((bits >> (14 - i)) & 1) == 1
	}
	grid[8*size+7] = ((bits >> 8) & 1) == 1
	grid[8*size+8] = ((bits >> 7) & 1) == 1
	grid[7*size+8] = ((bits >> 6) & 1) == 1
	for i := 9; i < 15; i++ {
		grid[(14-i)*size+8] = ((bits >> (14 - i)) & 1) == 1
	}

	// Copy 2: top-right horizontal (bits 0..7) and bottom-left vertical (bits 8..14).
	for i := 0; i < 8; i++ {
		grid[8*size+(size-1-i)] = ((bits >> i) & 1) == 1
	}
	for i := 0; i < 7; i++ {
		grid[(size-7+i)*size+8] = ((bits >> (8 + i)) & 1) == 1
	}
}
