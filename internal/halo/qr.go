package halo

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Pure-Go ISO/IEC 18004 QR Code encoder (Byte mode, Error Correction Level M,
// Versions 1–10) with zero external dependencies.

const (
	qrQuietZone    = 4
	qrECFormatM    = 0 // ISO/IEC 18004 format indicator for EC Level M is 0b00
	qrMaxVersion   = 10
	qrMinVersion   = 1
	qrFormatMask   = 0x5412
	qrFormatPoly   = 0x537
	qrVersionPoly  = 0x1f25
	qrByteModeBits = 0x4
)

type qrVersionSpec struct {
	version       int
	size          int
	totalCodeword int
	dataCodeword  int
	ecPerBlock    int
	g1Blocks      int
	g1Data        int
	g2Blocks      int
	g2Data        int
	alignCenters  []int
}

// ISO/IEC 18004 Table 9 & Annex E specifications for EC Level M, Versions 1–10.
var qrVersionsM = [qrMaxVersion + 1]qrVersionSpec{
	{}, // 1-indexed
	{version: 1, size: 21, totalCodeword: 26, dataCodeword: 16, ecPerBlock: 10, g1Blocks: 1, g1Data: 16, alignCenters: nil},
	{version: 2, size: 25, totalCodeword: 44, dataCodeword: 28, ecPerBlock: 16, g1Blocks: 1, g1Data: 28, alignCenters: []int{6, 18}},
	{version: 3, size: 29, totalCodeword: 70, dataCodeword: 44, ecPerBlock: 26, g1Blocks: 1, g1Data: 44, alignCenters: []int{6, 22}},
	{version: 4, size: 33, totalCodeword: 100, dataCodeword: 64, ecPerBlock: 18, g1Blocks: 2, g1Data: 32, alignCenters: []int{6, 26}},
	{version: 5, size: 37, totalCodeword: 134, dataCodeword: 86, ecPerBlock: 24, g1Blocks: 2, g1Data: 43, alignCenters: []int{6, 30}},
	{version: 6, size: 41, totalCodeword: 172, dataCodeword: 108, ecPerBlock: 16, g1Blocks: 4, g1Data: 27, alignCenters: []int{6, 34}},
	{version: 7, size: 45, totalCodeword: 196, dataCodeword: 124, ecPerBlock: 18, g1Blocks: 4, g1Data: 31, alignCenters: []int{6, 22, 38}},
	{version: 8, size: 49, totalCodeword: 242, dataCodeword: 154, ecPerBlock: 22, g1Blocks: 2, g1Data: 38, g2Blocks: 2, g2Data: 39, alignCenters: []int{6, 24, 42}},
	{version: 9, size: 53, totalCodeword: 292, dataCodeword: 182, ecPerBlock: 22, g1Blocks: 3, g1Data: 36, g2Blocks: 2, g2Data: 37, alignCenters: []int{6, 26, 46}},
	{version: 10, size: 57, totalCodeword: 346, dataCodeword: 216, ecPerBlock: 26, g1Blocks: 4, g1Data: 43, g2Blocks: 1, g2Data: 44, alignCenters: []int{6, 28, 50}},
}

// GF(256) lookup tables for primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d).
var (
	gfExp [512]byte
	gfLog [256]byte
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func rsGeneratorPoly(degree int) []byte {
	poly := []byte{1}
	for i := 0; i < degree; i++ {
		next := make([]byte, len(poly)+1)
		factor := gfExp[i]
		for j, coef := range poly {
			next[j] ^= coef
			next[j+1] ^= gfMul(coef, factor)
		}
		poly = next
	}
	return poly
}

func rsRemainder(data []byte, ecLen int) []byte {
	gen := rsGeneratorPoly(ecLen)
	rem := make([]byte, ecLen)
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem, rem[1:])
		rem[ecLen-1] = 0
		if factor != 0 {
			for j := 0; j < ecLen; j++ {
				rem[j] ^= gfMul(gen[j+1], factor)
			}
		}
	}
	return rem
}

// qrMatrix represents an encoded QR symbol prior to SVG rendering.
type qrMatrix struct {
	version  int
	size     int
	mask     int
	modules  [][]bool
	function [][]bool
}

// GenerateQRSVG encodes payload (e.g. an otpauth://totp/... URI) as an
// ISO/IEC 18004 Byte-mode, EC Level M QR code (Versions 1–10) and returns a
// crisp, dark/light-mode safe monochrome <svg> with <rect> modules.
func GenerateQRSVG(payload string) (string, error) {
	m, err := encodeQRMatrix([]byte(payload))
	if err != nil {
		return "", err
	}
	return m.toSVG(), nil
}

func selectQRVersion(byteLen int) (qrVersionSpec, error) {
	if byteLen == 0 {
		return qrVersionSpec{}, errors.New("halo: qr payload cannot be empty")
	}
	for v := qrMinVersion; v <= qrMaxVersion; v++ {
		spec := qrVersionsM[v]
		countBits := 8
		if v >= 10 {
			countBits = 16
		}
		neededBits := 4 + countBits + byteLen*8
		if neededBits <= spec.dataCodeword*8 {
			return spec, nil
		}
	}
	return qrVersionSpec{}, fmt.Errorf("halo: qr payload length %d exceeds version %d level M capacity", byteLen, qrMaxVersion)
}

func encodeQRMatrix(payload []byte) (*qrMatrix, error) {
	spec, err := selectQRVersion(len(payload))
	if err != nil {
		return nil, err
	}

	codewords := buildQRCodewords(spec, payload)
	base := newQRMatrix(spec)
	base.placeFunctionPatterns(spec)
	base.placeCodewords(codewords)

	bestMask := 0
	bestPenalty := int(^uint(0) >> 1)
	var bestMatrix *qrMatrix

	for mask := 0; mask < 8; mask++ {
		cand := base.clone()
		cand.applyMask(mask)
		cand.writeFormatInfo(qrECFormatM, mask)
		if spec.version >= 7 {
			cand.writeVersionInfo(spec.version)
		}
		cand.mask = mask
		p := cand.penaltyScore()
		if p < bestPenalty {
			bestPenalty = p
			bestMask = mask
			bestMatrix = cand
		}
	}
	bestMatrix.mask = bestMask
	return bestMatrix, nil
}

func buildQRCodewords(spec qrVersionSpec, payload []byte) []byte {
	totalDataBits := spec.dataCodeword * 8
	bits := make([]byte, 0, totalDataBits)
	appendBits := func(val, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, byte((val>>i)&1))
		}
	}

	// Byte mode indicator (0100) + character count indicator.
	appendBits(qrByteModeBits, 4)
	countBits := 8
	if spec.version >= 10 {
		countBits = 16
	}
	appendBits(len(payload), countBits)
	for _, b := range payload {
		appendBits(int(b), 8)
	}

	// Up to 4 terminator zero bits.
	term := totalDataBits - len(bits)
	if term > 4 {
		term = 4
	}
	appendBits(0, term)

	// Pad to byte boundary.
	if rem := len(bits) % 8; rem != 0 {
		appendBits(0, 8-rem)
	}

	dataCW := make([]byte, 0, spec.dataCodeword)
	for i := 0; i < len(bits); i += 8 {
		var b byte
		for j := 0; j < 8; j++ {
			b = (b << 1) | bits[i+j]
		}
		dataCW = append(dataCW, b)
	}

	// Alternate pad bytes 0xEC, 0x11.
	padBytes := [2]byte{0xEC, 0x11}
	for idx := 0; len(dataCW) < spec.dataCodeword; idx++ {
		dataCW = append(dataCW, padBytes[idx&1])
	}

	// Split into RS blocks and compute ECC codewords.
	numBlocks := spec.g1Blocks + spec.g2Blocks
	dataBlocks := make([][]byte, 0, numBlocks)
	ecBlocks := make([][]byte, 0, numBlocks)
	off := 0
	for i := 0; i < spec.g1Blocks; i++ {
		blk := dataCW[off : off+spec.g1Data]
		off += spec.g1Data
		dataBlocks = append(dataBlocks, blk)
		ecBlocks = append(ecBlocks, rsRemainder(blk, spec.ecPerBlock))
	}
	for i := 0; i < spec.g2Blocks; i++ {
		blk := dataCW[off : off+spec.g2Data]
		off += spec.g2Data
		dataBlocks = append(dataBlocks, blk)
		ecBlocks = append(ecBlocks, rsRemainder(blk, spec.ecPerBlock))
	}

	// Interleave data codewords, then EC codewords.
	out := make([]byte, 0, spec.totalCodeword)
	maxDataLen := spec.g1Data
	if spec.g2Data > maxDataLen {
		maxDataLen = spec.g2Data
	}
	for i := 0; i < maxDataLen; i++ {
		for _, blk := range dataBlocks {
			if i < len(blk) {
				out = append(out, blk[i])
			}
		}
	}
	for i := 0; i < spec.ecPerBlock; i++ {
		for _, ec := range ecBlocks {
			out = append(out, ec[i])
		}
	}
	return out
}

func newQRMatrix(spec qrVersionSpec) *qrMatrix {
	mods := make([][]bool, spec.size)
	fn := make([][]bool, spec.size)
	for r := 0; r < spec.size; r++ {
		mods[r] = make([]bool, spec.size)
		fn[r] = make([]bool, spec.size)
	}
	return &qrMatrix{
		version:  spec.version,
		size:     spec.size,
		modules:  mods,
		function: fn,
	}
}

func (m *qrMatrix) clone() *qrMatrix {
	cp := &qrMatrix{
		version:  m.version,
		size:     m.size,
		mask:     m.mask,
		modules:  make([][]bool, m.size),
		function: m.function, // function mask is immutable once laid out
	}
	for r := 0; r < m.size; r++ {
		cp.modules[r] = make([]bool, m.size)
		copy(cp.modules[r], m.modules[r])
	}
	return cp
}

func (m *qrMatrix) setFunc(r, c int, dark bool) {
	if r < 0 || c < 0 || r >= m.size || c >= m.size {
		return
	}
	m.modules[r][c] = dark
	m.function[r][c] = true
}

func (m *qrMatrix) placeFinder(top, left int) {
	for dr := -1; dr <= 7; dr++ {
		for dc := -1; dc <= 7; dc++ {
			r, c := top+dr, left+dc
			if r < 0 || c < 0 || r >= m.size || c >= m.size {
				continue
			}
			inOuter := dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6
			onBorder := dr == 0 || dr == 6 || dc == 0 || dc == 6
			inCenter := dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4
			m.setFunc(r, c, inOuter && (onBorder || inCenter))
		}
	}
}

func (m *qrMatrix) placeAlignment(centerR, centerC int) {
	for dr := -2; dr <= 2; dr++ {
		for dc := -2; dc <= 2; dc++ {
			dist := dr
			if dist < 0 {
				dist = -dist
			}
			if dc > dist {
				dist = dc
			} else if -dc > dist {
				dist = -dc
			}
			m.setFunc(centerR+dr, centerC+dc, dist != 1)
		}
	}
}

func (m *qrMatrix) placeFunctionPatterns(spec qrVersionSpec) {
	// Timing patterns first (overwritten cleanly by finder/alignment patterns).
	for i := 0; i < m.size; i++ {
		dark := i%2 == 0
		m.setFunc(6, i, dark)
		m.setFunc(i, 6, dark)
	}

	// Three 7x7 finder patterns + 1-module white separators.
	m.placeFinder(0, 0)
	m.placeFinder(0, m.size-7)
	m.placeFinder(m.size-7, 0)

	// Alignment patterns (skip corners occupied by finders).
	nCenters := len(spec.alignCenters)
	for i, r := range spec.alignCenters {
		for j, c := range spec.alignCenters {
			if (i == 0 && j == 0) || (i == 0 && j == nCenters-1) || (i == nCenters-1 && j == 0) {
				continue
			}
			m.placeAlignment(r, c)
		}
	}

	// Reserve format info areas (written after mask selection) and dark module.
	for i := 0; i <= 8; i++ {
		if i != 6 {
			m.setFunc(8, i, false)
			m.setFunc(i, 8, false)
		}
	}
	for i := 0; i < 8; i++ {
		m.setFunc(8, m.size-1-i, false)
	}
	for i := 0; i < 7; i++ {
		m.setFunc(m.size-1-i, 8, false)
	}
	// Fixed dark module at (4*version + 9, 8).
	m.setFunc(4*spec.version+9, 8, true)

	// Reserve version info areas for Versions >= 7.
	if spec.version >= 7 {
		for i := 0; i < 6; i++ {
			for j := 0; j < 3; j++ {
				m.setFunc(i, m.size-11+j, false)
				m.setFunc(m.size-11+j, i, false)
			}
		}
	}
}

func (m *qrMatrix) placeCodewords(codewords []byte) {
	bitIdx := 0
	totalBits := len(codewords) * 8
	upward := true

	for rightCol := m.size - 1; rightCol >= 1; rightCol -= 2 {
		if rightCol == 6 {
			rightCol = 5
		}
		for step := 0; step < m.size; step++ {
			r := step
			if upward {
				r = m.size - 1 - step
			}
			for dx := 0; dx < 2; dx++ {
				c := rightCol - dx
				if m.function[r][c] {
					continue
				}
				dark := false
				if bitIdx < totalBits {
					dark = ((codewords[bitIdx>>3] >> (7 - (bitIdx & 7))) & 1) != 0
					bitIdx++
				}
				m.modules[r][c] = dark
			}
		}
		upward = !upward
	}
}

func qrMaskBit(mask, r, c int) bool {
	switch mask {
	case 0:
		return (r+c)%2 == 0
	case 1:
		return r%2 == 0
	case 2:
		return c%3 == 0
	case 3:
		return (r+c)%3 == 0
	case 4:
		return ((r/2)+(c/3))%2 == 0
	case 5:
		return (r*c)%2+(r*c)%3 == 0
	case 6:
		return ((r*c)%2+(r*c)%3)%2 == 0
	case 7:
		return ((r+c)%2+(r*c)%3)%2 == 0
	default:
		return false
	}
}

func (m *qrMatrix) applyMask(mask int) {
	for r := 0; r < m.size; r++ {
		for c := 0; c < m.size; c++ {
			if !m.function[r][c] && qrMaskBit(mask, r, c) {
				m.modules[r][c] = !m.modules[r][c]
			}
		}
	}
}

func formatInfoBits(ecFormat, mask int) int {
	data := (ecFormat << 3) | (mask & 0x7)
	rem := data
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ ((rem >> 9) * qrFormatPoly)
	}
	return ((data << 10) | rem) ^ qrFormatMask
}

func (m *qrMatrix) writeFormatInfo(ecFormat, mask int) {
	bits := formatInfoBits(ecFormat, mask)

	// Top-left copy (LSB at bit 0 -> MSB at bit 14).
	for i := 0; i <= 5; i++ {
		m.modules[8][i] = ((bits >> i) & 1) != 0
	}
	m.modules[8][7] = ((bits >> 6) & 1) != 0
	m.modules[8][8] = ((bits >> 7) & 1) != 0
	m.modules[7][8] = ((bits >> 8) & 1) != 0
	for i := 9; i < 15; i++ {
		m.modules[14-i][8] = ((bits >> i) & 1) != 0
	}

	// Split second copy (top-right and bottom-left).
	for i := 0; i < 8; i++ {
		m.modules[8][m.size-1-i] = ((bits >> i) & 1) != 0
	}
	for i := 8; i < 15; i++ {
		m.modules[m.size-15+i][8] = ((bits >> i) & 1) != 0
	}
}

func versionInfoBits(version int) int {
	rem := version
	for i := 0; i < 12; i++ {
		rem = (rem << 1) ^ ((rem >> 11) * qrVersionPoly)
	}
	return (version << 12) | rem
}

func (m *qrMatrix) writeVersionInfo(version int) {
	bits := versionInfoBits(version)
	for i := 0; i < 18; i++ {
		dark := ((bits >> i) & 1) != 0
		a := m.size - 11 + (i % 3)
		b := i / 3
		m.modules[a][b] = dark
		m.modules[b][a] = dark
	}
}

func (m *qrMatrix) penaltyScore() int {
	score := 0
	n := m.size

	// Rule 1: adjacent modules in row/column with same color (>=5).
	for r := 0; r < n; r++ {
		runColor := m.modules[r][0]
		runLen := 1
		for c := 1; c < n; c++ {
			if m.modules[r][c] == runColor {
				runLen++
			} else {
				if runLen >= 5 {
					score += 3 + (runLen - 5)
				}
				runColor = m.modules[r][c]
				runLen = 1
			}
		}
		if runLen >= 5 {
			score += 3 + (runLen - 5)
		}
	}
	for c := 0; c < n; c++ {
		runColor := m.modules[0][c]
		runLen := 1
		for r := 1; r < n; r++ {
			if m.modules[r][c] == runColor {
				runLen++
			} else {
				if runLen >= 5 {
					score += 3 + (runLen - 5)
				}
				runColor = m.modules[r][c]
				runLen = 1
			}
		}
		if runLen >= 5 {
			score += 3 + (runLen - 5)
		}
	}

	// Rule 2: 2x2 blocks of same color.
	for r := 0; r < n-1; r++ {
		for c := 0; c < n-1; c++ {
			v := m.modules[r][c]
			if m.modules[r][c+1] == v && m.modules[r+1][c] == v && m.modules[r+1][c+1] == v {
				score += 3
			}
		}
	}

	// Rule 3: finder-like 1:1:3:1:1 patterns with 4-module white margin.
	matchFinderLike := func(line []bool) int {
		hits := 0
		for i := 0; i <= len(line)-11; i++ {
			// 10111010000
			if line[i] && !line[i+1] && line[i+2] && line[i+3] && line[i+4] && !line[i+5] && line[i+6] &&
				!line[i+7] && !line[i+8] && !line[i+9] && !line[i+10] {
				hits++
			}
			// 00001011101
			if !line[i] && !line[i+1] && !line[i+2] && !line[i+3] &&
				line[i+4] && !line[i+5] && line[i+6] && line[i+7] && line[i+8] && !line[i+9] && line[i+10] {
				hits++
			}
		}
		return hits * 40
	}
	for r := 0; r < n; r++ {
		score += matchFinderLike(m.modules[r])
	}
	col := make([]bool, n)
	for c := 0; c < n; c++ {
		for r := 0; r < n; r++ {
			col[r] = m.modules[r][c]
		}
		score += matchFinderLike(col)
	}

	// Rule 4: dark/light ratio deviation from 50%.
	darkCount := 0
	for r := 0; r < n; r++ {
		for c := 0; c < n; c++ {
			if m.modules[r][c] {
				darkCount++
			}
		}
	}
	total := n * n
	k := (darkCount*20 - total*10)
	if k < 0 {
		k = -k
	}
	score += (k / total) * 10
	return score
}

func (m *qrMatrix) toSVG() string {
	dim := m.size + 2*qrQuietZone
	dimStr := strconv.Itoa(dim)

	var b strings.Builder
	b.Grow(dim * 32)
	b.WriteString(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 `)
	b.WriteString(dimStr)
	b.WriteByte(' ')
	b.WriteString(dimStr)
	b.WriteString(`" shape-rendering="crispEdges" role="img" aria-label="QR code">`)
	b.WriteString(`<rect width="`)
	b.WriteString(dimStr)
	b.WriteString(`" height="`)
	b.WriteString(dimStr)
	b.WriteString(`" fill="#ffffff"/>`)

	// Emit run-length merged horizontal <rect> modules for crisp, compact SVG.
	for r := 0; r < m.size; r++ {
		yStr := strconv.Itoa(r + qrQuietZone)
		c := 0
		for c < m.size {
			if !m.modules[r][c] {
				c++
				continue
			}
			start := c
			for c < m.size && m.modules[r][c] {
				c++
			}
			b.WriteString(`<rect x="`)
			b.WriteString(strconv.Itoa(start + qrQuietZone))
			b.WriteString(`" y="`)
			b.WriteString(yStr)
			b.WriteString(`" width="`)
			b.WriteString(strconv.Itoa(c - start))
			b.WriteString(`" height="1" fill="#000000"/>`)
		}
	}

	b.WriteString(`</svg>`)
	return b.String()
}
