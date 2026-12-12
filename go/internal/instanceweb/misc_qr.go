package instanceweb

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"sort"
	"strings"
)

// Port of segno 1.6.6 as web.qr_code uses it:
//
//	segno.make(text, error="m").save(buf, kind="png", scale=4, border=2)
//
// i.e. encoder.encode with micro=None (a Micro QR Code is allowed),
// boost_error=True, automatic mode / version / mask selection, and
// writers.write_png with the default black/white colours (1-bit
// greyscale). The module matrix is identical to segno's (checked against
// Python vectors in misc_golden_test.go); the PNG differs only inside the
// IDAT zlib stream (Go's deflate is not CPython zlib's), so the inflated
// scanlines and every other chunk are byte-identical.
//
// Tables: misc_tables.go (generated from segno.consts and CPython).

const (
	miscModeNumeric = 0x1
	miscModeAlnum   = 0x2
	miscModeByte    = 0x4
	miscModeKanji   = 0x8

	miscErrL = 1
	miscErrM = 0
	miscErrQ = 3
	miscErrH = 2

	miscVerM1 = -3
	miscVerM2 = -2
	miscVerM3 = -1
	miscVerM4 = 0
)

// errMiscQROverflow is segno's DataOverflowError (a ValueError: web.qr_code
// does not catch it, so the request fails with 500).
var errMiscQROverflow = errors.New("segno: DataOverflowError: Data too large. No (Micro) QR Code can handle the provided data")

const miscAlnumChars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"

var miscMicroModeBits = map[int]int{miscModeNumeric: 0x0, miscModeAlnum: 0x1, miscModeByte: 0x2, miscModeKanji: 0x3}

type miscQRSegment struct {
	bits  []byte
	count int
	mode  int
}

// miscSJISLookup is CPython's "shift_jis" codec for one code point.
func miscSJISLookup(r rune) ([]byte, bool) {
	if r < 0 || r > 0xffff {
		return nil, false
	}
	i := sort.Search(len(miscSJIS), func(i int) bool { return miscSJIS[i][0] >= uint32(r) })
	if i == len(miscSJIS) || miscSJIS[i][0] != uint32(r) {
		return nil, false
	}
	c := miscSJIS[i][1]
	if c >= 0x10000 {
		return []byte{byte(c)}, true
	}
	return []byte{byte(c >> 8), byte(c)}, true
}

// miscQRDataBytes mirrors encoder.data_to_bytes(str, None): ISO-8859-1,
// else Shift_JIS, else UTF-8.
func miscQRDataBytes(s string) []byte {
	latin := make([]byte, 0, len(s))
	for _, r := range s {
		if r > 0xff {
			latin = nil
			break
		}
		latin = append(latin, byte(r))
	}
	if latin != nil {
		return latin
	}
	var sj []byte
	for _, r := range s {
		b, ok := miscSJISLookup(r)
		if !ok {
			return []byte(s)
		}
		sj = append(sj, b...)
	}
	return sj
}

func miscIsKanji(d []byte) bool {
	if len(d) == 0 || len(d)%2 != 0 {
		return false
	}
	for i := 0; i < len(d); i += 2 {
		c := int(d[i])<<8 | int(d[i+1])
		if !(c >= 0x8140 && c <= 0x9ffc || c >= 0xe040 && c <= 0xebbf) {
			return false
		}
	}
	return true
}

// miscFindMode mirrors encoder.find_mode.
func miscFindMode(d []byte) int {
	digits, alnum := len(d) > 0, len(d) > 0
	for _, c := range d {
		if c < '0' || c > '9' {
			digits = false
		}
		if strings.IndexByte(miscAlnumChars, c) < 0 {
			alnum = false
		}
	}
	switch {
	case digits:
		return miscModeNumeric
	case alnum:
		return miscModeAlnum
	case miscIsKanji(d):
		return miscModeKanji
	}
	return miscModeByte
}

type miscBits []byte

func (b *miscBits) add(val, n int) {
	for i := n - 1; i >= 0; i-- {
		*b = append(*b, byte((val>>i)&1))
	}
}

// miscMakeSegment mirrors encoder.make_segment(data, None).
func miscMakeSegment(text string) miscQRSegment {
	d := miscQRDataBytes(text)
	mode := miscFindMode(d)
	var b miscBits
	count := len(d)
	switch mode {
	case miscModeNumeric:
		for i := 0; i < len(d); i += 3 {
			end := i + 3
			if end > len(d) {
				end = len(d)
			}
			v := 0
			for _, c := range d[i:end] {
				v = v*10 + int(c-'0')
			}
			b.add(v, (end-i)*3+1)
		}
	case miscModeAlnum:
		for i := 0; i < len(d); i += 2 {
			if i+1 < len(d) {
				b.add(strings.IndexByte(miscAlnumChars, d[i])*45+strings.IndexByte(miscAlnumChars, d[i+1]), 11)
			} else {
				b.add(strings.IndexByte(miscAlnumChars, d[i]), 6)
			}
		}
	case miscModeByte:
		for _, c := range d {
			b.add(int(c), 8)
		}
	case miscModeKanji:
		count = len(d) / 2
		for i := 0; i < len(d); i += 2 {
			c := int(d[i])<<8 | int(d[i+1])
			diff := c - 0x8140
			if c >= 0xe040 {
				diff = c - 0xc140
			}
			b.add((diff>>8)*0xc0+(diff&0xff), 13)
		}
	}
	return miscQRSegment{bits: b, count: count, mode: mode}
}

func miscVersionRange(v int) int {
	switch {
	case v > 0 && v < 10:
		return 1
	case v > 9 && v < 27:
		return 2
	}
	return 3
}

// miscBitLength mirrors Segments.bit_length_with_overhead for one segment
// (eci=False, is_sa=False); ok=false where Python raises KeyError.
func miscBitLength(seg miscQRSegment, version int) (int, bool) {
	overhead := 0
	if version > 0 {
		overhead += 4
	} else if version > miscVerM1 {
		overhead += version + 3
	}
	vr := version
	if version > 0 {
		vr = miscVersionRange(version)
	}
	n, ok := miscQRCharCount[seg.mode][vr]
	if !ok {
		return 0, false
	}
	return overhead + n + len(seg.bits), true
}

// miscFindVersion mirrors encoder.find_version(segments, error=M,
// eci=False, micro=None): Micro QR from M2 on, then 1..40.
func miscFindVersion(seg miscQRSegment, errLevel int) (int, error) {
	for v := miscVerM2; v <= 40; v++ {
		capacity, ok := miscQRCapacity[v][errLevel]
		if !ok {
			continue
		}
		need, ok := miscBitLength(seg, v)
		if !ok {
			continue
		}
		if capacity >= need {
			return v, nil
		}
	}
	return 0, errMiscQROverflow
}

// miscBoostError mirrors encoder.boost_error_level.
func miscBoostError(version, errLevel int, seg miscQRSegment) int {
	if errLevel == miscErrH {
		return errLevel
	}
	levels := []int{miscErrL, miscErrM, miscErrQ, miscErrH}
	if version < 1 {
		levels = levels[:3]
		if version < miscVerM4 {
			levels = levels[:2]
		}
	}
	need, _ := miscBitLength(seg, version)
	start := 0
	for i, l := range levels {
		if l == errLevel {
			start = i + 1
		}
	}
	for _, l := range levels[start:] {
		if miscQRCapacity[version][l] >= need {
			errLevel = l
		} else {
			break
		}
	}
	return errLevel
}

// MiscQRMatrix mirrors segno.make(text, error="m").matrix: rows of 0/1
// (1 = dark). Exposed for the parity test.
func miscQRMatrix(text string) ([][]byte, int, int, int, error) {
	seg := miscMakeSegment(text)
	errLevel := miscErrM
	version, err := miscFindVersion(seg, errLevel)
	if err != nil {
		return nil, 0, 0, 0, err
	}
	micro := version < 1
	errLevel = miscBoostError(version, errLevel, seg)
	var buf miscBits
	// write_segment
	if !micro {
		buf.add(seg.mode, 4)
	} else if version > miscVerM1 {
		buf.add(miscMicroModeBits[seg.mode], version+3)
	}
	vr := version
	if !micro {
		vr = miscVersionRange(version)
	}
	buf.add(seg.count, miscQRCharCount[seg.mode][vr])
	buf = append(buf, seg.bits...)
	capacity := miscQRCapacity[version][errLevel]
	// write_terminator
	termKey := miscNone
	if micro {
		termKey = version
	}
	t := capacity - len(buf)
	if tl := miscQRTerminator[termKey]; tl < t {
		t = tl
	}
	for i := 0; i < t; i++ {
		buf = append(buf, 0)
	}
	// write_padding_bits
	if version != miscVerM1 && version != miscVerM3 {
		pad := 8 - len(buf)%8
		for i := 0; i < pad; i++ {
			buf = append(buf, 0)
		}
	}
	// write_pad_codewords
	length := len(buf)
	if version == miscVerM1 || version == miscVerM3 {
		for i := 0; i < capacity-length; i++ {
			buf = append(buf, 0)
		}
	} else {
		pads := [2][8]byte{{1, 1, 1, 0, 1, 1, 0, 0}, {0, 0, 0, 1, 0, 0, 0, 1}}
		for i := 0; i < capacity/8-length/8; i++ {
			buf = append(buf, pads[i%2][:]...)
		}
	}
	final := miscFinalMessage(version, errLevel, buf)
	size := version*4 + 17
	if micro {
		size = (version+4)*2 + 9
	}
	m := miscMakeMatrix(size, true)
	miscAddFinders(m)
	miscAddAlignment(m)
	miscAddCodewords(m, final, version)
	mask, m := miscBestMask(m)
	miscAddFormat(m, version, errLevel, mask)
	miscAddVersion(m, version)
	return m, version, errLevel, mask, nil
}

// miscFinalMessage mirrors encoder.make_final_message.
func miscFinalMessage(version, errLevel int, buf miscBits) miscBits {
	var words []int
	for i := 0; i < len(buf); i += 8 {
		v := 0
		for j := 0; j < 8; j++ {
			v <<= 1
			if i+j < len(buf) {
				v |= int(buf[i+j])
			}
		}
		words = append(words, v)
	}
	var data, ecc [][]int
	pos := 0
	for _, info := range miscQRECC[version][errLevel] {
		nb, total, nd := info[0], info[1], info[2]
		ne := total - nd
		gen := miscQRGenPoly[ne]
		for i := 0; i < nb; i++ {
			end := pos + nd
			if end > len(words) {
				end = len(words)
			}
			block := append([]int(nil), words[pos:end]...)
			pos = end
			data = append(data, block)
			eb := append(append([]int(nil), block...), make([]int, ne)...)
			for k := 0; k < len(block); k++ {
				coef := eb[k]
				if coef != 0 {
					l := miscGFLog[coef]
					for n := 0; n < ne; n++ {
						eb[k+n+1] ^= miscGFExp[l+gen[n]]
					}
				}
			}
			ecc = append(ecc, eb[len(block):])
		}
	}
	var res miscBits
	four := -1
	if version == miscVerM1 || version == miscVerM3 {
		last := data[0][len(data[0])-1]
		data[0] = data[0][:len(data[0])-1]
		four = last >> 4
	}
	interleave := func(blocks [][]int) {
		max := 0
		for _, b := range blocks {
			if len(b) > max {
				max = len(b)
			}
		}
		for i := 0; i < max; i++ {
			for _, b := range blocks {
				if i < len(b) {
					res.add(b[i], 8)
				}
			}
		}
	}
	interleave(data)
	if four >= 0 {
		res.add(four, 4)
	}
	interleave(ecc)
	rem := 0
	switch {
	case version >= 2 && version <= 6:
		rem = 7
	case version >= 14 && version <= 20, version >= 28 && version <= 34:
		rem = 3
	case version >= 21 && version <= 27:
		rem = 4
	}
	for i := 0; i < rem; i++ {
		res = append(res, 0)
	}
	return res
}

func miscIdx(i, n int) int {
	if i < 0 {
		return n + i
	}
	return i
}

// miscMakeMatrix mirrors encoder.make_matrix(w, w) (0x2 = unset).
func miscMakeMatrix(size int, timing bool) [][]byte {
	m := make([][]byte, size)
	for i := range m {
		m[i] = bytes.Repeat([]byte{2}, size)
	}
	micro := size < 21
	if size > 41 {
		for i := 0; i < 6; i++ {
			for _, c := range []int{-11, -10, -9} {
				m[i][miscIdx(c, size)] = 0
				m[miscIdx(c, size)][i] = 0
			}
		}
	}
	for i := 0; i < 9; i++ {
		m[i][8] = 0
		m[8][i] = 0
		if !micro {
			m[miscIdx(-i, size)][8] = 0
			m[8][miscIdx(-i, size)] = 0
		}
	}
	if timing {
		j, stop := 6, size-8
		if micro {
			j, stop = 0, size
		}
		bit := byte(1)
		for i := 8; i < stop; i++ {
			m[i][j] = bit
			m[j][i] = bit
			bit ^= 1
		}
	}
	return m
}

var miscFinderPattern = [9][9]byte{
	{0, 0, 0, 0, 0, 0, 0, 0, 0},
	{0, 1, 1, 1, 1, 1, 1, 1, 0},
	{0, 1, 0, 0, 0, 0, 0, 1, 0},
	{0, 1, 0, 1, 1, 1, 0, 1, 0},
	{0, 1, 0, 1, 1, 1, 0, 1, 0},
	{0, 1, 0, 1, 1, 1, 0, 1, 0},
	{0, 1, 0, 0, 0, 0, 0, 1, 0},
	{0, 1, 1, 1, 1, 1, 1, 1, 0},
	{0, 0, 0, 0, 0, 0, 0, 0, 0},
}

func miscAddFinders(m [][]byte) {
	n := len(m)
	corners := [][2]int{{0, 0}, {0, n - 8}, {-8, 0}}
	if n < 21 {
		corners = corners[:1]
	}
	for _, c := range corners {
		i, j := c[0], c[1]
		off, sep := 0, 0
		if i == 0 {
			off = 1
		}
		if j == 0 {
			sep = 1
		}
		for r := 0; r < 8; r++ {
			copy(m[miscIdx(i+r, n)][j:j+8], miscFinderPattern[off+r][sep:sep+8])
		}
	}
}

func miscAddAlignment(m [][]byte) {
	n := len(m)
	version := (n - 17) / 4
	if n < 21 || version < 2 {
		return
	}
	pat := [5][5]byte{{1, 1, 1, 1, 1}, {1, 0, 0, 0, 1}, {1, 0, 1, 0, 1}, {1, 0, 0, 0, 1}, {1, 1, 1, 1, 1}}
	pos := miscQRAlignmentPos[version-2]
	lo, hi := pos[0], pos[len(pos)-1]
	for _, x := range pos {
		for _, y := range pos {
			if (x == lo && y == lo) || (x == lo && y == hi) || (x == hi && y == lo) {
				continue
			}
			for r := 0; r < 5; r++ {
				copy(m[x-2+r][y-2:y+3], pat[r][:])
			}
		}
	}
}

func miscAddCodewords(m [][]byte, words miscBits, version int) {
	n := len(m)
	micro := version < 1
	inc := 0
	if version == miscVerM1 || version == miscVerM3 {
		inc = 2
	}
	idx := 0
	for r0 := n - 1; r0 > 0; r0 -= 2 {
		right := r0
		if !micro && right <= 6 {
			right--
		}
		for v := 0; v < n; v++ {
			for z := 0; z < 2; z++ {
				j := right - z
				up := ((right + inc) & 2) == 0
				if !micro {
					up = up != (j < 6)
				}
				i := v
				if up {
					i = n - 1 - v
				}
				if m[i][j] == 2 && idx < len(words) {
					m[i][j] = words[idx]
					idx++
				}
			}
		}
	}
}

var miscMaskFns = []func(i, j int) bool{
	func(i, j int) bool { return (i+j)&1 == 0 },
	func(i, j int) bool { return i&1 == 0 },
	func(i, j int) bool { return j%3 == 0 },
	func(i, j int) bool { return (i+j)%3 == 0 },
	func(i, j int) bool { return (i/2+j/3)&1 == 0 },
	func(i, j int) bool { t := i * j; return (t&1)+(t%3) == 0 },
	func(i, j int) bool { t := i * j; return ((t&1)+(t%3))&1 == 0 },
	func(i, j int) bool { return (((i+j)&1)+(i*j)%3)&1 == 0 },
}

// miscBestMask mirrors encoder.find_and_apply_best_mask (no proposed mask).
func miscBestMask(m [][]byte) (int, [][]byte) {
	n := len(m)
	micro := n < 21
	fm := miscMakeMatrix(n, true)
	miscAddFinders(fm)
	miscAddAlignment(fm)
	if !micro {
		fm[n-8][8] = 1
	}
	fns := miscMaskFns
	if micro {
		fns = []func(int, int) bool{miscMaskFns[1], miscMaskFns[4], miscMaskFns[6], miscMaskFns[7]}
	}
	best, bestScore := 0, int(^uint(0)>>1)
	if micro {
		bestScore = -1
	}
	var bestM [][]byte
	for k, fn := range fns {
		c := make([][]byte, n)
		for i := range m {
			c[i] = append([]byte(nil), m[i]...)
			for j := 0; j < n; j++ {
				if fm[i][j] > 1 && fn(i, j) {
					c[i][j] ^= 1
				}
			}
		}
		var score int
		if micro {
			s1, s2 := 0, 0
			for i := 1; i < n; i++ {
				s1 += int(c[i][n-1])
				s2 += int(c[n-1][i])
			}
			if s1 <= s2 {
				score = s1*16 + s2
			} else {
				score = s2*16 + s1
			}
			if score > bestScore {
				best, bestScore, bestM = k, score, c
			}
		} else {
			score = miscMaskScore(c)
			if score < bestScore {
				best, bestScore, bestM = k, score, c
			}
		}
	}
	return best, bestM
}

var miscN3 = []byte{1, 0, 1, 1, 1, 0, 1}

func miscAny(s []byte) bool {
	for _, b := range s {
		if b != 0 {
			return true
		}
	}
	return false
}

func miscN3Count(seq []byte) int {
	size := len(seq)
	clamp := func(lo, hi int) []byte {
		if lo < 0 {
			lo = 0
		}
		if hi > size {
			hi = size
		}
		if lo >= hi {
			return nil
		}
		return seq[lo:hi]
	}
	count := 0
	find := func(from int) int {
		if from > size {
			return -1
		}
		k := bytes.Index(seq[from:], miscN3)
		if k < 0 {
			return -1
		}
		return from + k
	}
	idx := find(0)
	for idx != -1 {
		offset := idx + 7
		if idx == 0 || idx == size-7 || !miscAny(clamp(idx-4, idx)) || !miscAny(clamp(offset, offset+4)) {
			count += 40
		} else {
			offset = idx + 4
		}
		idx = find(offset)
	}
	return count
}

// miscMaskScore mirrors encoder.evaluate_mask (N1+N2+N3+N4).
func miscMaskScore(m [][]byte) int {
	n := len(m)
	n1, n2, n3, dark := 0, 0, 0, 0
	col := make([]byte, n)
	for i := 0; i < n; i++ {
		row := m[i]
		rowPrev, colPrev := -1, -1
		rc, cc := 0, 0
		for j := 0; j < n; j++ {
			rb, cb := int(row[j]), int(m[j][i])
			col[j] = m[j][i]
			dark += rb
			if rb == rowPrev {
				rc++
			} else {
				if rc >= 5 {
					n1 += rc - 2
				}
				rc = 1
			}
			if cb == colPrev {
				cc++
			} else {
				if cc >= 5 {
					n1 += cc - 2
				}
				cc = 1
			}
			if i > 0 && j > 0 && rb == rowPrev && rowPrev == int(m[i-1][j]) && int(m[i-1][j]) == int(m[i-1][j-1]) {
				n2 += 3
			}
			rowPrev, colPrev = rb, cb
		}
		n3 += miscN3Count(row)
		n3 += miscN3Count(col)
		if rc >= 5 {
			n1 += rc - 2
		}
		if cc >= 5 {
			n1 += cc - 2
		}
	}
	percent := float64(dark) / float64(n*n)
	d := percent*100 - 50
	if d < 0 {
		d = -d
	}
	n4 := 10 * int(d/5)
	return n1 + n2 + n3 + n4
}

func miscAddFormat(m [][]byte, version, errLevel, mask int) {
	n := len(m)
	micro := version < 1
	var info int
	if !micro {
		f := mask
		switch errLevel {
		case miscErrL:
			f += 0x08
		case miscErrH:
			f += 0x10
		case miscErrQ:
			f += 0x18
		}
		info = miscQRFormatInfo[f]
	} else {
		info = miscQRFormatInfoMicro[mask+miscQRMicroError[version][errLevel]<<2]
	}
	voff, hoff := 0, 0
	if micro {
		voff, hoff = 1, 1
	}
	for i := 0; i < 8; i++ {
		vbit := byte((info >> i) & 1)
		hbit := byte((info >> (14 - i)) & 1)
		if i == 6 && !micro {
			voff++
			hoff = 1
		}
		m[i+voff][8] = vbit
		m[8][i+hoff] = hbit
		if !micro {
			m[8][n-1-i] = vbit
			m[n-1-i][8] = hbit
		}
	}
	if !micro {
		m[n-8][8] = 1
	}
}

func miscAddVersion(m [][]byte, version int) {
	if version < 7 {
		return
	}
	n := len(m)
	info := miscQRVersionInfo[version-7]
	for i := 0; i < 6; i++ {
		b1 := byte((info >> (i * 3)) & 1)
		b2 := byte((info >> (i*3 + 1)) & 1)
		b3 := byte((info >> (i*3 + 2)) & 1)
		m[n-11][i], m[n-10][i], m[n-9][i] = b1, b2, b3
		m[i][n-11], m[i][n-10], m[i][n-9] = b1, b2, b3
	}
}

// miscQRPNG mirrors segno.make(text, error="m").save(kind="png", scale=4,
// border=2) for web.qr_code.
func miscQRPNG(text string) ([]byte, error) {
	m, _, _, _, err := miscQRMatrix(text)
	if err != nil {
		return nil, err
	}
	return miscPNG(m, 4, 2), nil
}

// miscPNGRaw returns the uncompressed IDAT payload of writers.write_png
// (1-bit greyscale: black = 0 = dark, white = 1).
func miscPNGRaw(m [][]byte, scale, border int) (width, height int, raw []byte) {
	size := len(m)
	width = (size + 2*border) * scale
	height = width
	scan := func(px []byte, filter byte) []byte {
		out := []byte{filter}
		for i := 0; i < len(px); i += 8 {
			v := byte(0)
			for k := 0; k < 8; k++ {
				v <<= 1
				if i+k < len(px) {
					v |= px[i+k]
				}
			}
			out = append(out, v)
		}
		return out
	}
	white := bytes.Repeat([]byte{1}, width)
	var hb []byte
	for i := 0; i < border*scale; i++ {
		hb = append(hb, scan(white, 0)...)
	}
	var same []byte
	for i := 0; i < scale-1; i++ {
		same = append(same, scan(make([]byte, width), 2)...)
	}
	raw = append(raw, hb...)
	for _, row := range m {
		px := make([]byte, 0, width)
		px = append(px, bytes.Repeat([]byte{1}, border*scale)...)
		for _, b := range row {
			c := byte(1)
			if b == 1 {
				c = 0
			}
			for k := 0; k < scale; k++ {
				px = append(px, c)
			}
		}
		px = append(px, bytes.Repeat([]byte{1}, border*scale)...)
		raw = append(raw, scan(px, 0)...)
		raw = append(raw, same...)
	}
	raw = append(raw, hb...)
	return width, height, raw
}

func miscPNG(m [][]byte, scale, border int) []byte {
	w, h, raw := miscPNGRaw(m, scale, border)
	chunk := func(out *bytes.Buffer, name string, data []byte) {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(data)))
		out.Write(l[:])
		head := append([]byte(name), data...)
		out.Write(head)
		binary.BigEndian.PutUint32(l[:], crc32.ChecksumIEEE(head))
		out.Write(l[:])
	}
	var out bytes.Buffer
	out.WriteString("\x89PNG\r\n\x1a\n")
	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr[0:], uint32(w))
	binary.BigEndian.PutUint32(ihdr[4:], uint32(h))
	ihdr[8], ihdr[9] = 1, 0
	chunk(&out, "IHDR", ihdr)
	var z bytes.Buffer
	zw, _ := zlib.NewWriterLevel(&z, zlib.BestCompression)
	zw.Write(raw)
	zw.Close()
	chunk(&out, "IDAT", z.Bytes())
	chunk(&out, "IEND", nil)
	return out.Bytes()
}
