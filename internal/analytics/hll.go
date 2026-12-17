package analytics

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math"
	"math/bits"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// HLLPrecisionBucket is the bucket-level HyperLogLog precision (p=10, m=1024, ±3.25% SE, 768 B dense).
	HLLPrecisionBucket uint8 = 10
	// HLLPrecisionDomain is the per-domain HyperLogLog precision (p=8, m=256, ±6.5% SE, 192 B dense).
	HLLPrecisionDomain uint8 = 8

	hllWireVersion uint8 = 1
	hllDenseFlag   uint8 = 1 << 5
)

func sparsePromoteLimit(p uint8) int {
	if p <= HLLPrecisionDomain {
		return 24
	}
	return 64
}

// VisitorHasher derives ephemeral UTC-day salts from the cluster secret in memory
// and produces deterministic 64-bit visitor hashes across all PoPs within a UTC day.
// Neither raw client IPs nor daily salts are ever persisted to disk.
type VisitorHasher struct {
	mu      sync.RWMutex
	secret  []byte
	saltDay string
	salt    []byte
}

// NewVisitorHasher creates a VisitorHasher using clusterSecret.
// If clusterSecret is empty, a fixed process-local fallback is used so single-node
// tests still compute consistent hashes without leaking raw IPs.
func NewVisitorHasher(clusterSecret []byte) *VisitorHasher {
	sec := append([]byte(nil), clusterSecret...)
	if len(sec) == 0 {
		sec = []byte("flaron-analytics-local-ephemeral-salt")
	}
	return &VisitorHasher{secret: sec}
}

// SetSecret updates the cluster secret used to derive daily salts (e.g. if rotated).
func (vh *VisitorHasher) SetSecret(clusterSecret []byte) {
	if vh == nil || len(clusterSecret) == 0 {
		return
	}
	vh.mu.Lock()
	vh.secret = append([]byte(nil), clusterSecret...)
	vh.saltDay = ""
	vh.salt = nil
	vh.mu.Unlock()
}

func (vh *VisitorHasher) dailySalt(utcDay string) []byte {
	vh.mu.RLock()
	if vh.saltDay == utcDay && len(vh.salt) > 0 {
		s := vh.salt
		vh.mu.RUnlock()
		return s
	}
	vh.mu.RUnlock()

	vh.mu.Lock()
	defer vh.mu.Unlock()
	if vh.saltDay == utcDay && len(vh.salt) > 0 {
		return vh.salt
	}
	mac := hmac.New(sha256.New, vh.secret)
	mac.Write([]byte("flaron-analytics-hll-v1:"))
	mac.Write([]byte(utcDay))
	vh.salt = mac.Sum(nil)
	vh.saltDay = utcDay
	return vh.salt
}

// HashVisitor returns a deterministic 64-bit privacy-preserving visitor hash for
// clientIP on ts's UTC day. Returns (0, false) if clientIP is empty.
func (vh *VisitorHasher) HashVisitor(ts time.Time, clientIP string) (uint64, bool) {
	if vh == nil {
		return 0, false
	}
	canon := canonicalVisitorKey(clientIP)
	if canon == "" {
		return 0, false
	}
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	utcDay := ts.UTC().Format("2006-01-02")
	salt := vh.dailySalt(utcDay)

	mac := hmac.New(sha256.New, salt)
	mac.Write([]byte(canon))
	var sum [sha256.Size]byte
	mac.Sum(sum[:0])
	return binary.BigEndian.Uint64(sum[:8]), true
}

func canonicalVisitorKey(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().String()
	}
	return strings.ToLower(s)
}

// HLL is a sparse-first HyperLogLog cardinality estimator supporting register-wise
// fleet merging across PoPs and time buckets with zero external dependencies.
type HLL struct {
	p      uint8
	dense  bool
	sparse []uint16 // sorted ascending by idx; entry = (idx << 6) | (rho & 0x3f)
	regs   []uint8  // length 1<<p when dense == true
}

// NewHLL constructs an empty sparse HyperLogLog sketch with precision p (8 or 10).
func NewHLL(p uint8) *HLL {
	if p != HLLPrecisionDomain && p != HLLPrecisionBucket {
		p = HLLPrecisionBucket
	}
	return &HLL{p: p}
}

// Precision returns the sketch precision p (m = 1 << p registers).
func (h *HLL) Precision() uint8 {
	if h == nil {
		return HLLPrecisionBucket
	}
	return h.p
}

// IsEmpty reports whether no observations have been added to the sketch.
func (h *HLL) IsEmpty() bool {
	if h == nil {
		return true
	}
	if !h.dense {
		return len(h.sparse) == 0
	}
	for _, r := range h.regs {
		if r > 0 {
			return false
		}
	}
	return true
}

// Clone returns a deep copy of h.
func (h *HLL) Clone() *HLL {
	if h == nil {
		return nil
	}
	cp := &HLL{
		p:     h.p,
		dense: h.dense,
	}
	if h.dense {
		cp.regs = append([]uint8(nil), h.regs...)
	} else if len(h.sparse) > 0 {
		cp.sparse = append([]uint16(nil), h.sparse...)
	}
	return cp
}

// AddHash records a 64-bit uniformly distributed visitor hash into the sketch.
func (h *HLL) AddHash(hash uint64) {
	if h == nil {
		return
	}
	idx := uint16(hash >> (64 - h.p))
	rem := (hash << h.p) | (uint64(1) << (h.p - 1))
	rho := uint8(bits.LeadingZeros64(rem)) + 1
	if rho > 63 {
		rho = 63
	}
	h.setRegister(idx, rho)
}

func (h *HLL) setRegister(idx uint16, rho uint8) {
	if rho == 0 {
		return
	}
	if h.dense {
		if int(idx) < len(h.regs) && rho > h.regs[idx] {
			h.regs[idx] = rho
		}
		return
	}
	// Binary search sparse slice sorted by idx (entry >> 6).
	pos := sort.Search(len(h.sparse), func(i int) bool {
		return (h.sparse[i] >> 6) >= idx
	})
	if pos < len(h.sparse) && (h.sparse[pos]>>6) == idx {
		cur := uint8(h.sparse[pos] & 0x3f)
		if rho > cur {
			h.sparse[pos] = (idx << 6) | uint16(rho)
		}
		return
	}
	if len(h.sparse)+1 >= sparsePromoteLimit(h.p) {
		h.promoteToDense()
		if int(idx) < len(h.regs) && rho > h.regs[idx] {
			h.regs[idx] = rho
		}
		return
	}
	entry := (idx << 6) | uint16(rho)
	h.sparse = append(h.sparse, 0)
	copy(h.sparse[pos+1:], h.sparse[pos:])
	h.sparse[pos] = entry
}

func (h *HLL) promoteToDense() {
	if h.dense {
		return
	}
	m := 1 << h.p
	regs := make([]uint8, m)
	for _, entry := range h.sparse {
		idx := entry >> 6
		rho := uint8(entry & 0x3f)
		if int(idx) < m && rho > regs[idx] {
			regs[idx] = rho
		}
	}
	h.regs = regs
	h.sparse = nil
	h.dense = true
}

// Merge merges other into h using register-wise max(). Both sketches must have the
// same precision; if other is nil or empty, Merge is a no-op.
func (h *HLL) Merge(other *HLL) {
	if h == nil || other == nil || other.IsEmpty() || h.p != other.p {
		return
	}
	if !other.dense {
		for _, entry := range other.sparse {
			h.setRegister(entry>>6, uint8(entry&0x3f))
		}
		return
	}
	h.promoteToDense()
	for i, r := range other.regs {
		if r > h.regs[i] {
			h.regs[i] = r
		}
	}
}

// Estimate returns the estimated distinct cardinality rounded to the nearest integer.
func (h *HLL) Estimate() int64 {
	if h == nil || h.IsEmpty() {
		return 0
	}
	m := float64(int(1) << h.p)
	var sum float64
	var zeros int

	if !h.dense {
		zeros = (1 << h.p) - len(h.sparse)
		sum = float64(zeros) // 2^0 == 1.0 for each zero register
		for _, entry := range h.sparse {
			rho := uint8(entry & 0x3f)
			sum += math.Ldexp(1.0, -int(rho))
		}
	} else {
		for _, rho := range h.regs {
			if rho == 0 {
				zeros++
				sum += 1.0
			} else {
				sum += math.Ldexp(1.0, -int(rho))
			}
		}
	}

	alpha := hllAlpha(h.p)
	raw := alpha * m * m / sum

	// Small-range LinearCounting correction.
	if raw <= 2.5*m && zeros > 0 {
		raw = m * math.Log(m/float64(zeros))
	}
	return int64(math.Round(raw))
}

func hllAlpha(p uint8) float64 {
	m := float64(int(1) << p)
	return 0.7213 / (1.0 + 1.079/m)
}

// Encode serializes h into a compact binary representation (sparse uint16 list or
// 6-bit packed dense registers: 768 B for p=10, 192 B for p=8).
func (h *HLL) Encode() []byte {
	if h == nil || h.IsEmpty() {
		return nil
	}
	header := (hllWireVersion << 6) | (h.p & 0x1f)
	if !h.dense {
		out := make([]byte, 1+len(h.sparse)*2)
		out[0] = header
		for i, entry := range h.sparse {
			binary.BigEndian.PutUint16(out[1+i*2:], entry)
		}
		return out
	}
	m := 1 << h.p
	packedLen := (m * 6) / 8
	out := make([]byte, 1+packedLen)
	out[0] = header | hllDenseFlag
	// Pack every 4 6-bit registers into 3 bytes.
	dst := out[1:]
	for i, j := 0, 0; i < m; i, j = i+4, j+3 {
		r0 := h.regs[i] & 0x3f
		r1 := h.regs[i+1] & 0x3f
		r2 := h.regs[i+2] & 0x3f
		r3 := h.regs[i+3] & 0x3f
		dst[j] = (r0 << 2) | (r1 >> 4)
		dst[j+1] = (r1 << 4) | (r2 >> 2)
		dst[j+2] = (r2 << 6) | r3
	}
	return out
}

// EncodeBase64 serializes h to raw standard base64 for JSON/internal transport.
func (h *HLL) EncodeBase64() string {
	raw := h.Encode()
	if len(raw) == 0 {
		return ""
	}
	return base64.RawStdEncoding.EncodeToString(raw)
}

// DecodeHLL decodes a compact binary HLL produced by Encode.
func DecodeHLL(data []byte) (*HLL, error) {
	if len(data) == 0 {
		return nil, nil
	}
	header := data[0]
	ver := header >> 6
	if ver != hllWireVersion {
		return nil, fmt.Errorf("unsupported HLL wire version %d", ver)
	}
	p := header & 0x1f
	if p != HLLPrecisionDomain && p != HLLPrecisionBucket {
		return nil, fmt.Errorf("unsupported HLL precision %d", p)
	}
	body := data[1:]
	if header&hllDenseFlag == 0 {
		if len(body)%2 != 0 {
			return nil, fmt.Errorf("invalid sparse HLL length %d", len(body))
		}
		n := len(body) / 2
		sparse := make([]uint16, n)
		for i := 0; i < n; i++ {
			sparse[i] = binary.BigEndian.Uint16(body[i*2:])
		}
		return &HLL{p: p, dense: false, sparse: sparse}, nil
	}

	m := 1 << p
	expected := (m * 6) / 8
	if len(body) != expected {
		return nil, fmt.Errorf("invalid dense HLL length %d (expected %d)", len(body), expected)
	}
	regs := make([]uint8, m)
	for i, j := 0, 0; i < m; i, j = i+4, j+3 {
		b0, b1, b2 := body[j], body[j+1], body[j+2]
		regs[i] = b0 >> 2
		regs[i+1] = ((b0 & 0x03) << 4) | (b1 >> 4)
		regs[i+2] = ((b1 & 0x0f) << 2) | (b2 >> 6)
		regs[i+3] = b2 & 0x3f
	}
	return &HLL{p: p, dense: true, regs: regs}, nil
}

// DecodeHLLBase64 decodes a base64-encoded HLL string.
func DecodeHLLBase64(s string) (*HLL, error) {
	if s == "" {
		return nil, nil
	}
	raw, err := base64.RawStdEncoding.DecodeString(s)
	if err != nil {
		// Fall back to padded standard base64 if present.
		raw, err = base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, err
		}
	}
	return DecodeHLL(raw)
}

// MergeHLLBase64 merges two base64-encoded HLL sketches of the same precision,
// returning the merged base64 string (or whichever is non-empty).
func MergeHLLBase64(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	ha, errA := DecodeHLLBase64(a)
	hb, errB := DecodeHLLBase64(b)
	if errA != nil || ha == nil {
		return b
	}
	if errB != nil || hb == nil {
		return a
	}
	ha.Merge(hb)
	return ha.EncodeBase64()
}

// EstimateHLLBase64 returns the estimated distinct cardinality of a base64 HLL string.
func EstimateHLLBase64(s string) int64 {
	if s == "" {
		return 0
	}
	h, err := DecodeHLLBase64(s)
	if err != nil || h == nil {
		return 0
	}
	return h.Estimate()
}
