package analytics

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"
)

type Tier int

const (
	Tier1Min  Tier = iota // 1-minute granularity, 24h retention
	Tier2Five             // 5-minute granularity, 7-day retention
	Tier3Hour             // 1-hour granularity, 90-day retention
	Tier4Day              // 1-day granularity, 1-year retention
)

const (
	tier1Buckets = 1440
	tier2Buckets = 2016
	tier3Buckets = 2160
	tier4Buckets = 365
)

var tierMaxBuckets = [4]int{tier1Buckets, tier2Buckets, tier3Buckets, tier4Buckets}

var tierDuration = [4]time.Duration{
	time.Minute,
	5 * time.Minute,
	time.Hour,
	24 * time.Hour,
}

type StatusGroup int

const (
	Status2xx StatusGroup = iota
	Status3xx
	Status4xx
	Status5xx
)

func StatusGroupFromCode(code int) StatusGroup {
	switch {
	case code >= 200 && code < 300:
		return Status2xx
	case code >= 300 && code < 400:
		return Status3xx
	case code >= 400 && code < 500:
		return Status4xx
	default:
		return Status5xx
	}
}

type RequestEvent struct {
	Timestamp   time.Time
	Domain      string
	StatusCode  int
	BytesIn     int64
	BytesOut    int64
	CacheStatus CacheStatus
	Country     string
	WAFBlocked  bool
}

type CacheStatus int

const (
	CacheMiss CacheStatus = iota
	CacheHit
	CacheBypass
)

type Bucket struct {
	Timestamp     time.Time        `json:"timestamp"`
	Requests      [4]int64         `json:"requests"`
	BytesIn       int64            `json:"bytes_in"`
	BytesOut      int64            `json:"bytes_out"`
	CacheHits     int64            `json:"cache_hits"`
	CacheMisses   int64            `json:"cache_misses"`
	CacheBypasses int64            `json:"cache_bypasses"`
	WAFBlocks     int64            `json:"waf_blocks"`
	Domains       map[string]int64 `json:"domains,omitempty"`
	Countries     map[string]int64 `json:"countries,omitempty"`
}

func newBucket(ts time.Time) Bucket {
	return Bucket{
		Timestamp: ts,
		Domains:   make(map[string]int64),
		Countries: make(map[string]int64),
	}
}

type ringBuffer struct {
	buckets []Bucket
	maxSize int
	head    int
	count   int
}

func newRingBuffer(maxSize int) *ringBuffer {
	return &ringBuffer{
		buckets: make([]Bucket, maxSize),
		maxSize: maxSize,
	}
}

func (rb *ringBuffer) Put(b Bucket) {
	rb.buckets[rb.head] = b
	rb.head = (rb.head + 1) % rb.maxSize
	if rb.count < rb.maxSize {
		rb.count++
	}
}

func (rb *ringBuffer) findByTimestamp(ts time.Time) *Bucket {
	start := rb.head - rb.count
	if start < 0 {
		start += rb.maxSize
	}
	for i := 0; i < rb.count; i++ {
		idx := (start + i) % rb.maxSize
		if rb.buckets[idx].Timestamp.Equal(ts) {
			return &rb.buckets[idx]
		}
	}
	return nil
}

func (rb *ringBuffer) All() []Bucket {
	if rb.count == 0 {
		return nil
	}
	result := make([]Bucket, 0, rb.count)
	start := rb.head - rb.count
	if start < 0 {
		start += rb.maxSize
	}
	for i := 0; i < rb.count; i++ {
		idx := (start + i) % rb.maxSize
		result = append(result, rb.buckets[idx])
	}
	return result
}

func (rb *ringBuffer) Query(from, to time.Time) []Bucket {
	all := rb.All()
	result := make([]Bucket, 0, len(all))
	for _, b := range all {
		if !b.Timestamp.Before(from) && b.Timestamp.Before(to) {
			result = append(result, b)
		}
	}
	return result
}

type Engine struct {
	mu     sync.Mutex
	tiers  [4]*ringBuffer
	accum  Bucket
	nowFn  func() time.Time
	logger interface{ Info(string, ...any) }
}

type Config struct {
	Logger interface{ Info(string, ...any) }
}

type noopLogger struct{}

func (noopLogger) Info(string, ...any) {}

func New(cfg Config) *Engine {
	e := &Engine{
		tiers: [4]*ringBuffer{
			newRingBuffer(tier1Buckets),
			newRingBuffer(tier2Buckets),
			newRingBuffer(tier3Buckets),
			newRingBuffer(tier4Buckets),
		},
		accum:  newBucket(time.Time{}),
		nowFn:  time.Now,
		logger: cfg.Logger,
	}
	if e.logger == nil {
		e.logger = noopLogger{}
	}
	return e
}

func (e *Engine) SetNow(t time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.nowFn = func() time.Time { return t }
}

func (e *Engine) Record(ev RequestEvent) {
	e.mu.Lock()
	defer e.mu.Unlock()

	sg := StatusGroupFromCode(ev.StatusCode)
	e.accum.Requests[sg]++
	e.accum.BytesIn += ev.BytesIn
	e.accum.BytesOut += ev.BytesOut

	switch ev.CacheStatus {
	case CacheHit:
		e.accum.CacheHits++
	case CacheMiss:
		e.accum.CacheMisses++
	case CacheBypass:
		e.accum.CacheBypasses++
	}

	if ev.WAFBlocked {
		e.accum.WAFBlocks++
	}

	if ev.Domain != "" {
		if e.accum.Domains == nil {
			e.accum.Domains = make(map[string]int64)
		}
		e.accum.Domains[ev.Domain]++
	}

	if ev.Country != "" {
		if e.accum.Countries == nil {
			e.accum.Countries = make(map[string]int64)
		}
		e.accum.Countries[ev.Country]++
	}
}

func truncateToTier(t time.Time, tier Tier) time.Time {
	t = t.UTC()
	switch tier {
	case Tier1Min:
		return t.Truncate(time.Minute)
	case Tier2Five:
		return t.Truncate(5 * time.Minute)
	case Tier3Hour:
		return t.Truncate(time.Hour)
	case Tier4Day:
		return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	default:
		return t
	}
}

func (e *Engine) Flush() {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFn()
	ts := truncateToTier(now, Tier1Min)

	b := e.accum
	b.Timestamp = ts

	e.tiers[Tier1Min].Put(b)

	for tier := Tier2Five; tier <= Tier4Day; tier++ {
		coarseTS := truncateToTier(now, tier)
		existing := e.tiers[tier].findByTimestamp(coarseTS)
		if existing != nil {
			mergeBucketInto(existing, &b)
		} else {
			cp := b
			cp.Timestamp = coarseTS
			cp.Domains = copyMap(cp.Domains)
			cp.Countries = copyMap(cp.Countries)
			e.tiers[tier].Put(cp)
		}
	}

	e.accum = newBucket(time.Time{})
}

func (e *Engine) Query(from, to time.Time, tier Tier) []Bucket {
	e.mu.Lock()
	defer e.mu.Unlock()

	if tier < Tier1Min || tier > Tier4Day {
		return nil
	}
	return e.tiers[tier].Query(from, to)
}

func MergeBuckets(a, b []Bucket) []Bucket {
	index := make(map[time.Time]*Bucket, len(a))
	for i := range a {
		cp := a[i]
		cp.Domains = copyMap(cp.Domains)
		cp.Countries = copyMap(cp.Countries)
		index[cp.Timestamp] = &cp
	}
	for i := range b {
		if existing, ok := index[b[i].Timestamp]; ok {
			mergeBucketInto(existing, &b[i])
		} else {
			cp := b[i]
			cp.Domains = copyMap(cp.Domains)
			cp.Countries = copyMap(cp.Countries)
			index[cp.Timestamp] = &cp
		}
	}
	result := make([]Bucket, 0, len(index))
	for _, v := range index {
		result = append(result, *v)
	}
	return result
}

func mergeBucketInto(dst, src *Bucket) {
	for i := range dst.Requests {
		dst.Requests[i] += src.Requests[i]
	}
	dst.BytesIn += src.BytesIn
	dst.BytesOut += src.BytesOut
	dst.CacheHits += src.CacheHits
	dst.CacheMisses += src.CacheMisses
	dst.CacheBypasses += src.CacheBypasses
	dst.WAFBlocks += src.WAFBlocks
	for k, v := range src.Domains {
		if dst.Domains == nil {
			dst.Domains = make(map[string]int64)
		}
		dst.Domains[k] += v
	}
	for k, v := range src.Countries {
		if dst.Countries == nil {
			dst.Countries = make(map[string]int64)
		}
		dst.Countries[k] += v
	}
}

func copyMap(m map[string]int64) map[string]int64 {
	if m == nil {
		return nil
	}
	cp := make(map[string]int64, len(m))
	for k, v := range m {
		cp[k] = v
	}
	return cp
}

var boltBucketName = []byte("analytics")

func (e *Engine) FlushToDB(db *bolt.DB) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	return db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(boltBucketName)
		if err != nil {
			return fmt.Errorf("create analytics bucket: %w", err)
		}
		for tier := Tier1Min; tier <= Tier4Day; tier++ {
			tierKey := []byte(fmt.Sprintf("tier_%d", tier))
			data, err := json.Marshal(e.tiers[tier].All())
			if err != nil {
				return fmt.Errorf("marshal tier %d: %w", tier, err)
			}
			if err := b.Put(tierKey, data); err != nil {
				return fmt.Errorf("put tier %d: %w", tier, err)
			}
		}
		return nil
	})
}

func (e *Engine) LoadFromDB(db *bolt.DB) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	return db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(boltBucketName)
		if b == nil {
			return nil
		}
		for tier := Tier1Min; tier <= Tier4Day; tier++ {
			tierKey := []byte(fmt.Sprintf("tier_%d", tier))
			data := b.Get(tierKey)
			if data == nil {
				continue
			}
			var buckets []Bucket
			if err := json.Unmarshal(data, &buckets); err != nil {
				return fmt.Errorf("unmarshal tier %d: %w", tier, err)
			}
			for i := range buckets {
				e.tiers[tier].Put(buckets[i])
			}
		}
		return nil
	})
}

func (e *Engine) Start(ctx context.Context, flushInterval time.Duration) error {
	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			e.Flush()
			return nil
		case <-ticker.C:
			e.Flush()
		}
	}
}

type QueryHandler struct {
	engine *Engine
}

func NewQueryHandler(engine *Engine) *QueryHandler {
	return &QueryHandler{engine: engine}
}
