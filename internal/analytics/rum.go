package analytics

import (
	"math"
	"sort"
	"strings"
	"time"
)

const (
	// MaxCountriesPerBucket caps per-bucket CountryLatency and CountryRUM entries.
	MaxCountriesPerBucket = 256
	// MaxCountriesPerDomain caps per-domain CountryLatency and CountryRUM entries.
	MaxCountriesPerDomain = 128
)

// RUMStat stores mergeable Real User Monitoring latency histograms for a country.
type RUMStat struct {
	Samples  int64            `json:"samples"`
	RTTHist  LatencyHistogram `json:"rtt_hist,omitzero"`
	TTFBHist LatencyHistogram `json:"ttfb_hist,omitzero"`
	LoadHist LatencyHistogram `json:"load_hist,omitzero"`
}

// Merge adds all sample counts and histogram bins from other into r.
func (r *RUMStat) Merge(other RUMStat) {
	if r == nil {
		return
	}
	r.Samples += other.Samples
	r.RTTHist.Merge(other.RTTHist)
	r.TTFBHist.Merge(other.TTFBHist)
	r.LoadHist.Merge(other.LoadHist)
}

// Observe records one visitor RUM sample into r.
func (r *RUMStat) Observe(rttMs, ttfbMs, pageLoadMs float64) {
	if r == nil {
		return
	}
	r.Samples++
	if isPositiveFinite(rttMs) {
		r.RTTHist.ObserveMs(rttMs)
	}
	if isPositiveFinite(ttfbMs) {
		r.TTFBHist.ObserveMs(ttfbMs)
	}
	if isPositiveFinite(pageLoadMs) {
		r.LoadHist.ObserveMs(pageLoadMs)
	}
}

// RUMEvent carries a single same-origin visitor timing report.
type RUMEvent struct {
	Timestamp  time.Time
	Domain     string
	Edge       string
	Country    string
	RTTMs      float64
	TTFBMs     float64
	DOMLoadMs  float64
	PageLoadMs float64
}

func isPositiveFinite(v float64) bool {
	return v > 0 && !math.IsNaN(v) && !math.IsInf(v, 0)
}

func normalizeCountryKey(cc string) string {
	return strings.ToUpper(strings.TrimSpace(cc))
}

func cloneCountryLatency(src map[string]LatencyHistogram) map[string]LatencyHistogram {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]LatencyHistogram, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func cloneCountryRUM(src map[string]RUMStat) map[string]RUMStat {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]RUMStat, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func mergeCountryLatency(dst, src map[string]LatencyHistogram, limit int) map[string]LatencyHistogram {
	if len(src) == 0 {
		return dst
	}
	if dst == nil {
		dst = make(map[string]LatencyHistogram, len(src))
	}
	for k, sv := range src {
		cc := normalizeCountryKey(k)
		if cc == "" {
			continue
		}
		dv := dst[cc]
		dv.Merge(sv)
		dst[cc] = dv
	}
	if limit > 0 && len(dst) > limit {
		return pruneTopCountryLatency(dst, limit)
	}
	return dst
}

func pruneTopCountryLatency(m map[string]LatencyHistogram, limit int) map[string]LatencyHistogram {
	type kv struct {
		k string
		v LatencyHistogram
		n int64
	}
	items := make([]kv, 0, len(m))
	for k, v := range m {
		items = append(items, kv{k: k, v: v, n: v.Total()})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].n != items[j].n {
			return items[i].n > items[j].n
		}
		return items[i].k < items[j].k
	})
	out := make(map[string]LatencyHistogram, limit)
	for i := 0; i < limit && i < len(items); i++ {
		out[items[i].k] = items[i].v
	}
	return out
}

func mergeCountryRUM(dst, src map[string]RUMStat, limit int) map[string]RUMStat {
	if len(src) == 0 {
		return dst
	}
	if dst == nil {
		dst = make(map[string]RUMStat, len(src))
	}
	for k, sv := range src {
		cc := normalizeCountryKey(k)
		if cc == "" {
			continue
		}
		dv := dst[cc]
		dv.Merge(sv)
		dst[cc] = dv
	}
	if limit > 0 && len(dst) > limit {
		return pruneTopCountryRUM(dst, limit)
	}
	return dst
}

func pruneTopCountryRUM(m map[string]RUMStat, limit int) map[string]RUMStat {
	type kv struct {
		k string
		v RUMStat
	}
	items := make([]kv, 0, len(m))
	for k, v := range m {
		items = append(items, kv{k: k, v: v})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].v.Samples != items[j].v.Samples {
			return items[i].v.Samples > items[j].v.Samples
		}
		return items[i].k < items[j].k
	})
	out := make(map[string]RUMStat, limit)
	for i := 0; i < limit && i < len(items); i++ {
		out[items[i].k] = items[i].v
	}
	return out
}
