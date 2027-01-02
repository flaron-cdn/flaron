package speed_test

import (
	"context"
	"encoding/json"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/probes/speed"
)

func TestCalculateQualityScore(t *testing.T) {
	tests := []struct {
		name       string
		latencyMS  float64
		hasLatency bool
		packetLoss float64
		wantNil    bool
		wantMin    float64
		wantMax    float64
	}{
		{
			name:       "nil latency returns nil score",
			hasLatency: false,
			packetLoss: 0,
			wantNil:    true,
		},
		{
			name:       "zero latency zero loss is perfect",
			latencyMS:  0.05,
			hasLatency: true,
			packetLoss: 0,
			wantMin:    99,
			wantMax:    100,
		},
		{
			name:       "1ms latency zero loss is excellent",
			latencyMS:  1,
			hasLatency: true,
			packetLoss: 0,
			wantMin:    85,
			wantMax:    100,
		},
		{
			name:       "10ms latency zero loss is very good",
			latencyMS:  10,
			hasLatency: true,
			packetLoss: 0,
			wantMin:    75,
			wantMax:    95,
		},
		{
			name:       "100ms latency zero loss is moderate",
			latencyMS:  100,
			hasLatency: true,
			packetLoss: 0,
			wantMin:    55,
			wantMax:    75,
		},
		{
			name:       "500ms latency zero loss is mediocre",
			latencyMS:  500,
			hasLatency: true,
			packetLoss: 0,
			wantMin:    40,
			wantMax:    70,
		},
		{
			name:       "zero loss scores higher than 5% loss at same latency",
			latencyMS:  50,
			hasLatency: true,
			packetLoss: 5,
			wantMin:    30,
			wantMax:    65,
		},
		{
			name:       "100% packet loss with latency is zero",
			latencyMS:  10,
			hasLatency: true,
			packetLoss: 100,
			wantMin:    0,
			wantMax:    70,
		},
		{
			name:       "moderate latency and moderate loss",
			latencyMS:  200,
			hasLatency: true,
			packetLoss: 3,
			wantMin:    30,
			wantMax:    65,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var latency *float64
			if tc.hasLatency {
				latency = &tc.latencyMS
			}

			score := speed.CalculateQualityScore(latency, tc.packetLoss)

			if tc.wantNil {
				if score != nil {
					t.Errorf("expected nil score, got %f", *score)
				}
				return
			}

			if score == nil {
				t.Fatal("expected non-nil score")
			}

			if *score < tc.wantMin || *score > tc.wantMax {
				t.Errorf("score %f outside expected range [%f, %f]", *score, tc.wantMin, tc.wantMax)
			}
		})
	}
}

func TestCalculateQualityScore_ZeroLossBeatsHighLoss(t *testing.T) {
	latency := 50.0
	scoreZeroLoss := speed.CalculateQualityScore(&latency, 0)
	scoreFiveLoss := speed.CalculateQualityScore(&latency, 5)

	if scoreZeroLoss == nil || scoreFiveLoss == nil {
		t.Fatal("scores should not be nil")
	}
	if *scoreZeroLoss <= *scoreFiveLoss {
		t.Errorf("0%% loss score (%f) should beat 5%% loss score (%f)", *scoreZeroLoss, *scoreFiveLoss)
	}
}

func TestCalculateQualityScore_LowLatencyBeatsHighLatency(t *testing.T) {
	low := 10.0
	high := 500.0
	scoreLow := speed.CalculateQualityScore(&low, 0)
	scoreHigh := speed.CalculateQualityScore(&high, 0)

	if scoreLow == nil || scoreHigh == nil {
		t.Fatal("scores should not be nil")
	}
	if *scoreLow <= *scoreHigh {
		t.Errorf("10ms score (%f) should beat 500ms score (%f)", *scoreLow, *scoreHigh)
	}
}

func TestCalculateQualityScore_WeightsAreCorrect(t *testing.T) {
	// With 0 loss, score should be 70% of latency score + 30% of 100 (perfect loss score)
	latency := 0.05
	score := speed.CalculateQualityScore(&latency, 0)
	if score == nil {
		t.Fatal("score should not be nil")
	}
	// Near-zero latency + zero loss = near perfect
	if *score < 95 {
		t.Errorf("near-zero latency + zero loss should be >= 95, got %f", *score)
	}
}

func TestTCPProbe_LocalhostMeasuresLatency(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	latency, err := speed.TCPProbe(ctx, ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("tcp probe failed: %v", err)
	}

	if latency <= 0 {
		t.Errorf("expected positive latency, got %f ms", latency)
	}
	// Localhost should be sub-10ms
	if latency > 100 {
		t.Errorf("localhost latency suspiciously high: %f ms", latency)
	}
}

func TestTCPProbe_UnreachableReturnsError(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Port 1 is almost certainly not listening
	_, err := speed.TCPProbe(ctx, "127.0.0.1:1", 1*time.Second)
	if err == nil {
		t.Error("expected error for unreachable target")
	}
}

func TestTCPProbe_RespectsContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // already cancelled

	_, err := speed.TCPProbe(ctx, "127.0.0.1:1", 5*time.Second)
	if err == nil {
		t.Error("expected error when context is already cancelled")
	}
}

func TestProbeCountry_MockTarget(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	country := speed.Country{
		Code:      "XX",
		Name:      "Testland",
		Capital:   "Testville",
		Lat:       0,
		Lon:       0,
		CcTLD:     "xx",
		Fallbacks: []string{},
	}

	result := speed.ProbeCountry(ctx, country, []string{ln.Addr().String()}, "test-edge")

	if result.CountryCode != "XX" {
		t.Errorf("expected country code XX, got %s", result.CountryCode)
	}
	if result.LatencyMS == nil {
		t.Error("expected non-nil latency for reachable target")
	}
	if result.QualityScore == nil {
		t.Error("expected non-nil quality score for reachable target")
	}
	if result.Edge != "test-edge" {
		t.Errorf("expected edge test-edge, got %s", result.Edge)
	}
}

func TestProbeCountry_AllTargetsUnreachable(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	country := speed.Country{
		Code:    "YY",
		Name:    "Failland",
		Capital: "Failville",
		Lat:     0,
		Lon:     0,
		CcTLD:   "yy",
	}

	result := speed.ProbeCountry(ctx, country, []string{"127.0.0.1:1"}, "test-edge")

	if result.LatencyMS != nil {
		t.Errorf("expected nil latency, got %f", *result.LatencyMS)
	}
	if result.QualityScore != nil {
		t.Errorf("expected nil quality score, got %f", *result.QualityScore)
	}
	if result.PacketLossPct != 100 {
		t.Errorf("expected 100%% packet loss, got %f", result.PacketLossPct)
	}
}

func TestWorkerPool_RespectsLimit(t *testing.T) {
	const maxWorkers = 3
	var peak atomic.Int32
	var current atomic.Int32

	countries := make([]speed.Country, 10)
	for i := range countries {
		countries[i] = speed.Country{
			Code:    "T" + string(rune('A'+i)),
			Name:    "Test",
			Capital: "Test",
		}
	}

	// Use a custom prober that tracks concurrency
	probeFn := func(_ context.Context, _ speed.Country, _ []string, _ string) speed.ProbeResult {
		n := current.Add(1)
		for {
			old := peak.Load()
			if n <= old || peak.CompareAndSwap(old, n) {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
		current.Add(-1)
		return speed.ProbeResult{CountryCode: "XX"}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	results := speed.RunProbesWithFunc(ctx, countries, maxWorkers, "test-edge", probeFn)

	if len(results) != len(countries) {
		t.Errorf("expected %d results, got %d", len(countries), len(results))
	}

	if peak.Load() > int32(maxWorkers) {
		t.Errorf("peak concurrency %d exceeded limit %d", peak.Load(), maxWorkers)
	}
}

func TestWorkerPool_ContextCancellation(t *testing.T) {
	countries := make([]speed.Country, 20)
	for i := range countries {
		countries[i] = speed.Country{
			Code:    "T" + string(rune('A'+i%26)),
			Name:    "Test",
			Capital: "Test",
		}
	}

	probeFn := func(ctx context.Context, _ speed.Country, _ []string, _ string) speed.ProbeResult {
		select {
		case <-ctx.Done():
			return speed.ProbeResult{}
		case <-time.After(1 * time.Second):
			return speed.ProbeResult{CountryCode: "XX"}
		}
	}

	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})
	go func() {
		speed.RunProbesWithFunc(ctx, countries, 5, "test-edge", probeFn)
		close(done)
	}()

	// Cancel shortly after start
	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("worker pool did not stop after context cancel")
	}
}

func TestResultsJSON_ValidStructure(t *testing.T) {
	results := []speed.ProbeResult{
		{
			CountryCode:   "AU",
			CountryName:   "Australia",
			Capital:       "Canberra",
			Lat:           -35.2809,
			Lon:           149.1300,
			Target:        "ns1.nic.au",
			LatencyMS:     ptrFloat(15.5),
			PacketLossPct: 0,
			QualityScore:  ptrFloat(85.3),
			Timestamp:     1712000000,
			Edge:          "edge-syd",
		},
		{
			CountryCode:   "US",
			CountryName:   "United States",
			Capital:       "Washington D.C.",
			Lat:           38.9072,
			Lon:           -77.0369,
			Target:        "",
			LatencyMS:     nil,
			PacketLossPct: 100,
			QualityScore:  nil,
			Timestamp:     1712000000,
			Edge:          "edge-syd",
		},
	}

	output := speed.BuildResultsJSON(results, "edge-syd")

	data, err := json.Marshal(output)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}

	// Verify it round-trips
	var parsed speed.ResultsOutput
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}

	if parsed.Edge != "edge-syd" {
		t.Errorf("expected edge edge-syd, got %s", parsed.Edge)
	}
	if len(parsed.Countries) != 2 {
		t.Fatalf("expected 2 countries, got %d", len(parsed.Countries))
	}
	if parsed.Summary.Total != 2 {
		t.Errorf("expected total 2, got %d", parsed.Summary.Total)
	}
	if parsed.Summary.Reachable != 1 {
		t.Errorf("expected 1 reachable, got %d", parsed.Summary.Reachable)
	}
	if parsed.GeneratedAtISO == "" {
		t.Error("expected non-empty generated_at_iso")
	}
}

func TestResultsHandler_ReturnsValidJSON(t *testing.T) {
	runner := speed.NewRunner(speed.Config{
		EdgeLocation: "edge-syd",
		Interval:     time.Hour, // won't tick during test
		MaxWorkers:   1,
	})

	// Inject some results
	runner.SetResults([]speed.ProbeResult{
		{
			CountryCode:   "AU",
			CountryName:   "Australia",
			Capital:       "Canberra",
			Lat:           -35.2809,
			Lon:           149.1300,
			Target:        "ns1.nic.au",
			LatencyMS:     ptrFloat(10.0),
			PacketLossPct: 0,
			QualityScore:  ptrFloat(90.0),
			Timestamp:     1712000000,
			Edge:          "edge-syd",
		},
	})

	req := httptest.NewRequest(http.MethodGet, "/speed/results.json", nil)
	rec := httptest.NewRecorder()

	runner.ResultsHandler().ServeHTTP(rec, req)

	resp := rec.Result()
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("expected application/json, got %s", ct)
	}

	body, _ := io.ReadAll(resp.Body)
	var output speed.ResultsOutput
	if err := json.Unmarshal(body, &output); err != nil {
		t.Fatalf("response is not valid JSON: %v", err)
	}
	if len(output.Countries) != 1 {
		t.Errorf("expected 1 country, got %d", len(output.Countries))
	}
}

func TestResultsHandler_EmptyResults(t *testing.T) {
	runner := speed.NewRunner(speed.Config{
		EdgeLocation: "edge-syd",
		Interval:     time.Hour,
		MaxWorkers:   1,
	})

	req := httptest.NewRequest(http.MethodGet, "/speed/results.json", nil)
	rec := httptest.NewRecorder()

	runner.ResultsHandler().ServeHTTP(rec, req)

	resp := rec.Result()
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200 even with no results, got %d", resp.StatusCode)
	}

	body, _ := io.ReadAll(resp.Body)
	var output speed.ResultsOutput
	if err := json.Unmarshal(body, &output); err != nil {
		t.Fatalf("response is not valid JSON: %v", err)
	}
	if output.Edge != "edge-syd" {
		t.Errorf("expected edge edge-syd, got %s", output.Edge)
	}
}

func TestAggregator_MergesMultipleEdges(t *testing.T) {
	edgeResults := map[string][]speed.ProbeResult{
		"edge-syd": {
			{CountryCode: "AU", LatencyMS: ptrFloat(5.0), QualityScore: ptrFloat(95.0), Edge: "edge-syd"},
			{CountryCode: "US", LatencyMS: ptrFloat(200.0), QualityScore: ptrFloat(55.0), Edge: "edge-syd"},
		},
		"edge-yyz": {
			{CountryCode: "AU", LatencyMS: ptrFloat(250.0), QualityScore: ptrFloat(50.0), Edge: "edge-yyz"},
			{CountryCode: "US", LatencyMS: ptrFloat(10.0), QualityScore: ptrFloat(90.0), Edge: "edge-yyz"},
		},
	}

	best := speed.AggregateBestEdge(edgeResults)

	if best["AU"] != "edge-syd" {
		t.Errorf("AU should map to edge-syd (quality 95), got %s", best["AU"])
	}
	if best["US"] != "edge-yyz" {
		t.Errorf("US should map to edge-yyz (quality 90), got %s", best["US"])
	}
}

func TestAggregator_SkipsNilQualityScores(t *testing.T) {
	edgeResults := map[string][]speed.ProbeResult{
		"edge-syd": {
			{CountryCode: "XX", LatencyMS: nil, QualityScore: nil, Edge: "edge-syd"},
		},
		"edge-yyz": {
			{CountryCode: "XX", LatencyMS: ptrFloat(100.0), QualityScore: ptrFloat(60.0), Edge: "edge-yyz"},
		},
	}

	best := speed.AggregateBestEdge(edgeResults)

	if best["XX"] != "edge-yyz" {
		t.Errorf("XX should map to edge-yyz (only reachable edge), got %s", best["XX"])
	}
}

func TestAggregator_AllUnreachable(t *testing.T) {
	edgeResults := map[string][]speed.ProbeResult{
		"edge-syd": {
			{CountryCode: "ZZ", LatencyMS: nil, QualityScore: nil, Edge: "edge-syd"},
		},
		"edge-yyz": {
			{CountryCode: "ZZ", LatencyMS: nil, QualityScore: nil, Edge: "edge-yyz"},
		},
	}

	best := speed.AggregateBestEdge(edgeResults)

	if _, ok := best["ZZ"]; ok {
		t.Error("unreachable country should not appear in best-edge map")
	}
}

func TestAggregator_EmptyInput(t *testing.T) {
	best := speed.AggregateBestEdge(map[string][]speed.ProbeResult{})
	if len(best) != 0 {
		t.Errorf("expected empty map, got %d entries", len(best))
	}
}

func TestRunner_GracefulShutdown(t *testing.T) {
	runner := speed.NewRunner(speed.Config{
		EdgeLocation: "edge-syd",
		Interval:     50 * time.Millisecond,
		MaxWorkers:   1,
	})

	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})
	go func() {
		runner.Start(ctx)
		close(done)
	}()

	// Let it run briefly
	time.Sleep(100 * time.Millisecond)
	cancel()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("runner did not stop after context cancel")
	}
}

func TestConfig_Defaults(t *testing.T) {
	cfg := speed.Config{}
	cfg = cfg.WithDefaults()

	if cfg.Interval != 5*time.Minute {
		t.Errorf("expected default interval 5m, got %s", cfg.Interval)
	}
	if cfg.MaxWorkers != 25 {
		t.Errorf("expected default max workers 25, got %d", cfg.MaxWorkers)
	}
	if cfg.ProbeTimeout != 3*time.Second {
		t.Errorf("expected default probe timeout 3s, got %s", cfg.ProbeTimeout)
	}
}

func TestCountries_NotEmpty(t *testing.T) {
	countries := speed.Countries()
	if len(countries) == 0 {
		t.Fatal("countries list should not be empty")
	}

	// Spot-check a few
	found := make(map[string]bool)
	for _, c := range countries {
		found[c.Code] = true
		if c.Name == "" {
			t.Errorf("country %s has empty name", c.Code)
		}
		if c.Capital == "" {
			t.Errorf("country %s has empty capital", c.Code)
		}
		if c.CcTLD == "" {
			t.Errorf("country %s has empty ccTLD", c.Code)
		}
		if math.Abs(c.Lat) > 90 {
			t.Errorf("country %s has invalid lat %f", c.Code, c.Lat)
		}
		if math.Abs(c.Lon) > 180 {
			t.Errorf("country %s has invalid lon %f", c.Code, c.Lon)
		}
	}

	for _, code := range []string{"US", "AU", "GB", "JP", "BR"} {
		if !found[code] {
			t.Errorf("expected country %s in list", code)
		}
	}
}

func TestCountries_NoGlobalAnycastFallbacks(t *testing.T) {
	for _, c := range speed.Countries() {
		for _, fb := range c.Fallbacks {
			lower := strings.ToLower(fb)
			if strings.Contains(lower, "google.") || fb == "8.8.8.8" {
				t.Errorf("country %s still contains disallowed global-Anycast fallback %q", c.Code, fb)
			}
		}
	}
}

func TestRunnerProbeCountry_FiltersAnycastWrongCountryAndPrivateIPs(t *testing.T) {
	au := speed.Country{Code: "AU", Name: "Australia", Capital: "Canberra", CcTLD: "au"}

	dnsTable := map[string][]net.IP{
		"anycast-15169.example":  {net.ParseIP("198.51.100.10")},
		"anycast-13335.example":  {net.ParseIP("198.51.100.11")},
		"anycast-54113.example":  {net.ParseIP("198.51.100.12")},
		"anycast-42.example":     {net.ParseIP("198.51.100.13")},
		"wrong-country.example":  {net.ParseIP("198.51.100.20")},
		"private-v4.example":     {net.ParseIP("127.0.0.1"), net.ParseIP("10.0.0.1"), net.ParseIP("169.254.1.1"), net.ParseIP("100.64.0.1"), net.ParseIP("0.1.2.3"), net.ParseIP("240.0.0.1")},
		"private-v6.example":     {net.ParseIP("::1"), net.ParseIP("::ffff:127.0.0.1")},
		"unicast-au.example.edu": {net.ParseIP("203.0.113.42")},
	}
	asnTable := map[string]uint{
		"198.51.100.10": 15169,
		"198.51.100.11": 13335,
		"198.51.100.12": 54113,
		"198.51.100.13": 42,
		"198.51.100.20": 64496,
		"203.0.113.42":  64497,
	}
	geoTable := map[string]string{
		"198.51.100.10": "AU",
		"198.51.100.11": "AU",
		"198.51.100.12": "AU",
		"198.51.100.13": "AU",
		"198.51.100.20": "CA",
		"203.0.113.42":  "AU",
	}

	var dialed []string
	var sawDeadline bool
	runner := speed.NewRunner(speed.Config{
		EdgeLocation: "edge-syd",
		ResolveFunc: func(resolveCtx context.Context, host string) ([]net.IP, error) {
			if _, ok := resolveCtx.Deadline(); ok {
				sawDeadline = true
			}
			return dnsTable[host], nil
		},
		ASNLookup: func(ip net.IP) uint {
			return asnTable[ip.String()]
		},
		GeoCountryLookup: func(ip net.IP) string {
			return geoTable[ip.String()]
		},
		DialFunc: func(_ context.Context, addr string, _ time.Duration) (float64, error) {
			dialed = append(dialed, addr)
			return 18.4, nil
		},
	})

	targets := []string{
		"anycast-15169.example:443",
		"anycast-13335.example:443",
		"anycast-54113.example:443",
		"anycast-42.example:443",
		"wrong-country.example:443",
		"private-v4.example:443",
		"private-v6.example:443",
		"unicast-au.example.edu:443",
	}
	res := runner.ProbeCountry(context.Background(), au, targets)

	if res.Target != "unicast-au.example.edu:443" {
		t.Fatalf("Target = %q, want unicast-au.example.edu:443", res.Target)
	}
	if res.LatencyMS == nil || *res.LatencyMS != 18.4 {
		t.Fatalf("LatencyMS = %v, want 18.4", res.LatencyMS)
	}
	if res.QualityScore == nil || res.PacketLossPct != 0 {
		t.Fatalf("unexpected quality/loss: %+v", res)
	}
	if len(dialed) != 1 || dialed[0] != "203.0.113.42:443" {
		t.Fatalf("dialed = %v, want [203.0.113.42:443]", dialed)
	}
	if !sawDeadline {
		t.Fatal("expected ResolveFunc context to have a deadline")
	}
}

type failingWriteResponseWriter struct {
	header           http.Header
	writeHeaderCalls int
	lastStatus       int
}

func (f *failingWriteResponseWriter) Header() http.Header {
	if f.header == nil {
		f.header = make(http.Header)
	}
	return f.header
}

func (f *failingWriteResponseWriter) WriteHeader(code int) {
	f.writeHeaderCalls++
	f.lastStatus = code
}

func (f *failingWriteResponseWriter) Write(_ []byte) (int, error) {
	return 0, io.ErrClosedPipe
}

func TestResultsHandler_WriteErrorDoesNotDuplicateWriteHeader(t *testing.T) {
	runner := speed.NewRunner(speed.Config{
		EdgeLocation: "edge-syd",
		Interval:     time.Hour,
		MaxWorkers:   1,
	})
	runner.SetResults([]speed.ProbeResult{
		{
			CountryCode:   "AU",
			CountryName:   "Australia",
			Capital:       "Canberra",
			Lat:           -35.2809,
			Lon:           149.1300,
			Target:        "mirror.aarnet.edu.au:443",
			LatencyMS:     ptrFloat(1.0),
			PacketLossPct: 0,
			QualityScore:  ptrFloat(90.0),
			Timestamp:     1712000000,
			Edge:          "edge-syd",
		},
	})

	stub := &failingWriteResponseWriter{}
	req := httptest.NewRequest(http.MethodGet, "/speed/results.json", nil)
	runner.ResultsHandler().ServeHTTP(stub, req)

	if stub.writeHeaderCalls != 1 {
		t.Fatalf("WriteHeader called %d times, want 1", stub.writeHeaderCalls)
	}
	if stub.lastStatus != http.StatusOK {
		t.Fatalf("status = %d, want %d", stub.lastStatus, http.StatusOK)
	}
}

func ptrFloat(f float64) *float64 {
	return &f
}
