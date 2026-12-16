package pipeline_test

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/flaron-cdn/flaron/internal/pipeline"
	"github.com/flaron-cdn/flaron/internal/pipeline/cond"
)

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func newTestPipeline(t *testing.T, stages []pipeline.Stage, opts ...pipeline.Option) *pipeline.Pipeline {
	t.Helper()
	opts = append([]pipeline.Option{pipeline.WithLogger(quietLogger())}, opts...)
	return pipeline.New(stages, opts...)
}

// terminalOK is a handler that writes a fixed 200 OK body.
func terminalOK(body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, body)
	})
}

func do(t *testing.T, h http.Handler, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(method, target, nil)
	h.ServeHTTP(rr, req)
	return rr
}

// T1.19: State is accessible from context and persists across middlewares.
func TestStateAccessibleFromContext(t *testing.T) {
	var sawState bool
	stages := []pipeline.Stage{{
		Name: "probe",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if pipeline.FromContext(r.Context()) != nil {
					sawState = true
				}
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := newTestPipeline(t, stages)
	h := p.Handler(terminalOK("ok"))

	do(t, h, http.MethodGet, "http://example.test/")

	if !sawState {
		t.Fatal("expected state to be present in context, got nil")
	}
}

// T1.20: RegisterHook rejects invalid inputs.
func TestRegisterHookValidation(t *testing.T) {
	cases := []struct {
		name string
		hook pipeline.Hook
		want error
	}{
		{"empty name", pipeline.Hook{Owner: "o", Phase: pipeline.PhaseResponseDone, Fn: func(*pipeline.ResponseSnapshot) error { return nil }}, pipeline.ErrHookNameEmpty},
		{"empty owner", pipeline.Hook{Name: "n", Phase: pipeline.PhaseResponseDone, Fn: func(*pipeline.ResponseSnapshot) error { return nil }}, pipeline.ErrHookOwnerEmpty},
		{"nil fn", pipeline.Hook{Name: "n", Owner: "o", Phase: pipeline.PhaseResponseDone}, pipeline.ErrHookFnNil},
		{"invalid phase", pipeline.Hook{Name: "n", Owner: "o", Phase: 0, Fn: func(*pipeline.ResponseSnapshot) error { return nil }}, pipeline.ErrHookPhaseInvalid},
		{"priority negative", pipeline.Hook{Name: "n", Owner: "o", Phase: pipeline.PhaseResponseDone, Priority: -1, Fn: func(*pipeline.ResponseSnapshot) error { return nil }}, pipeline.ErrHookPriorityOutOfRange},
		{"priority too high", pipeline.Hook{Name: "n", Owner: "o", Phase: pipeline.PhaseResponseDone, Priority: 100, Fn: func(*pipeline.ResponseSnapshot) error { return nil }}, pipeline.ErrHookPriorityOutOfRange},
	}

	var registerErr error
	stages := []pipeline.Stage{{
		Name: "reg",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				for _, tc := range cases {
					err := state.RegisterHook(tc.hook)
					if err != tc.want {
						registerErr = fmt.Errorf("%s: got %v, want %v", tc.name, err, tc.want)
					}
				}
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := newTestPipeline(t, stages)
	h := p.Handler(terminalOK("ok"))

	do(t, h, http.MethodGet, "http://example.test/")

	if registerErr != nil {
		t.Fatal(registerErr)
	}
}

// T1.21: Hooks fire in priority order with correct tie-breaking (FIFO <50, FILO >=50).
func TestHookOrderingFIFOAndFILO(t *testing.T) {
	var order []string
	record := func(label string) pipeline.HookFn {
		return func(*pipeline.ResponseSnapshot) error {
			order = append(order, label)
			return nil
		}
	}

	stages := []pipeline.Stage{{
		Name: "reg",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())

				must := func(h pipeline.Hook) {
					if err := state.RegisterHook(h); err != nil {
						t.Fatalf("register %s: %v", h.Name, err)
					}
				}

				must(pipeline.Hook{Name: "A1", Owner: "o", Phase: pipeline.PhaseResponseDone, Priority: 10, Fn: record("A1")})
				must(pipeline.Hook{Name: "A2", Owner: "o", Phase: pipeline.PhaseResponseDone, Priority: 10, Fn: record("A2")})
				must(pipeline.Hook{Name: "A3", Owner: "o", Phase: pipeline.PhaseResponseDone, Priority: 10, Fn: record("A3")})

				must(pipeline.Hook{Name: "B1", Owner: "o", Phase: pipeline.PhaseResponseDone, Priority: 70, Fn: record("B1")})
				must(pipeline.Hook{Name: "B2", Owner: "o", Phase: pipeline.PhaseResponseDone, Priority: 70, Fn: record("B2")})
				must(pipeline.Hook{Name: "B3", Owner: "o", Phase: pipeline.PhaseResponseDone, Priority: 70, Fn: record("B3")})

				must(pipeline.Hook{Name: "ZZ", Owner: "o", Phase: pipeline.PhaseResponseDone, Priority: 5, Fn: record("ZZ")})

				next.ServeHTTP(w, r)
			})
		},
	}}
	p := newTestPipeline(t, stages)
	h := p.Handler(terminalOK("ok"))

	do(t, h, http.MethodGet, "http://example.test/")

	want := []string{"ZZ", "A1", "A2", "A3", "B3", "B2", "B1"}
	if !stringsEqual(order, want) {
		t.Fatalf("order = %v, want %v", order, want)
	}
}

// T1.22: Panicking hooks do not abort drain. All other hooks run.
func TestHookPanicContained(t *testing.T) {
	var ran []string
	stages := []pipeline.Stage{{
		Name: "reg",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())

				_ = state.RegisterHook(pipeline.Hook{
					Name: "good1", Owner: "o", Phase: pipeline.PhaseResponseDone, Priority: 10,
					Fn: func(*pipeline.ResponseSnapshot) error { ran = append(ran, "good1"); return nil },
				})
				_ = state.RegisterHook(pipeline.Hook{
					Name: "boom", Owner: "o", Phase: pipeline.PhaseResponseDone, Priority: 20,
					Fn: func(*pipeline.ResponseSnapshot) error { panic("kaboom") },
				})
				_ = state.RegisterHook(pipeline.Hook{
					Name: "good2", Owner: "o", Phase: pipeline.PhaseResponseDone, Priority: 30,
					Fn: func(*pipeline.ResponseSnapshot) error { ran = append(ran, "good2"); return nil },
				})
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := newTestPipeline(t, stages)
	h := p.Handler(terminalOK("ok"))

	rr := do(t, h, http.MethodGet, "http://example.test/")

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	if !stringsEqual(ran, []string{"good1", "good2"}) {
		t.Fatalf("ran = %v, want [good1 good2]", ran)
	}
}

// T1.23: Condition predicates gate execution.
func TestHookConditionGate(t *testing.T) {
	var fired bool
	stages := []pipeline.Stage{{
		Name: "reg",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				_ = state.RegisterHook(pipeline.Hook{
					Name: "only5xx", Owner: "o", Phase: pipeline.PhaseResponseDone, Priority: 20,
					Cond: cond.OnStatus5xx(),
					Fn:   func(*pipeline.ResponseSnapshot) error { fired = true; return nil },
				})
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := newTestPipeline(t, stages)
	h := p.Handler(terminalOK("ok"))

	do(t, h, http.MethodGet, "http://example.test/")

	if fired {
		t.Fatal("condition OnStatus5xx should not have fired on 200 OK")
	}
}

// T1.24: Hooks registered after the phase drains return ErrHookPhaseDrained.
func TestRegisterAfterDrain(t *testing.T) {
	var lateErr error
	captured := make(chan *pipeline.State, 1)
	stages := []pipeline.Stage{{
		Name: "capture",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				captured <- pipeline.FromContext(r.Context())
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := newTestPipeline(t, stages)
	h := p.Handler(terminalOK("ok"))

	do(t, h, http.MethodGet, "http://example.test/")

	state := <-captured
	lateErr = state.RegisterHook(pipeline.Hook{
		Name: "late", Owner: "o", Phase: pipeline.PhaseResponseDone, Priority: 10,
		Fn: func(*pipeline.ResponseSnapshot) error { return nil },
	})
	if lateErr != pipeline.ErrHookPhaseDrained {
		t.Fatalf("want ErrHookPhaseDrained, got %v", lateErr)
	}
}

// T1.25: Static hooks run in deterministic FIFO order regardless of priority.
func TestStaticHookOrdering(t *testing.T) {
	var order []string
	record := func(label string) pipeline.HookFn {
		return func(*pipeline.ResponseSnapshot) error {
			order = append(order, label)
			return nil
		}
	}
	p := pipeline.New(nil,
		pipeline.WithLogger(quietLogger()),
		pipeline.WithStaticHook(pipeline.Hook{
			Name: "first", Owner: "sys", Phase: pipeline.PhaseResponseDone, Priority: 80,
			Fn: record("first"),
		}),
		pipeline.WithStaticHook(pipeline.Hook{
			Name: "second", Owner: "sys", Phase: pipeline.PhaseResponseDone, Priority: 80,
			Fn: record("second"),
		}),
		pipeline.WithStaticHook(pipeline.Hook{
			Name: "third", Owner: "sys", Phase: pipeline.PhaseResponseDone, Priority: 80,
			Fn: record("third"),
		}),
	)
	h := p.Handler(terminalOK("ok"))

	do(t, h, http.MethodGet, "http://example.test/")

	if !stringsEqual(order, []string{"first", "second", "third"}) {
		t.Fatalf("static order = %v, want [first second third]", order)
	}
}

// Static hooks run before dynamic hooks at the same priority.
func TestStaticHooksBeforeDynamicAtSamePriority(t *testing.T) {
	var order []string
	record := func(label string) pipeline.HookFn {
		return func(*pipeline.ResponseSnapshot) error {
			order = append(order, label)
			return nil
		}
	}

	stages := []pipeline.Stage{{
		Name: "dyn",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				_ = state.RegisterHook(pipeline.Hook{
					Name: "dyn1", Owner: "o", Phase: pipeline.PhaseResponseDone, Priority: 80,
					Fn: record("dyn1"),
				})
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := pipeline.New(stages,
		pipeline.WithLogger(quietLogger()),
		pipeline.WithStaticHook(pipeline.Hook{
			Name: "sta1", Owner: "sys", Phase: pipeline.PhaseResponseDone, Priority: 80,
			Fn: record("sta1"),
		}),
	)
	h := p.Handler(terminalOK("ok"))

	do(t, h, http.MethodGet, "http://example.test/")

	if !stringsEqual(order, []string{"sta1", "dyn1"}) {
		t.Fatalf("order = %v, want [sta1 dyn1]", order)
	}
}

// T1.26: Body capture records body up to the configured limit.
func TestBodyCapture(t *testing.T) {
	const body = "hello world payload"

	var captured []byte
	var capped bool

	stages := []pipeline.Stage{{
		Name: "setup",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				pipeline.WithBodyCapture(state, 1024)
				_ = state.RegisterHook(pipeline.Hook{
					Name: "cap", Owner: "o", Phase: pipeline.PhaseResponseDone, Priority: 80,
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						b, c := snap.Body()
						captured = append(captured, b...)
						capped = c
						return nil
					},
				})
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := newTestPipeline(t, stages)
	h := p.Handler(terminalOK(body))

	do(t, h, http.MethodGet, "http://example.test/")

	if !bytes.Equal(captured, []byte(body)) {
		t.Fatalf("captured = %q, want %q", captured, body)
	}
	if capped {
		t.Fatal("capped should be false for body under limit")
	}
}

func TestBodyCaptureRespectsLimit(t *testing.T) {
	const body = "0123456789abcdef"

	var captured []byte
	var capped bool

	stages := []pipeline.Stage{{
		Name: "setup",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				pipeline.WithBodyCapture(state, 5)
				_ = state.RegisterHook(pipeline.Hook{
					Name: "cap", Owner: "o", Phase: pipeline.PhaseResponseDone, Priority: 80,
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						b, c := snap.Body()
						captured = append(captured, b...)
						capped = c
						return nil
					},
				})
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := newTestPipeline(t, stages)
	h := p.Handler(terminalOK(body))

	do(t, h, http.MethodGet, "http://example.test/")

	if !bytes.Equal(captured, []byte("01234")) {
		t.Fatalf("captured = %q, want %q", captured, "01234")
	}
	if !capped {
		t.Fatal("capped should be true when body exceeds limit")
	}
}

// Generator detection: MarkCurrent + terminal WriteHeader wins.
func TestGeneratorDetection(t *testing.T) {
	var seen string
	stages := []pipeline.Stage{
		{
			Name: "corona",
			Wrap: func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					state := pipeline.FromContext(r.Context())
					_ = state.RegisterHook(pipeline.Hook{
						Name: "obs", Owner: "o", Phase: pipeline.PhaseResponseDone, Priority: 10,
						Fn: func(snap *pipeline.ResponseSnapshot) error {
							seen = snap.Generator()
							return nil
						},
					})
					next.ServeHTTP(w, r)
				})
			},
		},
		{
			Name: "proxy",
			Wrap: func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					state := pipeline.FromContext(r.Context())
					state.MarkCurrent("proxy")
					w.WriteHeader(http.StatusOK)
					_, _ = io.WriteString(w, "proxied")
				})
			},
		},
	}
	p := newTestPipeline(t, stages)
	h := p.Handler(terminalOK("fallthrough"))

	do(t, h, http.MethodGet, "http://example.test/")

	if seen != "proxy" {
		t.Fatalf("generator = %q, want %q", seen, "proxy")
	}
}

// Header hook can mutate status before it is sent.
func TestHeaderHookMutatesStatus(t *testing.T) {
	stages := []pipeline.Stage{{
		Name: "mutate",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				_ = state.RegisterHook(pipeline.Hook{
					Name: "teapot", Owner: "o", Phase: pipeline.PhaseResponseHeaders, Priority: 20,
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						snap.Headers().Set("X-Test", "yes")
						snap.SetStatus(http.StatusTeapot)
						return nil
					},
				})
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := newTestPipeline(t, stages)
	h := p.Handler(terminalOK("ok"))

	rr := do(t, h, http.MethodGet, "http://example.test/")

	if rr.Code != http.StatusTeapot {
		t.Fatalf("status = %d, want %d", rr.Code, http.StatusTeapot)
	}
	if rr.Header().Get("X-Test") != "yes" {
		t.Fatalf("X-Test header = %q, want yes", rr.Header().Get("X-Test"))
	}
}

// Fall-through safety net: if no middleware writes, the pipeline emits 502.
func TestFallthroughSafetyNet(t *testing.T) {
	silent := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	p := newTestPipeline(t, nil)
	h := p.Handler(silent)

	rr := do(t, h, http.MethodGet, "http://example.test/")

	if rr.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want %d", rr.Code, http.StatusBadGateway)
	}
	if !strings.Contains(rr.Body.String(), "generator returned without writing") {
		t.Fatalf("body = %q, missing safety-net message", rr.Body.String())
	}
}

// Both phases drain, once each.
func TestBothPhasesDrainOnce(t *testing.T) {
	var headerCount, doneCount atomic.Int32
	stages := []pipeline.Stage{{
		Name: "reg",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				_ = state.RegisterHook(pipeline.Hook{
					Name: "h", Owner: "o", Phase: pipeline.PhaseResponseHeaders, Priority: 10,
					Fn: func(*pipeline.ResponseSnapshot) error { headerCount.Add(1); return nil },
				})
				_ = state.RegisterHook(pipeline.Hook{
					Name: "d", Owner: "o", Phase: pipeline.PhaseResponseDone, Priority: 10,
					Fn: func(*pipeline.ResponseSnapshot) error { doneCount.Add(1); return nil },
				})
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := newTestPipeline(t, stages)
	h := p.Handler(terminalOK("ok"))

	do(t, h, http.MethodGet, "http://example.test/")

	if headerCount.Load() != 1 {
		t.Fatalf("header drain count = %d, want 1", headerCount.Load())
	}
	if doneCount.Load() != 1 {
		t.Fatalf("done drain count = %d, want 1", doneCount.Load())
	}
}

// Hook that returns an error is recorded but drain continues.
func TestHookErrorNonFatal(t *testing.T) {
	var after bool
	stages := []pipeline.Stage{{
		Name: "reg",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				_ = state.RegisterHook(pipeline.Hook{
					Name: "bad", Owner: "o", Phase: pipeline.PhaseResponseDone, Priority: 10,
					Fn: func(*pipeline.ResponseSnapshot) error { return fmt.Errorf("nope") },
				})
				_ = state.RegisterHook(pipeline.Hook{
					Name: "ok", Owner: "o", Phase: pipeline.PhaseResponseDone, Priority: 20,
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						after = true
						if len(snap.FailedHooks()) != 1 || snap.FailedHooks()[0] != "bad" {
							return fmt.Errorf("failed hooks = %v", snap.FailedHooks())
						}
						return nil
					},
				})
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := newTestPipeline(t, stages)
	h := p.Handler(terminalOK("ok"))

	do(t, h, http.MethodGet, "http://example.test/")

	if !after {
		t.Fatal("second hook should have run after first returned error")
	}
}

// Benchmark: no hooks registered.
func BenchmarkPipelineNoHooks(b *testing.B) {
	p := pipeline.New(nil, pipeline.WithLogger(quietLogger()))
	h := p.Handler(terminalOK("ok"))
	req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
	}
}

// Benchmark: 5 dynamic hooks registered + drained per request.
func BenchmarkPipelineFiveHooks(b *testing.B) {
	stages := []pipeline.Stage{{
		Name: "reg",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				noop := func(*pipeline.ResponseSnapshot) error { return nil }
				for i := 0; i < 5; i++ {
					_ = state.RegisterHook(pipeline.Hook{
						Name:     fmt.Sprintf("h%d", i),
						Owner:    "o",
						Phase:    pipeline.PhaseResponseDone,
						Priority: 10 + i,
						Fn:       noop,
					})
				}
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := pipeline.New(stages, pipeline.WithLogger(quietLogger()))
	h := p.Handler(terminalOK("ok"))
	req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
	}
}

func stringsEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
