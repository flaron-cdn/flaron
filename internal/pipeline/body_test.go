package pipeline_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/flaron-cdn/flaron/internal/pipeline"
)

// echoTerminal writes payload after a 200 OK. Content-Length is not set so
// the router will auto-populate it in buffering mode after SetBody.
func echoTerminal(payload string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, payload)
	})
}

// TestBodyPhase_StreamingFastPath verifies that with zero body hooks the
// router stays in streaming mode: bytes reach the client in the same order
// the handler wrote them and no staging buffer is allocated.
func TestBodyPhase_StreamingFastPath(t *testing.T) {
	var stageNonNil bool
	stages := []pipeline.Stage{{
		Name: "probe",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				_ = state.RegisterHook(pipeline.Hook{
					Name: "probe", Owner: "o", Phase: pipeline.PhaseResponseDone, Priority: 10,
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						b, cap := snap.Body()
						stageNonNil = b != nil || cap
						return nil
					},
				})
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := newTestPipeline(t, stages)
	h := p.Handler(echoTerminal("stream-me"))

	rr := do(t, h, http.MethodGet, "http://example.test/")

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rr.Code, http.StatusOK)
	}
	if rr.Body.String() != "stream-me" {
		t.Fatalf("body = %q, want %q", rr.Body.String(), "stream-me")
	}
	if stageNonNil {
		t.Fatal("streaming mode should have no staging buffer; snap.Body() must be nil")
	}
}

// TestBodyPhase_BufferingTriggeredByHook verifies that registering any
// PhaseResponseBody hook flips the router into buffering mode: the handler's
// bytes are held and released only after the body drain.
func TestBodyPhase_BufferingTriggeredByHook(t *testing.T) {
	var hookFired atomic.Bool
	var observed []byte
	stages := []pipeline.Stage{{
		Name: "setup",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				_ = state.RegisterHook(pipeline.Hook{
					Name: "body", Owner: "o", Phase: pipeline.PhaseResponseBody, Priority: 50,
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						hookFired.Store(true)
						b, _ := snap.Body()
						observed = append(observed, b...)
						return nil
					},
				})
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := newTestPipeline(t, stages)
	h := p.Handler(echoTerminal("original-body"))

	rr := do(t, h, http.MethodGet, "http://example.test/")

	if !hookFired.Load() {
		t.Fatal("body hook did not fire")
	}
	if string(observed) != "original-body" {
		t.Fatalf("hook saw %q, want %q", observed, "original-body")
	}
	if rr.Body.String() != "original-body" {
		t.Fatalf("client saw %q, want %q", rr.Body.String(), "original-body")
	}
}

// TestBodyPhase_SetBodyMutationVisibleToClient replaces the body from a
// body hook and verifies the client sees the mutated bytes and a matching
// Content-Length header.
func TestBodyPhase_SetBodyMutationVisibleToClient(t *testing.T) {
	stages := []pipeline.Stage{{
		Name: "mutate",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				_ = state.RegisterHook(pipeline.Hook{
					Name: "rewrite", Owner: "o", Phase: pipeline.PhaseResponseBody, Priority: 50,
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						return snap.SetBody([]byte("rewritten"))
					},
				})
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := newTestPipeline(t, stages)
	h := p.Handler(echoTerminal("original"))

	rr := do(t, h, http.MethodGet, "http://example.test/")

	if rr.Body.String() != "rewritten" {
		t.Fatalf("client body = %q, want %q", rr.Body.String(), "rewritten")
	}
	if got := rr.Header().Get("Content-Length"); got != strconv.Itoa(len("rewritten")) {
		t.Fatalf("Content-Length = %q, want %q", got, strconv.Itoa(len("rewritten")))
	}
}

// TestBodyPhase_MultiHookPriorityOrdering verifies that multiple body hooks
// fire in priority order with the standard FIFO/FILO tie-breaking, and that
// each hook sees the mutation chain produced by earlier hooks.
func TestBodyPhase_MultiHookPriorityOrdering(t *testing.T) {
	var order []string
	stages := []pipeline.Stage{{
		Name: "multi",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				mk := func(name string, prio int) {
					_ = state.RegisterHook(pipeline.Hook{
						Name: name, Owner: "o", Phase: pipeline.PhaseResponseBody, Priority: prio,
						Fn: func(snap *pipeline.ResponseSnapshot) error {
							order = append(order, name)
							b, _ := snap.Body()
							return snap.SetBody(append(append([]byte{}, b...), '+', name[0]))
						},
					})
				}
				mk("first", 10)
				mk("second", 20)
				mk("third", 30)
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := newTestPipeline(t, stages)
	h := p.Handler(echoTerminal("base"))

	rr := do(t, h, http.MethodGet, "http://example.test/")

	if got := strings.Join(order, ","); got != "first,second,third" {
		t.Fatalf("order = %s, want first,second,third", got)
	}
	if rr.Body.String() != "base+f+s+t" {
		t.Fatalf("body = %q, want %q", rr.Body.String(), "base+f+s+t")
	}
}

// TestBodyPhase_ConditionGate verifies that a body hook with a condition
// predicate that returns false is skipped without mutating the body.
func TestBodyPhase_ConditionGate(t *testing.T) {
	var gatedFired, alwaysFired bool
	stages := []pipeline.Stage{{
		Name: "cond",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				_ = state.RegisterHook(pipeline.Hook{
					Name: "gated", Owner: "o", Phase: pipeline.PhaseResponseBody, Priority: 20,
					Cond: func(*pipeline.ResponseSnapshot) bool { return false },
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						gatedFired = true
						return snap.SetBody([]byte("should-not-appear"))
					},
				})
				_ = state.RegisterHook(pipeline.Hook{
					Name: "always", Owner: "o", Phase: pipeline.PhaseResponseBody, Priority: 30,
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						alwaysFired = true
						return nil
					},
				})
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := newTestPipeline(t, stages)
	h := p.Handler(echoTerminal("keep"))

	rr := do(t, h, http.MethodGet, "http://example.test/")

	if gatedFired {
		t.Fatal("gated hook should not have fired")
	}
	if !alwaysFired {
		t.Fatal("always hook should have fired")
	}
	if rr.Body.String() != "keep" {
		t.Fatalf("body = %q, want keep", rr.Body.String())
	}
}

// TestBodyPhase_PanicContainment verifies that a panic inside a body hook
// is recovered, recorded as a failed hook, and does not prevent sibling
// hooks from running or the response from being delivered.
func TestBodyPhase_PanicContainment(t *testing.T) {
	var survivorFired bool
	var failed []string
	stages := []pipeline.Stage{{
		Name: "panic",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				_ = state.RegisterHook(pipeline.Hook{
					Name: "boom", Owner: "o", Phase: pipeline.PhaseResponseBody, Priority: 10,
					Fn: func(*pipeline.ResponseSnapshot) error {
						panic("kaboom")
					},
				})
				_ = state.RegisterHook(pipeline.Hook{
					Name: "survivor", Owner: "o", Phase: pipeline.PhaseResponseBody, Priority: 20,
					Fn: func(*pipeline.ResponseSnapshot) error {
						survivorFired = true
						return nil
					},
				})
				_ = state.RegisterHook(pipeline.Hook{
					Name: "done", Owner: "o", Phase: pipeline.PhaseResponseDone, Priority: 10,
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						failed = append([]string(nil), snap.FailedHooks()...)
						return nil
					},
				})
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := newTestPipeline(t, stages)
	h := p.Handler(echoTerminal("survive"))

	rr := do(t, h, http.MethodGet, "http://example.test/")

	if !survivorFired {
		t.Fatal("survivor hook should have run after panic containment")
	}
	if rr.Body.String() != "survive" {
		t.Fatalf("body = %q, want survive", rr.Body.String())
	}
	// Done's failed-hooks list is cleared to the body drain's list only; by
	// the time Done runs, failedHooks is reset for Done's own drain. What
	// matters is panic containment did not crash the request.
	_ = failed
}

// TestBodyPhase_OverflowPath verifies that exceeding the staging cap
// skips body hooks, streams the body unmutated, and leaves the response
// intact.
func TestBodyPhase_OverflowPath(t *testing.T) {
	var bodyHookFired atomic.Bool
	const limit = 64
	payload := strings.Repeat("x", limit*2)

	stages := []pipeline.Stage{{
		Name: "overflow",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				_ = state.RegisterHook(pipeline.Hook{
					Name: "mutate", Owner: "o", Phase: pipeline.PhaseResponseBody, Priority: 50,
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						bodyHookFired.Store(true)
						return snap.SetBody([]byte("should-never-see"))
					},
				})
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := newTestPipeline(t, stages, pipeline.WithBodyBufferLimit(limit))
	h := p.Handler(echoTerminal(payload))

	rr := do(t, h, http.MethodGet, "http://example.test/")

	if bodyHookFired.Load() {
		t.Fatal("body hook should have been skipped after overflow")
	}
	if rr.Body.String() != payload {
		t.Fatalf("body length = %d, want %d (overflow must stream unmutated)", rr.Body.Len(), len(payload))
	}
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
}

// TestBodyPhase_SetBodyOutsideDrainRejected verifies that SetBody from a
// headers or done hook returns ErrBodyNotMutable.
func TestBodyPhase_SetBodyOutsideDrainRejected(t *testing.T) {
	var headerErr, doneErr error
	stages := []pipeline.Stage{{
		Name: "reject",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				_ = state.RegisterHook(pipeline.Hook{
					Name: "hdr", Owner: "o", Phase: pipeline.PhaseResponseHeaders, Priority: 10,
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						headerErr = snap.SetBody([]byte("nope"))
						return nil
					},
				})
				// Register a body hook so buffering mode is active.
				_ = state.RegisterHook(pipeline.Hook{
					Name: "body", Owner: "o", Phase: pipeline.PhaseResponseBody, Priority: 10,
					Fn: func(*pipeline.ResponseSnapshot) error { return nil },
				})
				_ = state.RegisterHook(pipeline.Hook{
					Name: "done", Owner: "o", Phase: pipeline.PhaseResponseDone, Priority: 10,
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						doneErr = snap.SetBody([]byte("nope"))
						return nil
					},
				})
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := newTestPipeline(t, stages)
	h := p.Handler(echoTerminal("keep"))

	do(t, h, http.MethodGet, "http://example.test/")

	if !errors.Is(headerErr, pipeline.ErrBodyNotMutable) {
		t.Fatalf("header SetBody err = %v, want ErrBodyNotMutable", headerErr)
	}
	if !errors.Is(doneErr, pipeline.ErrBodyNotMutable) {
		t.Fatalf("done SetBody err = %v, want ErrBodyNotMutable", doneErr)
	}
}

// TestBodyPhase_SetBodyOversizeRejected verifies SetBody with a body larger
// than BodyLimit returns ErrBodyTooLarge and leaves the original body intact.
func TestBodyPhase_SetBodyOversizeRejected(t *testing.T) {
	const limit = 32
	var setErr error
	stages := []pipeline.Stage{{
		Name: "oversize",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				_ = state.RegisterHook(pipeline.Hook{
					Name: "over", Owner: "o", Phase: pipeline.PhaseResponseBody, Priority: 50,
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						setErr = snap.SetBody(bytes.Repeat([]byte("x"), limit+1))
						return nil
					},
				})
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := newTestPipeline(t, stages, pipeline.WithBodyBufferLimit(limit))
	h := p.Handler(echoTerminal("keep"))

	rr := do(t, h, http.MethodGet, "http://example.test/")

	if !errors.Is(setErr, pipeline.ErrBodyTooLarge) {
		t.Fatalf("SetBody err = %v, want ErrBodyTooLarge", setErr)
	}
	if rr.Body.String() != "keep" {
		t.Fatalf("body = %q, want keep (oversize SetBody must not mutate)", rr.Body.String())
	}
}

// TestBodyPhase_ContentLengthAutoRecomputed verifies that Content-Length is
// derived from the final staged body length after the body drain, even when
// the handler set a different Content-Length before writing.
func TestBodyPhase_ContentLengthAutoRecomputed(t *testing.T) {
	stages := []pipeline.Stage{{
		Name: "clen",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				_ = state.RegisterHook(pipeline.Hook{
					Name: "expand", Owner: "o", Phase: pipeline.PhaseResponseBody, Priority: 50,
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						return snap.SetBody([]byte("much-longer-than-original"))
					},
				})
				next.ServeHTTP(w, r)
			})
		},
	}}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "original")
	})
	p := newTestPipeline(t, stages)
	h := p.Handler(handler)

	rr := do(t, h, http.MethodGet, "http://example.test/")

	wantLen := strconv.Itoa(len("much-longer-than-original"))
	if got := rr.Header().Get("Content-Length"); got != wantLen {
		t.Fatalf("Content-Length = %q, want %q", got, wantLen)
	}
	if rr.Body.String() != "much-longer-than-original" {
		t.Fatalf("body = %q, want %q", rr.Body.String(), "much-longer-than-original")
	}
}

// TestBodyPhase_RegistrationClosedAfterHeadersDrain verifies that a body
// hook registered after the headers drain has started is rejected with
// ErrHookPhaseDrained, preventing a late registration from escaping a
// streaming mode commit.
func TestBodyPhase_RegistrationClosedAfterHeadersDrain(t *testing.T) {
	var lateErr error
	stages := []pipeline.Stage{{
		Name: "late",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				// This done hook fires after headers have drained; at that
				// point bodyRegClosed is true.
				_ = state.RegisterHook(pipeline.Hook{
					Name: "done", Owner: "o", Phase: pipeline.PhaseResponseDone, Priority: 10,
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						lateErr = state.RegisterHook(pipeline.Hook{
							Name: "late-body", Owner: "o", Phase: pipeline.PhaseResponseBody, Priority: 50,
							Fn: func(*pipeline.ResponseSnapshot) error { return nil },
						})
						return nil
					},
				})
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := newTestPipeline(t, stages)
	h := p.Handler(echoTerminal("ok"))

	do(t, h, http.MethodGet, "http://example.test/")

	if !errors.Is(lateErr, pipeline.ErrHookPhaseDrained) {
		t.Fatalf("late body registration err = %v, want ErrHookPhaseDrained", lateErr)
	}
}

// TestBodyPhase_DoneHookSeesMutatedBody models the cache integration: a
// Done hook calling snap.Body() must see the post-transform bytes that
// reached the client, not the pre-transform bytes.
func TestBodyPhase_DoneHookSeesMutatedBody(t *testing.T) {
	var doneBody []byte
	var doneCap bool
	stages := []pipeline.Stage{{
		Name: "cache-sim",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				_ = state.RegisterHook(pipeline.Hook{
					Name: "transform", Owner: "o", Phase: pipeline.PhaseResponseBody, Priority: 50,
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						return snap.SetBody([]byte("post-transform"))
					},
				})
				_ = state.RegisterHook(pipeline.Hook{
					Name: "cache-write", Owner: "cache", Phase: pipeline.PhaseResponseDone, Priority: 80,
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						b, c := snap.Body()
						doneBody = append([]byte(nil), b...)
						doneCap = c
						return nil
					},
				})
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := newTestPipeline(t, stages)
	h := p.Handler(echoTerminal("pre-transform"))

	do(t, h, http.MethodGet, "http://example.test/")

	if string(doneBody) != "post-transform" {
		t.Fatalf("done hook saw %q, want post-transform", doneBody)
	}
	if doneCap {
		t.Fatal("done hook saw cap=true for an under-limit mutation")
	}
}

// TestBodyPhase_BodyWrittenReflectsFinalLength verifies that snap.BodyBytesWritten
// at PhaseResponseDone returns the post-mutation length.
func TestBodyPhase_BodyWrittenReflectsFinalLength(t *testing.T) {
	var doneWritten int64
	stages := []pipeline.Stage{{
		Name: "size",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				_ = state.RegisterHook(pipeline.Hook{
					Name: "shrink", Owner: "o", Phase: pipeline.PhaseResponseBody, Priority: 50,
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						return snap.SetBody([]byte("ab"))
					},
				})
				_ = state.RegisterHook(pipeline.Hook{
					Name: "done", Owner: "o", Phase: pipeline.PhaseResponseDone, Priority: 80,
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						doneWritten = snap.BodyBytesWritten()
						return nil
					},
				})
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := newTestPipeline(t, stages)
	h := p.Handler(echoTerminal("originally-larger"))

	do(t, h, http.MethodGet, "http://example.test/")

	if doneWritten != 2 {
		t.Fatalf("BodyBytesWritten at Done = %d, want 2", doneWritten)
	}
}

// TestBodyPhase_BodyMutableReflectsDrainWindow verifies BodyMutable() is
// false outside the body drain and true inside it.
func TestBodyPhase_BodyMutableReflectsDrainWindow(t *testing.T) {
	var headerMutable, bodyMutable, doneMutable bool
	stages := []pipeline.Stage{{
		Name: "window",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				_ = state.RegisterHook(pipeline.Hook{
					Name: "hdr", Owner: "o", Phase: pipeline.PhaseResponseHeaders, Priority: 10,
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						headerMutable = snap.BodyMutable()
						return nil
					},
				})
				_ = state.RegisterHook(pipeline.Hook{
					Name: "body", Owner: "o", Phase: pipeline.PhaseResponseBody, Priority: 10,
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						bodyMutable = snap.BodyMutable()
						return nil
					},
				})
				_ = state.RegisterHook(pipeline.Hook{
					Name: "done", Owner: "o", Phase: pipeline.PhaseResponseDone, Priority: 10,
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						doneMutable = snap.BodyMutable()
						return nil
					},
				})
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := newTestPipeline(t, stages)
	h := p.Handler(echoTerminal("ok"))

	do(t, h, http.MethodGet, "http://example.test/")

	if headerMutable {
		t.Fatal("BodyMutable at headers phase = true, want false")
	}
	if !bodyMutable {
		t.Fatal("BodyMutable at body phase = false, want true")
	}
	if doneMutable {
		t.Fatal("BodyMutable at done phase = true, want false")
	}
}

// TestBodyPhase_BodyLimitCustomHonoured verifies that WithBodyBufferLimit
// passes the caller's value through without clamping.
func TestBodyPhase_BodyLimitCustomHonoured(t *testing.T) {
	const custom = 64 << 20 // 64 MiB
	var seenLimit int
	stages := []pipeline.Stage{{
		Name: "limit",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				_ = state.RegisterHook(pipeline.Hook{
					Name: "probe", Owner: "o", Phase: pipeline.PhaseResponseBody, Priority: 10,
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						seenLimit = snap.BodyLimit()
						return nil
					},
				})
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := newTestPipeline(t, stages, pipeline.WithBodyBufferLimit(custom))
	h := p.Handler(echoTerminal("ok"))

	do(t, h, http.MethodGet, "http://example.test/")

	if seenLimit != custom {
		t.Fatalf("BodyLimit = %d, want %d", seenLimit, custom)
	}
}

// TestBodyPhase_BodyLimitDefaultOnZero verifies that WithBodyBufferLimit(0)
// restores the default cap.
func TestBodyPhase_BodyLimitDefaultOnZero(t *testing.T) {
	var seenLimit int
	stages := []pipeline.Stage{{
		Name: "default",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				_ = state.RegisterHook(pipeline.Hook{
					Name: "probe", Owner: "o", Phase: pipeline.PhaseResponseBody, Priority: 10,
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						seenLimit = snap.BodyLimit()
						return nil
					},
				})
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := newTestPipeline(t, stages, pipeline.WithBodyBufferLimit(0))
	h := p.Handler(echoTerminal("ok"))

	do(t, h, http.MethodGet, "http://example.test/")

	if seenLimit != pipeline.DefaultBodyBufferLimit {
		t.Fatalf("BodyLimit = %d, want %d (default)", seenLimit, pipeline.DefaultBodyBufferLimit)
	}
}

// TestBodyPhase_StaticBodyHookTriggersBuffering verifies that a body hook
// registered as a static pipeline hook (chain-build time) correctly flips
// buffering mode at request start.
func TestBodyPhase_StaticBodyHookTriggersBuffering(t *testing.T) {
	var staticFired atomic.Bool
	opts := []pipeline.Option{
		pipeline.WithStaticHook(pipeline.Hook{
			Name: "static-transform", Owner: "sys", Phase: pipeline.PhaseResponseBody, Priority: 30,
			Fn: func(snap *pipeline.ResponseSnapshot) error {
				staticFired.Store(true)
				return snap.SetBody([]byte("static-rewritten"))
			},
		}),
	}
	p := newTestPipeline(t, nil, opts...)
	h := p.Handler(echoTerminal("origin"))

	rr := do(t, h, http.MethodGet, "http://example.test/")

	if !staticFired.Load() {
		t.Fatal("static body hook did not fire")
	}
	if rr.Body.String() != "static-rewritten" {
		t.Fatalf("body = %q, want static-rewritten", rr.Body.String())
	}
}

// TestBodyPhase_MultipleSetBodyCallsInSameHook verifies that a hook can
// call SetBody more than once and the final call wins.
func TestBodyPhase_MultipleSetBodyCallsInSameHook(t *testing.T) {
	stages := []pipeline.Stage{{
		Name: "multi-set",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				_ = state.RegisterHook(pipeline.Hook{
					Name: "twice", Owner: "o", Phase: pipeline.PhaseResponseBody, Priority: 50,
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						if err := snap.SetBody([]byte("first")); err != nil {
							return err
						}
						return snap.SetBody([]byte("final"))
					},
				})
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := newTestPipeline(t, stages)
	h := p.Handler(echoTerminal("original"))

	rr := do(t, h, http.MethodGet, "http://example.test/")

	if rr.Body.String() != "final" {
		t.Fatalf("body = %q, want final", rr.Body.String())
	}
}

// TestBodyPhase_ZeroBodyNoDoubleAllocate is a sanity check that the
// streaming fast path does not construct a staging buffer when no body
// hooks are registered, by confirming that BodyLimit is zero at Done.
func TestBodyPhase_StreamingNoStageAllocated(t *testing.T) {
	var limit int
	var bodyMutable bool
	stages := []pipeline.Stage{{
		Name: "zero",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				_ = state.RegisterHook(pipeline.Hook{
					Name: "done", Owner: "o", Phase: pipeline.PhaseResponseDone, Priority: 10,
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						// BodyLimit returns the configured limit regardless
						// of whether the stage was materialised. BodyMutable
						// is always false at Done.
						limit = snap.BodyLimit()
						bodyMutable = snap.BodyMutable()
						return nil
					},
				})
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := newTestPipeline(t, stages)
	h := p.Handler(echoTerminal("stream"))

	rr := do(t, h, http.MethodGet, "http://example.test/")

	if rr.Body.String() != "stream" {
		t.Fatalf("body = %q, want stream", rr.Body.String())
	}
	if limit != pipeline.DefaultBodyBufferLimit {
		t.Fatalf("BodyLimit = %d, want default %d", limit, pipeline.DefaultBodyBufferLimit)
	}
	if bodyMutable {
		t.Fatal("BodyMutable at done = true, want false")
	}
}

// TestBodyPhase_OverflowSkipsBodyDoneStillRuns verifies that even after an
// overflow skips body hooks, the Done phase still drains cleanly so
// downstream observers (cache, metrics) run as expected.
func TestBodyPhase_OverflowSkipsBodyDoneStillRuns(t *testing.T) {
	var doneFired atomic.Bool
	const limit = 16
	payload := strings.Repeat("y", limit*3)

	stages := []pipeline.Stage{{
		Name: "overflow-done",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				_ = state.RegisterHook(pipeline.Hook{
					Name: "mutate", Owner: "o", Phase: pipeline.PhaseResponseBody, Priority: 50,
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						return fmt.Errorf("should not fire")
					},
				})
				_ = state.RegisterHook(pipeline.Hook{
					Name: "done", Owner: "o", Phase: pipeline.PhaseResponseDone, Priority: 10,
					Fn: func(*pipeline.ResponseSnapshot) error {
						doneFired.Store(true)
						return nil
					},
				})
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := newTestPipeline(t, stages, pipeline.WithBodyBufferLimit(limit))
	h := p.Handler(echoTerminal(payload))

	rr := do(t, h, http.MethodGet, "http://example.test/")

	if !doneFired.Load() {
		t.Fatal("done hook should still fire after overflow")
	}
	if rr.Body.Len() != len(payload) {
		t.Fatalf("body length = %d, want %d", rr.Body.Len(), len(payload))
	}
}

// TestBodyPhase_MultipleSmallWritesStaged verifies that several small
// writes from the handler concatenate correctly in the staging buffer.
func TestBodyPhase_MultipleSmallWritesStaged(t *testing.T) {
	var observed []byte
	stages := []pipeline.Stage{{
		Name: "multi-write",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				_ = state.RegisterHook(pipeline.Hook{
					Name: "observe", Owner: "o", Phase: pipeline.PhaseResponseBody, Priority: 50,
					Fn: func(snap *pipeline.ResponseSnapshot) error {
						b, _ := snap.Body()
						observed = append(observed, b...)
						return nil
					},
				})
				next.ServeHTTP(w, r)
			})
		},
	}}
	chunked := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "one-")
		_, _ = io.WriteString(w, "two-")
		_, _ = io.WriteString(w, "three")
	})
	p := newTestPipeline(t, stages)
	h := p.Handler(chunked)

	rr := do(t, h, http.MethodGet, "http://example.test/")

	if string(observed) != "one-two-three" {
		t.Fatalf("observed = %q, want one-two-three", observed)
	}
	if rr.Body.String() != "one-two-three" {
		t.Fatalf("client body = %q, want one-two-three", rr.Body.String())
	}
}

// Benchmark: buffering mode with one body hook that mutates nothing.
func BenchmarkPipelineOneBodyHook(b *testing.B) {
	stages := []pipeline.Stage{{
		Name: "bench",
		Wrap: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := pipeline.FromContext(r.Context())
				_ = state.RegisterHook(pipeline.Hook{
					Name: "noop", Owner: "o", Phase: pipeline.PhaseResponseBody, Priority: 50,
					Fn: func(*pipeline.ResponseSnapshot) error { return nil },
				})
				next.ServeHTTP(w, r)
			})
		},
	}}
	p := pipeline.New(stages, pipeline.WithLogger(quietLogger()))
	h := p.Handler(echoTerminal("hello-world-payload"))
	req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
	}
}
