// Package coronatest provides test fixtures and helpers for writing tests
// against the Corona Wasm edge-function engine. It is published under pkg/
// so external repos (e.g. the scratchee team) can import it without reaching
// into internal/.
//
// Usage:
//
//	func TestMyFlare(t *testing.T) {
//	    f := coronatest.NewFixture(t,
//	        coronatest.WithWasm(myWasmBytes),
//	        coronatest.WithSecrets(map[string]string{"api-key": "val"}),
//	    )
//	    res := f.Invoke(t, "GET", "/my-route", "")
//	    if string(res.Body) != "expected" {
//	        t.Errorf("body: %q", res.Body)
//	    }
//	}
package coronatest

import (
	"context"
	"sync"
	"testing"

	"github.com/flaron-cdn/flaron/internal/beam"
	"github.com/flaron-cdn/flaron/internal/corona"
	"github.com/flaron-cdn/flaron/internal/secrets"
)

// Re-exported beam types so external consumers (other modules) can construct
// scripted responses without reaching into internal packages.
//
// FetchResult mirrors the production beam.FetchResult struct shape.
type FetchResult = beam.FetchResult

// FetchOptions mirrors the production beam.FetchOptions struct shape.
type FetchOptions = beam.FetchOptions

// Fetcher is the public alias for beam.Fetcher.
type Fetcher = beam.Fetcher

// MockSecretsReader is a map-backed implementation of secrets.Reader for tests.
// Keys are scoped by domain, matching the production secret store behaviour.
type MockSecretsReader struct {
	data map[string]map[string]string
}

// NewMockSecrets creates a MockSecretsReader pre-loaded with the given per-domain
// secrets. Outer key = domain, inner key = secret name.
func NewMockSecrets(data map[string]map[string]string) *MockSecretsReader {
	return &MockSecretsReader{data: data}
}

// NewMockSecretsFlat creates a MockSecretsReader where every secret is scoped to
// a single domain. This is the common case — most test fixtures operate against
// one domain.
func NewMockSecretsFlat(domain string, secrets map[string]string) *MockSecretsReader {
	return &MockSecretsReader{
		data: map[string]map[string]string{domain: secrets},
	}
}

func (m *MockSecretsReader) GetSecret(domain, key string) (string, bool) {
	if d, ok := m.data[domain]; ok {
		v, found := d[key]
		return v, found
	}
	return "", false
}

func (m *MockSecretsReader) ListSecretKeys(domain string) []string {
	d, ok := m.data[domain]
	if !ok {
		return nil
	}
	keys := make([]string, 0, len(d))
	for k := range d {
		keys = append(keys, k)
	}
	return keys
}

var _ secrets.Reader = (*MockSecretsReader)(nil)

// MockEdgeRegistry is an in-memory implementation of corona.EdgeRegistry.
// Maps node IDs to "host:port" addresses. Callers typically set the address
// to an unreachable endpoint ("127.0.0.1:1") for unit tests that exercise the
// spark_pull host function without a real TLS handshake.
type MockEdgeRegistry struct {
	Addrs map[string]string
}

func (m *MockEdgeRegistry) GetEdgeNodeAddr(id string) (string, bool) {
	if m.Addrs == nil {
		return "", false
	}
	addr, ok := m.Addrs[id]
	return addr, ok
}

var _ corona.EdgeRegistry = (*MockEdgeRegistry)(nil)

// MockBeamClient is a thread-safe mock implementation of beam.Fetcher.
// It supports scripted per-URL responses and records every call for assertion.
type MockBeamClient struct {
	mu        sync.Mutex
	responses map[string]*beam.FetchResult // keyed by URL
	fallback  *beam.FetchResult
	calls     []BeamCall
}

// BeamCall records a single Fetch invocation for later assertion.
type BeamCall struct {
	URL  string
	Opts *beam.FetchOptions
}

// NewMockBeamClient creates a MockBeamClient that returns a default 200 OK
// with an empty body for any URL not explicitly scripted.
func NewMockBeamClient() *MockBeamClient {
	return &MockBeamClient{
		responses: make(map[string]*beam.FetchResult),
		fallback: &beam.FetchResult{
			Status:  200,
			Headers: map[string]string{"Content-Type": "text/plain"},
			Body:    []byte("ok"),
		},
	}
}

// AddResponse scripts a response for an exact URL match.
func (m *MockBeamClient) AddResponse(url string, resp *beam.FetchResult) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.responses[url] = resp
}

// SetFallback replaces the default response returned for unscripted URLs.
func (m *MockBeamClient) SetFallback(resp *beam.FetchResult) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fallback = resp
}

// Fetch implements beam.Fetcher. Matches the URL against scripted responses
// and records the call. Thread-safe.
func (m *MockBeamClient) Fetch(_ context.Context, rawURL string, opts *beam.FetchOptions) (*beam.FetchResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.calls = append(m.calls, BeamCall{URL: rawURL, Opts: opts})

	if resp, ok := m.responses[rawURL]; ok {
		return resp, nil
	}
	return m.fallback, nil
}

// Calls returns a snapshot of all recorded calls. Thread-safe.
func (m *MockBeamClient) Calls() []BeamCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]BeamCall, len(m.calls))
	copy(out, m.calls)
	return out
}

// AssertCalled fails the test if no Fetch was made to the given URL.
func (m *MockBeamClient) AssertCalled(t *testing.T, url string) {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.calls {
		if c.URL == url {
			return
		}
	}
	t.Errorf("coronatest: beam fetch never called with URL %q (calls: %d total)", url, len(m.calls))
}

// AssertNotCalled fails the test if a Fetch WAS made to the given URL.
func (m *MockBeamClient) AssertNotCalled(t *testing.T, url string) {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.calls {
		if c.URL == url {
			t.Errorf("coronatest: beam fetch was called with URL %q but should not have been", url)
			return
		}
	}
}

var _ beam.Fetcher = (*MockBeamClient)(nil)
