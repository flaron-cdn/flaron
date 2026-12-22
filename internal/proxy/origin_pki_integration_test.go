package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/originpki"
)

func TestOriginCATrustStore_ScopedCAIsolationFlaronCAAndMTLS(t *testing.T) {
	const secret = "proxy-integration-test-secret-xyz"

	// 1. Scoped CA for origin-a must NOT leak into global system_and_cluster pool.
	originACA, err := originpki.GenerateCA(originpki.KindOriginCA, "", "Scoped A CA", secret)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	issuedA, err := originpki.MintOriginServerCert(originACA, secret, []string{"127.0.0.1", "a.example.com"}, 30)
	if err != nil {
		t.Fatalf("MintOriginServerCert: %v", err)
	}
	srvCertA, err := tls.X509KeyPair([]byte(issuedA.CertPEM), []byte(issuedA.KeyPEM))
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}

	ts := NewOriginCATrustStore("edge-test")
	ts.Reload([]*pb.TrustedOriginCA{{
		Id:           "ca_scoped_a",
		Name:         "Scoped A CA",
		Pem:          originACA.CertPem,
		ScopedOrigin: "origin-a",
	}})

	srvA := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srvA.TLS = &tls.Config{Certificates: []tls.Certificate{srvCertA}}
	srvA.StartTLS()
	defer srvA.Close()
	uA, _ := url.Parse(srvA.URL)

	// Origin A pinned to ca_scoped_a succeeds.
	clientPinned := &http.Client{Transport: &http.Transport{
		TLSClientConfig: ts.TLSConfigForOrigin(OriginTLSOptions{
			OriginName:    "origin-a",
			OriginHost:    uA.Host,
			ServerName:    "a.example.com",
			VerifyMode:    pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_STRICT,
			CATrustPolicy: pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_PINNED_ONLY,
			TrustedCAIDs:  []string{"ca_scoped_a"},
		}),
	}}
	if resp, err := clientPinned.Get(srvA.URL); err != nil {
		t.Fatalf("pinned origin-a should succeed: %v", err)
	} else {
		_ = resp.Body.Close()
	}

	// Origin B using system_and_cluster MUST reject ca_scoped_a.
	clientGlobal := &http.Client{Transport: &http.Transport{
		TLSClientConfig: ts.TLSConfigForOrigin(OriginTLSOptions{
			OriginName:    "origin-b",
			OriginHost:    uA.Host,
			ServerName:    "a.example.com",
			VerifyMode:    pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_STRICT,
			CATrustPolicy: pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_SYSTEM_AND_CLUSTER,
		}),
	}}
	if resp, err := clientGlobal.Get(srvA.URL); err == nil {
		_ = resp.Body.Close()
		t.Fatal("global system_and_cluster pool MUST reject origin-scoped CA")
	}

	// 2. Setting Flaron Origin CA allows both system_and_cluster and flaron_ca_only.
	ts.Reload(nil)
	ts.SetFlaronOriginCA(originACA.CertPem, "")
	for _, pol := range []pb.OriginCATrustPolicy{
		pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_SYSTEM_AND_CLUSTER,
		pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_FLARON_CA_ONLY,
	} {
		cl := &http.Client{Transport: &http.Transport{
			TLSClientConfig: ts.TLSConfigForOrigin(OriginTLSOptions{
				OriginName:    "origin-a",
				OriginHost:    uA.Host,
				ServerName:    "a.example.com",
				VerifyMode:    pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_STRICT,
				CATrustPolicy: pol,
			}),
		}}
		if resp, err := cl.Get(srvA.URL); err != nil {
			t.Fatalf("flaron origin ca policy %v failed: %v", pol, err)
		} else {
			_ = resp.Body.Close()
		}
	}

	// 3. Edge->Origin mTLS with per-origin CA: matching origin succeeds, mismatched origin fails.
	mtlsA, _ := originpki.GenerateCA(originpki.KindMTLSOrigin, "origin-a", "", secret)
	mtlsB, _ := originpki.GenerateCA(originpki.KindMTLSOrigin, "origin-b", "", secret)
	mgr := originpki.NewMTLSClientCertManager("edge-test", secret)
	mgr.Reload([]*pb.ManagedCA{mtlsA, mtlsB})
	ts.SetMTLSClientCertProvider(mgr)

	clientCAPoolA := x509.NewCertPool()
	clientCAPoolA.AppendCertsFromPEM([]byte(mtlsA.CertPem))

	srvMTLS := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srvMTLS.TLS = &tls.Config{
		Certificates: []tls.Certificate{srvCertA},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientCAPoolA,
	}
	srvMTLS.StartTLS()
	defer srvMTLS.Close()
	uMTLS, _ := url.Parse(srvMTLS.URL)

	clOK := &http.Client{Transport: &http.Transport{
		TLSClientConfig: ts.TLSConfigForOrigin(OriginTLSOptions{
			OriginName:    "origin-a",
			OriginHost:    uMTLS.Host,
			ServerName:    "a.example.com",
			VerifyMode:    pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_STRICT,
			CATrustPolicy: pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_FLARON_CA_ONLY,
			MTLSMode:      pb.OriginMTLSMode_ORIGIN_MTLS_PER_ORIGIN,
		}),
	}}
	if resp, err := clOK.Get(srvMTLS.URL); err != nil {
		t.Fatalf("per-origin mTLS for origin-a should succeed: %v", err)
	} else {
		_ = resp.Body.Close()
	}

	clWrong := &http.Client{Transport: &http.Transport{
		TLSClientConfig: ts.TLSConfigForOrigin(OriginTLSOptions{
			OriginName:    "origin-b",
			OriginHost:    uMTLS.Host,
			ServerName:    "a.example.com",
			VerifyMode:    pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_STRICT,
			CATrustPolicy: pb.OriginCATrustPolicy_ORIGIN_CA_TRUST_FLARON_CA_ONLY,
			MTLSMode:      pb.OriginMTLSMode_ORIGIN_MTLS_PER_ORIGIN,
		}),
	}}
	if resp, err := clWrong.Get(srvMTLS.URL); err == nil {
		_ = resp.Body.Close()
		t.Fatal("origin-b client cert MUST be rejected by origin-a mTLS CA")
	}
}
