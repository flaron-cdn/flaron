package tor

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func TestV3Key_CrossVerifyWithStdlibEd25519_AndParseFormats(t *testing.T) {
	// 1. Cross-verify pure-Go ed25519PublicKeyFromScalar against stdlib crypto/ed25519 for 20 random seeds.
	for i := 0; i < 20; i++ {
		var seed [ed25519.SeedSize]byte
		if _, err := io.ReadFull(rand.Reader, seed[:]); err != nil {
			t.Fatalf("rand seed: %v", err)
		}
		stdPriv := ed25519.NewKeyFromSeed(seed[:])
		stdPub := stdPriv.Public().(ed25519.PublicKey)

		h := sha512.Sum512(seed[:])
		h[0] &= 248
		h[31] &= 63
		h[31] |= 64
		gotPub := ed25519PublicKeyFromScalar(h[:32])
		if !bytes.Equal(gotPub[:], stdPub) {
			t.Fatalf("iter %d: derived pubkey mismatch\ngot:  %x\nwant: %x", i, gotPub, stdPub)
		}
	}

	// 2. Generate a v3 key and round-trip across ALL supported import formats:
	//    - mkp224o / tor 96-byte hs_ed25519_secret_key (raw & base64)
	//    - ED25519-V3:<b64> (plain & base64-wrapped)
	//    - raw 64-byte expanded key (base64)
	gen, err := GenerateV3Key()
	if err != nil {
		t.Fatalf("GenerateV3Key: %v", err)
	}
	if len(gen.OnionAddress) != 62 || !strings.HasSuffix(gen.OnionAddress, ".onion") {
		t.Fatalf("unexpected onion address %q (len=%d)", gen.OnionAddress, len(gen.OnionAddress))
	}

	// Build authentic 96-byte mkp224o / tor hs_ed25519_secret_key payload.
	hsFile := make([]byte, hsSecretFileLen)
	copy(hsFile[:32], []byte(hsEd25519SecretHeader))
	copy(hsFile[32:], gen.ExpandedSecret[:])

	inputs := map[string]string{
		"hs_ed25519_raw":   string(hsFile),
		"hs_ed25519_b64":   base64.StdEncoding.EncodeToString(hsFile),
		"ed25519_v3_plain": gen.ControlBlob(),
		"ed25519_v3_b64":   base64.StdEncoding.EncodeToString([]byte(gen.ControlBlob())),
		"expanded_64_b64":  base64.StdEncoding.EncodeToString(gen.ExpandedSecret[:]),
	}
	for name, in := range inputs {
		parsed, err := ParseV3Key(in)
		if err != nil {
			t.Fatalf("ParseV3Key(%s) failed: %v", name, err)
		}
		if parsed.OnionAddress != gen.OnionAddress {
			t.Fatalf("ParseV3Key(%s) onion=%q, want %q", name, parsed.OnionAddress, gen.OnionAddress)
		}
		if parsed.PublicKey != gen.PublicKey {
			t.Fatalf("ParseV3Key(%s) pubkey mismatch", name)
		}
	}

	// 3. KeyStore AES-256-GCM persist, reload, and PurgeAndScrub.
	ksDir := filepath.Join(t.TempDir(), "keys")
	secret := []byte("unit-test-cluster-secret-32bytes!")
	ks, err := NewKeyStore(ksDir, secret)
	if err != nil {
		t.Fatalf("NewKeyStore: %v", err)
	}
	if err := ks.Put("svc-1", gen); err != nil {
		t.Fatalf("KeyStore.Put: %v", err)
	}
	// Reload from disk with same secret.
	ks2, err := NewKeyStore(ksDir, secret)
	if err != nil {
		t.Fatalf("NewKeyStore reload: %v", err)
	}
	loaded, err := ks2.Get("svc-1")
	if err != nil || loaded.OnionAddress != gen.OnionAddress {
		t.Fatalf("KeyStore reload Get: err=%v loaded=%v", err, loaded)
	}
	if !ks2.PurgeAndScrub("svc-1") {
		t.Fatal("PurgeAndScrub should return true for existing key")
	}
	if ks2.Has("svc-1") {
		t.Fatal("key should be absent after PurgeAndScrub")
	}
	if _, err := os.Stat(filepath.Join(ksDir, "svc-1.key.enc")); !os.IsNotExist(err) {
		t.Fatalf("key file should be deleted after PurgeAndScrub, stat err=%v", err)
	}
}

func startMockTorControlPort(t *testing.T, singleOnion bool) (addr string, cookiePath string, added *sync.Map, stop func()) {
	t.Helper()
	cookieBytes := []byte("0123456789abcdef0123456789abcdef")
	cookiePath = filepath.Join(t.TempDir(), "control.authcookie")
	if err := os.WriteFile(cookiePath, cookieBytes, 0o600); err != nil {
		t.Fatalf("write cookie: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock control: %v", err)
	}
	added = &sync.Map{}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				var expectedClientHash []byte
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					line = strings.TrimSpace(line)
					switch {
					case strings.HasPrefix(line, "PROTOCOLINFO"):
						_, _ = fmt.Fprintf(c, "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=SAFECOOKIE COOKIEFILE=%q\r\n250 OK\r\n", cookiePath)
					case strings.HasPrefix(line, "AUTHCHALLENGE SAFECOOKIE "):
						cNonceHex := strings.TrimSpace(strings.TrimPrefix(line, "AUTHCHALLENGE SAFECOOKIE "))
						cNonce, _ := hex.DecodeString(cNonceHex)
						sNonce := []byte("server-nonce-test-bytes-12345678")
						sHash := safeCookieHMAC(safeCookieServerKey, cookieBytes, cNonce, sNonce)
						expectedClientHash = safeCookieHMAC(safeCookieClientKey, cookieBytes, cNonce, sNonce)
						_, _ = fmt.Fprintf(c, "250 AUTHCHALLENGE SERVERHASH=%X SERVERNONCE=%X\r\n", sHash, sNonce)
					case strings.HasPrefix(line, "AUTHENTICATE "):
						gotHex := strings.TrimSpace(strings.TrimPrefix(line, "AUTHENTICATE "))
						got, _ := hex.DecodeString(gotHex)
						if bytes.Equal(got, expectedClientHash) {
							_, _ = io.WriteString(c, "250 OK\r\n")
						} else {
							_, _ = io.WriteString(c, "515 Bad authentication\r\n")
						}
					case line == "GETINFO version":
						_, _ = io.WriteString(c, "250-version=0.4.8.12\r\n250 OK\r\n")
					case strings.HasPrefix(line, "GETCONF HiddenServiceSingleHopMode"):
						val := "0"
						if singleOnion {
							val = "1"
						}
						_, _ = fmt.Fprintf(c, "250-HiddenServiceSingleHopMode=%s\r\n250-HiddenServiceNonAnonymousMode=%s\r\n250 OK\r\n", val, val)
					case line == "GETCONF HiddenServiceNonAnonymousMode":
						val := "0"
						if singleOnion {
							val = "1"
						}
						_, _ = fmt.Fprintf(c, "250 HiddenServiceNonAnonymousMode=%s\r\n", val)
					case strings.HasPrefix(line, "ADD_ONION "):
						fields := strings.Fields(line)
						k, err := ParseV3Key(fields[1])
						if err != nil {
							_, _ = io.WriteString(c, "512 Invalid key\r\n")
							continue
						}
						hasNonAnon := false
						for _, f := range fields[2:] {
							if strings.HasPrefix(f, "Flags=") {
								for _, flag := range strings.Split(strings.TrimPrefix(f, "Flags="), ",") {
									if flag == "NonAnonymous" {
										hasNonAnon = true
									}
								}
							}
						}
						if singleOnion && !hasNonAnon {
							_, _ = io.WriteString(c, "512 Tor is in non-anonymous hidden service mode\r\n")
							continue
						}
						if !singleOnion && hasNonAnon {
							_, _ = io.WriteString(c, "512 Tor is in anonymous hidden service mode\r\n")
							continue
						}
						if _, exists := added.Load(k.ServiceID()); exists {
							_, _ = io.WriteString(c, "550 Onion address collision\r\n")
							continue
						}
						added.Store(k.ServiceID(), line)
						_, _ = fmt.Fprintf(c, "250-ServiceID=%s\r\n250 OK\r\n", k.ServiceID())
					case strings.HasPrefix(line, "DEL_ONION "):
						sid := strings.TrimSpace(strings.TrimPrefix(line, "DEL_ONION "))
						added.Delete(sid)
						_, _ = io.WriteString(c, "250 OK\r\n")
					default:
						_, _ = io.WriteString(c, "510 Unrecognized command\r\n")
					}
				}
			}(conn)
		}
	}()

	return ln.Addr().String(), cookiePath, added, func() { _ = ln.Close() }
}

func TestControlClient_SafeCookieAuth_AddAndDelOnion(t *testing.T) {
	ctx := context.Background()

	// 1. Single Onion Service mode (HiddenServiceNonAnonymousMode=1):
	//    ADD_ONION MUST send Flags=Detach,NonAnonymous; omitting it fails with 512.
	addrSO, _, addedSO, stopSO := startMockTorControlPort(t, true)
	defer stopSO()

	ccSO := NewControlClient(ControlConfig{Addr: addrSO})
	defer func() { _ = ccSO.Close() }()

	ver, err := ccSO.GetVersion(ctx)
	if err != nil || ver != "0.4.8.12" {
		t.Fatalf("GetVersion = (%q, %v), want 0.4.8.12", ver, err)
	}
	so, err := ccSO.IsSingleOnionMode(ctx)
	if err != nil || !so {
		t.Fatalf("IsSingleOnionMode = (%v, %v), want true", so, err)
	}
	na, err := ccSO.IsNonAnonymousMode(ctx)
	if err != nil || !na {
		t.Fatalf("IsNonAnonymousMode = (%v, %v), want true", na, err)
	}

	key, err := GenerateV3Key()
	if err != nil {
		t.Fatalf("GenerateV3Key: %v", err)
	}
	defer key.Zero()

	if _, err := ccSO.AddOnion(ctx, key, 80, "127.0.0.1:8053", false); err == nil {
		t.Fatal("expected 512 error when calling AddOnion(nonAnonymous=false) against Single Onion Tor")
	}

	sid, err := ccSO.AddOnion(ctx, key, 80, "127.0.0.1:8053", true)
	if err != nil || sid != key.ServiceID() {
		t.Fatalf("AddOnion(nonAnonymous=true) = (%q, %v), want %q", sid, err, key.ServiceID())
	}
	rawCmd, ok := addedSO.Load(sid)
	if !ok || !strings.Contains(rawCmd.(string), "Flags=Detach,NonAnonymous") {
		t.Fatalf("expected Flags=Detach,NonAnonymous on Single Onion Tor, got %v", rawCmd)
	}

	// Re-adding an already detached onion (e.g. after flaron restart) recovers cleanly from 550 collision.
	sid2, err := ccSO.AddOnion(ctx, key, 80, "127.0.0.1:8053", true)
	if err != nil || sid2 != key.ServiceID() {
		t.Fatalf("AddOnion collision recovery = (%q, %v), want %q", sid2, err, key.ServiceID())
	}

	if err := ccSO.DelOnion(ctx, sid); err != nil {
		t.Fatalf("DelOnion: %v", err)
	}
	if _, ok := addedSO.Load(sid); ok {
		t.Fatal("expected service deleted from mock Tor ControlPort")
	}

	// 2. Standard 3-hop anonymous mode (HiddenServiceNonAnonymousMode=0):
	//    ADD_ONION MUST send Flags=Detach (without NonAnonymous).
	addr3H, _, added3H, stop3H := startMockTorControlPort(t, false)
	defer stop3H()

	cc3H := NewControlClient(ControlConfig{Addr: addr3H})
	defer func() { _ = cc3H.Close() }()

	so3H, err := cc3H.IsSingleOnionMode(ctx)
	if err != nil || so3H {
		t.Fatalf("3-hop IsSingleOnionMode = (%v, %v), want false", so3H, err)
	}
	na3H, err := cc3H.IsNonAnonymousMode(ctx)
	if err != nil || na3H {
		t.Fatalf("3-hop IsNonAnonymousMode = (%v, %v), want false", na3H, err)
	}
	if _, err := cc3H.AddOnion(ctx, key, 80, "127.0.0.1:8053", true); err == nil {
		t.Fatal("expected 512 error when calling AddOnion(nonAnonymous=true) against 3-hop anonymous Tor")
	}
	sid3H, err := cc3H.AddOnion(ctx, key, 80, "127.0.0.1:8053", false)
	if err != nil || sid3H != key.ServiceID() {
		t.Fatalf("3-hop AddOnion(nonAnonymous=false) = (%q, %v), want %q", sid3H, err, key.ServiceID())
	}
	rawCmd3H, ok := added3H.Load(sid3H)
	if !ok || !strings.Contains(rawCmd3H.(string), "Flags=Detach ") || strings.Contains(rawCmd3H.(string), "NonAnonymous") {
		t.Fatalf("expected Flags=Detach without NonAnonymous on 3-hop Tor, got %v", rawCmd3H)
	}

	// 3. End-to-end Manager.Reconcile against Single Onion ControlPort registers onion cleanly.
	store := config.NewStore()
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-eu", Country: "DE", Continent: "EU"})
	mgr, err := NewManager(ManagerConfig{
		DataDir:         filepath.Join(t.TempDir(), "tor-so-mgr"),
		NodeID:          "edge-eu",
		ClusterSecret:   []byte("secret-for-single-onion-mgr-0123"),
		Store:           store,
		ControlAddr:     addrSO,
		OnionListenAddr: "127.0.0.1:8053",
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Stop()

	svc := &pb.OnionServiceConfig{
		Id:           "so-onion",
		Enabled:      true,
		OnionAddress: key.OnionAddress,
		BaseDomain:   "example.com",
		KeyVersion:   1,
	}
	if err := mgr.StoreKeyAndDistribute(ctx, svc, key); err != nil {
		t.Fatalf("StoreKeyAndDistribute: %v", err)
	}
	store.SetOnionService(svc)
	mgr.Reconcile(ctx)

	st := mgr.Status()
	if !st.Connected || !st.SingleOnionMode {
		t.Fatalf("expected Connected=true SingleOnionMode=true, got %+v", st)
	}
	if len(st.ActiveServices) != 1 || !st.ActiveServices[0].Active || st.ActiveServices[0].Error != "" {
		t.Fatalf("expected 1 active onion service with no error, got %+v", st.ActiveServices)
	}
}

func TestExitList_FetchDiskCacheAndLockFreeLookup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "# comment\n198.51.100.42\n2001:db8::42\nnot-an-ip\n")
	}))
	defer srv.Close()

	cachePath := filepath.Join(t.TempDir(), "exits.txt")
	el := NewExitList(ExitListConfig{
		CachePath: cachePath,
		URL:       srv.URL,
		Enabled:   true,
		Client:    srv.Client(),
	})
	if err := el.Refresh(context.Background()); err != nil {
		t.Fatalf("ExitList.Refresh: %v", err)
	}
	if !el.IsExitIPString("198.51.100.42") || !el.IsExitIPString("2001:db8::42") {
		t.Fatal("expected both IPv4 and IPv6 Tor exit IPs matched")
	}
	if el.IsExitIPString("203.0.113.1") {
		t.Fatal("non-exit IP should not match")
	}
	if cnt, ts := el.Stats(); cnt != 2 || ts.IsZero() {
		t.Fatalf("unexpected exit list stats: cnt=%d ts=%v", cnt, ts)
	}

	// Reload from disk cache without network.
	el2 := NewExitList(ExitListConfig{CachePath: cachePath, Enabled: true})
	if !el2.IsExitIPString("198.51.100.42") {
		t.Fatal("expected disk-cached exit IP loaded on startup")
	}
}

func TestManager_SovereigntyKeyResidency_AndPeerCNEnforcement(t *testing.T) {
	ctrlAddr, _, _, stopCtrl := startMockTorControlPort(t, true)
	defer stopCtrl()

	store := config.NewStore()
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-eu", Country: "DE", Continent: "EU", TorOnionEligible: pb.TriState_TRI_STATE_ENABLED})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-us", Country: "US", Continent: "NA", TorOnionEligible: pb.TriState_TRI_STATE_ENABLED})

	key, err := GenerateV3Key()
	if err != nil {
		t.Fatalf("GenerateV3Key: %v", err)
	}
	svc := &pb.OnionServiceConfig{
		Id:           "eu-onion",
		Name:         "EU Only Onion",
		Enabled:      true,
		OnionAddress: key.OnionAddress,
		BaseDomain:   "eu.example.com",
		KeyVersion:   1,
		Sovereignty: &pb.EdgeSovereigntyPolicy{
			Mode:                pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_DENY,
			Countries:           []string{"US"},
			StrictCertResidency: true,
		},
	}
	store.SetOnionService(svc)

	mgrEU, err := NewManager(ManagerConfig{
		DataDir:         filepath.Join(t.TempDir(), "tor-eu"),
		NodeID:          "edge-eu",
		ClusterSecret:   []byte("secret-for-tor-test-0123456789ab"),
		Store:           store,
		ControlAddr:     ctrlAddr,
		OnionListenAddr: "127.0.0.1:8053",
		Logger:          slog.Default(),
	})
	if err != nil {
		t.Fatalf("NewManager(eu): %v", err)
	}
	defer mgrEU.Stop()

	if err := mgrEU.StoreKeyAndDistribute(context.Background(), svc, key); err != nil {
		t.Fatalf("StoreKeyAndDistribute: %v", err)
	}
	mgrEU.Reconcile(context.Background())

	st := mgrEU.Status()
	if !st.Connected || !st.SingleOnionMode || len(st.ActiveServices) != 1 || !st.ActiveServices[0].Active {
		t.Fatalf("expected active single onion on edge-eu, got %+v", st)
	}

	// Internal :4648 key fetch from excluded peer CN edge-us.flaron.internal -> 403 Forbidden!
	reqUS := httptest.NewRequest(http.MethodGet, InternalKeysPrefix+"eu-onion", nil)
	reqUS.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{{Subject: pkix.Name{CommonName: "edge-us.flaron.internal"}}},
	}
	recUS := httptest.NewRecorder()
	mgrEU.ServeInternalKey(recUS, reqUS)
	if recUS.Code != http.StatusForbidden {
		t.Fatalf("excluded peer CN GET key: want 403, got %d", recUS.Code)
	}

	// Compliant peer CN edge-eu.flaron.internal -> 200 OK!
	reqEU := httptest.NewRequest(http.MethodGet, InternalKeysPrefix+"eu-onion", nil)
	reqEU.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{{Subject: pkix.Name{CommonName: "edge-eu.flaron.internal"}}},
	}
	recEU := httptest.NewRecorder()
	mgrEU.ServeInternalKey(recEU, reqEU)
	if recEU.Code != http.StatusOK || !strings.HasPrefix(recEU.Body.String(), "ED25519-V3:") {
		t.Fatalf("compliant peer CN GET key failed: code=%d body=%q", recEU.Code, recEU.Body.String())
	}

	// Flip sovereignty to DENY DE -> ScrubExcludedKeys immediately scrubs key from edge-eu!
	svcDenied := &pb.OnionServiceConfig{
		Id:           "eu-onion",
		Enabled:      true,
		OnionAddress: key.OnionAddress,
		BaseDomain:   "eu.example.com",
		Sovereignty: &pb.EdgeSovereigntyPolicy{
			Mode:      pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_DENY,
			Countries: []string{"DE"},
		},
	}
	store.SetOnionService(svcDenied)
	if scrubbed := mgrEU.ScrubExcludedKeys(); scrubbed != 1 {
		t.Fatalf("ScrubExcludedKeys() = %d, want 1", scrubbed)
	}
	if mgrEU.HasKey("eu-onion") {
		t.Fatal("expected key scrubbed from edge-eu after exclusion")
	}
}

func TestMiddleware_ClearnetOnionLocation_AndLoopbackRewrite(t *testing.T) {
	store := config.NewStore()
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-eu", Country: "DE", Continent: "EU"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-us", Country: "US", Continent: "NA"})

	key, err := GenerateV3Key()
	if err != nil {
		t.Fatalf("GenerateV3Key: %v", err)
	}
	onionAddr := key.OnionAddress
	store.SetOnionService(&pb.OnionServiceConfig{
		Id:                     "main",
		Enabled:                true,
		OnionAddress:           onionAddr,
		BaseDomain:             "example.com",
		DomainAliases:          map[string]string{"media": "cdn.example.com"},
		AdvertiseOnionLocation: true,
		RewriteResponseBodies:  true,
		IncludeSubdomains:      true,
		Sovereignty: &pb.EdgeSovereigntyPolicy{
			Mode:      pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_DENY,
			Countries: []string{"US"},
		},
	})

	mgr, err := NewManager(ManagerConfig{
		DataDir:       filepath.Join(t.TempDir(), "tor"),
		NodeID:        "edge-eu",
		ClusterSecret: []byte("secret-for-tor-mw-0123456789abcd"),
		Store:         store,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Stop()
	mgr.ExitList().LoadStatic([]string{"198.51.100.77"})

	// 1. Clearnet middleware tags Tor exit IP, strips spoofed header, injects Onion-Location on HTTPS.
	var sawTorHdr string
	clearnet := mgr.ClearnetMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawTorHdr = r.Header.Get(HeaderFlaronTor)
		w.WriteHeader(http.StatusOK)
	}))

	reqExit := httptest.NewRequest(http.MethodGet, "https://example.com/posts?page=2", nil)
	reqExit.RemoteAddr = "198.51.100.77:54321"
	reqExit.TLS = &tls.ConnectionState{}
	recExit := httptest.NewRecorder()
	clearnet.ServeHTTP(recExit, reqExit)
	if sawTorHdr != "exit" {
		t.Fatalf("expected X-Flaron-Tor=exit, got %q", sawTorHdr)
	}
	wantOL := "http://" + onionAddr + "/posts?page=2"
	if got := recExit.Header().Get(HeaderOnionLocation); got != wantOL {
		t.Fatalf("Onion-Location = %q, want %q", got, wantOL)
	}

	// Non-exit client cannot spoof X-Flaron-Tor.
	reqSpoof := httptest.NewRequest(http.MethodGet, "https://cdn.example.com/img.png", nil)
	reqSpoof.RemoteAddr = "203.0.113.5:1234"
	reqSpoof.TLS = &tls.ConnectionState{}
	reqSpoof.Header.Set(HeaderFlaronTor, "onion")
	recSpoof := httptest.NewRecorder()
	clearnet.ServeHTTP(recSpoof, reqSpoof)
	if sawTorHdr != "" {
		t.Fatalf("spoofed X-Flaron-Tor was not stripped: %q", sawTorHdr)
	}
	wantAliasOL := "http://media." + onionAddr + "/img.png"
	if got := recSpoof.Header().Get(HeaderOnionLocation); got != wantAliasOL {
		t.Fatalf("alias Onion-Location = %q, want %q", got, wantAliasOL)
	}

	// 2. Loopback OnionHandler rewrites Host/Origin/Referer inbound, Location/Set-Cookie/HTML outbound,
	//    and STRICTLY skips ActivityPub JSON-LD bodies!
	upstreamPipeline := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(HeaderFlaronTor) != "onion" {
			t.Errorf("expected X-Flaron-Tor=onion, got %q", r.Header.Get(HeaderFlaronTor))
		}
		if r.Host != "example.com" {
			t.Errorf("expected rewritten Host=example.com, got %q", r.Host)
		}
		if r.Header.Get("Origin") != "https://example.com" {
			t.Errorf("expected rewritten Origin=https://example.com, got %q", r.Header.Get("Origin"))
		}
		switch r.URL.Path {
		case "/page":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Location", "https://example.com/login")
			w.Header().Set("Set-Cookie", "sid=abc; Domain=.example.com; Path=/; HttpOnly")
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
			_, _ = io.WriteString(w, `<a href="https://example.com/about">about</a><img src="https://cdn.example.com/a.png">`)
		case "/ap":
			w.Header().Set("Content-Type", "application/activity+json")
			_, _ = io.WriteString(w, `{"id":"https://example.com/users/alice","type":"Person"}`)
		}
	})

	onionH := mgr.OnionHandler(upstreamPipeline)

	// HTML page: headers + body rewritten, HSTS removed.
	reqPage := httptest.NewRequest(http.MethodGet, "http://"+onionAddr+"/page", nil)
	reqPage.Header.Set("Origin", "http://"+onionAddr)
	recPage := httptest.NewRecorder()
	onionH.ServeHTTP(recPage, reqPage)
	if recPage.Header().Get("Location") != "http://"+onionAddr+"/login" {
		t.Fatalf("Location not rewritten: %q", recPage.Header().Get("Location"))
	}
	if !strings.Contains(recPage.Header().Get("Set-Cookie"), "Domain="+onionAddr) {
		t.Fatalf("Set-Cookie Domain not rewritten: %q", recPage.Header().Get("Set-Cookie"))
	}
	if recPage.Header().Get("Strict-Transport-Security") != "" {
		t.Fatal("HSTS should be stripped on .onion responses")
	}
	wantBody := `<a href="http://` + onionAddr + `/about">about</a><img src="http://media.` + onionAddr + `/a.png">`
	if recPage.Body.String() != wantBody {
		t.Fatalf("HTML body rewrite mismatch:\ngot:  %s\nwant: %s", recPage.Body.String(), wantBody)
	}

	// ActivityPub JSON: MUST NOT be rewritten!
	reqAP := httptest.NewRequest(http.MethodGet, "http://"+onionAddr+"/ap", nil)
	reqAP.Header.Set("Origin", "http://"+onionAddr)
	recAP := httptest.NewRecorder()
	onionH.ServeHTTP(recAP, reqAP)
	wantAP := `{"id":"https://example.com/users/alice","type":"Person"}`
	if recAP.Body.String() != wantAP {
		t.Fatalf("ActivityPub JSON must NOT be rewritten:\ngot:  %s\nwant: %s", recAP.Body.String(), wantAP)
	}

	// 3. Excluded PoP (edge-us) returns 451 on loopback .onion requests.
	mgrUS, err := NewManager(ManagerConfig{
		DataDir:       filepath.Join(t.TempDir(), "tor-us"),
		NodeID:        "edge-us",
		ClusterSecret: []byte("secret-for-tor-us-0123456789abcd"),
		Store:         store,
	})
	if err != nil {
		t.Fatalf("NewManager(us): %v", err)
	}
	defer mgrUS.Stop()
	recUS := httptest.NewRecorder()
	mgrUS.OnionHandler(upstreamPipeline).ServeHTTP(recUS, httptest.NewRequest(http.MethodGet, "http://"+onionAddr+"/page", nil))
	if recUS.Code != http.StatusUnavailableForLegalReasons {
		t.Fatalf("excluded edge-us onion request: want 451, got %d", recUS.Code)
	}
}

func TestManager_StagedKeySurvivesPreRaftReconcile(t *testing.T) {
	store := config.NewStore()
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-eu", Country: "DE", Continent: "EU"})

	mgr, err := NewManager(ManagerConfig{
		DataDir:       filepath.Join(t.TempDir(), "tor-stage"),
		NodeID:        "edge-eu",
		ClusterSecret: []byte("secret-for-staged-key-test-01234"),
		Store:         store,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Stop()

	key, err := GenerateV3Key()
	if err != nil {
		t.Fatalf("GenerateV3Key: %v", err)
	}
	defer key.Zero()

	svc := &pb.OnionServiceConfig{
		Id:           "staged-onion",
		Enabled:      true,
		OnionAddress: key.OnionAddress,
		BaseDomain:   "example.com",
	}

	// 1. StoreKeyAndDistribute BEFORE Raft commits svc into store.
	if err := mgr.StoreKeyAndDistribute(context.Background(), svc, key); err != nil {
		t.Fatalf("StoreKeyAndDistribute: %v", err)
	}
	// Immediate ScrubExcludedKeys + Reconcile must NOT destroy the staged key.
	if scrubbed := mgr.ScrubExcludedKeys(); scrubbed != 0 {
		t.Fatalf("ScrubExcludedKeys before Raft commit = %d, want 0", scrubbed)
	}
	mgr.Reconcile(context.Background())
	if !mgr.HasKey(svc.Id) {
		t.Fatal("staged key was scrubbed before Raft commit")
	}

	// 2. Follower receiving PUT /internal/tor/keys/{id} before Raft commit also keeps key across Reconcile.
	followerKey, err := GenerateV3Key()
	if err != nil {
		t.Fatalf("GenerateV3Key(follower): %v", err)
	}
	defer followerKey.Zero()
	putReq := httptest.NewRequest(http.MethodPut, InternalKeysPrefix+"follower-staged", strings.NewReader(followerKey.ControlBlob()))
	putRec := httptest.NewRecorder()
	mgr.ServeInternalKey(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT internal key status = %d, want 200", putRec.Code)
	}
	if scrubbed := mgr.ScrubExcludedKeys(); scrubbed != 0 {
		t.Fatalf("ScrubExcludedKeys scrubbed follower staged key: %d", scrubbed)
	}
	if !mgr.HasKey("follower-staged") {
		t.Fatal("follower staged key was lost before Raft commit")
	}

	// Explicit DELETE immediately clears staging and scrubs the key.
	delReq := httptest.NewRequest(http.MethodDelete, InternalKeysPrefix+"follower-staged", nil)
	delRec := httptest.NewRecorder()
	mgr.ServeInternalKey(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE internal key status = %d, want 200", delRec.Code)
	}
	if mgr.HasKey("follower-staged") {
		t.Fatal("explicit internal DELETE did not scrub staged key")
	}

	// 3. Once Raft commits svc, ScrubExcludedKeys keeps the key and clears staging so a subsequent delete scrubs immediately.
	store.SetOnionService(svc)
	if scrubbed := mgr.ScrubExcludedKeys(); scrubbed != 0 {
		t.Fatalf("ScrubExcludedKeys after compliant commit = %d, want 0", scrubbed)
	}
	if !mgr.HasKey(svc.Id) {
		t.Fatal("expected key retained after compliant Raft commit")
	}

	// Sovereignty exclusion scrubs immediately even if re-staged.
	svcExcluded := &pb.OnionServiceConfig{
		Id:           svc.Id,
		Enabled:      true,
		OnionAddress: svc.OnionAddress,
		BaseDomain:   svc.BaseDomain,
		Sovereignty: &pb.EdgeSovereigntyPolicy{
			Mode:      pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_DENY,
			Countries: []string{"DE"},
		},
	}
	store.SetOnionService(svcExcluded)
	if scrubbed := mgr.ScrubExcludedKeys(); scrubbed != 1 {
		t.Fatalf("ScrubExcludedKeys after sovereignty exclusion = %d, want 1", scrubbed)
	}
	if mgr.HasKey(svc.Id) {
		t.Fatal("excluded key should be scrubbed immediately")
	}

	// 4. Re-store, commit, then delete from Raft store (without waiting for 30s TTL): must scrub immediately.
	store.DeleteOnionService(svc.Id)
	if err := mgr.StoreKeyAndDistribute(context.Background(), svc, key); err != nil {
		t.Fatalf("StoreKeyAndDistribute (2nd): %v", err)
	}
	store.SetOnionService(svc)
	mgr.ScrubExcludedKeys() // commits + unstages
	store.DeleteOnionService(svc.Id)
	if scrubbed := mgr.ScrubExcludedKeys(); scrubbed != 1 {
		t.Fatalf("ScrubExcludedKeys after Raft delete = %d, want 1", scrubbed)
	}
	if mgr.HasKey(svc.Id) {
		t.Fatal("deleted service key should be scrubbed immediately")
	}

	// 5. Explicit DeleteKeyClusterWide immediately scrubs an uncommitted staged key.
	if err := mgr.StoreKeyAndDistribute(context.Background(), svc, key); err != nil {
		t.Fatalf("StoreKeyAndDistribute (3rd): %v", err)
	}
	mgr.DeleteKeyClusterWide(context.Background(), svc.Id)
	if mgr.HasKey(svc.Id) {
		t.Fatal("DeleteKeyClusterWide did not scrub staged key")
	}

	// 6. Orphaned uncommitted key IS scrubbed once staging TTL expires.
	mgr.stagingTTL = 20 * time.Millisecond
	if err := mgr.StoreKeyAndDistribute(context.Background(), svc, key); err != nil {
		t.Fatalf("StoreKeyAndDistribute (orphan): %v", err)
	}
	time.Sleep(35 * time.Millisecond)
	if scrubbed := mgr.ScrubExcludedKeys(); scrubbed != 1 {
		t.Fatalf("ScrubExcludedKeys after staging TTL expiry = %d, want 1", scrubbed)
	}
	if mgr.HasKey(svc.Id) {
		t.Fatal("expired orphan key should be scrubbed")
	}
}

func TestMiddleware_CSPStripping_SiblingSubdomains_AndGzipBodyRewrite(t *testing.T) {
	store := config.NewStore()
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-eu", Country: "DE", Continent: "EU"})

	key, err := GenerateV3Key()
	if err != nil {
		t.Fatalf("GenerateV3Key: %v", err)
	}
	defer key.Zero()
	onionAddr := key.OnionAddress

	store.SetOnionService(&pb.OnionServiceConfig{
		Id:                    "sub-onion",
		Enabled:               true,
		OnionAddress:          onionAddr,
		BaseDomain:            "example.com",
		DomainAliases:         map[string]string{"media": "cdn.example.com"},
		IncludeSubdomains:     true,
		RewriteResponseBodies: true,
	})

	mgr, err := NewManager(ManagerConfig{
		DataDir:       filepath.Join(t.TempDir(), "tor-csp"),
		NodeID:        "edge-eu",
		ClusterSecret: []byte("secret-for-csp-sub-gzip-test-012"),
		Store:         store,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Stop()

	var gotOrigin, gotReferer, gotAcceptEnc string
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotOrigin = r.Header.Get("Origin")
		gotReferer = r.Header.Get("Referer")
		gotAcceptEnc = r.Header.Get("Accept-Encoding")

		switch r.URL.Path {
		case "/csp":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Access-Control-Allow-Origin", "https://photos.cdn.example.com")
			w.Header().Set("Location", "https://auth.example.com/callback")
			w.Header().Set("Set-Cookie", "sid=xyz; Domain=photos.example.com; Path=/; HttpOnly")
			w.Header().Set("Content-Security-Policy",
				"base-uri 'self'; default-src 'none'; connect-src 'self' https://fonts.gstatic.com https://photos.cdn.example.com https://cdn.example.com wss://live.example.com; img-src 'self' data: https://*.example.com; block-all-mixed-content; Upgrade-Insecure-Requests;")
			w.Header().Set("Content-Security-Policy-Report-Only", "upgrade-insecure-requests; block-all-mixed-content")
			_, _ = io.WriteString(w, `<img src="https://photos.cdn.example.com/1.jpg"><img src="https://cdn.example.com/2.jpg"><a href="https://example.com.other.org/keep">k</a>`)

		case "/gzip-json":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("ETag", `"v1"`)
			var gzBuf bytes.Buffer
			gz := gzip.NewWriter(&gzBuf)
			_, _ = gz.Write([]byte(`{"img":"https://photos.cdn.example.com/a.webp","ext":"https://fonts.gstatic.com/f.woff2","alias":"https://cdn.example.com/b.webp"}`))
			_ = gz.Close()
			w.Header().Set("Content-Length", strconv.Itoa(gzBuf.Len()))
			_, _ = w.Write(gzBuf.Bytes())

		case "/gzip-ap":
			w.Header().Set("Content-Type", "application/activity+json")
			w.Header().Set("Content-Encoding", "gzip")
			var gzBuf bytes.Buffer
			gz := gzip.NewWriter(&gzBuf)
			_, _ = gz.Write([]byte(`{"id":"https://photos.example.com/users/alice"}`))
			_ = gz.Close()
			_, _ = w.Write(gzBuf.Bytes())
		}
	})

	h := mgr.OnionHandler(upstream)

	// 1. CSP stripping + multi-level sibling subdomain rewriting (Origin, Referer, ACAO, Location, Set-Cookie, CSP, HTML body).
	req := httptest.NewRequest(http.MethodGet, "http://photos."+onionAddr+"/csp", nil)
	req.Header.Set("Origin", "http://photos.cdn."+onionAddr)
	req.Header.Set("Referer", "http://auth."+onionAddr+"/login")
	req.Header.Set("Accept-Encoding", "gzip, br")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if gotOrigin != "https://photos.cdn.example.com" {
		t.Fatalf("inbound sibling Origin = %q, want https://photos.cdn.example.com", gotOrigin)
	}
	if gotReferer != "https://auth.example.com/login" {
		t.Fatalf("inbound sibling Referer = %q, want https://auth.example.com/login", gotReferer)
	}
	if gotAcceptEnc != "" {
		t.Fatalf("expected Accept-Encoding stripped when rewrite_response_bodies=true, got %q", gotAcceptEnc)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "http://photos.cdn."+onionAddr {
		t.Fatalf("ACAO = %q, want http://photos.cdn.%s", got, onionAddr)
	}
	if got := rec.Header().Get("Location"); got != "http://auth."+onionAddr+"/callback" {
		t.Fatalf("Location = %q, want http://auth.%s/callback", got, onionAddr)
	}
	if got := rec.Header().Get("Set-Cookie"); !strings.Contains(got, "Domain=photos."+onionAddr) {
		t.Fatalf("Set-Cookie = %q, want Domain=photos.%s", got, onionAddr)
	}

	csp := rec.Header().Get("Content-Security-Policy")
	if strings.Contains(strings.ToLower(csp), "upgrade-insecure-requests") || strings.Contains(strings.ToLower(csp), "block-all-mixed-content") {
		t.Fatalf("CSP must strip upgrade-insecure-requests & block-all-mixed-content, got: %q", csp)
	}
	wantCSP := "base-uri 'self'; default-src 'none'; connect-src 'self' https://fonts.gstatic.com http://photos.cdn." + onionAddr + " http://media." + onionAddr + " ws://live." + onionAddr + "; img-src 'self' data: http://*." + onionAddr
	if csp != wantCSP {
		t.Fatalf("CSP mismatch:\ngot:  %q\nwant: %q", csp, wantCSP)
	}
	if ro := rec.Header().Get("Content-Security-Policy-Report-Only"); ro != "" {
		t.Fatalf("expected Report-Only CSP deleted when all directives stripped, got %q", ro)
	}

	wantHTML := `<img src="http://photos.cdn.` + onionAddr + `/1.jpg"><img src="http://media.` + onionAddr + `/2.jpg"><a href="https://example.com.other.org/keep">k</a>`
	if rec.Body.String() != wantHTML {
		t.Fatalf("HTML body mismatch:\ngot:  %s\nwant: %s", rec.Body.String(), wantHTML)
	}

	// 2. Transparent gzip decompression & sibling subdomain + alias body rewriting.
	reqGZ := httptest.NewRequest(http.MethodGet, "http://photos."+onionAddr+"/gzip-json", nil)
	recGZ := httptest.NewRecorder()
	h.ServeHTTP(recGZ, reqGZ)

	if ce := recGZ.Header().Get("Content-Encoding"); ce != "" {
		t.Fatalf("expected Content-Encoding removed after gzip rewrite, got %q", ce)
	}
	wantJSON := `{"img":"http://photos.cdn.` + onionAddr + `/a.webp","ext":"https://fonts.gstatic.com/f.woff2","alias":"http://media.` + onionAddr + `/b.webp"}`
	if recGZ.Body.String() != wantJSON {
		t.Fatalf("gzip JSON rewrite mismatch:\ngot:  %s\nwant: %s", recGZ.Body.String(), wantJSON)
	}
	if cl := recGZ.Header().Get("Content-Length"); cl != strconv.Itoa(len(wantJSON)) {
		t.Fatalf("Content-Length = %q, want %d", cl, len(wantJSON))
	}

	// 3. ActivityPub JSON-LD remains untouched even when gzipped.
	reqAP := httptest.NewRequest(http.MethodGet, "http://photos."+onionAddr+"/gzip-ap", nil)
	recAP := httptest.NewRecorder()
	h.ServeHTTP(recAP, reqAP)
	if ce := recAP.Header().Get("Content-Encoding"); ce != "gzip" {
		t.Fatalf("ActivityPub gzip response should pass through untouched, got Content-Encoding=%q", ce)
	}
	gzR, err := gzip.NewReader(bytes.NewReader(recAP.Body.Bytes()))
	if err != nil {
		t.Fatalf("gunzip ActivityPub: %v", err)
	}
	apBytes, _ := io.ReadAll(gzR)
	_ = gzR.Close()
	if string(apBytes) != `{"id":"https://photos.example.com/users/alice"}` {
		t.Fatalf("ActivityPub body must not be rewritten, got %s", string(apBytes))
	}
}

func TestMiddleware_OnionHTTPShim_HTMLInjection_AndCSPClearnetPreservation(t *testing.T) {
	store := config.NewStore()
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-eu", Country: "DE", Continent: "EU"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-us", Country: "US", Continent: "NA"})

	key, err := GenerateV3Key()
	if err != nil {
		t.Fatalf("GenerateV3Key: %v", err)
	}
	defer key.Zero()
	onionAddr := key.OnionAddress

	// RewriteResponseBodies=false: CSP must preserve clearnet sources alongside .onion,
	// while HTML responses still get the same-origin HTTP-scheme shim injected.
	store.SetOnionService(&pb.OnionServiceConfig{
		Id:                    "spa-onion",
		Enabled:               true,
		OnionAddress:          onionAddr,
		BaseDomain:            "example.com",
		DomainAliases:         map[string]string{"media": "cdn.example.com"},
		IncludeSubdomains:     true,
		RewriteResponseBodies: false,
		Sovereignty: &pb.EdgeSovereigntyPolicy{
			Mode:      pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_DENY,
			Countries: []string{"US"},
		},
	})

	mgrEU, err := NewManager(ManagerConfig{
		DataDir:       filepath.Join(t.TempDir(), "tor-shim-eu"),
		NodeID:        "edge-eu",
		ClusterSecret: []byte("secret-for-shim-test-eu-01234567"),
		Store:         store,
	})
	if err != nil {
		t.Fatalf("NewManager(eu): %v", err)
	}
	defer mgrEU.Stop()

	mgrUS, err := NewManager(ManagerConfig{
		DataDir:       filepath.Join(t.TempDir(), "tor-shim-us"),
		NodeID:        "edge-us",
		ClusterSecret: []byte("secret-for-shim-test-us-01234567"),
		Store:         store,
	})
	if err != nil {
		t.Fatalf("NewManager(us): %v", err)
	}
	defer mgrUS.Stop()

	var upstreamHits int
	var lastAcceptEnc, lastIfNoneMatch string
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits++
		lastAcceptEnc = r.Header.Get("Accept-Encoding")
		lastIfNoneMatch = r.Header.Get("If-None-Match")

		switch r.URL.Path {
		case "/app":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("ETag", `"html-v1"`)
			w.Header().Set("Content-Security-Policy",
				"default-src 'none'; script-src 'self'; connect-src 'self' https://fonts.gstatic.com https://photos.cdn.example.com https://cdn.example.com wss://live.example.com; img-src 'self' https://*.example.com https://photos.cdn.example.com https://photos.cdn.example.com; block-all-mixed-content; upgrade-insecure-requests")
			body := `<!doctype html><html><HEAD lang="en"><script type="importmap" integrity="sha384-abc">{"imports":{}}</script><title>App</title></HEAD><body><img src="https://photos.cdn.example.com/p.jpg"></body></html>`
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			_, _ = io.WriteString(w, body)

		case "/gzip-html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("ETag", `"gz-html-v1"`)
			var gzBuf bytes.Buffer
			gz := gzip.NewWriter(&gzBuf)
			_, _ = gz.Write([]byte(`<!doctype html><html><head><meta charset="utf-8"></head><body>ok</body></html>`))
			_ = gz.Close()
			w.Header().Set("Content-Length", strconv.Itoa(gzBuf.Len()))
			_, _ = w.Write(gzBuf.Bytes())

		case "/nonce-html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("ETag", `"nonce-v1"`)
			w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'nonce-AbCd1234+/=_-'")
			_, _ = io.WriteString(w, `<html><head><title>N</title></head><body></body></html>`)

		case "/bad-nonce-html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", `script-src 'nonce-bad"quote'`)
			_, _ = io.WriteString(w, `<html><head></head><body></body></html>`)

		case "/already-injected":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, `<html><head><script src="/.edge/onion-shim.js"></script></head><body></body></html>`)

		case "/fragment":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("ETag", `"frag-v1"`)
			_, _ = io.WriteString(w, `<header>nav</header><section>partial</section>`)

		case "/json":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("ETag", `"json-v1"`)
			_, _ = io.WriteString(w, `{"html":"<head></head>"}`)

		case "/not-found":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `<html><head></head><body>404</body></html>`)
		}
	})

	hEU := mgrEU.OnionHandler(upstream)
	hUS := mgrUS.OnionHandler(upstream)

	// 1. Shim serving: GET, HEAD, 451 sovereignty, 404 unknown .onion.
	reqShim := httptest.NewRequest(http.MethodGet, "http://photos."+onionAddr+onionHTTPShimPath, nil)
	recShim := httptest.NewRecorder()
	hEU.ServeHTTP(recShim, reqShim)
	if recShim.Code != http.StatusOK {
		t.Fatalf("GET shim status = %d, want 200", recShim.Code)
	}
	if upstreamHits != 0 {
		t.Fatalf("shim GET should not hit upstream, hits=%d", upstreamHits)
	}
	if ct := recShim.Header().Get("Content-Type"); ct != "application/javascript; charset=utf-8" {
		t.Fatalf("shim Content-Type = %q", ct)
	}
	if cc := recShim.Header().Get("Cache-Control"); cc != "public, max-age=60" {
		t.Fatalf("shim Cache-Control = %q, want public, max-age=60", cc)
	}
	if vary := recShim.Header().Get("Vary"); vary != "Host" {
		t.Fatalf("shim Vary = %q, want Host", vary)
	}
	if xcto := recShim.Header().Get("X-Content-Type-Options"); xcto != "nosniff" {
		t.Fatalf("shim X-Content-Type-Options = %q", xcto)
	}
	if corp := recShim.Header().Get("Cross-Origin-Resource-Policy"); corp != "same-origin" {
		t.Fatalf("shim CORP = %q", corp)
	}
	shimBody := recShim.Body.String()
	for _, needle := range []string{"window.Request", "window.fetch", "XMLHttpRequest", "WebSocket", "EventSource", "sendBeacon"} {
		if !strings.Contains(shimBody, needle) {
			t.Fatalf("shim JS missing %q", needle)
		}
	}
	// Parse embedded JSON config argument from `})(<json>);\n`.
	cfgStart := strings.LastIndex(shimBody, "})(")
	cfgEnd := strings.LastIndex(shimBody, ");")
	if cfgStart < 0 || cfgEnd <= cfgStart+3 {
		t.Fatalf("could not locate embedded shim config JSON in %q", shimBody)
	}
	var gotCfg onionShimConfig
	if err := json.Unmarshal([]byte(shimBody[cfgStart+3:cfgEnd]), &gotCfg); err != nil {
		t.Fatalf("unmarshal embedded shim config: %v", err)
	}
	if gotCfg.OnionBase != onionAddr || gotCfg.BaseDomain != "example.com" || !gotCfg.IncludeSubdomains {
		t.Fatalf("unexpected embedded shim config: %+v", gotCfg)
	}
	if gotCfg.HostMap["example.com"] != onionAddr ||
		gotCfg.HostMap["photos.example.com"] != "photos."+onionAddr ||
		gotCfg.HostMap["cdn.example.com"] != "media."+onionAddr {
		t.Fatalf("unexpected embedded shim hostMap: %+v", gotCfg.HostMap)
	}

	reqShimHead := httptest.NewRequest(http.MethodHead, "http://photos."+onionAddr+onionHTTPShimPath, nil)
	recShimHead := httptest.NewRecorder()
	hEU.ServeHTTP(recShimHead, reqShimHead)
	if recShimHead.Code != http.StatusOK || recShimHead.Body.Len() != 0 {
		t.Fatalf("HEAD shim = (code=%d, len=%d), want (200, 0)", recShimHead.Code, recShimHead.Body.Len())
	}
	if recShimHead.Header().Get("Vary") != "Host" {
		t.Fatalf("HEAD shim Vary = %q, want Host", recShimHead.Header().Get("Vary"))
	}
	if recShimHead.Header().Get("Content-Length") != strconv.Itoa(len(shimBody)) {
		t.Fatalf("HEAD shim Content-Length = %q, want %d", recShimHead.Header().Get("Content-Length"), len(shimBody))
	}

	// Excluded PoP returns 451 even on shim path.
	recShimUS := httptest.NewRecorder()
	hUS.ServeHTTP(recShimUS, httptest.NewRequest(http.MethodGet, "http://photos."+onionAddr+onionHTTPShimPath, nil))
	if recShimUS.Code != http.StatusUnavailableForLegalReasons {
		t.Fatalf("excluded PoP GET shim status = %d, want 451", recShimUS.Code)
	}

	// Unknown .onion returns 404 on shim path.
	recShim404 := httptest.NewRecorder()
	hEU.ServeHTTP(recShim404, httptest.NewRequest(http.MethodGet, "http://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion"+onionHTTPShimPath, nil))
	if recShim404.Code != http.StatusNotFound {
		t.Fatalf("unknown .onion GET shim status = %d, want 404", recShim404.Code)
	}

	// Legacy /.flaron/onion-http-shim.js alias must NOT be served by the shim handler.
	if onionHTTPShimPath != "/.edge/onion-shim.js" {
		t.Fatalf("onionHTTPShimPath = %q, want /.edge/onion-shim.js", onionHTTPShimPath)
	}
	recLegacy := httptest.NewRecorder()
	hEU.ServeHTTP(recLegacy, httptest.NewRequest(http.MethodGet, "http://photos."+onionAddr+"/.flaron/onion-http-shim.js", nil))
	if strings.Contains(recLegacy.Body.String(), "__FLARON_ONION_SHIM__") {
		t.Fatalf("legacy /.flaron/onion-http-shim.js must not serve onion shim")
	}

	// 2. Plain HTML: strips Accept-Encoding & If-None-Match on Accept: text/html,
	//    injects shim after <HEAD lang="en">, preserves SRI importmap, removes ETag,
	//    updates Content-Length, and CSP keeps BOTH .onion and clearnet sources (deduplicated).
	reqApp := httptest.NewRequest(http.MethodGet, "http://photos."+onionAddr+"/app", nil)
	reqApp.Header.Set("Accept", "text/html,application/xhtml+xml")
	reqApp.Header.Set("Accept-Encoding", "br, gzip")
	reqApp.Header.Set("If-None-Match", `"html-v1"`)
	recApp := httptest.NewRecorder()
	hEU.ServeHTTP(recApp, reqApp)
	if lastAcceptEnc != "" || lastIfNoneMatch != "" {
		t.Fatalf("expected Accept-Encoding & If-None-Match stripped for text/html, got ae=%q inm=%q", lastAcceptEnc, lastIfNoneMatch)
	}
	if etag := recApp.Header().Get("ETag"); etag != "" {
		t.Fatalf("expected ETag deleted after HTML shim injection, got %q", etag)
	}
	wantAppBody := `<!doctype html><html><HEAD lang="en"><script src="/.edge/onion-shim.js"></script><script type="importmap" integrity="sha384-abc">{"imports":{}}</script><title>App</title></HEAD><body><img src="https://photos.cdn.example.com/p.jpg"></body></html>`
	if recApp.Body.String() != wantAppBody {
		t.Fatalf("plain HTML shim injection mismatch:\ngot:  %s\nwant: %s", recApp.Body.String(), wantAppBody)
	}
	if cl := recApp.Header().Get("Content-Length"); cl != strconv.Itoa(len(wantAppBody)) {
		t.Fatalf("plain HTML Content-Length = %q, want %d", cl, len(wantAppBody))
	}

	// CSP with RewriteResponseBodies=false: stripped directives + both .onion and clearnet sources, deduplicated.
	csp := recApp.Header().Get("Content-Security-Policy")
	wantCSP := "default-src 'none'; script-src 'self'; " +
		"connect-src 'self' https://fonts.gstatic.com " +
		"http://photos.cdn." + onionAddr + " https://photos.cdn.example.com " +
		"http://media." + onionAddr + " https://cdn.example.com " +
		"ws://live." + onionAddr + " wss://live.example.com; " +
		"img-src 'self' http://*." + onionAddr + " https://*.example.com " +
		"http://photos.cdn." + onionAddr + " https://photos.cdn.example.com"
	if csp != wantCSP {
		t.Fatalf("CSP (keepClearnetSources=true) mismatch:\ngot:  %q\nwant: %q", csp, wantCSP)
	}

	// 3. Gzip HTML: transparently decompressed, shim injected, Content-Encoding & ETag removed.
	recGZ := httptest.NewRecorder()
	hEU.ServeHTTP(recGZ, httptest.NewRequest(http.MethodGet, "http://photos."+onionAddr+"/gzip-html", nil))
	if recGZ.Header().Get("Content-Encoding") != "" || recGZ.Header().Get("ETag") != "" {
		t.Fatalf("gzip HTML should strip Content-Encoding & ETag, got ce=%q etag=%q", recGZ.Header().Get("Content-Encoding"), recGZ.Header().Get("ETag"))
	}
	wantGZBody := `<!doctype html><html><head><script src="/.edge/onion-shim.js"></script><meta charset="utf-8"></head><body>ok</body></html>`
	if recGZ.Body.String() != wantGZBody {
		t.Fatalf("gzip HTML injection mismatch:\ngot:  %s\nwant: %s", recGZ.Body.String(), wantGZBody)
	}
	if cl := recGZ.Header().Get("Content-Length"); cl != strconv.Itoa(len(wantGZBody)) {
		t.Fatalf("gzip HTML Content-Length = %q, want %d", cl, len(wantGZBody))
	}

	// 4. Nonce propagation from script-src (and rejection of invalid nonce chars).
	recNonce := httptest.NewRecorder()
	hEU.ServeHTTP(recNonce, httptest.NewRequest(http.MethodGet, "http://photos."+onionAddr+"/nonce-html", nil))
	wantNonceBody := `<html><head><script src="/.edge/onion-shim.js" nonce="AbCd1234+/=_-"></script><title>N</title></head><body></body></html>`
	if recNonce.Body.String() != wantNonceBody {
		t.Fatalf("nonce HTML mismatch:\ngot:  %s\nwant: %s", recNonce.Body.String(), wantNonceBody)
	}
	if recNonce.Header().Get("ETag") != "" {
		t.Fatalf("expected ETag removed on nonce HTML injection")
	}

	recBadNonce := httptest.NewRecorder()
	hEU.ServeHTTP(recBadNonce, httptest.NewRequest(http.MethodGet, "http://photos."+onionAddr+"/bad-nonce-html", nil))
	wantBadNonceBody := `<html><head><script src="/.edge/onion-shim.js"></script></head><body></body></html>`
	if recBadNonce.Body.String() != wantBadNonceBody {
		t.Fatalf("invalid nonce should be ignored:\ngot:  %s\nwant: %s", recBadNonce.Body.String(), wantBadNonceBody)
	}

	// 5. Idempotency: HTML already containing shim path is not double-injected.
	recDup := httptest.NewRecorder()
	hEU.ServeHTTP(recDup, httptest.NewRequest(http.MethodGet, "http://photos."+onionAddr+"/already-injected", nil))
	if count := strings.Count(recDup.Body.String(), onionHTTPShimPath); count != 1 {
		t.Fatalf("expected shim path once, got %d in %s", count, recDup.Body.String())
	}

	// 6. Non-HTML, HTML fragment without <head>, HEAD request, and 404 HTML are NOT injected.
	recFrag := httptest.NewRecorder()
	hEU.ServeHTTP(recFrag, httptest.NewRequest(http.MethodGet, "http://photos."+onionAddr+"/fragment", nil))
	if recFrag.Body.String() != `<header>nav</header><section>partial</section>` {
		t.Fatalf("HTML fragment should not be modified, got %s", recFrag.Body.String())
	}
	if recFrag.Header().Get("ETag") != `"frag-v1"` {
		t.Fatalf("unmutated fragment should keep ETag, got %q", recFrag.Header().Get("ETag"))
	}

	recJSON := httptest.NewRecorder()
	hEU.ServeHTTP(recJSON, httptest.NewRequest(http.MethodGet, "http://photos."+onionAddr+"/json", nil))
	if recJSON.Body.String() != `{"html":"<head></head>"}` {
		t.Fatalf("JSON must not be injected, got %s", recJSON.Body.String())
	}
	if recJSON.Header().Get("ETag") != `"json-v1"` {
		t.Fatalf("unmutated JSON should keep ETag, got %q", recJSON.Header().Get("ETag"))
	}

	rec404 := httptest.NewRecorder()
	hEU.ServeHTTP(rec404, httptest.NewRequest(http.MethodGet, "http://photos."+onionAddr+"/not-found", nil))
	if strings.Contains(rec404.Body.String(), onionHTTPShimPath) {
		t.Fatalf("404 HTML should not be injected, got %s", rec404.Body.String())
	}

	recHead := httptest.NewRecorder()
	hEU.ServeHTTP(recHead, httptest.NewRequest(http.MethodHead, "http://photos."+onionAddr+"/app", nil))
	if recHead.Code != http.StatusOK || strings.Contains(recHead.Body.String(), onionHTTPShimPath) {
		t.Fatalf("HEAD HTML should not inject shim, code=%d body=%q", recHead.Code, recHead.Body.String())
	}

	// 7. Direct rewriteCSPHeader comparison: RewriteResponseBodies=true (keepClearnetSources=false)
	//    strictly replaces clearnet host tokens with .onion equivalents.
	rw := newOnionRewriter(store.ListOnionServices()[0], "photos."+onionAddr, "photos.example.com")
	rawCSP := "connect-src 'self' https://fonts.gstatic.com https://photos.cdn.example.com; upgrade-insecure-requests; block-all-mixed-content"
	gotStrict := rw.rewriteCSPHeader(rawCSP, false)
	wantStrict := "connect-src 'self' https://fonts.gstatic.com http://photos.cdn." + onionAddr
	if gotStrict != wantStrict {
		t.Fatalf("rewriteCSPHeader(keepClearnet=false) = %q, want %q", gotStrict, wantStrict)
	}
	gotKeep := rw.rewriteCSPHeader(rawCSP, true)
	wantKeep := "connect-src 'self' https://fonts.gstatic.com http://photos.cdn." + onionAddr + " https://photos.cdn.example.com"
	if gotKeep != wantKeep {
		t.Fatalf("rewriteCSPHeader(keepClearnet=true) = %q, want %q", gotKeep, wantKeep)
	}
}

func TestBuildOnionHTTPShimJS_ClearnetRewriting_AndRuntimeVM(t *testing.T) {
	key, err := GenerateV3Key()
	if err != nil {
		t.Fatalf("GenerateV3Key: %v", err)
	}
	defer key.Zero()
	onionAddr := key.OnionAddress

	svcWithSubs := &pb.OnionServiceConfig{
		Id:                "subs-on",
		Enabled:           true,
		OnionAddress:      onionAddr,
		BaseDomain:        "example.com",
		DomainAliases:     map[string]string{"custom": "custom.other.org"},
		IncludeSubdomains: true,
	}
	rwWithSubs := newOnionRewriter(svcWithSubs, "photos."+onionAddr, "photos.example.com")
	jsWithSubs := buildOnionHTTPShimJS(rwWithSubs)

	svcNoSubs := &pb.OnionServiceConfig{
		Id:                "subs-off",
		Enabled:           true,
		OnionAddress:      onionAddr,
		BaseDomain:        "example.com",
		DomainAliases:     map[string]string{"custom": "custom.other.org"},
		IncludeSubdomains: false,
	}
	rwNoSubs := newOnionRewriter(svcNoSubs, "photos."+onionAddr, "photos.example.com")
	jsNoSubs := buildOnionHTTPShimJS(rwNoSubs)

	parseCfg := func(js string) onionShimConfig {
		t.Helper()
		start := strings.LastIndex(js, "})(")
		end := strings.LastIndex(js, ");")
		if start < 0 || end <= start+3 {
			t.Fatalf("missing embedded config in shim JS")
		}
		var cfg onionShimConfig
		if err := json.Unmarshal([]byte(js[start+3:end]), &cfg); err != nil {
			t.Fatalf("unmarshal config: %v", err)
		}
		return cfg
	}

	cfgOn := parseCfg(jsWithSubs)
	if !cfgOn.IncludeSubdomains || cfgOn.HostMap["custom.other.org"] != "custom."+onionAddr || cfgOn.HostMap["photos.example.com"] != "photos."+onionAddr {
		t.Fatalf("unexpected subs-on config: %+v", cfgOn)
	}
	cfgOff := parseCfg(jsNoSubs)
	if cfgOff.IncludeSubdomains || cfgOff.HostMap["custom.other.org"] != "custom."+onionAddr || cfgOff.HostMap["photos.example.com"] != "photos."+onionAddr || cfgOff.HostMap["example.com"] != onionAddr {
		t.Fatalf("unexpected subs-off config: %+v", cfgOff)
	}

	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not found in PATH; skipping JS runtime VM verification")
	}

	harness := `
const vm = require("vm");
const assert = require("assert");
const input = JSON.parse(process.env.SHIM_TEST_INPUT);
const base = input.onionBase;

function runInCtx(js, proto, hostname) {
  const calls = { fetch: [], xhr: [], ws: [], es: [], beacon: [] };
  class FakeRequest {
    constructor(inp, init) {
      if (inp instanceof FakeRequest) {
        this.url = inp.url;
        this.method = (init && init.method) || inp.method;
        this.headers = (init && init.headers) || inp.headers;
      } else {
        this.url = String(inp);
        this.method = (init && init.method) || "GET";
        this.headers = (init && init.headers) || {};
      }
      this.mode = "cors";
      this.credentials = "same-origin";
      this.cache = "default";
      this.redirect = "follow";
      this.referrer = "about:client";
      this.referrerPolicy = "";
      this.integrity = "";
      this.keepalive = false;
      this.signal = null;
      this.body = (init && init.body) || null;
    }
  }
  function FakeXHR() {}
  FakeXHR.prototype.open = function(method, url) { calls.xhr.push([method, String(url)]); };
  class FakeWS { constructor(url, protos) { calls.ws.push([String(url), protos]); } }
  FakeWS.OPEN = 1;
  class FakeES { constructor(url) { calls.es.push(String(url)); } }
  const nav = { sendBeacon(url, data) { calls.beacon.push([String(url), data]); return true; } };
  const win = {
    location: { protocol: proto, hostname },
    URL,
    Request: FakeRequest,
    fetch(inp) { calls.fetch.push(inp instanceof FakeRequest ? inp.url : String(inp)); return Promise.resolve(); },
    XMLHttpRequest: FakeXHR,
    WebSocket: FakeWS,
    EventSource: FakeES,
    navigator: nav,
  };
  win.window = win;
  const ctx = vm.createContext({ window: win, URL, XMLHttpRequest: FakeXHR, navigator: nav, Proxy, Reflect, Array });
  vm.runInContext(js, ctx);
  return { win, calls, FakeRequest };
}

// 1. includeSubdomains: true
{
  const { win, calls, FakeRequest } = runInCtx(input.jsWithSubs, "http:", "photos." + base);
  assert.strictEqual(win.__flaronOnionHTTPShim, true);

  // Same-root .onion https -> http
  assert.strictEqual(new win.Request("https://photos." + base + "/api").url, "http://photos." + base + "/api");
  assert.strictEqual(new win.Request("https://photos." + base + ":443/api").url, "http://photos." + base + "/api");

  // Current domain mapping
  assert.strictEqual(new win.Request("https://photos.example.com/api?x=1").url, "http://photos." + base + "/api?x=1");
  // Base domain
  assert.strictEqual(new win.Request("https://example.com/feed").url, "http://" + base + "/feed");
  // Wildcard multi-label subdomain
  assert.strictEqual(new win.Request("https://photos.cdn.example.com/img.jpg").url, "http://photos.cdn." + base + "/img.jpg");
  assert.strictEqual(new win.Request(new URL("https://photos.cdn.example.com/img.jpg")).url, "http://photos.cdn." + base + "/img.jpg");
  // Protocol-relative
  assert.strictEqual(new win.Request("//cdn.example.com/a.png").url, "http://cdn." + base + "/a.png");
  // Explicit alias
  assert.strictEqual(new win.Request("https://custom.other.org/v1").url, "http://custom." + base + "/v1");
  // External & relative untouched
  assert.strictEqual(new win.Request("https://thirdparty.org/x").url, "https://thirdparty.org/x");
  assert.strictEqual(new win.Request("//thirdparty.org/x").url, "//thirdparty.org/x");
  assert.strictEqual(new win.Request("/api/v1/articles").url, "/api/v1/articles");
  assert.strictEqual(new win.Request("///not-proto-rel").url, "///not-proto-rel");

  // fetch with string, URL, and unwrapped Request
  const rawReq = new FakeRequest("https://photos.example.com/raw", { method: "POST", body: "ok" });
  win.fetch("https://photos.cdn.example.com/f1");
  win.fetch(new URL("http://example.com:80/f2"));
  win.fetch(rawReq);
  win.fetch("//cdn.example.com/a.png");
  win.fetch("https://thirdparty.org/x");
  win.fetch("/api/v1/articles");
  assert.deepStrictEqual(calls.fetch, [
    "http://photos.cdn." + base + "/f1",
    "http://" + base + "/f2",
    "http://photos." + base + "/raw",
    "http://cdn." + base + "/a.png",
    "https://thirdparty.org/x",
    "/api/v1/articles",
  ]);

  // XHR
  const x = new win.XMLHttpRequest();
  x.open("GET", "https://photos.example.com/api?x=1");
  x.open("GET", "https://thirdparty.org/x");
  x.open("GET", "/api/v1/articles");
  assert.deepStrictEqual(calls.xhr, [
    ["GET", "http://photos." + base + "/api?x=1"],
    ["GET", "https://thirdparty.org/x"],
    ["GET", "/api/v1/articles"],
  ]);

  // WebSocket
  new win.WebSocket("wss://chat.example.com/ws", ["json"]);
  new win.WebSocket("wss://photos." + base + ":443/live");
  new win.WebSocket("wss://thirdparty.org/ws");
  assert.strictEqual(win.WebSocket.OPEN, 1);
  assert.deepStrictEqual(calls.ws, [
    ["ws://chat." + base + "/ws", ["json"]],
    ["ws://photos." + base + "/live", undefined],
    ["wss://thirdparty.org/ws", undefined],
  ]);

  // EventSource & sendBeacon
  new win.EventSource("https://events.example.com/sse");
  new win.EventSource("https://thirdparty.org/sse");
  assert.deepStrictEqual(calls.es, [
    "http://events." + base + "/sse",
    "https://thirdparty.org/sse",
  ]);
  win.navigator.sendBeacon("https://custom.other.org/b", "1");
  win.navigator.sendBeacon("https://thirdparty.org/b", "1");
  assert.deepStrictEqual(calls.beacon, [
    ["http://custom." + base + "/b", "1"],
    ["https://thirdparty.org/b", "1"],
  ]);
}

// 2. includeSubdomains: false
{
  const { win } = runInCtx(input.jsNoSubs, "http:", "photos." + base);
  assert.strictEqual(win.__flaronOnionHTTPShim, true);
  // Arbitrary subdomain MUST NOT be rewritten
  assert.strictEqual(new win.Request("https://other.example.com/x").url, "https://other.example.com/x");
  assert.strictEqual(new win.Request("//other.example.com/x").url, "//other.example.com/x");
  // Current domain, base domain, explicit alias, and same-root .onion STILL rewritten
  assert.strictEqual(new win.Request("https://photos.example.com/api?x=1").url, "http://photos." + base + "/api?x=1");
  assert.strictEqual(new win.Request("https://example.com/feed").url, "http://" + base + "/feed");
  assert.strictEqual(new win.Request("https://custom.other.org/v1").url, "http://custom." + base + "/v1");
  assert.strictEqual(new win.Request("https://photos." + base + "/api").url, "http://photos." + base + "/api");
}

// 3. Inactive on https:// or non-.onion
assert.strictEqual(runInCtx(input.jsWithSubs, "https:", "photos." + base).win.__flaronOnionHTTPShim, undefined);
assert.strictEqual(runInCtx(input.jsWithSubs, "http:", "photos.example.com").win.__flaronOnionHTTPShim, undefined);
`

	payload, err := json.Marshal(map[string]string{
		"onionBase":  onionAddr,
		"jsWithSubs": jsWithSubs,
		"jsNoSubs":   jsNoSubs,
	})
	if err != nil {
		t.Fatalf("marshal node test payload: %v", err)
	}
	cmd := exec.Command(nodeBin, "-e", harness)
	cmd.Env = append(os.Environ(), "SHIM_TEST_INPUT="+string(payload))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("node shim runtime VM test failed: %v\noutput:\n%s", err, string(out))
	}
}

type hijackableResponseWriter struct {
	*httptest.ResponseRecorder
	hijacked bool
	conn     net.Conn
}

func (h *hijackableResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h.hijacked = true
	return h.conn, bufio.NewReadWriter(bufio.NewReader(h.conn), bufio.NewWriter(h.conn)), nil
}

func TestMiddleware_NullOriginCORS_AltSvcStrip_AndHijacker(t *testing.T) {
	store := config.NewStore()
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-eu", Country: "DE", Continent: "EU"})

	key, err := GenerateV3Key()
	if err != nil {
		t.Fatalf("GenerateV3Key: %v", err)
	}
	defer key.Zero()
	onionAddr := key.OnionAddress

	store.SetOnionService(&pb.OnionServiceConfig{
		Id:                "cors-ws-onion",
		Enabled:           true,
		OnionAddress:      onionAddr,
		BaseDomain:        "example.com",
		IncludeSubdomains: true,
	})

	mgr, err := NewManager(ManagerConfig{
		DataDir:       filepath.Join(t.TempDir(), "tor-cors-ws"),
		NodeID:        "edge-eu",
		ClusterSecret: []byte("secret-for-cors-ws-test-01234567"),
		Store:         store,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Stop()

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/null-cors":
			w.Header().Set("Access-Control-Allow-Origin", "null")
			w.Header().Set("Alt-Svc", `h3=":443"; ma=2592000`)
			w.WriteHeader(http.StatusOK)
		case "/null-cors-cred":
			w.Header().Set("Access-Control-Allow-Origin", "null")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Alt-Svc", `h3=":443"; ma=2592000`)
			w.WriteHeader(http.StatusOK)
		case "/no-cors":
			w.Header().Set("Alt-Svc", `h3=":443"; ma=2592000`)
			w.WriteHeader(http.StatusOK)
		case "/explicit-cors":
			w.Header().Set("Access-Control-Allow-Origin", "https://photos.example.com")
			w.WriteHeader(http.StatusOK)
		case "/ws":
			rc := http.NewResponseController(w)
			conn, rw, err := rc.Hijack()
			if err != nil {
				http.Error(w, "hijack failed: "+err.Error(), http.StatusInternalServerError)
				return
			}
			_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\n\r\n")
			_ = rw.Flush()
			_ = conn.Close()
		}
	})

	h := mgr.OnionHandler(upstream)

	// 1. Origin: null + ACAO: null (no credentials) on OPTIONS and GET -> upgraded to "*"; Alt-Svc stripped.
	for _, method := range []string{http.MethodOptions, http.MethodGet} {
		req := httptest.NewRequest(method, "http://photos.cdn."+onionAddr+"/null-cors", nil)
		req.Header.Set("Origin", "null")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
			t.Fatalf("%s /null-cors ACAO = %q, want *", method, got)
		}
		if alt := rec.Header().Get("Alt-Svc"); alt != "" {
			t.Fatalf("%s /null-cors Alt-Svc should be stripped, got %q", method, alt)
		}
	}

	// 2. Origin: null + ACAO: null + ACAC: true -> stays "null" (MUST NOT become "*").
	reqCred := httptest.NewRequest(http.MethodGet, "http://photos.cdn."+onionAddr+"/null-cors-cred", nil)
	reqCred.Header.Set("Origin", "null")
	recCred := httptest.NewRecorder()
	h.ServeHTTP(recCred, reqCred)
	if got := recCred.Header().Get("Access-Control-Allow-Origin"); got != "null" {
		t.Fatalf("/null-cors-cred ACAO = %q, want null", got)
	}
	if alt := recCred.Header().Get("Alt-Svc"); alt != "" {
		t.Fatalf("/null-cors-cred Alt-Svc should be stripped, got %q", alt)
	}

	// 3. Origin: null with NO upstream ACAO -> remains absent; Alt-Svc stripped.
	reqNoCORS := httptest.NewRequest(http.MethodGet, "http://photos.cdn."+onionAddr+"/no-cors", nil)
	reqNoCORS.Header.Set("Origin", "null")
	recNoCORS := httptest.NewRecorder()
	h.ServeHTTP(recNoCORS, reqNoCORS)
	if got := recNoCORS.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("/no-cors ACAO should remain absent, got %q", got)
	}
	if alt := recNoCORS.Header().Get("Alt-Svc"); alt != "" {
		t.Fatalf("/no-cors Alt-Svc should be stripped, got %q", alt)
	}

	// 4. Origin: null with non-null upstream ACAO -> rewritten to .onion (not "*").
	reqExplicit := httptest.NewRequest(http.MethodGet, "http://photos.cdn."+onionAddr+"/explicit-cors", nil)
	reqExplicit.Header.Set("Origin", "null")
	recExplicit := httptest.NewRecorder()
	h.ServeHTTP(recExplicit, reqExplicit)
	if got := recExplicit.Header().Get("Access-Control-Allow-Origin"); got != "http://photos."+onionAddr {
		t.Fatalf("/explicit-cors ACAO = %q, want http://photos.%s", got, onionAddr)
	}

	// 5. http.Hijacker + Unwrap() via http.NewResponseController(rw).Hijack().
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close() }()
	defer func() { _ = c2.Close() }()
	go func() {
		_, _ = io.ReadAll(c2)
	}()
	hjRW := &hijackableResponseWriter{ResponseRecorder: httptest.NewRecorder(), conn: c1}
	reqWS := httptest.NewRequest(http.MethodGet, "http://photos."+onionAddr+"/ws", nil)
	h.ServeHTTP(hjRW, reqWS)
	if !hjRW.hijacked {
		t.Fatal("expected WebSocket handler to hijack underlying ResponseWriter through onionResponseWriter")
	}

	// 6. Direct Unwrap(), ErrNotSupported when inner lacks http.Hijacker, and error when buffering.
	innerRec := httptest.NewRecorder()
	orw := &onionResponseWriter{ResponseWriter: innerRec}
	if orw.Unwrap() != innerRec {
		t.Fatal("Unwrap() did not return inner ResponseWriter")
	}
	if _, _, err := orw.Hijack(); err != http.ErrNotSupported {
		t.Fatalf("Hijack() on non-hijacker inner = %v, want http.ErrNotSupported", err)
	}
	c3, c4 := net.Pipe()
	defer func() { _ = c3.Close() }()
	defer func() { _ = c4.Close() }()
	orwBuf := &onionResponseWriter{
		ResponseWriter: &hijackableResponseWriter{ResponseRecorder: httptest.NewRecorder(), conn: c3},
		buffering:      true,
	}
	if _, _, err := orwBuf.Hijack(); err == nil {
		t.Fatal("expected error when Hijack() called while buffering=true")
	}
}
