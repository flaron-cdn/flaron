package tor

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
)

func makeSyntheticIntroPoint(t *testing.T, backendID string, seedByte byte) IntroPoint {
	t.Helper()
	var ls [24]byte
	var onionKey [32]byte
	var encKey [32]byte
	var authPub [32]byte
	var encCrossPub [32]byte
	_, _ = io.ReadFull(rand.Reader, ls[:])
	_, _ = io.ReadFull(rand.Reader, onionKey[:])
	_, _ = io.ReadFull(rand.Reader, encKey[:])
	_, _ = io.ReadFull(rand.Reader, authPub[:])
	_, _ = io.ReadFull(rand.Reader, encCrossPub[:])
	ls[0] = seedByte
	encCrossPub[31] &= 0x7f // sign bit cleared per rend-spec-v3 §2.5.2.2

	return IntroPoint{
		LinkSpecifiers: base64.StdEncoding.EncodeToString(ls[:]),
		OnionKeyNtor:   base64.StdEncoding.EncodeToString(onionKey[:]),
		AuthPub:        authPub,
		EncKeyNtor:     base64.StdEncoding.EncodeToString(encKey[:]),
		EncKeyType:     certKeyTypeEncCross,
		EncCrossPub:    encCrossPub,
		BackendID:      backendID,
	}
}

func TestOnionBalance_KeyBlinding_AndExpandedSign(t *testing.T) {
	for i := 0; i < 5; i++ {
		key, err := GenerateV3Key()
		if err != nil {
			t.Fatalf("GenerateV3Key: %v", err)
		}
		defer key.Zero()

		decodedPub, err := DecodeOnionAddress(key.OnionAddress)
		if err != nil {
			t.Fatalf("DecodeOnionAddress(%s): %v", key.OnionAddress, err)
		}
		if decodedPub != key.PublicKey {
			t.Fatalf("DecodeOnionAddress pubkey mismatch")
		}

		tp := uint64(20000 + i)
		bk, err := BlindV3Key(key, tp, DefaultTimePeriodLength)
		if err != nil {
			t.Fatalf("BlindV3Key: %v", err)
		}
		defer bk.Zero()

		pubOnlyBlinded, err := BlindV3PublicKey(key.PublicKey, tp, DefaultTimePeriodLength)
		if err != nil {
			t.Fatalf("BlindV3PublicKey: %v", err)
		}
		if bk.PublicKey != pubOnlyBlinded {
			t.Fatalf("iter %d: BlindV3Key.PublicKey (%x) != BlindV3PublicKey (%x)", i, bk.PublicKey, pubOnlyBlinded)
		}

		msg := []byte(fmt.Sprintf("onionbalance-blinding-test-message-%d", i))
		sig := bk.Sign(msg)
		if !ed25519.Verify(bk.PublicKey[:], msg, sig[:]) {
			t.Fatalf("iter %d: blinded ed25519 signature failed stdlib ed25519.Verify", i)
		}
		if ed25519.Verify(bk.PublicKey[:], append(msg, '!'), sig[:]) {
			t.Fatalf("iter %d: tampered message unexpectedly verified", i)
		}
		if ed25519.Verify(key.PublicKey[:], msg, sig[:]) {
			t.Fatalf("iter %d: blinded signature unexpectedly verified against unblinded master key", i)
		}
	}

	if _, err := DecodeOnionAddress("not-a-valid-onion.onion"); err == nil {
		t.Fatal("expected DecodeOnionAddress to reject invalid address")
	}
}

func TestOnionBalance_TorEd25519Certs(t *testing.T) {
	key, err := GenerateV3Key()
	if err != nil {
		t.Fatalf("GenerateV3Key: %v", err)
	}
	defer key.Zero()
	bk, err := BlindV3Key(key, 20123, DefaultTimePeriodLength)
	if err != nil {
		t.Fatalf("BlindV3Key: %v", err)
	}
	defer bk.Zero()

	descPubSlice, descPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	var descPub [32]byte
	copy(descPub[:], descPubSlice)
	signDesc := func(msg []byte) [64]byte {
		var sig [64]byte
		copy(sig[:], ed25519.Sign(descPriv, msg))
		return sig
	}

	var authPub, encCrossPub [32]byte
	_, _ = io.ReadFull(rand.Reader, authPub[:])
	_, _ = io.ReadFull(rand.Reader, encCrossPub[:])
	expHours := uint32(500000)

	cases := []struct {
		name      string
		certType  byte
		keyType   byte
		certified [32]byte
		signerPub [32]byte
		signFn    func([]byte) [64]byte
	}{
		{"0x08_desc_signing", certTypeDescSigningKey, certKeyTypeEd25519, descPub, bk.PublicKey, bk.Sign},
		{"0x09_auth_key", certTypeIntroAuthKey, certKeyTypeEd25519, authPub, descPub, signDesc},
		{"0x0B_enc_key_cert", certTypeIntroEncKey, certKeyTypeEncCross, encCrossPub, descPub, signDesc},
	}

	for _, tc := range cases {
		raw, err := BuildTorEd25519Cert(tc.certType, tc.keyType, tc.certified, tc.signerPub, expHours, tc.signFn)
		if err != nil {
			t.Fatalf("%s: BuildTorEd25519Cert: %v", tc.name, err)
		}
		if len(raw) != 140 {
			t.Fatalf("%s: cert len = %d, want 140", tc.name, len(raw))
		}
		parsed, err := ParseTorEd25519Cert(raw)
		if err != nil {
			t.Fatalf("%s: ParseTorEd25519Cert: %v", tc.name, err)
		}
		if parsed.CertType != tc.certType || parsed.CertKeyType != tc.keyType || parsed.ExpirationHours != expHours {
			t.Fatalf("%s: parsed metadata mismatch: %+v", tc.name, parsed)
		}
		if parsed.CertifiedKey != tc.certified || !parsed.HasSigningKey || parsed.SigningKey != tc.signerPub {
			t.Fatalf("%s: parsed keys mismatch", tc.name)
		}

		// Tampering any byte must fail signature verification.
		tampered := append([]byte(nil), raw...)
		tampered[10] ^= 0xff
		if _, err := ParseTorEd25519Cert(tampered); err == nil {
			t.Fatalf("%s: tampered cert unexpectedly verified", tc.name)
		}
	}
}

func TestOnionBalance_ActiveTimePeriods(t *testing.T) {
	// Official rend-spec-v3 §2.2.1 example: 2016-04-13 11:15:01 UTC -> TP 16903 (overlap -> [16903, 16904]).
	tOverlap := time.Date(2016, 4, 13, 11, 15, 1, 0, time.UTC)
	gotOverlap := ActiveTimePeriods(tOverlap)
	if len(gotOverlap) != 2 || gotOverlap[0] != 16903 || gotOverlap[1] != 16904 {
		t.Fatalf("ActiveTimePeriods(%s) = %v, want [16903 16904]", tOverlap, gotOverlap)
	}

	// Just after 12:00 UTC rotation: 2016-04-13 12:05:00 UTC -> TP 16904 only.
	tPost := time.Date(2016, 4, 13, 12, 5, 0, 0, time.UTC)
	gotPost := ActiveTimePeriods(tPost)
	if len(gotPost) != 1 || gotPost[0] != 16904 {
		t.Fatalf("ActiveTimePeriods(%s) = %v, want [16904]", tPost, gotPost)
	}

	// Midnight UTC is inside the 00:00–12:00 UTC overlap window.
	tMidnight := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	gotMidnight := ActiveTimePeriods(tMidnight)
	if len(gotMidnight) != 2 || gotMidnight[1] != gotMidnight[0]+1 {
		t.Fatalf("ActiveTimePeriods(%s) = %v, want 2 consecutive periods", tMidnight, gotMidnight)
	}

	// 23:59:59 UTC is outside the overlap window.
	tLate := time.Date(2026, 12, 19, 23, 59, 59, 0, time.UTC)
	gotLate := ActiveTimePeriods(tLate)
	if len(gotLate) != 1 {
		t.Fatalf("ActiveTimePeriods(%s) = %v, want 1 period", tLate, gotLate)
	}
}

func TestOnionBalance_BuildAndParseDescriptor_MultiBackend(t *testing.T) {
	masterKey, err := GenerateV3Key()
	if err != nil {
		t.Fatalf("GenerateV3Key: %v", err)
	}
	defer masterKey.Zero()

	// 1. 3 backends × 3 intro points = 9 intro points, singleOnion=true.
	var intros3 []IntroPoint
	for b := 0; b < 3; b++ {
		for k := 0; k < 3; k++ {
			intros3 = append(intros3, makeSyntheticIntroPoint(t, fmt.Sprintf("edge-%d", b), byte(b*10+k)))
		}
	}
	tp := uint64(20800)
	rev := uint64(1766100000)
	desc3, err := BuildMasterV3Descriptor(masterKey, tp, DefaultTimePeriodLength, rev, intros3, true)
	if err != nil {
		t.Fatalf("BuildMasterV3Descriptor(3 backends): %v", err)
	}

	// Verify superencrypted ciphertext length is a multiple of 10,000 bytes (blob = 16 salt + N*10000 + 32 mac).
	lines := strings.Split(desc3, "\n")
	for i, l := range lines {
		if strings.TrimSpace(l) == "superencrypted" {
			blob, _, perr := readPEMFromLines(lines, i+1, "MESSAGE")
			if perr != nil {
				t.Fatalf("read superencrypted PEM: %v", perr)
			}
			ctLen := len(blob) - 16 - 32
			if ctLen <= 0 || ctLen%superencryptedPadMultiple != 0 {
				t.Fatalf("superencrypted ciphertext len = %d, want positive multiple of %d", ctLen, superencryptedPadMultiple)
			}
		}
	}

	parsed3, err := ParseAndDecryptV3Descriptor(desc3, masterKey.OnionAddress)
	if err != nil {
		t.Fatalf("ParseAndDecryptV3Descriptor(3 backends): %v", err)
	}
	if !parsed3.SingleOnion {
		t.Fatal("expected single-onion-service preserved as true")
	}
	if parsed3.RevisionCounter != rev || parsed3.DescriptorLifetime != descriptorLifetimeMinutes {
		t.Fatalf("unexpected metadata: rev=%d lifetime=%d", parsed3.RevisionCounter, parsed3.DescriptorLifetime)
	}
	if len(parsed3.IntroPoints) != 9 {
		t.Fatalf("parsed intro points = %d, want 9", len(parsed3.IntroPoints))
	}

	// Wrong onion address MUST fail MAC verification.
	otherKey, _ := GenerateV3Key()
	defer otherKey.Zero()
	if _, err := ParseAndDecryptV3Descriptor(desc3, otherKey.OnionAddress); err == nil {
		t.Fatal("expected ParseAndDecryptV3Descriptor to fail with wrong onion address")
	}

	// Tampered outer descriptor MUST fail outer signature verification.
	tampered := strings.Replace(desc3, "descriptor-lifetime 180", "descriptor-lifetime 181", 1)
	if _, err := ParseAndDecryptV3Descriptor(tampered, masterKey.OnionAddress); err == nil {
		t.Fatal("expected ParseAndDecryptV3Descriptor to reject tampered outer signature")
	}

	// 2. 4 backends × 7 intro points = 28 intro points -> balanced cap at 20 (5 per backend!), singleOnion=false.
	var intros4 []IntroPoint
	ownerByLS := make(map[string]string)
	for b := 0; b < 4; b++ {
		bid := fmt.Sprintf("node-%d", b)
		for k := 0; k < 7; k++ {
			ip := makeSyntheticIntroPoint(t, bid, byte(100+b*10+k))
			ownerByLS[ip.LinkSpecifiers] = bid
			intros4 = append(intros4, ip)
		}
	}
	desc4, err := BuildMasterV3Descriptor(masterKey, tp, DefaultTimePeriodLength, rev+1, intros4, false)
	if err != nil {
		t.Fatalf("BuildMasterV3Descriptor(4 backends): %v", err)
	}
	parsed4, err := ParseAndDecryptV3Descriptor(desc4, masterKey.OnionAddress)
	if err != nil {
		t.Fatalf("ParseAndDecryptV3Descriptor(4 backends): %v", err)
	}
	if parsed4.SingleOnion {
		t.Fatal("expected single-onion-service=false")
	}
	if len(parsed4.IntroPoints) != MaxDescriptorIntroPoints {
		t.Fatalf("parsed intro points = %d, want cap %d", len(parsed4.IntroPoints), MaxDescriptorIntroPoints)
	}
	counts := make(map[string]int)
	for _, ip := range parsed4.IntroPoints {
		counts[ownerByLS[ip.LinkSpecifiers]]++
		if ip.EncKeyType != certKeyTypeEncCross {
			t.Fatalf("expected enc-key-cert key type 0x%02x, got 0x%02x", certKeyTypeEncCross, ip.EncKeyType)
		}
	}
	for b := 0; b < 4; b++ {
		bid := fmt.Sprintf("node-%d", b)
		if counts[bid] != 5 {
			t.Fatalf("backend %s got %d intro points, want balanced 5 (counts=%v)", bid, counts[bid], counts)
		}
	}
}

type staticPeerResolver struct {
	peers []PeerNode
}

func (s staticPeerResolver) ListPeers() []PeerNode { return s.peers }

type mockOBControlServer struct {
	addr          string
	stop          func()
	hupCount      atomic.Int32
	mdAllCount    atomic.Int32
	mu            sync.Mutex
	validAfter    string
	curSRV        [32]byte
	prevSRV       [32]byte
	hasSRVs       bool
	nsAllBody     string
	mdAllBody     string
	backendDescs  map[string]string // 56-char id -> raw hs-descriptor 3
	failIDs       map[string]bool
	posted        map[string][]string   // 56-char master id -> posted descriptors
	postedServers map[string][][]string // 56-char master id -> per-post SERVER=$... list
	detached      map[string]bool
}

func startMockOBTorControlPort(t *testing.T, validAfter string) *mockOBControlServer {
	t.Helper()
	cookieBytes := []byte("fedcba9876543210fedcba9876543210")
	cookiePath := filepath.Join(t.TempDir(), "control.authcookie")
	if err := os.WriteFile(cookiePath, cookieBytes, 0o600); err != nil {
		t.Fatalf("write cookie: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock OB control: %v", err)
	}

	srv := &mockOBControlServer{
		addr:          ln.Addr().String(),
		validAfter:    validAfter,
		backendDescs:  make(map[string]string),
		failIDs:       make(map[string]bool),
		posted:        make(map[string][]string),
		postedServers: make(map[string][][]string),
		detached:      make(map[string]bool),
		stop:          func() { _ = ln.Close() },
	}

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
					line = strings.TrimRight(line, "\r\n")
					switch {
					case strings.HasPrefix(line, "PROTOCOLINFO"):
						_, _ = fmt.Fprintf(c, "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=SAFECOOKIE COOKIEFILE=%q\r\n250 OK\r\n", cookiePath)
					case strings.HasPrefix(line, "AUTHCHALLENGE SAFECOOKIE "):
						cNonceHex := strings.TrimSpace(strings.TrimPrefix(line, "AUTHCHALLENGE SAFECOOKIE "))
						cNonce, _ := hex.DecodeString(cNonceHex)
						sNonce := []byte("ob-server-nonce-bytes-0123456789")
						sHash := safeCookieHMAC(safeCookieServerKey, cookieBytes, cNonce, sNonce)
						expectedClientHash = safeCookieHMAC(safeCookieClientKey, cookieBytes, cNonce, sNonce)
						_, _ = fmt.Fprintf(c, "250 AUTHCHALLENGE SERVERHASH=%X SERVERNONCE=%X\r\n", sHash, sNonce)
					case strings.HasPrefix(line, "AUTHENTICATE "):
						got, _ := hex.DecodeString(strings.TrimSpace(strings.TrimPrefix(line, "AUTHENTICATE ")))
						if bytes.Equal(got, expectedClientHash) {
							_, _ = io.WriteString(c, "250 OK\r\n")
						} else {
							_, _ = io.WriteString(c, "515 Bad auth\r\n")
						}
					case line == "GETINFO version":
						_, _ = io.WriteString(c, "250-version=0.4.9.11\r\n250 OK\r\n")
					case strings.HasPrefix(line, "GETCONF HiddenServiceSingleHopMode"):
						_, _ = io.WriteString(c, "250-HiddenServiceSingleHopMode=1\r\n250-HiddenServiceNonAnonymousMode=1\r\n250 OK\r\n")
					case line == "GETCONF HiddenServiceNonAnonymousMode":
						_, _ = io.WriteString(c, "250 HiddenServiceNonAnonymousMode=1\r\n")
					case line == "GETINFO consensus/valid-after":
						srv.mu.Lock()
						va := srv.validAfter
						srv.mu.Unlock()
						_, _ = fmt.Fprintf(c, "250-consensus/valid-after=%s\r\n250 OK\r\n", va)
					case line == "GETINFO sr/current":
						srv.mu.Lock()
						has := srv.hasSRVs
						val := srv.curSRV
						srv.mu.Unlock()
						if !has {
							_, _ = io.WriteString(c, "551 No current SRV\r\n")
							continue
						}
						_, _ = fmt.Fprintf(c, "250-sr/current=%s\r\n250 OK\r\n", base64.StdEncoding.EncodeToString(val[:]))
					case line == "GETINFO sr/previous":
						srv.mu.Lock()
						has := srv.hasSRVs
						val := srv.prevSRV
						srv.mu.Unlock()
						if !has {
							_, _ = io.WriteString(c, "551 No previous SRV\r\n")
							continue
						}
						_, _ = fmt.Fprintf(c, "250-sr/previous=%s\r\n250 OK\r\n", base64.StdEncoding.EncodeToString(val[:]))
					case line == "GETINFO dir/status-vote/current/consensus-microdesc":
						srv.mu.Lock()
						body := srv.nsAllBody
						srv.mu.Unlock()
						if body == "" {
							_, _ = io.WriteString(c, "250-dir/status-vote/current/consensus-microdesc=\r\n250 OK\r\n")
							continue
						}
						_, _ = fmt.Fprintf(c, "250+dir/status-vote/current/consensus-microdesc=\r\n%s\r\n.\r\n250 OK\r\n", dotStuffControlBody(body))
					case line == "GETINFO md/all":
						srv.mdAllCount.Add(1)
						srv.mu.Lock()
						body := srv.mdAllBody
						srv.mu.Unlock()
						if body == "" {
							_, _ = io.WriteString(c, "250-md/all=\r\n250 OK\r\n")
							continue
						}
						_, _ = fmt.Fprintf(c, "250+md/all=\r\n%s\r\n.\r\n250 OK\r\n", dotStuffControlBody(body))
					case line == "SIGNAL HUP":
						srv.hupCount.Add(1)
						_, _ = io.WriteString(c, "250 OK\r\n")
					case strings.HasPrefix(line, "SETEVENTS "):
						_, _ = io.WriteString(c, "250 OK\r\n")
					case strings.HasPrefix(line, "HSFETCH "):
						target := strings.TrimSpace(strings.TrimPrefix(line, "HSFETCH "))
						_, _ = io.WriteString(c, "250 OK\r\n")
						srv.mu.Lock()
						desc, hasDesc := srv.backendDescs[target]
						shouldFail := srv.failIDs[target]
						srv.mu.Unlock()
						if shouldFail || !hasDesc {
							_, _ = fmt.Fprintf(c, "650 HS_DESC FAILED %s NO_AUTH $AAA~hsdir REASON=NOT_FOUND\r\n", target)
							continue
						}
						_, _ = fmt.Fprintf(c, "650 HS_DESC RECEIVED %s NO_AUTH $AAA~hsdir\r\n", target)
						_, _ = fmt.Fprintf(c, "650+HS_DESC_CONTENT %s descid $AAA~hsdir\r\n%s\r\n.\r\n650 OK\r\n", target, dotStuffControlBody(desc))
					case strings.HasPrefix(line, "+HSPOST "):
						hsAddr := ""
						var postServers []string
						for _, tok := range strings.Fields(line[len("+HSPOST "):]) {
							if strings.HasPrefix(tok, "HSADDRESS=") {
								hsAddr = strings.TrimPrefix(tok, "HSADDRESS=")
							} else if strings.HasPrefix(tok, "SERVER=") {
								postServers = append(postServers, strings.TrimPrefix(tok, "SERVER="))
							}
						}
						var bodyLines []string
						for {
							dl, derr := r.ReadString('\n')
							if derr != nil {
								return
							}
							dl = strings.TrimRight(dl, "\r\n")
							if dl == "." {
								break
							}
							if strings.HasPrefix(dl, "..") {
								dl = dl[1:]
							}
							bodyLines = append(bodyLines, dl)
						}
						doc := strings.Join(bodyLines, "\n") + "\n"
						srv.mu.Lock()
						srv.posted[hsAddr] = append(srv.posted[hsAddr], doc)
						srv.postedServers[hsAddr] = append(srv.postedServers[hsAddr], postServers)
						srv.mu.Unlock()
						_, _ = io.WriteString(c, "250 OK\r\n")
					case strings.HasPrefix(line, "ADD_ONION "):
						fields := strings.Fields(line)
						k, kerr := ParseV3Key(fields[1])
						if kerr != nil {
							_, _ = io.WriteString(c, "512 Invalid key\r\n")
							continue
						}
						srv.mu.Lock()
						srv.detached[k.ServiceID()] = true
						srv.mu.Unlock()
						_, _ = fmt.Fprintf(c, "250-ServiceID=%s\r\n250 OK\r\n", k.ServiceID())
					case strings.HasPrefix(line, "DEL_ONION "):
						sid := strings.TrimSpace(strings.TrimPrefix(line, "DEL_ONION "))
						srv.mu.Lock()
						delete(srv.detached, sid)
						srv.mu.Unlock()
						_, _ = io.WriteString(c, "250 OK\r\n")
					default:
						_, _ = io.WriteString(c, "510 Unrecognized command\r\n")
					}
				}
			}(conn)
		}
	}()
	return srv
}

func TestOnionBalance_Manager_OBConfig_HUP_AndEndToEndPublish(t *testing.T) {
	ctx := context.Background()

	// Consensus valid-after inside 00:00–12:00 UTC overlap window -> 2 active TPs!
	validAfterStr := "2026-12-19 06:00:00"
	validAfterTime, _ := time.ParseInLocation(consensusValidAfterLay, validAfterStr, time.UTC)
	periods := ActiveTimePeriods(validAfterTime)
	if len(periods) != 2 {
		t.Fatalf("expected 2 overlap periods, got %v", periods)
	}

	ctrlSrv := startMockOBTorControlPort(t, validAfterStr)
	defer ctrlSrv.stop()

	masterKey, err := GenerateV3Key()
	if err != nil {
		t.Fatalf("GenerateV3Key(master): %v", err)
	}
	defer masterKey.Zero()

	// Create 3 backend keys (2 healthy, 1 failing HSFETCH).
	be1Key, _ := GenerateV3Key()
	be2Key, _ := GenerateV3Key()
	be3Key, _ := GenerateV3Key()
	defer be1Key.Zero()
	defer be2Key.Zero()
	defer be3Key.Zero()

	be1Intros := []IntroPoint{
		makeSyntheticIntroPoint(t, "edge-eu1", 1),
		makeSyntheticIntroPoint(t, "edge-eu1", 2),
		makeSyntheticIntroPoint(t, "edge-eu1", 3),
	}
	be2Intros := []IntroPoint{
		makeSyntheticIntroPoint(t, "edge-eu2", 11),
		makeSyntheticIntroPoint(t, "edge-eu2", 12),
		makeSyntheticIntroPoint(t, "edge-eu2", 13),
	}
	be1Desc, err := BuildMasterV3Descriptor(be1Key, periods[0], DefaultTimePeriodLength, 100, be1Intros, true)
	if err != nil {
		t.Fatalf("build be1 desc: %v", err)
	}
	be2Desc, err := BuildMasterV3Descriptor(be2Key, periods[0], DefaultTimePeriodLength, 200, be2Intros, true)
	if err != nil {
		t.Fatalf("build be2 desc: %v", err)
	}

	ctrlSrv.mu.Lock()
	ctrlSrv.backendDescs[be1Key.ServiceID()] = be1Desc
	ctrlSrv.backendDescs[be2Key.ServiceID()] = be2Desc
	ctrlSrv.failIDs[be3Key.ServiceID()] = true
	ctrlSrv.mu.Unlock()

	// Remote peer HTTP servers advertising OBBackendAddress on /internal/tor/status.
	peer2Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(NodeStatus{NodeID: "edge-eu2", Connected: true, OBBackendAddress: be2Key.OnionAddress})
	}))
	defer peer2Srv.Close()
	peer3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(NodeStatus{NodeID: "edge-eu3", Connected: true, OBBackendAddress: be3Key.OnionAddress})
	}))
	defer peer3Srv.Close()

	store := config.NewStore()
	// Mark edge-eu1 as explicitly eligible so it deterministically wins coordinator election.
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-eu1", Country: "DE", Continent: "EU", TorOnionEligible: pb.TriState_TRI_STATE_ENABLED})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-eu2", Country: "NL", Continent: "EU"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-eu3", Country: "FR", Continent: "EU"})
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-us1", Country: "US", Continent: "NA"})

	obDir := filepath.Join(t.TempDir(), "flaron-ob-backend")
	if err := os.MkdirAll(obDir, 0o700); err != nil {
		t.Fatalf("mkdir obDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(obDir, "hostname"), []byte(be1Key.OnionAddress+"\n"), 0o600); err != nil {
		t.Fatalf("write hostname: %v", err)
	}

	mgr, err := NewManager(ManagerConfig{
		DataDir:         filepath.Join(t.TempDir(), "tor-ob-mgr"),
		OBDir:           obDir,
		NodeID:          "edge-eu1",
		ClusterSecret:   []byte("secret-for-ob-e2e-test-012345678"),
		Store:           store,
		ControlAddr:     ctrlSrv.addr,
		OnionListenAddr: "127.0.0.1:8053",
		PeerResolver: staticPeerResolver{peers: []PeerNode{
			{ID: "edge-eu2", InternalAddr: peer2Srv.URL},
			{ID: "edge-eu3", InternalAddr: peer3Srv.URL},
		}},
		PeerHTTPClient: peer2Srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Stop()

	// 1. Start in standalone mode first to verify transition stops ADD_ONION.
	svc := &pb.OnionServiceConfig{
		Id:                  "ob-svc",
		Enabled:             true,
		OnionAddress:        masterKey.OnionAddress,
		BaseDomain:          "example.com",
		KeyVersion:          1,
		OnionbalanceEnabled: false,
		Sovereignty: &pb.EdgeSovereigntyPolicy{
			Mode:      pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_DENY,
			Countries: []string{"US"},
		},
	}
	if err := mgr.StoreKeyAndDistribute(ctx, svc, masterKey); err != nil {
		t.Fatalf("StoreKeyAndDistribute: %v", err)
	}
	store.SetOnionService(svc)
	mgr.Reconcile(ctx)

	ctrlSrv.mu.Lock()
	standaloneRunning := ctrlSrv.detached[masterKey.ServiceID()]
	ctrlSrv.mu.Unlock()
	if !standaloneRunning {
		t.Fatal("expected standalone ADD_ONION registered before enabling OnionBalance")
	}

	// 2. Enable OnionBalance (including excluded edge-us1 in OnionbalanceNodes to verify sovereignty filtering!).
	svcOB := &pb.OnionServiceConfig{
		Id:                  "ob-svc",
		Enabled:             true,
		OnionAddress:        masterKey.OnionAddress,
		BaseDomain:          "example.com",
		KeyVersion:          1,
		OnionbalanceEnabled: true,
		OnionbalanceNodes:   []string{"edge-eu1", "edge-eu2", "edge-eu3", "edge-us1"},
		Sovereignty: &pb.EdgeSovereigntyPolicy{
			Mode:      pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_DENY,
			Countries: []string{"US"},
		},
	}
	store.SetOnionService(svcOB)

	resolvedNodes := mgr.ResolveOnionBalanceNodes(svcOB)
	if strings.Join(resolvedNodes, ",") != "edge-eu1,edge-eu2,edge-eu3" {
		t.Fatalf("ResolveOnionBalanceNodes = %v, want [edge-eu1 edge-eu2 edge-eu3] (excluding US)", resolvedNodes)
	}

	mgr.Reconcile(ctx)

	// Verify standalone ADD_ONION was stopped.
	ctrlSrv.mu.Lock()
	stillDetached := ctrlSrv.detached[masterKey.ServiceID()]
	postedDescs := append([]string(nil), ctrlSrv.posted[masterKey.ServiceID()]...)
	ctrlSrv.mu.Unlock()
	if stillDetached {
		t.Fatal("standalone ADD_ONION must be stopped when onionbalance_enabled=true")
	}

	// Verify ob_config written with MasterOnionAddress and mode 0644, and SIGNAL HUP fired once.
	obCfgBytes, err := os.ReadFile(mgr.OBConfigPath())
	if err != nil {
		t.Fatalf("read ob_config: %v", err)
	}
	wantOBCfg := "# Managed by Flaron OnionBalance v3\nMasterOnionAddress " + masterKey.OnionAddress + "\n"
	if string(obCfgBytes) != wantOBCfg {
		t.Fatalf("ob_config mismatch:\ngot:\n%s\nwant:\n%s", string(obCfgBytes), wantOBCfg)
	}
	if fi, err := os.Stat(mgr.OBConfigPath()); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("ob_config mode = %o (err=%v), want 0644", fi.Mode().Perm(), err)
	}
	if gotHUP := ctrlSrv.hupCount.Load(); gotHUP != 1 {
		t.Fatalf("SIGNAL HUP count = %d, want 1", gotHUP)
	}

	// Verify 2 master descriptors posted (one per overlap time period) and BOTH decrypt cleanly with 6 intro points!
	if len(postedDescs) != 2 {
		t.Fatalf("HSPOST descriptor count = %d, want 2 (overlap window)", len(postedDescs))
	}
	for idx, rawMaster := range postedDescs {
		parsedMaster, perr := ParseAndDecryptV3Descriptor(rawMaster, masterKey.OnionAddress)
		if perr != nil {
			t.Fatalf("posted descriptor[%d] failed ParseAndDecryptV3Descriptor: %v", idx, perr)
		}
		wantBlinded, _ := BlindV3PublicKey(masterKey.PublicKey, periods[idx], DefaultTimePeriodLength)
		if parsedMaster.BlindedPub != wantBlinded {
			t.Fatalf("posted descriptor[%d] blinded pubkey mismatch for TP %d", idx, periods[idx])
		}
		if !parsedMaster.SingleOnion {
			t.Fatalf("posted descriptor[%d] expected single-onion-service=true", idx)
		}
		if parsedMaster.RevisionCounter <= (uint64(1) << 48) {
			t.Fatalf("posted descriptor[%d] revision-counter = %d, want > 2^48 to supersede Tor 48-bit OPE standalone descriptors", idx, parsedMaster.RevisionCounter)
		}
		if len(parsedMaster.IntroPoints) != 6 {
			t.Fatalf("posted descriptor[%d] intro points = %d, want 6 (3 from eu1 + 3 from eu2)", idx, len(parsedMaster.IntroPoints))
		}
	}

	// Verify Manager.Status() exposes OBBackendAddress and OnionBalanceStatus.
	st := mgr.Status()
	if st.OBBackendAddress != be1Key.OnionAddress {
		t.Fatalf("NodeStatus.OBBackendAddress = %q, want %q", st.OBBackendAddress, be1Key.OnionAddress)
	}
	if len(st.ActiveServices) != 1 || !st.ActiveServices[0].Active || st.ActiveServices[0].OnionBalance == nil {
		t.Fatalf("unexpected ActiveServices: %+v", st.ActiveServices)
	}
	obSt := st.ActiveServices[0].OnionBalance
	if obSt.Mode != "onionbalance" || obSt.CoordinatorNodeID != "edge-eu1" ||
		obSt.BackendCount != 3 || obSt.HealthyBackends != 2 || obSt.IntroPointCount != 6 || obSt.LastPublishedAt == "" {
		t.Fatalf("unexpected OnionBalanceStatus: %+v", obSt)
	}

	// Second Reconcile within 5m publish interval should NOT re-send SIGNAL HUP or re-post descriptors.
	mgr.Reconcile(ctx)
	if ctrlSrv.hupCount.Load() != 1 {
		t.Fatalf("expected no extra SIGNAL HUP when ob_config unchanged, got %d", ctrlSrv.hupCount.Load())
	}

	// 3. Sovereignty flip denying DE -> removes MasterOnionAddress from ob_config,
	//    skips SIGNAL HUP when ob_config has 0 addresses (Tor SIGSEGV guard), and scrubs key!
	svcDeniedDE := &pb.OnionServiceConfig{
		Id:                  "ob-svc",
		Enabled:             true,
		OnionAddress:        masterKey.OnionAddress,
		BaseDomain:          "example.com",
		KeyVersion:          1,
		OnionbalanceEnabled: true,
		OnionbalanceNodes:   []string{"edge-eu1", "edge-eu2", "edge-eu3"},
		Sovereignty: &pb.EdgeSovereigntyPolicy{
			Mode:      pb.EdgeSovereigntyMode_EDGE_SOVEREIGNTY_DENY,
			Countries: []string{"DE"},
		},
	}
	store.SetOnionService(svcDeniedDE)
	mgr.Reconcile(ctx)

	obCfgAfter, err := os.ReadFile(mgr.OBConfigPath())
	if err != nil {
		t.Fatalf("read ob_config after exclusion: %v", err)
	}
	if strings.Contains(string(obCfgAfter), masterKey.OnionAddress) {
		t.Fatalf("excluded node ob_config must not contain master address, got:\n%s", string(obCfgAfter))
	}
	if ctrlSrv.hupCount.Load() != 1 {
		t.Fatalf("expected SIGNAL HUP skipped when ob_config becomes empty (0 addresses), got count=%d", ctrlSrv.hupCount.Load())
	}
	if mgr.HasKey("ob-svc") {
		t.Fatal("expected master key scrubbed from excluded DE node")
	}
	if stAfter := mgr.Status(); len(stAfter.ActiveServices) != 0 {
		t.Fatalf("expected 0 active services after exclusion, got %+v", stAfter.ActiveServices)
	}
}

func TestControlClient_SkipsAsync650EventsDuringSyncCommandsAndHSFetch(t *testing.T) {
	ctx := context.Background()

	targetKey, err := GenerateV3Key()
	if err != nil {
		t.Fatalf("GenerateV3Key(target): %v", err)
	}
	defer targetKey.Zero()
	otherKey, err := GenerateV3Key()
	if err != nil {
		t.Fatalf("GenerateV3Key(other): %v", err)
	}
	defer otherKey.Zero()

	targetDesc, err := BuildMasterV3Descriptor(targetKey, 20801, DefaultTimePeriodLength, 42, []IntroPoint{
		makeSyntheticIntroPoint(t, "edge-ams", 7),
	}, true)
	if err != nil {
		t.Fatalf("BuildMasterV3Descriptor: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					line = strings.TrimRight(line, "\r\n")
					switch {
					case strings.HasPrefix(line, "PROTOCOLINFO"):
						_, _ = io.WriteString(c, "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=NULL\r\n250 OK\r\n")
					case strings.HasPrefix(line, "AUTHENTICATE"):
						_, _ = io.WriteString(c, "250 OK\r\n")
					case line == "GETINFO version":
						// Emit unsolicited 650 single-line and multi-line events right before 250 reply.
						_, _ = fmt.Fprintf(c, "650 HS_DESC REQUESTED %s NO_AUTH $OTHER~hsdir\r\n", otherKey.ServiceID())
						_, _ = fmt.Fprintf(c, "650+HS_DESC_CONTENT %s otherdesc $OTHER~hsdir\r\nnoise-line-1\r\n..escaped-dot\r\n.\r\n650 OK\r\n", otherKey.ServiceID())
						_, _ = io.WriteString(c, "250-version=0.4.9.11\r\n250 OK\r\n")
					case strings.HasPrefix(line, "SETEVENTS "):
						_, _ = fmt.Fprintf(c, "650 HS_DESC REQUESTED %s NO_AUTH $OTHER~hsdir\r\n", otherKey.ServiceID())
						_, _ = io.WriteString(c, "250 OK\r\n")
					case strings.HasPrefix(line, "HSFETCH "):
						target := strings.TrimSpace(strings.TrimPrefix(line, "HSFETCH "))
						// Simulate sibling concurrent fetch emitting 650 single-line & multi-line events BEFORE 250 OK.
						_, _ = fmt.Fprintf(c, "650 HS_DESC REQUESTED %s NO_AUTH $OTHER~hsdir\r\n", otherKey.ServiceID())
						_, _ = fmt.Fprintf(c, "650+HS_DESC_CONTENT %s otherdesc $OTHER~hsdir\r\nother-body\r\n.\r\n650 OK\r\n", otherKey.ServiceID())
						_, _ = io.WriteString(c, "250 OK\r\n")
						_, _ = fmt.Fprintf(c, "650 HS_DESC RECEIVED %s NO_AUTH $TARGET~hsdir\r\n", target)
						_, _ = fmt.Fprintf(c, "650+HS_DESC_CONTENT %s descid $TARGET~hsdir\r\n%s\r\n.\r\n650 OK\r\n", target, dotStuffControlBody(targetDesc))
					default:
						_, _ = io.WriteString(c, "510 Unrecognized\r\n")
					}
				}
			}(conn)
		}
	}()

	cc := NewControlClient(ControlConfig{Addr: ln.Addr().String()})
	defer func() { _ = cc.Close() }()

	// 1. Shared connection synchronous command skips unsolicited 650 single-line + multi-line events.
	ver, err := cc.GetVersion(ctx)
	if err != nil || ver != "0.4.9.11" {
		t.Fatalf("GetVersion with interleaved 650 = (%q, %v), want 0.4.9.11", ver, err)
	}

	// 2. Ephemeral FetchDescriptor skips interleaved 650 events before 250 OK and parses target descriptor.
	gotDesc, err := cc.FetchDescriptor(ctx, targetKey.OnionAddress)
	if err != nil {
		t.Fatalf("FetchDescriptor with interleaved 650 failed: %v", err)
	}
	parsed, err := ParseAndDecryptV3Descriptor(gotDesc, targetKey.OnionAddress)
	if err != nil {
		t.Fatalf("ParseAndDecryptV3Descriptor: %v", err)
	}
	if len(parsed.IntroPoints) != 1 || parsed.RevisionCounter != 42 {
		t.Fatalf("unexpected parsed descriptor: intros=%d rev=%d", len(parsed.IntroPoints), parsed.RevisionCounter)
	}
}

func makeSyntheticConsensusHSDirs(t *testing.T, eligibleCount int) (nodes []HSDirNode, nsAll string, mdAll string) {
	t.Helper()
	var nsSB, mdSB strings.Builder

	addRelay := func(nick string, rsaID [20]byte, edID [32]byte, hasEd, hasHSDirFlag bool, prStr string, corruptMDDigest bool) {
		var mdBuf strings.Builder
		mdBuf.WriteString("onion-key\n-----BEGIN RSA PUBLIC KEY-----\nMIIBCgKCAQEAtest")
		mdBuf.WriteString(nick)
		mdBuf.WriteString("\n-----END RSA PUBLIC KEY-----\n")
		mdBuf.WriteString("ntor-onion-key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n")
		if hasEd {
			mdBuf.WriteString("id ed25519 ")
			mdBuf.WriteString(base64.RawStdEncoding.EncodeToString(edID[:]))
			mdBuf.WriteByte('\n')
		}
		rawMD := mdBuf.String()
		mdSB.WriteString(rawMD)

		sum := sha256.Sum256([]byte(rawMD))
		if corruptMDDigest {
			sum[0] ^= 0xff
		}
		mdDigest := base64.RawStdEncoding.EncodeToString(sum[:])

		flags := "Fast Guard Running Stable Valid"
		if hasHSDirFlag {
			flags = "Fast Guard HSDir Running Stable Valid"
		}
		_, _ = fmt.Fprintf(&nsSB, "r %s %s 2026-12-19 06:00:00 198.51.100.1 9001 0\n",
			nick, base64.RawStdEncoding.EncodeToString(rsaID[:]))
		_, _ = fmt.Fprintf(&nsSB, "m %s\n", mdDigest)
		_, _ = fmt.Fprintf(&nsSB, "s %s\n", flags)
		_, _ = fmt.Fprintf(&nsSB, "pr %s\n", prStr)
	}

	for i := 0; i < eligibleCount; i++ {
		var rsaID [20]byte
		var edID [32]byte
		rsaID[0] = 0xAA
		rsaID[19] = byte(i + 1)
		edID[0] = 0xBB
		edID[31] = byte(i + 1)
		pr := "Cons=1-2 HSDir=2 Link=1-5"
		if i%2 == 1 {
			pr = "Cons=1-2 HSDir=1-2 Link=1-5"
		}
		addRelay(fmt.Sprintf("hsdir%02d", i), rsaID, edID, true, true, pr, false)
		nodes = append(nodes, HSDirNode{
			Fingerprint: strings.ToUpper(hex.EncodeToString(rsaID[:])),
			Ed25519ID:   edID,
		})
	}

	// Add 4 ineligible relays that MUST be filtered out.
	var r1, r2, r3, r4 [20]byte
	var e1, e2, e3, e4 [32]byte
	r1[0], e1[0] = 0xF1, 0xE1
	r2[0], e2[0] = 0xF2, 0xE2
	r3[0], e3[0] = 0xF3, 0xE3
	r4[0], e4[0] = 0xF4, 0xE4
	addRelay("noflag", r1, e1, true, false, "HSDir=2", false)          // missing HSDir flag
	addRelay("v1only", r2, e2, true, true, "HSDir=1 Relay=1-4", false) // missing HSDir=2
	addRelay("noed25519", r3, e3, false, true, "HSDir=2", false)       // missing id ed25519
	addRelay("badmd", r4, e4, true, true, "HSDir=2", true)             // mismatched m digest

	return nodes, nsSB.String(), mdSB.String()
}

func TestOnionBalance_ActiveTimePeriodTargets(t *testing.T) {
	var curSRV, prevSRV [32]byte
	curSRV[0] = 0x11
	prevSRV[0] = 0x22

	// 1. 00:30 UTC (overlap window) -> [curTP+prevSRV, curTP+1+curSRV]
	t0030 := time.Date(2026, 12, 19, 0, 30, 0, 0, time.UTC)
	got0030 := ActiveTimePeriodTargets(t0030, curSRV, prevSRV, true, true)
	curTP := timePeriodForTime(t0030)
	if len(got0030) != 2 ||
		got0030[0].PeriodNum != curTP || got0030[0].SRV != prevSRV || !got0030[0].HasSRV ||
		got0030[1].PeriodNum != curTP+1 || got0030[1].SRV != curSRV || !got0030[1].HasSRV {
		t.Fatalf("00:30 UTC targets = %+v, want [{%d prev} {%d cur}]", got0030, curTP, curTP+1)
	}

	// 2. 11:00 UTC (overlap window) -> [curTP+prevSRV, curTP+1+curSRV]
	t1100 := time.Date(2026, 12, 19, 11, 0, 0, 0, time.UTC)
	got1100 := ActiveTimePeriodTargets(t1100, curSRV, prevSRV, true, true)
	if len(got1100) != 2 || got1100[0].PeriodNum != curTP || got1100[1].PeriodNum != curTP+1 {
		t.Fatalf("11:00 UTC targets = %+v, want [{%d prev} {%d cur}]", got1100, curTP, curTP+1)
	}

	// 3. 12:30 UTC (2-hour post-rotation grace window) -> [newTP+curSRV, newTP-1+prevSRV]
	t1230 := time.Date(2026, 12, 19, 12, 30, 0, 0, time.UTC)
	newTP := timePeriodForTime(t1230)
	if newTP != curTP+1 {
		t.Fatalf("expected 12:30 TP %d == 11:00 TP+1 %d", newTP, curTP+1)
	}
	got1230 := ActiveTimePeriodTargets(t1230, curSRV, prevSRV, true, true)
	if len(got1230) != 2 ||
		got1230[0].PeriodNum != newTP || got1230[0].SRV != curSRV || !got1230[0].HasSRV ||
		got1230[1].PeriodNum != newTP-1 || got1230[1].SRV != prevSRV || !got1230[1].HasSRV {
		t.Fatalf("12:30 UTC targets = %+v, want [{%d cur} {%d prev}]", got1230, newTP, newTP-1)
	}
	// Without prevSRV during 12:30 UTC, only curTP is returned.
	got1230NoPrev := ActiveTimePeriodTargets(t1230, curSRV, prevSRV, true, false)
	if len(got1230NoPrev) != 1 || got1230NoPrev[0].PeriodNum != newTP {
		t.Fatalf("12:30 UTC (hasPrev=false) targets = %+v, want 1 target", got1230NoPrev)
	}

	// 4. 18:00 UTC (steady-state) -> [newTP+curSRV] only
	t1800 := time.Date(2026, 12, 19, 18, 0, 0, 0, time.UTC)
	got1800 := ActiveTimePeriodTargets(t1800, curSRV, prevSRV, true, true)
	if len(got1800) != 1 || got1800[0].PeriodNum != newTP || got1800[0].SRV != curSRV || !got1800[0].HasSRV {
		t.Fatalf("18:00 UTC targets = %+v, want [{%d cur}]", got1800, newTP)
	}
}

func TestOnionBalance_ComputeResponsibleHSDirs(t *testing.T) {
	nodes, _, _ := makeSyntheticConsensusHSDirs(t, 24)
	key, err := GenerateV3Key()
	if err != nil {
		t.Fatalf("GenerateV3Key: %v", err)
	}
	defer key.Zero()

	var srv1, srv2 [32]byte
	srv1[0], srv2[0] = 0x33, 0x44
	tp := uint64(20805)
	blinded, err := BlindV3PublicKey(key.PublicKey, tp, DefaultTimePeriodLength)
	if err != nil {
		t.Fatalf("BlindV3PublicKey: %v", err)
	}

	got := ComputeResponsibleHSDirs(nodes, blinded, srv1, tp, DefaultTimePeriodLength, 2, 4)
	if len(got) != 8 {
		t.Fatalf("ComputeResponsibleHSDirs len = %d, want 8", len(got))
	}
	// Verify all 8 are distinct 40-char uppercase hex fingerprints.
	seen := make(map[string]bool)
	for _, fp := range got {
		if len(fp) != 40 || seen[fp] {
			t.Fatalf("invalid or duplicate HSDir fingerprint %q in %v", fp, got)
		}
		seen[fp] = true
	}

	// Independent reference check for replica 1 first HSDir using rend-spec-v3 §2.2.3 exact byte order:
	//   node-idx:     "node-idx" || Ed25519ID || SRV || BE64(periodNum) || BE64(periodLen)
	//   store-at-idx: "store-at-idx" || blindedPub || BE64(replica) || BE64(periodLen) || BE64(periodNum)
	type refNode struct {
		fp  string
		idx [32]byte
	}
	var refRing []refNode
	var pTail [16]byte
	binary.BigEndian.PutUint64(pTail[0:8], tp)
	binary.BigEndian.PutUint64(pTail[8:16], DefaultTimePeriodLength)
	for _, n := range nodes {
		h := sha3.New256()
		_, _ = h.Write([]byte("node-idx"))
		_, _ = h.Write(n.Ed25519ID[:])
		_, _ = h.Write(srv1[:])
		_, _ = h.Write(pTail[:])
		var idx [32]byte
		copy(idx[:], h.Sum(nil))
		refRing = append(refRing, refNode{fp: n.Fingerprint, idx: idx})
	}
	sort.Slice(refRing, func(i, j int) bool { return bytes.Compare(refRing[i].idx[:], refRing[j].idx[:]) < 0 })

	var hsTail [24]byte
	binary.BigEndian.PutUint64(hsTail[0:8], 1)
	binary.BigEndian.PutUint64(hsTail[8:16], DefaultTimePeriodLength)
	binary.BigEndian.PutUint64(hsTail[16:24], tp)
	h := sha3.New256()
	_, _ = h.Write([]byte("store-at-idx"))
	_, _ = h.Write(blinded[:])
	_, _ = h.Write(hsTail[:])
	var r1Idx [32]byte
	copy(r1Idx[:], h.Sum(nil))
	start := sort.Search(len(refRing), func(i int) bool { return bytes.Compare(refRing[i].idx[:], r1Idx[:]) >= 0 })
	if start == len(refRing) {
		start = 0
	}
	if got[0] != refRing[start].fp {
		t.Fatalf("replica-1 first HSDir = %s, want %s", got[0], refRing[start].fp)
	}

	// Different SRV / next TP yields a different ring selection.
	blindedNext, _ := BlindV3PublicKey(key.PublicKey, tp+1, DefaultTimePeriodLength)
	gotNext := ComputeResponsibleHSDirs(nodes, blindedNext, srv2, tp+1, DefaultTimePeriodLength, 2, 4)
	if strings.Join(got, ",") == strings.Join(gotNext, ",") {
		t.Fatalf("expected distinct HSDir rings across (tp, srv1) vs (tp+1, srv2)")
	}

	// Small ring wrap-around & deduplication (6 nodes < 8 requested -> returns 6 unique nodes cleanly).
	small := ComputeResponsibleHSDirs(nodes[:6], blinded, srv1, tp, DefaultTimePeriodLength, 2, 4)
	if len(small) != 6 {
		t.Fatalf("small ring len = %d, want 6 distinct nodes", len(small))
	}
}

func TestControlClient_GetHSDirNodes_ExplicitServerHSPost_AndManagerDualRingUpload(t *testing.T) {
	ctx := context.Background()

	// Consensus at 11:00 UTC (overlap window -> curTP with prevSRV AND curTP+1 with curSRV).
	validAfterStr := "2026-12-19 11:00:00"
	validAfterTime, _ := time.ParseInLocation(consensusValidAfterLay, validAfterStr, time.UTC)

	ctrlSrv := startMockOBTorControlPort(t, validAfterStr)
	defer ctrlSrv.stop()

	expectedNodes, nsAll, mdAll := makeSyntheticConsensusHSDirs(t, 20)
	var curSRV, prevSRV [32]byte
	curSRV[0], curSRV[31] = 0xAA, 0x01
	prevSRV[0], prevSRV[31] = 0xBB, 0x02
	ctrlSrv.mu.Lock()
	ctrlSrv.curSRV = curSRV
	ctrlSrv.prevSRV = prevSRV
	ctrlSrv.hasSRVs = true
	ctrlSrv.nsAllBody = nsAll
	ctrlSrv.mdAllBody = mdAll
	ctrlSrv.mu.Unlock()

	cc := NewControlClient(ControlConfig{Addr: ctrlSrv.addr})
	defer func() { _ = cc.Close() }()

	// 1. Verify GetSharedRandomValues.
	gotCur, gotPrev, hasCur, hasPrev, err := cc.GetSharedRandomValues(ctx)
	if err != nil || !hasCur || !hasPrev || gotCur != curSRV || gotPrev != prevSRV {
		t.Fatalf("GetSharedRandomValues = (hasCur=%v hasPrev=%v err=%v)", hasCur, hasPrev, err)
	}

	// 2. Verify GetHSDirNodes parses ns/all + md/all and filters out all 4 ineligible relays.
	gotNodes, err := cc.GetHSDirNodes(ctx)
	if err != nil {
		t.Fatalf("GetHSDirNodes: %v", err)
	}
	if len(gotNodes) != len(expectedNodes) {
		t.Fatalf("GetHSDirNodes count = %d, want %d (must exclude non-HSDir/v1/no-ed25519/bad-md)", len(gotNodes), len(expectedNodes))
	}
	gotByFP := make(map[string][32]byte, len(gotNodes))
	for _, n := range gotNodes {
		gotByFP[n.Fingerprint] = n.Ed25519ID
	}
	for _, want := range expectedNodes {
		if ed, ok := gotByFP[want.Fingerprint]; !ok || ed != want.Ed25519ID {
			t.Fatalf("missing or mismatched HSDir node %s", want.Fingerprint)
		}
	}

	// 3. Verify PostDescriptor with explicit SERVER=$<fp> arguments.
	masterKey, _ := GenerateV3Key()
	defer masterKey.Zero()
	if err := cc.PostDescriptor(ctx, masterKey.OnionAddress, "hs-descriptor 3\n", expectedNodes[0].Fingerprint, "$"+strings.ToLower(expectedNodes[1].Fingerprint)); err != nil {
		t.Fatalf("PostDescriptor(explicit servers): %v", err)
	}
	ctrlSrv.mu.Lock()
	directServers := ctrlSrv.postedServers[masterKey.ServiceID()][0]
	ctrlSrv.posted = make(map[string][]string)
	ctrlSrv.postedServers = make(map[string][][]string)
	ctrlSrv.mu.Unlock()
	wantDirect := []string{"$" + expectedNodes[0].Fingerprint, "$" + expectedNodes[1].Fingerprint}
	if strings.Join(directServers, ",") != strings.Join(wantDirect, ",") {
		t.Fatalf("PostDescriptor SERVER args = %v, want %v", directServers, wantDirect)
	}

	// 4. End-to-end Manager OnionBalance publish: verify BOTH overlap TPs upload to
	//    their exact distinct responsible SERVER=$<fp> HSDir sets, and md/all is cached!
	beKey, _ := GenerateV3Key()
	defer beKey.Zero()
	targets := ActiveTimePeriodTargets(validAfterTime, curSRV, prevSRV, true, true)
	beDesc, err := BuildMasterV3Descriptor(beKey, targets[0].PeriodNum, DefaultTimePeriodLength, 50, []IntroPoint{
		makeSyntheticIntroPoint(t, "edge-ams", 1),
		makeSyntheticIntroPoint(t, "edge-ams", 2),
		makeSyntheticIntroPoint(t, "edge-ams", 3),
	}, true)
	if err != nil {
		t.Fatalf("build backend desc: %v", err)
	}
	ctrlSrv.mu.Lock()
	ctrlSrv.backendDescs[beKey.ServiceID()] = beDesc
	ctrlSrv.mu.Unlock()

	obDir := filepath.Join(t.TempDir(), "ob-backend")
	_ = os.MkdirAll(obDir, 0o700)
	_ = os.WriteFile(filepath.Join(obDir, "hostname"), []byte(beKey.OnionAddress+"\n"), 0o600)

	store := config.NewStore()
	store.SetEdgeNode(&pb.EdgeNode{Id: "edge-ams", Country: "NL", Continent: "EU", TorOnionEligible: pb.TriState_TRI_STATE_ENABLED})
	svc := &pb.OnionServiceConfig{
		Id:                  "dual-ring-ob",
		Enabled:             true,
		OnionAddress:        masterKey.OnionAddress,
		BaseDomain:          "example.com",
		KeyVersion:          1,
		OnionbalanceEnabled: true,
		OnionbalanceNodes:   []string{"edge-ams"},
	}

	mgr, err := NewManager(ManagerConfig{
		DataDir:         filepath.Join(t.TempDir(), "tor-dual-ring"),
		OBDir:           obDir,
		NodeID:          "edge-ams",
		ClusterSecret:   []byte("secret-for-dual-ring-test-012345"),
		Store:           store,
		ControlAddr:     ctrlSrv.addr,
		OnionListenAddr: "127.0.0.1:8053",
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Stop()

	if err := mgr.StoreKeyAndDistribute(ctx, svc, masterKey); err != nil {
		t.Fatalf("StoreKeyAndDistribute: %v", err)
	}
	store.SetOnionService(svc)
	beforeMDCalls := ctrlSrv.mdAllCount.Load()
	mgr.Reconcile(ctx)

	ctrlSrv.mu.Lock()
	postedDescs := append([]string(nil), ctrlSrv.posted[masterKey.ServiceID()]...)
	postedSrvs := append([][]string(nil), ctrlSrv.postedServers[masterKey.ServiceID()]...)
	ctrlSrv.mu.Unlock()

	if len(postedDescs) != 2 || len(postedSrvs) != 2 {
		t.Fatalf("expected 2 dual-ring HSPOSTs, got descs=%d srvs=%d", len(postedDescs), len(postedSrvs))
	}
	for i, target := range targets {
		blinded, _ := BlindV3PublicKey(masterKey.PublicKey, target.PeriodNum, DefaultTimePeriodLength)
		wantFPs := ComputeResponsibleHSDirs(expectedNodes, blinded, target.SRV, target.PeriodNum, DefaultTimePeriodLength, 2, 4)
		wantArgs := make([]string, len(wantFPs))
		for j, fp := range wantFPs {
			wantArgs[j] = "$" + fp
		}
		if strings.Join(postedSrvs[i], ",") != strings.Join(wantArgs, ",") {
			t.Fatalf("TP[%d] (%d) HSPOST servers mismatch:\ngot:  %v\nwant: %v", i, target.PeriodNum, postedSrvs[i], wantArgs)
		}
		parsed, perr := ParseAndDecryptV3Descriptor(postedDescs[i], masterKey.OnionAddress)
		if perr != nil || parsed.BlindedPub != blinded {
			t.Fatalf("TP[%d] posted descriptor failed decrypt/blinded check: err=%v", i, perr)
		}
	}
	if strings.Join(postedSrvs[0], ",") == strings.Join(postedSrvs[1], ",") {
		t.Fatal("expected distinct SERVER= HSDir sets for overlap TP[0] vs TP[1]")
	}

	// Verify HSDir cache: force a second publish in the same consensus hour and confirm md/all was fetched only once.
	mgr.obPublishInterval = time.Nanosecond
	time.Sleep(2 * time.Millisecond)
	mgr.Reconcile(ctx)
	if delta := ctrlSrv.mdAllCount.Load() - beforeMDCalls; delta != 1 {
		t.Fatalf("expected GETINFO md/all cached for consensus hour (1 fetch), got %d", delta)
	}
}
