package tor

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultControlAddr     = "/run/tor/control"
	defaultControlTimeout  = 5 * time.Second
	defaultHSFetchTimeout  = 15 * time.Second
	defaultHSDirTimeout    = 25 * time.Second
	consensusValidAfterLay = "2006-01-02 15:04:05"

	safeCookieServerKey = "Tor safe cookie authentication server-to-controller hash"
	safeCookieClientKey = "Tor safe cookie authentication controller-to-server hash"
)

// HSDirNode represents a Tor relay in the current consensus eligible to store
// v3 hidden service descriptors (HSDir flag + HSDir=2 protocol + Ed25519 ID).
type HSDirNode struct {
	Fingerprint string   // 40-char uppercase hex RSA identity fingerprint
	Ed25519ID   [32]byte // 32-byte Ed25519 relay identity key from microdescriptor
}

// ControlConfig configures the pure-Go Tor ControlPort client.
type ControlConfig struct {
	// Addr is a unix socket path (e.g. "/run/tor/control" or "unix:///run/tor/control")
	// or TCP host:port (e.g. "127.0.0.1:9051" or "tcp://127.0.0.1:9051").
	Addr string
	// Password is used only when Tor offers HASHEDPASSWORD authentication.
	Password string
	// Timeout bounds dial and individual ControlPort commands (default 5s).
	Timeout time.Duration
}

// ControlClient speaks Tor's text Control Protocol v1 over a Unix socket or TCP
// with SAFECOOKIE / COOKIE / HASHEDPASSWORD / NULL auth and automatic reconnect.
type ControlClient struct {
	network  string
	address  string
	password string
	timeout  time.Duration

	mu      sync.Mutex
	conn    net.Conn
	reader  *bufio.Reader
	version string
}

// NewControlClient constructs a ControlClient without dialing immediately.
func NewControlClient(cfg ControlConfig) *ControlClient {
	addr := strings.TrimSpace(cfg.Addr)
	if addr == "" {
		addr = DefaultControlAddr
	}
	network, target := parseControlAddr(addr)
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultControlTimeout
	}
	return &ControlClient{
		network:  network,
		address:  target,
		password: cfg.Password,
		timeout:  timeout,
	}
}

func parseControlAddr(raw string) (network, addr string) {
	if strings.HasPrefix(raw, "unix://") {
		return "unix", strings.TrimPrefix(raw, "unix://")
	}
	if strings.HasPrefix(raw, "tcp://") {
		return "tcp", strings.TrimPrefix(raw, "tcp://")
	}
	if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "./") {
		return "unix", raw
	}
	return "tcp", raw
}

// Close terminates any active ControlPort connection.
func (c *ControlClient) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		err := c.conn.Close()
		c.conn = nil
		c.reader = nil
		return err
	}
	return nil
}

// Ping ensures an authenticated connection to Tor's ControlPort and returns
// Tor's version string.
func (c *ControlClient) Ping(ctx context.Context) (string, error) {
	return c.GetVersion(ctx)
}

// GetVersion executes GETINFO version on the Tor ControlPort.
func (c *ControlClient) GetVersion(ctx context.Context) (string, error) {
	lines, err := c.doCommand(ctx, "GETINFO version")
	if err != nil {
		return "", err
	}
	for _, line := range lines {
		if strings.HasPrefix(line, "version=") {
			ver := strings.TrimSpace(strings.TrimPrefix(line, "version="))
			c.mu.Lock()
			c.version = ver
			c.mu.Unlock()
			return ver, nil
		}
	}
	return "", nil
}

// IsSingleOnionMode checks whether Tor is configured with both
// HiddenServiceSingleHopMode=1 and HiddenServiceNonAnonymousMode=1.
func (c *ControlClient) IsSingleOnionMode(ctx context.Context) (bool, error) {
	lines, err := c.doCommand(ctx, "GETCONF HiddenServiceSingleHopMode HiddenServiceNonAnonymousMode")
	if err != nil {
		return false, err
	}
	var singleHop, nonAnon bool
	for _, line := range lines {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "HiddenServiceSingleHopMode":
			singleHop = strings.TrimSpace(v) == "1"
		case "HiddenServiceNonAnonymousMode":
			nonAnon = strings.TrimSpace(v) == "1"
		}
	}
	return singleHop && nonAnon, nil
}

// IsNonAnonymousMode checks whether Tor is configured with
// HiddenServiceNonAnonymousMode=1, in which case ADD_ONION must include the
// NonAnonymous flag per Tor control-spec.txt §3.27.
func (c *ControlClient) IsNonAnonymousMode(ctx context.Context) (bool, error) {
	lines, err := c.doCommand(ctx, "GETCONF HiddenServiceNonAnonymousMode")
	if err != nil {
		return false, err
	}
	for _, line := range lines {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if strings.TrimSpace(k) == "HiddenServiceNonAnonymousMode" {
			return strings.TrimSpace(v) == "1", nil
		}
	}
	return false, nil
}

// AddOnion registers a detached v3 onion service with Tor using key, forwarding
// virtualPort (e.g. 80) to targetAddr (e.g. "127.0.0.1:8053"). When
// nonAnonymous is true (Single Onion / HiddenServiceNonAnonymousMode=1),
// Flags=Detach,NonAnonymous is sent per Tor control-spec.txt §3.27. Returns
// the 56-character ServiceID (without ".onion").
func (c *ControlClient) AddOnion(ctx context.Context, key *V3Key, virtualPort int, targetAddr string, nonAnonymous bool) (string, error) {
	if key == nil {
		return "", ErrInvalidV3Key
	}
	if virtualPort <= 0 || virtualPort > 65535 {
		virtualPort = 80
	}
	flags := "Detach"
	if nonAnonymous {
		flags = "Detach,NonAnonymous"
	}
	cmd := fmt.Sprintf("ADD_ONION %s Flags=%s Port=%d,%s", key.ControlBlob(), flags, virtualPort, strings.TrimSpace(targetAddr))
	lines, err := c.doCommand(ctx, cmd)
	if err != nil {
		// If flaron restarted while a detached onion stayed registered in Tor,
		// Tor returns 550 Onion address collision; replace it cleanly so the
		// target loopback port is guaranteed up to date.
		var protoErr *controlProtoError
		if errors.As(err, &protoErr) && protoErr.code == 550 && strings.Contains(strings.ToLower(protoErr.msg), "collision") {
			_ = c.DelOnion(ctx, key.ServiceID())
			lines, err = c.doCommand(ctx, cmd)
		}
		if err != nil {
			return "", err
		}
	}
	for _, line := range lines {
		if strings.HasPrefix(line, "ServiceID=") {
			return strings.TrimSpace(strings.TrimPrefix(line, "ServiceID=")), nil
		}
	}
	return key.ServiceID(), nil
}

// DelOnion removes a detached onion service by ServiceID (with or without ".onion").
func (c *ControlClient) DelOnion(ctx context.Context, serviceID string) error {
	id := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(serviceID)), ".onion")
	if id == "" {
		return nil
	}
	_, err := c.doCommand(ctx, "DEL_ONION "+id)
	return err
}

// ListOnions queries Tor's detached onion service IDs via GETINFO onions/detached.
func (c *ControlClient) ListOnions(ctx context.Context) ([]string, error) {
	lines, err := c.doCommand(ctx, "GETINFO onions/detached")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range lines {
		if strings.HasPrefix(line, "onions/detached=") {
			rest := strings.TrimSpace(strings.TrimPrefix(line, "onions/detached="))
			if rest != "" {
				out = append(out, rest)
			}
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && trimmed != "OK" && trimmed != "." && !strings.Contains(trimmed, "=") {
			out = append(out, trimmed)
		}
	}
	return out, nil
}

// SignalReload sends SIGNAL HUP to Tor so it reloads torrc and ob_config live
// without restarting active circuits.
func (c *ControlClient) SignalReload(ctx context.Context) error {
	_, err := c.doCommand(ctx, "SIGNAL HUP")
	return err
}

// GetConsensusValidAfter queries GETINFO consensus/valid-after and parses the
// UTC timestamp ("2006-01-02 15:04:05").
func (c *ControlClient) GetConsensusValidAfter(ctx context.Context) (time.Time, error) {
	lines, err := c.doCommand(ctx, "GETINFO consensus/valid-after")
	if err != nil {
		return time.Time{}, err
	}
	for _, line := range lines {
		if strings.HasPrefix(line, "consensus/valid-after=") {
			raw := strings.TrimSpace(strings.TrimPrefix(line, "consensus/valid-after="))
			ts, err := time.ParseInLocation(consensusValidAfterLay, raw, time.UTC)
			if err != nil {
				return time.Time{}, fmt.Errorf("tor control parse consensus/valid-after %q: %w", raw, err)
			}
			return ts.UTC(), nil
		}
	}
	return time.Time{}, errors.New("tor control: consensus/valid-after missing in reply")
}

// PostDescriptor uploads a signed v3 hidden service descriptor via +HSPOST
// with dot-stuffing per Tor control-spec.txt §3.29. When servers are provided,
// explicit SERVER=$<40-hex-fp> arguments are included so Tor uploads directly
// to the caller's computed responsible HSDir ring (including overlap/grace TPs).
func (c *ControlClient) PostDescriptor(ctx context.Context, masterOnionAddr, descBody string, servers ...string) error {
	id := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(masterOnionAddr)), ".onion")
	if len(id) != 56 {
		return fmt.Errorf("tor control HSPOST: invalid v3 onion address %q", masterOnionAddr)
	}
	var hdr strings.Builder
	hdr.WriteString("+HSPOST")
	for _, rawSrv := range servers {
		fp := normalizeHexFingerprint(rawSrv)
		if fp != "" {
			hdr.WriteString(" SERVER=$")
			hdr.WriteString(fp)
		}
	}
	hdr.WriteString(" HSADDRESS=")
	hdr.WriteString(id)
	hdr.WriteString("\r\n")
	hdr.WriteString(dotStuffControlBody(descBody))
	hdr.WriteString("\r\n.\r\n")
	_, err := c.doRawCommand(ctx, hdr.String())
	return err
}

func normalizeHexFingerprint(raw string) string {
	fp := strings.ToUpper(strings.TrimPrefix(strings.TrimSpace(raw), "$"))
	if len(fp) != 40 {
		return ""
	}
	for i := 0; i < 40; i++ {
		c := fp[i]
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')) {
			return ""
		}
	}
	return fp
}

// GetSharedRandomValues queries GETINFO sr/current and GETINFO sr/previous
// and returns the 32-byte decoded shared random values (handling missing/empty
// values gracefully without failing the whole call).
func (c *ControlClient) GetSharedRandomValues(ctx context.Context) (curSRV, prevSRV [32]byte, hasCur, hasPrev bool, err error) {
	curSRV, hasCur, err = c.getSharedRandomValue(ctx, "sr/current")
	if err != nil {
		return [32]byte{}, [32]byte{}, false, false, err
	}
	prevSRV, hasPrev, err = c.getSharedRandomValue(ctx, "sr/previous")
	if err != nil {
		return curSRV, [32]byte{}, hasCur, false, err
	}
	return curSRV, prevSRV, hasCur, hasPrev, nil
}

func (c *ControlClient) getSharedRandomValue(ctx context.Context, key string) ([32]byte, bool, error) {
	var out [32]byte
	lines, err := c.doCommand(ctx, "GETINFO "+key)
	if err != nil {
		var protoErr *controlProtoError
		if errors.As(err, &protoErr) {
			return out, false, nil
		}
		return out, false, err
	}
	prefix := key + "="
	for _, line := range lines {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		val := strings.TrimSpace(strings.TrimPrefix(line, prefix))
		if val == "" {
			return out, false, nil
		}
		raw, derr := decodeFlexibleBase64(val)
		if derr != nil || len(raw) != 32 {
			return out, false, nil
		}
		copy(out[:], raw)
		return out, true, nil
	}
	return out, false, nil
}

// GetHSDirNodes fetches GETINFO dir/status-vote/current/consensus-microdesc
// and GETINFO md/all over a dedicated short-lived ControlPort connection (25s
// timeout) and returns all consensus relays with the HSDir flag, HSDir=2
// protocol support, and an Ed25519 ID.
func (c *ControlClient) GetHSDirNodes(ctx context.Context) ([]HSDirNode, error) {
	fetchCtx, cancel := context.WithTimeout(ctx, defaultHSDirTimeout)
	defer cancel()

	ephem := &ControlClient{
		network:  c.network,
		address:  c.address,
		password: c.password,
		timeout:  defaultHSDirTimeout,
	}
	if err := ephem.connectAndAuthLocked(fetchCtx); err != nil {
		return nil, err
	}
	defer ephem.resetConnLocked()

	nsLines, err := ephem.sendCommandLocked(fetchCtx, "GETINFO dir/status-vote/current/consensus-microdesc")
	if err != nil {
		return nil, fmt.Errorf("tor control GETINFO dir/status-vote/current/consensus-microdesc: %w", err)
	}
	mdToFP := parseConsensusHSDirDigests(nsLines)
	if len(mdToFP) == 0 {
		return nil, nil
	}

	mdLines, err := ephem.sendCommandLocked(fetchCtx, "GETINFO md/all")
	if err != nil {
		return nil, fmt.Errorf("tor control GETINFO md/all: %w", err)
	}
	return matchMicrodescriptorsToHSDirs(mdLines, mdToFP), nil
}

func parseConsensusHSDirDigests(nsLines []string) map[string]string {
	mdToFP := make(map[string]string)
	var (
		curFP        string
		curMDDigest  string
		curIsHSDir   bool
		curHasHSDir2 bool
	)
	flush := func() {
		if curFP != "" && curMDDigest != "" && curIsHSDir && curHasHSDir2 {
			mdToFP[curMDDigest] = curFP
		}
		curFP = ""
		curMDDigest = ""
		curIsHSDir = false
		curHasHSDir2 = false
	}

	for _, line := range nsLines {
		if strings.HasPrefix(line, "dir/status-vote/") || strings.HasPrefix(line, "ns/all=") {
			continue
		}
		switch {
		case strings.HasPrefix(line, "r "):
			flush()
			fields := strings.Fields(line)
			if len(fields) >= 3 {
				if rawID, err := decodeFlexibleBase64(fields[2]); err == nil && len(rawID) == 20 {
					curFP = strings.ToUpper(hex.EncodeToString(rawID))
				}
			}
		case curFP != "" && strings.HasPrefix(line, "m "):
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				curMDDigest = strings.TrimRight(strings.TrimSpace(fields[1]), "=")
			}
		case curFP != "" && strings.HasPrefix(line, "s "):
			for _, f := range strings.Fields(line)[1:] {
				if f == "HSDir" {
					curIsHSDir = true
					break
				}
			}
		case curFP != "" && strings.HasPrefix(line, "pr "):
			if protoListSupportsVersion(line, "HSDir", 2) {
				curHasHSDir2 = true
			}
		}
	}
	flush()
	return mdToFP
}

func protoListSupportsVersion(prLine, protoName string, target int) bool {
	prefix := protoName + "="
	for _, tok := range strings.Fields(prLine)[1:] {
		if !strings.HasPrefix(tok, prefix) {
			continue
		}
		val := strings.TrimPrefix(tok, prefix)
		for _, part := range strings.Split(val, ",") {
			if loStr, hiStr, isRange := strings.Cut(part, "-"); isRange {
				lo, err1 := strconv.Atoi(loStr)
				hi, err2 := strconv.Atoi(hiStr)
				if err1 == nil && err2 == nil && target >= lo && target <= hi {
					return true
				}
			} else if v, err := strconv.Atoi(part); err == nil && v == target {
				return true
			}
		}
	}
	return false
}

func matchMicrodescriptorsToHSDirs(mdLines []string, mdToFP map[string]string) []HSDirNode {
	var (
		out      []HSDirNode
		curBlock []string
		seenFP   = make(map[string]struct{}, len(mdToFP))
	)
	flush := func() {
		for len(curBlock) > 0 && curBlock[len(curBlock)-1] == "" {
			curBlock = curBlock[:len(curBlock)-1]
		}
		if len(curBlock) == 0 {
			return
		}
		var edID [32]byte
		hasEdID := false
		for _, l := range curBlock {
			if strings.HasPrefix(l, "id ed25519 ") {
				b64 := strings.TrimSpace(strings.TrimPrefix(l, "id ed25519 "))
				if raw, err := decodeFlexibleBase64(b64); err == nil && len(raw) == 32 {
					copy(edID[:], raw)
					hasEdID = true
				}
				break
			}
		}
		if hasEdID {
			rawMD := strings.Join(curBlock, "\n") + "\n"
			sum := sha256.Sum256([]byte(rawMD))
			digest := base64.RawStdEncoding.EncodeToString(sum[:])
			if fp, ok := mdToFP[digest]; ok {
				if _, dup := seenFP[fp]; !dup {
					seenFP[fp] = struct{}{}
					out = append(out, HSDirNode{
						Fingerprint: fp,
						Ed25519ID:   edID,
					})
				}
			}
		}
		curBlock = curBlock[:0]
	}

	for _, line := range mdLines {
		if strings.HasPrefix(line, "md/all=") {
			continue
		}
		if line == "onion-key" {
			flush()
			curBlock = append(curBlock, line)
			continue
		}
		if len(curBlock) > 0 {
			curBlock = append(curBlock, line)
		}
	}
	flush()
	return out
}

func dotStuffControlBody(body string) string {
	body = strings.ReplaceAll(body, "\r\n", "\n")
	body = strings.TrimRight(body, "\n")
	lines := strings.Split(body, "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, ".") {
			lines[i] = "." + l
		}
	}
	return strings.Join(lines, "\r\n")
}

// FetchDescriptor opens a dedicated short-lived ControlPort connection, enables
// HS_DESC + HS_DESC_CONTENT events, issues HSFETCH for onionAddr, and waits up
// to 15s (or ctx deadline) for the full "hs-descriptor 3" document.
func (c *ControlClient) FetchDescriptor(ctx context.Context, onionAddr string) (string, error) {
	id := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(onionAddr)), ".onion")
	if len(id) != 56 {
		return "", fmt.Errorf("tor control HSFETCH: invalid v3 onion address %q", onionAddr)
	}

	fetchCtx, cancel := context.WithTimeout(ctx, defaultHSFetchTimeout)
	defer cancel()

	// Dedicated client instance so async 650 events never pollute c.conn.
	ephem := &ControlClient{
		network:  c.network,
		address:  c.address,
		password: c.password,
		timeout:  defaultHSFetchTimeout,
	}
	if err := ephem.connectAndAuthLocked(fetchCtx); err != nil {
		return "", err
	}
	defer ephem.resetConnLocked()

	if _, err := ephem.sendCommandLocked(fetchCtx, "SETEVENTS HS_DESC HS_DESC_CONTENT"); err != nil {
		return "", fmt.Errorf("tor control SETEVENTS: %w", err)
	}
	if _, err := ephem.sendCommandLocked(fetchCtx, "HSFETCH "+id); err != nil {
		return "", fmt.Errorf("tor control HSFETCH %s: %w", id, err)
	}

	dl, ok := fetchCtx.Deadline()
	if !ok {
		dl = time.Now().Add(defaultHSFetchTimeout)
	}
	_ = ephem.conn.SetDeadline(dl)

	for {
		if err := fetchCtx.Err(); err != nil {
			return "", fmt.Errorf("tor control HSFETCH %s: %w", id, err)
		}
		code, sep, body, dataLines, err := readControlFrame(ephem.reader)
		if err != nil {
			return "", fmt.Errorf("tor control HSFETCH %s read: %w", id, err)
		}
		if code != 650 {
			continue
		}

		// Handle async 650+HS_DESC_CONTENT <HSAddress> <DescId> <HsDir>
		if sep == '+' && strings.HasPrefix(body, "HS_DESC_CONTENT ") {
			fields := strings.Fields(body)
			targetMatch := len(fields) >= 2 && (strings.EqualFold(fields[1], id) || strings.EqualFold(fields[1], "UNKNOWN"))
			doc := strings.TrimSpace(strings.Join(dataLines, "\n"))
			if targetMatch && strings.HasPrefix(doc, "hs-descriptor 3") {
				return doc + "\n", nil
			}
			continue
		}

		// Abort early on 650 HS_DESC FAILED <HSAddress> ...
		if strings.HasPrefix(body, "HS_DESC ") {
			fields := strings.Fields(body)
			if len(fields) >= 3 && strings.EqualFold(fields[1], "FAILED") && strings.EqualFold(fields[2], id) {
				return "", fmt.Errorf("tor control HSFETCH %s failed: %s", id, body)
			}
		}
	}
}

func readControlFrame(r *bufio.Reader) (code int, sep byte, body string, data []string, err error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return 0, 0, "", nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if len(line) < 4 {
		return 0, 0, "", nil, fmt.Errorf("malformed control line: %q", line)
	}
	code, err = strconv.Atoi(line[:3])
	if err != nil {
		return 0, 0, "", nil, fmt.Errorf("malformed control code: %q", line)
	}
	sep = line[3]
	body = line[4:]
	if sep == '+' {
		for {
			dl, derr := r.ReadString('\n')
			if derr != nil {
				return 0, 0, "", nil, derr
			}
			dl = strings.TrimRight(dl, "\r\n")
			if dl == "." {
				break
			}
			if strings.HasPrefix(dl, "..") {
				dl = dl[1:]
			}
			data = append(data, dl)
		}
	}
	return code, sep, body, data, nil
}

func (c *ControlClient) doCommand(ctx context.Context, cmd string) ([]string, error) {
	return c.doRawCommand(ctx, cmd+"\r\n")
}

func (c *ControlClient) doRawCommand(ctx context.Context, rawPayload string) ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if c.conn == nil {
			if err := c.connectAndAuthLocked(ctx); err != nil {
				return nil, err
			}
		}
		lines, err := c.sendRawLocked(ctx, rawPayload)
		if err == nil {
			return lines, nil
		}
		lastErr = err
		// If it's a transport error, drop the broken socket and reconnect once.
		var protoErr *controlProtoError
		if errors.As(err, &protoErr) {
			return nil, err
		}
		c.resetConnLocked()
	}
	return nil, lastErr
}

func (c *ControlClient) resetConnLocked() {
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
		c.reader = nil
	}
}

func (c *ControlClient) deadlineFromCtx(ctx context.Context) time.Time {
	dl := time.Now().Add(c.timeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		return ctxDL
	}
	return dl
}

func (c *ControlClient) connectAndAuthLocked(ctx context.Context) error {
	dialer := &net.Dialer{Timeout: c.timeout}
	conn, err := dialer.DialContext(ctx, c.network, c.address)
	if err != nil {
		return fmt.Errorf("tor control dial %s:%s: %w", c.network, c.address, err)
	}
	c.conn = conn
	c.reader = bufio.NewReader(conn)

	lines, err := c.sendCommandLocked(ctx, "PROTOCOLINFO 1")
	if err != nil {
		c.resetConnLocked()
		return fmt.Errorf("tor control PROTOCOLINFO: %w", err)
	}

	methods, cookieFile := parseProtocolInfo(lines)
	if err := c.authenticateLocked(ctx, methods, cookieFile); err != nil {
		c.resetConnLocked()
		return fmt.Errorf("tor control auth: %w", err)
	}
	return nil
}

func parseProtocolInfo(lines []string) (methods map[string]bool, cookieFile string) {
	methods = make(map[string]bool)
	for _, line := range lines {
		if !strings.HasPrefix(line, "AUTH ") {
			continue
		}
		rest := strings.TrimPrefix(line, "AUTH ")
		// Extract METHODS=...
		if idx := strings.Index(rest, "METHODS="); idx >= 0 {
			mPart := rest[idx+len("METHODS="):]
			if sp := strings.IndexByte(mPart, ' '); sp >= 0 {
				mPart = mPart[:sp]
			}
			for _, m := range strings.Split(mPart, ",") {
				m = strings.ToUpper(strings.TrimSpace(m))
				if m != "" {
					methods[m] = true
				}
			}
		}
		// Extract COOKIEFILE="..."
		if idx := strings.Index(rest, `COOKIEFILE="`); idx >= 0 {
			cPart := rest[idx+len(`COOKIEFILE="`):]
			if end := strings.IndexByte(cPart, '"'); end >= 0 {
				cookieFile = cPart[:end]
			}
		}
	}
	return methods, cookieFile
}

func (c *ControlClient) authenticateLocked(ctx context.Context, methods map[string]bool, cookieFile string) error {
	if methods["SAFECOOKIE"] && cookieFile != "" {
		if err := c.authSafeCookieLocked(ctx, cookieFile); err == nil {
			return nil
		}
	}
	if methods["COOKIE"] && cookieFile != "" {
		cookie, err := os.ReadFile(cookieFile)
		if err == nil {
			if _, authErr := c.sendCommandLocked(ctx, "AUTHENTICATE "+hex.EncodeToString(cookie)); authErr == nil {
				return nil
			}
		}
	}
	if methods["HASHEDPASSWORD"] && c.password != "" {
		escaped := strings.ReplaceAll(c.password, `\`, `\\`)
		escaped = strings.ReplaceAll(escaped, `"`, `\"`)
		if _, err := c.sendCommandLocked(ctx, fmt.Sprintf(`AUTHENTICATE "%s"`, escaped)); err != nil {
			return err
		}
		return nil
	}
	if methods["NULL"] || len(methods) == 0 {
		if _, err := c.sendCommandLocked(ctx, "AUTHENTICATE"); err != nil {
			return err
		}
		return nil
	}
	return errors.New("no compatible Tor ControlPort authentication method available")
}

func (c *ControlClient) authSafeCookieLocked(ctx context.Context, cookieFile string) error {
	cookie, err := os.ReadFile(cookieFile)
	if err != nil {
		return err
	}
	var clientNonce [32]byte
	if _, err := io.ReadFull(rand.Reader, clientNonce[:]); err != nil {
		return err
	}

	lines, err := c.sendCommandLocked(ctx, "AUTHCHALLENGE SAFECOOKIE "+strings.ToUpper(hex.EncodeToString(clientNonce[:])))
	if err != nil {
		return err
	}

	var serverHashHex, serverNonceHex string
	for _, line := range lines {
		if !strings.HasPrefix(line, "AUTHCHALLENGE ") {
			continue
		}
		for _, tok := range strings.Fields(line[len("AUTHCHALLENGE "):]) {
			if strings.HasPrefix(tok, "SERVERHASH=") {
				serverHashHex = strings.TrimPrefix(tok, "SERVERHASH=")
			} else if strings.HasPrefix(tok, "SERVERNONCE=") {
				serverNonceHex = strings.TrimPrefix(tok, "SERVERNONCE=")
			}
		}
	}
	serverHash, err := hex.DecodeString(serverHashHex)
	if err != nil || len(serverHash) != 32 {
		return errors.New("invalid SAFECOOKIE SERVERHASH")
	}
	serverNonce, err := hex.DecodeString(serverNonceHex)
	if err != nil || len(serverNonce) == 0 {
		return errors.New("invalid SAFECOOKIE SERVERNONCE")
	}

	expectedServerHash := safeCookieHMAC(safeCookieServerKey, cookie, clientNonce[:], serverNonce)
	if !hmac.Equal(expectedServerHash, serverHash) {
		return errors.New("SAFECOOKIE server hash verification failed")
	}

	clientHash := safeCookieHMAC(safeCookieClientKey, cookie, clientNonce[:], serverNonce)
	_, err = c.sendCommandLocked(ctx, "AUTHENTICATE "+strings.ToUpper(hex.EncodeToString(clientHash)))
	return err
}

func safeCookieHMAC(key string, cookie, clientNonce, serverNonce []byte) []byte {
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = mac.Write(cookie)
	_, _ = mac.Write(clientNonce)
	_, _ = mac.Write(serverNonce)
	return mac.Sum(nil)
}

type controlProtoError struct {
	code int
	msg  string
}

func (e *controlProtoError) Error() string {
	return fmt.Sprintf("tor control error %d: %s", e.code, e.msg)
}

func (c *ControlClient) sendCommandLocked(ctx context.Context, cmd string) ([]string, error) {
	return c.sendRawLocked(ctx, cmd+"\r\n")
}

func (c *ControlClient) sendRawLocked(ctx context.Context, rawPayload string) ([]string, error) {
	if c.conn == nil || c.reader == nil {
		return nil, errors.New("not connected")
	}
	_ = c.conn.SetDeadline(c.deadlineFromCtx(ctx))
	if _, err := io.WriteString(c.conn, rawPayload); err != nil {
		return nil, err
	}

	var out []string
	for {
		line, err := c.reader.ReadString('\n')
		if err != nil {
			return nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if len(line) < 4 {
			return nil, fmt.Errorf("malformed control reply: %q", line)
		}
		code, err := strconv.Atoi(line[:3])
		if err != nil {
			return nil, fmt.Errorf("malformed control status code: %q", line)
		}
		sep := line[3]
		body := line[4:]

		// Skip unsolicited asynchronous 650 events (single-line, continuation,
		// or dot-terminated multi-line blocks) so concurrent ControlPort events
		// never abort synchronous command replies.
		if code == 650 {
			if sep == '+' {
				for {
					dataLine, derr := c.reader.ReadString('\n')
					if derr != nil {
						return nil, derr
					}
					if strings.TrimRight(dataLine, "\r\n") == "." {
						break
					}
				}
			}
			continue
		}

		switch sep {
		case '-':
			out = append(out, body)
		case '+':
			out = append(out, body)
			// Read dot-terminated data block.
			for {
				dataLine, err := c.reader.ReadString('\n')
				if err != nil {
					return nil, err
				}
				dataLine = strings.TrimRight(dataLine, "\r\n")
				if dataLine == "." {
					break
				}
				if strings.HasPrefix(dataLine, "..") {
					dataLine = dataLine[1:]
				}
				out = append(out, dataLine)
			}
		case ' ':
			if code < 200 || code >= 300 {
				return nil, &controlProtoError{code: code, msg: body}
			}
			if body != "" && body != "OK" {
				out = append(out, body)
			}
			return out, nil
		default:
			return nil, fmt.Errorf("unexpected control reply separator %q in %q", sep, line)
		}
	}
}
