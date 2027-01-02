package handoff

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	// EnvControlFD carries the Unix socketpair FD number passed to the replacement child.
	EnvControlFD = "FLARON_HANDOFF_CONTROL_FD"
	// EnvListeners carries comma-separated name:fd pairs for inherited TCP/UDP listeners.
	EnvListeners = "FLARON_HANDOFF_LISTENERS"

	// DefaultPrewarmTimeout is the default time the parent waits for PREWARM_READY.
	DefaultPrewarmTimeout = 30 * time.Second
	// DefaultCutoverTimeout is the default time the parent waits for CUTOVER_COMPLETE.
	DefaultCutoverTimeout = 45 * time.Second

	maxFrameBytes = 128 << 20 // 128 MiB snapshot safety cap
)

// Control frame types exchanged over the anonymous Unix socketpair.
const (
	MsgConfigSnapshot byte = 1
	MsgPrewarmReady   byte = 2
	MsgLocksReleased  byte = 3
	MsgCutoverDone    byte = 4
	MsgAbort          byte = 5
)

// ExportedListener pairs a logical listener name with its duplicated *os.File.
type ExportedListener struct {
	Name string
	File *os.File
}

// ListenerSet holds TCP/UDP listeners adopted by the replacement child process.
type ListenerSet struct {
	tcp map[string]net.Listener
	udp map[string]net.PacketConn
}

// TakeTCP removes and returns the named TCP listener (or nil).
func (s *ListenerSet) TakeTCP(name string) net.Listener {
	if s == nil {
		return nil
	}
	ln, ok := s.tcp[name]
	if !ok {
		return nil
	}
	delete(s.tcp, name)
	return ln
}

// TakeUDP removes and returns the named UDP packet connection (or nil).
func (s *ListenerSet) TakeUDP(name string) net.PacketConn {
	if s == nil {
		return nil
	}
	pc, ok := s.udp[name]
	if !ok {
		return nil
	}
	delete(s.udp, name)
	return pc
}

// Close closes any unclaimed listeners remaining in the set.
func (s *ListenerSet) Close() {
	if s == nil {
		return
	}
	for _, ln := range s.tcp {
		_ = ln.Close()
	}
	for _, pc := range s.udp {
		_ = pc.Close()
	}
	s.tcp = nil
	s.udp = nil
}

// ChildSession represents the replacement child side of a SIGUSR2 handoff.
type ChildSession struct {
	conn      *net.UnixConn
	Snapshot  []byte
	Listeners *ListenerSet
}

// SendPrewarmReady notifies the parent that all config, certs, and handlers are
// warmed and the child is waiting for exclusive DB locks to be released.
func (c *ChildSession) SendPrewarmReady() error {
	return writeFrame(c.conn, MsgPrewarmReady, nil)
}

// WaitLocksReleased blocks until the parent releases exclusive DB/gossip locks
// (or aborts).
func (c *ChildSession) WaitLocksReleased(timeout time.Duration) error {
	if timeout > 0 {
		_ = c.conn.SetReadDeadline(time.Now().Add(timeout))
		defer func() { _ = c.conn.SetReadDeadline(time.Time{}) }()
	}
	msgType, payload, err := readFrame(c.conn)
	if err != nil {
		return fmt.Errorf("handoff: wait locks released: %w", err)
	}
	if msgType == MsgAbort {
		return fmt.Errorf("handoff: parent aborted: %s", string(payload))
	}
	if msgType != MsgLocksReleased {
		return fmt.Errorf("handoff: unexpected message %d waiting for locks release", msgType)
	}
	return nil
}

// SendCutoverComplete tells the parent that serving is live and Raft/DBs are open.
func (c *ChildSession) SendCutoverComplete() error {
	return writeFrame(c.conn, MsgCutoverDone, nil)
}

// Close closes the child's control socket and any unclaimed listeners.
func (c *ChildSession) Close() {
	if c == nil {
		return
	}
	if c.conn != nil {
		_ = c.conn.Close()
	}
	if c.Listeners != nil {
		c.Listeners.Close()
	}
}

// IsChild reports whether the current process was launched as a handoff child.
func IsChild() bool {
	return strings.TrimSpace(os.Getenv(EnvControlFD)) != ""
}

// AdoptChild adopts the control socket, reads the initial ConfigSnapshot, and
// wraps all inherited listener FDs passed via FLARON_HANDOFF_*.
func AdoptChild() (*ChildSession, error) {
	fdStr := strings.TrimSpace(os.Getenv(EnvControlFD))
	listenersEnv := os.Getenv(EnvListeners)
	if fdStr == "" {
		return nil, errors.New("handoff: not a handoff child")
	}
	_ = os.Unsetenv(EnvControlFD)
	_ = os.Unsetenv(EnvListeners)
	ctrlFD, err := strconv.Atoi(fdStr)
	if err != nil || ctrlFD < 3 {
		return nil, fmt.Errorf("handoff: invalid control fd %q", fdStr)
	}
	syscall.CloseOnExec(ctrlFD)
	ctrlFile := os.NewFile(uintptr(ctrlFD), "handoff-ctrl")
	fc, err := net.FileConn(ctrlFile)
	_ = ctrlFile.Close()
	if err != nil {
		return nil, fmt.Errorf("handoff: adopt control socket: %w", err)
	}
	uc, ok := fc.(*net.UnixConn)
	if !ok {
		_ = fc.Close()
		return nil, errors.New("handoff: control fd is not a unix socket")
	}

	listeners, err := adoptListeners(listenersEnv)
	if err != nil {
		_ = uc.Close()
		return nil, err
	}

	_ = uc.SetReadDeadline(time.Now().Add(DefaultPrewarmTimeout))
	msgType, snap, err := readFrame(uc)
	_ = uc.SetReadDeadline(time.Time{})
	if err != nil {
		_ = uc.Close()
		listeners.Close()
		return nil, fmt.Errorf("handoff: read config snapshot: %w", err)
	}
	if msgType != MsgConfigSnapshot {
		_ = uc.Close()
		listeners.Close()
		return nil, fmt.Errorf("handoff: expected config snapshot, got %d", msgType)
	}

	return &ChildSession{
		conn:      uc,
		Snapshot:  snap,
		Listeners: listeners,
	}, nil
}

func adoptListeners(spec string) (*ListenerSet, error) {
	set := &ListenerSet{
		tcp: make(map[string]net.Listener),
		udp: make(map[string]net.PacketConn),
	}
	if strings.TrimSpace(spec) == "" {
		return set, nil
	}
	for _, entry := range strings.Split(spec, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		name, fdStr, ok := strings.Cut(entry, ":")
		if !ok || strings.TrimSpace(name) == "" {
			set.Close()
			return nil, fmt.Errorf("handoff: invalid listener entry %q", entry)
		}
		name = strings.TrimSpace(name)
		fd, err := strconv.Atoi(strings.TrimSpace(fdStr))
		if err != nil || fd < 3 {
			set.Close()
			return nil, fmt.Errorf("handoff: invalid listener fd %q for %s", fdStr, name)
		}
		syscall.CloseOnExec(fd)
		soType, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TYPE)
		if err != nil {
			set.Close()
			return nil, fmt.Errorf("handoff: inspect listener fd %d (%s): %w", fd, name, err)
		}
		f := os.NewFile(uintptr(fd), name)
		switch soType {
		case syscall.SOCK_STREAM:
			ln, err := net.FileListener(f)
			_ = f.Close()
			if err != nil {
				set.Close()
				return nil, fmt.Errorf("handoff: adopt tcp listener %s: %w", name, err)
			}
			set.tcp[name] = ln
		case syscall.SOCK_DGRAM:
			pc, err := net.FilePacketConn(f)
			_ = f.Close()
			if err != nil {
				set.Close()
				return nil, fmt.Errorf("handoff: adopt udp listener %s: %w", name, err)
			}
			set.udp[name] = pc
		default:
			_ = f.Close()
			set.Close()
			return nil, fmt.Errorf("handoff: unsupported socket type %d for %s", soType, name)
		}
	}
	return set, nil
}

// ResolveExecutablePath resolves the path of the binary to execute on reload,
// stripping Linux's " (deleted)" suffix from /proc/self/exe and verifying the
// target is a regular executable file without path traversal.
func ResolveExecutablePath(override string) (string, error) {
	raw := strings.TrimSpace(override)
	if raw == "" {
		if target, err := os.Readlink("/proc/self/exe"); err == nil {
			raw = target
		} else {
			exe, err := os.Executable()
			if err != nil {
				return "", fmt.Errorf("handoff: resolve executable: %w", err)
			}
			raw = exe
		}
	}
	raw = strings.TrimSuffix(raw, " (deleted)")
	cleaned := filepath.Clean(raw)
	if !filepath.IsAbs(cleaned) {
		return "", fmt.Errorf("handoff: executable path must be absolute: %q", cleaned)
	}
	fi, err := os.Stat(cleaned)
	if err != nil {
		return "", fmt.Errorf("handoff: stat executable %q: %w", cleaned, err)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("handoff: executable %q is not a regular file", cleaned)
	}
	if fi.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("handoff: executable %q is not executable", cleaned)
	}
	return cleaned, nil
}

// ParentConfig configures InitiateReload on the running parent process.
type ParentConfig struct {
	ExecutablePath string
	Args           []string
	Env            []string
	Listeners      []ExportedListener
	Snapshot       []byte
	PrewarmTimeout time.Duration
	CutoverTimeout time.Duration
	Logger         *slog.Logger

	// OnPrewarmReady runs once the child reports PREWARM_READY. It must stop
	// accepting on parent listeners, begin draining HTTP/2 requests asynchronously,
	// transfer Raft leadership if leader, flush analytics, and close exclusive DBs
	// + gossip before returning.
	OnPrewarmReady func() error
	// OnCutoverComplete runs after the child sends CUTOVER_COMPLETE (or timeout)
	// and should wait for in-flight HTTP drains to complete before exiting.
	OnCutoverComplete func()
}

// Coordinator serializes SIGUSR2 reloads so concurrent signals cannot race.
type Coordinator struct {
	reloading atomic.Bool
}

// InitiateReload spawns a replacement child, streams ConfigSnapshot, waits for
// PREWARM_READY, executes OnPrewarmReady to release exclusive DB locks, signals
// LOCKS_RELEASED, waits for CUTOVER_COMPLETE, and runs OnCutoverComplete.
// If the child fails to pre-warm, it clears the reloading flag and returns an
// error so the parent keeps serving with zero disruption.
func (c *Coordinator) InitiateReload(cfg ParentConfig) error {
	if !c.reloading.CompareAndSwap(false, true) {
		return errors.New("handoff: reload already in progress")
	}
	committed := false
	defer func() {
		if !committed {
			c.reloading.Store(false)
		}
	}()

	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	prewarmTimeout := cfg.PrewarmTimeout
	if prewarmTimeout <= 0 {
		prewarmTimeout = DefaultPrewarmTimeout
	}
	cutoverTimeout := cfg.CutoverTimeout
	if cutoverTimeout <= 0 {
		cutoverTimeout = DefaultCutoverTimeout
	}

	exePath, err := ResolveExecutablePath(cfg.ExecutablePath)
	if err != nil {
		return err
	}

	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return fmt.Errorf("handoff: create socketpair: %w", err)
	}
	parentFile := os.NewFile(uintptr(fds[0]), "handoff-parent")
	childFile := os.NewFile(uintptr(fds[1]), "handoff-child")
	defer func() {
		_ = parentFile.Close()
	}()

	extraFiles := make([]*os.File, 0, 1+len(cfg.Listeners))
	extraFiles = append(extraFiles, childFile)
	listenerSpec := make([]string, 0, len(cfg.Listeners))
	for i, l := range cfg.Listeners {
		if l.File == nil {
			continue
		}
		fdNum := 3 + len(extraFiles)
		extraFiles = append(extraFiles, l.File)
		listenerSpec = append(listenerSpec, fmt.Sprintf("%s:%d", l.Name, fdNum))
		_ = i
	}

	args := cfg.Args
	if args == nil && len(os.Args) > 1 {
		args = os.Args[1:]
	}
	baseEnv := cfg.Env
	if baseEnv == nil {
		baseEnv = os.Environ()
	}
	childEnv := make([]string, 0, len(baseEnv)+2)
	for _, kv := range baseEnv {
		if strings.HasPrefix(kv, EnvControlFD+"=") || strings.HasPrefix(kv, EnvListeners+"=") {
			continue
		}
		childEnv = append(childEnv, kv)
	}
	childEnv = append(childEnv,
		EnvControlFD+"=3",
		EnvListeners+"="+strings.Join(listenerSpec, ","),
	)

	cmd := exec.Command(exePath, args...)
	cmd.Env = childEnv
	cmd.ExtraFiles = extraFiles
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Start(); err != nil {
		_ = childFile.Close()
		return fmt.Errorf("handoff: start child %q: %w", exePath, err)
	}
	// Close child side of the socketpair in the parent immediately.
	_ = childFile.Close()

	fc, err := net.FileConn(parentFile)
	if err != nil {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		return fmt.Errorf("handoff: wrap parent control socket: %w", err)
	}
	uc, ok := fc.(*net.UnixConn)
	if !ok {
		_ = fc.Close()
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		return errors.New("handoff: parent control fd is not a unix socket")
	}
	defer func() { _ = uc.Close() }()

	_ = uc.SetWriteDeadline(time.Now().Add(prewarmTimeout))
	err = writeFrame(uc, MsgConfigSnapshot, cfg.Snapshot)
	_ = uc.SetWriteDeadline(time.Time{})
	if err != nil {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		return fmt.Errorf("handoff: send config snapshot: %w", err)
	}

	logger.Info("handoff: waiting for child prewarm", "child_pid", cmd.Process.Pid, "exe", exePath)
	_ = uc.SetReadDeadline(time.Now().Add(prewarmTimeout))
	msgType, payload, err := readFrame(uc)
	_ = uc.SetReadDeadline(time.Time{})
	if err != nil || msgType != MsgPrewarmReady {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		if err != nil {
			return fmt.Errorf("handoff: child failed before prewarm ready: %w", err)
		}
		return fmt.Errorf("handoff: child returned msg %d (%s) before prewarm ready", msgType, string(payload))
	}

	// Child is warmed and ready to take over traffic the instant DB locks drop.
	committed = true
	if cfg.OnPrewarmReady != nil {
		if err := cfg.OnPrewarmReady(); err != nil {
			logger.Warn("handoff: OnPrewarmReady returned error", "error", err)
		}
	}

	_ = uc.SetWriteDeadline(time.Now().Add(cutoverTimeout))
	err = writeFrame(uc, MsgLocksReleased, nil)
	_ = uc.SetWriteDeadline(time.Time{})
	if err != nil {
		logger.Warn("handoff: failed to send LOCKS_RELEASED", "error", err)
	}

	_ = uc.SetReadDeadline(time.Now().Add(cutoverTimeout))
	msgType, _, err = readFrame(uc)
	_ = uc.SetReadDeadline(time.Time{})
	if err != nil || msgType != MsgCutoverDone {
		logger.Warn("handoff: child did not send CUTOVER_COMPLETE cleanly", "msg", msgType, "error", err)
	} else {
		logger.Info("handoff: child cutover complete", "child_pid", cmd.Process.Pid)
	}

	if cfg.OnCutoverComplete != nil {
		cfg.OnCutoverComplete()
	}
	return nil
}

func writeFrame(w io.Writer, msgType byte, payload []byte) error {
	if len(payload) > maxFrameBytes {
		return fmt.Errorf("handoff: frame payload too large (%d bytes)", len(payload))
	}
	var hdr [5]byte
	hdr[0] = msgType
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) == 0 {
		return nil
	}
	_, err := w.Write(payload)
	return err
}

func readFrame(r io.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	msgType := hdr[0]
	n := binary.BigEndian.Uint32(hdr[1:5])
	if int(n) > maxFrameBytes {
		return 0, nil, fmt.Errorf("handoff: incoming frame too large (%d bytes)", n)
	}
	if n == 0 {
		return msgType, nil, nil
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return msgType, payload, nil
}

const connStateH2 http.ConnState = 100

// HTTPDrainTracker prevents Go's net/http HTTP/1.x shutdown race (where
// Server.Shutdown sets shuttingDown before an already-accepted connection
// finishes readRequest, returning EOF) by closing the listener first, waiting
// for Serve to return, draining StateNew and HTTP/1.x StateActive connections
// while shuttingDown is still false, and only then calling Server.Shutdown so
// HTTP/2 connections receive GOAWAY and idle sockets close cleanly.
type HTTPDrainTracker struct {
	mu          sync.Mutex
	states      map[net.Conn]http.ConnState
	inFlight    int
	zeroCh      chan struct{}
	waitingZero bool
}

// NewHTTPDrainTracker returns a ready-to-use HTTPDrainTracker.
func NewHTTPDrainTracker() *HTTPDrainTracker {
	return &HTTPDrainTracker{
		states: make(map[net.Conn]http.ConnState),
	}
}

func isBlockingHTTP1State(st http.ConnState) bool {
	return st == http.StateNew || st == http.StateActive
}

// Attach installs connection state tracking on srv while preserving any
// previously configured ConnState hook. Must be called before Serve.
func (t *HTTPDrainTracker) Attach(srv *http.Server) {
	if t == nil || srv == nil {
		return
	}
	prev := srv.ConnState
	srv.ConnState = func(c net.Conn, st http.ConnState) {
		t.observe(c, st)
		if prev != nil {
			prev(c, st)
		}
	}
}

func (t *HTTPDrainTracker) observe(c net.Conn, st http.ConnState) {
	// For HTTP/2 over TLS, Server.Shutdown sends GOAWAY cleanly without the
	// HTTP/1.x early-return drop, so don't block the pre-shutdown wait on h2.
	if st == http.StateActive {
		if tc, ok := c.(*tls.Conn); ok && tc.ConnectionState().NegotiatedProtocol == "h2" {
			st = connStateH2
		}
	}

	t.mu.Lock()
	old, exists := t.states[c]
	if exists && isBlockingHTTP1State(old) {
		t.inFlight--
	}
	if st == http.StateClosed || st == http.StateHijacked {
		delete(t.states, c)
	} else {
		t.states[c] = st
		if isBlockingHTTP1State(st) {
			t.inFlight++
		}
	}
	if t.inFlight == 0 && t.waitingZero && t.zeroCh != nil {
		close(t.zeroCh)
		t.zeroCh = nil
		t.waitingZero = false
	}
	t.mu.Unlock()
}

func (t *HTTPDrainTracker) waitZero(ctx context.Context) error {
	t.mu.Lock()
	if t.inFlight == 0 {
		t.mu.Unlock()
		return nil
	}
	if t.zeroCh == nil {
		t.zeroCh = make(chan struct{})
	}
	t.waitingZero = true
	ch := t.zeroCh
	t.mu.Unlock()

	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Drain stops accepting on ln, waits for serveDone (if non-nil) so every
// accepted connection is registered, disables keep-alives, waits for accepted
// HTTP/1.x connections to finish responding, and finally calls srv.Shutdown
// for HTTP/2 GOAWAY and idle connection cleanup.
func (t *HTTPDrainTracker) Drain(srv *http.Server, ln net.Listener, serveDone <-chan struct{}, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	if ln != nil {
		_ = ln.Close()
	}
	if serveDone != nil {
		select {
		case <-serveDone:
		case <-ctx.Done():
		}
	}
	if srv != nil {
		srv.SetKeepAlivesEnabled(false)
	}
	if t != nil {
		_ = t.waitZero(ctx)
	}
	if srv == nil {
		return nil
	}
	return srv.Shutdown(ctx)
}
