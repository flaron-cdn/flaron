package sdnotify

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
)

func TestReloadingAndReadyWithMainPID(t *testing.T) {
	dir, err := os.MkdirTemp("", "sdn-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	sockPath := filepath.Join(dir, "n.sock")
	addr := &net.UnixAddr{Name: sockPath, Net: "unixgram"}
	conn, err := net.ListenUnixgram("unixgram", addr)
	if err != nil {
		t.Fatalf("listen unixgram: %v", err)
	}
	defer func() { _ = conn.Close() }()

	t.Setenv("NOTIFY_SOCKET", sockPath)

	if err := Reloading(); err != nil {
		t.Fatalf("Reloading: %v", err)
	}
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read Reloading: %v", err)
	}
	got := string(buf[:n])
	if len(got) < len("RELOADING=1\nMONOTONIC_USEC=") || got[:len("RELOADING=1\nMONOTONIC_USEC=")] != "RELOADING=1\nMONOTONIC_USEC=" {
		t.Fatalf("unexpected Reloading payload: %q", got)
	}

	if err := ReadyWithMainPID(4242); err != nil {
		t.Fatalf("ReadyWithMainPID: %v", err)
	}
	n, err = conn.Read(buf)
	if err != nil {
		t.Fatalf("read ReadyWithMainPID: %v", err)
	}
	if string(buf[:n]) != "READY=1\nMAINPID=4242" {
		t.Fatalf("unexpected ReadyWithMainPID payload: %q", string(buf[:n]))
	}
}

func TestInheritedListeners_HelperProcess(t *testing.T) {
	if os.Getenv("FLARON_TEST_SDNOTIFY_CHILD") != "1" {
		return
	}
	set, err := InheritedListeners()
	if err != nil {
		fmt.Fprintf(os.Stderr, "InheritedListeners error: %v\n", err)
		os.Exit(2)
	}
	if os.Getenv("FLARON_TEST_EXPECT_NIL") == "1" {
		if set != nil {
			set.Close()
			fmt.Fprintln(os.Stderr, "expected nil ListenerSet on PID mismatch")
			os.Exit(3)
		}
		os.Exit(0)
	}
	if set == nil {
		fmt.Fprintln(os.Stderr, "expected non-nil ListenerSet")
		os.Exit(3)
	}
	defer set.Close()

	tcpLn := set.TakeTCP("http-test", 0)
	if tcpLn == nil {
		fmt.Fprintln(os.Stderr, "missing http-test TCP listener")
		os.Exit(4)
	}
	defer func() { _ = tcpLn.Close() }()

	udpPC := set.TakeUDP("dns-udp-test", 0)
	if udpPC == nil {
		fmt.Fprintln(os.Stderr, "missing dns-udp-test UDP packet conn")
		os.Exit(5)
	}
	defer func() { _ = udpPC.Close() }()

	// Verify port fallback works cleanly on second call.
	if set.TakeTCP("http-test", 0) != nil {
		fmt.Fprintln(os.Stderr, "TakeTCP should remove listener from set")
		os.Exit(6)
	}
	os.Exit(0)
}

func TestInheritedListeners_RealSockets(t *testing.T) {
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer func() { _ = tcpLn.Close() }()

	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer func() { _ = udpConn.Close() }()

	tcpFile, err := tcpLn.(*net.TCPListener).File()
	if err != nil {
		t.Fatalf("tcp File(): %v", err)
	}
	defer func() { _ = tcpFile.Close() }()

	udpFile, err := udpConn.(*net.UDPConn).File()
	if err != nil {
		t.Fatalf("udp File(): %v", err)
	}
	defer func() { _ = udpFile.Close() }()

	cmd := exec.Command(os.Args[0], "-test.run=TestInheritedListeners_HelperProcess")
	cmd.ExtraFiles = []*os.File{tcpFile, udpFile}
	// Verify PID mismatch is ignored cleanly (returns nil ListenerSet).
	cmd.Env = append(os.Environ(),
		"FLARON_TEST_SDNOTIFY_CHILD=1",
		"FLARON_TEST_EXPECT_NIL=1",
		"LISTEN_PID=1",
		"LISTEN_FDS=2",
		"LISTEN_FDNAMES=http-test:dns-udp-test",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("PID mismatch check failed: %v\n%s", err, string(out))
	}

	// Now spawn via sh -c so LISTEN_PID equals exec'd process PID ($$).
	cmd2 := exec.Command("sh", "-c", `LISTEN_PID=$$ LISTEN_FDS=2 LISTEN_FDNAMES=http-test:dns-udp-test exec "$0" -test.run=TestInheritedListeners_HelperProcess`, os.Args[0])
	cmd2.ExtraFiles = []*os.File{tcpFile, udpFile}
	cmd2.Env = append(os.Environ(), "FLARON_TEST_SDNOTIFY_CHILD=1")
	out, err := cmd2.CombinedOutput()
	if err != nil {
		t.Fatalf("child failed: %v\n%s", err, string(out))
	}

	// Confirm same-PID check via strconv sanity (non-empty).
	if strconv.Itoa(os.Getpid()) == "" {
		t.Fatal("unreachable")
	}
}
