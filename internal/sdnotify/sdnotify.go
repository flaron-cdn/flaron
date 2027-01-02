package sdnotify

import (
	"fmt"
	"net"
	"os"
)

// Ready sends READY=1 to systemd via the NOTIFY_SOCKET. No-op if the
// socket is not set (non-systemd environments). Pure Go — no CGO required.
func Ready() error {
	return send("READY=1")
}

// ReadyWithMainPID sends READY=1 and MAINPID=<pid> to systemd so it tracks
// the replacement process cleanly across a zero-downtime SIGUSR2 handoff.
func ReadyWithMainPID(pid int) error {
	if pid <= 0 {
		return send("READY=1")
	}
	return send(fmt.Sprintf("READY=1\nMAINPID=%d", pid))
}

// Reloading sends RELOADING=1 with MONOTONIC_USEC to systemd so it knows an
// in-place reload / handoff is in progress.
func Reloading() error {
	return send(fmt.Sprintf("RELOADING=1\nMONOTONIC_USEC=%d", monotonicUsec()))
}

// Stopping sends STOPPING=1 to systemd via the NOTIFY_SOCKET.
func Stopping() error {
	return send("STOPPING=1")
}

func send(state string) error {
	sock := os.Getenv("NOTIFY_SOCKET")
	if sock == "" {
		return nil
	}
	if sock[0] != '/' && sock[0] != '@' {
		return fmt.Errorf("sdnotify: invalid NOTIFY_SOCKET %q", sock)
	}

	conn, err := net.Dial("unixgram", sock)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	_, err = conn.Write([]byte(state))
	return err
}
