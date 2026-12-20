package sdnotify

import (
	"net"
	"os"
)

// Ready sends READY=1 to systemd via the NOTIFY_SOCKET. No-op if the
// socket is not set (non-systemd environments). Pure Go — no CGO required.
func Ready() error {
	return send("READY=1")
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

	conn, err := net.Dial("unixgram", sock)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	_, err = conn.Write([]byte(state))
	return err
}
