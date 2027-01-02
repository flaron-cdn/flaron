package sdnotify

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
)

const (
	firstListenFD   = 3
	maxInheritedFDs = 1024
)

// ListenerSet holds inherited systemd socket-activation TCP listeners and UDP
// packet connections indexed by FD name and local port.
type ListenerSet struct {
	tcpByName map[string]net.Listener
	udpByName map[string]net.PacketConn
	tcpByPort map[int]net.Listener
	udpByPort map[int]net.PacketConn
}

// TakeTCP returns and removes a TCP listener by exact FD name, falling back to
// local port when port > 0.
func (s *ListenerSet) TakeTCP(name string, port int) net.Listener {
	if s == nil {
		return nil
	}
	if name != "" {
		if ln, ok := s.tcpByName[name]; ok {
			delete(s.tcpByName, name)
			if p := addrPort(ln.Addr()); p > 0 {
				delete(s.tcpByPort, p)
			}
			return ln
		}
	}
	if port > 0 {
		if ln, ok := s.tcpByPort[port]; ok {
			delete(s.tcpByPort, port)
			for k, v := range s.tcpByName {
				if v == ln {
					delete(s.tcpByName, k)
					break
				}
			}
			return ln
		}
	}
	return nil
}

// TakeUDP returns and removes a UDP packet connection by exact FD name, falling
// back to local port when port > 0.
func (s *ListenerSet) TakeUDP(name string, port int) net.PacketConn {
	if s == nil {
		return nil
	}
	if name != "" {
		if pc, ok := s.udpByName[name]; ok {
			delete(s.udpByName, name)
			if p := addrPort(pc.LocalAddr()); p > 0 {
				delete(s.udpByPort, p)
			}
			return pc
		}
	}
	if port > 0 {
		if pc, ok := s.udpByPort[port]; ok {
			delete(s.udpByPort, port)
			for k, v := range s.udpByName {
				if v == pc {
					delete(s.udpByName, k)
					break
				}
			}
			return pc
		}
	}
	return nil
}

// Close closes any remaining unclaimed listeners in the set.
func (s *ListenerSet) Close() {
	if s == nil {
		return
	}
	for _, ln := range s.tcpByName {
		_ = ln.Close()
	}
	for _, pc := range s.udpByName {
		_ = pc.Close()
	}
	s.tcpByName = nil
	s.udpByName = nil
	s.tcpByPort = nil
	s.udpByPort = nil
}

// InheritedListeners adopts systemd socket-activation FDs from LISTEN_PID,
// LISTEN_FDS, and LISTEN_FDNAMES. Returns (nil, nil) when not socket-activated.
func InheritedListeners() (*ListenerSet, error) {
	pidStr := strings.TrimSpace(os.Getenv("LISTEN_PID"))
	fdsStr := strings.TrimSpace(os.Getenv("LISTEN_FDS"))
	if pidStr == "" || fdsStr == "" {
		return nil, nil
	}
	pid, err := strconv.Atoi(pidStr)
	if err != nil {
		return nil, fmt.Errorf("sdnotify: invalid LISTEN_PID %q: %w", pidStr, err)
	}
	if pid != os.Getpid() {
		return nil, nil
	}
	defer func() {
		_ = os.Unsetenv("LISTEN_PID")
		_ = os.Unsetenv("LISTEN_FDS")
		_ = os.Unsetenv("LISTEN_FDNAMES")
	}()
	nfds, err := strconv.Atoi(fdsStr)
	if err != nil || nfds < 0 || nfds > maxInheritedFDs {
		return nil, fmt.Errorf("sdnotify: invalid LISTEN_FDS %q", fdsStr)
	}
	if nfds == 0 {
		return nil, nil
	}

	var names []string
	if rawNames := os.Getenv("LISTEN_FDNAMES"); rawNames != "" {
		names = strings.Split(rawNames, ":")
	}

	set := &ListenerSet{
		tcpByName: make(map[string]net.Listener, nfds),
		udpByName: make(map[string]net.PacketConn, nfds),
		tcpByPort: make(map[int]net.Listener, nfds),
		udpByPort: make(map[int]net.PacketConn, nfds),
	}

	for i := 0; i < nfds; i++ {
		fd := firstListenFD + i
		syscall.CloseOnExec(fd)
		name := ""
		if i < len(names) {
			name = strings.TrimSpace(names[i])
		}
		if name == "" {
			name = fmt.Sprintf("fd-%d", fd)
		}

		soType, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TYPE)
		if err != nil {
			set.Close()
			return nil, fmt.Errorf("sdnotify: inspect fd %d (%s): %w", fd, name, err)
		}
		f := os.NewFile(uintptr(fd), name)
		switch soType {
		case syscall.SOCK_STREAM:
			ln, err := net.FileListener(f)
			_ = f.Close()
			if err != nil {
				set.Close()
				return nil, fmt.Errorf("sdnotify: adopt tcp fd %d (%s): %w", fd, name, err)
			}
			set.tcpByName[name] = ln
			if p := addrPort(ln.Addr()); p > 0 {
				set.tcpByPort[p] = ln
			}
		case syscall.SOCK_DGRAM:
			pc, err := net.FilePacketConn(f)
			_ = f.Close()
			if err != nil {
				set.Close()
				return nil, fmt.Errorf("sdnotify: adopt udp fd %d (%s): %w", fd, name, err)
			}
			set.udpByName[name] = pc
			if p := addrPort(pc.LocalAddr()); p > 0 {
				set.udpByPort[p] = pc
			}
		default:
			_ = f.Close()
		}
	}

	return set, nil
}

func addrPort(addr net.Addr) int {
	if addr == nil {
		return 0
	}
	switch a := addr.(type) {
	case *net.TCPAddr:
		return a.Port
	case *net.UDPAddr:
		return a.Port
	default:
		_, portStr, err := net.SplitHostPort(addr.String())
		if err != nil {
			return 0
		}
		p, _ := strconv.Atoi(portStr)
		return p
	}
}
