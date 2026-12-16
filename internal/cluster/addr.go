package cluster

import (
	"fmt"
	"net"
	"strconv"
)

const (
	DefaultRaftPort     = 4647
	DefaultInternalPort = 4648
)

// InternalAddrFromRaft derives the internal HTTP address from a Raft
// transport address by incrementing the port number by one.
func InternalAddrFromRaft(raftAddr string) string {
	host, portStr, err := net.SplitHostPort(raftAddr)
	if err != nil {
		return raftAddr
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return raftAddr
	}
	return net.JoinHostPort(host, fmt.Sprintf("%d", port+1))
}
