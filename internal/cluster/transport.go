package cluster

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/hashicorp/raft"
)

// TLSConfig holds paths for mutual TLS between Raft cluster nodes.
type TLSConfig struct {
	CertFile string
	KeyFile  string
	CAFile   string
}

// tlsStreamLayer implements raft.StreamLayer over mutual TLS.
type tlsStreamLayer struct {
	listener      net.Listener
	tlsConfig     *tls.Config
	advertise     net.Addr
	peerCNChecker atomic.Pointer[func(string) bool]
}

func newTLSStreamLayer(bindAddr string, tlsCfg *tls.Config, filter *PeerFilter) (*tlsStreamLayer, error) {
	rawLn, err := net.Listen("tcp", bindAddr)
	if err != nil {
		return nil, fmt.Errorf("tls listen %s: %w", bindAddr, err)
	}
	var ln net.Listener = rawLn
	if filter != nil {
		// Wrap raw TCP listener BEFORE tls.NewListener so unauthorized remote IPs
		// are silently closed at Accept() with zero TLS handshake bytes sent.
		ln = filter.WrapListener(rawLn, "raft")
	}

	layer := &tlsStreamLayer{
		advertise: rawLn.Addr(),
	}

	serverTLS := tlsCfg.Clone()
	baseVerify := serverTLS.VerifyConnection
	serverTLS.VerifyConnection = func(cs tls.ConnectionState) error {
		if baseVerify != nil {
			if err := baseVerify(cs); err != nil {
				return err
			}
		}
		if len(cs.PeerCertificates) == 0 {
			return fmt.Errorf("raft mTLS: peer certificate required")
		}
		cn := StripFlaronCN(cs.PeerCertificates[0].Subject.CommonName)
		if !isValidClusterPeerCN(cn) {
			return fmt.Errorf("raft mTLS: invalid peer certificate CN %q", cs.PeerCertificates[0].Subject.CommonName)
		}
		if fnPtr := layer.peerCNChecker.Load(); fnPtr != nil && *fnPtr != nil {
			if !(*fnPtr)(cn) {
				return fmt.Errorf("raft mTLS: peer CN %q is not an active cluster member", cn)
			}
		}
		return nil
	}

	layer.tlsConfig = tlsCfg.Clone()
	layer.listener = tls.NewListener(ln, serverTLS)
	return layer, nil
}

// SetPeerCNChecker registers a callback checked on every incoming Raft mTLS
// handshake after CA chain validation to enforce active cluster membership.
func (t *tlsStreamLayer) SetPeerCNChecker(fn func(string) bool) {
	if t == nil {
		return
	}
	if fn == nil {
		t.peerCNChecker.Store(nil)
		return
	}
	t.peerCNChecker.Store(&fn)
}

func isValidClusterPeerCN(cn string) bool {
	if cn == "" || len(cn) > maxNodeIDLen || strings.Contains(cn, "*") {
		return false
	}
	for i := 0; i < len(cn); i++ {
		c := cn[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

// plainStreamLayer implements raft.StreamLayer over plaintext TCP with optional PeerFilter.
type plainStreamLayer struct {
	listener  net.Listener
	advertise net.Addr
}

func newPlainStreamLayer(bindAddr string, advertise net.Addr, filter *PeerFilter) (*plainStreamLayer, error) {
	rawLn, err := net.Listen("tcp", bindAddr)
	if err != nil {
		return nil, fmt.Errorf("tcp listen %s: %w", bindAddr, err)
	}
	var ln net.Listener = rawLn
	if filter != nil {
		ln = filter.WrapListener(rawLn, "raft")
	}
	adv := advertise
	if adv == nil {
		adv = rawLn.Addr()
	}
	return &plainStreamLayer{
		listener:  ln,
		advertise: adv,
	}, nil
}

func (p *plainStreamLayer) Accept() (net.Conn, error) {
	return p.listener.Accept()
}

func (p *plainStreamLayer) Close() error {
	return p.listener.Close()
}

func (p *plainStreamLayer) Addr() net.Addr {
	return p.advertise
}

func (p *plainStreamLayer) Dial(address raft.ServerAddress, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout("tcp", string(address), timeout)
}

func (t *tlsStreamLayer) Accept() (net.Conn, error) {
	return t.listener.Accept()
}

func (t *tlsStreamLayer) Close() error {
	return t.listener.Close()
}

func (t *tlsStreamLayer) Addr() net.Addr {
	return t.advertise
}

func (t *tlsStreamLayer) Dial(address raft.ServerAddress, timeout time.Duration) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", string(address), t.tlsConfig)
	if err != nil {
		return nil, fmt.Errorf("tls dial %s: %w", address, err)
	}
	return conn, nil
}

// LoadTLSConfig builds a mutual-TLS config from cert/key/CA file paths.
// TLS 1.3 only. Server requires client certs signed by the cluster CA.
func LoadTLSConfig(cfg TLSConfig) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load node cert/key: %w", err)
	}

	caPEM, err := os.ReadFile(cfg.CAFile)
	if err != nil {
		return nil, fmt.Errorf("read CA cert: %w", err)
	}

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("failed to parse CA cert from %s", cfg.CAFile)
	}

	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      caPool,
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return fmt.Errorf("cluster mTLS: peer certificate required")
			}
			cn := StripFlaronCN(cs.PeerCertificates[0].Subject.CommonName)
			if !isValidClusterPeerCN(cn) {
				return fmt.Errorf("cluster mTLS: invalid peer certificate CN %q", cs.PeerCertificates[0].Subject.CommonName)
			}
			return nil
		},
	}, nil
}
