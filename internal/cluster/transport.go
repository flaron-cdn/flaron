package cluster

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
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
	listener  net.Listener
	tlsConfig *tls.Config
	advertise net.Addr
}

func newTLSStreamLayer(bindAddr string, tlsCfg *tls.Config) (*tlsStreamLayer, error) {
	ln, err := tls.Listen("tcp", bindAddr, tlsCfg)
	if err != nil {
		return nil, fmt.Errorf("tls listen %s: %w", bindAddr, err)
	}
	return &tlsStreamLayer{
		listener:  ln,
		tlsConfig: tlsCfg,
		advertise: ln.Addr(),
	}, nil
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
	}, nil
}
