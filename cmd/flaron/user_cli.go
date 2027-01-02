package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// runUserCLI implements `flaron user <subcommand>` break-glass commands via the
// authenticated Admin API so running Raft nodes keep exclusive bbolt ownership.
func runUserCLI(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: flaron user reset-mfa --username <user> [--addr http://127.0.0.1:4648] [--api-key <key>] [--ca-cert <path>] [--cert <path>] [--key <path>]")
	}
	switch args[0] {
	case "reset-mfa":
		return runUserResetMFA(args[1:])
	default:
		return fmt.Errorf("unknown user subcommand %q (expected reset-mfa)", args[0])
	}
}

func runUserResetMFA(args []string) error {
	fs := flag.NewFlagSet("user reset-mfa", flag.ContinueOnError)
	username := fs.String("username", "", "username whose mfa factors and sessions will be reset")
	addr := fs.String("addr", "http://127.0.0.1:4648", "admin api base url")
	apiKey := fs.String("api-key", os.Getenv("FLARON_API_KEY"), "admin api key (or set FLARON_API_KEY)")
	caCert := fs.String("ca-cert", "", "optional ca certificate path for tls verification")
	clientCert := fs.String("cert", "", "optional client certificate path for mtls")
	clientKey := fs.String("key", "", "optional client private key path for mtls")

	if err := fs.Parse(args); err != nil {
		return err
	}
	user := strings.TrimSpace(*username)
	if user == "" {
		return fmt.Errorf("username is required")
	}
	key := strings.TrimSpace(*apiKey)
	if key == "" {
		return fmt.Errorf("api key is required via --api-key or FLARON_API_KEY")
	}

	base := strings.TrimRight(strings.TrimSpace(*addr), "/")
	endpoint := base + "/api/v1/users/" + url.PathEscape(user) + "/reset-mfa"

	client, err := buildUserCLIClient(*caCert, *clientCert, *clientKey)
	if err != nil {
		return err
	}

	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader([]byte("{}")))
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", key)
	req.Header.Set("X-Flaron-Admin", "1")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errPayload struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(body, &errPayload) == nil && errPayload.Error != "" {
			return fmt.Errorf("reset mfa failed (%d): %s", resp.StatusCode, errPayload.Error)
		}
		return fmt.Errorf("reset mfa failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	fmt.Printf("MFA reset and sessions revoked for user %s\n", user)
	return nil
}

func buildUserCLIClient(caCertPath, certPath, keyPath string) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if caCertPath != "" || certPath != "" || keyPath != "" {
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if caCertPath != "" {
			pemBytes, err := os.ReadFile(caCertPath)
			if err != nil {
				return nil, fmt.Errorf("read ca cert: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pemBytes) {
				return nil, fmt.Errorf("parse ca cert: no certificates found")
			}
			tlsCfg.RootCAs = pool
		}
		if certPath != "" || keyPath != "" {
			if certPath == "" || keyPath == "" {
				return nil, fmt.Errorf("both --cert and --key are required for mtls")
			}
			cert, err := tls.LoadX509KeyPair(certPath, keyPath)
			if err != nil {
				return nil, fmt.Errorf("load client key pair: %w", err)
			}
			tlsCfg.Certificates = []tls.Certificate{cert}
		}
		tr.TLSClientConfig = tlsCfg
	}
	return &http.Client{
		Transport: tr,
		Timeout:   15 * time.Second,
	}, nil
}
