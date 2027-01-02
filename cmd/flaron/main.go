package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/crypto/bcrypt"

	"github.com/flaron-cdn/flaron/internal/acme"
	"github.com/flaron-cdn/flaron/internal/admin"
	"github.com/flaron-cdn/flaron/internal/analytics"
	"github.com/flaron-cdn/flaron/internal/audit"
	"github.com/flaron-cdn/flaron/internal/aurora"
	"github.com/flaron-cdn/flaron/internal/beam"
	"github.com/flaron-cdn/flaron/internal/cache"
	"github.com/flaron-cdn/flaron/internal/certimport"
	"github.com/flaron-cdn/flaron/internal/certstore"
	"github.com/flaron-cdn/flaron/internal/cluster"
	"github.com/flaron-cdn/flaron/internal/comet"
	"github.com/flaron-cdn/flaron/internal/config"
	pb "github.com/flaron-cdn/flaron/internal/config/pb"
	"github.com/flaron-cdn/flaron/internal/configimport"
	"github.com/flaron-cdn/flaron/internal/corona"
	"github.com/flaron-cdn/flaron/internal/cors"
	"github.com/flaron-cdn/flaron/internal/dns"
	"github.com/flaron-cdn/flaron/internal/edgeops"
	"github.com/flaron-cdn/flaron/internal/fetchproxy"
	"github.com/flaron-cdn/flaron/internal/halo"
	"github.com/flaron-cdn/flaron/internal/handoff"
	"github.com/flaron-cdn/flaron/internal/health"
	"github.com/flaron-cdn/flaron/internal/metrics"
	"github.com/flaron-cdn/flaron/internal/nebula"
	nebuladist "github.com/flaron-cdn/flaron/internal/nebula/dist"
	nebulastore "github.com/flaron-cdn/flaron/internal/nebula/store"
	"github.com/flaron-cdn/flaron/internal/originacme"
	"github.com/flaron-cdn/flaron/internal/originpki"
	"github.com/flaron-cdn/flaron/internal/pipeline"
	"github.com/flaron-cdn/flaron/internal/plasma"
	"github.com/flaron-cdn/flaron/internal/probe"
	speed "github.com/flaron-cdn/flaron/internal/probes/speed"
	"github.com/flaron-cdn/flaron/internal/proxy"
	"github.com/flaron-cdn/flaron/internal/pwstrength"
	quasarbackend "github.com/flaron-cdn/flaron/internal/quasar/backend"
	"github.com/flaron-cdn/flaron/internal/rum"
	"github.com/flaron-cdn/flaron/internal/sdnotify"
	"github.com/flaron-cdn/flaron/internal/secrets"
	"github.com/flaron-cdn/flaron/internal/shield"
	"github.com/flaron-cdn/flaron/internal/spark"
	"github.com/flaron-cdn/flaron/internal/tor"
	"github.com/flaron-cdn/flaron/internal/tunnel"
	"github.com/flaron-cdn/flaron/internal/waf"
	webrtcpkg "github.com/flaron-cdn/flaron/internal/webrtc"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/net/http2"
	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/proto"
)

var (
	Version         = "dev"
	processLogLevel = new(slog.LevelVar)
	envLogLevel     = slog.LevelInfo
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	logger := setupLogger()

	switch os.Args[1] {
	case "init":
		if err := runInit(logger); err != nil {
			logger.Error("init failed", "error", err)
			os.Exit(1)
		}
	case "join":
		if err := runJoin(logger); err != nil {
			logger.Error("join failed", "error", err)
			os.Exit(1)
		}
	case "serve":
		if err := runServe(logger); err != nil {
			logger.Error("serve failed", "error", err)
			os.Exit(1)
		}
	case "import-certs":
		if err := runImportCerts(logger); err != nil {
			logger.Error("import-certs failed", "error", err)
			os.Exit(1)
		}
	case "user":
		if err := runUserCLI(os.Args[2:]); err != nil {
			logger.Error("user command failed", "error", err)
			os.Exit(1)
		}
	case "version":
		fmt.Printf("flaron %s\n", Version)
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `Usage: flaron <command>

Commands:
  init          Bootstrap a new single-node cluster
  join          Join an existing cluster
  serve         Start serving (after init or join)
  import-certs  Import PEM certs from Caddy dir into encrypted certstore
  user          Manage admin users (e.g. reset-mfa break-glass CLI)
  version       Print version

Environment variables:
  FLARON_NODE_ID         Node identifier (required)
  FLARON_NODE_SECRET     Symmetric key for cert encryption (required)
  FLARON_SHIELD_SECRET   Optional cluster-wide key for Shield auth/PoW cookies (defaults to FLARON_NODE_SECRET)
  FLARON_PEER_ALLOWLIST_ENABLED  Enforce Raft-replicated peer IP allowlist on cluster ports 4647/4648/4649 (default: true)
  FLARON_RAFT_BIND       Raft transport bind address (default: 0.0.0.0:4647)
  FLARON_RAFT_ADVERTISE  Raft advertised address (for NAT/cloud where bind != public)
  FLARON_PEERS           Comma-separated peer addresses for join
  FLARON_DATA_DIR        Data directory (default: /var/lib/flaron)
  FLARON_LOG_LEVEL       Log level: debug, info, warn, error (default: info)
  FLARON_LOG_FORMAT      Log format: json, text (default: json)
  FLARON_NS_DOMAIN       Default NS domain for auto-populated zones
  FLARON_ADMIN_USER      Bootstrap admin username (init only)
  FLARON_ADMIN_PASS      Bootstrap admin password (init only)
  FLARON_PUBLIC_IP         Public IPv4 for edge node DNS registration
  FLARON_PUBLIC_IPV6       Public IPv6 for edge node DNS registration
  FLARON_LOCATION          Edge node location name (e.g. "sydney")
  FLARON_ADMIN_HOST        Hostname for admin UI on port 443 (host-routed)
  FLARON_PROBE_HOST        Hostname for speed probe script injection
  FLARON_IMPORT_CERTS_DIR  Import PEM certs from this dir on startup (serve)
  FLARON_CERT_IMPORT_DIR   Alias for import-certs --dir
`)
}

func setupLogger() *slog.Logger {
	envLogLevel = parseLogLevel(envOr("FLARON_LOG_LEVEL", "info"), slog.LevelInfo)
	processLogLevel.Set(envLogLevel)

	opts := &slog.HandlerOptions{Level: processLogLevel}

	var handler slog.Handler
	if envOr("FLARON_LOG_FORMAT", "json") == "text" {
		handler = slog.NewTextHandler(os.Stderr, opts)
	} else {
		handler = slog.NewJSONHandler(os.Stderr, opts)
	}

	nodeID := envOr("FLARON_NODE_ID", "unknown")
	logger := slog.New(handler).With("node_id", nodeID)
	slog.SetDefault(logger)
	return logger
}

func runInit(logger *slog.Logger) error {
	nodeID := os.Getenv("FLARON_NODE_ID")
	if nodeID == "" {
		return fmt.Errorf("FLARON_NODE_ID is required")
	}

	dataDir := envOr("FLARON_DATA_DIR", "/var/lib/flaron")
	bindAddr := envOr("FLARON_RAFT_BIND", fmt.Sprintf("0.0.0.0:%d", cluster.DefaultRaftPort))

	clusterTLS, err := resolveClusterTLS(logger)
	if err != nil {
		return err
	}

	logger.Info("bootstrapping new cluster", "node_id", nodeID, "data_dir", dataDir)

	peerFilter := newPeerFilterFromEnv(logger)

	node, err := cluster.NewNode(cluster.NodeConfig{
		NodeID:        nodeID,
		BindAddr:      bindAddr,
		AdvertiseAddr: os.Getenv("FLARON_RAFT_ADVERTISE"),
		DataDir:       dataDir,
		Bootstrap:     true,
		Logger:        logger,
		TLS:           clusterTLS,
		PeerFilter:    peerFilter,
	})
	if err != nil {
		return fmt.Errorf("create node: %w", err)
	}

	// Single-node bootstrap requires an election cycle (~1-3s) before this
	// node becomes leader. Apply calls will fail until leadership is acquired.
	deadline := time.Now().Add(10 * time.Second)
	for !node.IsLeader() {
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for Raft leadership after bootstrap")
		}
		time.Sleep(100 * time.Millisecond)
	}
	logger.Info("raft leadership acquired")

	if configFile := os.Getenv("FLARON_CONFIG"); configFile != "" {
		if err := importConfig(node, configFile, logger); err != nil {
			return fmt.Errorf("import config: %w", err)
		}
	}

	if err := bootstrapAdmin(node, logger); err != nil {
		return fmt.Errorf("bootstrap admin: %w", err)
	}

	logger.Info("cluster bootstrapped, starting services")
	return serve(node, logger, clusterTLS, nil)
}

func bootstrapAdmin(node *cluster.Node, logger *slog.Logger) error {
	username := os.Getenv("FLARON_ADMIN_USER")
	password := os.Getenv("FLARON_ADMIN_PASS")
	if username == "" || password == "" {
		return nil
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("hash admin password: %w", err)
	}

	user := &pb.User{
		Username:       username,
		PasswordHash:   hash,
		Role:           pb.UserRole_ADMIN,
		AllowedDomains: []string{"*"},
	}

	payload, err := proto.Marshal(user)
	if err != nil {
		return fmt.Errorf("marshal admin user: %w", err)
	}

	entry := &pb.RaftLogEntry{
		Type:    pb.EntryType_USER_CREATE,
		Payload: payload,
	}

	if err := node.Apply(entry, 10*time.Second); err != nil {
		return fmt.Errorf("apply admin user: %w", err)
	}

	logger.Info("bootstrapped admin user", "username", username)
	return nil
}

func importConfig(node *cluster.Node, path string, logger *slog.Logger) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read config file: %w", err)
	}

	cfg, err := configimport.Parse(data)
	if err != nil {
		return fmt.Errorf("parse config: %w", err)
	}

	errs := configimport.Validate(cfg)
	if len(errs) > 0 {
		for _, e := range errs {
			logger.Error("config validation error", "error", e)
		}
		return fmt.Errorf("config validation failed with %d errors", len(errs))
	}

	result, err := configimport.ToProto(cfg)
	if err != nil {
		return fmt.Errorf("convert config to proto: %w", err)
	}
	raftTimeout := 10 * time.Second

	for _, origin := range result.Origins {
		payload, err := proto.Marshal(origin)
		if err != nil {
			return fmt.Errorf("marshal origin %s: %w", origin.Name, err)
		}
		entry := &pb.RaftLogEntry{
			Type:    pb.EntryType_ORIGIN_UPDATE,
			Payload: payload,
		}
		if err := node.Apply(entry, raftTimeout); err != nil {
			return fmt.Errorf("apply origin %s: %w", origin.Name, err)
		}
		logger.Info("imported origin", "name", origin.Name)
	}

	for _, domain := range result.Domains {
		payload, err := proto.Marshal(domain)
		if err != nil {
			return fmt.Errorf("marshal domain %s: %w", domain.Domain, err)
		}
		entry := &pb.RaftLogEntry{
			Type:    pb.EntryType_CONFIG_UPDATE,
			Payload: payload,
		}
		if err := node.Apply(entry, raftTimeout); err != nil {
			return fmt.Errorf("apply domain %s: %w", domain.Domain, err)
		}
		logger.Info("imported domain", "domain", domain.Domain)
	}

	for _, group := range result.NameserverGroups {
		payload, err := proto.Marshal(group)
		if err != nil {
			return fmt.Errorf("marshal nameserver group %s: %w", group.Name, err)
		}
		entry := &pb.RaftLogEntry{
			Type:    pb.EntryType_NAMESERVER_GROUP_CHANGE,
			Payload: payload,
		}
		if err := node.Apply(entry, raftTimeout); err != nil {
			return fmt.Errorf("apply nameserver group %s: %w", group.Name, err)
		}
		logger.Info("imported nameserver group", "name", group.Name, "nameservers", len(group.Nameservers))
	}

	for _, zone := range result.Zones {
		payload, err := proto.Marshal(zone)
		if err != nil {
			return fmt.Errorf("marshal zone %s: %w", zone.Zone, err)
		}
		entry := &pb.RaftLogEntry{
			Type:    pb.EntryType_DNS_ZONE_CHANGE,
			Payload: payload,
		}
		if err := node.Apply(entry, raftTimeout); err != nil {
			return fmt.Errorf("apply zone %s: %w", zone.Zone, err)
		}
		logger.Info("imported zone", "zone", zone.Zone)
	}

	for _, record := range result.Records {
		payload, err := proto.Marshal(record)
		if err != nil {
			return fmt.Errorf("marshal record %s/%s: %w", record.Zone, record.Name, err)
		}
		entry := &pb.RaftLogEntry{
			Type:    pb.EntryType_DNS_RECORD_CHANGE,
			Payload: payload,
		}
		if err := node.Apply(entry, raftTimeout); err != nil {
			return fmt.Errorf("apply record %s/%s: %w", record.Zone, record.Name, err)
		}
	}

	for _, user := range result.Users {
		payload, err := proto.Marshal(user)
		if err != nil {
			return fmt.Errorf("marshal user %s: %w", user.Username, err)
		}
		entry := &pb.RaftLogEntry{
			Type:    pb.EntryType_USER_CREATE,
			Payload: payload,
		}
		if err := node.Apply(entry, raftTimeout); err != nil {
			return fmt.Errorf("apply user %s: %w", user.Username, err)
		}
		logger.Info("imported user", "username", user.Username, "role", user.Role.String())
	}

	logger.Info("config import complete",
		"origins", len(result.Origins),
		"domains", len(result.Domains),
		"nameserver_groups", len(result.NameserverGroups),
		"zones", len(result.Zones),
		"records", len(result.Records),
		"users", len(result.Users),
	)
	return nil
}

func runJoin(logger *slog.Logger) error {
	nodeID := os.Getenv("FLARON_NODE_ID")
	if nodeID == "" {
		return fmt.Errorf("FLARON_NODE_ID is required")
	}

	peers := os.Getenv("FLARON_PEERS")
	if peers == "" {
		return fmt.Errorf("FLARON_PEERS is required for join")
	}

	dataDir := envOr("FLARON_DATA_DIR", "/var/lib/flaron")
	bindAddr := envOr("FLARON_RAFT_BIND", fmt.Sprintf("0.0.0.0:%d", cluster.DefaultRaftPort))

	clusterTLS, err := resolveClusterTLS(logger)
	if err != nil {
		return err
	}

	logger.Info("joining cluster", "node_id", nodeID, "peers", peers)

	peerFilter := newPeerFilterFromEnv(logger)

	node, err := cluster.NewNode(cluster.NodeConfig{
		NodeID:        nodeID,
		BindAddr:      bindAddr,
		AdvertiseAddr: os.Getenv("FLARON_RAFT_ADVERTISE"),
		DataDir:       dataDir,
		Logger:        logger,
		TLS:           clusterTLS,
		PeerFilter:    peerFilter,
	})
	if err != nil {
		return fmt.Errorf("create node: %w", err)
	}

	joinReq := cluster.JoinRequest{
		NodeID:    nodeID,
		Address:   string(node.LocalAddr()),
		JoinToken: strings.TrimSpace(os.Getenv("FLARON_JOIN_TOKEN")),
	}

	body, err := json.Marshal(joinReq)
	if err != nil {
		return fmt.Errorf("marshal join request: %w", err)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	scheme := "http"
	if clusterTLS != nil {
		tc, err := cluster.LoadTLSConfig(*clusterTLS)
		if err != nil {
			return fmt.Errorf("load join client TLS: %w", err)
		}
		client.Transport = &http.Transport{TLSClientConfig: tc}
		scheme = "https"
	}

	var joined bool
	for _, peer := range strings.Split(peers, ",") {
		peer = strings.TrimSpace(peer)
		if peer == "" {
			continue
		}

		internalAddr := cluster.InternalAddrFromRaft(peer)
		url := fmt.Sprintf("%s://%s/internal/join", scheme, internalAddr)
		resp, err := client.Post(url, "application/json", bytes.NewReader(body))
		if err != nil {
			logger.Warn("join request failed", "peer", peer, "error", err)
			continue
		}
		_ = resp.Body.Close()

		if resp.StatusCode == http.StatusOK {
			logger.Info("joined via peer", "peer", peer)
			joined = true
			break
		}
		logger.Warn("join rejected by peer", "peer", peer, "status", resp.StatusCode)
	}

	if !joined {
		return fmt.Errorf("failed to join any peer from: %s", peers)
	}

	// Wait for the Raft snapshot to be applied so the config store
	// has metadata (cert entries, domains, etc.) before services start.
	snapshotDeadline := time.Now().Add(30 * time.Second)
	for node.Store().RaftIndex() == 0 {
		if time.Now().After(snapshotDeadline) {
			logger.Warn("timed out waiting for snapshot, proceeding with empty store")
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	node.SyncPeerFilter()
	logger.Info("joined cluster, starting services", "raft_index", node.Store().RaftIndex())
	return serve(node, logger, clusterTLS, nil)
}

func runImportCerts(logger *slog.Logger) error {
	nodeID := os.Getenv("FLARON_NODE_ID")
	if nodeID == "" {
		return fmt.Errorf("FLARON_NODE_ID is required")
	}
	secret := os.Getenv("FLARON_NODE_SECRET")
	if secret == "" {
		return fmt.Errorf("FLARON_NODE_SECRET is required")
	}

	var certsDir string
	var force bool
	for _, arg := range os.Args[2:] {
		if strings.HasPrefix(arg, "--dir=") {
			certsDir = strings.TrimPrefix(arg, "--dir=")
		}
		if arg == "--force" {
			force = true
		}
	}
	if certsDir == "" {
		certsDir = os.Getenv("FLARON_CERT_IMPORT_DIR")
	}
	if certsDir == "" {
		return fmt.Errorf("usage: flaron import-certs --dir=/etc/caddy/certs/ [--force]")
	}

	dataDir := envOr("FLARON_DATA_DIR", "/var/lib/flaron")
	bindAddr := envOr("FLARON_RAFT_BIND", fmt.Sprintf("0.0.0.0:%d", cluster.DefaultRaftPort))

	clusterTLS, err := resolveClusterTLS(logger)
	if err != nil {
		return err
	}

	peerFilter := newPeerFilterFromEnv(logger)
	node, err := cluster.NewNode(cluster.NodeConfig{
		NodeID:        nodeID,
		BindAddr:      bindAddr,
		AdvertiseAddr: os.Getenv("FLARON_RAFT_ADVERTISE"),
		DataDir:       dataDir,
		Logger:        logger,
		TLS:           clusterTLS,
		PeerFilter:    peerFilter,
	})
	if err != nil {
		return fmt.Errorf("create node: %w", err)
	}

	deadline := time.Now().Add(15 * time.Second)
	for !node.IsLeader() {
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for Raft leadership")
		}
		time.Sleep(100 * time.Millisecond)
	}

	encKey := deriveKey(secret, "certstore")
	cs, err := certstore.NewStore(dataDir+"/certs", encKey)
	if err != nil {
		return fmt.Errorf("create certstore: %w", err)
	}
	if err := cs.LoadFromDisk(); err != nil {
		return fmt.Errorf("load certs from disk: %w", err)
	}

	httpClient, err := clusterHTTPClient(clusterTLS)
	if err != nil {
		return err
	}
	certDist := acme.NewHTTPDistributor(httpClient)

	result, importErr := certimport.Import(certimport.Config{
		Dir:         certsDir,
		Store:       cs,
		Raft:        node,
		Force:       force,
		Metadata:    &certMetadataLister{store: node.Store()},
		Distributor: certDist,
		Peers:       node,
	})
	if importErr != nil {
		return fmt.Errorf("import certs: %w", importErr)
	}

	for _, e := range result.Errors {
		logger.Warn("cert import error", "error", e)
	}

	logger.Info("cert import complete",
		"imported", result.Imported,
		"skipped", result.Skipped,
		"failed", result.Failed,
		"cleaned", result.Cleaned,
		"push_errors", result.PushErrors,
	)

	return node.Shutdown()
}

func runServe(logger *slog.Logger) error {
	nodeID := os.Getenv("FLARON_NODE_ID")
	if nodeID == "" {
		return fmt.Errorf("FLARON_NODE_ID is required")
	}

	dataDir := envOr("FLARON_DATA_DIR", "/var/lib/flaron")
	bindAddr := envOr("FLARON_RAFT_BIND", fmt.Sprintf("0.0.0.0:%d", cluster.DefaultRaftPort))

	clusterTLS, err := resolveClusterTLS(logger)
	if err != nil {
		return err
	}

	logger.Info("starting from existing state", "node_id", nodeID, "data_dir", dataDir)

	live := newLiveListenerRegistry()
	hRuntime := newHandoffRuntime(live)

	if handoff.IsChild() {
		childSess, err := handoff.AdoptChild()
		if err != nil {
			return fmt.Errorf("adopt handoff child: %w", err)
		}
		hRuntime.child = childSess

		preStore := config.NewStore()
		if len(childSess.Snapshot) > 0 {
			var snap pb.Snapshot
			if err := proto.Unmarshal(childSess.Snapshot, &snap); err != nil {
				childSess.Close()
				return fmt.Errorf("unmarshal handoff config snapshot: %w", err)
			}
			preStore.Restore(&snap)
		}
		hRuntime.prewarmStore = preStore

		if err := childSess.SendPrewarmReady(); err != nil {
			childSess.Close()
			return fmt.Errorf("send prewarm ready: %w", err)
		}
		if err := childSess.WaitLocksReleased(envDuration("FLARON_HANDOFF_CUTOVER_TIMEOUT", defaultCutoverTimeout)); err != nil {
			childSess.Close()
			return fmt.Errorf("wait locks released: %w", err)
		}
		// Start authoritative DNS immediately from the pre-warmed snapshot while
		// keeping inherited HTTP/HTTPS/onion/internal TCP listener FDs open in
		// the kernel backlog until setupProxy wires the full live security pipeline
		// and live Raft-backed TLS/JA4 config.
		hRuntime.startPrewarmedDNS(logger)
	} else {
		sysListeners, sysErr := sdnotify.InheritedListeners()
		if sysErr != nil {
			logger.Warn("failed to adopt systemd socket activation listeners", "error", sysErr)
		} else {
			hRuntime.systemd = sysListeners
		}
	}

	peerFilter := newPeerFilterFromEnv(logger)

	node, err := cluster.NewNode(cluster.NodeConfig{
		NodeID:        nodeID,
		BindAddr:      bindAddr,
		AdvertiseAddr: os.Getenv("FLARON_RAFT_ADVERTISE"),
		DataDir:       dataDir,
		Logger:        logger,
		TLS:           clusterTLS,
		PeerFilter:    peerFilter,
	})
	if err != nil {
		if hRuntime.child != nil {
			hRuntime.child.Close()
		}
		return fmt.Errorf("create node: %w", err)
	}

	waitForRaftReplay(node, 15*time.Second, logger)
	node.SyncPeerFilter()

	return serve(node, logger, clusterTLS, hRuntime)
}

// waitForRaftReplay waits for a restarted Raft node to finish replaying its
// persisted BoltDB log / snapshot into the in-memory config.Store before
// startup inspects domains for extra listeners, Shield/Cache stores, or certs.
func waitForRaftReplay(node *cluster.Node, timeout time.Duration, logger *slog.Logger) {
	lastIdx := node.Raft().LastIndex()
	if lastIdx == 0 {
		return
	}

	deadline := time.Now().Add(timeout)
	for {
		if node.IsLeader() {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				remaining = time.Second
			}
			if err := node.Raft().Barrier(remaining).Error(); err == nil {
				logger.Info("raft replay complete (leader barrier)",
					"applied_index", node.Raft().AppliedIndex(),
					"last_index", lastIdx,
					"domains", len(node.Store().ListDomains()),
				)
				return
			}
		}

		applied := node.Raft().AppliedIndex()
		if applied >= lastIdx {
			logger.Info("raft replay complete",
				"applied_index", applied,
				"last_index", lastIdx,
				"domains", len(node.Store().ListDomains()),
			)
			return
		}

		if time.Now().After(deadline) {
			logger.Warn("timed out waiting for raft FSM replay, continuing with current state",
				"applied_index", applied,
				"last_index", lastIdx,
				"raft_state", node.RaftState(),
			)
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func serve(node *cluster.Node, logger *slog.Logger, clusterTLS *cluster.TLSConfig, hRuntime *handoffRuntime) error {
	if hRuntime == nil {
		hRuntime = newHandoffRuntime(newLiveListenerRegistry())
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	g, ctx := errgroup.WithContext(ctx)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	g.Go(func() error {
		select {
		case sig := <-sigCh:
			logger.Info("received signal, shutting down", "signal", sig)
			cancel()
			return nil
		case <-ctx.Done():
			return nil
		}
	})

	secret := os.Getenv("FLARON_NODE_SECRET")
	if secret == "" {
		return fmt.Errorf("FLARON_NODE_SECRET is required")
	}
	nodeID := envOr("FLARON_NODE_ID", "unknown")
	dataDir := envOr("FLARON_DATA_DIR", "/var/lib/flaron")

	secretStore, err := secrets.NewStore(deriveKey(secret, "secrets"))
	if err != nil {
		return fmt.Errorf("create secret store: %w", err)
	}
	if configSecrets := node.Store().GetDomainSecrets(); len(configSecrets) > 0 {
		if err := admin.SecretStoreSync(secretStore, configSecrets); err != nil {
			return fmt.Errorf("sync secrets from config store: %w", err)
		}
	}
	node.FSM().SetSecretChangeFunc(func(domain, key string, encryptedValue []byte) {
		if len(encryptedValue) == 0 {
			secretStore.Delete(domain, key)
			return
		}
		plaintext, err := secretStore.Decrypt(encryptedValue)
		if err != nil {
			logger.Error("failed to decrypt secret from FSM", "domain", domain, "key", key, "error", err)
			return
		}
		secretStore.Set(domain, key, string(plaintext))
	})

	snowflakeNodeID := int64(nodeIDHash(nodeID) % 1024)
	snowflakeGen, err := edgeops.NewSnowflakeGenerator(snowflakeNodeID)
	if err != nil {
		return fmt.Errorf("create snowflake generator: %w", err)
	}

	serveHTTPClient, err := clusterHTTPClient(clusterTLS)
	if err != nil {
		return err
	}
	serveCertDist := acme.NewHTTPDistributor(serveHTTPClient)
	cs, geoReader, geoWatcher, err := setupCerts(node, logger, secret, dataDir, serveCertDist)
	if err != nil {
		return err
	}
	if geoWatcher != nil {
		defer func() { _ = geoWatcher.Close() }()
	}

	metricsReg := prometheus.NewRegistry()
	metricsCollector := metrics.NewCollector(metricsReg)

	nebulaStore, err := nebulastore.New(filepath.Join(dataDir, "nebula"))
	if err != nil {
		return fmt.Errorf("create nebula store: %w", err)
	}

	quasarCtrl, quasarDispatcher, quasarDB, err := setupQuasarWithDispatcher(node, dataDir, secretStore, logger)
	if err != nil {
		return err
	}
	defer func() { _ = quasarDB.Close() }()

	p, err := setupProxy(node, logger, cs, geoReader, nodeID, dataDir, secret, secretStore, snowflakeGen, metricsCollector, nebulaStore, quasarDispatcher, serveHTTPClient, clusterTLS)
	if err != nil {
		return err
	}
	defer func() {
		p.analyticsEngine.WaitLoad()
		_ = p.analyticsDB.Close()
	}()
	if p.asnReader != nil {
		defer func() { _ = p.asnReader.Close() }()
	}

	node.FSM().SetDomainDeleteFunc(func(domain string) {
		p.sparkStore.Clear(domain)
		p.plasmaStore.DeleteNamespace(domain)
		logger.Info("domain deleted, cleaned up spark+plasma", "domain", domain)
	})

	node.SyncPeerFilter()

	syncAuroraStore(node, p.auroraStore, logger)
	reloadWAF := syncWAFConfig(node, p.wafMiddleware, logger)
	syncCometDomains := syncCometStore(node, p.cometMgr, logger)
	rebuildHC := func() {
		rebuildHealthChecker(node.Store(), p.healthChecker, p.defaultOriginTLSMode, p.ipv6EgressCapable)
	}
	rebuildHC()
	node.FSM().SetDomainConfigChangeFunc(func(domain string, _ *pb.DomainConfig) {
		rebuildHC()
		reloadWAF()
		syncCometDomains()
		logger.Debug("synced health checks, WAF, and comet bindings after domain change", "domain", domain)
	})
	node.FSM().SetOriginChangeFunc(func(name string, _ *pb.OriginServer) {
		p.proxySrv.ClearTransports()
		if p.shieldVerifier != nil {
			p.shieldVerifier.ClearTransports()
		}
		if p.healthChecker != nil {
			p.healthChecker.ClearTransports()
		}
		rebuildHC()
		logger.Debug("cleared origin transports and synced health checks after origin change", "origin", name)
	})
	syncHaloStore(node, p.haloStore, logger)
	syncShieldStore(node, p.shieldStore, p.shieldMW, p.cachePolicyStore, logger)
	syncMitigations(node, p.mitigationStore, logger)
	syncCachePolicyStore(node, p.cachePolicyStore, logger)
	syncFlareStore(node, p.coronaRuntime, p.flareStore, logger)
	syncTrustedOriginCAs(node, p.originCATrust, logger)

	// Wire Flaron Origin CA + Edge->Origin mTLS client cert manager using the
	// cluster-wide secret so every edge can decrypt Raft-replicated CA keys.
	originPKISecret := strings.TrimSpace(os.Getenv("FLARON_SHIELD_SECRET"))
	if originPKISecret == "" {
		originPKISecret = strings.TrimSpace(os.Getenv("FLARON_ADMIN_SECRET"))
	}
	if originPKISecret == "" {
		originPKISecret = secret
	}
	mtlsMgr := originpki.NewMTLSClientCertManager(nodeID, originPKISecret)
	mtlsMgr.SetLogger(logger.With("component", "origin-mtls"))
	p.originCATrust.SetMTLSClientCertProvider(mtlsMgr)
	reloadOriginPKI := func() {
		cas := node.Store().ListManagedCAs()
		mtlsMgr.Reload(cas)
		var flaronCert, flaronRetiring string
		if ca, ok := node.Store().GetManagedCA(originpki.OriginCAID); ok && ca != nil {
			flaronCert = ca.CertPem
			flaronRetiring = ca.RetiringCertPem
		}
		p.originCATrust.SetFlaronOriginCA(flaronCert, flaronRetiring)
		p.proxySrv.ClearTransports()
	}
	reloadOriginPKI()
	node.FSM().SetOriginPKIChangeFunc(reloadOriginPKI)

	// Automatically re-encrypt any legacy ManagedCA / OriginACMEEAB records
	// that were originally encrypted with this node's per-node FLARON_NODE_SECRET
	// once this node holds Raft leadership.
	if originPKISecret != secret {
		g.Go(func() error {
			migrateLegacyOriginPKI(node, secret, originPKISecret, logger.With("component", "origin-pki-migrate"))
			leaderCh := node.Raft().LeaderCh()
			for {
				select {
				case <-ctx.Done():
					return nil
				case isLeader := <-leaderCh:
					if isLeader {
						migrateLegacyOriginPKI(node, secret, originPKISecret, logger.With("component", "origin-pki-migrate"))
					}
				}
			}
		})
	}

	// Wire outbound origin tunnel hub (WSS /.edge/tunnel + internal mTLS :4648 fallback).
	tunnelHub := tunnel.NewHub(tunnel.HubConfig{
		NodeID:     nodeID,
		Store:      node.Store(),
		PeerClient: serveHTTPClient,
		ListPeers: func() []tunnel.PeerTarget {
			scheme := "http"
			if clusterTLS != nil {
				scheme = "https"
			}
			nodes := node.Store().ListEdgeNodes()
			out := make([]tunnel.PeerTarget, 0, len(nodes))
			for _, n := range nodes {
				if n == nil || n.Id == "" || n.RaftAddress == "" {
					continue
				}
				out = append(out, tunnel.PeerTarget{
					NodeID:  n.Id,
					BaseURL: scheme + "://" + cluster.InternalAddrFromRaft(n.RaftAddress),
				})
			}
			return out
		},
		Logger: logger.With("component", "tunnel"),
	})
	p.proxySrv.SetTunnelHub(tunnelHub)
	node.FSM().SetOriginTunnelChangeFunc(func(deletedTokenID string) {
		if deletedTokenID != "" {
			tunnelHub.RevokeToken(deletedTokenID)
		}
	})

	envGeoDNSHealth := envOr("ENABLE_GEODNS_HEALTH_CHECK", "true") == "true"
	geoDNSHealthEnabled := &atomic.Bool{}
	initialGeoDNSHealth := envGeoDNSHealth
	if gs := node.Store().GetGlobalSettings(); gs != nil {
		initialGeoDNSHealth = resolveTriState(gs.GeodnsHealthCheckEnabled, envGeoDNSHealth)
	}
	geoDNSHealthEnabled.Store(initialGeoDNSHealth)
	dnsSetup := setupDNS(node, logger, geoReader, p.healthChecker, p.originCATrust, geoDNSHealthEnabled, p.plasmaGossip)
	dnsSrv := dnsSetup.server

	acmeSetup, err := setupACME(node, logger, cs, nodeID, dataDir, clusterTLS)
	if err != nil {
		return err
	}
	acmeMgr := acmeSetup.manager

	auditStore, err := audit.Open(filepath.Join(dataDir, "audit.db"), audit.DefaultMaxEntries)
	if err != nil {
		return fmt.Errorf("open audit store: %w", err)
	}
	defer func() { _ = auditStore.Close() }()

	// Wire Halo AAA Raft/mTLS mutator, sovereignty-scoped DEK manager, webhooks, audit recorder,
	// and zero-loopback Shield <-> Halo integration.
	haloScheme := "http"
	if clusterTLS != nil {
		haloScheme = "https"
	}
	shieldSecretBytes := resolveShieldSecret(secret)
	haloDEKMgr, err := halo.NewDEKManager(halo.DEKManagerConfig{
		DataDir:    dataDir,
		NodeID:     nodeID,
		Store:      node.Store(),
		PeerClient: serveHTTPClient,
		PeersFn: func() []halo.DEKPeer {
			nodes := node.Store().ListEdgeNodes()
			out := make([]halo.DEKPeer, 0, len(nodes))
			for _, n := range nodes {
				if n == nil || n.Id == "" || n.RaftAddress == "" {
					continue
				}
				out = append(out, halo.DEKPeer{
					ID:           n.Id,
					InternalAddr: fmt.Sprintf("%s://%s", haloScheme, cluster.InternalAddrFromRaft(n.RaftAddress)),
				})
			}
			return out
		},
		Logger: logger.With("component", "halo-dek"),
	})
	if err != nil {
		return fmt.Errorf("create halo dek manager: %w", err)
	}
	p.haloStore.SetDEKProvider(haloDEKMgr.GetDEK)
	haloDEKMgr.OnKeyChange(func(_ string) {
		p.haloStore.ReplaceUsers(node.Store().ListHaloUserRecords(""))
		p.haloStore.ReplaceTokens(node.Store().ListHaloTokens(""))
	})
	haloDEKMgr.Reconcile(ctx)
	p.haloStore.ReplaceUsers(node.Store().ListHaloUserRecords(""))
	p.haloStore.ReplaceTokens(node.Store().ListHaloTokens(""))
	p.haloStore.ReplaceWebhooks(node.Store().ListHaloWebhooks(""))

	dekReconcileCh := make(chan struct{}, 1)
	triggerDEKReconcile := func() {
		select {
		case dekReconcileCh <- struct{}{}:
		default:
		}
	}
	node.FSM().SetHaloRealmChangeFunc(func() {
		p.haloStore.ReplaceRealms(node.Store().ListHaloRealms())
		triggerDEKReconcile()
	})
	node.FSM().SetHaloWebhookChangeFunc(func() {
		p.haloStore.ReplaceWebhooks(node.Store().ListHaloWebhooks(""))
	})
	g.Go(func() error {
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-dekReconcileCh:
				haloDEKMgr.Reconcile(ctx)
			case <-ticker.C:
				haloDEKMgr.Reconcile(ctx)
			}
		}
	})

	haloWebhooks := halo.NewWebhookDispatcher(p.haloStore, haloDEKMgr, shieldSecretBytes, logger.With("component", "halo-webhooks"))
	defer haloWebhooks.Close()

	haloLocalMut := halo.NewLocalMutator(p.haloStore, &haloClusterProposer{node: node}, node.IsLeader)
	haloLocalMut.SetDEKManager(haloDEKMgr)
	haloLocalMut.SetRawStore(node.Store())
	haloRemoteMut := halo.NewRemoteMutator(serveHTTPClient, func() (string, error) {
		leaderRaft := strings.TrimSpace(node.LeaderAddress())
		if leaderRaft == "" {
			return "", fmt.Errorf("no raft leader elected")
		}
		return fmt.Sprintf("%s://%s", haloScheme, cluster.InternalAddrFromRaft(leaderRaft)), nil
	})
	haloRemoteMut.SetDEKManager(haloDEKMgr)
	haloRemoteMut.SetLocalStore(p.haloStore)
	haloRoutingMut := halo.NewRoutingMutator(node.IsLeader, haloLocalMut, haloRemoteMut)
	if p.haloMW != nil {
		p.haloMW.SetSovereigntyChecker(func(realm *pb.HaloRealm) (bool, int) {
			allowed, eff := node.Store().IsNodeIDCompliantForHaloRealm(realm, nodeID)
			return allowed, eff.BlockedHTTPStatus()
		})
		p.haloMW.SetWebhookEmitter(haloWebhooks.Emit)
		haloRenderer := halo.NewRenderer()
		haloMetrics := halo.NewMetrics(metricsReg)
		flowOpts := []halo.FlowOption{
			halo.WithFlowRenderer(haloRenderer),
			halo.WithEmailMetricHook(func(providerType, templateName, outcome string) {
				if haloMetrics != nil && haloMetrics.EmailTotal != nil {
					haloMetrics.EmailTotal.WithLabelValues(providerType, templateName, outcome).Inc()
				}
			}),
		}
		if p.shieldMW != nil {
			flowOpts = append(flowOpts, halo.WithFormGateSpecProvider(func(domain string) halo.PageFormGate {
				spec := p.shieldMW.IssueFormGateWidgetSpec(domain)
				return halo.PageFormGate{
					Enabled:       spec.Enabled,
					SiteKey:       spec.SiteKey,
					Mode:          spec.Mode,
					HoneypotField: spec.HoneypotField,
					HoneypotToken: spec.HoneypotToken,
					LoadedAtMS:    time.Now().UnixMilli(),
				}
			}))
		}
		haloFlowH := halo.NewFlowHandler(flowOpts...)
		haloWebAuthnSvc := halo.NewWebAuthnService(haloRenderer, haloMetrics)
		haloAccountSvc := halo.NewAccountService(haloRenderer, haloMetrics)

		p.haloMW.SetMutator(haloRoutingMut)
		p.haloMW.SetTemplateRenderer(haloRenderer)
		p.haloMW.SetFlowHandler(haloFlowH.ServeRoute)
		p.haloMW.SetAccountHandler(haloAccountSvc.HandleAccount)
		p.haloMW.SetAdminPortalHandler(haloAccountSvc.HandleAdminPortal)
		p.haloMW.SetWebAuthnHandler(haloWebAuthnSvc.HandleWebAuthn)
		p.haloMW.SetTOTPHandler(haloWebAuthnSvc.HandleMFA)
		p.haloMW.SetAuditRecorder(halo.NewSanitizingAuditRecorder(func(ev halo.AuditEvent) {
			actor := ev.Username
			if actor == "" {
				actor = ev.Email
			}
			if actor == "" {
				actor = ev.UserID
			}
			action := ev.Event
			if !strings.HasPrefix(action, "halo.") {
				action = "halo." + action
			}
			resource := ev.RealmID
			if resource == "" {
				resource = ev.Domain
			}
			_ = auditStore.Record(audit.Entry{
				Timestamp: ev.Timestamp,
				Actor:     actor,
				Action:    action,
				Resource:  resource,
				Detail:    ev.Detail,
				Result:    ev.Outcome,
				SourceIP:  ev.IPAddress,
			})
		}))
		if p.shieldMW != nil {
			p.shieldMW.SetVerifiedClientChecker(p.haloMW.IsAuthenticatedRequest)
			p.haloMW.SetFormGateVerifier(func(domain, clientIP, token string) error {
				_, err := p.shieldMW.VerifyFormGateToken(domain, clientIP, token, 0)
				return err
			})
		}
	}

	var localPurgeFn func(string)
	var localPurgeAllFn func()
	if p.responseCache != nil {
		localPurgeFn = p.responseCache.Purge
		localPurgeAllFn = p.responseCache.PurgeAll
	}
	clusterFanout := buildClusterFanout(node, nodeID, serveHTTPClient, clusterTLS, logger)
	analyticsFanout := buildAnalyticsFanout(node, nodeID, p.analyticsEngine, serveHTTPClient, clusterTLS)
	originCAFanout := buildOriginCAFanout(node, nodeID, p.originCATrust, serveHTTPClient, clusterTLS)
	corsFanout := buildCORSFanout(node, nodeID, p.corsLearner, serveHTTPClient, clusterTLS)
	speedProbeFanout := newSpeedProbeFanoutAdapter(node, nodeID, serveHTTPClient, clusterTLS)
	cometFanout := buildCometFanout(node, nodeID, p.cometMgr, serveHTTPClient, clusterTLS)
	dnsRRLFanout := buildDNSRRLFanout(node, nodeID, dnsSetup.handler, serveHTTPClient, clusterTLS)
	torCtrl := newTorControllerAdapter(node.Store(), nodeID, p.torMgr, serveHTTPClient, clusterTLS)
	fanoutAdapter := &clusterAdminFanout{
		fanout:     clusterFanout,
		localPurge: localPurgeFn,
		localGet:   p.proxySrv.IsDraining,
		localSet:   p.proxySrv.SetDraining,
	}
	certMgrAdapter := &certStoreManagerAdapter{
		store:   cs,
		node:    node,
		nodeID:  nodeID,
		dist:    serveCertDist,
		logger:  logger.With("component", "cert-manager"),
		timeout: 10 * time.Second,
	}

	adminSrv, err := setupAdmin(node, logger, secret, cs, p.analyticsEngine, p.healthChecker, acmeMgr, p.wafMiddleware, p.auroraStore, secretStore, clusterTLS, metricsReg, p.proxySrv.SetDraining, localPurgeFn, adminExtraDeps{
		nodeID:                   nodeID,
		sparkStore:               p.sparkStore,
		plasmaStore:              p.plasmaStore,
		nebulaStore:              nebulaStore,
		nebulaHinter:             p.demuxDelegate,
		quasarCtrl:               quasarCtrl,
		auditStore:               auditStore,
		certManager:              certMgrAdapter,
		fanoutAdapter:            fanoutAdapter,
		analyticsFanout:          analyticsFanout,
		originCATrust:            p.originCATrust,
		originCAFanout:           originCAFanout,
		corsLearner:              p.corsLearner,
		corsFanout:               corsFanout,
		originTLSInsecure:        p.originTLSInsecure,
		cometMgr:                 p.cometMgr,
		cometFanout:              cometFanout,
		dnsHandler:               dnsSetup.handler,
		dnsSecondarySyncer:       dnsSetup.secondarySyncer,
		dnsPoolHealth:            &dnsPoolHealthAdapter{mon: dnsSetup.poolHealthMon},
		dnsRRLFanout:             dnsRRLFanout,
		speedProbeFanout:         speedProbeFanout,
		acmeLocalChallenge:       acmeSetup.localChallenge,
		acmeLocalHTTP01Challenge: acmeSetup.localHTTP01Challenge,
		torMgr:                   p.torMgr,
		torController:            torCtrl,
		originPKISecret:          originPKISecret,
		tunnelStatus:             tunnelHub,
		haloMutator:              haloLocalMut,
		haloAdminMutator:         haloRoutingMut,
		haloStore:                p.haloStore,
		haloDEKMgr:               haloDEKMgr,
		haloWebhooks:             haloWebhooks,
		haloClusterSecret:        shieldSecretBytes,
		clusterRL:                p.clusterRL,
		isDraining:               p.proxySrv.IsDraining,
		localPurge:               localPurgeFn,
		localPurgeAll:            localPurgeAllFn,
	})
	if err != nil {
		return err
	}

	migrateHandler := spark.NewMigrateHandler(p.sparkStore, nodeID, &sparkNodeValidator{node: node}).
		WithLogger(logger.With("component", "spark-migrate"))
	if pf := node.PeerFilter(); pf != nil {
		adminSrv.mux.Handle("POST /internal/spark/migrate", pf.SilentDropHTTPMiddleware(migrateHandler))
	} else {
		adminSrv.mux.Handle("POST /internal/spark/migrate", migrateHandler)
	}

	nebulaPuller, err := setupNebulaDist(g, ctx, adminSrv.mux, node, nodeID, nebulaStore, logger, clusterTLS)
	if err != nil {
		return err
	}
	if p.nebulaPuller != nil {
		p.nebulaPuller.Set(nebulaPuller)
	}

	optSvcs, err := setupOptionalServices(g, ctx, adminSrv.mux, adminSrv.auth, node, logger, geoReader, p.asnReader, adminSrv.metricsReg, nodeID, p.analyticsEngine)
	if err != nil {
		return err
	}
	speedProbeFanout.SetRunner(optSvcs.speedRunner, optSvcs.speedGate)
	if p.onionProbeWrap != nil && optSvcs.rumHandler != nil {
		h := proxy.ProbeEndpointsMiddleware(node.Store(), nodeID, optSvcs.rumGate, optSvcs.rumHandler, p.onionInnerBase)
		p.onionProbeWrap.Store(&h)
	}

	adminSrv.originACME = originacme.NewServer(node.Store(), originPKISecret, nil).Handler()
	adminSrv.finalize()
	adminSrv.mux.Handle("/internal/tunnel/", tunnelHub.InternalHandler())

	// Wrap served HTTPS domains with flat /.edge/ips, /.edge/probe.*, /.edge/tunnel, and opt-in
	// ACME HTTP-01 passthrough inside SovereigntyMiddleware and outside Shield/Halo/WAF.
	innerProxy := p.httpsServer.Handler
	edgeUtilityHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == tunnel.ConnectPath {
			tunnelHub.HandleConnect(w, r)
			return
		}
		innerProxy.ServeHTTP(w, r)
	})
	var hibpClient *pwstrength.HIBPClient
	if p.haloMW != nil {
		hibpClient = p.haloMW.HIBPClient()
	}
	if hibpClient == nil {
		hibpClient = pwstrength.NewHIBPClient()
	}
	probeWrappedProxy := proxy.ProbeEndpointsMiddleware(
		node.Store(),
		nodeID,
		optSvcs.rumGate,
		optSvcs.rumHandler,
		proxy.PasswordHygieneMiddleware(node.Store(), hibpClient, p.proxySrv.ACMEHTTP01Middleware(edgeUtilityHandler)),
	)
	wrappedProxy := proxy.EdgeIPsMiddleware(node.Store(), probeWrappedProxy)
	wrappedProxy = proxy.SovereigntyMiddleware(node.Store(), nodeID, wrappedProxy)

	initialAdminHost := strings.TrimSpace(os.Getenv("FLARON_ADMIN_HOST"))
	if gs := node.Store().GetGlobalSettings(); gs != nil && strings.TrimSpace(gs.AdminHost) != "" {
		initialAdminHost = strings.TrimSpace(gs.AdminHost)
	}
	hr := &hostRouter{
		adminHost:    initialAdminHost,
		adminHandler: adminSrv.publicHandler,
		proxyHandler: wrappedProxy,
	}
	if hRuntime.child != nil {
		hr.adminHandler = raftReadyGate(hRuntime.raftReady, adminSrv.publicHandler)
	}
	p.httpsServer.Handler = hr
	if initialAdminHost != "" {
		logger.Info("admin UI host-routed on HTTPS", "admin_host", initialAdminHost)
		ensureAdminHostCert(cs, initialAdminHost, logger)
	}

	// Wire live GlobalSettings and local EdgeNode hot-reload across all runtime components.
	signingSecret := os.Getenv("FLARON_ADMIN_SECRET")
	if signingSecret == "" {
		signingSecret = secret
	}
	reloader := &runtimeReloader{
		node:                      node,
		nodeID:                    nodeID,
		dataDir:                   dataDir,
		defaultSigningKey:         deriveKey(signingSecret, "session"),
		certStore:                 cs,
		hostRouter:                hr,
		proxySrv:                  p.proxySrv,
		wafMW:                     p.wafMiddleware,
		healthChecker:             p.healthChecker,
		shieldVerifier:            p.shieldVerifier,
		responseCache:             p.responseCache,
		cometMgr:                  p.cometMgr,
		torMgr:                    p.torMgr,
		acmeChallengeSetter:       acmeSetup.challengeSetter,
		acmeHTTP01ChallengeSetter: acmeSetup.http01ChallengeSetter,
		probeInjector:             p.probeInjector,
		analyticsEngine:           p.analyticsEngine,
		acmeMgr:                   acmeMgr,
		adminAuth:                 adminSrv.auth,
		adminSession:              adminSrv.session,
		adminMiddleware:           adminSrv.middleware,
		optional:                  optSvcs,
		geoDNSHealthEnabled:       geoDNSHealthEnabled,
		defaultOriginTLSMode:      p.defaultOriginTLSMode,
		ipv6EgressCapable:         p.ipv6EgressCapable,
		logLevelVar:               processLogLevel,
		envLogLevel:               envLogLevel,
		envOriginTLSInsecure:      p.originTLSInsecure,
		envCacheEnabled:           envOr("ENABLE_PROXY_CACHE", "true") == "true",
		envCacheMaxBytes:          envInt64("FLARON_CACHE_MAX_BYTES", cache.DefaultConfig().MaxTotalSize),
		envCacheMaxEntryBytes:     envInt64("FLARON_CACHE_MAX_ENTRY_BYTES", cache.DefaultConfig().MaxEntrySize),
		envCometEnabled:           envOr("ENABLE_COMET", "true") == "true",
		envCometMaxBytes:          envInt64AllowZero("FLARON_COMET_CACHE_MAX_BYTES", comet.DefaultMaxCacheBytes),
		envSpeedProbesEnabled:     envOr("ENABLE_SPEED_PROBES", "true") == "true",
		envWebrtcProbesEnabled:    envOr("ENABLE_WEBRTC_PROBES", "true") == "true",
		envRumCollectionEnabled:   envOr("ENABLE_RUM_COLLECTION", "true") == "true",
		envFetchProxyEnabled:      envOr("ENABLE_FETCH_PROXY", "true") == "true",
		envProbeInjectEnabled:     envOr("ENABLE_PROBE_INJECT", "true") == "true",
		envGeoDNSHealthEnabled:    envGeoDNSHealth,
		rebuildHealthChecks:       rebuildHC,
		logger:                    logger.With("component", "settings-reloader"),
	}
	reloader.Apply(node.Store().GetGlobalSettings())
	if localEdge, ok := node.Store().GetEdgeNode(nodeID); ok {
		reloader.ApplyEdgeNode(localEdge)
		if os.Getenv("FLARON_DRAIN_ON_START") == "true" {
			p.proxySrv.SetDraining(true)
		}
	}
	node.FSM().SetGlobalSettingsChangeFunc(reloader.Apply)
	node.FSM().SetEdgeNodeChangeFunc(func(n *pb.EdgeNode) {
		reloader.ApplyEdgeNode(n)
		triggerDEKReconcile()
	})

	// Wire active Edge Sovereignty residency reconciliation (scrubs restricted TLS keys,
	// Tor .onion keys, and RAM/Comet caches immediately on startup and on every policy/geo mutation).
	sovReconciler := newSovereigntyResidencyReconciler(
		node.Store(),
		nodeID,
		cs,
		p.responseCache,
		p.cometMgr,
		p.torMgr,
		logger.With("component", "sovereignty-reconciler"),
	)
	sovReconciler.Reconcile()
	node.FSM().SetSovereigntyChangeFunc(func() {
		sovReconciler.Trigger()
		triggerDEKReconcile()
	})
	if p.torMgr != nil {
		node.FSM().SetOnionServiceChangeFunc(func() {
			p.torMgr.ScrubExcludedKeys()
			p.torMgr.TriggerReconcile()
		})
	}
	g.Go(func() error {
		sovReconciler.Run(ctx)
		return nil
	})

	p.start(g, ctx, logger, hRuntime)
	if p.torMgr != nil {
		p.torMgr.Start(ctx)
		defer p.torMgr.Stop()
	}

	dnsDone := make(chan struct{})
	if hRuntime.dnsStarted && hRuntime.dnsServer != nil {
		hRuntime.dnsServer.SetHandler(dnsSetup.handler)
		if hRuntime.dnsDone != nil {
			dnsDone = hRuntime.dnsDone
		} else {
			close(dnsDone)
		}
	} else {
		dnsAddr := envOr("FLARON_DNS_ADDR", "0.0.0.0:53")
		dnsPort := portFromAddr(dnsAddr, 53)
		udpConn := hRuntime.takeUDP("dns-udp", dnsPort)
		if udpConn == nil {
			if pc, err := net.ListenPacket("udp", dnsAddr); err == nil {
				udpConn = pc
			}
		}
		tcpLn := hRuntime.takeTCP("dns-tcp", dnsPort)
		if tcpLn == nil {
			if ln, err := net.Listen("tcp", dnsAddr); err == nil {
				tcpLn = ln
			}
		}
		if udpConn != nil {
			hRuntime.live.SetUDP("dns-udp", udpConn)
		}
		if tcpLn != nil {
			hRuntime.live.SetTCP("dns-tcp", tcpLn)
		}
		g.Go(func() error {
			defer close(dnsDone)
			return dnsSrv.StartWithListeners(ctx, udpConn, tcpLn)
		})
	}
	if dnsSetup.poolHealthMon != nil {
		dnsSetup.poolHealthMon.Start(ctx)
	}
	if dnsSetup.secondarySyncer != nil {
		dnsSetup.secondarySyncer.Start(ctx)
	}
	g.Go(func() error {
		return acmeMgr.Start(ctx)
	})
	g.Go(func() error {
		acmeMgr.PullMissingCertsRetry(ctx)
		return nil
	})
	g.Go(func() error { p.healthChecker.Start(ctx); return nil })
	if p.nebulaHits != nil {
		g.Go(func() error { p.nebulaHits.Start(ctx); return nil })
	}
	g.Go(func() error {
		startClusterRLSync(ctx, node, nodeID, p.clusterRL, serveHTTPClient, clusterTLS, logger.With("component", "shield-rl-sync"))
		return nil
	})
	p.startAnalytics(g, ctx, logger)
	adminSrv.start(g, ctx, logger, hRuntime)
	if hRuntime.systemd != nil {
		hRuntime.systemd.Close()
		hRuntime.systemd = nil
	}

	// Join Plasma gossip asynchronously after listeners start so unreachable
	// peers never block HTTP/HTTPS/DNS readiness at boot.
	if p.plasmaGossip != nil && len(p.gossipPeers) > 0 {
		peers := append([]string(nil), p.gossipPeers...)
		gossip := p.plasmaGossip
		go func() {
			if _, err := gossip.Join(peers); err != nil {
				logger.Warn("plasma gossip join returned errors (continuing)", "error", err)
			}
		}()
	}

	wireSIGUSR2Handoff(ctx, node, p, hRuntime.live, func() {
		if quasarDB != nil {
			_ = quasarDB.Close()
		}
		if auditStore != nil {
			_ = auditStore.Close()
		}
	}, logger)

	g.Go(func() error {
		<-ctx.Done()
		_ = sdnotify.Stopping()
		p.proxySrv.SetDraining(true)
		if hRuntime.dnsCancel != nil {
			hRuntime.dnsCancel()
		}

		// Drain HTTP/HTTPS/DNS listeners FIRST so in-flight requests finish
		// against intact stores before shutting down background components.
		dt := drainTimeout()
		drainWait := make(chan struct{})
		go func() {
			defer close(drainWait)
			p.httpDrainWG.Wait()
			select {
			case <-dnsDone:
			case <-time.After(dt):
			}
		}()
		select {
		case <-drainWait:
		case <-time.After(dt + 2*time.Second):
			logger.Warn("listener drain exceeded timeout", "timeout", dt)
		}

		// Shut down background subsystems concurrently with bounded timeouts.
		var bgWG sync.WaitGroup
		runBG := func(name string, fn func()) {
			bgWG.Add(1)
			go func() {
				defer bgWG.Done()
				done := make(chan struct{})
				go func() {
					defer close(done)
					fn()
				}()
				select {
				case <-done:
				case <-time.After(10 * time.Second):
					logger.Warn("background subsystem shutdown timed out", "component", name)
				}
			}()
		}
		runBG("corona", func() {
			if err := p.coronaRuntime.Close(context.Background()); err != nil {
				logger.Warn("corona runtime close failed", "error", err)
			}
		})
		runBG("spark", func() { p.sparkStore.Close() })
		if p.responseCache != nil {
			runBG("cache", func() { p.responseCache.Close() })
		}
		if p.cometMgr != nil {
			runBG("comet", func() {
				if err := p.cometMgr.Close(); err != nil {
					logger.Warn("comet close failed", "error", err)
				}
			})
		}
		if dnsSetup.poolHealthMon != nil {
			runBG("dns-pool-health", dnsSetup.poolHealthMon.Stop)
		}
		if dnsSetup.secondarySyncer != nil {
			runBG("dns-secondary", dnsSetup.secondarySyncer.Stop)
		}
		if p.plasmaGossip != nil {
			runBG("plasma-gossip", func() {
				if err := p.plasmaGossip.Shutdown(); err != nil {
					logger.Warn("plasma gossip shutdown failed", "error", err)
				}
			})
		}
		bgWG.Wait()

		logger.Info("shutting down raft node")
		if node.IsLeader() {
			logger.Info("transferring leadership before shutdown")
			if future := node.Raft().LeadershipTransfer(); future.Error() != nil {
				logger.Warn("leadership transfer failed", "error", future.Error())
			}
		}
		return node.Shutdown()
	})

	var regGeo dns.GeoLookup
	if geoReader != nil {
		regGeo = geoReader
	}
	g.Go(func() error {
		return registerLocalEdgeNode(ctx, node, nodeID, regGeo, logger, clusterTLS)
	})

	logger.Info("flaron started",
		"raft_bind", node.LocalAddr(),
		"is_leader", node.IsLeader(),
		"https", p.httpsAddr,
		"http", p.httpAddr,
		"dns", envOr("FLARON_DNS_ADDR", "0.0.0.0:53"),
		"internal", adminSrv.addr,
	)

	close(hRuntime.raftReady)
	if hRuntime.child != nil {
		if err := sdnotify.ReadyWithMainPID(os.Getpid()); err != nil {
			logger.Warn("sd_notify ready with mainpid failed", "error", err)
		}
		if err := hRuntime.child.SendCutoverComplete(); err != nil {
			logger.Warn("handoff: send CUTOVER_COMPLETE failed", "error", err)
		}
		hRuntime.child.Close()
	} else if err := sdnotify.Ready(); err != nil {
		logger.Warn("sd_notify ready failed", "error", err)
	}

	return g.Wait()
}

// Backoff bounds for the edge-node self-registration retry loop. 1s baseline
// keeps the first retry snappy after a transient leader blip; 30s ceiling
// prevents idle hammering when a cluster is genuinely leaderless.
const (
	registerMinBackoff = 1 * time.Second
	registerMaxBackoff = 30 * time.Second
)

// registerLocalEdgeNode ensures this node is present in the cluster edge
// registry. It tries the direct Raft Apply fast-path first (succeeds only on
// the leader). If that returns ErrNotLeader it POSTs to the leader via the
// /internal/cluster/register endpoint, which follows 307-redirects when the
// node's view of the leader is stale. Retries forever with exponential
// backoff until the ctx is cancelled — the self-registration lifetime is
// bounded by the process lifetime.
func registerLocalEdgeNode(ctx context.Context, node *cluster.Node, nodeID string, geo dns.GeoLookup, logger *slog.Logger, clusterTLS *cluster.TLSConfig) error {
	req, ok := buildRegisterRequest(nodeID, node, geo, logger)
	if !ok {
		return nil
	}
	client, err := clusterHTTPClient(clusterTLS)
	if err != nil {
		return err
	}
	backoff := registerMinBackoff
	for attempt := 1; ; attempt++ {
		err := attemptRegister(ctx, node, client, req, logger)
		if err == nil {
			logger.Info("registered edge node",
				"id", req.NodeID, "location", req.Location,
				"continent", req.Continent, "country", req.Country,
				"public_ip", req.PublicIP, "public_ipv6", req.PublicIPv6,
			)
			return nil
		}
		logger.Warn("edge node registration pending, will retry",
			"attempt", attempt, "backoff", backoff, "error", err,
		)
		if sleepWithJitter(ctx, backoff) {
			return nil
		}
		if backoff *= 2; backoff > registerMaxBackoff {
			backoff = registerMaxBackoff
		}
	}
}

// sleepWithJitter sleeps for backoff ±10% so a simultaneous cluster restart
// doesn't have every follower retry in lockstep and hammer the newly-elected
// leader. Returns true if ctx expired during the sleep.
func sleepWithJitter(ctx context.Context, backoff time.Duration) bool {
	jittered := backoff + time.Duration(rand.Int63n(int64(backoff/5)+1)) - backoff/10
	select {
	case <-ctx.Done():
		return true
	case <-time.After(jittered):
		return false
	}
}

// buildRegisterRequest assembles a RegisterRequest from env vars and fills any
// unset Location/Continent/Country fields from existing Raft state (preserving
// admin UI edits on restart) or GeoIP lookup against FLARON_PUBLIC_IP. Applies
// the same Normalize/Validate pass the HTTP handler enforces, returning ok=false
// when FLARON_PUBLIC_IP is unset or any field fails validation.
func buildRegisterRequest(nodeID string, node *cluster.Node, geo dns.GeoLookup, logger *slog.Logger) (cluster.RegisterRequest, bool) {
	publicIP := strings.TrimSpace(envOr("FLARON_PUBLIC_IP", ""))
	if publicIP == "" {
		logger.Warn("FLARON_PUBLIC_IP not set, edge node will not appear in DNS")
		return cluster.RegisterRequest{}, false
	}
	publicIPv6 := strings.TrimSpace(envOr("FLARON_PUBLIC_IPV6", ""))
	envLoc := strings.TrimSpace(envOr("FLARON_LOCATION", ""))
	envCont := strings.ToUpper(strings.TrimSpace(envOr("FLARON_CONTINENT", "")))
	envCountry := strings.ToUpper(strings.TrimSpace(envOr("FLARON_COUNTRY", "")))

	var raftAddr string
	if node != nil {
		raftAddr = string(node.LocalAddr())
	}

	req := cluster.RegisterRequest{
		NodeID:        nodeID,
		Location:      envLoc,
		PublicIP:      publicIP,
		PublicIPv6:    publicIPv6,
		Continent:     envCont,
		Country:       envCountry,
		RaftAddress:   raftAddr,
		AutoLocation:  envLoc == "",
		AutoContinent: envCont == "",
		AutoCountry:   envCountry == "",
	}

	// Preserve existing Raft region values (e.g. edited via Admin UI) whenever
	// the corresponding env var was not explicitly configured.
	if node != nil {
		if existing, ok := node.GetEdgeNode(nodeID); ok {
			req = req.MergeExistingRegion(existing)
		}
	}

	// Auto-populate any remaining blank region fields via GeoIP lookup.
	if geo != nil && (req.Location == "" || req.Continent == "" || req.Country == "") {
		var res *dns.GeoResult
		if ip := net.ParseIP(publicIP); ip != nil {
			res = geo.Lookup(ip)
		}
		if res == nil && publicIPv6 != "" {
			if ip6 := net.ParseIP(publicIPv6); ip6 != nil {
				res = geo.Lookup(ip6)
			}
		}
		if res != nil {
			if req.Location == "" && res.CityName != "" {
				req.Location = res.CityName
			}
			cont := res.ContinentCode
			if cont == "" {
				cont = res.Continent
			}
			if req.Continent == "" && cont != "" {
				req.Continent = strings.ToUpper(cont)
			}
			if req.Country == "" && res.CountryCode != "" {
				req.Country = strings.ToUpper(res.CountryCode)
			}
		}
	}

	if code := req.NormalizeAndValidate(); code != "" {
		logger.Warn("edge node registration env vars invalid, edge node will not appear in DNS",
			"reason", code,
			"node_id", req.NodeID,
			"public_ip", req.PublicIP,
			"public_ipv6", req.PublicIPv6,
		)
		return cluster.RegisterRequest{}, false
	}
	return req, true
}

// attemptRegister makes one registration attempt. Dispatches to the local
// Raft Apply fast-path when this node is leader, otherwise POSTs to a peer
// (which 307-redirects to the real leader).
func attemptRegister(ctx context.Context, node *cluster.Node, client *http.Client, req cluster.RegisterRequest, logger *slog.Logger) error {
	if node.IsLeader() {
		return registerViaApply(node, req)
	}
	return registerViaHTTP(ctx, node, client, req, logger)
}

// registerViaApply is the leader fast-path: proposes a NODE_JOIN entry
// directly via Raft. The leader stamps its own nodeID as the cert_cn since
// there's no TLS peer cert to derive from on the in-process path.
func registerViaApply(node *cluster.Node, req cluster.RegisterRequest) error {
	existing, _ := node.GetEdgeNode(req.NodeID)
	if err := node.RegisterEdgeNode(req.MergeExistingNodeConfig(existing, req.NodeID)); err != nil {
		return fmt.Errorf("leader apply: %w", err)
	}
	return nil
}

// registerViaHTTP is the follower path: POSTs to the known leader's internal
// address, or to the first configured peer when no leader is known (the peer
// will 307-redirect to the real leader).
func registerViaHTTP(ctx context.Context, node *cluster.Node, client *http.Client, req cluster.RegisterRequest, logger *slog.Logger) error {
	var target string
	if leaderRaft := node.LeaderAddress(); leaderRaft != "" {
		target = cluster.InternalAddrFromRaft(leaderRaft)
	} else {
		peers := node.PeerAddresses()
		if len(peers) == 0 {
			logger.Warn("no leader known and no peers configured, will retry")
			return fmt.Errorf("no leader, no peers configured: %w", cluster.ErrNoLeader)
		}
		target = peers[0]
	}

	url := "https://" + target + "/internal/cluster/register"
	resp, err := cluster.SelfRegister(ctx, client, url, req)
	if err != nil {
		return fmt.Errorf("register via %s: %w", target, err)
	}
	if resp.Status != "registered" {
		return fmt.Errorf("register via %s: unexpected status %q", target, resp.Status)
	}
	return nil
}

func setupCerts(node *cluster.Node, logger *slog.Logger, secret, dataDir string, certDist certimport.CertPusher) (*certstore.Store, *dns.GeoReader, *dns.GeoWatcher, error) {
	encKey := deriveKey(secret, "certstore")
	cs, err := certstore.NewStore(dataDir+"/certs", encKey)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create certstore: %w", err)
	}
	if err := cs.LoadFromDisk(); err != nil {
		return nil, nil, nil, fmt.Errorf("load certs from disk: %w", err)
	}

	if importDir := os.Getenv("FLARON_IMPORT_CERTS_DIR"); importDir != "" {
		importResult, importErr := certimport.Import(certimport.Config{
			Dir:         importDir,
			Store:       cs,
			Raft:        node,
			Distributor: certDist,
			Peers:       node,
		})
		if importErr != nil {
			logger.Error("cert import failed", "dir", importDir, "error", importErr)
		} else {
			logger.Info("cert import complete",
				"dir", importDir,
				"imported", importResult.Imported,
				"skipped", importResult.Skipped,
				"failed", importResult.Failed,
			)
			for _, e := range importResult.Errors {
				logger.Warn("cert import error", "error", e)
			}
		}
	}

	var geoReader *dns.GeoReader
	var geoWatcher *dns.GeoWatcher
	if geoPath := os.Getenv("FLARON_GEOIP_PATH"); geoPath != "" {
		var geoErr error
		geoReader, geoErr = dns.NewGeoReader(geoPath)
		if geoErr != nil {
			logger.Warn("failed to load GeoIP database, continuing without geo", "path", geoPath, "error", geoErr)
		} else {
			logger.Info("loaded GeoIP database", "path", geoPath)
			var watchErr error
			geoWatcher, watchErr = dns.NewGeoWatcher(geoPath, geoReader, logger.With("component", "geoip-watcher"))
			if watchErr != nil {
				logger.Warn("failed to start GeoIP file watcher", "error", watchErr)
			}
		}
	}

	return cs, geoReader, geoWatcher, nil
}

type proxySetup struct {
	httpsServer          *http.Server
	httpServer           *http.Server
	proxySrv             *proxy.Server
	httpsAddr            string
	httpAddr             string
	tlsConfig            *tls.Config
	healthChecker        *proxy.HealthChecker
	analyticsEngine      *analytics.Engine
	analyticsDB          *bolt.DB
	wafMiddleware        *waf.Middleware
	auroraStore          *aurora.Store
	haloStore            *halo.Store
	haloMW               *halo.Middleware
	shieldStore          *shield.Store
	shieldMW             *shield.Shield
	shieldVerifier       *shield.OriginVerifier
	mitigationStore      *shield.MitigationStore
	clusterRL            *shield.ClusterRateCoordinator
	asnReader            *analytics.ASNReader
	responseCache        *cache.Cache
	cachePolicyStore     *cache.PolicyStore
	cometMgr             *comet.Manager
	probeInjector        *dynamicProbeInjector
	coronaRuntime        *corona.Runtime
	flareStore           *corona.FlareStore
	sparkStore           *spark.Store
	plasmaStore          *plasma.Store
	demuxDelegate        *cluster.DemuxDelegate
	plasmaGossip         *cluster.Gossip
	gossipPeers          []string
	httpDrainWG          sync.WaitGroup
	extraPorts           []int32
	httpsHandler         http.Handler
	originCATrust        *proxy.OriginCATrustStore
	corsLearner          *cors.Learner
	originTLSInsecure    bool
	defaultOriginTLSMode *atomic.Int32
	ipv6EgressCapable    *atomic.Bool
	nebulaPuller         *nebulaPullerHolder
	nebulaHits           *nebula.HitCounter
	torMgr               *tor.Manager
	onionServer          *http.Server
	onionAddr            string
	onionInnerBase       http.Handler
	onionProbeWrap       *atomic.Pointer[http.Handler]
}

// nebulaPullerHolder bridges nebula.Middleware (built during setupProxy) to
// nebuladist.Puller (built during setupNebulaDist once adminSrv.mux exists).
type nebulaPullerHolder struct {
	puller atomic.Pointer[nebuladist.Puller]
}

func (h *nebulaPullerHolder) Set(p *nebuladist.Puller) {
	h.puller.Store(p)
}

func (h *nebulaPullerHolder) PullSync(ctx context.Context, hash string) error {
	p := h.puller.Load()
	if p == nil {
		return fmt.Errorf("nebula puller not initialized")
	}
	return p.PullSync(ctx, hash)
}

func newEdgeTLSConfig(certProvider proxy.CertProvider) *tls.Config {
	return &tls.Config{
		GetCertificate: certProvider.GetCertificate,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			analytics.RecordClientHelloJA4(hello.Context(), hello)
			return nil, nil
		},
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
	}
}

func newEdgeHTTPServer(handler http.Handler, tlsCfg *tls.Config) (*http.Server, error) {
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		// WriteTimeout 0 so long-lived SSE, Matrix /sync long-polls, and large
		// streaming downloads are not killed at 30s; per-request deadlines are
		// managed by sseWriter and origin transport timeouts.
		WriteTimeout: 0,
		IdleTimeout:  120 * time.Second,
		TLSConfig:    tlsCfg,
		ConnContext:  analytics.WithJA4ConnContext,
	}
	if err := http2.ConfigureServer(srv, &http2.Server{}); err != nil {
		return nil, fmt.Errorf("configure http2: %w", err)
	}
	return srv, nil
}

func (p *proxySetup) start(g *errgroup.Group, ctx context.Context, logger *slog.Logger, hRuntime *handoffRuntime) {
	if hRuntime == nil {
		hRuntime = newHandoffRuntime(newLiveListenerRegistry())
	}
	// Claim inherited listeners synchronously before returning so a subsequent
	// hRuntime.child.Close() cannot close unclaimed sockets before g.Go runs.
	httpsLn := hRuntime.takeTCP("https", portFromAddr(p.httpsAddr, 443))
	p.httpDrainWG.Add(1)
	g.Go(func() error {
		logger.Info("HTTPS proxy starting", "addr", p.httpsAddr)
		rawLn := httpsLn
		if rawLn == nil {
			var err error
			rawLn, err = net.Listen("tcp", p.httpsAddr)
			if err != nil {
				p.httpDrainWG.Done()
				return fmt.Errorf("listen https: %w", err)
			}
		}
		hRuntime.live.SetTCP("https", rawLn)
		hRuntime.live.TrackHTTPServer("https", p.httpsServer)
		ln := tls.NewListener(rawLn, p.tlsConfig)
		go func() {
			defer p.httpDrainWG.Done()
			<-ctx.Done()
			hRuntime.live.ShutdownServer("https", drainTimeout(), logger)
		}()
		err := p.httpsServer.Serve(ln)
		hRuntime.live.MarkServeDone("https")
		if err != http.ErrServerClosed && (!errors.Is(err, net.ErrClosed) || !hRuntime.live.IsDraining("https")) {
			return fmt.Errorf("https server: %w", err)
		}
		return nil
	})

	for _, port := range p.extraPorts {
		port := port
		extraAddr := fmt.Sprintf("0.0.0.0:%d", port)
		extraHandler := proxy.WithListenerPort(port, p.httpsHandler)
		extraServer, err := newEdgeHTTPServer(extraHandler, p.tlsConfig)
		if err != nil {
			logger.Error("failed to configure extra TLS listener", "port", port, "error", err)
			continue
		}
		extraName := fmt.Sprintf("extra-%d", port)
		extraLn := hRuntime.takeTCP(extraName, int(port))
		p.httpDrainWG.Add(1)
		g.Go(func() error {
			name := extraName
			logger.Info("extra TLS listener starting", "addr", extraAddr, "port", port)
			rawLn := extraLn
			if rawLn == nil {
				var lerr error
				rawLn, lerr = net.Listen("tcp", extraAddr)
				if lerr != nil {
					p.httpDrainWG.Done()
					return fmt.Errorf("listen extra port %d: %w", port, lerr)
				}
			}
			hRuntime.live.SetTCP(name, rawLn)
			hRuntime.live.TrackHTTPServer(name, extraServer)
			ln := tls.NewListener(rawLn, p.tlsConfig)
			go func() {
				defer p.httpDrainWG.Done()
				<-ctx.Done()
				hRuntime.live.ShutdownServer(name, drainTimeout(), logger)
			}()
			err := extraServer.Serve(ln)
			hRuntime.live.MarkServeDone(name)
			if err != http.ErrServerClosed && (!errors.Is(err, net.ErrClosed) || !hRuntime.live.IsDraining(name)) {
				return fmt.Errorf("extra port %d server: %w", port, err)
			}
			return nil
		})
	}

	httpLn := hRuntime.takeTCP("http", portFromAddr(p.httpAddr, 80))
	p.httpDrainWG.Add(1)
	g.Go(func() error {
		logger.Info("HTTP redirect starting", "addr", p.httpAddr)
		ln := httpLn
		if ln == nil {
			var err error
			ln, err = net.Listen("tcp", p.httpAddr)
			if err != nil {
				p.httpDrainWG.Done()
				return fmt.Errorf("listen http: %w", err)
			}
		}
		hRuntime.live.SetTCP("http", ln)
		hRuntime.live.TrackHTTPServer("http", p.httpServer)
		go func() {
			defer p.httpDrainWG.Done()
			<-ctx.Done()
			hRuntime.live.ShutdownServer("http", drainTimeout(), logger)
		}()
		err := p.httpServer.Serve(ln)
		hRuntime.live.MarkServeDone("http")
		if err != http.ErrServerClosed && (!errors.Is(err, net.ErrClosed) || !hRuntime.live.IsDraining("http")) {
			return fmt.Errorf("http server: %w", err)
		}
		return nil
	})

	if p.onionServer != nil && p.torMgr != nil {
		listenAddr := p.onionAddr
		if listenAddr == "" {
			listenAddr = "127.0.0.1:8053"
		}
		onionLn := hRuntime.takeTCP("onion", portFromAddr(listenAddr, 8053))
		p.httpDrainWG.Add(1)
		g.Go(func() error {
			ln := onionLn
			if ln == nil {
				var err error
				ln, err = net.Listen("tcp", listenAddr)
				if err != nil {
					// Graceful fallback to an ephemeral loopback port so multi-node local tests
					// never collide on the default :8053 listener.
					ln, err = net.Listen("tcp", "127.0.0.1:0")
					if err != nil {
						p.httpDrainWG.Done()
						logger.Warn("tor onion loopback listener unavailable", "error", err)
						return nil
					}
				}
			}
			hRuntime.live.SetTCP("onion", ln)
			hRuntime.live.TrackHTTPServer("onion", p.onionServer)
			actualAddr := ln.Addr().String()
			p.torMgr.SetOnionListenAddr(actualAddr)
			p.torMgr.TriggerReconcile()
			logger.Info("tor onion loopback HTTP listener starting", "addr", actualAddr)
			go func() {
				defer p.httpDrainWG.Done()
				<-ctx.Done()
				hRuntime.live.ShutdownServer("onion", drainTimeout(), logger)
			}()
			err := p.onionServer.Serve(ln)
			hRuntime.live.MarkServeDone("onion")
			if err != http.ErrServerClosed && (!errors.Is(err, net.ErrClosed) || !hRuntime.live.IsDraining("onion")) {
				return fmt.Errorf("tor onion server: %w", err)
			}
			return nil
		})
	}
}

func (p *proxySetup) startAnalytics(g *errgroup.Group, ctx context.Context, logger *slog.Logger) {
	g.Go(func() error {
		return p.analyticsEngine.Start(ctx, time.Minute)
	})
	g.Go(func() error {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				if err := p.analyticsEngine.FlushToDB(p.analyticsDB); err != nil {
					logger.Error("failed to flush analytics on shutdown", "error", err)
				}
				return nil
			case <-ticker.C:
				if err := p.analyticsEngine.FlushToDB(p.analyticsDB); err != nil {
					logger.Error("failed to flush analytics", "error", err)
				}
			}
		}
	})
}

func setupProxy(node *cluster.Node, logger *slog.Logger, cs *certstore.Store, geoReader *dns.GeoReader, nodeID, dataDir, secret string, secretStore *secrets.Store, snowflakeGen *edgeops.SnowflakeGenerator, metricsCollector *metrics.Collector, nebulaStore *nebulastore.Store, quasarDispatcher *quasarbackend.Dispatcher, peerHTTPClient *http.Client, clusterTLS *cluster.TLSConfig) (*proxySetup, error) {
	globalSettings := node.Store().GetGlobalSettings()
	localEdge, _ := node.Store().GetEdgeNode(nodeID)

	originTLSInsecure := envOr("FLARON_ORIGIN_TLS_INSECURE", "false") == "true"
	if originTLSInsecure {
		logger.Warn("FLARON_ORIGIN_TLS_INSECURE=true: origin TLS verification falls back to permissive warning mode when cluster default is unset — configure default_origin_tls_verify_mode in Settings or per-origin TLS policies")
	}
	defaultOriginTLSMode := &atomic.Int32{}
	initialTLSMode := effectiveDefaultOriginTLSMode(globalSettings, originTLSInsecure)
	defaultOriginTLSMode.Store(int32(initialTLSMode))

	ipv6EgressCapable := &atomic.Bool{}
	ipv6EgressCapable.Store(localEdge == nil || localEdge.Ipv6EgressCapable != pb.TriState_TRI_STATE_DISABLED)

	originCATrust := proxy.NewOriginCATrustStore(nodeID)
	domainStore := &proxyDomainStore{
		store:                   node.Store(),
		originTLSInsecureVerify: originTLSInsecure,
		ipv6EgressCapable:       ipv6EgressCapable,
	}
	certProvider := &proxyCertProvider{
		store:       cs,
		cfgStore:    node.Store(),
		localNodeID: nodeID,
	}

	initialAdminHost := strings.TrimSpace(os.Getenv("FLARON_ADMIN_HOST"))
	if globalSettings != nil && strings.TrimSpace(globalSettings.AdminHost) != "" {
		initialAdminHost = strings.TrimSpace(globalSettings.AdminHost)
	}

	var proxyGeo proxy.GeoResolver
	if geoReader != nil {
		proxyGeo = &proxyGeoAdapter{geo: geoReader}
	}
	proxySrv, err := proxy.New(proxy.Config{
		Store:                       domainStore,
		Geo:                         proxyGeo,
		Certs:                       certProvider,
		OriginResolver:              domainStore,
		OriginCATrust:               originCATrust,
		Sovereignty:                 node.Store(),
		EdgeACMEChallenges:          node.Store(),
		AdminHost:                   initialAdminHost,
		NodeID:                      nodeID,
		Logger:                      logger.With("component", "proxy"),
		OriginTLSInsecureSkipVerify: originTLSInsecure,
		DefaultOriginTLSVerifyMode:  initialTLSMode,
	})
	if err != nil {
		return nil, fmt.Errorf("create proxy: %w", err)
	}
	if os.Getenv("FLARON_DRAIN_ON_START") == "true" || (localEdge != nil && localEdge.Draining) {
		proxySrv.SetDraining(true)
		logger.Info("node starting in draining mode (health.edge.internal will return 503)")
	}

	// Always initialize WAF middleware so Raft WAFConfig can toggle global_enabled
	// live without a process restart (ENABLE_WAF acts as fallback only when Raft
	// WAFConfig has never been saved).
	wafBodyLimit := envInt64("FLARON_WAF_MAX_BODY_BYTES", waf.DefaultRequestBodyLimit)
	wafMW, err := waf.NewMiddleware(waf.Config{
		DomainConfig:     &storeWAFConfig{store: node.Store()},
		AuditLogger:      &slogAuditLogger{logger: logger.With("component", "waf-audit")},
		Logger:           logger.With("component", "waf"),
		CRSPath:          os.Getenv("FLARON_CRS_PATH"),
		RequestBodyLimit: wafBodyLimit,
	})
	if err != nil {
		return nil, fmt.Errorf("create waf middleware: %w", err)
	}
	logger.Info("waf initialized", "default_max_body_bytes", wafBodyLimit)

	// Always initialize edge cache so GlobalSettings.ProxyCacheEnabled and per-node
	// EdgeNode cache controls can toggle and resize live without a process restart.
	cachePolicyStore := cache.NewPolicyStore()
	cacheCfg := cache.DefaultConfig()
	if v := envInt64("FLARON_CACHE_MAX_BYTES", 0); v > 0 {
		cacheCfg.MaxTotalSize = v
	}
	if v := envInt64("FLARON_CACHE_MAX_ENTRY_BYTES", 0); v > 0 {
		cacheCfg.MaxEntrySize = v
	}
	if localEdge != nil {
		if localEdge.CacheMaxBytes > 0 {
			cacheCfg.MaxTotalSize = localEdge.CacheMaxBytes
		}
		if localEdge.CacheMaxEntryBytes > 0 {
			cacheCfg.MaxEntrySize = localEdge.CacheMaxEntryBytes
		}
	}
	responseCache := cache.New(cacheCfg)
	cacheEnabled := envOr("ENABLE_PROXY_CACHE", "true") == "true"
	if globalSettings != nil {
		cacheEnabled = resolveTriState(globalSettings.ProxyCacheEnabled, cacheEnabled)
	}
	if localEdge != nil {
		cacheEnabled = resolveTriState(localEdge.CacheEnabled, cacheEnabled)
	}
	responseCache.SetGlobalEnabled(cacheEnabled)
	responseCache.SetPolicyStore(cachePolicyStore)
	responseCache.SetAuthChecker(func(r *http.Request) bool {
		return shield.IsAuthenticated(r.Context())
	})
	cacheChecker := &storeCacheChecker{store: node.Store()}
	logger.Info("proxy cache initialized",
		"enabled", cacheEnabled,
		"max_total_bytes", cacheCfg.MaxTotalSize,
		"max_entry_bytes", cacheCfg.MaxEntrySize,
	)

	// Initialize Comet pull-through disk-backed media cache.
	cometEnabled := envOr("ENABLE_COMET", "true") == "true"
	if localEdge != nil {
		cometEnabled = resolveTriState(localEdge.CometEnabled, cometEnabled)
	}
	cometMaxBytes := envInt64AllowZero("FLARON_COMET_CACHE_MAX_BYTES", comet.DefaultMaxCacheBytes)
	if globalSettings != nil && globalSettings.DefaultCometCacheMaxBytes > 0 {
		cometMaxBytes = globalSettings.DefaultCometCacheMaxBytes
	}
	var cometMaxFiles int64
	if localEdge != nil {
		if localEdge.CometCacheMaxBytes > 0 {
			cometMaxBytes = localEdge.CometCacheMaxBytes
		}
		if localEdge.CometCacheMaxFiles > 0 {
			cometMaxFiles = localEdge.CometCacheMaxFiles
		}
	}
	cometScheme := "http"
	if clusterTLS != nil {
		cometScheme = "https"
	}
	var cometQuasar comet.QuasarResolver
	if quasarDispatcher != nil {
		cometQuasar = quasarDispatcher
	}
	cometMgr, err := comet.NewManager(comet.Config{
		DataDir:        filepath.Join(dataDir, "comet"),
		NodeID:         nodeID,
		MaxBytes:       cometMaxBytes,
		MaxFiles:       cometMaxFiles,
		Disabled:       !cometEnabled,
		OriginResolver: domainStore,
		OriginCATrust:  originCATrust,
		QuasarResolver: cometQuasar,
		PeerResolver:   &cometPeerResolver{store: node.Store(), scheme: cometScheme},
		PeerHTTPClient: peerHTTPClient,
		Sovereignty:    node.Store(),
		Logger:         logger.With("component", "comet"),
	})
	if err != nil {
		return nil, fmt.Errorf("create comet media cache: %w", err)
	}
	responseCache.SetSkipFunc(cometMgr.MatchesRequest)
	logger.Info("comet media cache initialized",
		"enabled", cometEnabled,
		"max_bytes", cometMaxBytes,
		"max_files", cometMaxFiles,
	)

	asnReader := openASNReader(logger)
	shieldStore := shield.NewStore()
	mitigationStore := shield.NewMitigationStore()
	clusterRL := shield.NewClusterRateCoordinator(shield.ClusterRLConfig{
		NodeID: nodeID,
	})
	shieldThemes := shield.MustNewThemeManager()
	shieldVerifier := shield.NewOriginVerifier(shield.OriginVerifierConfig{
		Resolver: &shieldOriginResolver{
			store:                   node.Store(),
			originTLSInsecureVerify: originTLSInsecure,
			ipv6EgressCapable:       ipv6EgressCapable,
		},
		TLSConfigBuilder: func(target shield.OriginTarget, originHost, sni string) *tls.Config {
			mode := target.TLSVerifyMode
			if mode == pb.OriginTLSVerifyMode_ORIGIN_TLS_VERIFY_UNSPECIFIED {
				mode = pb.OriginTLSVerifyMode(defaultOriginTLSMode.Load())
			}
			return originCATrust.TLSConfigForOrigin(proxy.OriginTLSOptions{
				OriginHost:    originHost,
				ServerName:    sni,
				VerifyMode:    mode,
				CATrustPolicy: target.CATrustPolicy,
				TrustedCAIDs:  target.TrustedCAIDs,
			})
		},
	})
	originCATrust.AddOnChange(shieldVerifier.ClearTransports)
	shieldSecret := resolveShieldSecret(secret)
	shieldMW := shield.New(shield.Config{
		Store:               shieldStore,
		Verifier:            shieldVerifier,
		Themes:              shieldThemes,
		ClusterSecret:       shieldSecret,
		ClusterLimiter:      clusterRL,
		Mitigations:         mitigationStore,
		RequestMetaProvider: buildShieldRequestMetaProvider(geoReader, asnReader),
		Logger:              logger.With("component", "shield"),
		OnDecision:          shieldMetricsObserver(metricsCollector),
	})
	if os.Getenv("FLARON_SHIELD_SECRET") != "" {
		logger.Info("shield initialized with dedicated FLARON_SHIELD_SECRET")
	}

	probeEnabled := envOr("ENABLE_PROBE_INJECT", "true") == "true"
	probeHost := strings.TrimSpace(os.Getenv("FLARON_PROBE_HOST"))
	if globalSettings != nil {
		probeEnabled = resolveTriState(globalSettings.ProbeInjectEnabled, probeEnabled)
		if strings.TrimSpace(globalSettings.ProbeHost) != "" {
			probeHost = strings.TrimSpace(globalSettings.ProbeHost)
		}
	}
	probeInjector := newDynamicProbeInjector(&storeProbeConfig{store: node.Store()}, probeEnabled, probeHost)
	logger.Info("probe injection initialized", "enabled", probeEnabled, "probe_host", probeHost)

	healthChecker := proxy.NewHealthChecker(proxy.HealthCheckConfig{})
	healthChecker.SetOriginCATrust(originCATrust)
	originCATrust.AddOnChange(healthChecker.ClearTransports)

	analyticsEngine := analytics.New(analytics.Config{
		NodeID:    nodeID,
		HLLSecret: shieldSecret,
		Logger:    logger.With("component", "analytics"),
	})
	analyticsDBPath := filepath.Join(dataDir, "analytics.db")
	analyticsDB, err := bolt.Open(analyticsDBPath, 0600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("open analytics db: %w", err)
	}
	analyticsEngine.StartLoadFromDB(analyticsDB, func(err error) {
		logger.Warn("failed to load analytics from disk", "error", err)
	})

	auroraStore := aurora.NewStore()
	var auroraGeo aurora.GeoResolver
	if geoReader != nil {
		auroraGeo = &auroraGeoAdapter{geo: geoReader}
	}
	auroraMW := aurora.NewMiddleware(auroraStore, &auroraDomainResolver{store: node.Store()}, auroraGeo)

	haloStore := halo.NewStore()
	haloMW := halo.NewMiddleware(haloStore)

	// Spark (local per-node KV)
	sparkPath := filepath.Join(dataDir, "spark.db")
	sparkStore, err := spark.Open(sparkPath)
	if err != nil {
		return nil, fmt.Errorf("open spark store: %w", err)
	}

	// Plasma (cross-edge CRDT KV)
	plasmaStore := plasma.NewStore(plasma.StoreConfig{
		NodeID: nodeID,
	})
	// Wire the gossip delegate as the store's broadcaster so local mutations
	// are enqueued for cross-edge replication. The delegate is also the
	// memberlist callback target for incoming deltas.
	plasmaDelegate := plasma.NewDelegate(plasmaStore, nodeID, logger.With("component", "plasma"))
	plasmaStore.SetBroadcaster(plasmaDelegate)
	demuxDelegate := cluster.NewDemuxDelegate(plasmaDelegate, nil, logger.With("component", "gossip-demux"))

	// Start the memberlist-backed gossip transport so deltas actually reach
	// other edges. The bind address defaults to 0.0.0.0:4649 but can be
	// overridden via FLARON_GOSSIP_BIND. FLARON_GOSSIP_ADVERTISE lets
	// NAT'd nodes report a reachable external address.
	gossipBind := envOr("FLARON_GOSSIP_BIND", fmt.Sprintf("0.0.0.0:%d", cluster.DefaultGossipPort))
	gossipAdvertise := os.Getenv("FLARON_GOSSIP_ADVERTISE")
	gossipSecret := resolveGossipSecret(secret)
	if len(gossipSecret) == 0 {
		return nil, fmt.Errorf("plasma gossip requires FLARON_GOSSIP_SECRET, FLARON_ADMIN_SECRET, or FLARON_NODE_SECRET")
	}
	plasmaGossip, err := cluster.NewGossip(cluster.GossipConfig{
		NodeID:        nodeID,
		BindAddr:      gossipBind,
		AdvertiseAddr: gossipAdvertise,
		Delegate:      demuxDelegate,
		SharedSecret:  gossipSecret,
		Logger:        logger.With("component", "plasma-gossip"),
		PeerFilter:    node.PeerFilter(),
	})
	if err != nil {
		return nil, fmt.Errorf("start plasma gossip: %w", err)
	}
	// Join known peers asynchronously after HTTP/HTTPS/DNS listeners start so
	// unreachable peers never block cold-start readiness.
	peers := cluster.PeersFromEdgeNodes(node.Store().ListEdgeNodes(), nodeID, gossipPortFrom(gossipBind))

	// Corona (Wasm edge function runtime)
	coronaCacheDir := filepath.Join(dataDir, "corona-cache")
	if err := os.MkdirAll(coronaCacheDir, 0o700); err != nil {
		return nil, fmt.Errorf("create corona cache dir: %w", err)
	}
	coronaRT, err := corona.NewRuntime(corona.RuntimeConfig{
		CacheDir: coronaCacheDir,
		Logger:   logger.With("component", "corona"),
	})
	if err != nil {
		return nil, fmt.Errorf("create corona runtime: %w", err)
	}

	beamClient := beam.NewClient(beam.Config{})
	edgeReg := &coronaEdgeRegistry{store: node.Store()}
	coronaRT.SetHostAPIConfig(corona.HostAPIConfig{
		BeamClient:           beamClient,
		BeamAllowedHosts:     func() []string { return effectiveFetchAllowedHosts(node.Store().GetGlobalSettings()) },
		BeamMaxResponseBytes: func() int64 { return effectiveFetchMaxResponseBytes(node.Store().GetGlobalSettings()) },
		Secrets:              secretStore,
		Snowflake:            snowflakeGen,
		SparkStore:           sparkStore,
		PlasmaStore:          plasmaStore,
		EdgeRegistry:         edgeReg,
		NodeID:               nodeID,
		PullTLSConfig:        nil, // uses system roots; cluster certs are publicly trusted
		Logger:               logger.With("component", "corona-host"),
	})

	flareStore := corona.NewFlareStore()
	coronaMW := corona.NewMiddleware(coronaRT, flareStore, nodeID, logger.With("component", "corona"))

	wsConnMgr := corona.NewWSConnManager(corona.WSConnManagerConfig{
		Logger: logger.With("component", "corona-ws"),
	})

	// Build the WS-specific handler chain. All ingress security controls
	// (header scrubbing, trace ID, analytics, geo/ASN, WAF, Halo, Shield
	// ingress/mitigations/rate-limits, and Aurora) execute BEFORE routing to
	// WS Flares or origin so Upgrade: websocket can never bypass edge security.
	// Every stage in this chain preserves http.Hijacker via Unwrap() or direct
	// ResponseWriter passthrough.
	wsRouter := corona.NewWSRouter(corona.WSRouterConfig{
		Runtime:  coronaRT,
		Store:    flareStore,
		ConnMgr:  wsConnMgr,
		Fallback: proxySrv.WebSocketOriginHandler(),
		Logger:   logger.With("component", "corona-ws"),
	})
	var wsChain http.Handler = wsRouter
	wsChain = auroraMW.Wrap(wsChain)
	if shieldMW != nil {
		wsChain = shieldMW.IngressMiddleware(wsChain)
	}
	if haloMW != nil {
		wsChain = haloMW.Wrap(wsChain)
	}
	if wafMW != nil {
		wsChain = wafMW.Wrap(wsChain)
	}
	wsChain = injectClientGeoMiddleware(geoReader, asnReader, wsChain)
	if analyticsEngine != nil {
		wsChain = analytics.MiddlewareWithOptions(analyticsEngine, analytics.MiddlewareOptions{ASNReader: asnReader}, wsChain)
	}
	wsChain = proxy.TraceID(wsChain)
	wsChain = proxy.ScrubIngressHeaders(wsChain)

	var nebulaPuller *nebulaPullerHolder
	var nebulaHits *nebula.HitCounter
	var nebulaMW *nebula.Middleware
	if nebulaStore != nil {
		nebulaPuller = &nebulaPullerHolder{}
		nebulaHits = nebula.NewHitCounter(plasmaStore, logger.With("component", "nebula-hits"))
		nebulaMW = nebula.NewMiddleware(nebula.MiddlewareConfig{
			Config: node.Store(),
			Blobs:  nebulaStore,
			Puller: nebulaPuller,
			Hits:   nebulaHits,
			AllowHost: func(domain string) bool {
				allowed, _ := node.Store().IsNodeIDCompliantForDomain(domain, nodeID)
				return allowed
			},
			Logger: logger.With("component", "nebula"),
		})
	}

	onionListenAddr := envOr("FLARON_TOR_ONION_LISTEN_ADDR", "127.0.0.1:8053")
	torMgr, err := tor.NewManager(tor.ManagerConfig{
		DataDir:         filepath.Join(dataDir, "tor"),
		OBDir:           envOr("FLARON_TOR_OB_DIR", tor.DefaultOBDir),
		NodeID:          nodeID,
		ClusterSecret:   shieldSecret,
		Store:           node.Store(),
		ControlAddr:     envOr("FLARON_TOR_CONTROL_ADDR", "/run/tor/control"),
		ControlPassword: os.Getenv("FLARON_TOR_CONTROL_PASSWORD"),
		OnionListenAddr: onionListenAddr,
		PeerResolver:    &torPeerResolver{store: node.Store(), scheme: cometScheme},
		PeerHTTPClient:  peerHTTPClient,
		Logger:          logger.With("component", "tor"),
	})
	if err != nil {
		return nil, fmt.Errorf("create tor manager: %w", err)
	}

	// Middleware chain composed via the pipeline package: per-request hook
	// state and response routing are injected once at the top of the chain
	// rather than threaded through each middleware. Stages run outermost
	// first; the terminal generator is the proxy HTTPS handler.
	//
	// Order: scrub_ingress → tor_clearnet → trace_id → analytics → cors → waf → halo → aurora → corona → shield_ingress → cache → shield_challenge → comet → nebula → probe → proxy
	// WebSocket bypass is wrapped OUTSIDE the pipeline so WS hijacks
	// don't traverse the response router (which doesn't implement
	// http.Hijacker for the body capture path).
	corsLearner := cors.NewLearner(nodeID)
	corsMW := cors.NewMiddleware(&storeCORSPolicyProvider{store: node.Store()}, corsLearner)
	httpsHandler := buildEdgePipelineWithTor(
		analyticsEngine,
		geoReader,
		asnReader,
		corsMW,
		wafMW,
		haloMW,
		auroraMW,
		coronaMW,
		shieldMW,
		responseCache,
		cacheChecker,
		cometMgr,
		nebulaMW,
		probeInjector.Wrap,
		domainStore,
		torMgr,
		false,
		proxySrv.HTTPSHandler(),
		logger.With("component", "pipeline"),
	)
	httpsHandler = proxySrv.WithWebSocketRouter(httpsHandler, wsChain)
	httpsHandler = proxy.SovereigntyMiddleware(node.Store(), nodeID, httpsHandler)

	// Loopback .onion HTTP pipeline: scrub untrusted headers first, then let
	// torMgr.OnionHandler stamp authoritative X-Flaron-Tor: onion + X-Forwarded-Proto: https
	// and rewrite Host/Origin/Referer before traversing the inner edge pipeline.
	onionInnerPipeline := buildEdgePipelineWithTor(
		analyticsEngine,
		geoReader,
		asnReader,
		corsMW,
		wafMW,
		haloMW,
		auroraMW,
		coronaMW,
		shieldMW,
		responseCache,
		cacheChecker,
		cometMgr,
		nebulaMW,
		probeInjector.Wrap,
		domainStore,
		nil,
		true,
		proxySrv.HTTPSHandler(),
		logger.With("component", "onion-pipeline"),
	)
	var onionHIBP *pwstrength.HIBPClient
	if haloMW != nil {
		onionHIBP = haloMW.HIBPClient()
	}
	if onionHIBP == nil {
		onionHIBP = pwstrength.NewHIBPClient()
	}
	onionInnerPipeline = proxy.PasswordHygieneMiddleware(node.Store(), onionHIBP, onionInnerPipeline)
	onionInnerBase := onionInnerPipeline
	onionProbeWrap := &atomic.Pointer[http.Handler]{}
	onionWithProbe := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h := onionProbeWrap.Load(); h != nil {
			(*h).ServeHTTP(w, r)
			return
		}
		onionInnerBase.ServeHTTP(w, r)
	})
	onionHandler := proxy.ScrubIngressHeaders(torMgr.OnionHandler(onionWithProbe))
	onionServer := &http.Server{
		Addr:              onionListenAddr,
		Handler:           onionHandler,
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      0,
		IdleTimeout:       120 * time.Second,
	}

	httpsAddr := envOr("FLARON_HTTPS_ADDR", "0.0.0.0:443")
	httpAddr := envOr("FLARON_HTTP_ADDR", "0.0.0.0:80")
	tlsCfg := newEdgeTLSConfig(certProvider)
	httpsServer, err := newEdgeHTTPServer(httpsHandler, tlsCfg)
	if err != nil {
		return nil, fmt.Errorf("create https server: %w", err)
	}

	return &proxySetup{
		httpsServer: httpsServer,
		httpServer: &http.Server{
			Addr:         httpAddr,
			Handler:      proxySrv.HTTPHandler(),
			ReadTimeout:  5 * time.Second,
			WriteTimeout: 5 * time.Second,
		},
		proxySrv:             proxySrv,
		httpsAddr:            httpsAddr,
		httpAddr:             httpAddr,
		tlsConfig:            tlsCfg,
		healthChecker:        healthChecker,
		analyticsEngine:      analyticsEngine,
		analyticsDB:          analyticsDB,
		wafMiddleware:        wafMW,
		auroraStore:          auroraStore,
		haloStore:            haloStore,
		haloMW:               haloMW,
		shieldStore:          shieldStore,
		shieldMW:             shieldMW,
		shieldVerifier:       shieldVerifier,
		mitigationStore:      mitigationStore,
		clusterRL:            clusterRL,
		asnReader:            asnReader,
		responseCache:        responseCache,
		cachePolicyStore:     cachePolicyStore,
		cometMgr:             cometMgr,
		probeInjector:        probeInjector,
		coronaRuntime:        coronaRT,
		flareStore:           flareStore,
		sparkStore:           sparkStore,
		plasmaStore:          plasmaStore,
		demuxDelegate:        demuxDelegate,
		plasmaGossip:         plasmaGossip,
		gossipPeers:          peers,
		extraPorts:           collectExtraPorts(node),
		httpsHandler:         httpsHandler,
		originCATrust:        originCATrust,
		corsLearner:          corsLearner,
		originTLSInsecure:    originTLSInsecure,
		defaultOriginTLSMode: defaultOriginTLSMode,
		ipv6EgressCapable:    ipv6EgressCapable,
		nebulaPuller:         nebulaPuller,
		nebulaHits:           nebulaHits,
		torMgr:               torMgr,
		onionServer:          onionServer,
		onionAddr:            onionListenAddr,
		onionInnerBase:       onionInnerBase,
		onionProbeWrap:       onionProbeWrap,
	}, nil
}

// buildEdgePipeline composes the canonical HTTP middleware pipeline in strict order:
// trace_id → analytics → waf → halo → aurora → corona → shield_ingress → cache → shield_challenge → probe → terminal.
func buildEdgePipeline(
	analyticsEngine *analytics.Engine,
	wafMW *waf.Middleware,
	haloMW *halo.Middleware,
	auroraMW *aurora.Middleware,
	coronaMW *corona.Middleware,
	shieldMW *shield.Shield,
	responseCache *cache.Cache,
	cacheChecker cache.DomainCacheChecker,
	probeInjector *probe.Injector,
	terminal http.Handler,
	logger *slog.Logger,
) http.Handler {
	return buildEdgePipelineWithOptions(
		analyticsEngine,
		nil,
		nil,
		wafMW,
		haloMW,
		auroraMW,
		coronaMW,
		shieldMW,
		responseCache,
		cacheChecker,
		probeInjector,
		terminal,
		logger,
	)
}

func buildEdgePipelineWithOptions(
	analyticsEngine *analytics.Engine,
	geoReader *dns.GeoReader,
	asnReader *analytics.ASNReader,
	wafMW *waf.Middleware,
	haloMW *halo.Middleware,
	auroraMW *aurora.Middleware,
	coronaMW *corona.Middleware,
	shieldMW *shield.Shield,
	responseCache *cache.Cache,
	cacheChecker cache.DomainCacheChecker,
	probeInjector *probe.Injector,
	terminal http.Handler,
	logger *slog.Logger,
) http.Handler {
	return buildEdgePipelineFull(
		analyticsEngine,
		geoReader,
		asnReader,
		wafMW,
		haloMW,
		auroraMW,
		coronaMW,
		shieldMW,
		responseCache,
		cacheChecker,
		nil,
		probeInjector,
		terminal,
		logger,
	)
}

func buildEdgePipelineFull(
	analyticsEngine *analytics.Engine,
	geoReader *dns.GeoReader,
	asnReader *analytics.ASNReader,
	wafMW *waf.Middleware,
	haloMW *halo.Middleware,
	auroraMW *aurora.Middleware,
	coronaMW *corona.Middleware,
	shieldMW *shield.Shield,
	responseCache *cache.Cache,
	cacheChecker cache.DomainCacheChecker,
	nebulaMW *nebula.Middleware,
	probeInjector *probe.Injector,
	terminal http.Handler,
	logger *slog.Logger,
) http.Handler {
	var probeWrap func(http.Handler) http.Handler
	if probeInjector != nil {
		probeWrap = probeInjector.Wrap
	}
	return buildEdgePipelineWithStore(
		analyticsEngine,
		geoReader,
		asnReader,
		wafMW,
		haloMW,
		auroraMW,
		coronaMW,
		shieldMW,
		responseCache,
		cacheChecker,
		nil,
		nebulaMW,
		probeWrap,
		nil,
		terminal,
		logger,
	)
}

func buildEdgePipelineWithStore(
	analyticsEngine *analytics.Engine,
	geoReader *dns.GeoReader,
	asnReader *analytics.ASNReader,
	wafMW *waf.Middleware,
	haloMW *halo.Middleware,
	auroraMW *aurora.Middleware,
	coronaMW *corona.Middleware,
	shieldMW *shield.Shield,
	responseCache *cache.Cache,
	cacheChecker cache.DomainCacheChecker,
	cometMgr *comet.Manager,
	nebulaMW *nebula.Middleware,
	probeWrap func(http.Handler) http.Handler,
	domainStore proxy.DomainStore,
	terminal http.Handler,
	logger *slog.Logger,
) http.Handler {
	return buildEdgePipelineWithTor(
		analyticsEngine,
		geoReader,
		asnReader,
		nil,
		wafMW,
		haloMW,
		auroraMW,
		coronaMW,
		shieldMW,
		responseCache,
		cacheChecker,
		cometMgr,
		nebulaMW,
		probeWrap,
		domainStore,
		nil,
		false,
		terminal,
		logger,
	)
}

func buildEdgePipelineWithTor(
	analyticsEngine *analytics.Engine,
	geoReader *dns.GeoReader,
	asnReader *analytics.ASNReader,
	corsMW *cors.Middleware,
	wafMW *waf.Middleware,
	haloMW *halo.Middleware,
	auroraMW *aurora.Middleware,
	coronaMW *corona.Middleware,
	shieldMW *shield.Shield,
	responseCache *cache.Cache,
	cacheChecker cache.DomainCacheChecker,
	cometMgr *comet.Manager,
	nebulaMW *nebula.Middleware,
	probeWrap func(http.Handler) http.Handler,
	domainStore proxy.DomainStore,
	torMgr *tor.Manager,
	onionInbound bool,
	terminal http.Handler,
	logger *slog.Logger,
) http.Handler {
	var pipelineStages []pipeline.Stage
	if !onionInbound {
		pipelineStages = append(pipelineStages, pipeline.Stage{Name: "scrub_ingress", Wrap: proxy.ScrubIngressHeaders})
		if torMgr != nil {
			pipelineStages = append(pipelineStages, pipeline.Stage{Name: "tor_clearnet", Wrap: torMgr.ClearnetMiddleware})
		}
	}
	pipelineStages = append(pipelineStages, pipeline.Stage{Name: "trace_id", Wrap: proxy.TraceID})
	if analyticsEngine != nil {
		pipelineStages = append(pipelineStages, pipeline.Stage{
			Name: "analytics",
			Wrap: func(next http.Handler) http.Handler {
				return analytics.MiddlewareWithOptions(
					analyticsEngine,
					analytics.MiddlewareOptions{ASNReader: asnReader},
					injectClientGeoMiddleware(geoReader, asnReader, next),
				)
			},
		})
	} else {
		pipelineStages = append(pipelineStages, pipeline.Stage{
			Name: "client_attribution",
			Wrap: func(next http.Handler) http.Handler {
				return injectClientGeoMiddleware(geoReader, asnReader, next)
			},
		})
	}
	if corsMW != nil {
		pipelineStages = append(pipelineStages, pipeline.Stage{Name: "cors", Wrap: corsMW.Wrap})
	}
	if wafMW != nil {
		pipelineStages = append(pipelineStages, pipeline.Stage{Name: "waf", Wrap: wafMW.Wrap})
	}
	if haloMW != nil {
		pipelineStages = append(pipelineStages, pipeline.Stage{Name: "halo", Wrap: haloMW.Wrap})
	}
	if auroraMW != nil {
		pipelineStages = append(pipelineStages, pipeline.Stage{Name: "aurora", Wrap: auroraMW.Wrap})
	}
	if coronaMW != nil {
		pipelineStages = append(pipelineStages, pipeline.Stage{Name: "corona", Wrap: coronaMW.Handler})
	}
	if shieldMW != nil {
		pipelineStages = append(pipelineStages, pipeline.Stage{Name: "shield_ingress", Wrap: shieldMW.IngressMiddleware})
	}
	if responseCache != nil && cacheChecker != nil {
		pipelineStages = append(pipelineStages, pipeline.Stage{
			Name: "cache",
			Wrap: func(next http.Handler) http.Handler {
				return responseCache.Middleware(cacheChecker, next)
			},
		})
	}
	if shieldMW != nil {
		pipelineStages = append(pipelineStages, pipeline.Stage{Name: "shield_challenge", Wrap: shieldMW.ChallengeMiddleware})
	}
	if cometMgr != nil {
		pipelineStages = append(pipelineStages, pipeline.Stage{Name: "comet", Wrap: cometMgr.Middleware})
	}
	if nebulaMW != nil {
		pipelineStages = append(pipelineStages, pipeline.Stage{Name: "nebula", Wrap: nebulaMW.Wrap})
	}
	if probeWrap != nil {
		pipelineStages = append(pipelineStages, pipeline.Stage{Name: "probe", Wrap: probeWrap})
	}

	secHeadersHook := proxy.SecurityHeadersHook()
	if domainStore != nil {
		secHeadersHook = proxy.SecurityHeadersHookWithStore(domainStore)
	}
	chain := pipeline.New(
		pipelineStages,
		pipeline.WithLogger(logger),
		pipeline.WithStaticHook(secHeadersHook),
	)
	return chain.Handler(terminal)
}

// gossipPortFrom extracts the port number from a "host:port" bind address.
// Returns DefaultGossipPort on parse failure so mis-configured env vars
// don't silently route peer discovery to the wrong port.
func gossipPortFrom(bindAddr string) int {
	_, portStr, err := net.SplitHostPort(bindAddr)
	if err != nil {
		return cluster.DefaultGossipPort
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return cluster.DefaultGossipPort
	}
	return port
}

func syncAuroraStore(node *cluster.Node, aStore *aurora.Store, logger *slog.Logger) {
	for _, rs := range node.Store().ListAuroraRuleSets() {
		runtimeRS := aurora.RuleSetFromProto(rs)
		if err := aStore.SetRuleSet(runtimeRS); err != nil {
			logger.Warn("failed to load aurora rule set", "domain", rs.Domain, "error", err)
		}
	}
	for _, am := range node.Store().ListAuroraMaps() {
		aStore.SetMap(aurora.MapFromProto(am))
	}

	node.FSM().SetAuroraChangeFunc(func(entryType pb.EntryType, rs *pb.AuroraRuleSet) {
		switch entryType {
		case pb.EntryType_AURORA_DEPLOY:
			runtimeRS := aurora.RuleSetFromProto(rs)
			if err := aStore.SetRuleSet(runtimeRS); err != nil {
				logger.Error("failed to sync aurora deploy", "domain", rs.Domain, "error", err)
			}
		case pb.EntryType_AURORA_DELETE:
			aStore.DeleteRuleSet(rs.Domain)
		}
	})

	node.FSM().SetAuroraMapChangeFunc(func(entryType pb.EntryType, m *pb.AuroraMapEntry) {
		switch entryType {
		case pb.EntryType_AURORA_MAP_SET:
			aStore.SetMap(aurora.MapFromProto(m))
		case pb.EntryType_AURORA_MAP_DELETE:
			aStore.DeleteMap(m.Domain, m.Name)
		}
	})

	logger.Info("aurora store synced",
		"rule_sets", len(node.Store().ListAuroraRuleSets()),
		"maps", len(node.Store().ListAuroraMaps()),
	)
}

func syncHaloStore(node *cluster.Node, hStore *halo.Store, logger *slog.Logger) {
	var count int
	for _, dc := range node.Store().ListDomains() {
		if dc.Halo != nil {
			hStore.Sync(dc.Domain, dc.Halo)
			count++
		}
	}
	hStore.ReplaceRealms(node.Store().ListHaloRealms())
	hStore.ReplaceUsers(node.Store().ListHaloUserRecords(""))
	hStore.ReplaceTokens(node.Store().ListHaloTokens(""))
	hStore.ReplaceEmailProviders(node.Store().ListHaloEmailProviders())
	hStore.SyncOIDCClients(node.Store().ListHaloOIDCClients(""))

	node.FSM().SetHaloChangeFunc(func(domain string, haloCfg *pb.HaloConfig) {
		hStore.Sync(domain, haloCfg)
	})
	node.FSM().SetHaloRealmChangeFunc(func() {
		hStore.ReplaceRealms(node.Store().ListHaloRealms())
	})
	node.FSM().SetHaloUserChangeFunc(func() {
		hStore.ReplaceUsers(node.Store().ListHaloUserRecords(""))
	})
	node.FSM().SetHaloTokenChangeFunc(func() {
		hStore.ReplaceTokens(node.Store().ListHaloTokens(""))
	})
	node.FSM().SetHaloEmailProviderChangeFunc(func() {
		hStore.ReplaceEmailProviders(node.Store().ListHaloEmailProviders())
	})
	node.FSM().SetHaloOIDCClientChangeFunc(func() {
		hStore.SyncOIDCClients(node.Store().ListHaloOIDCClients(""))
	})
	node.FSM().SetHaloWebhookChangeFunc(func() {
		hStore.ReplaceWebhooks(node.Store().ListHaloWebhooks(""))
	})

	logger.Info("halo store synced", "domains", count, "realms", len(node.Store().ListHaloRealms()))
}

func syncShieldStore(node *cluster.Node, sStore *shield.Store, shieldMW *shield.Shield, cpStore *cache.PolicyStore, logger *slog.Logger) {
	buildProfileMap := func() map[string]*pb.ShieldProfile {
		list := node.Store().ListShieldProfiles()
		if len(list) == 0 {
			return nil
		}
		m := make(map[string]*pb.ShieldProfile, len(list))
		for _, p := range list {
			if p != nil && p.Id != "" {
				m[p.Id] = p
			}
		}
		return m
	}

	profiles := buildProfileMap()
	var count int
	for _, dc := range node.Store().ListDomains() {
		if dc.Shield != nil {
			sStore.SyncWithProfiles(dc.Domain, dc.Shield, profiles)
			count++
		}
	}
	syncPP := func() {
		if shieldMW == nil {
			return
		}
		if err := shieldMW.SyncPrivacyPassIssuerProto(node.Store().GetShieldPPIssuer()); err != nil {
			logger.Warn("failed to sync shield privacy pass issuer", "error", err)
		}
	}
	syncPP()

	node.FSM().SetShieldChangeFunc(func(domain string, shieldCfg *pb.ShieldConfig) {
		sStore.SyncWithProfiles(domain, shieldCfg, buildProfileMap())
		if cpStore != nil {
			var cp *pb.CachePolicyConfig
			if dc, ok := node.Store().GetDomain(domain); ok {
				cp = dc.CachePolicy
			}
			cpStore.Sync(domain, cachePolicyFromProto(cp, shieldCfg))
		}
	})
	node.FSM().SetShieldProfileChangeFunc(func() {
		profs := buildProfileMap()
		for _, dc := range node.Store().ListDomains() {
			if dc.Shield != nil {
				sStore.SyncWithProfiles(dc.Domain, dc.Shield, profs)
			}
		}
	})
	node.FSM().SetShieldPPIssuerChangeFunc(syncPP)

	logger.Info("shield store synced", "domains", count, "profiles", len(profiles))
}

func syncCachePolicyStore(node *cluster.Node, cpStore *cache.PolicyStore, logger *slog.Logger) {
	var count int
	for _, dc := range node.Store().ListDomains() {
		if pol := cachePolicyFromProto(dc.CachePolicy, dc.Shield); pol != nil {
			cpStore.Sync(dc.Domain, pol)
			count++
		}
	}

	node.FSM().SetCachePolicyChangeFunc(func(domain string, policyCfg *pb.CachePolicyConfig) {
		var sc *pb.ShieldConfig
		if dc, ok := node.Store().GetDomain(domain); ok {
			sc = dc.Shield
		}
		cpStore.Sync(domain, cachePolicyFromProto(policyCfg, sc))
	})

	logger.Info("cache policy store synced", "domains", count)
}

func syncFlareStore(node *cluster.Node, rt *corona.Runtime, fStore *corona.FlareStore, logger *slog.Logger) {
	ctx := context.Background()
	for _, fc := range node.Store().ListFlares() {
		cfg := corona.FlareConfigFromProto(fc)
		fStore.SetFlare(cfg)
		if err := rt.LoadModule(ctx, cfg); err != nil {
			logger.Warn("failed to load flare module", "flare", fc.Name, "error", err)
		}
	}

	node.FSM().SetFlareChangeFunc(func(entryType pb.EntryType, fc *pb.FlareConfig) {
		switch entryType {
		case pb.EntryType_FLARE_DEPLOY:
			cfg := corona.FlareConfigFromProto(fc)
			fStore.SetFlare(cfg)
			if err := rt.LoadModule(context.Background(), cfg); err != nil {
				logger.Error("failed to load flare module on deploy", "flare", fc.Name, "error", err)
			}
		case pb.EntryType_FLARE_DELETE:
			fStore.DeleteFlare(fc.Name)
			rt.UnloadModule(context.Background(), fc.Name)
			logger.Info("flare deleted", "flare", fc.Name, "id", fc.Id)
		}
	})

	logger.Info("flare store synced", "flares", len(node.Store().ListFlares()))
}

type dnsRuntimeSetup struct {
	server          *dns.Server
	handler         *dns.Handler
	poolHealthMon   *dns.PoolHealthMonitor
	secondarySyncer *dns.SecondarySyncer
}

func setupDNS(node *cluster.Node, logger *slog.Logger, geoReader *dns.GeoReader, healthChecker *proxy.HealthChecker, originCATrust *proxy.OriginCATrustStore, geoDNSHealthEnabled *atomic.Bool, gossip *cluster.Gossip) *dnsRuntimeSetup {
	dnsAddr := envOr("FLARON_DNS_ADDR", "0.0.0.0:53")
	var dnsGeo dns.GeoLookup
	if geoReader != nil {
		dnsGeo = geoReader
	}
	poolHealthMon := dns.NewPoolHealthMonitor(node.Store(), originCATrust, logger.With("component", "dns-pool-health"))
	secondarySyncer := dns.NewSecondarySyncer(node.Store(), raftZoneSyncApplier(node), logger.With("component", "dns-secondary"))
	dnsOpts := []dns.HandlerOption{
		dns.WithEdgeHealth(&dnsEdgeHealthAdapter{
			checker: healthChecker,
			enabled: geoDNSHealthEnabled,
			store:   node.Store(),
			gossip:  gossip,
		}),
		dns.WithPoolHealthMonitor(poolHealthMon),
		dns.WithSecondarySyncer(secondarySyncer),
		dns.WithRecordMutator(&raftDNSRecordMutator{node: node, logger: logger.With("component", "dns-update")}),
	}
	logger.Info("geodns health checking initialized", "enabled", geoDNSHealthEnabled == nil || geoDNSHealthEnabled.Load())
	dnsHandler := dns.NewHandler(node.Store(), dnsGeo, logger.With("component", "dns"), dnsOpts...)
	return &dnsRuntimeSetup{
		server:          dns.NewServer(dnsAddr, dnsHandler, logger.With("component", "dns")),
		handler:         dnsHandler,
		poolHealthMon:   poolHealthMon,
		secondarySyncer: secondarySyncer,
	}
}

type acmeRuntimeSetup struct {
	manager               *acme.Manager
	localChallenge        *acme.RaftChallengeProvider
	challengeSetter       acme.ChallengeSetter
	localHTTP01Challenge  *acme.RaftHTTP01ChallengeProvider
	http01ChallengeSetter acme.HTTP01ChallengeSetter
}

func setupACME(node *cluster.Node, logger *slog.Logger, cs *certstore.Store, nodeID, dataDir string, clusterTLS *cluster.TLSConfig) (*acmeRuntimeSetup, error) {
	httpClient, err := clusterHTTPClient(clusterTLS)
	if err != nil {
		return nil, err
	}
	certDistributor := acme.NewHTTPDistributor(httpClient)

	localCP := acme.NewRaftChallengeProvider(
		node,
		acme.WithZoneResolver(&storeZoneResolver{store: node.Store()}),
	)
	relayCP := acme.NewRelayingChallengeProvider(localCP, node, node.LeaderInternalAddress, httpClient)
	localHTTP01CP := acme.NewRaftHTTP01ChallengeProvider(node)
	relayHTTP01CP := acme.NewRelayingHTTP01ChallengeProvider(localHTTP01CP, node, node.LeaderInternalAddress, httpClient)

	// Precedence: Raft GlobalSettings > environment variable fallback.
	gs := node.Store().GetGlobalSettings()
	email := ""
	if gs != nil {
		email = strings.TrimSpace(gs.AdminEmail)
	}
	if email == "" {
		email = strings.TrimSpace(os.Getenv("FLARON_ACME_EMAIL"))
	}
	staging := os.Getenv("FLARON_ACME_STAGING") == "true"
	if gs != nil {
		staging = gs.AcmeStaging
	}

	var certIssuer acme.Issuer
	if email != "" {
		provider := acme.NewLegoDNSProvider(relayCP)
		accountKeyPath := acmeAccountKeyPath(dataDir, staging, staging)
		acctKey, _, keyErr := acme.LoadOrCreateAccountKey(accountKeyPath)
		var (
			issuer *acme.LegoIssuer
			err    error
		)
		if keyErr != nil {
			err = keyErr
		} else {
			issuer, err = acme.NewLegoIssuer(acme.LegoIssuerConfig{
				Email:          email,
				Staging:        staging,
				AccountKeyPath: accountKeyPath,
				AccountKey:     acctKey,
			}, provider)
		}
		if err != nil {
			logger.Error("failed to create ACME issuer, falling back to self-signed", "error", err)
			certIssuer = acme.NewSelfSignedIssuer(365 * 24 * time.Hour)
		} else {
			if staging {
				logger.Info("ACME issuer configured (staging)", "email", email)
			} else {
				logger.Info("ACME issuer configured (production)", "email", email)
			}
			router := newDomainRoutingACMEIssuer(node, dataDir, email, staging, issuer, relayCP, relayHTTP01CP)
			router.accountKeys[staging] = acctKey
			certIssuer = router
		}
	} else {
		certIssuer = acme.NewSelfSignedIssuer(365 * 24 * time.Hour)
	}

	selfSigned := acme.NewSelfSignedIssuer(365 * 24 * time.Hour)
	peerLister := &raftPeerLister{node: node}

	mgr := acme.NewManager(acme.ManagerConfig{
		NodeID:        nodeID,
		Raft:          node,
		CertMeta:      &storeCertMetaReader{store: node.Store()},
		RenewalLocks:  &storeRenewalLockReader{store: node.Store()},
		CertStore:     cs,
		Issuer:        certIssuer,
		Fallback:      selfSigned,
		Domains:       &storeDomainLister{store: node.Store()},
		PeerTransport: certDistributor,
		PeerLister:    peerLister,
		NamedPeers:    peerLister,
		Sovereignty:   &storeCertSovereigntyChecker{store: node.Store()},
		Logger:        logger.With("component", "acme"),
	})
	return &acmeRuntimeSetup{
		manager:               mgr,
		localChallenge:        localCP,
		challengeSetter:       relayCP,
		localHTTP01Challenge:  localHTTP01CP,
		http01ChallengeSetter: relayHTTP01CP,
	}, nil
}

type adminSetup struct {
	server        *http.Server
	mux           *http.ServeMux
	addr          string
	auth          *admin.Service
	session       *admin.SessionManager
	metricsReg    *prometheus.Registry
	apiMux        http.Handler
	middleware    *admin.Middleware
	uiRoutes      http.Handler
	tlsConfig     *tls.Config
	publicHandler http.Handler
	originACME    http.Handler
	peerFilter    *cluster.PeerFilter
}

// clusterJoinAuditor adapts the audit store to the cluster package's JoinAuditor
// interface. Every join attempt (admit or reject) is recorded so operators see
// cluster membership events alongside logins and admin CRUD mutations.
type clusterJoinAuditor struct {
	log   *admin.AuditLog
	store admin.AuditStore
}

func (c *clusterJoinAuditor) RecordJoin(e cluster.JoinAuditEntry) {
	if c == nil {
		return
	}
	entry := admin.AuditEntry{
		Timestamp: e.Timestamp,
		User:      e.NodeID,
		KeyID:     e.PeerCN,
		Action:    "cluster_join",
		Resource:  e.NodeID,
		SourceIP:  e.SourceIP,
		Result:    e.Outcome,
	}
	if c.store != nil {
		c.store.Record(entry)
	}
	if c.log != nil {
		c.log.Record(entry)
	}
}

func (a *adminSetup) finalize() {
	apiChain := a.middleware.SecurityHeaders(
		a.middleware.RequireCSRF(
			a.middleware.RequireAuth(
				a.middleware.RateLimit(a.apiMux))))

	// Scoped DDNS and ACME DNS-01 endpoints authenticate with their own
	// least-privilege DNS tokens (Bearer / Basic / query token) and enforce
	// dedicated per-IP and per-token rate limiting inside the handler, so they
	// bypass admin session/API-key auth and browser CSRF checks while keeping
	// standard security headers.
	ddnsChain := a.middleware.SecurityHeaders(a.apiMux)

	a.mux.Handle("/api/v1/ddns/", ddnsChain)
	a.mux.Handle("/api/", apiChain)
	a.mux.Handle("/", a.uiRoutes)
	var internalHandler http.Handler = a.mux
	if a.peerFilter != nil {
		internalHandler = a.peerFilter.SilentDropHTTPMiddleware(internalHandler)
	}
	a.server = &http.Server{
		Addr:        a.addr,
		Handler:     internalHandler,
		ReadTimeout: 10 * time.Second,
		// WriteTimeout 0 — internal server serves SSE streams that must not be killed by a write deadline.
	}

	// Build a separate handler for port 443 host routing — admin UI + API only,
	// no internal cluster endpoints (join, certs, health, metrics).
	pubMux := http.NewServeMux()
	pubMux.Handle("/api/v1/ddns/", ddnsChain)
	if a.originACME != nil {
		pubMux.Handle(originacme.BasePath+"/", a.originACME)
	}
	pubMux.Handle("/api/", apiChain)
	pubMux.Handle("/", a.uiRoutes)
	a.publicHandler = pubMux
}

func portFromAddr(addr string, fallback int) int {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fallback
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p <= 0 {
		return fallback
	}
	return p
}

func (a *adminSetup) start(g *errgroup.Group, ctx context.Context, logger *slog.Logger, hRuntime *handoffRuntime) {
	if hRuntime == nil {
		hRuntime = newHandoffRuntime(newLiveListenerRegistry())
	}
	internalLn := hRuntime.takeTCP("internal", portFromAddr(a.addr, cluster.DefaultInternalPort))
	g.Go(func() error {
		if a.tlsConfig == nil {
			if err := requireLoopbackBind(a.addr); err != nil {
				if internalLn != nil {
					_ = internalLn.Close()
				}
				return fmt.Errorf("internal listener refuses non-loopback bind without mTLS: %w (set FLARON_TLS_CERT, FLARON_TLS_KEY, FLARON_CA_CERT, or bind to 127.0.0.1)", err)
			}
		}

		ln := internalLn
		if ln == nil {
			var err error
			ln, err = net.Listen("tcp", a.addr)
			if err != nil {
				return fmt.Errorf("listen internal: %w", err)
			}
		}
		hRuntime.live.SetTCP("internal", ln)
		hRuntime.live.TrackHTTPServer("internal", a.server)

		if a.peerFilter != nil {
			ln = a.peerFilter.WrapListener(ln, "internal")
		}

		if a.tlsConfig != nil {
			ln = tls.NewListener(ln, a.tlsConfig)
			logger.Info("internal HTTP server starting with mTLS", "addr", a.addr)
		} else {
			logger.Warn("internal HTTP server starting WITHOUT mTLS — loopback only",
				"addr", a.addr,
				"hint", "set FLARON_TLS_CERT, FLARON_TLS_KEY, FLARON_CA_CERT to enable mTLS",
			)
		}

		go func() {
			<-ctx.Done()
			hRuntime.live.ShutdownServer("internal", drainTimeout(), logger)
		}()
		err := a.server.Serve(ln)
		hRuntime.live.MarkServeDone("internal")
		if err != http.ErrServerClosed && (!errors.Is(err, net.ErrClosed) || !hRuntime.live.IsDraining("internal")) {
			return fmt.Errorf("internal server: %w", err)
		}
		return nil
	})
}

// migrateLegacyOriginPKI re-encrypts any ManagedCA or OriginACMEEAB records
// that can be decrypted with this node's per-node FLARON_NODE_SECRET but not
// with the cluster-wide originPKISecret, preserving existing CA certificates
// and key material across the fleet with zero rotation required.
func migrateLegacyOriginPKI(node *cluster.Node, legacySecret, clusterSecret string, logger *slog.Logger) {
	if node == nil || !node.IsLeader() || legacySecret == "" || legacySecret == clusterSecret {
		return
	}
	for _, ca := range node.Store().ListManagedCAs() {
		updated, changed, err := originpki.ReencryptManagedCA(ca, legacySecret, clusterSecret)
		if err != nil || !changed || updated == nil {
			continue
		}
		payload, err := proto.Marshal(updated)
		if err != nil {
			logger.Warn("failed to marshal migrated managed ca", "id", ca.Id, "error", err)
			continue
		}
		if err := node.Apply(&pb.RaftLogEntry{Type: pb.EntryType_ORIGIN_PKI_UPSERT, Payload: payload}, 10*time.Second); err != nil {
			logger.Warn("failed to apply migrated managed ca", "id", ca.Id, "error", err)
			continue
		}
		logger.Info("migrated legacy origin PKI CA to cluster-wide secret", "id", ca.Id, "origin", ca.OriginName)
	}
	for _, eab := range node.Store().ListOriginACMEEABs("") {
		updated, changed, err := originpki.ReencryptACMEEAB(eab, legacySecret, clusterSecret)
		if err != nil || !changed || updated == nil {
			continue
		}
		payload, err := proto.Marshal(updated)
		if err != nil {
			logger.Warn("failed to marshal migrated acme eab", "kid", eab.Kid, "error", err)
			continue
		}
		if err := node.Apply(&pb.RaftLogEntry{Type: pb.EntryType_ORIGIN_ACME_EAB_UPSERT, Payload: payload}, 10*time.Second); err != nil {
			logger.Warn("failed to apply migrated acme eab", "kid", eab.Kid, "error", err)
			continue
		}
		logger.Info("migrated legacy origin ACME EAB to cluster-wide secret", "kid", eab.Kid, "origin", eab.OriginName)
	}
}

// requireLoopbackBind returns an error if addr does not bind to a loopback
// interface. It accepts host:port and resolves hostnames to check every
// resulting IP. An empty host or 0.0.0.0 is rejected because it would bind
// to every interface on the machine.
func requireLoopbackBind(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid internal addr %q: %w", addr, err)
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		return fmt.Errorf("addr %q binds to all interfaces", addr)
	}
	if ip := net.ParseIP(host); ip != nil {
		if !ip.IsLoopback() {
			return fmt.Errorf("addr %q bound to non-loopback IP %s", addr, ip)
		}
		return nil
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return fmt.Errorf("resolve %q: %w", host, err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("host %q has no addresses", host)
	}
	for _, ip := range ips {
		if !ip.IsLoopback() {
			return fmt.Errorf("host %q resolves to non-loopback IP %s", host, ip)
		}
	}
	return nil
}

func setupAdmin(node *cluster.Node, logger *slog.Logger, secret string, cs *certstore.Store, analyticsEngine *analytics.Engine, healthChecker *proxy.HealthChecker, acmeMgr *acme.Manager, wafMW *waf.Middleware, auroraStore *aurora.Store, secretStore *secrets.Store, clusterTLS *cluster.TLSConfig, metricsReg *prometheus.Registry, drainFn func(bool), cachePurgeFn func(string), extra adminExtraDeps) (*adminSetup, error) {
	if metricsReg == nil {
		metricsReg = prometheus.NewRegistry()
		_ = metrics.NewCollector(metricsReg)
	}

	healthHandler := health.NewHandler(
		&nodeRaftChecker{node: node},
		&storeCertChecker{store: node.Store()},
		&healthCheckerUpstream{checker: healthChecker},
	)

	signingSecret := os.Getenv("FLARON_ADMIN_SECRET")
	if signingSecret == "" {
		signingSecret = secret
	}
	signingKey := deriveKey(signingSecret, "session")

	adminAuthSvc := admin.NewService(node.Store(), node.Store(), admin.ServiceConfig{
		LockoutThreshold: 10,
		LockoutDuration:  15 * time.Minute,
	})
	auditLog := admin.NewAuditLog(1000)
	adminAuthSvc.SetAuditLog(auditLog)
	var persistentAudit admin.AuditStore
	if extra.auditStore != nil {
		persistentAudit = admin.NewPersistentAuditStore(extra.auditStore)
		adminAuthSvc.SetAuditStore(persistentAudit)
	}
	wireActivityHooks(node, adminAuthSvc, logger.With("component", "admin-activity"))
	adminSession := admin.NewSessionManager(signingKey, 4*time.Hour)

	var adminOpts []admin.Option
	nsDomain := strings.TrimSpace(os.Getenv("FLARON_NS_DOMAIN"))
	if gs := node.Store().GetGlobalSettings(); gs != nil && strings.TrimSpace(gs.NsDomain) != "" {
		nsDomain = strings.TrimSpace(gs.NsDomain)
	}
	if nsDomain != "" {
		adminOpts = append(adminOpts, admin.WithDefaultNSDomain(nsDomain))
	}
	adminOpts = append(adminOpts, admin.WithCertCheckTrigger(acmeMgr.TriggerCheck))
	adminOpts = append(adminOpts, admin.WithClusterManager(&nodeClusterManager{node: node}))
	adminOpts = append(adminOpts, admin.WithClusterInfo(node))
	adminOpts = append(adminOpts, admin.WithCertRenewer(acmeMgr))
	adminOpts = append(adminOpts, admin.WithAuthService(adminAuthSvc))
	adminOpts = append(adminOpts, admin.WithSessionManager(adminSession))
	if persistentAudit != nil {
		adminOpts = append(adminOpts, admin.WithAuditStore(persistentAudit))
	}
	if extra.certManager != nil {
		adminOpts = append(adminOpts, admin.WithCertManager(extra.certManager))
	}
	if extra.fanoutAdapter != nil {
		adminOpts = append(adminOpts, admin.WithNodeDrainController(extra.fanoutAdapter))
		adminOpts = append(adminOpts, admin.WithCachePurgeFanout(extra.fanoutAdapter))
	}
	if extra.analyticsFanout != nil {
		adminOpts = append(adminOpts, admin.WithAnalyticsFanout(extra.analyticsFanout))
	}
	if extra.originCAFanout != nil {
		adminOpts = append(adminOpts, admin.WithOriginCAFanout(extra.originCAFanout))
	}
	if extra.corsFanout != nil {
		adminOpts = append(adminOpts, admin.WithCORSFanout(extra.corsFanout))
	}
	if extra.cometFanout != nil {
		adminOpts = append(adminOpts, admin.WithCometFanout(extra.cometFanout))
	}
	if extra.dnsSecondarySyncer != nil {
		adminOpts = append(adminOpts, admin.WithDNSSecondarySyncer(extra.dnsSecondarySyncer))
	}
	if extra.dnsPoolHealth != nil {
		adminOpts = append(adminOpts, admin.WithDNSPoolHealthProvider(extra.dnsPoolHealth))
	}
	if extra.dnsRRLFanout != nil {
		adminOpts = append(adminOpts, admin.WithDNSRRLFanout(extra.dnsRRLFanout))
	}
	if extra.speedProbeFanout != nil {
		adminOpts = append(adminOpts, admin.WithSpeedProbeFanout(extra.speedProbeFanout))
	}
	if extra.torController != nil {
		adminOpts = append(adminOpts, admin.WithTorController(extra.torController))
	}
	if extra.originPKISecret != "" {
		adminOpts = append(adminOpts, admin.WithOriginPKISecret(extra.originPKISecret))
	}
	if extra.tunnelStatus != nil {
		adminOpts = append(adminOpts, admin.WithTunnelStatusProvider(extra.tunnelStatus))
	}
	if extra.haloDEKMgr != nil {
		adminOpts = append(adminOpts, admin.WithHaloDEKManager(extra.haloDEKMgr))
	}
	if extra.haloWebhooks != nil {
		adminOpts = append(adminOpts, admin.WithHaloWebhookDispatcher(extra.haloWebhooks))
	}
	if extra.haloStore != nil {
		adminOpts = append(adminOpts, admin.WithHaloStore(extra.haloStore))
	}
	if extra.haloAdminMutator != nil {
		adminOpts = append(adminOpts, admin.WithHaloMutator(extra.haloAdminMutator))
	}
	if len(extra.haloClusterSecret) > 0 {
		adminOpts = append(adminOpts, admin.WithHaloClusterSecret(extra.haloClusterSecret))
	}
	adminOpts = append(adminOpts, admin.WithOriginTLSInsecure(extra.originTLSInsecure))
	if extra.nodeID != "" {
		adminOpts = append(adminOpts, admin.WithNodeID(extra.nodeID))
	}
	if extra.sparkStore != nil {
		adminOpts = append(adminOpts, admin.WithSparkStore(extra.sparkStore))
	}
	if extra.plasmaStore != nil {
		adminOpts = append(adminOpts, admin.WithPlasmaStore(extra.plasmaStore))
	}
	if extra.nebulaStore != nil {
		adminOpts = append(adminOpts, admin.WithNebulaStore(extra.nebulaStore))
	}
	if extra.nebulaHinter != nil {
		adminOpts = append(adminOpts, admin.WithNebulaHinter(extra.nebulaHinter))
	}
	if extra.quasarCtrl != nil {
		adminOpts = append(adminOpts, admin.WithQuasarControl(extra.quasarCtrl))
	}
	if wafMW != nil {
		adminOpts = append(adminOpts, admin.WithWAFReloader(wafMW))
	}
	if drainFn != nil {
		adminOpts = append(adminOpts, admin.WithDrainFunc(drainFn))
	}
	if cachePurgeFn != nil {
		adminOpts = append(adminOpts, admin.WithCachePurgeFunc(cachePurgeFn))
	}
	adminOpts = append(adminOpts, admin.WithAnalytics(analyticsEngine))
	adminOpts = append(adminOpts, admin.WithAuroraStore(auroraStore))
	adminOpts = append(adminOpts, admin.WithSecretStore(secretStore))
	adminOpts = append(adminOpts, admin.WithLogger(logger.With("component", "admin-api")))
	adminHTTPClient, err := clusterHTTPClient(clusterTLS)
	if err != nil {
		return nil, err
	}
	adminOpts = append(adminOpts, admin.WithInternalClient(adminHTTPClient))
	adminOpts = append(adminOpts, admin.WithClusterTLS(clusterTLS != nil))
	adminAPIHandler := admin.NewHandler(node.Store(), node, adminOpts...)

	adminMiddleware := admin.NewMiddleware(adminAuthSvc, adminSession, admin.MiddlewareConfig{
		RateLimit:       defaultAdminRateLimit,
		RateLimitWindow: time.Minute,
	})

	adminUI, err := admin.NewUIServer(admin.UIServerConfig{
		Store:           node.Store(),
		ConfigStore:     node.Store(),
		Proposer:        node,
		Auth:            adminAuthSvc,
		Session:         adminSession,
		Raft:            &uiRaftReader{node: node},
		Analytics:       analyticsEngine,
		AuditLog:        auditLog,
		AuditStore:      persistentAudit,
		DrainController: extra.fanoutAdapter,
		StartTime:       time.Now(),
	})
	if err != nil {
		return nil, fmt.Errorf("create admin ui: %w", err)
	}

	internalAddr := envOr("FLARON_INTERNAL_ADDR", fmt.Sprintf("127.0.0.1:%d", cluster.DefaultInternalPort))
	mux := http.NewServeMux()

	knownNodes := cluster.NodeIDListerFunc(func(id string) bool {
		return node.KnownNodeIDSet().ContainsNodeID(id)
	})

	joinRateLimiter := cluster.NewIPRateLimiter(10, time.Minute)
	joinAuditor := &clusterJoinAuditor{log: auditLog, store: persistentAudit}
	joinHandler := cluster.NewJoinHandler(node).
		WithJoinToken(os.Getenv("FLARON_JOIN_TOKEN")).
		WithLogger(logger.With("component", "join-handler"))
	joinChain := cluster.JoinAuditMiddleware(
		joinRateLimiter.Middleware(joinHandler),
		joinAuditor,
	)
	registerChain := cluster.RequireClusterPeerCN(
		joinRateLimiter.Middleware(
			cluster.NewRegisterHandler(node).WithLogger(logger.With("component", "register-handler")),
		),
		knownNodes,
	)

	certHandler := cluster.RequireClusterPeerCN(
		acme.NewCertHandler(cs, acme.WithCertSovereignty(extra.nodeID, &storeCertSovereigntyChecker{store: node.Store()})),
		knownNodes,
	)
	var internalDelegatedIssueHandler http.Handler
	if acmeMgr != nil {
		internalDelegatedIssueHandler = cluster.RequireClusterPeerCN(acmeMgr.NewDelegatedIssueHandler(), knownNodes)
	}
	var internalDNSChallengeHandler http.Handler
	if extra.acmeLocalChallenge != nil {
		internalDNSChallengeHandler = cluster.RequireClusterPeerCN(acme.NewDNSChallengeRelayHandler(extra.acmeLocalChallenge, node), knownNodes)
	}
	var internalHTTP01ChallengeHandler http.Handler
	if extra.acmeLocalHTTP01Challenge != nil {
		internalHTTP01ChallengeHandler = cluster.RequireClusterPeerCN(
			acme.NewHTTP01ChallengeRelayHandler(
				extra.acmeLocalHTTP01Challenge,
				node,
				acme.WithHTTP01RelayDomainCheck(func(domain string) bool {
					if _, ok := node.Store().LookupDomainWithWildcard(domain); ok {
						return true
					}
					if _, ok := node.Store().GetCertMeta(domain); ok {
						return true
					}
					if gs := node.Store().GetGlobalSettings(); gs != nil && strings.EqualFold(strings.TrimSpace(gs.AdminHost), domain) {
						return true
					}
					return false
				}),
				acme.WithHTTP01RelaySovereignty(&storeCertSovereigntyChecker{store: node.Store()}),
			),
			knownNodes,
		)
	}
	var internalTorStatusHandler http.Handler
	var internalTorKeyHandler http.Handler
	if extra.torMgr != nil {
		internalTorStatusHandler = cluster.RequireClusterPeerCN(http.HandlerFunc(extra.torMgr.ServeInternalStatus), knownNodes)
		internalTorKeyHandler = cluster.RequireClusterPeerCN(http.HandlerFunc(extra.torMgr.ServeInternalKey), knownNodes)
	}
	internalPurgeHandler := cluster.RequireClusterPeerCN(
		cache.NewInternalPurgeHandler(extra.localPurge, extra.localPurgeAll),
		knownNodes,
	)
	internalDrainHandler := cluster.RequireClusterPeerCN(
		cache.NewInternalDrainHandler(extra.nodeID, extra.isDraining, drainFn),
		knownNodes,
	)
	internalAnalyticsHandler := cluster.RequireClusterPeerCN(
		analytics.NewInternalAnalyticsHandler(analyticsEngine),
		knownNodes,
	)
	internalSecurityEventsHandler := cluster.RequireClusterPeerCN(
		analytics.NewInternalSecurityEventsHandler(analyticsEngine),
		knownNodes,
	)
	internalSecuritySummaryHandler := cluster.RequireClusterPeerCN(
		analytics.NewInternalSecuritySummaryHandler(analyticsEngine),
		knownNodes,
	)
	internalRLDeltasHandler := cluster.RequireClusterPeerCN(
		newInternalRLDeltasHandler(extra.clusterRL),
		knownNodes,
	)
	internalOriginCAsRejectedHandler := cluster.RequireClusterPeerCN(
		newInternalOriginCAsRejectedHandler(extra.originCATrust),
		knownNodes,
	)
	internalOriginCAsClearHandler := cluster.RequireClusterPeerCN(
		newInternalOriginCAsClearHandler(extra.originCATrust),
		knownNodes,
	)
	internalCORSLearnedHandler := cluster.RequireClusterPeerCN(
		newInternalCORSLearnedHandler(extra.corsLearner),
		knownNodes,
	)
	internalCORSClearHandler := cluster.RequireClusterPeerCN(
		newInternalCORSClearHandler(extra.corsLearner),
		knownNodes,
	)
	var internalCometBlobHandler http.Handler
	var internalCometStatsHandler http.Handler
	var internalCometPurgeHandler http.Handler
	if extra.cometMgr != nil {
		internalCometBlobHandler = cluster.RequireClusterPeerCN(http.HandlerFunc(extra.cometMgr.ServeInternalBlob), knownNodes)
		internalCometStatsHandler = cluster.RequireClusterPeerCN(http.HandlerFunc(extra.cometMgr.ServeInternalStats), knownNodes)
		internalCometPurgeHandler = cluster.RequireClusterPeerCN(http.HandlerFunc(extra.cometMgr.ServeInternalPurge), knownNodes)
	}
	var internalDNSRRLStatsHandler http.Handler
	if extra.dnsHandler != nil {
		internalDNSRRLStatsHandler = cluster.RequireClusterPeerCN(newInternalDNSRRLStatsHandler(extra.dnsHandler), knownNodes)
	}
	var internalHaloMutateHandler http.Handler
	if extra.haloMutator != nil {
		internalHaloMutateHandler = cluster.RequireClusterPeerCN(halo.NewInternalMutateHandler(extra.haloMutator), knownNodes)
	}
	var internalHaloKeyHandler http.Handler
	if extra.haloDEKMgr != nil {
		internalHaloKeyHandler = cluster.RequireClusterPeerCN(http.HandlerFunc(extra.haloDEKMgr.ServeInternalKey), knownNodes)
	}

	if pf := node.PeerFilter(); pf != nil {
		joinChain = pf.SilentDropHTTPMiddleware(joinChain)
		registerChain = pf.SilentDropHTTPMiddleware(registerChain)
		certHandler = pf.SilentDropHTTPMiddleware(certHandler)
		internalPurgeHandler = pf.SilentDropHTTPMiddleware(internalPurgeHandler)
		internalDrainHandler = pf.SilentDropHTTPMiddleware(internalDrainHandler)
		internalAnalyticsHandler = pf.SilentDropHTTPMiddleware(internalAnalyticsHandler)
		internalSecurityEventsHandler = pf.SilentDropHTTPMiddleware(internalSecurityEventsHandler)
		internalSecuritySummaryHandler = pf.SilentDropHTTPMiddleware(internalSecuritySummaryHandler)
		internalRLDeltasHandler = pf.SilentDropHTTPMiddleware(internalRLDeltasHandler)
		internalOriginCAsRejectedHandler = pf.SilentDropHTTPMiddleware(internalOriginCAsRejectedHandler)
		internalOriginCAsClearHandler = pf.SilentDropHTTPMiddleware(internalOriginCAsClearHandler)
		internalCORSLearnedHandler = pf.SilentDropHTTPMiddleware(internalCORSLearnedHandler)
		internalCORSClearHandler = pf.SilentDropHTTPMiddleware(internalCORSClearHandler)
		if internalCometBlobHandler != nil {
			internalCometBlobHandler = pf.SilentDropHTTPMiddleware(internalCometBlobHandler)
			internalCometStatsHandler = pf.SilentDropHTTPMiddleware(internalCometStatsHandler)
			internalCometPurgeHandler = pf.SilentDropHTTPMiddleware(internalCometPurgeHandler)
		}
		if internalDNSRRLStatsHandler != nil {
			internalDNSRRLStatsHandler = pf.SilentDropHTTPMiddleware(internalDNSRRLStatsHandler)
		}
		if internalDelegatedIssueHandler != nil {
			internalDelegatedIssueHandler = pf.SilentDropHTTPMiddleware(internalDelegatedIssueHandler)
		}
		if internalDNSChallengeHandler != nil {
			internalDNSChallengeHandler = pf.SilentDropHTTPMiddleware(internalDNSChallengeHandler)
		}
		if internalHTTP01ChallengeHandler != nil {
			internalHTTP01ChallengeHandler = pf.SilentDropHTTPMiddleware(internalHTTP01ChallengeHandler)
		}
		if internalTorStatusHandler != nil {
			internalTorStatusHandler = pf.SilentDropHTTPMiddleware(internalTorStatusHandler)
		}
		if internalTorKeyHandler != nil {
			internalTorKeyHandler = pf.SilentDropHTTPMiddleware(internalTorKeyHandler)
		}
		if internalHaloMutateHandler != nil {
			internalHaloMutateHandler = pf.SilentDropHTTPMiddleware(internalHaloMutateHandler)
		}
		if internalHaloKeyHandler != nil {
			internalHaloKeyHandler = pf.SilentDropHTTPMiddleware(internalHaloKeyHandler)
		}
	}

	mux.Handle("/internal/join", joinChain)
	mux.Handle("/internal/cluster/register", registerChain)
	mux.Handle(cache.InternalCachePurgePath, internalPurgeHandler)
	mux.Handle(cache.InternalNodeDrainPath, internalDrainHandler)
	mux.Handle(analytics.InternalAnalyticsPath, internalAnalyticsHandler)
	mux.Handle(analytics.InternalSecurityEventsPath, internalSecurityEventsHandler)
	mux.Handle(analytics.InternalSecuritySummaryPath, internalSecuritySummaryHandler)
	mux.Handle(internalRLDeltasPath, internalRLDeltasHandler)
	mux.Handle("GET "+internalOriginCAsRejectedPath, internalOriginCAsRejectedHandler)
	mux.Handle("DELETE "+internalOriginCAsRejectedPath+"/{fingerprint}", internalOriginCAsClearHandler)
	mux.Handle("GET "+internalCORSLearnedPath, internalCORSLearnedHandler)
	mux.Handle("DELETE "+internalCORSLearnedPath, internalCORSClearHandler)
	if internalCometBlobHandler != nil {
		mux.Handle("GET "+comet.InternalBlobPath, internalCometBlobHandler)
		mux.Handle("HEAD "+comet.InternalBlobPath, internalCometBlobHandler)
		mux.Handle("GET "+comet.InternalStatsPath, internalCometStatsHandler)
		mux.Handle("POST "+comet.InternalPurgePath, internalCometPurgeHandler)
	}
	if internalDNSRRLStatsHandler != nil {
		mux.Handle("GET "+internalDNSRRLStatsPath, internalDNSRRLStatsHandler)
	}
	if internalDelegatedIssueHandler != nil {
		mux.Handle("POST "+acme.InternalDelegatedIssuePath, internalDelegatedIssueHandler)
	}
	if internalDNSChallengeHandler != nil {
		mux.Handle("POST "+acme.InternalDNSChallengePath, internalDNSChallengeHandler)
	}
	if internalHTTP01ChallengeHandler != nil {
		mux.Handle("POST "+acme.InternalHTTP01ChallengePath, internalHTTP01ChallengeHandler)
	}
	if internalTorStatusHandler != nil {
		mux.Handle("GET "+tor.InternalStatusPath, internalTorStatusHandler)
	}
	if internalTorKeyHandler != nil {
		mux.Handle("GET "+tor.InternalKeysPrefix+"{id}", internalTorKeyHandler)
		mux.Handle("PUT "+tor.InternalKeysPrefix+"{id}", internalTorKeyHandler)
		mux.Handle("DELETE "+tor.InternalKeysPrefix+"{id}", internalTorKeyHandler)
	}
	if internalHaloMutateHandler != nil {
		mux.Handle("POST "+halo.InternalMutatePath, internalHaloMutateHandler)
	}
	if internalHaloKeyHandler != nil {
		mux.Handle("GET "+halo.InternalKeysPrefix+"{realmId}", internalHaloKeyHandler)
		mux.Handle("PUT "+halo.InternalKeysPrefix+"{realmId}", internalHaloKeyHandler)
		mux.Handle("DELETE "+halo.InternalKeysPrefix+"{realmId}", internalHaloKeyHandler)
		mux.Handle("POST "+halo.InternalKeysPrefix+"{realmId}/generate", internalHaloKeyHandler)
	}
	mux.Handle("PUT /certs/{domain}", certHandler)
	mux.Handle("GET /certs/{domain}", certHandler)
	mux.Handle("GET /certs/{domain}/fingerprint", certHandler)
	mux.Handle("/health", healthHandler)
	mux.Handle("/metrics", metrics.Handler(metricsReg))

	as := &adminSetup{
		mux:        mux,
		addr:       internalAddr,
		auth:       adminAuthSvc,
		session:    adminSession,
		metricsReg: metricsReg,
		apiMux:     adminAPIHandler.Routes(),
		middleware: adminMiddleware,
		uiRoutes:   adminUI.Routes(),
		peerFilter: node.PeerFilter(),
	}

	if clusterTLS != nil {
		tc, err := cluster.LoadTLSConfig(*clusterTLS)
		if err != nil {
			return nil, fmt.Errorf("load internal server TLS: %w", err)
		}
		as.tlsConfig = tc
	}

	return as, nil
}

func setupOptionalServices(g *errgroup.Group, ctx context.Context, mux *http.ServeMux, adminAuth *admin.Service, node *cluster.Node, logger *slog.Logger, geoReader *dns.GeoReader, asnReader *analytics.ASNReader, metricsReg *prometheus.Registry, nodeID string, analyticsEngine *analytics.Engine) (*optionalServices, error) {
	svcs := &optionalServices{}
	gs := node.Store().GetGlobalSettings()
	localEdge, _ := node.Store().GetEdgeNode(nodeID)

	speedEnabled := envOr("ENABLE_SPEED_PROBES", "true") == "true"
	if localEdge != nil {
		speedEnabled = resolveTriState(localEdge.SpeedProbesEnabled, speedEnabled)
	}
	if speedEnabled || envOr("ENABLE_SPEED_PROBES", "true") == "true" {
		speedGate := &atomic.Bool{}
		speedGate.Store(speedEnabled)
		var geoCountryFn func(net.IP) string
		if geoReader != nil {
			geoCountryFn = func(ip net.IP) string {
				if res := geoReader.Lookup(ip); res != nil {
					return res.CountryCode
				}
				return ""
			}
		}
		var asnLookupFn func(net.IP) uint
		if asnReader != nil {
			asnLookupFn = func(ip net.IP) uint {
				return asnReader.Lookup(ip).ASN
			}
		}
		speedRunner := speed.NewRunner(speed.Config{
			EdgeLocation:     nodeID,
			GeoCountryLookup: geoCountryFn,
			ASNLookup:        asnLookupFn,
		})
		svcs.speedRunner = speedRunner
		svcs.speedGate = speedGate
		g.Go(func() error {
			speedRunner.Start(ctx)
			return nil
		})
		mux.Handle("/speed/", gatedHTTPHandler(speedGate, speedRunner.ResultsHandler()))
		logger.Info("speed probes initialized", "enabled", speedEnabled)
	}

	rumEnabled := envOr("ENABLE_RUM_COLLECTION", "true") == "true"
	if localEdge != nil {
		rumEnabled = resolveTriState(localEdge.RumCollectionEnabled, rumEnabled)
	}
	var rumGeo rum.GeoResolver
	if geoReader != nil {
		rumGeo = &rumGeoAdapter{geo: geoReader}
	}
	rumRec := &rumRecorderAdapter{engine: analyticsEngine}
	rumHandler, rumErr := rum.NewHandler(rum.Config{
		Geo:          rumGeo,
		Recorder:     rumRec,
		PageRecorder: rumRec,
		EdgeID:       nodeID,
		AllowedEdges: func(edge string) bool {
			if edge == nodeID {
				return true
			}
			_, ok := node.Store().GetEdgeNode(edge)
			return ok
		},
		Registry:        metricsReg,
		RateLimitPerIP:  60,
		RateLimitWindow: time.Minute,
		Logger:          logger.With("component", "rum"),
	})
	if rumErr != nil {
		return nil, fmt.Errorf("create rum handler: %w", rumErr)
	}
	rumGate := &atomic.Bool{}
	rumGate.Store(rumEnabled)
	svcs.rumGate = rumGate
	svcs.rumHandler = rumHandler
	gatedRUM := gatedHTTPHandler(rumGate, rumHandler)
	mux.Handle("POST /probe/report", gatedRUM)
	mux.Handle("OPTIONS /probe/report", gatedRUM)
	logger.Info("rum collection initialized", "enabled", rumEnabled)

	webrtcEnabled := envOr("ENABLE_WEBRTC_PROBES", "true") == "true"
	if localEdge != nil {
		webrtcEnabled = resolveTriState(localEdge.WebrtcProbesEnabled, webrtcEnabled)
	}
	if webrtcEnabled || envOr("ENABLE_WEBRTC_PROBES", "true") == "true" {
		webrtcPort := 10000
		if v := os.Getenv("FLARON_WEBRTC_UDP_PORT"); v != "" {
			if p, pErr := strconv.Atoi(v); pErr == nil {
				webrtcPort = p
			}
		}
		webrtcSub, webrtcErr := webrtcpkg.New(webrtcpkg.Config{
			EdgeID:   nodeID,
			UDPPort:  webrtcPort,
			PublicIP: envOr("FLARON_PUBLIC_IP", ""),
			Logger:   logger.With("component", "webrtc"),
		})
		if webrtcErr != nil {
			return nil, fmt.Errorf("create webrtc subsystem: %w", webrtcErr)
		}
		webrtcGate := &atomic.Bool{}
		webrtcGate.Store(webrtcEnabled)
		svcs.webrtcSub = webrtcSub
		svcs.webrtcGate = webrtcGate
		g.Go(func() error {
			return webrtcSub.Start(ctx)
		})
		mux.Handle("/webrtc/probe", gatedHTTPHandler(webrtcGate, webrtcSub.SignalingHandler()))
		mux.Handle("/webrtc/health", gatedHTTPHandler(webrtcGate, webrtcSub.HealthHandler()))
		logger.Info("webrtc probes initialized", "udp_port", webrtcPort, "enabled", webrtcEnabled)
	}

	fetchEnabled := envOr("ENABLE_FETCH_PROXY", "true") == "true"
	if localEdge != nil {
		fetchEnabled = resolveTriState(localEdge.FetchProxyEnabled, fetchEnabled)
	}
	fetchHandler := fetchproxy.NewHandler(fetchproxy.Config{
		Validator:        &fetchProxyKeyValidator{auth: adminAuth, store: node.Store()},
		AllowedHosts:     fetchproxy.ParseAllowedHosts(effectiveFetchAllowedHosts(gs)),
		MaxResponseBytes: effectiveFetchMaxResponseBytes(gs),
		Disabled:         !fetchEnabled,
		Logger:           logger.With("component", "fetchproxy"),
	})
	svcs.fetchHandler = fetchHandler
	mux.Handle("POST /fetch", fetchHandler)
	logger.Info("fetch proxy initialized", "enabled", fetchEnabled)

	return svcs, nil
}

// setupNebulaDist wires the Nebula asset distribution plane onto an
// already-constructed internal mux. It registers the blob serving handler behind the
// cluster peer CN check, constructs a Puller with an mTLS-configured HTTP
// client, wires the FSM nebula deployment callback to drive background
// pulls, and schedules worker pool start/shutdown on the errgroup.
func setupNebulaDist(g *errgroup.Group, ctx context.Context, mux *http.ServeMux, node *cluster.Node, nodeID string, store *nebulastore.Store, logger *slog.Logger, clusterTLS *cluster.TLSConfig) (*nebuladist.Puller, error) {
	httpClient, err := clusterHTTPClient(clusterTLS)
	if err != nil {
		return nil, fmt.Errorf("nebula dist http client: %w", err)
	}

	distLogger := logger.With("component", "nebula-dist")
	puller := nebuladist.New(store, httpClient, node, nebuladist.Options{
		Logger: distLogger,
		AllowDeploy: func(d *pb.NebulaDeployment) bool {
			if d == nil || d.SiteId == "" {
				return true
			}
			eff := node.Store().ResolveEffectiveSovereignty(d.SiteId)
			if !eff.StrictCacheResidency() {
				return true
			}
			allowed, _ := node.Store().IsNodeIDCompliantForDomain(d.SiteId, nodeID)
			return allowed
		},
	})

	node.FSM().SetNebulaChangeFunc(puller.OnDeploy)

	handler := nebuladist.NewHandler(store, distLogger)
	knownNodes := cluster.NodeIDListerFunc(func(id string) bool {
		return node.KnownNodeIDSet().ContainsNodeID(id)
	})
	nebuladist.Register(mux, cluster.RequireClusterPeerCN(handler, knownNodes))

	puller.Start(ctx)
	g.Go(func() error {
		<-ctx.Done()
		puller.Shutdown()
		return nil
	})

	gc := nebula.NewGC(node.Store(), node, nebula.GCConfig{
		Logger: logger.With("component", "nebula-gc"),
	})
	node.FSM().SetNebulaGCFunc(func(siteID string, hashes []string) {
		for _, h := range hashes {
			if err := store.Delete(h); err != nil {
				logger.Warn("nebula gc: failed to delete blob",
					"site", siteID, "hash", h, "err", err)
			}
		}
	})
	gc.Start(ctx)
	g.Go(func() error {
		<-ctx.Done()
		gc.Shutdown()
		return nil
	})

	logger.Info("nebula dist enabled")
	return puller, nil
}

func collectExtraPorts(node *cluster.Node) []int32 {
	seen := make(map[int32]struct{})
	for _, dc := range node.Store().ListDomains() {
		for _, ep := range dc.ExtraPorts {
			seen[ep.Port] = struct{}{}
		}
	}
	ports := make([]int32, 0, len(seen))
	for p := range seen {
		ports = append(ports, p)
	}
	return ports
}

func deriveKey(secret, purpose string) []byte {
	h := sha256.New()
	h.Write([]byte(purpose))
	h.Write([]byte{0}) // separator
	h.Write([]byte(secret))
	sum := h.Sum(nil)
	return sum
}

// resolveShieldSecret derives the HMAC signing key for Shield auth and PoW
// cookies from FLARON_SHIELD_SECRET when set, falling back to FLARON_NODE_SECRET.
// This lets clusters with per-node cert encryption keys share Shield cookies across edges.
func resolveShieldSecret(nodeSecret string) []byte {
	if s := os.Getenv("FLARON_SHIELD_SECRET"); s != "" {
		return deriveKey(s, "shield")
	}
	return deriveKey(nodeSecret, "shield")
}

// resolveGossipSecret derives the AES-256 encryption key for Plasma memberlist
// gossip from true secret material (FLARON_GOSSIP_SECRET -> FLARON_ADMIN_SECRET
// -> FLARON_NODE_SECRET), never from public certificates such as FLARON_CA_CERT.
func resolveGossipSecret(nodeSecret string) []byte {
	if s := strings.TrimSpace(os.Getenv("FLARON_GOSSIP_SECRET")); s != "" {
		return deriveKey(s, "plasma-gossip")
	}
	if s := strings.TrimSpace(os.Getenv("FLARON_ADMIN_SECRET")); s != "" {
		return deriveKey(s, "plasma-gossip")
	}
	if s := strings.TrimSpace(nodeSecret); s != "" {
		return deriveKey(s, "plasma-gossip")
	}
	return nil
}

// newPeerFilterFromEnv constructs the cluster PeerFilter configured via
// FLARON_PEER_ALLOWLIST_ENABLED (default true) and seeded with static self IPs
// and bootstrap FLARON_PEERS addresses.
func newPeerFilterFromEnv(logger *slog.Logger) *cluster.PeerFilter {
	enabled := envOr("FLARON_PEER_ALLOWLIST_ENABLED", "true") != "false"
	pf := cluster.NewPeerFilter(cluster.PeerFilterConfig{
		Enabled: enabled,
		Logger:  logger.With("component", "peer-filter"),
	})
	for _, envKey := range []string{
		"FLARON_PUBLIC_IP",
		"FLARON_PUBLIC_IPV6",
		"FLARON_RAFT_ADVERTISE",
		"FLARON_GOSSIP_ADVERTISE",
	} {
		if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
			pf.AddStaticAddr(v)
		}
	}
	if peers := os.Getenv("FLARON_PEERS"); peers != "" {
		for _, peer := range strings.Split(peers, ",") {
			if p := strings.TrimSpace(peer); p != "" {
				pf.AddStaticAddr(p)
			}
		}
	}
	return pf
}

func nodeIDHash(id string) uint64 {
	h := sha256.Sum256([]byte(id))
	return uint64(h[0])<<8 | uint64(h[1])
}

// resolveClusterTLS reads FLARON_TLS_CERT, FLARON_TLS_KEY, and FLARON_CA_CERT
// and returns the cluster TLS config, or an error if the configuration is
// incomplete or missing. This is the fail-closed entry point for F5.1: a
// partial configuration is a fatal misconfiguration, and an empty
// configuration is only tolerated when FLARON_CLUSTER_INSECURE=true is set
// explicitly, which emits a prominent startup warning.
//
// Callers MUST check the error and fail fast. A nil return with a nil error
// is only returned when insecure mode has been explicitly opted into.
func resolveClusterTLS(logger *slog.Logger) (*cluster.TLSConfig, error) {
	certFile := os.Getenv("FLARON_TLS_CERT")
	keyFile := os.Getenv("FLARON_TLS_KEY")
	caFile := os.Getenv("FLARON_CA_CERT")

	if certFile != "" && keyFile != "" && caFile != "" {
		return &cluster.TLSConfig{
			CertFile: certFile,
			KeyFile:  keyFile,
			CAFile:   caFile,
		}, nil
	}

	if certFile != "" || keyFile != "" || caFile != "" {
		missing := make([]string, 0, 3)
		if certFile == "" {
			missing = append(missing, "FLARON_TLS_CERT")
		}
		if keyFile == "" {
			missing = append(missing, "FLARON_TLS_KEY")
		}
		if caFile == "" {
			missing = append(missing, "FLARON_CA_CERT")
		}
		return nil, fmt.Errorf("partial cluster TLS configuration: missing %s (all of FLARON_TLS_CERT, FLARON_TLS_KEY, FLARON_CA_CERT must be set together)", strings.Join(missing, ", "))
	}

	if os.Getenv("FLARON_CLUSTER_INSECURE") == "true" {
		logger.Warn("========================================================================")
		logger.Warn("FLARON CLUSTER RUNNING WITHOUT mTLS — FLARON_CLUSTER_INSECURE=true")
		logger.Warn("Raft transport and internal HTTP listener will accept plaintext peers.")
		logger.Warn("This is NEVER safe on a multi-node or network-reachable deployment.")
		logger.Warn("Set FLARON_TLS_CERT, FLARON_TLS_KEY, and FLARON_CA_CERT to enable mTLS.")
		logger.Warn("========================================================================")
		return nil, nil
	}

	return nil, fmt.Errorf("cluster TLS is required: set FLARON_TLS_CERT, FLARON_TLS_KEY, and FLARON_CA_CERT, or set FLARON_CLUSTER_INSECURE=true to opt out (not recommended)")
}

// clusterHTTPClient returns an *http.Client configured with mTLS when tlsCfg
// is non-nil, or a plain client with timeout when the cluster has been
// explicitly opted into insecure mode.
func clusterHTTPClient(tlsCfg *cluster.TLSConfig) (*http.Client, error) {
	client := &http.Client{Timeout: 30 * time.Second}
	if tlsCfg == nil {
		return client, nil
	}
	tc, err := cluster.LoadTLSConfig(*tlsCfg)
	if err != nil {
		return nil, fmt.Errorf("load cluster HTTP client TLS: %w", err)
	}
	client.Transport = &http.Transport{TLSClientConfig: tc}
	return client, nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envInt64(key string, fallback int64) int64 {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}

func envInt64AllowZero(key string, fallback int64) int64 {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return fallback
	}
	return n
}

// shieldMetricsObserver maps Shield decision callbacks to Prometheus counters
// registered on metrics.Collector.
func shieldMetricsObserver(c *metrics.Collector) shield.DecisionObserver {
	if c == nil {
		return nil
	}
	return func(_ string, action, reason string) {
		switch action {
		case "drop":
			c.IncShieldRequests("drop")
		case "rate_limit":
			c.IncShieldRequests("ratelimit")
		case "pow_challenge":
			c.IncShieldRequests("challenge")
		case "auth_bypass":
			c.IncShieldRequests("auth_bypass")
		case "pow_pass":
			c.IncShieldRequests("pass")
		case "pow_issued":
			c.IncShieldPoW("issued")
		case "pow_verify":
			if reason == "passed" {
				c.IncShieldPoW("passed")
			} else {
				c.IncShieldPoW("failed")
			}
		case "verify_session":
			switch reason {
			case "ok":
				c.IncShieldAuthVerify("valid")
			case "throttled":
				c.IncShieldAuthVerify("rate_limited")
			default:
				c.IncShieldAuthVerify("invalid")
			}
		}
	}
}
