package webrtc

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/webrtc/v4"
)

const (
	defaultUDPPort           = 10000
	defaultConnectionTimeout = 30 * time.Second
	defaultGatherTimeout     = 10 * time.Second
	maxSignalingBody         = 64 << 10 // 64KB
	maxActiveConnections     = 256
)

type SignalRequest struct {
	SDP  string `json:"sdp"`
	Type string `json:"type"`
}

type SignalResponse struct {
	SDP  string `json:"sdp"`
	Type string `json:"type"`
}

type Config struct {
	EdgeID            string
	UDPPort           int
	PublicIP          string
	Logger            *slog.Logger
	ConnectionTimeout time.Duration
}

type Subsystem struct {
	api                    *webrtc.API
	edgeID                 string
	logger                 *slog.Logger
	connectionTimeoutNanos atomic.Int64

	activeConnections atomic.Int64
	totalProbes       atomic.Uint64

	udpListener *net.UDPConn

	mu              sync.Mutex
	peerConnections map[*webrtc.PeerConnection]struct{}
}

func New(cfg Config) (*Subsystem, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.ConnectionTimeout == 0 {
		cfg.ConnectionTimeout = defaultConnectionTimeout
	}

	udpListener, err := net.ListenUDP("udp", &net.UDPAddr{Port: cfg.UDPPort})
	if err != nil {
		return nil, fmt.Errorf("listen udp :%d: %w", cfg.UDPPort, err)
	}

	mux := ice.NewUDPMuxDefault(ice.UDPMuxParams{UDPConn: udpListener})

	se := webrtc.SettingEngine{}
	se.SetICEUDPMux(mux)

	if cfg.PublicIP != "" {
		if err := se.SetICEAddressRewriteRules(webrtc.ICEAddressRewriteRule{
			External:        []string{cfg.PublicIP},
			AsCandidateType: webrtc.ICECandidateTypeHost,
			Mode:            webrtc.ICEAddressRewriteReplace,
		}); err != nil {
			_ = udpListener.Close()
			return nil, fmt.Errorf("set ice address rewrite rules: %w", err)
		}
	}

	api := webrtc.NewAPI(webrtc.WithSettingEngine(se))

	s := &Subsystem{
		api:             api,
		edgeID:          cfg.EdgeID,
		logger:          cfg.Logger,
		udpListener:     udpListener,
		peerConnections: make(map[*webrtc.PeerConnection]struct{}),
	}
	s.connectionTimeoutNanos.Store(int64(cfg.ConnectionTimeout))
	return s, nil
}

// SetConnectionTimeout updates the WebRTC probe connection timeout live.
func (s *Subsystem) SetConnectionTimeout(d time.Duration) {
	if d <= 0 {
		d = defaultConnectionTimeout
	}
	s.connectionTimeoutNanos.Store(int64(d))
}

// Start blocks until ctx is cancelled, then closes all connections and the UDP listener.
func (s *Subsystem) Start(ctx context.Context) error {
	s.logger.Info("webrtc subsystem started",
		"edge_id", s.edgeID,
		"udp_addr", s.udpListener.LocalAddr().String(),
	)

	<-ctx.Done()

	s.logger.Info("webrtc subsystem shutting down")

	s.mu.Lock()
	pcs := make([]*webrtc.PeerConnection, 0, len(s.peerConnections))
	for pc := range s.peerConnections {
		pcs = append(pcs, pc)
	}
	s.mu.Unlock()

	for _, pc := range pcs {
		_ = pc.Close()
	}

	_ = s.udpListener.Close()
	return nil
}

// ActiveConnections returns the current number of active WebRTC connections.
func (s *Subsystem) ActiveConnections() int64 {
	return s.activeConnections.Load()
}

// TotalProbes returns the total number of probe connections handled.
func (s *Subsystem) TotalProbes() uint64 {
	return s.totalProbes.Load()
}

func (s *Subsystem) SignalingHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			setCORSHeaders(w)
			w.WriteHeader(http.StatusOK)
			return
		}

		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}

		setCORSHeaders(w)

		if s.activeConnections.Load() >= maxActiveConnections {
			http.Error(w, "too many connections", http.StatusServiceUnavailable)
			return
		}

		var req SignalRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxSignalingBody)).Decode(&req); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}

		if req.SDP == "" {
			http.Error(w, "missing SDP", http.StatusBadRequest)
			return
		}

		offer := webrtc.SessionDescription{
			Type: webrtc.SDPTypeOffer,
			SDP:  req.SDP,
		}

		pc, err := s.api.NewPeerConnection(webrtc.Configuration{})
		if err != nil {
			s.logger.Error("failed to create peer connection", "error", err)
			http.Error(w, "peer connection failed", http.StatusInternalServerError)
			return
		}

		s.trackConnection(pc)
		s.totalProbes.Add(1)

		s.setupDataChannelHandlers(pc)

		if err := pc.SetRemoteDescription(offer); err != nil {
			s.logger.Error("failed to set remote description", "error", err)
			s.removeConnection(pc)
			_ = pc.Close()
			http.Error(w, "invalid SDP", http.StatusBadRequest)
			return
		}

		answer, err := pc.CreateAnswer(nil)
		if err != nil {
			s.logger.Error("failed to create answer", "error", err)
			s.removeConnection(pc)
			_ = pc.Close()
			http.Error(w, "signaling failed", http.StatusInternalServerError)
			return
		}

		gatherComplete := webrtc.GatheringCompletePromise(pc)

		if err := pc.SetLocalDescription(answer); err != nil {
			s.logger.Error("failed to set local description", "error", err)
			s.removeConnection(pc)
			_ = pc.Close()
			http.Error(w, "signaling failed", http.StatusInternalServerError)
			return
		}

		select {
		case <-gatherComplete:
		case <-time.After(defaultGatherTimeout):
			s.logger.Warn("ICE gathering timed out")
			s.removeConnection(pc)
			_ = pc.Close()
			http.Error(w, "ICE gathering timeout", http.StatusGatewayTimeout)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(SignalResponse{
			SDP:  pc.LocalDescription().SDP,
			Type: pc.LocalDescription().Type.String(),
		})

		// Auto-close after timeout
		timeout := time.Duration(s.connectionTimeoutNanos.Load())
		if timeout <= 0 {
			timeout = defaultConnectionTimeout
		}
		go func() {
			timer := time.NewTimer(timeout)
			defer timer.Stop()
			<-timer.C

			if pc.ConnectionState() != webrtc.PeerConnectionStateClosed {
				s.logger.Debug("closing stale connection", "edge_id", s.edgeID)
				s.removeConnection(pc)
				_ = pc.Close()
			}
		}()
	})
}

func (s *Subsystem) HealthHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "ok",
			"edge":   s.edgeID,
			"active": s.activeConnections.Load(),
			"total":  s.totalProbes.Load(),
		})
	})
}

func (s *Subsystem) setupDataChannelHandlers(pc *webrtc.PeerConnection) {
	startTime := time.Now()

	pc.OnConnectionStateChange(func(state webrtc.PeerConnectionState) {
		s.logger.Debug("connection state changed",
			"edge_id", s.edgeID,
			"state", state.String(),
		)
		if state == webrtc.PeerConnectionStateFailed ||
			state == webrtc.PeerConnectionStateDisconnected ||
			state == webrtc.PeerConnectionStateClosed {
			s.removeConnection(pc)
		}
	})

	pc.OnDataChannel(func(dc *webrtc.DataChannel) {
		dc.OnMessage(func(msg webrtc.DataChannelMessage) {
			switch dc.Label() {
			case "latency", "throughput":
				_ = dc.SendText(string(msg.Data))
			case "control":
				s.handleControlMessage(dc, msg.Data, startTime)
			}
		})
	})
}

func (s *Subsystem) handleControlMessage(dc *webrtc.DataChannel, data []byte, startTime time.Time) {
	var msg map[string]any
	if err := json.Unmarshal(data, &msg); err != nil {
		return
	}

	cmd, _ := msg["cmd"].(string)
	switch cmd {
	case "get_stats":
		statsJSON, _ := json.Marshal(map[string]any{
			"cmd":  "stats",
			"edge": s.edgeID,
			"stats": map[string]any{
				"duration_ms": float64(time.Since(startTime).Milliseconds()),
			},
		})
		_ = dc.Send(statsJSON)

	case "ping":
		ts, _ := msg["ts"].(float64)
		response, _ := json.Marshal(map[string]any{
			"cmd": "pong",
			"ts":  ts,
		})
		_ = dc.Send(response)
	}
}

func (s *Subsystem) trackConnection(pc *webrtc.PeerConnection) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.peerConnections[pc] = struct{}{}
	s.activeConnections.Add(1)
}

func (s *Subsystem) removeConnection(pc *webrtc.PeerConnection) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.peerConnections[pc]; ok {
		delete(s.peerConnections, pc)
		s.activeConnections.Add(-1)
	}
}

func setCORSHeaders(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
}
