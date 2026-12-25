package signaling

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aegisdesk/server-go/internal/auth"
	"github.com/aegisdesk/server-go/internal/ratelimit"
	"github.com/aegisdesk/server-go/internal/registry"
)

const MaxBinaryRelayFrame = 65535

type peerConn struct {
	deviceID uint32
	pubKey   []byte
	ip       string
	ws       *WSConn
}

type activeRelaySession struct {
	sessionID uint32
	srcID     uint32
	dstID     uint32
	expiresAt time.Time
	bytesSent int64
	windowAt  time.Time
	maxBps    int64
}

// Hub manages stateless signaling, ICE/UDP endpoint exchange, zero-knowledge WS relay,
// Origin pinning, trusted-proxy IP extraction, and Prometheus metrics.
type Hub struct {
	mu             sync.RWMutex
	peers          map[uint32]*peerConn
	sessions       map[uint32]*activeRelaySession
	registry       *registry.Store
	tokens         *auth.TokenService
	limiter        *ratelimit.Limiter
	udpRelay       string
	stunAddr       string
	allowedOrigins []string
	trustedProxies []*net.IPNet

	relayBytesTotal     atomic.Uint64
	rateLimitBlocks     atomic.Uint64
	authFailures        atomic.Uint64
	originRejections    atomic.Uint64
}

func NewHub(reg *registry.Store, tokens *auth.TokenService, limiter *ratelimit.Limiter, udpRelayAddr, stunAddr string) *Hub {
	return &Hub{
		peers:    make(map[uint32]*peerConn),
		sessions: make(map[uint32]*activeRelaySession),
		registry: reg,
		tokens:   tokens,
		limiter:  limiter,
		udpRelay: udpRelayAddr,
		stunAddr: stunAddr,
	}
}

func (h *Hub) SetSecurityPolicy(allowedOrigins []string, trustedProxyCIDRs []string) error {
	var nets []*net.IPNet
	for _, raw := range trustedProxyCIDRs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if !strings.Contains(raw, "/") {
			if ip := net.ParseIP(raw); ip != nil {
				maskBits := 32
				if ip.To4() == nil {
					maskBits = 128
				}
				nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(maskBits, maskBits)})
				continue
			}
		}
		_, ipNet, err := net.ParseCIDR(raw)
		if err != nil {
			return err
		}
		nets = append(nets, ipNet)
	}
	h.mu.Lock()
	h.allowedOrigins = allowedOrigins
	h.trustedProxies = nets
	h.mu.Unlock()
	return nil
}

type signalMsg struct {
	Type         string `json:"type"`
	DeviceID     uint32 `json:"device_id,omitempty"`
	TargetID     uint32 `json:"target_id,omitempty"`
	SessionID    uint32 `json:"session_id,omitempty"`
	PubKeyB64    string `json:"pubkey_b64,omitempty"`
	SignatureB64 string `json:"sig_b64,omitempty"`
	Timestamp    int64  `json:"timestamp,omitempty"`
	DisplayName  string `json:"display_name,omitempty"`
	RelayToken   string `json:"relay_token,omitempty"`
	Candidate    string `json:"candidate,omitempty"`
	Reason       string `json:"reason,omitempty"`
	RetryAfterMs int64  `json:"retry_after_ms,omitempty"`
	UDPRelay     string `json:"udp_relay,omitempty"`
	STUNAddr     string `json:"stun_addr,omitempty"`
}

func (h *Hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/healthz":
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","service":"aegisdesk-signaling"}`))
	case "/metrics":
		h.serveMetrics(w)
	case "/ws":
		h.handleWS(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (h *Hub) serveMetrics(w http.ResponseWriter) {
	h.mu.RLock()
	peers := len(h.peers)
	sessions := len(h.sessions)
	h.mu.RUnlock()

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = fmt.Fprintf(w,
		"# TYPE aegis_peers_online gauge\naegis_peers_online %d\n"+
			"# TYPE aegis_sessions_active gauge\naegis_sessions_active %d\n"+
			"# TYPE aegis_relay_bytes_forwarded_total counter\naegis_relay_bytes_forwarded_total %d\n"+
			"# TYPE aegis_rate_limit_blocks_total counter\naegis_rate_limit_blocks_total %d\n"+
			"# TYPE aegis_auth_failures_total counter\naegis_auth_failures_total %d\n"+
			"# TYPE aegis_origin_rejections_total counter\naegis_origin_rejections_total %d\n",
		peers,
		sessions,
		h.relayBytesTotal.Load(),
		h.rateLimitBlocks.Load(),
		h.authFailures.Load(),
		h.originRejections.Load(),
	)
}

func isTrustedIP(ip net.IP, trusted []*net.IPNet) bool {
	if ip == nil {
		return false
	}
	for _, netw := range trusted {
		if netw.Contains(ip) {
			return true
		}
	}
	return false
}

func (h *Hub) ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	remoteIP := net.ParseIP(host)
	h.mu.RLock()
	trusted := h.trustedProxies
	h.mu.RUnlock()

	if isTrustedIP(remoteIP, trusted) {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			// Walk right-to-left skipping trusted proxy hops to resist client-spoofed headers.
			for i := len(parts) - 1; i >= 0; i-- {
				candStr := strings.TrimSpace(parts[i])
				candIP := net.ParseIP(candStr)
				if candIP != nil && !isTrustedIP(candIP, trusted) {
					return candStr
				}
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" && net.ParseIP(xri) != nil {
			return xri
		}
	}
	return host
}

func (h *Hub) handleWS(w http.ResponseWriter, r *http.Request) {
	ip := h.ClientIP(r)
	if ok, retry := h.limiter.Allow(ratelimit.IPKey(ip)); !ok {
		h.rateLimitBlocks.Add(1)
		w.Header().Set("Retry-After", "5")
		http.Error(w, "rate limited: retry after "+retry.String(), http.StatusTooManyRequests)
		return
	}

	h.mu.RLock()
	origins := h.allowedOrigins
	h.mu.RUnlock()

	ws, err := UpgradeWS(w, r, origins...)
	if err != nil {
		if strings.Contains(err.Error(), "origin") {
			h.originRejections.Add(1)
		}
		return
	}
	defer ws.Close()

	var self *peerConn
	defer func() {
		if self != nil {
			h.mu.Lock()
			if cur, ok := h.peers[self.deviceID]; ok && cur == self {
				delete(h.peers, self.deviceID)
			}
			h.mu.Unlock()
		}
	}()

	for {
		op, payload, err := ws.ReadFrame()
		if err != nil {
			return
		}
		if op == OpBinary {
			// Binary WebSocket relay packet:
			// [2B tokenLen][tokenUTF8][4B dstDeviceID_BE][AEGIS-WP/1 opaque ciphertext...]
			h.handleBinaryRelay(self, payload)
			continue
		}
		if op != OpText {
			continue
		}

		var msg signalMsg
		if err := json.Unmarshal(payload, &msg); err != nil {
			h.sendErr(ws, "invalid_json", 0)
			continue
		}

		switch msg.Type {
		case "register":
			peer := h.handleRegister(ws, ip, msg)
			if peer != nil {
				self = peer
			}
		case "connect_request":
			if self == nil {
				h.sendErr(ws, "unregistered", 0)
				continue
			}
			h.handleConnectRequest(self, msg)
		case "ice_candidate":
			if self == nil {
				continue
			}
			h.forwardSignal(self.deviceID, msg.TargetID, msg)
		case "auth_fail_report":
			if self == nil {
				continue
			}
			// Host reports failed viewer PIN/TOTP attempt so server enforces IP/target backoff.
			if msg.TargetID != 0 {
				h.authFailures.Add(1)
				h.limiter.RecordFailure(ratelimit.DeviceKey(self.deviceID))
				if target := h.getPeer(msg.TargetID); target != nil {
					h.limiter.RecordFailure(ratelimit.IPKey(target.ip))
				}
			}
		case "auth_success_report":
			if self != nil && msg.TargetID != 0 {
				h.limiter.ResetFailures(ratelimit.DeviceKey(self.deviceID))
				if target := h.getPeer(msg.TargetID); target != nil {
					h.limiter.ResetFailures(ratelimit.IPKey(target.ip))
				}
			}
		}
	}
}

func (h *Hub) handleRegister(ws *WSConn, ip string, msg signalMsg) *peerConn {
	pk, err := base64.StdEncoding.DecodeString(msg.PubKeyB64)
	if err != nil {
		h.sendErr(ws, "bad_pubkey_encoding", 0)
		return nil
	}
	sig, err := base64.StdEncoding.DecodeString(msg.SignatureB64)
	if err != nil {
		h.sendErr(ws, "bad_sig_encoding", 0)
		return nil
	}
	if err := h.registry.Bind(msg.DeviceID, pk, sig, msg.Timestamp, time.Now()); err != nil {
		h.limiter.RecordFailure(ratelimit.IPKey(ip))
		h.sendErr(ws, err.Error(), 0)
		return nil
	}

	peer := &peerConn{
		deviceID: msg.DeviceID,
		pubKey:   pk,
		ip:       ip,
		ws:       ws,
	}
	h.mu.Lock()
	oldPeer := h.peers[msg.DeviceID]
	h.peers[msg.DeviceID] = peer
	h.mu.Unlock()
	if oldPeer != nil && oldPeer.ws != nil && oldPeer.ws != ws {
		_ = oldPeer.ws.Close()
	}

	ack, _ := json.Marshal(signalMsg{
		Type:     "registered",
		DeviceID: msg.DeviceID,
		UDPRelay: h.udpRelay,
		STUNAddr: h.stunAddr,
	})
	_ = ws.WriteText(ack)
	return peer
}

func (h *Hub) handleConnectRequest(src *peerConn, msg signalMsg) {
	if ok, retry := h.limiter.Allow(ratelimit.IPKey(src.ip)); !ok {
		h.rateLimitBlocks.Add(1)
		h.sendErr(src.ws, "ip_rate_limited", retry.Milliseconds())
		return
	}
	if ok, retry := h.limiter.Allow(ratelimit.DeviceKey(msg.TargetID)); !ok {
		h.rateLimitBlocks.Add(1)
		h.sendErr(src.ws, "target_rate_limited", retry.Milliseconds())
		return
	}

	dst := h.getPeer(msg.TargetID)
	if dst == nil {
		h.sendErr(src.ws, "target_offline", 0)
		return
	}

	var sidBuf [4]byte
	if _, err := rand.Read(sidBuf[:]); err != nil {
		h.sendErr(src.ws, "internal_error", 0)
		return
	}
	sessionID := binary.BigEndian.Uint32(sidBuf[:])
	if sessionID == 0 {
		sessionID = 1
	}

	tokStr, tok, err := h.tokens.Issue(sessionID, src.deviceID, dst.deviceID, 30*time.Minute, 8*1024*1024)
	if err != nil {
		h.sendErr(src.ws, "token_issue_failed", 0)
		return
	}

	now := time.Now()
	h.mu.Lock()
	for sid, sess := range h.sessions {
		if now.After(sess.expiresAt) {
			delete(h.sessions, sid)
		}
	}
	h.sessions[sessionID] = &activeRelaySession{
		sessionID: sessionID,
		srcID:     src.deviceID,
		dstID:     dst.deviceID,
		expiresAt: time.Unix(tok.ExpiresAtUnix, 0),
		windowAt:  now,
		maxBps:    tok.MaxBytesPerSec,
	}
	h.mu.Unlock()

	// Notify viewer with relay token + host Ed25519 public key for pre-handshake pin comparison.
	toViewer, _ := json.Marshal(signalMsg{
		Type:       "session_ready",
		SessionID:  sessionID,
		TargetID:   dst.deviceID,
		PubKeyB64:  base64.StdEncoding.EncodeToString(dst.pubKey),
		RelayToken: tokStr,
		UDPRelay:   h.udpRelay,
		STUNAddr:   h.stunAddr,
	})
	_ = src.ws.WriteText(toViewer)

	// Notify host of incoming viewer connection (including viewer Ed25519 key and observed IP).
	toHost, _ := json.Marshal(signalMsg{
		Type:        "incoming_session",
		SessionID:   sessionID,
		DeviceID:    src.deviceID,
		PubKeyB64:   base64.StdEncoding.EncodeToString(src.pubKey),
		DisplayName: sanitizeName(msg.DisplayName),
		RelayToken:  tokStr,
		Candidate:   msg.Candidate,
	})
	_ = dst.ws.WriteText(toHost)
}

func (h *Hub) forwardSignal(fromID, targetID uint32, msg signalMsg) {
	now := time.Now()
	h.mu.RLock()
	var paired bool
	if msg.SessionID != 0 {
		if sess, ok := h.sessions[msg.SessionID]; ok && !now.After(sess.expiresAt) {
			paired = (sess.srcID == fromID && sess.dstID == targetID) ||
				(sess.srcID == targetID && sess.dstID == fromID)
		}
	}
	dst := h.peers[targetID]
	h.mu.RUnlock()
	if !paired || dst == nil {
		return
	}
	msg.DeviceID = fromID
	out, err := json.Marshal(msg)
	if err != nil {
		return
	}
	_ = dst.ws.WriteText(out)
}

// handleBinaryRelay routes opaque Noise-XX encrypted binary packets without decrypting.
// Wire format: [2B tokenLen BE][token][4B dstDeviceID BE][opaque AEGIS-WP/1 packet]
func (h *Hub) handleBinaryRelay(src *peerConn, frame []byte) {
	if src == nil || len(frame) < 8 || len(frame) > MaxBinaryRelayFrame {
		return
	}
	tLen := int(binary.BigEndian.Uint16(frame[0:2]))
	if tLen == 0 || len(frame) < 2+tLen+4 {
		return
	}
	rawTok := string(frame[2 : 2+tLen])
	tok, err := h.tokens.Verify(rawTok)
	if err != nil {
		return
	}
	dstID := binary.BigEndian.Uint32(frame[2+tLen : 2+tLen+4])
	if !((src.deviceID == tok.SrcDeviceID && dstID == tok.DstDeviceID) ||
		(src.deviceID == tok.DstDeviceID && dstID == tok.SrcDeviceID)) {
		return
	}

	opaquePayload := frame[2+tLen+4:]
	if len(opaquePayload) < 20 { // minimum AEGIS-WP/1 outer envelope header
		return
	}
	// Verify outer magic "AG" (0x4147) and session ID match without touching encrypted payload.
	if binary.BigEndian.Uint16(opaquePayload[0:2]) != 0x4147 {
		return
	}
	if binary.BigEndian.Uint32(opaquePayload[4:8]) != tok.SessionID {
		return
	}

	now := time.Now()
	h.mu.Lock()
	sess, ok := h.sessions[tok.SessionID]
	if !ok || now.After(sess.expiresAt) {
		if ok {
			delete(h.sessions, tok.SessionID)
		}
		h.mu.Unlock()
		return
	}
	if now.Sub(sess.windowAt) >= time.Second {
		sess.bytesSent = 0
		sess.windowAt = now
	}
	if sess.bytesSent+int64(len(opaquePayload)) > sess.maxBps {
		h.mu.Unlock()
		return
	}
	sess.bytesSent += int64(len(opaquePayload))
	dst := h.peers[dstID]
	h.mu.Unlock()

	if dst != nil {
		// Forward strictly the opaque AEGIS-WP/1 packet to the target peer.
		if err := dst.ws.WriteBinary(opaquePayload); err != nil {
			log.Printf("relay forward error to %09d: %v", dstID, err)
		} else {
			h.relayBytesTotal.Add(uint64(len(opaquePayload)))
		}
	}
}

func (h *Hub) getPeer(id uint32) *peerConn {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.peers[id]
}

func (h *Hub) sendErr(ws *WSConn, reason string, retryAfterMs int64) {
	b, _ := json.Marshal(signalMsg{
		Type:         "error",
		Reason:       reason,
		RetryAfterMs: retryAfterMs,
	})
	_ = ws.WriteText(b)
}

func sanitizeName(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 48 {
		return s[:48]
	}
	return s
}
