package internal_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aegisdesk/server-go/internal/auth"
	"github.com/aegisdesk/server-go/internal/ratelimit"
	"github.com/aegisdesk/server-go/internal/registry"
	"github.com/aegisdesk/server-go/internal/relay"
	"github.com/aegisdesk/server-go/internal/signaling"
)

func signRegistration(priv ed25519.PrivateKey, deviceID uint32, ts int64) []byte {
	msg := make([]byte, 0, len("AEGIS_REGISTER_V1")+12)
	msg = append(msg, []byte("AEGIS_REGISTER_V1")...)
	var buf [12]byte
	binary.BigEndian.PutUint32(buf[0:4], deviceID)
	binary.BigEndian.PutUint64(buf[4:12], uint64(ts))
	msg = append(msg, buf[:]...)
	return ed25519.Sign(priv, msg)
}

func TestRegistryPreventsSpoofingAndHijack(t *testing.T) {
	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)
	idA, err := registry.DeriveDeviceID(pubA)
	if err != nil {
		t.Fatalf("derive id: %v", err)
	}
	now := time.Now()
	sigA := signRegistration(privA, idA, now.Unix())

	store := registry.NewStore()
	if err := store.Bind(idA, pubA, sigA, now.Unix(), now); err != nil {
		t.Fatalf("expected valid bind, got %v", err)
	}

	// Attacker tries to claim idA using pubB
	sigB := signRegistration(privB, idA, now.Unix())
	if err := store.Bind(idA, pubB, sigB, now.Unix(), now); err == nil {
		t.Fatalf("expected spoofed registration to fail")
	}
}

func TestRelayTokenValidationAndExpiry(t *testing.T) {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	svc, err := auth.NewTokenService(secret)
	if err != nil {
		t.Fatalf("token service: %v", err)
	}

	curTime := time.Unix(1700000000, 0)
	svc.WithClock(func() time.Time { return curTime })

	tokStr, tok, err := svc.Issue(42, 100000001, 100000002, 30*time.Second, 1024*1024)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	verified, err := svc.Verify(tokStr)
	if err != nil || verified.SessionID != tok.SessionID {
		t.Fatalf("verify failed: %v", err)
	}

	// Tamper signature
	bad := tokStr[:len(tokStr)-2] + "AA"
	if _, err := svc.Verify(bad); err != auth.ErrInvalidSig {
		t.Fatalf("expected ErrInvalidSig, got %v", err)
	}

	// Advance clock past TTL
	curTime = curTime.Add(31 * time.Second)
	if _, err := svc.Verify(tokStr); err != auth.ErrExpiredToken {
		t.Fatalf("expected ErrExpiredToken, got %v", err)
	}
}

func TestRateLimiterExponentialBackoff(t *testing.T) {
	cur := time.Unix(1700000000, 0)
	lim := ratelimit.NewLimiter(5, 1, 2*time.Second, 60*time.Second)
	lim.WithClock(func() time.Time { return cur })

	key := ratelimit.DeviceKey(123456789)
	lim.RecordFailure(key)
	lim.RecordFailure(key)
	b1 := lim.RecordFailure(key) // 3rd fail => 2s
	b2 := lim.RecordFailure(key) // 4th fail => 4s
	if b1 != 2*time.Second || b2 != 4*time.Second {
		t.Fatalf("unexpected backoff progression: %v, %v", b1, b2)
	}
	if ok, _ := lim.Allow(key); ok {
		t.Fatalf("expected request blocked during backoff")
	}
	cur = cur.Add(5 * time.Second)
	if ok, _ := lim.Allow(key); !ok {
		t.Fatalf("expected request allowed after backoff")
	}
}

func TestUDPRelayZeroKnowledgeForwarding(t *testing.T) {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	svc, _ := auth.NewTokenService(secret)
	tokStr, _, _ := svc.Issue(777, 111111111, 222222222, time.Minute, 1024*1024)

	rel, err := relay.NewUDPRelay("127.0.0.1:0", svc)
	if err != nil {
		t.Fatalf("udp relay: %v", err)
	}
	defer rel.Close()

	// Create peer B UDP socket to receive forwarded opaque packet
	peerBConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("peer B listen: %v", err)
	}
	defer peerBConn.Close()
	peerBAddr := peerBConn.LocalAddr().(*net.UDPAddr)
	peerAAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41001}

	buildRelayPkt := func(senderID uint32, opaque []byte) []byte {
		out := make([]byte, 2+len(tokStr)+4+len(opaque))
		binary.BigEndian.PutUint16(out[0:2], uint16(len(tokStr)))
		copy(out[2:], tokStr)
		binary.BigEndian.PutUint32(out[2+len(tokStr):], senderID)
		copy(out[2+len(tokStr)+4:], opaque)
		return out
	}

	buildOpaque := func(ciphertext []byte) []byte {
		pkt := make([]byte, 20+len(ciphertext))
		binary.BigEndian.PutUint16(pkt[0:2], 0x4147)
		pkt[2] = 1
		pkt[3] = 2
		binary.BigEndian.PutUint32(pkt[4:8], 777)
		binary.BigEndian.PutUint64(pkt[8:16], 1)
		binary.BigEndian.PutUint16(pkt[16:18], uint16(len(ciphertext)))
		copy(pkt[20:], ciphertext)
		return pkt
	}

	// Register peer B endpoint via keepalive packet
	rel.ProcessPacket(buildRelayPkt(222222222, buildOpaque([]byte("opaque_keepalive"))), peerBAddr)

	// Peer A sends opaque Noise ciphertext; relay forwards exact opaque bytes to peer B
	opaqueCipher := buildOpaque([]byte("encrypted_noise_chacha_poly_payload"))
	if forwarded := rel.ProcessPacket(buildRelayPkt(111111111, opaqueCipher), peerAAddr); !forwarded {
		t.Fatalf("expected packet forwarded to peer B")
	}

	_ = peerBConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	recv := make([]byte, 256)
	n, _, err := peerBConn.ReadFromUDP(recv)
	if err != nil {
		t.Fatalf("peer B read: %v", err)
	}
	if !bytes.Equal(recv[:n], opaqueCipher) {
		t.Fatalf("relay altered opaque packet")
	}
}

func TestHubOriginPinningTrustedProxyAndMetrics(t *testing.T) {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	svc, _ := auth.NewTokenService(secret)
	reg := registry.NewStore()
	lim := ratelimit.NewLimiter(10, 2, time.Second, time.Minute)
	hub := signaling.NewHub(reg, svc, lim, "127.0.0.1:3479", "127.0.0.1:3478")
	if err := hub.SetSecurityPolicy([]string{"https://app.aegisdesk.local"}, []string{"10.0.0.0/8"}); err != nil {
		t.Fatalf("policy: %v", err)
	}

	// Untrusted client cannot spoof X-Forwarded-For
	rUntrusted := httptest.NewRequest(http.MethodGet, "/ws", nil)
	rUntrusted.RemoteAddr = "203.0.113.5:1234"
	rUntrusted.Header.Set("X-Forwarded-For", "198.51.100.99")
	if got := hub.ClientIP(rUntrusted); got != "203.0.113.5" {
		t.Fatalf("expected untrusted XFF ignored, got %s", got)
	}

	// Trusted proxy X-Forwarded-For is honored (right-to-left resists client spoofed prefix)
	rTrusted := httptest.NewRequest(http.MethodGet, "/ws", nil)
	rTrusted.RemoteAddr = "10.1.2.3:443"
	rTrusted.Header.Set("X-Forwarded-For", "1.2.3.4, 198.51.100.99, 10.9.8.7")
	if got := hub.ClientIP(rTrusted); got != "198.51.100.99" {
		t.Fatalf("expected trusted right-most untrusted XFF honored, got %s", got)
	}

	// Disallowed Origin receives 403 Forbidden
	rBadOrigin := httptest.NewRequest(http.MethodGet, "/ws", nil)
	rBadOrigin.Header.Set("Upgrade", "websocket")
	rBadOrigin.Header.Set("Origin", "https://evil.example")
	rBadOrigin.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	w := httptest.NewRecorder()
	hub.ServeHTTP(w, rBadOrigin)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for bad origin, got %d", w.Code)
	}

	// /metrics exposes Prometheus counters including origin rejection
	rw := httptest.NewRecorder()
	hub.ServeHTTP(rw, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(rw.Body.String(), "aegis_origin_rejections_total 1") {
		t.Fatalf("expected origin rejection counter in metrics: %s", rw.Body.String())
	}
}
