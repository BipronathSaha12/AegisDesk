package relay

import (
	"encoding/binary"
	"net"
	"sync"
	"time"

	"github.com/aegisdesk/server-go/internal/auth"
)

const MaxUDPPacketSize = 65535

type peerSlot struct {
	addr     *net.UDPAddr
	lastSeen time.Time
}

type udpSession struct {
	a, b      *peerSlot
	deviceA   uint32
	deviceB   uint32
	expiresAt time.Time
	bytes     int64
	winAt     time.Time
	maxBps    int64
}

// UDPRelay routes opaque encrypted AEGIS-WP/1 UDP packets when direct P2P hole punching is blocked.
// Packet format: [2B tokenLen BE][token][4B senderDeviceID BE][opaque AEGIS-WP/1 packet]
type UDPRelay struct {
	conn     *net.UDPConn
	tokens   *auth.TokenService
	mu       sync.Mutex
	sessions map[uint32]*udpSession
}

func NewUDPRelay(addr string, tokens *auth.TokenService) (*UDPRelay, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, err
	}
	return &UDPRelay{
		conn:     conn,
		tokens:   tokens,
		sessions: make(map[uint32]*udpSession),
	}, nil
}

func (r *UDPRelay) LocalAddr() string {
	return r.conn.LocalAddr().String()
}

func (r *UDPRelay) Close() error {
	return r.conn.Close()
}

func (r *UDPRelay) Serve() error {
	buf := make([]byte, MaxUDPPacketSize)
	for {
		n, srcAddr, err := r.conn.ReadFromUDP(buf)
		if err != nil {
			return err
		}
		r.ProcessPacket(buf[:n], srcAddr)
	}
}

// ProcessPacket validates the signed relay token and forwards only the opaque ciphertext payload.
func (r *UDPRelay) ProcessPacket(pkt []byte, srcAddr *net.UDPAddr) bool {
	if len(pkt) < 28 || len(pkt) > MaxUDPPacketSize {
		return false
	}
	tLen := int(binary.BigEndian.Uint16(pkt[0:2]))
	if tLen == 0 || len(pkt) < 2+tLen+4+20 {
		return false
	}
	rawTok := string(pkt[2 : 2+tLen])
	tok, err := r.tokens.Verify(rawTok)
	if err != nil {
		return false
	}
	senderID := binary.BigEndian.Uint32(pkt[2+tLen : 2+tLen+4])
	if senderID != tok.SrcDeviceID && senderID != tok.DstDeviceID {
		return false
	}

	opaque := pkt[2+tLen+4:]
	if binary.BigEndian.Uint16(opaque[0:2]) != 0x4147 || binary.BigEndian.Uint32(opaque[4:8]) != tok.SessionID {
		return false
	}

	now := time.Now()
	r.mu.Lock()
	sess, ok := r.sessions[tok.SessionID]
	if !ok {
		for sid, s := range r.sessions {
			if now.After(s.expiresAt) {
				delete(r.sessions, sid)
			}
		}
		sess = &udpSession{
			deviceA:   tok.SrcDeviceID,
			deviceB:   tok.DstDeviceID,
			expiresAt: time.Unix(tok.ExpiresAtUnix, 0),
			winAt:     now,
			maxBps:    tok.MaxBytesPerSec,
		}
		r.sessions[tok.SessionID] = sess
	} else if now.After(sess.expiresAt) {
		delete(r.sessions, tok.SessionID)
		r.mu.Unlock()
		return false
	}
	if now.Sub(sess.winAt) >= time.Second {
		sess.bytes = 0
		sess.winAt = now
	}
	if sess.bytes+int64(len(opaque)) > sess.maxBps {
		r.mu.Unlock()
		return false
	}
	sess.bytes += int64(len(opaque))

	var dstAddr *net.UDPAddr
	if senderID == sess.deviceA {
		sess.a = &peerSlot{addr: srcAddr, lastSeen: now}
		if sess.b != nil {
			dstAddr = sess.b.addr
		}
	} else {
		sess.b = &peerSlot{addr: srcAddr, lastSeen: now}
		if sess.a != nil {
			dstAddr = sess.a.addr
		}
	}
	r.mu.Unlock()

	if dstAddr != nil {
		_, _ = r.conn.WriteToUDP(opaque, dstAddr)
		return true
	}
	return false
}

// StunReflector implements lightweight UDP endpoint reflection for P2P NAT hole punching.
// Request:  "AGSTUN" (6 bytes) + 8-byte client nonce
// Response: "AGSTUNR" (7 bytes) + 8-byte nonce + UTF-8 "ip:port"
type StunReflector struct {
	conn *net.UDPConn
}

func NewStunReflector(addr string) (*StunReflector, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, err
	}
	return &StunReflector{conn: conn}, nil
}

func (s *StunReflector) LocalAddr() string { return s.conn.LocalAddr().String() }
func (s *StunReflector) Close() error      { return s.conn.Close() }

func (s *StunReflector) Serve() error {
	buf := make([]byte, 256)
	for {
		n, srcAddr, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			return err
		}
		if n >= 14 && string(buf[:6]) == "AGSTUN" {
			resp := make([]byte, 0, 64)
			resp = append(resp, []byte("AGSTUNR")...)
			resp = append(resp, buf[6:14]...)
			resp = append(resp, []byte(srcAddr.String())...)
			_, _ = s.conn.WriteToUDP(resp, srcAddr)
		}
	}
}
