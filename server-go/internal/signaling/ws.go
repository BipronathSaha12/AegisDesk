package signaling

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	wsGUID         = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	OpContinuation = 0x0
	OpText         = 0x1
	OpBinary       = 0x2
	OpClose        = 0x8
	OpPing         = 0x9
	OpPong         = 0xA

	MaxWSFrameBytes = 65536
)

// WSConn is a minimal, zero-dependency RFC 6455 WebSocket connection wrapper.
type WSConn struct {
	conn net.Conn
	br   *bufio.Reader
	wmu  sync.Mutex
}

func UpgradeWS(w http.ResponseWriter, r *http.Request, allowedOrigins ...string) (*WSConn, error) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "websocket upgrade required", http.StatusUpgradeRequired)
		return nil, errors.New("missing websocket upgrade header")
	}
	if len(allowedOrigins) > 0 {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin != "" {
			matched := false
			for _, allowed := range allowedOrigins {
				if strings.EqualFold(origin, strings.TrimSpace(allowed)) {
					matched = true
					break
				}
			}
			if !matched {
				http.Error(w, "origin not allowed", http.StatusForbidden)
				return nil, errors.New("websocket origin rejected")
			}
		}
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key == "" {
		http.Error(w, "missing Sec-WebSocket-Key", http.StatusBadRequest)
		return nil, errors.New("missing Sec-WebSocket-Key")
	}

	h := sha1.New()
	h.Write([]byte(key + wsGUID))
	accept := base64.StdEncoding.EncodeToString(h.Sum(nil))

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return nil, errors.New("http.Hijacker unsupported")
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}

	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := rw.WriteString(resp); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := rw.Flush(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &WSConn{conn: conn, br: rw.Reader}, nil
}

func (c *WSConn) RemoteAddr() net.Addr {
	return c.conn.RemoteAddr()
}

func (c *WSConn) Close() error {
	return c.conn.Close()
}

// ReadFrame reads a single WebSocket message frame (supporting fragmented continuation)
// with a bounded read deadline to prevent Slowloris socket exhaustion.
func (c *WSConn) ReadFrame() (byte, []byte, error) {
	var assembled []byte
	var firstOp byte

	for {
		_ = c.conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		var hdr [2]byte
		if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
			return 0, nil, err
		}
		fin := (hdr[0] & 0x80) != 0
		op := hdr[0] & 0x0F
		masked := (hdr[1] & 0x80) != 0
		plen := uint64(hdr[1] & 0x7F)

		if plen == 126 {
			var ext [2]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return 0, nil, err
			}
			plen = uint64(binary.BigEndian.Uint16(ext[:]))
		} else if plen == 127 {
			var ext [8]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return 0, nil, err
			}
			plen = binary.BigEndian.Uint64(ext[:])
		}

		if plen > MaxWSFrameBytes || uint64(len(assembled))+plen > MaxWSFrameBytes {
			return 0, nil, errors.New("websocket frame exceeds maximum allowed size")
		}

		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(c.br, maskKey[:]); err != nil {
				return 0, nil, err
			}
		}

		payload := make([]byte, plen)
		if _, err := io.ReadFull(c.br, payload); err != nil {
			return 0, nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i%4]
			}
		}

		switch op {
		case OpPing:
			_ = c.WriteFrame(OpPong, payload)
			continue
		case OpPong:
			continue
		case OpClose:
			return OpClose, payload, io.EOF
		}

		if firstOp == 0 {
			firstOp = op
		}
		assembled = append(assembled, payload...)
		if fin {
			return firstOp, assembled, nil
		}
	}
}

func (c *WSConn) WriteFrame(opcode byte, payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(15 * time.Second))

	n := len(payload)
	var header [10]byte
	header[0] = 0x80 | (opcode & 0x0F)
	hLen := 2
	switch {
	case n <= 125:
		header[1] = byte(n)
	case n <= 65535:
		header[1] = 126
		binary.BigEndian.PutUint16(header[2:4], uint16(n))
		hLen = 4
	default:
		header[1] = 127
		binary.BigEndian.PutUint64(header[2:10], uint64(n))
		hLen = 10
	}

	if _, err := c.conn.Write(header[:hLen]); err != nil {
		return err
	}
	if n > 0 {
		if _, err := c.conn.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func (c *WSConn) WriteText(msg []byte) error   { return c.WriteFrame(OpText, msg) }
func (c *WSConn) WriteBinary(msg []byte) error { return c.WriteFrame(OpBinary, msg) }
