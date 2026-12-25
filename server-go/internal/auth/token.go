package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrMalformedToken = errors.New("malformed relay token")
	ErrInvalidSig     = errors.New("invalid relay token signature")
	ErrExpiredToken   = errors.New("relay token expired")
	ErrPeerMismatch   = errors.New("relay token peer mismatch")
)

// RelayToken grants short-lived, bandwidth-capped permission to forward opaque encrypted packets.
type RelayToken struct {
	TokenID        string `json:"tid"`
	SessionID      uint32 `json:"sid"`
	SrcDeviceID    uint32 `json:"src"`
	DstDeviceID    uint32 `json:"dst"`
	IssuedAtUnix   int64  `json:"iat"`
	ExpiresAtUnix  int64  `json:"exp"`
	MaxBytesPerSec int64  `json:"bps"`
}

// TokenService signs and verifies relay tokens using HMAC-SHA256.
type TokenService struct {
	secret []byte
	nowFn  func() time.Time
}

func NewTokenService(secret []byte) (*TokenService, error) {
	if len(secret) < 32 {
		return nil, errors.New("relay token HMAC secret must be at least 32 bytes")
	}
	cp := make([]byte, len(secret))
	copy(cp, secret)
	return &TokenService{secret: cp, nowFn: time.Now}, nil
}

// WithClock overrides time source for deterministic testing.
func (s *TokenService) WithClock(fn func() time.Time) {
	s.nowFn = fn
}

func (s *TokenService) Issue(sessionID, srcID, dstID uint32, ttl time.Duration, maxBps int64) (string, RelayToken, error) {
	if ttl <= 0 {
		ttl = 2 * time.Minute
	} else if ttl > 30*time.Minute {
		ttl = 30 * time.Minute
	}
	if maxBps <= 0 {
		maxBps = 2 * 1024 * 1024 // 2 MiB/s default relay cap per session
	}
	var tidBytes [12]byte
	if _, err := rand.Read(tidBytes[:]); err != nil {
		return "", RelayToken{}, err
	}
	now := s.nowFn().UTC()
	tok := RelayToken{
		TokenID:        base64.RawURLEncoding.EncodeToString(tidBytes[:]),
		SessionID:      sessionID,
		SrcDeviceID:    srcID,
		DstDeviceID:    dstID,
		IssuedAtUnix:   now.Unix(),
		ExpiresAtUnix:  now.Add(ttl).Unix(),
		MaxBytesPerSec: maxBps,
	}
	payload, err := json.Marshal(tok)
	if err != nil {
		return "", RelayToken{}, err
	}
	encPayload := base64.RawURLEncoding.EncodeToString(payload)
	sig := s.sign(encPayload)
	return fmt.Sprintf("%s.%s", encPayload, sig), tok, nil
}

func (s *TokenService) Verify(rawToken string) (RelayToken, error) {
	parts := strings.Split(rawToken, ".")
	if len(parts) != 2 {
		return RelayToken{}, ErrMalformedToken
	}
	expectedSig := s.sign(parts[0])
	if !hmac.Equal([]byte(parts[1]), []byte(expectedSig)) {
		return RelayToken{}, ErrInvalidSig
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return RelayToken{}, ErrMalformedToken
	}
	var tok RelayToken
	if err := json.Unmarshal(payload, &tok); err != nil {
		return RelayToken{}, ErrMalformedToken
	}
	nowUnix := s.nowFn().UTC().Unix()
	if nowUnix > tok.ExpiresAtUnix {
		return RelayToken{}, ErrExpiredToken
	}
	return tok, nil
}

func (s *TokenService) sign(data string) string {
	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte("AEGIS_RELAY_TOKEN_V1:"))
	mac.Write([]byte(data))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
