package registry

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"sync"
	"time"
)

var (
	ErrInvalidDeviceID    = errors.New("device ID does not match public key derivation")
	ErrInvalidPublicKey   = errors.New("invalid Ed25519 public key length")
	ErrInvalidSignature   = errors.New("invalid registration signature")
	ErrTimestampSkew      = errors.New("registration timestamp outside allowed skew")
	ErrDeviceIDCollision  = errors.New("device ID already bound to a different public key")
)

const MaxTimestampSkew = 120 * time.Second

// DeriveDeviceID deterministically maps an Ed25519 public key to a 9-digit locator [100_000_000..999_999_999].
func DeriveDeviceID(pubKey []byte) (uint32, error) {
	if len(pubKey) != ed25519.PublicKeySize {
		return 0, ErrInvalidPublicKey
	}
	h := sha256.New()
	h.Write([]byte("AEGIS_DEVICE_ID_V1"))
	h.Write(pubKey)
	digest := h.Sum(nil)
	raw := binary.BigEndian.Uint64(digest[:8])
	return 100_000_000 + uint32(raw%900_000_000), nil
}

// VerifyRegistration checks DeviceID derivation, timestamp freshness, and Ed25519 signature.
func VerifyRegistration(deviceID uint32, pubKey, sig []byte, timestampUnix int64, now time.Time) error {
	if len(pubKey) != ed25519.PublicKeySize {
		return ErrInvalidPublicKey
	}
	expectedID, err := DeriveDeviceID(pubKey)
	if err != nil {
		return err
	}
	if expectedID != deviceID {
		return ErrInvalidDeviceID
	}

	diff := math.Abs(float64(now.UTC().Unix() - timestampUnix))
	if diff > MaxTimestampSkew.Seconds() {
		return ErrTimestampSkew
	}

	msg := make([]byte, 0, len("AEGIS_REGISTER_V1")+4+8)
	msg = append(msg, []byte("AEGIS_REGISTER_V1")...)
	var buf [12]byte
	binary.BigEndian.PutUint32(buf[0:4], deviceID)
	binary.BigEndian.PutUint64(buf[4:12], uint64(timestampUnix))
	msg = append(msg, buf[:]...)

	if !ed25519.Verify(ed25519.PublicKey(pubKey), msg, sig) {
		return ErrInvalidSignature
	}
	return nil
}

type BindingRecord struct {
	DeviceID  uint32
	PubKey    []byte
	LastSeen  time.Time
}

// Store keeps in-memory bindings from 9-digit Device IDs to Ed25519 public keys
// to reject mid-flight Device ID hijacking attempts.
type Store struct {
	mu      sync.RWMutex
	records map[uint32]BindingRecord
}

func NewStore() *Store {
	return &Store{records: make(map[uint32]BindingRecord)}
}

func (s *Store) Bind(deviceID uint32, pubKey, sig []byte, timestampUnix int64, now time.Time) error {
	if err := VerifyRegistration(deviceID, pubKey, sig, timestampUnix, now); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.records[deviceID]; ok {
		if !bytes.Equal(existing.PubKey, pubKey) {
			return ErrDeviceIDCollision
		}
	}
	cp := make([]byte, len(pubKey))
	copy(cp, pubKey)
	s.records[deviceID] = BindingRecord{
		DeviceID: deviceID,
		PubKey:   cp,
		LastSeen: now.UTC(),
	}
	return nil
}

func (s *Store) Lookup(deviceID uint32) (BindingRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.records[deviceID]
	return rec, ok
}
