package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/aegisdesk/server-go/internal/auth"
	"github.com/aegisdesk/server-go/internal/ratelimit"
	"github.com/aegisdesk/server-go/internal/registry"
	"github.com/aegisdesk/server-go/internal/relay"
	"github.com/aegisdesk/server-go/internal/signaling"
)

func main() {
	httpAddr := flag.String("http-addr", ":8080", "Signaling & WS relay listen address")
	udpRelayAddr := flag.String("udp-relay-addr", ":3479", "Zero-knowledge UDP relay listen address")
	stunAddr := flag.String("stun-addr", ":3478", "STUN UDP endpoint reflector listen address")
	flag.Parse()

	secretHex := os.Getenv("AEGIS_RELAY_SECRET_HEX")
	var secret []byte
	if secretHex != "" {
		decoded, err := hex.DecodeString(secretHex)
		if err != nil || len(decoded) < 32 {
			log.Fatalf("AEGIS_RELAY_SECRET_HEX must be at least 64 hex chars (32 bytes)")
		}
		secret = decoded
	} else {
		secret = make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			log.Fatalf("failed to generate ephemeral HMAC secret: %v", err)
		}
		log.Println("WARN: generated ephemeral relay HMAC secret (set AEGIS_RELAY_SECRET_HEX for multi-instance)")
	}

	tokens, err := auth.NewTokenService(secret)
	if err != nil {
		log.Fatalf("token service init: %v", err)
	}
	reg := registry.NewStore()
	limiter := ratelimit.NewLimiter(20, 4, 2*time.Second, 5*time.Minute)

	udpRel, err := relay.NewUDPRelay(*udpRelayAddr, tokens)
	if err != nil {
		log.Fatalf("udp relay init: %v", err)
	}
	defer udpRel.Close()

	stunRef, err := relay.NewStunReflector(*stunAddr)
	if err != nil {
		log.Fatalf("stun reflector init: %v", err)
	}
	defer stunRef.Close()

	hub := signaling.NewHub(reg, tokens, limiter, udpRel.LocalAddr(), stunRef.LocalAddr())
	srv := &http.Server{
		Addr:              *httpAddr,
		Handler:           hub,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		log.Printf("STUN reflector listening on %s", stunRef.LocalAddr())
		_ = stunRef.Serve()
	}()
	go func() {
		log.Printf("Zero-knowledge UDP relay listening on %s", udpRel.LocalAddr())
		_ = udpRel.Serve()
	}()
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			limiter.Prune(15 * time.Minute)
		}
	}()
	go func() {
		log.Printf("Signaling & WS relay listening on %s", *httpAddr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http server error: %v", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}
