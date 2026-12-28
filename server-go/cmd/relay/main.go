package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/aegisdesk/server-go/internal/auth"
	"github.com/aegisdesk/server-go/internal/ratelimit"
	"github.com/aegisdesk/server-go/internal/registry"
	"github.com/aegisdesk/server-go/internal/relay"
	"github.com/aegisdesk/server-go/internal/signaling"
	"github.com/aegisdesk/server-go/internal/storage"
)

func main() {
	defaultHTTPAddr := ":8080"
	if port := strings.TrimSpace(os.Getenv("PORT")); port != "" {
		if strings.HasPrefix(port, ":") {
			defaultHTTPAddr = port
		} else {
			defaultHTTPAddr = ":" + port
		}
	}
	httpAddr := flag.String("http-addr", defaultHTTPAddr, "Signaling & WS relay listen address")
	udpRelayAddr := flag.String("udp-relay-addr", ":3479", "Encrypted UDP relay listen address")
	stunAddr := flag.String("stun-addr", ":3478", "STUN UDP endpoint reflector listen address")
	tlsCert := flag.String("tls-cert", os.Getenv("AEGIS_TLS_CERT"), "TLS certificate PEM path for native wss:// / https://")
	tlsKey := flag.String("tls-key", os.Getenv("AEGIS_TLS_KEY"), "TLS private key PEM path for native wss:// / https://")
	allowedOrigins := flag.String("allowed-origins", os.Getenv("AEGIS_ALLOWED_ORIGINS"), "Comma-separated WebSocket Origin allowlist")
	trustedProxies := flag.String("trusted-proxies", os.Getenv("AEGIS_TRUSTED_PROXIES"), "Comma-separated trusted reverse-proxy CIDRs")
	redisAddr := flag.String("redis-addr", os.Getenv("AEGIS_REDIS_ADDR"), "Optional Redis host:port for distributed state")
	flag.Parse()

	secretHex := strings.TrimSpace(os.Getenv("AEGIS_RELAY_SECRET_HEX"))
	secretRaw := strings.TrimSpace(os.Getenv("AEGIS_RELAY_SECRET"))
	var secret []byte
	if secretHex != "" {
		decoded, err := hex.DecodeString(secretHex)
		if err != nil || len(decoded) < 32 {
			log.Fatalf("AEGIS_RELAY_SECRET_HEX must be at least 64 hex chars (32 bytes)")
		}
		secret = decoded
	} else if secretRaw != "" {
		sum := sha256.Sum256([]byte("AEGIS_RELAY_SECRET_V1:" + secretRaw))
		secret = sum[:]
	} else {
		secret = make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			log.Fatalf("failed to generate ephemeral HMAC secret: %v", err)
		}
		log.Println("WARN: generated ephemeral relay HMAC secret (set AEGIS_RELAY_SECRET_HEX or AEGIS_RELAY_SECRET for multi-instance)")
	}

	tokens, err := auth.NewTokenService(secret)
	if err != nil {
		log.Fatalf("token service init: %v", err)
	}

	var redisClient *storage.RedisClient
	if strings.TrimSpace(*redisAddr) != "" {
		rc, err := storage.NewRedisClient(strings.TrimSpace(*redisAddr))
		if err != nil {
			log.Fatalf("redis connection failed (%s): %v", *redisAddr, err)
		}
		defer rc.Close()
		redisClient = rc
		log.Printf("Distributed Redis state enabled at %s", *redisAddr)
	}

	var reg *registry.Store
	if redisClient != nil {
		reg = registry.NewStoreWithRedis(redisClient)
	} else {
		reg = registry.NewStore()
	}

	limiter := ratelimit.NewLimiter(20, 4, 2*time.Second, 5*time.Minute)
	if redisClient != nil {
		limiter.WithRedis(redisClient)
	}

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
	origins := splitNonEmpty(*allowedOrigins)
	if len(origins) == 0 {
		log.Println("WARN: AEGIS_ALLOWED_ORIGINS / -allowed-origins is empty; set explicit origins in production to pin browser WebSockets")
	}
	if err := hub.SetSecurityPolicy(origins, splitNonEmpty(*trustedProxies)); err != nil {
		log.Fatalf("invalid security policy: %v", err)
	}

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
		log.Printf("Encrypted UDP relay listening on %s", udpRel.LocalAddr())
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
		if *tlsCert != "" && *tlsKey != "" {
			log.Printf("TLS Signaling & WSS relay listening on https://%s", *httpAddr)
			if err := srv.ListenAndServeTLS(*tlsCert, *tlsKey); err != nil && err != http.ErrServerClosed {
				log.Fatalf("https server error: %v", err)
			}
		} else {
			log.Printf("Signaling & WS relay listening on http://%s (use TLS flags or reverse proxy for wss://)", *httpAddr)
			if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatalf("http server error: %v", err)
			}
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}

func splitNonEmpty(csv string) []string {
	var out []string
	for _, p := range strings.Split(csv, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
