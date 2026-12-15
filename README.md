# AegisDesk — Lightweight, Zero-Knowledge Remote Desktop Control System

AegisDesk is a CPU-first, cross-platform remote desktop architecture engineered for low-spec hardware (e.g., Intel Core i3, 8 GB RAM, integrated graphics, `< 50 MB` host agent RAM target) with true end-to-end encryption (`Noise_XX_25519_ChaChaPoly_BLAKE2s`), zero-knowledge Go signaling/relay, and a minimalist UI across desktop and tablet/browser viewers.

## Deliverables & Documentation

1. **System Architecture & Threat Model:** [docs/architecture-and-threat-model.md](docs/architecture-and-threat-model.md)
2. **Wire Protocol Specification:** [proto/wire-protocol.md](proto/wire-protocol.md) and C99 legacy header [proto/rdp_lite_proto.h](proto/rdp_lite_proto.h)
3. **Security & Performance Verification Checklist:** [docs/security-verification-checklist.md](docs/security-verification-checklist.md)

## Repository Layout

- **`host-rust/`** — Rust host agent (`tokio`, `quinn`/UDP, `snow` Noise-XX, `ed25519-dalek`, `argon2`, `zstd`, `lz4_flex`, optional `libvpx` FFI, Windows DXGI/GDI + Linux/macOS adapters, privilege-separated input worker, hash-chained audit log)
- **`server-go/`** — Stateless Go signaling server, STUN/ICE UDP endpoint reflector, signed HMAC-SHA256 relay tokens, per-IP/Device-ID rate limiter with exponential backoff, zero-knowledge UDP & WebSocket relay
- **`viewer-web/`** — Zero-install HTML5 Canvas + pure-JS `Noise_XX_25519_ChaChaPoly_BLAKE2s` viewer with clutter-free home screen, auto-hiding pill toolbar, tablet touch-to-trackpad / pinch-zoom / virtual keyboard, and chunked SHA-256 file transfer

## Quick Start (Direct Local/LAN WebSocket Mode)

### 1. Start the Rust Host Agent
On Windows (MSVC toolchain):
```powershell
cmd /c 'call "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat" && cd host-rust && cargo run --release --offline'
```
Optional flags: `--low-spec` (15 FPS cap, RGB565, wallpaper hide), `--synthetic` (synthetic frame generator), `--headless`, `--signaling ws://127.0.0.1:8080/ws`.

Note the printed **9-digit Device ID** and **One-Time PIN** (`ws://127.0.0.1:9001` direct bridge listens automatically).

### 2. Serve the Zero-Install Web Viewer
```powershell
cd viewer-web
python -m http.server 3000
```
Open `http://localhost:3000`, enter `ws://127.0.0.1:9001` in **Remote ID**, authorize with the **One-Time PIN**, and accept the host Consent Dialog. Press `Ctrl + Alt + Pause` on the host at any time to emergency-kill an active session.

### 3. Optional: Run the Go Signaling & Relay Server (Go 1.22+)
```powershell
cd server-go
go test -v ./internal/...
go run ./cmd/relay -http-addr :8080 -stun-addr :3478 -udp-relay-addr :3479
```

## Running Tests

- **Host Agent (Rust):** `cargo test --offline` inside `host-rust/`
- **Web Viewer (Node.js):** `npm test` inside `viewer-web/`
- **Signaling & Relay (Go):** `go test -v ./internal/...` inside `server-go/`
