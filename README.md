# AegisDesk — Lightweight, Zero-Knowledge Remote Desktop Control System

AegisDesk is a CPU-first, cross-platform remote desktop architecture engineered for low-spec hardware (e.g., Intel Core i3, 8 GB RAM, integrated graphics, `< 50 MB` host agent RAM target) with true end-to-end encryption (`Noise_XX_25519_ChaChaPoly_BLAKE2s`), zero-knowledge Go signaling/relay, a native pure-Rust desktop GUI (`eframe`/`egui` + `tray-icon`), and a zero-install HTML5 Canvas web viewer.

## Deliverables & Documentation

1. **System Architecture & Threat Model:** [docs/architecture-and-threat-model.md](docs/architecture-and-threat-model.md)
2. **Wire Protocol Specification:** [proto/wire-protocol.md](proto/wire-protocol.md) and C99 legacy header [proto/rdp_lite_proto.h](proto/rdp_lite_proto.h)
3. **Security & Performance Verification Checklist:** [docs/security-verification-checklist.md](docs/security-verification-checklist.md)

## Cargo Workspace & Repository Layout

```text
├── Cargo.toml                      # Rust Workspace root
├── crates/
│   ├── aegis-core/                 # Shared Noise_XX, Argon2id/TOTP, DPAPI, AEGIS-WP/1, 64x64 tile engine, audit log, file transfer
│   ├── aegis-host-agent/           # Headless host daemon & Windows Service (<50MB RAM), DXGI/GDI/X11/macOS capture & input, Local IPC
│   └── aegis-gui/                  # Native pure-Rust desktop GUI (eframe/egui + tray-icon + rfd + arboard + QUIC/WS viewer)
├── server-go/                      # Stateless Go signaling, STUN reflector, Redis backing, Prometheus /metrics, zero-knowledge relay
├── viewer-web/                     # Zero-install HTML5 Canvas + pure-JS Noise_XX web & tablet viewer
├── proto/                          # Binary wire spec + C99 header
└── docs/                           # Architecture, threat model & verification checklist
```

## Quick Start

### 1. Build Native Rust Desktop GUI & Host Agent
On Windows (MSVC toolchain):
```powershell
cmd /c 'call "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat" && cargo build --workspace --release --offline'
```
This produces two lightweight binaries in `target/release/`:
- **`aegisdesk.exe`** (`aegis-gui`): Launch directly for the AnyDesk-style native desktop GUI + System Tray. It auto-starts `aegisdesk-host.exe` over authenticated local Named Pipe / Unix Domain Socket IPC (`\\.\pipe\aegisdesk-ipc-<user>`), displays your 9-digit Device ID + One-Time PIN with live countdown, renders incoming Consent Prompts with granular permission checkboxes, and connects to remote hosts via `quic://ip:port`, `ws://ip:port`, or 9-digit Device ID (via `server-go`).
- **`aegisdesk-host.exe`** (`aegis-host-agent`): Can also run standalone (`--low-spec`, `--synthetic`, `--headless`, `--service`).

### 2. Optional: Zero-Install Web Viewer (`viewer-web/`)
```powershell
cd viewer-web
python -m http.server 3000
```
Open `http://localhost:3000` and connect to `ws://127.0.0.1:9001` (Direct mode) or via `server-go`.

### 3. Optional: Go Signaling & Zero-Knowledge Relay (`server-go/`, Go 1.22+)
```powershell
cd server-go
go test -v ./internal/...
go run ./cmd/relay -http-addr :8080 -stun-addr :3478 -udp-relay-addr :3479
```

## Running Tests

- **Rust Workspace (`aegis-core`, `aegis-host-agent`, `aegis-gui`):** `cargo test --workspace --offline`
- **Web Viewer (`viewer-web/`):** `npm test` inside `viewer-web/`
- **Go Server (`server-go/`):** `go test -v ./internal/...` inside `server-go/`
