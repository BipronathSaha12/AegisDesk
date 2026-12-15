# System Architecture & Threat Model

## 1. Architectural Principles & Hardware Budget

AegisDesk is designed around strict CPU, RAM, and trust constraints:

- **Host Agent RAM Budget (`< 50 MB`):** Native Rust binary with zero Electron/WebView runtime on the host. Uses pre-allocated scratch buffers for screen capture, `64×64` tile comparison, compression, and Noise encryption frames.
- **CPU-First Dirty-Tile Pipeline:**
  - Captures frame into a single reusable BGRA host buffer (no 3D GPU compositing pipeline or multi-frame VRAM swapchain bloat).
  - Divides framebuffer into `64×64` pixel tiles (`4,096` pixels = `16 KB` raw BGRA per tile).
  - Performs fast `u64`-strided comparison against the previous frame; unchanged tiles emit `0` bytes.
  - Classifies dirty tiles per tile/region:
    - **Static / UI / Text tiles** (low temporal frequency or high edge contrast): losslessly compressed with `Zstd` (native) or `LZ4` (browser / Low-Spec mode).
    - **Motion / Video tiles** (sustained temporal changes across `>= 3` consecutive frames): encoded via software VP8 (`libvpx` I420 planar, `VPX_DL_REALTIME`, speed `8`, single-thread/dual-thread bounded) or `YUV420-LZ4` fallback when `libvpx` is unavailable.
- **Adaptive Pacing & Low-Spec / Office Mode:**
  - Idle rate: `5 FPS` (drops to `2 FPS` in Low-Spec mode when `0` dirty tiles occur).
  - Active burst rate: up to `30 FPS` (`15 FPS` cap in Low-Spec mode).
  - Low-Spec mode optionally reduces color depth (`RGB565` / 4:2:0 subsampling) and suppresses remote desktop wallpaper during an active session.

---

## 2. System Data-Flow & Trust Boundaries

```
+======================================================================================+
| TRUST BOUNDARY A: HOST MACHINE (Unprivileged Capture/Net vs Input Injection Boundary)|
|                                                                                      |
|  +---------------------------+      mpsc (bounded)     +--------------------------+  |
|  | Capture & Tile Engine     | ----------------------> | Noise_XX CipherState     |  |
|  | - DXGI -> GDI fallback    |                         | - Ephemeral X25519       |  |
|  | - 64x64 Dirty Tile Differ |                         | - ChaCha20-Poly1305      |  |
|  | - Zstd/LZ4 & VP8 Encoder  |                         | - BLAKE2s Transcript     |  |
|  +---------------------------+                         +------------+-------------+  |
|                                                                     |                |
|  +---------------------------+   IPC (Permission Gate)              |                |
|  | Input Injection Worker    | <-----------------------+            |                |
|  | - Minimal OS Hook (Win32  |   Checks Host-Enforced  |            |                |
|  |   SendInput / uinput)     |   Permissions Bitmask   |            v                |
|  | - Local Mouse/Ctrl+Alt+   |   + Audit Log Writer    |  +---------+-------------+  |
|  |   Pause Override Guard    | <-----------------------+  | Transport Multiplexer |  |
|  +---------------------------+                         |  | - Quinn QUIC/UDP P2P  |  |
|                                                        |  | - Relay WS/UDP Client |  |
|  +---------------------------+                         |  +---------+-------------+  |
|  | Consent Dialog & Tray/    |                         |            |                |
|  | Border Visual Indicator   |                         |            |                |
|  +---------------------------+                         +------------|----------------+
+=====================================================================|================+
                                                                      |
               Noise_XX Encrypted Opaque Frames (TLS/DTLS-free E2EE)  |
                                                                      v
+======================================================================================+
| TRUST BOUNDARY B: UNTRUSTED PUBLIC NETWORK & GO SIGNALING / RELAY INFRASTRUCTURE     |
|                                                                                      |
|  +--------------------------------------------------------------------------------+  |
|  | Go Stateless Signaling & Zero-Knowledge Relay Server                           |  |
|  | - Verifies Ed25519 signed registration (Device ID <-> PubKey binding)          |  |
|  | - Per-IP & Per-Device-ID Token-Bucket Rate Limiter + Exponential Backoff       |  |
|  | - Issues HMAC-SHA256 Short-Lived Relay Tokens                                  |  |
|  | - STUN/ICE Endpoint Reflection for Direct P2P UDP Hole Punching                |  |
|  | - Routes ONLY Opaque Noise_XX Ciphertext (NO session keys, NO PINs, NO TOTP)   |  |
|  +---------------------------------------+----------------------------------------+  |
+==========================================|===========================================+
                                           |
                                           v
+======================================================================================+
| TRUST BOUNDARY C: VIEWER CLIENT (Desktop Tauri/Rust OR Zero-Install HTML5 Browser)   |
|                                                                                      |
|  +---------------------------+      +---------------------------------------------+  |
|  | Pure-JS / Rust Noise_XX   | ---> | Tile Decoder + HTML5 Canvas / Native Blitter|  |
|  | + Ed25519 Pinning Store   |      | + Touch-to-Trackpad / Pinch Zoom / VirtualKB|  |
|  +---------------------------+      +---------------------------------------------+  |
+======================================================================================+
```

### Trust Boundaries Defined
1. **Boundary A1 — Host Untrusted Network Parser -> Privilege-Separated Input Worker:**
   - Network I/O, tile encoding, and Noise decryption run in an unprivileged worker.
   - Input injection (`SendInput` / `uinput` / `CGEvent`) sits behind a strict IPC/channel gate (`InputBoundary`) that validates packet bounds, checks host-owned `SessionPermissions`, honors `LocalOverrideGuard`, and logs every privileged action.
2. **Boundary B — Host/Viewer <-> Go Signaling & Relay Server:**
   - The Go server is **explicitly untrusted for confidentiality and integrity of session data**.
   - It performs anti-DoS rate limiting, signed relay token validation, and peer discovery only. Compromise of the Go server reveals connection metadata (IPs, Device IDs, timestamps) **but zero plaintext frames, keystrokes, clipboard contents, files, PINs, or TOTP secrets**.
3. **Boundary C — Viewer <-> Host:**
   - The viewer is **untrusted by the host** until `Noise_XX` mutual static-key exchange completes, explicit user consent (or Argon2id PIN / Password+TOTP) succeeds, and host-side `SessionPermissions` are locked. The viewer can never escalate its own permissions.

---

## 3. Cryptographic Design

- **Device Identity:** Ed25519 keypair generated from OS CSPRNG (`OsRng`) on first run.
  - The 9-digit Device ID is derived deterministically via `SHA-256("AEGIS_DEVICE_ID_V1" || ed25519_pk)` mapped into `[100_000_000, 999_999_999]`.
  - Because 9 digits only carry ~30 bits of collision entropy, the Device ID is **a routing locator only**, never the sole trust anchor. Authenticity relies on the **full 256-bit Ed25519 public key fingerprint** exchanged and signed inside the `Noise_XX` handshake (`IdentityBindProof`).
- **Session Key Exchange & E2EE:** `Noise_XX_25519_ChaChaPoly_BLAKE2s`
  - Pattern:
    - `-> e` (Viewer ephemeral X25519)
    - `<- e, ee, s, es` (Host ephemeral + static X25519 + signed `IdentityBindProof` binding Ed25519 identity key to static X25519 key and handshake transcript)
    - `-> s, se` (Viewer static X25519 + signed `IdentityBindProof`)
  - Yields two directional `ChaCha20-Poly1305` `CipherState` instances (`tx` / `rx`) with independent 64-bit monotonic nonces (`n`) and forward secrecy.
- **Authentication:**
  - **On-Demand:** Host generates a single-use random 8-character PIN (from unambiguous Crockford-like alphabet `23456789ABCDEFGHJKLMNPQRSTUVWXYZ`, ~40 bits) or 6+ digit CSPRNG PIN, hashes it immediately with **Argon2id** (`m=19456 KiB, t=2, p=1`), discards plaintext after displaying to the host user, enforces TTL (`300s`) and max attempts (`3`) with exponential backoff, and wipes it on first use.
  - **Unattended (Disabled by Default):** Requires explicit OS-level opt-in flag (`unattended_enabled = true`), Argon2id-hashed strong password (`>= 12` chars), and RFC 6238 TOTP 2FA with time-step replay cache (`last_accepted_step`).

---

## 4. Threat Model & Mitigation Matrix

| Threat Category | Attack Vector | Impact | Concrete Mitigation |
| :--- | :--- | :--- | :--- |
| **Man-in-the-Middle (MITM)** | Attacker intercepts signaling or spoofs Device ID on relay to swap ephemeral keys. | Session hijacking / eavesdropping. | 1) Signaling registration requires Ed25519 signature over `(device_id, pubkey, timestamp)`.<br>2) `Noise_XX` authenticates both static X25519 keys.<br>3) Each peer signs `(x25519_static_pk \|\| noise_handshake_hash)` with its Ed25519 key.<br>4) Viewer pins Ed25519 fingerprint in Trusted Devices; host consent dialog displays requester's verified Ed25519 fingerprint. |
| **Signaling / Relay Server Compromise** | Attacker gains root on the Go server, dumps memory, or injects packets into relay stream. | Potential traffic interception or relay abuse. | 1) True zero-knowledge E2EE (`Noise_XX`): server never receives session keys, PINs, or TOTP secrets.<br>2) Injected/corrupted packets fail `ChaCha20-Poly1305` AEAD tag verification and drop.<br>3) Replay packets fail Noise monotonic counter + outer 64-bit sliding replay window. |
| **PIN / Password Brute-Force** | Automated bots spray PIN guesses against a target 9-digit Device ID. | Unauthorized remote control. | 1) Go server enforces per-IP and per-Device-ID token bucket + exponential backoff.<br>2) Host agent enforces independent per-peer exponential backoff (`2s, 4s, 8s...`) and auto-invalidates single-use PIN after 3 failed attempts.<br>3) Argon2id memory-hard hashing raises attacker cost per guess.<br>4) Explicit host Accept/Reject dialog still gates on-demand sessions. |
| **Relay Bandwidth / Amplification Abuse** | Unauthenticated third party floods the Go UDP/WS relay with junk traffic. | DoS / cloud bandwidth exhaustion. | 1) Relay forwards packets **only** when accompanied by a valid HMAC-SHA256 signed short-lived relay token (`exp <= 120s`, `src_id`, `dst_id`, `max_bps`).<br>2) Strict packet size ceiling (`65,535` bytes max UDP/WS frame) prevents amplification.<br>3) Per-IP connection and byte-rate quotas. |
| **Privilege Escalation / Malicious Client Input** | Compromised viewer sends `InputEvent` or `FileChunk` during a `View-Only` session, or sends malformed coordinates/lengths. | Unauthorized host input or buffer/integer overflow. | 1) `SessionPermissions` bitmask is created and stored **exclusively on the host**; client requests are advisory only.<br>2) Input Worker boundary rejects any input/clipboard/file message lacking the corresponding host-side permission bit.<br>3) Strict schema/bounds checks (`tile_x/y`, `payload_len <= MAX_FRAME`, `file_size <= MAX_FILE`).<br>4) Local mouse movement or `Ctrl+Alt+Pause` immediately revokes remote input. |
| **Replay & Desynchronization Attacks** | Attacker records encrypted input/frame packets and replays them later. | Repeated keystrokes/clicks or screen corruption. | 1) `Noise_XX` increments `ChaCha20-Poly1305` nonce `n` monotonically per message.<br>2) Explicit 64-bit `seq` field validated by a 128-packet sliding anti-replay bitmap before dispatch. |
| **Repudiation / Silent Access** | Unnoticed background remote session or silent file exfiltration. | Undetected insider or external abuse. | 1) Mandatory visual session border + system tray indicator on host.<br>2) Hash-chained tamper-evident local JSONL audit log (`prev_hash -> entry_hash`) capturing session start/end, remote fingerprint, permissions, and file SHA-256 hashes. |
