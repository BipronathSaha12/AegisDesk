# Security & Performance Verification Checklist

Use these concrete verification steps and automated checks to validate E2EE, backend abuse defenses, host permission boundaries, and low-spec resource ceilings.

---

## 1. End-to-End Encryption & Anti-MITM Verification
- [ ] **Handshake & Channel Binding:** Verify `Noise_XX_25519_ChaChaPoly_BLAKE2s` completes 3-message exchange (`-> e`, `<- e, ee, s, es`, `-> s, se`) and derives matching 32-byte `handshake_hash` on host and viewer (`cargo test test_noise_xx_handshake_and_identity_binding_prevents_mitm` and `npm test` in `viewer-web/`).
- [ ] **Identity Anti-Spoofing:** Attempt to register a `device_id` on the Go signaling server using an Ed25519 public key that does not hash to `device_id`, or re-register an existing `device_id` with a different public key; verify rejection (`go test ./internal/... -run TestRegistryPreventsSpoofingAndHijack`).
- [ ] **Zero-Knowledge Relay Inspection:** Capture traffic on the Go relay (`tcpdump` / Wireshark on `:3479` and `:8080`) during an active session; confirm only 20-byte `AEGIS-WP/1` headers + opaque ChaCha20-Poly1305 ciphertext appear, with zero plaintext pixels, PINs, keystrokes, or filenames.
- [ ] **AEAD Tamper & Replay Rejection:** Flip 1 bit in an in-flight `NoiseTransport` ciphertext packet and replay an old `seq` number; verify immediate drop via AEAD tag failure and `ReplayWindow` (`test_replay_window_blocks_duplicates_and_stale`).

---

## 2. Authentication, Rate Limiting & Abuse Defense
- [ ] **Argon2id Single-Use PIN:** Verify generated session PINs are hashed with Argon2id (`19456 KiB, t=2, p=1`), succeed once, fail on reuse, and auto-wipe after 3 wrong guesses (`test_single_use_pin_and_unattended_totp_security`).
- [ ] **Unattended Access Default-Off + TOTP Replay Guard:** Confirm unattended mode rejects logins when `unattended_enabled = false`, and when enabled rejects reused TOTP codes within the same 30s time window.
- [ ] **Exponential Backoff & Relay Tokens:** Submit 3+ rapid failed requests to Go signaling/relay; confirm exponential backoff (`2s -> 4s -> 8s...`), and confirm UDP/WS relay drops packets lacking a valid HMAC-SHA256 short-lived token (`TestRelayTokenValidationAndExpiry`, `TestRateLimiterExponentialBackoff`).

---

## 3. Host Permission Enforcement & Safety Boundaries
- [ ] **Host-Enforced View-Only:** Start a session with `PERM_VIEW` (`0x01`) only, then inject `INPUT_EVENT` (`0x20`) and `FILE_CHUNK` (`0x40`) frames from a modified client; verify the host drops both at `InputBoundaryHandle` / `FileTransferManager` and records `BLOCKED_INPUT` / `BLOCKED_FILE_TRANSFER` in `audit.jsonl` (`test_host_enforces_view_only_permissions_and_tamper_evident_audit`).
- [ ] **Consent Dialog & Visual Indicator:** Connect a viewer; verify the host displays the Accept/Reject modal showing requester name, Ed25519 fingerprint, SAS code, and requested permissions, and renders the active-session top border indicator until disconnect.
- [ ] **Local Override & Emergency Kill:** Move local host mouse `> 16px` during remote input -> remote input pauses immediately; press `Ctrl+Alt+Pause` -> session terminates and writes `EMERGENCY_KILL` to `audit.jsonl`.
- [ ] **Tamper-Evident Audit Chain:** Modify 1 character in `audit.jsonl` and run `AuditLog::verify_chain`; verify chain check returns `false`.

---

## 4. Low-Spec Hardware Profiling (< 50 MB RAM, CPU-First)
- [ ] **Release Binary Memory Ceiling:** Build `cargo build --release` in `host-rust/`, launch with `--synthetic` or desktop capture on an Intel Core i3 / 8 GB RAM host, stream at 1080p for 5 minutes, and inspect private working set (`Get-Process aegisdesk-host | Select WorkingSet64, PrivateMemorySize64` on Windows or `ps -o rss,vsz` on Linux); confirm RSS stays `< 50 MB`.
- [ ] **Idle vs Active CPU & Bandwidth:** Leave desktop idle -> verify `AdaptivePacer` drops capture to `5 FPS` (`2 FPS` in `--low-spec`) and `0` tile bytes transmitted; move a window -> verify only affected `64×64` tiles transmit.
- [ ] **Low-Spec / Office Mode Toggle:** Enable `--low-spec` (or pill bar toggle); verify FPS caps at `15 FPS`, static tiles switch to `LZ4-RGB565`, and desktop wallpaper is hidden and cleanly restored on disconnect.
