# AegisDesk - Remote Control

A fast, lightweight remote desktop application (similar to AnyDesk and TeamViewer) built for everyday PCs and low-spec hardware (`< 50 MB` host memory, no heavy browser wrapper). Every session is end-to-end encrypted and requires explicit host permission before anyone can view or control your screen.

---

## Quick Start for Everyday Users (No Coding / No Setup Required)

### Installation (Windows 10 / 11)
1. Click the green **`Code`** button at the top of this GitHub page → **`Download ZIP`** (or clone the repository).
2. Right-click the downloaded `.zip` file → **`Extract All...`** to any folder (for example, `Documents\AegisDesk`).
3. Open the extracted **`dist\windows\`** folder. Keep **`AegisDesk.exe`** and **`aegisdesk-host.exe`** together in the same folder.
4. *(Optional)* Right-click **`Create-Desktop-Shortcut.ps1`** → **`Run with PowerShell`** to add an **AegisDesk** shortcut to your Desktop.
5. Double-click **`AegisDesk.exe`** to start!
   - *(Note: If Windows SmartScreen warns about an unrecognized app because the community build is unsigned, click **More info** → **Run anyway**.)*

For a complete visual walkthrough (connecting on Wi-Fi/LAN, connecting over the Internet, Consent Dialog, Toolbar, Low-Spec Mode, and Emergency Stop), see **[docs/USER_GUIDE.md](docs/USER_GUIDE.md)**.

---

## How to Use (Like AnyDesk / TeamViewer)

### Share Your Screen (Let Someone Help You)
1. Open **`AegisDesk.exe`**. Your **9-digit Device ID** and **One-Time PIN** appear on the Home Screen.
2. Share your **Device ID** (or `ws://<your-ip>:9001` / `quic://<your-ip>:<port>` on local Wi-Fi) and your **One-Time PIN** with your helper.
3. When they connect, an **Incoming Remote Session Request** window pops up:
   - Check that the **Verification SAS** code matches what the caller sees.
   - Choose which permissions to grant (**View Screen**, **Keyboard & Mouse Control**, **Clipboard Sync**, **File Transfer**).
   - Click **Accept Session** (or **Reject**; unaccepted requests auto-reject after 30 seconds).

### Connect to Another Computer
1. Open **`AegisDesk.exe`** and type the other computer's address in **Remote ID / Address**:
   - **Same Wi-Fi / LAN (Direct):** `quic://<remote-ip>:<quic-port>` or `ws://<remote-ip>:9001`
   - **Over the Internet (9-digit ID):** `527-216-384` *(requires the Go signaling/relay server running)*
2. Click **Connect**, confirm the **SAS** code, enter the host's **One-Time PIN**, and click **Authorize Session**.

### Safety & Controls
- **Floating Toolbar:** Move your mouse to the top center of the remote screen to switch monitors, toggle **Low-Spec Mode**, switch to **View-Only**, sync clipboard, send files, or **Disconnect**.
- **Minimize to Tray:** Closing the window (`X`) keeps AegisDesk ready in your Windows System Tray (bottom-right). Right-click the tray icon to open, copy your ID, generate a new PIN, or quit.
- **Emergency Kill Switch:** Press **`Ctrl + Alt + Pause`** on the host keyboard at any moment to instantly terminate a remote session. Moving your own mouse also pauses remote input immediately.

---

## For Developers & Self-Hosted Relay Admins

### Repository Structure
```text
├── Cargo.toml                      # Rust Workspace root
├── dist/windows/                   # Ready-to-run Windows binaries (AegisDesk.exe + aegisdesk-host.exe)
├── crates/
│   ├── aegis-core/                 # Noise_XX, Argon2id/TOTP, DPAPI, AEGIS-WP/1, 64x64 tile engine, audit log
│   ├── aegis-host-agent/           # Headless host daemon & Windows Service (<50MB RAM), Local IPC server
│   └── aegis-gui/                  # Native pure-Rust desktop GUI (eframe/egui + tray-icon + rfd + arboard)
├── server-go/                      # Stateless Go signaling, STUN reflector, Redis backing, /metrics, relay
├── viewer-web/                     # Zero-install HTML5 Canvas + pure-JS Noise_XX web/tablet viewer
├── proto/                          # Binary wire specification + C99 header (Win7 GDI support)
└── docs/                           # User guide, architecture & threat model, verification checklist
```

### Build from Source (Rust Workspace)
```powershell
# Windows (with Visual Studio Build Tools initialized via vcvars64.bat)
cargo test --workspace
cargo build --workspace --release
```
Release binaries are produced in `target\release\aegisdesk.exe` and `target\release\aegisdesk-host.exe`.

### Run the Optional Web Viewer (`viewer-web/`)
```powershell
cd viewer-web
python -m http.server 3000
```
Open `http://localhost:3000` in any desktop or tablet browser (`npm test` runs the 6 Node.js unit tests).

### Run the Go Signaling & Relay Server (`server-go/`, Go 1.22+)
```powershell
cd server-go
go test -v ./internal/...
$env:AEGIS_RELAY_SECRET_HEX = -join ((1..32) | ForEach-Object { "{0:x2}" -f (Get-Random -Maximum 256) })
go run ./cmd/relay -http-addr :8080 -stun-addr :3478 -udp-relay-addr :3479
```
See [docs/architecture-and-threat-model.md](docs/architecture-and-threat-model.md) and [docs/security-verification-checklist.md](docs/security-verification-checklist.md) for production TLS, Origin pinning, Redis scaling, and security verification details.
