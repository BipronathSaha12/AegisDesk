# AegisDesk User Guide — Installation & Everyday Usage

This guide is written for **everyone**—no programming or command-line experience is needed to use **AegisDesk - Remote Control**.

---

## 1. Installation (Windows 10 / 11)

1. Download the repository ZIP from GitHub (**Code → Download ZIP**) and extract it to a permanent folder on your PC (e.g. `C:\Users\<YourName>\Documents\AegisDesk\`).
2. Open the **`dist\windows\`** folder inside it. You will see:
   - **`AegisDesk.exe`** — the main desktop application you open.
   - **`aegisdesk-host.exe`** — the lightweight background engine that shares your screen securely when someone connects. *(Keep both `.exe` files in the same folder!)*
   - **`Create-Desktop-Shortcut.ps1`** — optional script to put an AegisDesk shortcut on your Desktop.
3. Double-click **`AegisDesk.exe`**.
   - When you open `AegisDesk.exe`, it automatically starts `aegisdesk-host.exe` silently in the background.
   - On Windows, if SmartScreen shows *"Windows protected your PC"*, click **More info** → **Run anyway**.

---

## 2. Understanding the Home Screen

When **AegisDesk - Remote Control** opens, you will see a clean single window with 4 items:

1. **YOUR DEVICE ID & PIN:**
   - A **9-digit ID** (for example `826-484-737`) with a **Copy** button.
   - A **One-Time PIN** (8 characters, valid for **5 minutes**) with a **New PIN** button to generate a fresh code anytime.
   - A **Low-Spec Mode** checkbox: check this on older laptops or slow Wi-Fi to reduce bandwidth and hide desktop wallpaper during sessions.
2. **REMOTE ID / ADDRESS + Connect Button:**
   - Enter the other person's ID or LAN address here when you want to view/control *their* computer.
3. **RECENT TRUSTED DEVICES:**
   - Automatically remembers computers you previously verified so you can click one to fill its ID quickly.
4. **Status Badge (Top Right):**
   - Shows whether the app is ready, waiting, or actively hosting a session.

---

## 3. Two Common Ways to Connect

### A. On the Same Wi-Fi / Office Network (Zero Setup — Just 9-Digit ID)
1. Open **`AegisDesk.exe`** on both computers (make sure both PCs allow AegisDesk on Windows Private Network Firewall).
2. Copy the Host computer's **9-digit Device ID** (for example `826-484-737`) and paste it into **Remote ID / Address** on the Viewer computer.
3. Click **Connect**. AegisDesk automatically finds the peer on your local network via signed UDP discovery (port `3480`) and opens a direct QUIC connection.
4. Your screen will show **"Waiting for Remote Permission"**, while the Host user immediately sees **Incoming Remote Session Request** and simply clicks **Accept Session**. *(You can also enter `quic://<ip>:<port>` or `ws://<ip>:9001` directly if preferred.)*

### B. Over the Internet (Using the 9-Digit Device ID)
1. Host a `server-go` signaling/relay server (for example behind TLS at `wss://relay.yourdomain.com/ws`).
2. On both computers, click **Settings** in the top-right of AegisDesk's Home Screen, enter your Relay URL, and click **Save Settings**. *(Restart AegisDesk once so the background host agent registers with the new Relay URL.)*
3. Enter the Host's **9-digit Device ID** in **Remote ID / Address** and click **Connect**—the opposite person receives the **Accept Session** prompt automatically.

---

## 4. Accepting & Controlling a Session

### On the Host Computer (When Someone Connects to You)
- An **Incoming Remote Session Request** popup appears showing:
  - Caller's name & Device ID
  - **Ed25519 Fingerprint** & **Verification SAS** code
  - Checkboxes: **View Screen**, **Keyboard & Mouse Control**, **Clipboard Sync**, **File Transfer**
- Uncheck anything you don't want to allow, then click **Accept Session** (or **Reject**).
- While someone is connected, a thin **sky-blue indicator bar** stays visible at the very top edge of your screen so you always know remote access is active.

### On the Viewer Computer (In-Session Floating Toolbar)
Move your mouse to the **top center** of the AegisDesk window to reveal the auto-hiding toolbar:
- **Monitor 1:** Switch between multiple monitors on the remote PC.
- **Low-Spec:** Toggle Low-Spec mode (lower FPS / 16-bit color) on the fly.
- **Control: On / View-Only:** Lock your own mouse/keyboard so you don't accidentally click anything.
- **Clipboard:** Send your copied text to the remote computer.
- **Send File:** Pick a file from your PC and send it securely (saved into the host's `%LOCALAPPDATA%\AegisDesk\inbox\`).
- **Disconnect:** End the remote session cleanly.

---

## 5. Safety & Emergency Controls

- **Local Mouse Priority:** If you move your physical mouse on the Host computer, remote mouse control pauses automatically for 3 seconds so you stay in control.
- **Emergency Kill Hotkey:** Press **`Ctrl + Alt + Pause`** on the Host keyboard at any time to terminate the session immediately.
- **System Tray:** Clicking **`X`** minimizes AegisDesk to the tray (bottom-right taskbar). Right-click the tray icon to **Open AegisDesk**, **Copy Device ID**, **Regenerate One-Time PIN**, **Emergency Kill Session**, or **Quit AegisDesk**.
- **Audit Log & Identity Files (Windows):** Stored per-user in `%LOCALAPPDATA%\AegisDesk\` (`identity.key` sealed with Windows DPAPI, `trusted_devices.json`, and tamper-evident `audit.jsonl`).
