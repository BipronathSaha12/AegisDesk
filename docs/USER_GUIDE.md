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

### A. On the Same Wi-Fi / Office Network (No Server Needed)
1. On the computer you want to control (**Host**), open **`AegisDesk.exe`**. Look below the PIN where it prints:
   `Local bridges: ws://127.0.0.1:9001 | QUIC :59540`
2. Find the Host computer's local IP address (for example `192.168.1.25`).
3. On the second computer (**Viewer**), open **`AegisDesk.exe`**, type either:
   - `quic://192.168.1.25:59540` *(fastest P2P mode — replace `59540` with the QUIC port shown on the Host)*, **or**
   - `ws://192.168.1.25:9001` *(direct WebSocket mode)*
4. Click **Connect**, verify the **Verification Code (SAS)** matches on both screens, enter the Host's **One-Time PIN**, and click **Authorize Session**.

### B. Over the Internet (Using the 9-Digit Device ID)
1. Both computers must be configured to point to your hosted `server-go` relay address.
2. Simply enter the Host's **9-digit Device ID** (e.g. `826-484-737`) in **Remote ID / Address** and click **Connect**.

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
