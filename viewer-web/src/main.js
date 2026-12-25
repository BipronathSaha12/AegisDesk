import {
  deriveDeviceId,
  ed25519PublicKey,
  formatDeviceId,
  pubkeyFingerprintHex,
  randomBytes,
  sha256,
  signRegistration,
} from "./crypto/primitives.js";
import { NoiseXXPeer } from "./crypto/noise_xx.js";
import {
  CODEC_CAP_LZ4,
  CODEC_CAP_RAW,
  CODEC_CAP_RGB565,
  CODEC_CAP_VP8,
  CODEC_CAP_YUV420_LZ4,
  OuterType,
  ReplayWindow,
  decodeInner,
  decodeOuter,
  encodeAuthChallengeResp,
  encodeClipboardSync,
  encodeControl,
  encodeHandshakeIdentity,
  encodeOuter,
  encodeViewerCaps,
  sanitizeDisplayName,
} from "./protocol/wire.js";
import { CanvasTileRenderer } from "./protocol/tile_decoder.js";
import { InputController } from "./ui/tablet_input.js";
import { InboundFileAssembler, sendFileInChunks } from "./ui/file_transfer.js";

const STORAGE_ID_KEY = "aegis_viewer_ed25519_seed_v1";
const STORAGE_TRUSTED_KEY = "aegis_trusted_devices_v1";

function loadOrCreateIdentity() {
  let seedHex = localStorage.getItem(STORAGE_ID_KEY);
  let seed;
  if (seedHex && seedHex.length === 64) {
    seed = new Uint8Array(seedHex.match(/.{2}/g).map((h) => parseInt(h, 16)));
  } else {
    seed = randomBytes(32);
    seedHex = Array.from(seed, (b) => b.toString(16).padStart(2, "0")).join("");
    localStorage.setItem(STORAGE_ID_KEY, seedHex);
  }
  const pubKey = ed25519PublicKey(seed);
  const deviceId = deriveDeviceId(pubKey);
  return { seed, pubKey, deviceId };
}

function loadTrusted() {
  try {
    return JSON.parse(localStorage.getItem(STORAGE_TRUSTED_KEY) || "[]");
  } catch {
    return [];
  }
}

function saveTrusted(deviceId, fpHex, name) {
  const safeName = sanitizeDisplayName(name);
  const list = loadTrusted().filter((d) => d.deviceId !== deviceId);
  list.unshift({
    deviceId,
    fpHex,
    name: safeName,
    lastSeen: new Date().toLocaleDateString(),
  });
  localStorage.setItem(STORAGE_TRUSTED_KEY, JSON.stringify(list.slice(0, 8)));
}

const identity = loadOrCreateIdentity();
const elMyId = document.getElementById("my-device-id");
const elCopyBtn = document.getElementById("copy-id-btn");
const elRemoteInput = document.getElementById("remote-id-input");
const elConnectForm = document.getElementById("connect-form");
const elTrustedList = document.getElementById("trusted-list");
const elBadge = document.getElementById("status-badge");

const elHome = document.getElementById("home-screen");
const elAuthModal = document.getElementById("auth-modal");
const elAuthForm = document.getElementById("auth-form");
const elPeerFp = document.getElementById("peer-fp-display");
const elSas = document.getElementById("sas-display");
const elPinInput = document.getElementById("pin-input");
const elTotpInput = document.getElementById("totp-input");
const elAuthErr = document.getElementById("auth-error");

const elSessionView = document.getElementById("session-view");
const elPill = document.getElementById("session-pill");
const elPillTrigger = document.getElementById("pill-trigger");
const elCanvas = document.getElementById("desktop-canvas");
const elStage = document.getElementById("viewport-stage");
const elVkbd = document.getElementById("vkbd-bridge");
const elFilePicker = document.getElementById("file-picker");
const elToast = document.getElementById("toast-bar");

elMyId.textContent = formatDeviceId(identity.deviceId);
elCopyBtn.addEventListener("click", () => {
  navigator.clipboard?.writeText(formatDeviceId(identity.deviceId));
  elCopyBtn.textContent = "Copied";
  setTimeout(() => (elCopyBtn.textContent = "Copy"), 1200);
});

function renderTrusted() {
  const list = loadTrusted();
  elTrustedList.innerHTML = "";
  if (list.length === 0) {
    const li = document.createElement("li");
    li.className = "empty-hint";
    li.textContent = "No trusted devices yet. Verified fingerprints appear here after connection.";
    elTrustedList.appendChild(li);
    return;
  }
  for (const item of list) {
    const li = document.createElement("li");
    li.className = "trusted-item";
    const leftSpan = document.createElement("span");
    const strong = document.createElement("strong");
    strong.textContent = formatDeviceId(item.deviceId);
    leftSpan.appendChild(strong);
    leftSpan.appendChild(document.createTextNode(` · ${sanitizeDisplayName(item.name)}`));
    const codeEl = document.createElement("code");
    codeEl.textContent = `${String(item.fpHex || "").slice(0, 12)}…`;
    li.appendChild(leftSpan);
    li.appendChild(codeEl);
    li.addEventListener("click", () => {
      elRemoteInput.value = formatDeviceId(item.deviceId);
    });
    elTrustedList.appendChild(li);
  }
}
renderTrusted();

function showToast(msg) {
  elToast.textContent = msg;
  elToast.classList.remove("hidden");
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => elToast.classList.add("hidden"), 2500);
}

// Auto-hiding pill toolbar behavior
let hideTimer;
function showPill() {
  elPill.classList.remove("autohide");
  clearTimeout(hideTimer);
  hideTimer = setTimeout(() => elPill.classList.add("autohide"), 3200);
}
elPillTrigger.addEventListener("mouseenter", showPill);
elPillTrigger.addEventListener("touchstart", showPill, { passive: true });
elPill.addEventListener("mouseenter", () => clearTimeout(hideTimer));
elPill.addEventListener("mouseleave", showPill);

// Active session controller
let activeSession = null;
const renderer = new CanvasTileRenderer(elCanvas);
const inputCtrl = new InputController({
  canvas: elCanvas,
  viewport: elStage,
  vkbdInput: elVkbd,
  sendEncrypted: (inner) => activeSession?.sendEncrypted(inner),
});

elConnectForm.addEventListener("submit", (e) => {
  e.preventDefault();
  const raw = elRemoteInput.value.trim();
  if (!raw) return;
  startConnection(raw);
});

document.getElementById("auth-cancel-btn").addEventListener("click", () => {
  activeSession?.close();
  elAuthModal.classList.add("hidden");
});

function computeSas(pkA, pkB) {
  const ha = sha256(pkA);
  const hb = sha256(pkB);
  const aSmaller = ha.every((v, i) => v <= hb[i]);
  const [first, second] = aSmaller ? [ha, hb] : [hb, ha];
  const combined = new Uint8Array(12 + 64);
  combined.set(new TextEncoder().encode("AEGIS_SAS_V1"), 0);
  combined.set(first, 12);
  combined.set(second, 44);
  const d = sha256(combined);
  return `${d[0].toString(16).padStart(2, "0")}${d[1].toString(16).padStart(2, "0")}-${d[2].toString(16).padStart(2, "0")}${d[3].toString(16).padStart(2, "0")}`.toUpperCase();
}

function resolveSignalingUrl() {
  const params = new URLSearchParams(window.location.search);
  if (params.get("signal")) return params.get("signal");
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  const host = window.location.hostname || "127.0.0.1";
  const port = window.location.protocol === "https:" ? "" : ":8080";
  return `${proto}//${host}${port}/ws`;
}

function bytesToB64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function startConnection(target) {
  const isDirectWs = target.startsWith("ws://") || target.startsWith("wss://");
  const wsUrl = isDirectWs ? target : resolveSignalingUrl();
  const ws = new WebSocket(wsUrl);
  ws.binaryType = "arraybuffer";

  let sessionId = 1;
  let seqOut = 1;
  const replay = new ReplayWindow();
  let noisePeer = new NoiseXXPeer("initiator");
  let expectedHostPubKey = null;
  let transport = null;
  let relayTokenBytes = null;
  let targetDeviceId = 0;
  let peerInfo = null;
  let monitorIdx = 0;
  let monitorCount = 1;
  let lowSpec = false;
  const inboundFiles = new InboundFileAssembler();

  elBadge.textContent = "Connecting (Noise_XX)...";

  const sendRawPacket = (pkt) => {
    if (relayTokenBytes && targetDeviceId) {
      const wrapped = new Uint8Array(2 + relayTokenBytes.length + 4 + pkt.length);
      const dv = new DataView(wrapped.buffer);
      dv.setUint16(0, relayTokenBytes.length, false);
      wrapped.set(relayTokenBytes, 2);
      dv.setUint32(2 + relayTokenBytes.length, targetDeviceId, false);
      wrapped.set(pkt, 2 + relayTokenBytes.length + 4);
      ws.send(wrapped);
    } else {
      ws.send(pkt);
    }
  };

  const sendEncrypted = (innerBytes) => {
    if (!transport) return;
    const ct = transport.encrypt(innerBytes);
    sendRawPacket(encodeOuter(OuterType.NoiseTransport, sessionId, seqOut++, ct));
  };

  activeSession = {
    sendEncrypted,
    close: () => {
      try {
        if (transport) sendEncrypted(encodeControl(0x04, 0));
      } catch {}
      ws.close();
    },
  };

  ws.onopen = () => {
    if (isDirectWs) {
      const m1 = noisePeer.writeMessage();
      sendRawPacket(encodeOuter(OuterType.NoiseHandshake, sessionId, seqOut++, m1));
    } else {
      targetDeviceId = parseInt(target.replace(/[^0-9]/g, ""), 10);
      const ts = Math.floor(Date.now() / 1000);
      const sig = signRegistration(identity.seed, identity.deviceId, ts);
      // Register signed Ed25519 identity with server-go before requesting target connection
      ws.send(
        JSON.stringify({
          type: "register",
          device_id: identity.deviceId,
          pubkey_b64: bytesToB64(identity.pubKey),
          sig_b64: bytesToB64(sig),
          timestamp: ts,
          display_name: "WebViewer",
        })
      );
    }
  };

  ws.onmessage = (ev) => {
    if (typeof ev.data === "string") {
      const msg = JSON.parse(ev.data);
      if (msg.type === "registered") {
        const ts = Math.floor(Date.now() / 1000);
        ws.send(
          JSON.stringify({
            type: "connect_request",
            target_id: targetDeviceId,
            timestamp: ts,
            display_name: "WebViewer",
          })
        );
      } else if (msg.type === "session_ready") {
        sessionId = msg.session_id;
        relayTokenBytes = new TextEncoder().encode(msg.relay_token);
        if (msg.pubkey_b64) {
          const raw = atob(msg.pubkey_b64);
          expectedHostPubKey = Uint8Array.from(raw, (c) => c.charCodeAt(0));
        }
        const m1 = noisePeer.writeMessage();
        sendRawPacket(encodeOuter(OuterType.NoiseHandshake, sessionId, seqOut++, m1));
      } else if (msg.type === "error") {
        elBadge.textContent = `Error: ${msg.reason}`;
      }
      return;
    }

    const bin = new Uint8Array(ev.data);
    const outer = decodeOuter(bin);
    if (outer.outerType === OuterType.RelayKeepalive) return;
    if (outer.sessionId !== sessionId || !replay.checkAndAccept(outer.seq)) {
      return;
    }

    if (outer.outerType === OuterType.NoiseHandshake && !transport) {
      noisePeer.readMessage(outer.payload);
      const m3 = noisePeer.writeMessage();
      sendRawPacket(encodeOuter(OuterType.NoiseHandshake, sessionId, seqOut++, m3));
      transport = noisePeer.intoTransport();
      const sig = transport.signIdentityBinding(identity.seed, identity.deviceId);
      sendEncrypted(encodeHandshakeIdentity(identity.pubKey, identity.deviceId, sig, "WebViewer"));
      return;
    }

    if (outer.outerType === OuterType.NoiseTransport && transport) {
      const plain = transport.decrypt(outer.payload);
      const inner = decodeInner(plain);

      if (inner.type === "HandshakeIdentity") {
        transport.verifyPeerIdentity(inner.edPubKey, inner.deviceId, inner.sig);
        if (!isDirectWs && targetDeviceId && inner.deviceId !== targetDeviceId) {
          elBadge.textContent = "SECURITY ALERT: Target Device ID mismatch";
          ws.close();
          return;
        }
        if (
          expectedHostPubKey &&
          (expectedHostPubKey.length !== inner.edPubKey.length ||
            !expectedHostPubKey.every((b, idx) => b === inner.edPubKey[idx]))
        ) {
          elBadge.textContent = "SECURITY ALERT: Host public key mismatch";
          ws.close();
          return;
        }
        const fp = pubkeyFingerprintHex(inner.edPubKey);
        const sas = computeSas(identity.pubKey, inner.edPubKey);
        const safeName = sanitizeDisplayName(inner.displayName);
        peerInfo = { deviceId: inner.deviceId, fp, name: safeName };
        elPeerFp.textContent = `${fp.slice(0, 32)}…`;
        elSas.textContent = sas;
        const pinned = loadTrusted().find((d) => d.deviceId === inner.deviceId);
        if (pinned && pinned.fpHex && pinned.fpHex !== fp) {
          elAuthErr.textContent = `WARNING: Host Key Changed (Possible MITM)! Saved: ${pinned.fpHex.slice(0, 12)}… vs New: ${fp.slice(0, 12)}…`;
          elAuthErr.classList.remove("hidden");
        } else {
          elAuthErr.classList.add("hidden");
        }
        elAuthModal.classList.remove("hidden");
      } else if (inner.type === "AuthResult") {
        if (inner.status !== 0) {
          elAuthErr.textContent = `Authentication rejected (status ${inner.status})`;
          elAuthErr.classList.remove("hidden");
          return;
        }
        elAuthModal.classList.add("hidden");
        elHome.classList.add("hidden");
        elSessionView.classList.remove("hidden");
        elBadge.textContent = "E2EE Active";
        monitorCount = Math.max(1, inner.monitorCount);
        if (peerInfo) {
          saveTrusted(peerInfo.deviceId, peerInfo.fp, peerInfo.name);
          renderTrusted();
        }
        // Negotiate browser-supported codecs (LZ4, YUV420-LZ4, RGB565, Raw, plus WebCodecs VP8 if available)
        let caps = CODEC_CAP_RAW | CODEC_CAP_LZ4 | CODEC_CAP_YUV420_LZ4 | CODEC_CAP_RGB565;
        if (typeof globalThis.VideoDecoder !== "undefined") {
          caps |= CODEC_CAP_VP8;
        }
        sendEncrypted(encodeViewerCaps(caps, lowSpec, 30));
        showPill();
      } else if (inner.type === "TileDelta") {
        renderer.applyTileDelta(inner);
      } else if (inner.type === "ClipboardSync") {
        navigator.clipboard?.writeText(inner.text);
        showToast("Clipboard synced from host");
      } else if (inner.type === "FileChunk") {
        inboundFiles.handleChunk(inner, sendEncrypted, ({ filename, bytes }) => {
          const blob = new Blob([bytes]);
          const a = document.createElement("a");
          a.href = URL.createObjectURL(blob);
          a.download = filename;
          a.click();
          setTimeout(() => URL.revokeObjectURL(a.href), 5000);
          showToast(`Received file: ${filename}`);
        });
      }
    }
  };

  ws.onclose = () => {
    elSessionView.classList.add("hidden");
    elAuthModal.classList.add("hidden");
    elHome.classList.remove("hidden");
    elBadge.textContent = "Noise_XX E2EE Ready";
    activeSession = null;
  };

  elAuthForm.onsubmit = (e) => {
    e.preventDefault();
    const secret = elPinInput.value;
    const totp = elTotpInput.value.trim();
    const mode = totp.length > 0 ? 0x02 : 0x01;
    sendEncrypted(encodeAuthChallengeResp(mode, 0x0f, secret, totp));
  };

  // Minimal toolbar handlers
  document.getElementById("btn-monitor").onclick = () => {
    monitorIdx = (monitorIdx + 1) % monitorCount;
    sendEncrypted(encodeControl(0x01, monitorIdx));
    document.getElementById("btn-monitor").textContent = `Monitor ${monitorIdx + 1}`;
  };

  document.getElementById("btn-lowspec").onclick = (ev) => {
    lowSpec = !lowSpec;
    sendEncrypted(encodeControl(0x02, lowSpec ? 1 : 0));
    ev.target.textContent = `Low-Spec: ${lowSpec ? "On" : "Off"}`;
    ev.target.classList.toggle("active", lowSpec);
  };

  document.getElementById("btn-viewonly").onclick = (ev) => {
    const next = !inputCtrl.viewOnly;
    inputCtrl.setViewOnly(next);
    ev.target.textContent = next ? "View-Only" : "Control: On";
    ev.target.classList.toggle("active", next);
  };

  document.getElementById("btn-trackpad").onclick = (ev) => {
    const next = !inputCtrl.trackpadMode;
    inputCtrl.setTrackpadMode(next);
    ev.target.textContent = `Trackpad: ${next ? "On" : "Off"}`;
    ev.target.classList.toggle("active", next);
  };

  document.getElementById("btn-vkbd").onclick = () => elVkbd.focus();

  document.getElementById("btn-clipboard").onclick = async () => {
    const text = await navigator.clipboard?.readText().catch(() => "");
    if (text) {
      sendEncrypted(encodeClipboardSync(text));
      showToast("Clipboard sent");
    }
  };

  document.getElementById("btn-file").onclick = () => elFilePicker.click();
  elFilePicker.onchange = async () => {
    const file = elFilePicker.files?.[0];
    if (!file) return;
    await sendFileInChunks(file, sendEncrypted, (pct) => showToast(`Sending ${file.name}: ${pct}%`));
    elFilePicker.value = "";
  };

  document.getElementById("btn-disconnect").onclick = () => activeSession?.close();
}
