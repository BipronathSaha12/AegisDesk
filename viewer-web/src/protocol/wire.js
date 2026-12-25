export const WIRE_MAGIC = 0x4147;
export const WIRE_VERSION = 1;
export const OUTER_HEADER_LEN = 20;
export const INNER_HEADER_LEN = 8;

export const OuterType = {
  NoiseHandshake: 0x01,
  NoiseTransport: 0x02,
  RelayKeepalive: 0x03,
};

export const MsgType = {
  HandshakeIdentity: 0x01,
  AuthChallengeResp: 0x02,
  AuthResult: 0x03,
  ViewerCaps: 0x04,
  TileDelta: 0x10,
  InputEvent: 0x20,
  ClipboardSync: 0x30,
  FileChunk: 0x40,
  SessionControl: 0x50,
  Heartbeat: 0x60,
};

export const TileCodec = {
  RawRgba: 0x00,
  Lz4Rgba: 0x01,
  ZstdRgba: 0x02,
  Vp8: 0x03,
  Yuv420Lz4: 0x04,
  Lz4Rgb565: 0x05,
};

export const CODEC_CAP_RAW = 0x01;
export const CODEC_CAP_LZ4 = 0x02;
export const CODEC_CAP_VP8 = 0x08;
export const CODEC_CAP_YUV420_LZ4 = 0x10;
export const CODEC_CAP_RGB565 = 0x20;

export function sanitizeDisplayName(raw) {
  return String(raw ?? "")
    .replace(/[<>&"'\x00-\x1f\x7f]/g, "")
    .trim()
    .slice(0, 48) || "Remote Host";
}

export class ReplayWindow {
  constructor() {
    this.highestSeq = 0n;
    this.bitmap = 0n;
    this.initialized = false;
  }

  checkAndAccept(seqInput) {
    const seq = typeof seqInput === "bigint" ? seqInput : BigInt(seqInput);
    if (seq <= 0n) return false;
    if (!this.initialized) {
      this.highestSeq = seq;
      this.bitmap = 1n;
      this.initialized = true;
      return true;
    }
    const mask128 = (1n << 128n) - 1n;
    if (seq > this.highestSeq) {
      const shift = seq - this.highestSeq;
      this.bitmap = shift >= 128n ? 1n : (((this.bitmap << shift) | 1n) & mask128);
      this.highestSeq = seq;
      return true;
    }
    const diff = this.highestSeq - seq;
    if (diff >= 128n) return false;
    const bit = 1n << diff;
    if ((this.bitmap & bit) !== 0n) return false;
    this.bitmap |= bit;
    return true;
  }
}

export function encodeOuter(outerType, sessionId, seq, payload, flags = 0) {
  if (payload.length > 65500) throw new Error("outer payload oversized");
  const out = new Uint8Array(OUTER_HEADER_LEN + payload.length);
  const dv = new DataView(out.buffer);
  dv.setUint16(0, WIRE_MAGIC, false);
  out[2] = WIRE_VERSION;
  out[3] = outerType;
  dv.setUint32(4, sessionId >>> 0, false);
  dv.setBigUint64(8, BigInt(seq), false);
  dv.setUint16(16, payload.length, false);
  dv.setUint16(18, flags, false);
  out.set(payload, OUTER_HEADER_LEN);
  return out;
}

export function decodeOuter(buf) {
  if (buf.length < OUTER_HEADER_LEN) throw new Error("truncated outer envelope");
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  if (dv.getUint16(0, false) !== WIRE_MAGIC || buf[2] !== WIRE_VERSION) {
    throw new Error("invalid AEGIS-WP/1 header");
  }
  const outerType = buf[3];
  const sessionId = dv.getUint32(4, false);
  const seq = Number(dv.getBigUint64(8, false));
  const plen = dv.getUint16(16, false);
  const flags = dv.getUint16(18, false);
  if (plen > 65500 || buf.length !== OUTER_HEADER_LEN + plen) {
    throw new Error("outer payload length mismatch");
  }
  return {
    outerType,
    sessionId,
    seq,
    flags,
    payload: buf.subarray(OUTER_HEADER_LEN),
  };
}

function encodeInner(msgType, body, msgFlags = 0, timestampMs = 0) {
  const out = new Uint8Array(INNER_HEADER_LEN + body.length);
  const dv = new DataView(out.buffer);
  out[0] = msgType;
  out[1] = msgFlags;
  dv.setUint16(2, body.length, false);
  dv.setUint32(4, timestampMs >>> 0, false);
  out.set(body, INNER_HEADER_LEN);
  return out;
}

export function encodeHandshakeIdentity(edPubKey, deviceId, sig, displayName) {
  const nameBytes = new TextEncoder().encode(displayName).subarray(0, 64);
  const body = new Uint8Array(102 + nameBytes.length);
  const dv = new DataView(body.buffer);
  body.set(edPubKey, 0);
  dv.setUint32(32, deviceId >>> 0, false);
  body.set(sig, 36);
  dv.setUint16(100, nameBytes.length, false);
  body.set(nameBytes, 102);
  return encodeInner(MsgType.HandshakeIdentity, body);
}

export function encodeAuthChallengeResp(authMode, requestedPerms, secret, totp = "") {
  const secBytes = new TextEncoder().encode(secret).subarray(0, 128);
  const body = new Uint8Array(4 + secBytes.length + 8);
  const dv = new DataView(body.buffer);
  body[0] = authMode;
  body[1] = requestedPerms;
  dv.setUint16(2, secBytes.length, false);
  body.set(secBytes, 4);
  const totpBytes = new TextEncoder().encode(totp.padEnd(8, "\0")).subarray(0, 8);
  body.set(totpBytes, 4 + secBytes.length);
  return encodeInner(MsgType.AuthChallengeResp, body);
}

export function encodeViewerCaps(supportedCodecs, lowSpecMode, preferredMaxFps) {
  const body = new Uint8Array(4);
  const dv = new DataView(body.buffer);
  dv.setUint16(0, supportedCodecs, false);
  body[2] = lowSpecMode ? 1 : 0;
  body[3] = preferredMaxFps;
  return encodeInner(MsgType.ViewerCaps, body);
}

export function encodeInputMouseAbs(xNorm, yNorm) {
  const body = new Uint8Array(5);
  const dv = new DataView(body.buffer);
  body[0] = 0x01;
  dv.setUint16(1, xNorm, false);
  dv.setUint16(3, yNorm, false);
  return encodeInner(MsgType.InputEvent, body);
}

export function encodeInputMouseRel(dx, dy) {
  const body = new Uint8Array(5);
  const dv = new DataView(body.buffer);
  body[0] = 0x02;
  dv.setInt16(1, dx, false);
  dv.setInt16(3, dy, false);
  return encodeInner(MsgType.InputEvent, body);
}

export function encodeInputMouseBtn(button, pressed) {
  return encodeInner(MsgType.InputEvent, new Uint8Array([0x03, button, pressed ? 1 : 0]));
}

export function encodeInputWheel(dx, dy) {
  const body = new Uint8Array(5);
  const dv = new DataView(body.buffer);
  body[0] = 0x04;
  dv.setInt16(1, dx, false);
  dv.setInt16(3, dy, false);
  return encodeInner(MsgType.InputEvent, body);
}

export function encodeInputKey(keycode, pressed, modifiers = 0) {
  const body = new Uint8Array(7);
  const dv = new DataView(body.buffer);
  body[0] = 0x05;
  dv.setUint32(1, keycode >>> 0, false);
  body[5] = pressed ? 1 : 0;
  body[6] = modifiers;
  return encodeInner(MsgType.InputEvent, body);
}

export function encodeClipboardSync(text) {
  const bytes = new TextEncoder().encode(text).subarray(0, 32768);
  const body = new Uint8Array(3 + bytes.length);
  body[0] = 0x01;
  new DataView(body.buffer).setUint16(1, bytes.length, false);
  body.set(bytes, 3);
  return encodeInner(MsgType.ClipboardSync, body);
}

export function encodeFileChunk(transferId, chunkKind, chunkIndex, totalSize, sha256Bytes, data) {
  const body = new Uint8Array(51 + data.length);
  const dv = new DataView(body.buffer);
  dv.setUint32(0, transferId >>> 0, false);
  body[4] = chunkKind;
  dv.setUint32(5, chunkIndex >>> 0, false);
  dv.setBigUint64(9, BigInt(totalSize), false);
  body.set(sha256Bytes, 17);
  dv.setUint16(49, data.length, false);
  body.set(data, 51);
  return encodeInner(MsgType.FileChunk, body);
}

export function encodeControl(op, arg = 0) {
  const body = new Uint8Array(3);
  body[0] = op;
  new DataView(body.buffer).setUint16(1, arg, false);
  return encodeInner(MsgType.SessionControl, body);
}

export function decodeInner(buf) {
  if (buf.length < INNER_HEADER_LEN) throw new Error("truncated inner frame");
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const msgType = buf[0];
  const msgFlags = buf[1];
  const bodyLen = dv.getUint16(2, false);
  const timestampMs = dv.getUint32(4, false);
  if (buf.length !== INNER_HEADER_LEN + bodyLen) {
    throw new Error("inner frame length mismatch");
  }
  const body = buf.subarray(INNER_HEADER_LEN);
  const bdv = new DataView(body.buffer, body.byteOffset, body.byteLength);

  switch (msgType) {
    case MsgType.HandshakeIdentity: {
      const nlen = bdv.getUint16(100, false);
      return {
        type: "HandshakeIdentity",
        timestampMs,
        edPubKey: body.subarray(0, 32),
        deviceId: bdv.getUint32(32, false),
        sig: body.subarray(36, 100),
        displayName: new TextDecoder().decode(body.subarray(102, 102 + nlen)),
      };
    }
    case MsgType.AuthResult:
      return {
        type: "AuthResult",
        status: body[0],
        grantedPerms: body[1],
        retryAfterMs: bdv.getUint32(2, false),
        monitorCount: bdv.getUint16(6, false),
        activeMonitor: bdv.getUint16(8, false),
        width: bdv.getUint16(10, false),
        height: bdv.getUint16(12, false),
        supportedCodecs: bdv.getUint16(14, false),
      };
    case MsgType.TileDelta: {
      const frameId = bdv.getUint32(0, false);
      const screenWidth = bdv.getUint16(4, false);
      const screenHeight = bdv.getUint16(6, false);
      const tileCount = bdv.getUint16(8, false);
      const tiles = [];
      let off = 10;
      for (let i = 0; i < tileCount; i++) {
        const x = bdv.getUint16(off, false);
        const y = bdv.getUint16(off + 2, false);
        const w = body[off + 4];
        const h = body[off + 5];
        const codec = body[off + 6];
        const tileFlags = body[off + 7];
        const dlen = bdv.getUint16(off + 8, false);
        off += 10;
        const data = body.subarray(off, off + dlen);
        off += dlen;
        tiles.push({ x, y, w, h, codec, tileFlags, data });
      }
      return {
        type: "TileDelta",
        endOfFrame: (msgFlags & 0x01) !== 0,
        frameId,
        screenWidth,
        screenHeight,
        tiles,
      };
    }
    case MsgType.ClipboardSync: {
      const dlen = bdv.getUint16(1, false);
      return {
        type: "ClipboardSync",
        text: new TextDecoder().decode(body.subarray(3, 3 + dlen)),
      };
    }
    case MsgType.FileChunk: {
      const dlen = bdv.getUint16(49, false);
      return {
        type: "FileChunk",
        transferId: bdv.getUint32(0, false),
        chunkKind: body[4],
        chunkIndex: bdv.getUint32(5, false),
        totalSize: Number(bdv.getBigUint64(9, false)),
        sha256: body.subarray(17, 49),
        data: body.subarray(51, 51 + dlen),
      };
    }
    case MsgType.Heartbeat:
      return {
        type: "Heartbeat",
        echoTimestampUs: bdv.getBigUint64(0, false),
        isPong: body[8] !== 0,
      };
    default:
      return { type: "Unknown", msgType, body };
  }
}
