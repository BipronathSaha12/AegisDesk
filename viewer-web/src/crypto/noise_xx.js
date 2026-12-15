// Noise_XX_25519_ChaChaPoly_BLAKE2s (exact match to Rust `snow 0.9` implementation)
import {
  aeadDecrypt,
  aeadEncrypt,
  blake2s,
  ed25519Sign,
  ed25519Verify,
  hmacBlake2s,
  randomBytes,
  x25519,
  x25519Base,
  deriveDeviceId,
} from "./primitives.js";

const PROTOCOL_NAME = new TextEncoder().encode("Noise_XX_25519_ChaChaPoly_BLAKE2s");

function noiseNonce(n) {
  const out = new Uint8Array(12);
  const dv = new DataView(out.buffer);
  dv.setBigUint64(4, BigInt(n), true); // 4 zero bytes + 64-bit LE counter
  return out;
}

function hkdf2(chainingKey, ikm) {
  const tempKey = hmacBlake2s(chainingKey, ikm);
  const out1 = hmacBlake2s(tempKey, new Uint8Array([0x01]));
  const in2 = new Uint8Array(33);
  in2.set(out1, 0);
  in2[32] = 0x02;
  const out2 = hmacBlake2s(tempKey, in2);
  return [out1, out2];
}

class CipherState {
  constructor(key = null) {
    this.k = key;
    this.n = 0;
  }
  hasKey() {
    return this.k !== null;
  }
  encryptWithAd(ad, plaintext) {
    if (!this.k) return plaintext;
    const ct = aeadEncrypt(this.k, noiseNonce(this.n), ad, plaintext);
    this.n += 1;
    return ct;
  }
  decryptWithAd(ad, ciphertext) {
    if (!this.k) return ciphertext;
    const pt = aeadDecrypt(this.k, noiseNonce(this.n), ad, ciphertext);
    this.n += 1;
    return pt;
  }
}

class SymmetricState {
  constructor() {
    this.h = new Uint8Array(32);
    if (PROTOCOL_NAME.length <= 32) {
      this.h.set(PROTOCOL_NAME);
    } else {
      this.h = blake2s(PROTOCOL_NAME);
    }
    this.ck = new Uint8Array(this.h);
    this.cs = new CipherState(null);
  }
  mixHash(data) {
    const buf = new Uint8Array(this.h.length + data.length);
    buf.set(this.h, 0);
    buf.set(data, this.h.length);
    this.h = blake2s(buf);
  }
  mixKey(ikm) {
    const [ck, tempK] = hkdf2(this.ck, ikm);
    this.ck = ck;
    this.cs = new CipherState(tempK);
  }
  encryptAndHash(plaintext) {
    const ct = this.cs.encryptWithAd(this.h, plaintext);
    this.mixHash(ct);
    return ct;
  }
  decryptAndHash(ciphertext) {
    const pt = this.cs.decryptWithAd(this.h, ciphertext);
    this.mixHash(ciphertext);
    return pt;
  }
  split() {
    const [k1, k2] = hkdf2(this.ck, new Uint8Array(0));
    return [new CipherState(k1), new CipherState(k2)];
  }
}

export class NoiseXXPeer {
  constructor(role = "initiator") {
    this.role = role;
    this.ss = new SymmetricState();
    this.ss.mixHash(new Uint8Array(0)); // empty prologue
    this.sPriv = randomBytes(32);
    this.sPub = x25519Base(this.sPriv);
    this.ePriv = null;
    this.ePub = null;
    this.re = null;
    this.rs = null;
    this.step = 0;
  }

  writeMessage(payload = new Uint8Array(0)) {
    if (this.role === "initiator" && this.step === 0) {
      // -> e
      this.ePriv = randomBytes(32);
      this.ePub = x25519Base(this.ePriv);
      this.ss.mixHash(this.ePub);
      const encPayload = this.ss.encryptAndHash(payload);
      this.step = 1;
      const out = new Uint8Array(32 + encPayload.length);
      out.set(this.ePub, 0);
      out.set(encPayload, 32);
      return out;
    }
    if (this.role === "responder" && this.step === 1) {
      // <- e, ee, s, es
      this.ePriv = randomBytes(32);
      this.ePub = x25519Base(this.ePriv);
      this.ss.mixHash(this.ePub);
      this.ss.mixKey(x25519(this.ePriv, this.re));
      const encS = this.ss.encryptAndHash(this.sPub);
      this.ss.mixKey(x25519(this.sPriv, this.re));
      const encPayload = this.ss.encryptAndHash(payload);
      this.step = 2;
      const out = new Uint8Array(32 + encS.length + encPayload.length);
      out.set(this.ePub, 0);
      out.set(encS, 32);
      out.set(encPayload, 32 + encS.length);
      return out;
    }
    if (this.role === "initiator" && this.step === 2) {
      // -> s, se
      const encS = this.ss.encryptAndHash(this.sPub);
      this.ss.mixKey(x25519(this.sPriv, this.re));
      const encPayload = this.ss.encryptAndHash(payload);
      this.step = 3;
      const out = new Uint8Array(encS.length + encPayload.length);
      out.set(encS, 0);
      out.set(encPayload, encS.length);
      return out;
    }
    throw new Error(`Invalid Noise_XX write step ${this.step} for ${this.role}`);
  }

  readMessage(msg) {
    if (this.role === "responder" && this.step === 0) {
      if (msg.length < 32) throw new Error("truncated Noise msg 1");
      this.re = msg.subarray(0, 32);
      this.ss.mixHash(this.re);
      const pt = this.ss.decryptAndHash(msg.subarray(32));
      this.step = 1;
      return pt;
    }
    if (this.role === "initiator" && this.step === 1) {
      if (msg.length < 80) throw new Error("truncated Noise msg 2");
      this.re = msg.subarray(0, 32);
      this.ss.mixHash(this.re);
      this.ss.mixKey(x25519(this.ePriv, this.re));
      this.rs = this.ss.decryptAndHash(msg.subarray(32, 80));
      this.ss.mixKey(x25519(this.ePriv, this.rs));
      const pt = this.ss.decryptAndHash(msg.subarray(80));
      this.step = 2;
      return pt;
    }
    if (this.role === "responder" && this.step === 2) {
      if (msg.length < 48) throw new Error("truncated Noise msg 3");
      this.rs = this.ss.decryptAndHash(msg.subarray(0, 48));
      this.ss.mixKey(x25519(this.ePriv, this.rs));
      const pt = this.ss.decryptAndHash(msg.subarray(48));
      this.step = 3;
      return pt;
    }
    throw new Error(`Invalid Noise_XX read step ${this.step} for ${this.role}`);
  }

  intoTransport() {
    if (this.step !== 3) throw new Error("Handshake not finished");
    const [c1, c2] = this.ss.split();
    const tx = this.role === "initiator" ? c1 : c2;
    const rx = this.role === "initiator" ? c2 : c1;
    return new NoiseTransport(tx, rx, this.sPub, this.rs, this.ss.h);
  }
}

export class NoiseTransport {
  constructor(tx, rx, localStaticPk, remoteStaticPk, handshakeHash) {
    this.tx = tx;
    this.rx = rx;
    this.localStaticPk = localStaticPk;
    this.remoteStaticPk = remoteStaticPk;
    this.handshakeHash = handshakeHash;
  }

  encrypt(plaintext) {
    return this.tx.encryptWithAd(new Uint8Array(0), plaintext);
  }

  decrypt(ciphertext) {
    return this.rx.decryptWithAd(new Uint8Array(0), ciphertext);
  }

  signIdentityBinding(edSeed, deviceId) {
    const msg = buildNoiseBindMsg(deviceId, this.localStaticPk, this.handshakeHash);
    return ed25519Sign(edSeed, msg);
  }

  verifyPeerIdentity(edPubKey, claimedDeviceId, sig) {
    if (deriveDeviceId(edPubKey) !== claimedDeviceId) {
      throw new Error("Device ID mismatch with Ed25519 public key");
    }
    const msg = buildNoiseBindMsg(claimedDeviceId, this.remoteStaticPk, this.handshakeHash);
    if (!ed25519Verify(edPubKey, msg, sig)) {
      throw new Error("Invalid Noise Ed25519 identity binding signature");
    }
  }
}

function buildNoiseBindMsg(deviceId, x25519Pk, handshakeHash) {
  const prefix = new TextEncoder().encode("AEGIS_BIND_V1");
  const msg = new Uint8Array(prefix.length + 4 + 32 + 32);
  msg.set(prefix, 0);
  new DataView(msg.buffer).setUint32(prefix.length, deviceId, false);
  msg.set(x25519Pk, prefix.length + 4);
  msg.set(handshakeHash, prefix.length + 36);
  return msg;
}
