import test from "node:test";
import assert from "node:assert/strict";
import {
  blake2s,
  aeadEncrypt,
  aeadDecrypt,
  ed25519PublicKey,
  ed25519Sign,
  ed25519Verify,
  deriveDeviceId,
  randomBytes,
  sha256,
  signRegistration,
} from "../src/crypto/primitives.js";
import { NoiseXXPeer } from "../src/crypto/noise_xx.js";
import {
  OuterType,
  ReplayWindow,
  TileCodec,
  decodeInner,
  decodeOuter,
  encodeFileChunk,
  encodeHandshakeIdentity,
  encodeOuter,
  sanitizeDisplayName,
} from "../src/protocol/wire.js";
import { decodeTileToRgba } from "../src/protocol/tile_decoder.js";
import {
  CHUNK_KIND_ACK,
  CHUNK_KIND_COMPLETE,
  CHUNK_KIND_DATA,
  CHUNK_KIND_OFFER,
  InboundFileAssembler,
} from "../src/ui/file_transfer.js";

test("BLAKE2s-256 matches RFC 7693 empty input vector", () => {
  const out = blake2s(new Uint8Array(0));
  const hex = Array.from(out, (b) => b.toString(16).padStart(2, "0")).join("");
  assert.equal(hex, "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9");
});

test("ChaCha20-Poly1305 AEAD encrypt/decrypt and tamper detection", () => {
  const key = randomBytes(32);
  const nonce = randomBytes(12);
  const ad = new TextEncoder().encode("AEGIS_AD");
  const pt = new TextEncoder().encode("zero-knowledge frame");
  const ct = aeadEncrypt(key, nonce, ad, pt);
  const dec = aeadDecrypt(key, nonce, ad, ct);
  assert.deepEqual(dec, pt);

  ct[0] ^= 0xff;
  assert.throws(() => aeadDecrypt(key, nonce, ad, ct));
});

test("Noise_XX_25519_ChaChaPoly_BLAKE2s full handshake + Ed25519 identity binding", () => {
  const init = new NoiseXXPeer("initiator");
  const resp = new NoiseXXPeer("responder");

  const m1 = init.writeMessage();
  resp.readMessage(m1);
  const m2 = resp.writeMessage();
  init.readMessage(m2);
  const m3 = init.writeMessage();
  resp.readMessage(m3);

  const txInit = init.intoTransport();
  const txResp = resp.intoTransport();
  assert.deepEqual(txInit.handshakeHash, txResp.handshakeHash);

  const hostSeed = randomBytes(32);
  const hostPk = ed25519PublicKey(hostSeed);
  const hostId = deriveDeviceId(hostPk);
  const sig = txResp.signIdentityBinding(hostSeed, hostId);
  assert.equal(ed25519Verify(hostPk, new Uint8Array([1, 2]), ed25519Sign(hostSeed, new Uint8Array([1, 2]))), true);

  const inner = encodeHandshakeIdentity(hostPk, hostId, sig, "TestHost");
  const ct = txResp.encrypt(inner);
  const outer = encodeOuter(OuterType.NoiseTransport, 42, 1, ct);
  const parsedOuter = decodeOuter(outer);
  const pt = txInit.decrypt(parsedOuter.payload);
  const parsedInner = decodeInner(pt);

  assert.equal(parsedInner.type, "HandshakeIdentity");
  txInit.verifyPeerIdentity(parsedInner.edPubKey, parsedInner.deviceId, parsedInner.sig);
});

test("RGB565 + LZ4 tile decoder decodes reduced color depth tile", () => {
  // 2x1 RGB565 pixels (pure red 0xF800, pure blue 0x001F), raw LZ4 literal block
  // prepend size = 4 (LE: 04 00 00 00), LZ4 token = 0x40 (4 literals, 0 match)
  const lz4Payload = new Uint8Array([4, 0, 0, 0, 0x40, 0x00, 0xf8, 0x1f, 0x00]);
  const rgba = decodeTileToRgba({
    w: 2,
    h: 1,
    codec: TileCodec.Lz4Rgb565,
    data: lz4Payload,
  });
  assert.deepEqual(Array.from(rgba), [248, 0, 0, 255, 0, 0, 248, 255]);
});

test("signRegistration produces valid Ed25519 signature over AEGIS_REGISTER_V1", () => {
  const seed = randomBytes(32);
  const pk = ed25519PublicKey(seed);
  const devId = deriveDeviceId(pk);
  const ts = 1700000123;
  const sig = signRegistration(seed, devId, ts);

  const prefix = new TextEncoder().encode("AEGIS_REGISTER_V1");
  const expectedMsg = new Uint8Array(prefix.length + 12);
  expectedMsg.set(prefix, 0);
  const dv = new DataView(expectedMsg.buffer);
  dv.setUint32(prefix.length, devId, false);
  dv.setBigUint64(prefix.length + 4, BigInt(ts), false);
  assert.equal(ed25519Verify(pk, expectedMsg, sig), true);
});

test("InboundFileAssembler verifies SHA-256 and emits chunk ACKs", () => {
  const payload = new TextEncoder().encode("aegis bidirectional file transfer test");
  const digest = sha256(payload);
  const assembler = new InboundFileAssembler(1024 * 1024);
  const acks = [];
  const captureSend = (buf) => {
    const decoded = decodeInner(buf);
    if (decoded.type === "FileChunk" && decoded.chunkKind === CHUNK_KIND_ACK) {
      acks.push(decoded.chunkIndex);
    }
  };

  const offer = decodeInner(
    encodeFileChunk(9, CHUNK_KIND_OFFER, 0, payload.length, digest, new TextEncoder().encode("../evil/doc.txt"))
  );
  assembler.handleChunk(offer, captureSend);

  const dataChunk = decodeInner(encodeFileChunk(9, CHUNK_KIND_DATA, 0, payload.length, digest, payload));
  assembler.handleChunk(dataChunk, captureSend);

  let completed = null;
  const compChunk = decodeInner(
    encodeFileChunk(9, CHUNK_KIND_COMPLETE, 1, payload.length, digest, new Uint8Array(0))
  );
  assembler.handleChunk(compChunk, captureSend, (res) => {
    completed = res;
  });

  assert.ok(completed);
  assert.equal(completed.filename, ".._evil_doc.txt");
  assert.deepEqual(completed.bytes, payload);
  assert.deepEqual(acks, [0, 0, 1]);
});

test("sanitizeDisplayName neutralizes XSS payloads and ReplayWindow blocks duplicates", () => {
  const clean = sanitizeDisplayName('<img src=x onerror="alert(1)">Alice');
  assert.equal(clean.includes("<"), false);
  assert.equal(clean.includes(">"), false);
  assert.equal(clean, "img src=x onerror=alert(1)Alice");

  const rw = new ReplayWindow();
  assert.equal(rw.checkAndAccept(0), false);
  assert.equal(rw.checkAndAccept(1), true);
  assert.equal(rw.checkAndAccept(1), false);
  assert.equal(rw.checkAndAccept(5), true);
  assert.equal(rw.checkAndAccept(3), true);
  assert.equal(rw.checkAndAccept(3), false);
});
