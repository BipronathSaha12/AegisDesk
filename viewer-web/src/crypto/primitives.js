// Pure ES Module cryptographic primitives matching RFC 7693 (BLAKE2s),
// RFC 8439 (ChaCha20-Poly1305), RFC 7748 (X25519), and RFC 8032 (Ed25519).
// Zero runtime dependencies; works in both modern browsers and Node.js.

const u32 = (x) => x >>> 0;
const rotr32 = (v, n) => u32((v >>> n) | (v << (32 - n)));

// --- SHA-256 (WebCrypto async + pure JS sync fallback for Device ID & File SHA-256) ---
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export function sha256(data) {
  const msg = data instanceof Uint8Array ? data : new Uint8Array(data);
  const bitLen = BigInt(msg.length) * 8n;
  const padLen = ((56 - ((msg.length + 1) % 64)) + 64) % 64;
  const padded = new Uint8Array(msg.length + 1 + padLen + 8);
  padded.set(msg);
  padded[msg.length] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setBigUint64(padded.length - 8, bitLen, false);

  const H = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  const w = new Uint32Array(64);
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = u32(w[i - 16] + s0 + w[i - 7] + s1);
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = u32(h + S1 + ch + SHA256_K[i] + w[i]);
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = u32(S0 + maj);
      h = g; g = f; f = e; e = u32(d + t1);
      d = c; c = b; b = a; a = u32(t1 + t2);
    }
    H[0] = u32(H[0] + a); H[1] = u32(H[1] + b); H[2] = u32(H[2] + c); H[3] = u32(H[3] + d);
    H[4] = u32(H[4] + e); H[5] = u32(H[5] + f); H[6] = u32(H[6] + g); H[7] = u32(H[7] + h);
  }
  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) odv.setUint32(i * 4, H[i], false);
  return out;
}

// --- SHA-512 (needed for RFC 8032 Ed25519) ---
const SHA512_K = [
  0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn, 0xe9b5dba58189dbbcn,
  0x3956c25bf348b538n, 0x59f111f1b605d019n, 0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n,
  0xd807aa98a3030242n, 0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n,
  0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n, 0xc19bf174cf692694n,
  0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n, 0x0fc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n,
  0x2de92c6f592b0275n, 0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n,
  0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn, 0xbf597fc7beef0ee4n,
  0xc6e00bf33da88fc2n, 0xd5a79147930aa725n, 0x06ca6351e003826fn, 0x142929670a0e6e70n,
  0x27b70a8546d22ffcn, 0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn,
  0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n, 0x92722c851482353bn,
  0xa2bfe8a14cf10364n, 0xa81a664bbc423001n, 0xc24b8b70d0f89791n, 0xc76c51a30654be30n,
  0xd192e819d6ef5218n, 0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n,
  0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n, 0x34b0bcb5e19b48a8n,
  0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn, 0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n,
  0x748f82ee5defb2fcn, 0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn,
  0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n, 0xc67178f2e372532bn,
  0xca273eceea26619cn, 0xd186b8c721c0c207n, 0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n,
  0x06f067aa72176fban, 0x0a637dc5a2c898a6n, 0x113f9804bef90daen, 0x1b710b35131c471bn,
  0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn, 0x431d67c49c100d4cn,
  0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an, 0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n,
];
const M64 = (1n << 64n) - 1n;
const rotr64 = (v, n) => ((v >> n) | (v << (64n - n))) & M64;

export function sha512(data) {
  const msg = data instanceof Uint8Array ? data : new Uint8Array(data);
  const bitLen = BigInt(msg.length) * 8n;
  const padLen = ((112 - ((msg.length + 1) % 128)) + 128) % 128;
  const padded = new Uint8Array(msg.length + 1 + padLen + 16);
  padded.set(msg);
  padded[msg.length] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setBigUint64(padded.length - 16, bitLen >> 64n, false);
  dv.setBigUint64(padded.length - 8, bitLen & M64, false);

  const H = [
    0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
    0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n,
  ];
  const w = new Array(80);
  for (let off = 0; off < padded.length; off += 128) {
    for (let i = 0; i < 16; i++) w[i] = dv.getBigUint64(off + i * 8, false);
    for (let i = 16; i < 80; i++) {
      const s0 = rotr64(w[i - 15], 1n) ^ rotr64(w[i - 15], 8n) ^ (w[i - 15] >> 7n);
      const s1 = rotr64(w[i - 2], 19n) ^ rotr64(w[i - 2], 61n) ^ (w[i - 2] >> 6n);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & M64;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 80; i++) {
      const S1 = rotr64(e, 14n) ^ rotr64(e, 18n) ^ rotr64(e, 41n);
      const ch = (e & f) ^ ((~e & M64) & g);
      const t1 = (h + S1 + ch + SHA512_K[i] + w[i]) & M64;
      const S0 = rotr64(a, 28n) ^ rotr64(a, 34n) ^ rotr64(a, 39n);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) & M64;
      h = g; g = f; f = e; e = (d + t1) & M64;
      d = c; c = b; b = a; a = (t1 + t2) & M64;
    }
    H[0] = (H[0] + a) & M64; H[1] = (H[1] + b) & M64; H[2] = (H[2] + c) & M64; H[3] = (H[3] + d) & M64;
    H[4] = (H[4] + e) & M64; H[5] = (H[5] + f) & M64; H[6] = (H[6] + g) & M64; H[7] = (H[7] + h) & M64;
  }
  const out = new Uint8Array(64);
  const odv = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) odv.setBigUint64(i * 8, H[i], false);
  return out;
}

// --- BLAKE2s-256 (RFC 7693) ---
const B2S_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);
const B2S_SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

function b2sG(v, a, b, c, d, x, y) {
  v[a] = u32(v[a] + v[b] + x);
  v[d] = rotr32(v[d] ^ v[a], 16);
  v[c] = u32(v[c] + v[d]);
  v[b] = rotr32(v[b] ^ v[c], 12);
  v[a] = u32(v[a] + v[b] + y);
  v[d] = rotr32(v[d] ^ v[a], 8);
  v[c] = u32(v[c] + v[d]);
  v[b] = rotr32(v[b] ^ v[c], 7);
}

export function blake2s(input, outLen = 32, key = null) {
  const h = new Uint32Array(B2S_IV);
  const klen = key ? key.length : 0;
  h[0] ^= 0x01010000 ^ (klen << 8) ^ outLen;

  const totalData = key && klen > 0 ? new Uint8Array(64 + input.length) : input;
  if (key && klen > 0) {
    totalData.set(key, 0);
    totalData.set(input, 64);
  }

  const v = new Uint32Array(16);
  const m = new Uint32Array(16);

  const compress = (block, t, last) => {
    for (let i = 0; i < 8; i++) {
      v[i] = h[i];
      v[i + 8] = B2S_IV[i];
    }
    v[12] ^= u32(t);
    v[13] ^= Math.floor(t / 0x100000000) >>> 0;
    if (last) v[14] = ~v[14] >>> 0;
    const dv = new DataView(block.buffer, block.byteOffset, 64);
    for (let i = 0; i < 16; i++) m[i] = dv.getUint32(i * 4, true);
    for (let r = 0; r < 10; r++) {
      const s = B2S_SIGMA[r];
      b2sG(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
      b2sG(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
      b2sG(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
      b2sG(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
      b2sG(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
      b2sG(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
      b2sG(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
      b2sG(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (let i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
  };

  let offset = 0;
  const block = new Uint8Array(64);
  if (totalData.length === 0) {
    compress(block, 0, true);
  } else {
    while (offset + 64 < totalData.length) {
      compress(totalData.subarray(offset, offset + 64), offset + 64, false);
      offset += 64;
    }
    block.fill(0);
    block.set(totalData.subarray(offset));
    compress(block, totalData.length, true);
  }

  const out = new Uint8Array(outLen);
  const odv = new DataView(out.buffer);
  for (let i = 0; i < 8 && i * 4 < outLen; i++) {
    const tmp = h[i];
    for (let j = 0; j < 4 && i * 4 + j < outLen; j++) {
      out[i * 4 + j] = (tmp >>> (j * 8)) & 0xff;
    }
  }
  void odv;
  return out;
}

export function hmacBlake2s(key, data) {
  const block = new Uint8Array(64);
  if (key.length > 64) block.set(blake2s(key));
  else block.set(key);

  const ipad = new Uint8Array(64 + data.length);
  const opad = new Uint8Array(64 + 32);
  for (let i = 0; i < 64; i++) {
    ipad[i] = block[i] ^ 0x36;
    opad[i] = block[i] ^ 0x5c;
  }
  ipad.set(data, 64);
  opad.set(blake2s(ipad), 64);
  return blake2s(opad);
}

// --- ChaCha20-Poly1305 (RFC 8439) ---
function chachaBlock(key, counter, nonce) {
  const st = new Uint32Array(16);
  st[0] = 0x61707865; st[1] = 0x3320646e; st[2] = 0x79622d32; st[3] = 0x6b206574;
  const kdv = new DataView(key.buffer, key.byteOffset, 32);
  const ndv = new DataView(nonce.buffer, nonce.byteOffset, 12);
  for (let i = 0; i < 8; i++) st[4 + i] = kdv.getUint32(i * 4, true);
  st[12] = counter >>> 0;
  st[13] = ndv.getUint32(0, true);
  st[14] = ndv.getUint32(4, true);
  st[15] = ndv.getUint32(8, true);

  const w = new Uint32Array(st);
  const qr = (a, b, c, d) => {
    w[a] = u32(w[a] + w[b]); w[d] = rotr32(w[d] ^ w[a], 16);
    w[c] = u32(w[c] + w[d]); w[b] = rotr32(w[b] ^ w[c], 20);
    w[a] = u32(w[a] + w[b]); w[d] = rotr32(w[d] ^ w[a], 24);
    w[c] = u32(w[c] + w[d]); w[b] = rotr32(w[b] ^ w[c], 25);
  };
  // Note: RFC 8439 rotations are 16, 12, 8, 7 (fix left-rotate -> right-rotate 16, 20, 24, 25!)
  // Wait: rotl32(x, 16)=rotr32(x, 16); rotl32(x, 12)=rotr32(x, 20); rotl32(x, 8)=rotr32(x, 24); rotl32(x, 7)=rotr32(x, 25). Correct!
  for (let i = 0; i < 10; i++) {
    qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
    qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
  }
  const out = new Uint8Array(64);
  const odv = new DataView(out.buffer);
  for (let i = 0; i < 16; i++) odv.setUint32(i * 4, u32(w[i] + st[i]), true);
  return out;
}

function chachaXor(key, counter, nonce, data) {
  const out = new Uint8Array(data.length);
  for (let off = 0; off < data.length; off += 64) {
    const blk = chachaBlock(key, counter++, nonce);
    const len = Math.min(64, data.length - off);
    for (let i = 0; i < len; i++) out[off + i] = data[off + i] ^ blk[i];
  }
  return out;
}

function bytesToLeBigInt(bytes) {
  let v = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i]);
  return v;
}

function poly1305Tag(otk, ad, ciphertext) {
  const P = (1n << 130n) - 5n;
  const rBytes = new Uint8Array(otk.subarray(0, 16));
  rBytes[3] &= 15; rBytes[7] &= 15; rBytes[11] &= 15; rBytes[15] &= 15;
  rBytes[4] &= 252; rBytes[8] &= 252; rBytes[12] &= 252;
  const r = bytesToLeBigInt(rBytes);
  const s = bytesToLeBigInt(otk.subarray(16, 32));

  let acc = 0n;
  const feed = (buf) => {
    for (let off = 0; off < buf.length; off += 16) {
      const chunk = buf.subarray(off, Math.min(buf.length, off + 16));
      let n = bytesToLeBigInt(chunk) + (1n << BigInt(chunk.length * 8));
      acc = ((acc + n) * r) % P;
    }
  };
  const pad16 = (len) => (len % 16 === 0 ? new Uint8Array(0) : new Uint8Array(16 - (len % 16)));
  const macData = new Uint8Array(
    ad.length + pad16(ad.length).length + ciphertext.length + pad16(ciphertext.length).length + 16
  );
  let pos = 0;
  macData.set(ad, pos); pos += ad.length + pad16(ad.length).length;
  macData.set(ciphertext, pos); pos += ciphertext.length + pad16(ciphertext.length).length;
  const dv = new DataView(macData.buffer);
  dv.setBigUint64(pos, BigInt(ad.length), true);
  dv.setBigUint64(pos + 8, BigInt(ciphertext.length), true);
  feed(macData);

  acc = (acc + s) & ((1n << 128n) - 1n);
  const tag = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    tag[i] = Number((acc >> BigInt(i * 8)) & 0xffn);
  }
  return tag;
}

export function aeadEncrypt(key, nonce12, ad, plaintext) {
  const otk = chachaBlock(key, 0, nonce12).subarray(0, 32);
  const ct = chachaXor(key, 1, nonce12, plaintext);
  const tag = poly1305Tag(otk, ad, ct);
  const out = new Uint8Array(ct.length + 16);
  out.set(ct, 0);
  out.set(tag, ct.length);
  return out;
}

export function aeadDecrypt(key, nonce12, ad, ciphertextWithTag) {
  if (ciphertextWithTag.length < 16) throw new Error("ciphertext too short");
  const ct = ciphertextWithTag.subarray(0, ciphertextWithTag.length - 16);
  const tag = ciphertextWithTag.subarray(ciphertextWithTag.length - 16);
  const otk = chachaBlock(key, 0, nonce12).subarray(0, 32);
  const expected = poly1305Tag(otk, ad, ct);
  let diff = 0;
  for (let i = 0; i < 16; i++) diff |= tag[i] ^ expected[i];
  if (diff !== 0) throw new Error("ChaCha20-Poly1305 AEAD tag verification failed");
  return chachaXor(key, 1, nonce12, ct);
}

// --- Curve25519 / X25519 (RFC 7748) ---
const P25519 = (1n << 255n) - 19n;
const modP = (x) => ((x % P25519) + P25519) % P25519;
function powMod(base, exp, mod) {
  let res = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) res = (res * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return res;
}
const invP = (x) => powMod(x, P25519 - 2n, P25519);

function decodeUCoord(u) {
  const copy = new Uint8Array(u);
  copy[31] &= 127;
  return bytesToLeBigInt(copy);
}

function encodeLe32(v) {
  const out = new Uint8Array(32);
  let x = v;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

export function x25519(scalarBytes, uBytes) {
  const s = new Uint8Array(scalarBytes);
  s[0] &= 248; s[31] &= 127; s[31] |= 64;
  const k = bytesToLeBigInt(s);
  const u = decodeUCoord(uBytes);
  let x1 = u, x2 = 1n, z2 = 0n, x3 = u, z3 = 1n, swap = 0n;
  for (let t = 254n; t >= 0n; t--) {
    const kt = (k >> t) & 1n;
    swap ^= kt;
    if (swap) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
    swap = kt;
    const A = modP(x2 + z2);
    const AA = modP(A * A);
    const B = modP(x2 - z2);
    const BB = modP(B * B);
    const E = modP(AA - BB);
    const C = modP(x3 + z3);
    const D = modP(x3 - z3);
    const DA = modP(D * A);
    const CB = modP(C * B);
    x3 = modP((DA + CB) * (DA + CB));
    z3 = modP(x1 * modP((DA - CB) * (DA - CB)));
    x2 = modP(AA * BB);
    z2 = modP(E * modP(AA + modP(121665n * E)));
  }
  if (swap) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
  return encodeLe32(modP(x2 * invP(z2)));
}

export function x25519Base(priv) {
  const base = new Uint8Array(32);
  base[0] = 9;
  return x25519(priv, base);
}

// --- Ed25519 (RFC 8032) ---
const ED_L = (1n << 252n) + 27742317777372353535851937790883648493n;
const ED_D = modP(-121665n * invP(121666n));
const ED_I = powMod(2n, (P25519 - 1n) / 4n, P25519);
const ED_GY = modP(4n * invP(5n));
const ED_GX = (() => {
  const yy = modP(ED_GY * ED_GY);
  const u = modP(yy - 1n);
  const v = modP(ED_D * yy + 1n);
  const xx = modP(u * invP(v));
  let x = powMod(xx, (P25519 + 3n) / 8n, P25519);
  if (modP(x * x) !== xx) x = modP(x * ED_I);
  if (x & 1n) x = P25519 - x;
  return x;
})();

function edAdd(p, q) {
  const [X1, Y1, Z1, T1] = p;
  const [X2, Y2, Z2, T2] = q;
  const A = modP((Y1 - X1) * (Y2 - X2));
  const B = modP((Y1 + X1) * (Y2 + X2));
  const C = modP(T1 * 2n * ED_D * T2);
  const D = modP(Z1 * 2n * Z2);
  const E = modP(B - A);
  const F = modP(D - C);
  const G = modP(D + C);
  const H = modP(B + A);
  return [modP(E * F), modP(G * H), modP(F * G), modP(E * H)];
}

function edScalarMult(s, pt = [ED_GX, ED_GY, 1n, modP(ED_GX * ED_GY)]) {
  let acc = [0n, 1n, 1n, 0n];
  let cur = pt;
  let k = s;
  while (k > 0n) {
    if (k & 1n) acc = edAdd(acc, cur);
    cur = edAdd(cur, cur);
    k >>= 1n;
  }
  return acc;
}

function edEncodePoint(pt) {
  const [X, Y, Z] = pt;
  const iz = invP(Z);
  const x = modP(X * iz);
  const y = modP(Y * iz);
  const out = encodeLe32(y);
  if (x & 1n) out[31] |= 0x80;
  return out;
}

function edDecodePoint(bytes) {
  const y = bytesToLeBigInt(bytes) & ((1n << 255n) - 1n);
  if (y >= P25519) return null;
  const sign = (bytes[31] >> 7) & 1;
  const yy = modP(y * y);
  const u = modP(yy - 1n);
  const v = modP(ED_D * yy + 1n);
  // x = u*v^3 * (u*v^7)^((p-5)/8)
  const v3 = modP(v * v * v);
  const v7 = modP(v3 * v3 * v);
  let x = modP(u * v3 * powMod(modP(u * v7), (P25519 - 5n) / 8n, P25519));
  const vx2 = modP(v * x * x);
  if (vx2 !== u) {
    if (vx2 === modP(-u)) x = modP(x * ED_I);
    else return null;
  }
  if (x === 0n && sign === 1) return null;
  if (Number(x & 1n) !== sign) x = P25519 - x;
  return [x, y, 1n, modP(x * y)];
}

function edPrefixKey(seed) {
  const h = sha512(seed);
  const aBytes = new Uint8Array(h.subarray(0, 32));
  aBytes[0] &= 248; aBytes[31] &= 63; aBytes[31] |= 64;
  return { a: bytesToLeBigInt(aBytes), prefix: h.subarray(32, 64) };
}

export function ed25519PublicKey(seed) {
  const { a } = edPrefixKey(seed);
  return edEncodePoint(edScalarMult(a));
}

export function ed25519Sign(seed, msg) {
  const { a, prefix } = edPrefixKey(seed);
  const pk = edEncodePoint(edScalarMult(a));
  const rIn = new Uint8Array(32 + msg.length);
  rIn.set(prefix, 0);
  rIn.set(msg, 32);
  const r = bytesToLeBigInt(sha512(rIn)) % ED_L;
  const R = edEncodePoint(edScalarMult(r));

  const kIn = new Uint8Array(64 + msg.length);
  kIn.set(R, 0);
  kIn.set(pk, 32);
  kIn.set(msg, 64);
  const k = bytesToLeBigInt(sha512(kIn)) % ED_L;
  const S = (r + k * a) % ED_L;

  const sig = new Uint8Array(64);
  sig.set(R, 0);
  sig.set(encodeLe32(S), 32);
  return sig;
}

export function ed25519Verify(pk, msg, sig) {
  if (pk.length !== 32 || sig.length !== 64) return false;
  const A = edDecodePoint(pk);
  const R = edDecodePoint(sig.subarray(0, 32));
  if (!A || !R) return false;
  const S = bytesToLeBigInt(sig.subarray(32, 64));
  if (S >= ED_L) return false;

  const kIn = new Uint8Array(64 + msg.length);
  kIn.set(sig.subarray(0, 32), 0);
  kIn.set(pk, 32);
  kIn.set(msg, 64);
  const k = bytesToLeBigInt(sha512(kIn)) % ED_L;

  const lhs = edScalarMult(S);
  const rhs = edAdd(R, edScalarMult(k, A));
  const lhsEnc = edEncodePoint(lhs);
  const rhsEnc = edEncodePoint(rhs);
  let diff = 0;
  for (let i = 0; i < 32; i++) diff |= lhsEnc[i] ^ rhsEnc[i];
  return diff === 0;
}

export function randomBytes(len) {
  const buf = new Uint8Array(len);
  globalThis.crypto.getRandomValues(buf);
  return buf;
}

export function deriveDeviceId(ed25519Pk) {
  const input = new Uint8Array(18 + 32);
  input.set(new TextEncoder().encode("AEGIS_DEVICE_ID_V1"), 0);
  input.set(ed25519Pk, 18);
  const digest = sha256(input);
  const dv = new DataView(digest.buffer);
  const raw = dv.getBigUint64(0, false);
  return 100_000_000 + Number(raw % 900_000_000n);
}

export function pubkeyFingerprintHex(ed25519Pk) {
  const input = new Uint8Array(11 + 32);
  input.set(new TextEncoder().encode("AEGIS_FP_V1"), 0);
  input.set(ed25519Pk, 11);
  return Array.from(sha256(input), (b) => b.toString(16).padStart(2, "0")).join("");
}

export function formatDeviceId(id) {
  const s = String(id).padStart(9, "0");
  return `${s.slice(0, 3)}-${s.slice(3, 6)}-${s.slice(6, 9)}`;
}

// Signs signaling server registration message matching Go `registry.VerifyRegistration`:
// "AEGIS_REGISTER_V1" || device_id (4B BE) || timestamp (8B BE)
export function signRegistration(edSeed, deviceId, timestampUnix) {
  const prefix = new TextEncoder().encode("AEGIS_REGISTER_V1");
  const msg = new Uint8Array(prefix.length + 12);
  msg.set(prefix, 0);
  const dv = new DataView(msg.buffer);
  dv.setUint32(prefix.length, deviceId >>> 0, false);
  dv.setBigUint64(prefix.length + 4, BigInt(timestampUnix), false);
  return ed25519Sign(edSeed, msg);
}
