import { sha256 } from "../crypto/primitives.js";
import { encodeFileChunk } from "../protocol/wire.js";

const CHUNK_SIZE = 24 * 1024;

export async function sendFileInChunks(file, sendEncrypted, onProgress) {
  const buf = new Uint8Array(await file.arrayBuffer());
  const digest = sha256(buf);
  const transferId = Math.floor(Math.random() * 0xffffffff) >>> 0;
  const nameBytes = new TextEncoder().encode(file.name);

  // 0x01 = OFFER
  sendEncrypted(encodeFileChunk(transferId, 0x01, 0, buf.length, digest, nameBytes));

  let idx = 0;
  for (let off = 0; off < buf.length; off += CHUNK_SIZE) {
    const slice = buf.subarray(off, Math.min(buf.length, off + CHUNK_SIZE));
    sendEncrypted(encodeFileChunk(transferId, 0x02, idx++, buf.length, digest, slice));
    if (onProgress) onProgress(Math.min(100, Math.round(((off + slice.length) / buf.length) * 100)));
  }

  // 0x04 = COMPLETE
  sendEncrypted(encodeFileChunk(transferId, 0x04, idx, buf.length, digest, new Uint8Array(0)));
}
