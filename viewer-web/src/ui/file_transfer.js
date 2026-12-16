import { sha256 } from "../crypto/primitives.js";
import { encodeFileChunk } from "../protocol/wire.js";

const CHUNK_SIZE = 24 * 1024;
export const CHUNK_KIND_OFFER = 0x01;
export const CHUNK_KIND_DATA = 0x02;
export const CHUNK_KIND_ACK = 0x03;
export const CHUNK_KIND_COMPLETE = 0x04;

export async function sendFileInChunks(file, sendEncrypted, onProgress) {
  const buf = new Uint8Array(await file.arrayBuffer());
  const digest = sha256(buf);
  const transferId = Math.floor(Math.random() * 0xffffffff) >>> 0;
  const nameBytes = new TextEncoder().encode(file.name);

  sendEncrypted(encodeFileChunk(transferId, CHUNK_KIND_OFFER, 0, buf.length, digest, nameBytes));

  let idx = 0;
  for (let off = 0; off < buf.length; off += CHUNK_SIZE) {
    const slice = buf.subarray(off, Math.min(buf.length, off + CHUNK_SIZE));
    sendEncrypted(encodeFileChunk(transferId, CHUNK_KIND_DATA, idx++, buf.length, digest, slice));
    if (onProgress) onProgress(Math.min(100, Math.round(((off + slice.length) / buf.length) * 100)));
  }

  sendEncrypted(
    encodeFileChunk(transferId, CHUNK_KIND_COMPLETE, idx, buf.length, digest, new Uint8Array(0))
  );
}

/// Assembles inbound chunked files from the host, verifies SHA-256, and emits CHUNK_KIND_ACK.
export class InboundFileAssembler {
  constructor(maxBytes = 128 * 1024 * 1024) {
    this.maxBytes = maxBytes;
    this.active = new Map();
  }

  handleChunk(chunk, sendEncrypted, onComplete) {
    const { transferId, chunkKind, chunkIndex, totalSize, sha256: expectedHash, data } = chunk;
    if (chunkKind === CHUNK_KIND_OFFER) {
      if (totalSize > this.maxBytes) throw new Error("inbound file exceeds max allowed size");
      const filename = new TextDecoder().decode(data).replace(/[/\\]/g, "_") || "download.bin";
      this.active.set(transferId, {
        filename,
        totalSize,
        expectedHash: new Uint8Array(expectedHash),
        parts: [],
        received: 0,
        lastIndex: -1,
      });
      sendEncrypted?.(
        encodeFileChunk(transferId, CHUNK_KIND_ACK, 0, totalSize, expectedHash, new Uint8Array(0))
      );
      return null;
    }

    const entry = this.active.get(transferId);
    if (!entry) return null;

    if (chunkKind === CHUNK_KIND_DATA) {
      if (chunkIndex <= entry.lastIndex) {
        sendEncrypted?.(
          encodeFileChunk(transferId, CHUNK_KIND_ACK, chunkIndex, entry.totalSize, entry.expectedHash, new Uint8Array(0))
        );
        return null;
      }
      if (entry.received + data.length > entry.totalSize) {
        this.active.delete(transferId);
        throw new Error("inbound chunk exceeds declared totalSize");
      }
      entry.parts.push(new Uint8Array(data));
      entry.received += data.length;
      entry.lastIndex = chunkIndex;
      sendEncrypted?.(
        encodeFileChunk(transferId, CHUNK_KIND_ACK, chunkIndex, entry.totalSize, entry.expectedHash, new Uint8Array(0))
      );
      return null;
    }

    if (chunkKind === CHUNK_KIND_COMPLETE) {
      this.active.delete(transferId);
      const assembled = new Uint8Array(entry.received);
      let off = 0;
      for (const p of entry.parts) {
        assembled.set(p, off);
        off += p.length;
      }
      const actual = sha256(assembled);
      const match =
        entry.received === entry.totalSize &&
        actual.length === entry.expectedHash.length &&
        actual.every((b, i) => b === entry.expectedHash[i]);
      if (!match) {
        throw new Error("inbound file SHA-256 verification failed");
      }
      sendEncrypted?.(
        encodeFileChunk(transferId, CHUNK_KIND_ACK, chunkIndex, entry.totalSize, actual, new Uint8Array(0))
      );
      const result = { filename: entry.filename, bytes: assembled };
      onComplete?.(result);
      return result;
    }
    return null;
  }
}
