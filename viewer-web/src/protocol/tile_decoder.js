import { TileCodec } from "./wire.js";

// Pure-JS LZ4 block decompressor matching `lz4_flex::compress_prepend_size` (4-byte LE uncompressed len prefix).
export function lz4DecompressPrependSize(src) {
  if (src.length < 4) throw new Error("LZ4 input too short");
  const expectedLen = src[0] | (src[1] << 8) | (src[2] << 16) | (src[3] << 24);
  if (expectedLen < 0 || expectedLen > 64 * 1024) {
    throw new Error(`Invalid LZ4 uncompressed tile size: ${expectedLen}`);
  }
  const out = new Uint8Array(expectedLen);
  let ip = 4;
  let op = 0;

  while (ip < src.length) {
    const token = src[ip++];
    let litLen = token >>> 4;
    if (litLen === 15) {
      let s;
      do {
        s = src[ip++];
        litLen += s;
      } while (s === 255);
    }
    for (let i = 0; i < litLen; i++) {
      out[op++] = src[ip++];
    }
    if (ip >= src.length) break;

    const offset = src[ip] | (src[ip + 1] << 8);
    ip += 2;
    if (offset === 0 || offset > op) throw new Error("Invalid LZ4 match offset");

    let matchLen = (token & 0x0f) + 4;
    if ((token & 0x0f) === 15) {
      let s;
      do {
        s = src[ip++];
        matchLen += s;
      } while (s === 255);
    }
    let matchPos = op - offset;
    for (let i = 0; i < matchLen; i++) {
      out[op++] = out[matchPos++];
    }
  }
  if (op !== expectedLen) throw new Error("LZ4 truncated output");
  return out;
}

export function decodeTileToRgba(tile) {
  const pxCount = tile.w * tile.h;
  switch (tile.codec) {
    case TileCodec.RawRgba:
      return tile.data;
    case TileCodec.Lz4Rgba:
      return lz4DecompressPrependSize(tile.data);
    case TileCodec.Lz4Rgb565: {
      const rgb565 = lz4DecompressPrependSize(tile.data);
      const rgba = new Uint8Array(pxCount * 4);
      for (let i = 0; i < pxCount; i++) {
        const val = rgb565[i * 2] | (rgb565[i * 2 + 1] << 8);
        rgba[i * 4] = ((val >> 11) & 0x1f) << 3;
        rgba[i * 4 + 1] = ((val >> 5) & 0x3f) << 2;
        rgba[i * 4 + 2] = (val & 0x1f) << 3;
        rgba[i * 4 + 3] = 255;
      }
      return rgba;
    }
    case TileCodec.Yuv420Lz4: {
      const yuv = lz4DecompressPrependSize(tile.data);
      const w = tile.w;
      const h = tile.h;
      const uvW = Math.ceil(w / 2);
      const uvH = Math.ceil(h / 2);
      const yLen = w * h;
      const uvLen = uvW * uvH;
      const rgba = new Uint8Array(pxCount * 4);
      for (let row = 0; row < h; row++) {
        for (let col = 0; col < w; col++) {
          const y = yuv[row * w + col] - 16;
          const uvIdx = Math.floor(row / 2) * uvW + Math.floor(col / 2);
          const u = yuv[yLen + uvIdx] - 128;
          const v = yuv[yLen + uvLen + uvIdx] - 128;
          const c = 298 * y;
          const r = (c + 409 * v + 128) >> 8;
          const g = (c - 100 * u - 208 * v + 128) >> 8;
          const b = (c + 516 * u + 128) >> 8;
          const o = (row * w + col) * 4;
          rgba[o] = r < 0 ? 0 : r > 255 ? 255 : r;
          rgba[o + 1] = g < 0 ? 0 : g > 255 ? 255 : g;
          rgba[o + 2] = b < 0 ? 0 : b > 255 ? 255 : b;
          rgba[o + 3] = 255;
        }
      }
      return rgba;
    }
    default:
      throw new Error(`Unsupported browser tile codec ${tile.codec}`);
  }
}

export class CanvasTileRenderer {
  constructor(canvas) {
    this.canvas = canvas;
    this.ctx = canvas.getContext("2d", { alpha: false });
    this.tileImg = this.ctx ? this.ctx.createImageData(64, 64) : null;
    this.vp8Decoder = null;
    this.pendingVp8Target = null;
  }

  ensureVp8Decoder(width, height) {
    if (this.vp8Decoder || typeof globalThis.VideoDecoder === "undefined") return;
    this.vp8Decoder = new globalThis.VideoDecoder({
      output: (videoFrame) => {
        if (this.ctx && this.pendingVp8Target) {
          const { x, y, w, h } = this.pendingVp8Target;
          this.ctx.drawImage(videoFrame, x, y, w, h);
        }
        videoFrame.close();
      },
      error: () => {},
    });
    this.vp8Decoder.configure({ codec: "vp8", codedWidth: width, codedHeight: height });
  }

  applyTileDelta(delta) {
    if (!this.ctx) return;
    if (this.canvas.width !== delta.screenWidth || this.canvas.height !== delta.screenHeight) {
      this.canvas.width = delta.screenWidth;
      this.canvas.height = delta.screenHeight;
    }
    for (const tile of delta.tiles) {
      if (tile.codec === TileCodec.Vp8 && typeof globalThis.EncodedVideoChunk !== "undefined") {
        this.ensureVp8Decoder(tile.w, tile.h);
        if (this.vp8Decoder && this.vp8Decoder.state === "configured") {
          this.pendingVp8Target = { x: tile.x, y: tile.y, w: tile.w, h: tile.h };
          this.vp8Decoder.decode(
            new globalThis.EncodedVideoChunk({
              type: (tile.tileFlags & 0x01) !== 0 ? "key" : "delta",
              timestamp: delta.frameId * 33333,
              data: tile.data,
            })
          );
        }
        continue;
      }
      const rgba = decodeTileToRgba(tile);
      const img =
        tile.w === 64 && tile.h === 64
          ? this.tileImg
          : this.ctx.createImageData(tile.w, tile.h);
      img.data.set(rgba);
      this.ctx.putImageData(img, tile.x, tile.y);
    }
  }
}
