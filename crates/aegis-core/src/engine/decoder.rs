use crate::protocol::frame::{EncodedTile, TileCodec};

/// Decodes incoming 64x64 (or edge) tiles from `TileCodec` payloads into RGBA8888 pixels.
pub struct TileDecoder {
    rgba_scratch: Vec<u8>,
}

impl TileDecoder {
    pub fn new() -> Self {
        Self {
            rgba_scratch: Vec::with_capacity(64 * 64 * 4),
        }
    }

    pub fn decode_tile_rgba(&mut self, tile: &EncodedTile) -> Result<&[u8], &'static str> {
        let px_count = (tile.w as usize) * (tile.h as usize);
        let expected_rgba = px_count * 4;

        match tile.codec {
            TileCodec::RawRgba => {
                if tile.data.len() != expected_rgba {
                    return Err("raw tile size mismatch");
                }
                self.rgba_scratch.clear();
                self.rgba_scratch.extend_from_slice(&tile.data);
                Ok(&self.rgba_scratch)
            }
            TileCodec::Lz4Rgba => {
                let decoded = lz4_flex::decompress_size_prepended(&tile.data)
                    .map_err(|_| "lz4 rgba decode error")?;
                if decoded.len() != expected_rgba {
                    return Err("lz4 rgba decoded size mismatch");
                }
                self.rgba_scratch = decoded;
                Ok(&self.rgba_scratch)
            }
            TileCodec::ZstdRgba => {
                let decoded = zstd::bulk::decompress(&tile.data, 64 * 64 * 4)
                    .map_err(|_| "zstd rgba decode error")?;
                if decoded.len() != expected_rgba {
                    return Err("zstd rgba decoded size mismatch");
                }
                self.rgba_scratch = decoded;
                Ok(&self.rgba_scratch)
            }
            TileCodec::Lz4Rgb565 => {
                let rgb565 = lz4_flex::decompress_size_prepended(&tile.data)
                    .map_err(|_| "lz4 rgb565 decode error")?;
                if rgb565.len() != px_count * 2 {
                    return Err("rgb565 decoded size mismatch");
                }
                self.rgba_scratch.resize(expected_rgba, 255);
                for (i, pair) in rgb565.chunks_exact(2).enumerate() {
                    let val = u16::from_le_bytes([pair[0], pair[1]]);
                    self.rgba_scratch[i * 4] = (((val >> 11) & 0x1F) << 3) as u8;
                    self.rgba_scratch[i * 4 + 1] = (((val >> 5) & 0x3F) << 2) as u8;
                    self.rgba_scratch[i * 4 + 2] = ((val & 0x1F) << 3) as u8;
                    self.rgba_scratch[i * 4 + 3] = 255;
                }
                Ok(&self.rgba_scratch)
            }
            TileCodec::Yuv420Lz4 => {
                let yuv = lz4_flex::decompress_size_prepended(&tile.data)
                    .map_err(|_| "yuv420 lz4 decode error")?;
                let w = tile.w as usize;
                let h = tile.h as usize;
                let uv_w = w.div_ceil(2);
                let uv_h = h.div_ceil(2);
                let y_len = w * h;
                let uv_len = uv_w * uv_h;
                if yuv.len() != y_len + uv_len * 2 {
                    return Err("yuv420 decoded size mismatch");
                }
                self.rgba_scratch.resize(expected_rgba, 255);
                for row in 0..h {
                    for col in 0..w {
                        let y = yuv[row * w + col] as i32 - 16;
                        let uv_idx = (row / 2) * uv_w + (col / 2);
                        let u = yuv[y_len + uv_idx] as i32 - 128;
                        let v = yuv[y_len + uv_len + uv_idx] as i32 - 128;
                        let c = 298 * y;
                        let r = (c + 409 * v + 128) >> 8;
                        let g = (c - 100 * u - 208 * v + 128) >> 8;
                        let b = (c + 516 * u + 128) >> 8;
                        let o = (row * w + col) * 4;
                        self.rgba_scratch[o] = r.clamp(0, 255) as u8;
                        self.rgba_scratch[o + 1] = g.clamp(0, 255) as u8;
                        self.rgba_scratch[o + 2] = b.clamp(0, 255) as u8;
                        self.rgba_scratch[o + 3] = 255;
                    }
                }
                Ok(&self.rgba_scratch)
            }
            TileCodec::Vp8 => Err("VP8 software decode requires libvpx decoder feature"),
        }
    }
}
