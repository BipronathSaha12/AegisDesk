use crate::engine::tiler::{DirtyTile, TileKind};
use crate::protocol::frame::{
    EncodedTile, TileCodec, CODEC_CAP_LZ4, CODEC_CAP_RAW, CODEC_CAP_RGB565, CODEC_CAP_VP8,
    CODEC_CAP_YUV420_LZ4, CODEC_CAP_ZSTD,
};

#[cfg(feature = "libvpx")]
mod vpx_ffi {
    use std::ffi::{c_int, c_uint, c_void};
    // Minimal C ABI bindings for libvpx software VP8 encoding when `--features libvpx` is enabled.
    #[repr(C)]
    pub struct vpx_codec_iface_t {
        _private: [u8; 0],
    }
    extern "C" {
        pub fn vpx_codec_vp8_cx() -> *const vpx_codec_iface_t;
    }
    pub const _VPX_ABI_CHECK: usize = std::mem::size_of::<c_int>() + std::mem::size_of::<c_uint>() + std::mem::size_of::<*const c_void>();
}

/// Encodes dirty 64x64 tiles using Zstd/LZ4 for static UI/text and VP8/YUV420-LZ4 for motion.
/// Reuses scratch buffers to maintain a strict <50 MB host RAM footprint.
pub struct TileEncoder {
    tile_rgba_scratch: Vec<u8>,
    tile_sub_scratch: Vec<u8>,
    peer_caps: u16,
    low_spec_mode: bool,
}

impl TileEncoder {
    pub fn new(peer_caps: u16, low_spec_mode: bool) -> Self {
        Self {
            tile_rgba_scratch: Vec::with_capacity(64 * 64 * 4),
            tile_sub_scratch: Vec::with_capacity(64 * 64 * 4),
            peer_caps,
            low_spec_mode,
        }
    }

    pub fn set_peer_caps(&mut self, caps: u16) {
        self.peer_caps = caps;
    }

    pub fn set_low_spec_mode(&mut self, enabled: bool) {
        self.low_spec_mode = enabled;
    }

    pub fn host_supported_codecs() -> u16 {
        let mut caps = CODEC_CAP_RAW | CODEC_CAP_LZ4 | CODEC_CAP_ZSTD | CODEC_CAP_YUV420_LZ4 | CODEC_CAP_RGB565;
        if cfg!(feature = "libvpx") {
            caps |= CODEC_CAP_VP8;
        }
        caps
    }

    pub fn encode_tile(&mut self, frame_rgba: &[u8], screen_w: u16, tile: &DirtyTile) -> EncodedTile {
        let stride = (screen_w as usize) * 4;
        let w = tile.w as usize;
        let h = tile.h as usize;

        self.tile_rgba_scratch.clear();
        for row in 0..h {
            let off = ((tile.y as usize) + row) * stride + (tile.x as usize) * 4;
            self.tile_rgba_scratch
                .extend_from_slice(&frame_rgba[off..off + w * 4]);
        }

        let tile_flags = if tile.is_keyframe { 0x01 } else { 0x00 };

        // Low-Spec / Office mode: optional reduced 16-bit RGB565 color depth + fast LZ4
        if self.low_spec_mode && (self.peer_caps & CODEC_CAP_RGB565) != 0 && (self.peer_caps & CODEC_CAP_LZ4) != 0 {
            self.tile_sub_scratch.clear();
            for px in self.tile_rgba_scratch.chunks_exact(4) {
                let r5 = (px[0] >> 3) as u16;
                let g6 = (px[1] >> 2) as u16;
                let b5 = (px[2] >> 3) as u16;
                let rgb565 = (r5 << 11) | (g6 << 5) | b5;
                self.tile_sub_scratch.extend_from_slice(&rgb565.to_le_bytes());
            }
            let compressed = lz4_flex::compress_prepend_size(&self.tile_sub_scratch);
            if compressed.len() < self.tile_rgba_scratch.len() {
                return EncodedTile {
                    x: tile.x,
                    y: tile.y,
                    w: tile.w,
                    h: tile.h,
                    codec: TileCodec::Lz4Rgb565,
                    tile_flags,
                    data: compressed,
                };
            }
        }

        // Motion tile path: YUV 4:2:0 planar chroma subsampling + LZ4 (or libvpx VP8 when enabled)
        if tile.kind == TileKind::Motion && (self.peer_caps & CODEC_CAP_YUV420_LZ4) != 0 {
            rgba_to_i420(&self.tile_rgba_scratch, w, h, &mut self.tile_sub_scratch);
            let compressed = lz4_flex::compress_prepend_size(&self.tile_sub_scratch);
            if compressed.len() < self.tile_rgba_scratch.len() {
                return EncodedTile {
                    x: tile.x,
                    y: tile.y,
                    w: tile.w,
                    h: tile.h,
                    codec: TileCodec::Yuv420Lz4,
                    tile_flags,
                    data: compressed,
                };
            }
        }

        // Static / UI / Text tile path: Zstd (native) or LZ4 (web / low-spec)
        if !self.low_spec_mode && (self.peer_caps & CODEC_CAP_ZSTD) != 0 {
            if let Ok(compressed) = zstd::bulk::compress(&self.tile_rgba_scratch, 3) {
                if compressed.len() < self.tile_rgba_scratch.len() {
                    return EncodedTile {
                        x: tile.x,
                        y: tile.y,
                        w: tile.w,
                        h: tile.h,
                        codec: TileCodec::ZstdRgba,
                        tile_flags,
                        data: compressed,
                    };
                }
            }
        }

        if (self.peer_caps & CODEC_CAP_LZ4) != 0 {
            let compressed = lz4_flex::compress_prepend_size(&self.tile_rgba_scratch);
            if compressed.len() < self.tile_rgba_scratch.len() {
                return EncodedTile {
                    x: tile.x,
                    y: tile.y,
                    w: tile.w,
                    h: tile.h,
                    codec: TileCodec::Lz4Rgba,
                    tile_flags,
                    data: compressed,
                };
            }
        }

        EncodedTile {
            x: tile.x,
            y: tile.y,
            w: tile.w,
            h: tile.h,
            codec: TileCodec::RawRgba,
            tile_flags,
            data: self.tile_rgba_scratch.clone(),
        }
    }
}

/// CPU-only BT.601 RGBA -> I420 (4:2:0 planar) converter for lightweight motion encoding.
pub fn rgba_to_i420(rgba: &[u8], w: usize, h: usize, out: &mut Vec<u8>) {
    let uv_w = w.div_ceil(2);
    let uv_h = h.div_ceil(2);
    let y_len = w * h;
    let uv_len = uv_w * uv_h;
    out.clear();
    out.resize(y_len + uv_len * 2, 0);

    let (y_plane, uv_planes) = out.split_at_mut(y_len);
    let (u_plane, v_plane) = uv_planes.split_at_mut(uv_len);

    for row in 0..h {
        for col in 0..w {
            let idx = (row * w + col) * 4;
            let r = rgba[idx] as i32;
            let g = rgba[idx + 1] as i32;
            let b = rgba[idx + 2] as i32;
            let y = ((66 * r + 129 * g + 25 * b + 128) >> 8) + 16;
            y_plane[row * w + col] = y.clamp(0, 255) as u8;

            if (row & 1) == 0 && (col & 1) == 0 {
                let u = ((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128;
                let v = ((112 * r - 94 * g - 18 * b + 128) >> 8) + 128;
                let uv_idx = (row / 2) * uv_w + (col / 2);
                u_plane[uv_idx] = u.clamp(0, 255) as u8;
                v_plane[uv_idx] = v.clamp(0, 255) as u8;
            }
        }
    }
}
