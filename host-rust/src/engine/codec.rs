use crate::engine::tiler::{DirtyTile, TileKind};
use crate::protocol::frame::{
    EncodedTile, TileCodec, CODEC_CAP_LZ4, CODEC_CAP_RAW, CODEC_CAP_RGB565, CODEC_CAP_VP8,
    CODEC_CAP_YUV420_LZ4, CODEC_CAP_ZSTD,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MotionMacroRect {
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
}

/// Coalesces adjacent dirty Motion tiles into a bounding macro-rectangle for VP8 encoding.
pub fn coalesce_motion_tiles(tiles: &[DirtyTile]) -> Option<MotionMacroRect> {
    let mut min_x = u16::MAX;
    let mut min_y = u16::MAX;
    let mut max_x = 0u16;
    let mut max_y = 0u16;
    let mut found = false;

    for t in tiles {
        if t.kind == TileKind::Motion {
            found = true;
            min_x = min_x.min(t.x);
            min_y = min_y.min(t.y);
            max_x = max_x.max(t.x + t.w as u16);
            max_y = max_y.max(t.y + t.h as u16);
        }
    }
    if found {
        Some(MotionMacroRect {
            x: min_x,
            y: min_y,
            w: max_x - min_x,
            h: max_y - min_y,
        })
    } else {
        None
    }
}

#[cfg(feature = "libvpx")]
pub mod vpx_ffi {
    use std::ffi::{c_int, c_long, c_uint, c_ulong, c_void};

    pub const VPX_IMG_FMT_I420: c_uint = 0x102;
    pub const VPX_CODEC_CX_FRAME_PKT: c_int = 0;
    pub const VPX_DL_REALTIME: c_ulong = 1;
    pub const VPX_ENCODER_ABI_VERSION: c_int = 14 + 23; // libvpx >= 1.8 compatible ABI check

    #[repr(C)]
    pub struct vpx_codec_iface_t {
        _private: [u8; 0],
    }

    #[repr(C)]
    pub struct vpx_codec_ctx_t {
        pub name: *const i8,
        pub iface: *const vpx_codec_iface_t,
        pub err: c_int,
        pub err_detail: *const i8,
        pub init_flags: c_long,
        pub config: *const c_void,
        pub priv_ptr: *mut c_void,
    }

    #[repr(C)]
    pub struct vpx_rational_t {
        pub num: c_int,
        pub den: c_int,
    }

    #[repr(C)]
    pub struct vpx_codec_enc_cfg_t {
        pub g_usage: c_uint,
        pub g_threads: c_uint,
        pub g_profile: c_uint,
        pub g_w: c_uint,
        pub g_h: c_uint,
        pub g_bit_depth: c_int,
        pub g_input_bit_depth: c_uint,
        pub g_timebase: vpx_rational_t,
        pub g_error_resilient: c_uint,
        pub g_pass: c_int,
        pub g_lag_in_frames: c_uint,
        pub rc_dropframe_thresh: c_uint,
        pub rc_resize_allowed: c_uint,
        pub rc_scaled_width: c_uint,
        pub rc_scaled_height: c_uint,
        pub rc_resize_up_thresh: c_uint,
        pub rc_resize_down_thresh: c_uint,
        pub rc_end_usage: c_int,
        pub rc_twopass_stats_in: [u8; 16],
        pub rc_firstpass_mb_stats_in: [u8; 16],
        pub rc_target_bitrate: c_uint,
        pub rc_min_quantizer: c_uint,
        pub rc_max_quantizer: c_uint,
        pub rc_undershoot_pct: c_uint,
        pub rc_overshoot_pct: c_uint,
        pub rc_buf_sz: c_uint,
        pub rc_buf_initial_sz: c_uint,
        pub rc_buf_optimal_sz: c_uint,
        pub rc_2pass_vbr_bias_pct: c_uint,
        pub rc_2pass_vbr_minsection_pct: c_uint,
        pub rc_2pass_vbr_maxsection_pct: c_uint,
        pub kf_mode: c_int,
        pub kf_min_dist: c_uint,
        pub kf_max_dist: c_uint,
        pub ss_number_layers: c_uint,
        pub ss_enable_auto_alt_ref: [c_int; 5],
        pub ss_target_bitrate: [c_uint; 5],
        pub ts_number_layers: c_uint,
        pub ts_target_bitrate: [c_uint; 5],
        pub ts_rate_decimator: [c_uint; 5],
        pub ts_periodicity: c_uint,
        pub ts_layer_id: [c_uint; 16],
    }

    #[repr(C)]
    pub struct vpx_image_t {
        pub fmt: c_uint,
        pub cs: c_uint,
        pub range: c_uint,
        pub w: c_uint,
        pub h: c_uint,
        pub bit_depth: c_uint,
        pub d_w: c_uint,
        pub d_h: c_uint,
        pub r_w: c_uint,
        pub r_h: c_uint,
        pub x_chroma_shift: c_uint,
        pub y_chroma_shift: c_uint,
        pub planes: [*mut u8; 4],
        pub stride: [c_int; 4],
        pub bps: c_int,
        pub user_priv: *mut c_void,
        pub img_data: *mut u8,
        pub img_data_owner: c_int,
        pub self_allocd: c_int,
        pub fb_priv: *mut c_void,
    }

    #[repr(C)]
    pub union vpx_pkt_data {
        pub frame: vpx_frame_pkt,
        pub pad: [u8; 128],
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    pub struct vpx_frame_pkt {
        pub buf: *mut c_void,
        pub sz: usize,
        pub pts: i64,
        pub duration: c_ulong,
        pub flags: u32,
        pub partition_id: c_int,
    }

    #[repr(C)]
    pub struct vpx_codec_cx_pkt_t {
        pub kind: c_int,
        pub data: vpx_pkt_data,
    }

    extern "C" {
        pub fn vpx_codec_vp8_cx() -> *const vpx_codec_iface_t;
        pub fn vpx_codec_enc_config_default(
            iface: *const vpx_codec_iface_t,
            cfg: *mut vpx_codec_enc_cfg_t,
            usage: c_uint,
        ) -> c_int;
        pub fn vpx_codec_enc_init_ver(
            ctx: *mut vpx_codec_ctx_t,
            iface: *const vpx_codec_iface_t,
            cfg: *const vpx_codec_enc_cfg_t,
            flags: c_long,
            ver: c_int,
        ) -> c_int;
        pub fn vpx_codec_encode(
            ctx: *mut vpx_codec_ctx_t,
            img: *const vpx_image_t,
            pts: i64,
            duration: c_ulong,
            flags: c_long,
            deadline: c_ulong,
        ) -> c_int;
        pub fn vpx_codec_get_cx_data(
            ctx: *mut vpx_codec_ctx_t,
            iter: *mut *const c_void,
        ) -> *const vpx_codec_cx_pkt_t;
        pub fn vpx_codec_destroy(ctx: *mut vpx_codec_ctx_t) -> c_int;
        pub fn vpx_img_wrap(
            img: *mut vpx_image_t,
            fmt: c_uint,
            d_w: c_uint,
            d_h: c_uint,
            stride_align: c_uint,
            img_data: *mut u8,
        ) -> *mut vpx_image_t;
    }

    pub struct LibvpxVp8Encoder {
        ctx: vpx_codec_ctx_t,
        width: u16,
        height: u16,
        pts: i64,
    }

    unsafe impl Send for LibvpxVp8Encoder {}

    impl LibvpxVp8Encoder {
        pub fn new(width: u16, height: u16, bitrate_kbps: u32) -> Result<Self, String> {
            unsafe {
                let iface = vpx_codec_vp8_cx();
                let mut cfg: vpx_codec_enc_cfg_t = std::mem::zeroed();
                if vpx_codec_enc_config_default(iface, &mut cfg, 0) != 0 {
                    return Err("vpx_codec_enc_config_default failed".into());
                }
                cfg.g_w = width as c_uint;
                cfg.g_h = height as c_uint;
                cfg.g_threads = 2;
                cfg.g_timebase = vpx_rational_t { num: 1, den: 30 };
                cfg.rc_target_bitrate = bitrate_kbps;
                cfg.g_lag_in_frames = 0;

                let mut ctx: vpx_codec_ctx_t = std::mem::zeroed();
                if vpx_codec_enc_init_ver(&mut ctx, iface, &cfg, 0, VPX_ENCODER_ABI_VERSION) != 0 {
                    return Err("vpx_codec_enc_init_ver failed".into());
                }
                Ok(Self {
                    ctx,
                    width,
                    height,
                    pts: 0,
                })
            }
        }

        pub fn encode_i420(&mut self, i420_buf: &mut [u8], force_kf: bool) -> Result<Vec<u8>, String> {
            unsafe {
                let mut img: vpx_image_t = std::mem::zeroed();
                if vpx_img_wrap(
                    &mut img,
                    VPX_IMG_FMT_I420,
                    self.width as c_uint,
                    self.height as c_uint,
                    1,
                    i420_buf.as_mut_ptr(),
                )
                .is_null()
                {
                    return Err("vpx_img_wrap failed".into());
                }
                let flags = if force_kf { 1 } else { 0 };
                if vpx_codec_encode(&mut self.ctx, &img, self.pts, 1, flags, VPX_DL_REALTIME) != 0 {
                    return Err("vpx_codec_encode failed".into());
                }
                self.pts += 1;

                let mut iter: *const c_void = std::ptr::null();
                let mut out = Vec::new();
                loop {
                    let pkt = vpx_codec_get_cx_data(&mut self.ctx, &mut iter);
                    if pkt.is_null() {
                        break;
                    }
                    if (*pkt).kind == VPX_CODEC_CX_FRAME_PKT {
                        let f = (*pkt).data.frame;
                        let slice = std::slice::from_raw_parts(f.buf as *const u8, f.sz);
                        out.extend_from_slice(slice);
                    }
                }
                Ok(out)
            }
        }
    }

    impl Drop for LibvpxVp8Encoder {
        fn drop(&mut self) {
            unsafe {
                let _ = vpx_codec_destroy(&mut self.ctx);
            }
        }
    }
}

/// Encodes dirty 64x64 tiles using Zstd/LZ4 for static UI/text and VP8/YUV420-LZ4 for motion.
/// Reuses scratch buffers to maintain a strict <50 MB host RAM footprint.
pub struct TileEncoder {
    tile_rgba_scratch: Vec<u8>,
    tile_sub_scratch: Vec<u8>,
    peer_caps: u16,
    low_spec_mode: bool,
    #[cfg(feature = "libvpx")]
    vpx_enc: Option<vpx_ffi::LibvpxVp8Encoder>,
}

impl TileEncoder {
    pub fn new(peer_caps: u16, low_spec_mode: bool) -> Self {
        Self {
            tile_rgba_scratch: Vec::with_capacity(64 * 64 * 4),
            tile_sub_scratch: Vec::with_capacity(64 * 64 * 4),
            peer_caps,
            low_spec_mode,
            #[cfg(feature = "libvpx")]
            vpx_enc: None,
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

    /// Encodes a coalesced motion macro-rectangle via libvpx VP8 when `--features libvpx` is enabled.
    #[cfg(feature = "libvpx")]
    pub fn encode_motion_macro_vp8(
        &mut self,
        frame_rgba: &[u8],
        screen_w: u16,
        rect: MotionMacroRect,
        force_kf: bool,
    ) -> Option<EncodedTile> {
        if (self.peer_caps & CODEC_CAP_VP8) == 0 || rect.w > 64 || rect.h > 64 {
            return None;
        }
        let stride = (screen_w as usize) * 4;
        self.tile_rgba_scratch.clear();
        for row in 0..rect.h as usize {
            let off = ((rect.y as usize) + row) * stride + (rect.x as usize) * 4;
            self.tile_rgba_scratch
                .extend_from_slice(&frame_rgba[off..off + (rect.w as usize) * 4]);
        }
        rgba_to_i420(
            &self.tile_rgba_scratch,
            rect.w as usize,
            rect.h as usize,
            &mut self.tile_sub_scratch,
        );
        let reinit = self
            .vpx_enc
            .as_ref()
            .map_or(true, |_| false);
        if reinit {
            self.vpx_enc = vpx_ffi::LibvpxVp8Encoder::new(rect.w, rect.h, 800).ok();
        }
        let enc = self.vpx_enc.as_mut()?;
        let data = enc.encode_i420(&mut self.tile_sub_scratch, force_kf).ok()?;
        if data.is_empty() {
            return None;
        }
        Some(EncodedTile {
            x: rect.x,
            y: rect.y,
            w: rect.w as u8,
            h: rect.h as u8,
            codec: TileCodec::Vp8,
            tile_flags: if force_kf { 0x01 } else { 0x00 },
            data,
        })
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

        // Motion tile path: libvpx VP8 (when enabled) or YUV 4:2:0 planar chroma subsampling + LZ4
        if tile.kind == TileKind::Motion {
            #[cfg(feature = "libvpx")]
            if (self.peer_caps & CODEC_CAP_VP8) != 0 {
                if let Some(vp8_tile) = self.encode_motion_macro_vp8(
                    frame_rgba,
                    screen_w,
                    MotionMacroRect {
                        x: tile.x,
                        y: tile.y,
                        w: tile.w as u16,
                        h: tile.h as u16,
                    },
                    tile.is_keyframe,
                ) {
                    return vp8_tile;
                }
            }
            if (self.peer_caps & CODEC_CAP_YUV420_LZ4) != 0 {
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
