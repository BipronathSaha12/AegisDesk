use crate::protocol::frame::TILE_SIZE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TileKind {
    StaticUi,
    Motion,
}

#[derive(Debug, Clone, Copy)]
pub struct DirtyTile {
    pub x: u16,
    pub y: u16,
    pub w: u8,
    pub h: u8,
    pub kind: TileKind,
    pub is_keyframe: bool,
}

/// CPU-first 64x64 dirty-rectangle tile engine using a single pre-allocated reference buffer.
/// Keeps heap allocations near zero during steady-state streaming (<50 MB RAM budget).
pub struct TileDiffer {
    width: u16,
    height: u16,
    cols: usize,
    rows: usize,
    prev_rgba: Vec<u8>,
    motion_streak: Vec<u8>,
    force_keyframe: bool,
}

impl TileDiffer {
    pub fn new(width: u16, height: u16) -> Self {
        let mut s = Self {
            width: 0,
            height: 0,
            cols: 0,
            rows: 0,
            prev_rgba: Vec::new(),
            motion_streak: Vec::new(),
            force_keyframe: true,
        };
        s.resize(width, height);
        s
    }

    pub fn resize(&mut self, width: u16, height: u16) {
        if self.width == width && self.height == height {
            return;
        }
        self.width = width;
        self.height = height;
        self.cols = (width as usize).div_ceil(TILE_SIZE as usize);
        self.rows = (height as usize).div_ceil(TILE_SIZE as usize);
        let buf_len = (width as usize) * (height as usize) * 4;
        self.prev_rgba.clear();
        self.prev_rgba.resize(buf_len, 0);
        self.motion_streak.clear();
        self.motion_streak.resize(self.cols * self.rows, 0);
        self.force_keyframe = true;
    }

    pub fn request_keyframe(&mut self) {
        self.force_keyframe = true;
    }

    pub fn dimensions(&self) -> (u16, u16) {
        (self.width, self.height)
    }

    /// Compares `curr_rgba` against the previous frame in 64x64 tiles.
    /// Emits only changed tiles and classifies static text/UI vs continuous motion regions.
    pub fn diff_frame(&mut self, curr_rgba: &[u8], out_dirty: &mut Vec<DirtyTile>) {
        out_dirty.clear();
        let expected_len = (self.width as usize) * (self.height as usize) * 4;
        if curr_rgba.len() != expected_len || self.width == 0 || self.height == 0 {
            return;
        }

        let stride = (self.width as usize) * 4;
        let full_keyframe = self.force_keyframe;
        self.force_keyframe = false;

        for ty in 0..self.rows {
            let y0 = (ty * TILE_SIZE as usize) as u16;
            let h = ((self.height as usize) - (y0 as usize)).min(TILE_SIZE as usize) as u8;

            for tx in 0..self.cols {
                let x0 = (tx * TILE_SIZE as usize) as u16;
                let w = ((self.width as usize) - (x0 as usize)).min(TILE_SIZE as usize) as u8;
                let idx = ty * self.cols + tx;

                let (changed, high_contrast_edges) = if full_keyframe {
                    self.copy_tile(curr_rgba, stride, x0 as usize, y0 as usize, w as usize, h as usize);
                    (true, true)
                } else {
                    self.compare_and_update_tile(
                        curr_rgba,
                        stride,
                        x0 as usize,
                        y0 as usize,
                        w as usize,
                        h as usize,
                    )
                };

                if !changed {
                    self.motion_streak[idx] = 0;
                    continue;
                }

                let streak = self.motion_streak[idx].saturating_add(1);
                self.motion_streak[idx] = streak;

                // Continuous updates (>=3 frames) without crisp high-contrast text edges -> Motion (VP8 / YUV420)
                let kind = if !full_keyframe && streak >= 3 && !high_contrast_edges {
                    TileKind::Motion
                } else {
                    TileKind::StaticUi
                };

                out_dirty.push(DirtyTile {
                    x: x0,
                    y: y0,
                    w,
                    h,
                    kind,
                    is_keyframe: full_keyframe,
                });
            }
        }
    }

    fn copy_tile(&mut self, curr: &[u8], stride: usize, x0: usize, y0: usize, w: usize, h: usize) {
        let row_bytes = w * 4;
        for row in 0..h {
            let off = (y0 + row) * stride + x0 * 4;
            self.prev_rgba[off..off + row_bytes].copy_from_slice(&curr[off..off + row_bytes]);
        }
    }

    /// Fast row-wise comparison returning `(any_changed, looks_like_sharp_text_or_ui)`.
    fn compare_and_update_tile(
        &mut self,
        curr: &[u8],
        stride: usize,
        x0: usize,
        y0: usize,
        w: usize,
        h: usize,
    ) -> (bool, bool) {
        let row_bytes = w * 4;
        let mut changed = false;
        let mut sharp_transitions = 0usize;
        let mut total_samples = 0usize;

        for row in 0..h {
            let off = (y0 + row) * stride + x0 * 4;
            let src_row = &curr[off..off + row_bytes];
            let dst_row = &mut self.prev_rgba[off..off + row_bytes];

            if src_row != dst_row {
                changed = true;
                dst_row.copy_from_slice(src_row);
                // Sample every 4th pixel for fast CPU edge-contrast classification
                let mut px = 0usize;
                while px + 4 < row_bytes {
                    let dr = src_row[px].abs_diff(src_row[px + 4]);
                    let dg = src_row[px + 1].abs_diff(src_row[px + 5]);
                    if dr > 60 || dg > 60 {
                        sharp_transitions += 1;
                    }
                    total_samples += 1;
                    px += 16;
                }
            }
        }

        let is_sharp_ui = total_samples > 0 && (sharp_transitions * 100 / total_samples) >= 8;
        (changed, is_sharp_ui)
    }
}
