#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(windows)]
pub mod windows;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CaptureError {
    #[error("capture backend error: {0}")]
    Backend(String),
    #[error("invalid monitor index {0}")]
    InvalidMonitor(u16),
    #[error("frame timed out (no desktop update)")]
    Timeout,
}

#[derive(Debug, Clone, Copy)]
pub struct CaptureStatus {
    pub width: u16,
    pub height: u16,
    pub changed: bool,
}

pub trait ScreenCapturer: Send {
    fn monitor_count(&self) -> u16;
    fn active_monitor(&self) -> u16;
    fn select_monitor(&mut self, index: u16) -> Result<(), CaptureError>;
    fn dimensions(&self) -> (u16, u16);
    fn capture_rgba(&mut self, out_rgba: &mut Vec<u8>) -> Result<CaptureStatus, CaptureError>;
}

/// Deterministic synthetic capturer for headless servers, low-spec profiling, and CI tests.
pub struct SyntheticCapturer {
    width: u16,
    height: u16,
    tick: u32,
}

impl SyntheticCapturer {
    pub fn new(width: u16, height: u16) -> Self {
        Self {
            width,
            height,
            tick: 0,
        }
    }
}

impl ScreenCapturer for SyntheticCapturer {
    fn monitor_count(&self) -> u16 {
        1
    }
    fn active_monitor(&self) -> u16 {
        0
    }
    fn select_monitor(&mut self, index: u16) -> Result<(), CaptureError> {
        if index == 0 {
            Ok(())
        } else {
            Err(CaptureError::InvalidMonitor(index))
        }
    }
    fn dimensions(&self) -> (u16, u16) {
        (self.width, self.height)
    }
    fn capture_rgba(&mut self, out_rgba: &mut Vec<u8>) -> Result<CaptureStatus, CaptureError> {
        let w = self.width as usize;
        let h = self.height as usize;
        out_rgba.resize(w * h * 4, 0);

        // Render clean static UI grid + small moving cursor/progress box in one tile
        if self.tick == 0 {
            for y in 0..h {
                for x in 0..w {
                    let i = (y * w + x) * 4;
                    out_rgba[i] = 20;
                    out_rgba[i + 1] = 24;
                    out_rgba[i + 2] = 34;
                    out_rgba[i + 3] = 255;
                }
            }
        }
        // Moving 24x24 indicator inside top-left region
        let bx = ((self.tick * 7) as usize) % w.saturating_sub(32).max(1);
        let by = 40.min(h.saturating_sub(28));
        for y in by..(by + 24).min(h) {
            for x in bx..(bx + 24).min(w) {
                let i = (y * w + x) * 4;
                out_rgba[i] = 56;
                out_rgba[i + 1] = 189;
                out_rgba[i + 2] = 248;
                out_rgba[i + 3] = 255;
            }
        }
        self.tick = self.tick.wrapping_add(1);
        Ok(CaptureStatus {
            width: self.width,
            height: self.height,
            changed: true,
        })
    }
}

pub fn create_os_capturer(prefer_synthetic: bool) -> Box<dyn ScreenCapturer> {
    if prefer_synthetic {
        return Box::new(SyntheticCapturer::new(1280, 720));
    }
    #[cfg(windows)]
    {
        if let Ok(cap) = windows::WindowsCapturer::new() {
            return Box::new(cap);
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(cap) = linux::LinuxCapturer::new() {
            return Box::new(cap);
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(cap) = macos::MacosCapturer::new() {
            return Box::new(cap);
        }
    }
    Box::new(SyntheticCapturer::new(1280, 720))
}
