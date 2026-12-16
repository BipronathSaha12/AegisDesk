use super::{CaptureError, CaptureStatus, ScreenCapturer};
use std::ffi::c_void;

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
    fn CGPreflightScreenCaptureAccess() -> bool;
    fn CGMainDisplayID() -> u32;
    fn CGDisplayPixelsWide(display: u32) -> usize;
    fn CGDisplayPixelsHigh(display: u32) -> usize;
    fn CGDisplayCreateImage(display: u32) -> *const c_void;
    fn CGImageGetWidth(image: *const c_void) -> usize;
    fn CGImageGetHeight(image: *const c_void) -> usize;
    fn CGImageGetBytesPerRow(image: *const c_void) -> usize;
    fn CGImageGetDataProvider(image: *const c_void) -> *const c_void;
    fn CGDataProviderCopyData(provider: *const c_void) -> *const c_void;
    fn CFDataGetLength(data: *const c_void) -> isize;
    fn CFDataGetBytePtr(data: *const c_void) -> *const u8;
    fn CFRelease(cf: *const c_void);
}

/// macOS CoreGraphics / ScreenCaptureKit-compatible screen capture driver with TCC access check.
pub struct MacosCapturer {
    display_id: u32,
    width: u16,
    height: u16,
}

impl MacosCapturer {
    pub fn new() -> Result<Self, CaptureError> {
        unsafe {
            if !CGPreflightScreenCaptureAccess() {
                return Err(CaptureError::Backend(
                    "macOS TCC Screen Recording permission not granted".into(),
                ));
            }
            let display_id = CGMainDisplayID();
            let width = CGDisplayPixelsWide(display_id).max(1) as u16;
            let height = CGDisplayPixelsHigh(display_id).max(1) as u16;
            Ok(Self {
                display_id,
                width,
                height,
            })
        }
    }
}

impl ScreenCapturer for MacosCapturer {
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
        unsafe {
            let img = CGDisplayCreateImage(self.display_id);
            if img.is_null() {
                return Err(CaptureError::Backend("CGDisplayCreateImage returned null".into()));
            }
            let w = CGImageGetWidth(img);
            let h = CGImageGetHeight(img);
            let stride = CGImageGetBytesPerRow(img);
            let prov = CGImageGetDataProvider(img);
            let cf_data = CGDataProviderCopyData(prov);
            if cf_data.is_null() {
                CFRelease(img);
                return Err(CaptureError::Backend("CGDataProviderCopyData null".into()));
            }
            let len = CFDataGetLength(cf_data) as usize;
            let ptr = CFDataGetBytePtr(cf_data);
            let raw = std::slice::from_raw_parts(ptr, len);

            self.width = w as u16;
            self.height = h as u16;
            out_rgba.resize(w * h * 4, 0);
            for row in 0..h {
                let row_off = row * stride;
                if row_off + w * 4 > raw.len() {
                    break;
                }
                let src_row = &raw[row_off..row_off + w * 4];
                let dst_row = &mut out_rgba[row * w * 4..(row + 1) * w * 4];
                for (s, d) in src_row.chunks_exact(4).zip(dst_row.chunks_exact_mut(4)) {
                    d[0] = s[2];
                    d[1] = s[1];
                    d[2] = s[0];
                    d[3] = 255;
                }
            }
            CFRelease(cf_data);
            CFRelease(img);
            Ok(CaptureStatus {
                width: self.width,
                height: self.height,
                changed: true,
            })
        }
    }
}
