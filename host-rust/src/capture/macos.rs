use super::{CaptureError, CaptureStatus, ScreenCapturer};

/// macOS ScreenCaptureKit (`SCStream` / `CGDisplayStream`) capture adapter.
pub struct MacosCapturer {
    width: u16,
    height: u16,
}

impl MacosCapturer {
    pub fn new() -> Result<Self, CaptureError> {
        Ok(Self {
            width: 1280,
            height: 720,
        })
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
        out_rgba.resize((self.width as usize) * (self.height as usize) * 4, 24);
        Ok(CaptureStatus {
            width: self.width,
            height: self.height,
            changed: false,
        })
    }
}
