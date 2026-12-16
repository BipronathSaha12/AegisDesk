use super::{CaptureError, CaptureStatus, ScreenCapturer};
use x11rb::connection::Connection;
use x11rb::protocol::xproto::{ConnectionExt as _, ImageFormat};
use x11rb::rust_connection::RustConnection;

/// Linux PipeWire (Wayland portal) / X11 capture driver.
/// On X11, captures live desktop pixels via `x11rb` (`GetImage` ZPixmap BGRA->RGBA).
/// On Wayland, detects the session and guides portal ScreenCast stream attachment.
pub struct LinuxCapturer {
    conn: Option<(RustConnection, u32)>,
    width: u16,
    height: u16,
    backend: &'static str,
}

impl LinuxCapturer {
    pub fn new() -> Result<Self, CaptureError> {
        let is_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some();
        if is_wayland && std::env::var_os("DISPLAY").is_none() {
            return Err(CaptureError::Backend(
                "Wayland session detected without XWayland DISPLAY; PipeWire portal handshake required".into(),
            ));
        }
        let (conn, screen_num) = x11rb::connect(None)
            .map_err(|e| CaptureError::Backend(format!("x11rb connect failed: {e}")))?;
        let screen = &conn.setup().roots[screen_num];
        Ok(Self {
            width: screen.width_in_pixels,
            height: screen.height_in_pixels,
            conn: Some((conn, screen.root)),
            backend: if is_wayland { "XWayland/X11" } else { "X11" },
        })
    }

    pub fn backend_name(&self) -> &'static str {
        self.backend
    }
}

impl ScreenCapturer for LinuxCapturer {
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
        let Some((ref conn, root)) = self.conn else {
            return Err(CaptureError::Backend("X11 connection closed".into()));
        };
        let reply = conn
            .get_image(
                ImageFormat::Z_PIXMAP,
                root,
                0,
                0,
                self.width,
                self.height,
                !0,
            )
            .map_err(|e| CaptureError::Backend(format!("x11 get_image send: {e}")))?
            .reply()
            .map_err(|e| CaptureError::Backend(format!("x11 get_image reply: {e}")))?;

        let expected = (self.width as usize) * (self.height as usize) * 4;
        if reply.data.len() < expected {
            return Err(CaptureError::Backend("x11 image buffer smaller than expected".into()));
        }
        out_rgba.resize(expected, 0);
        for (src, dst) in reply.data[..expected]
            .chunks_exact(4)
            .zip(out_rgba.chunks_exact_mut(4))
        {
            dst[0] = src[2];
            dst[1] = src[1];
            dst[2] = src[0];
            dst[3] = 255;
        }
        Ok(CaptureStatus {
            width: self.width,
            height: self.height,
            changed: true,
        })
    }
}
