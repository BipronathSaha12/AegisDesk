use super::{LocalOverrideSignal, OsInputDriver};
use aegis_core::protocol::frame::InputEvent;
use std::ffi::c_void;

#[repr(C)]
#[derive(Copy, Clone)]
struct CGPoint {
    x: f64,
    y: f64,
}

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
    fn CGEventCreateMouseEvent(
        source: *const c_void,
        mouse_type: u32,
        mouse_cursor_pos: CGPoint,
        mouse_button: u32,
    ) -> *const c_void;
    fn CGEventCreateKeyboardEvent(source: *const c_void, virtual_key: u16, key_down: bool) -> *const c_void;
    fn CGEventPost(tap: u32, event: *const c_void);
    fn CFRelease(cf: *const c_void);
}

#[link(name = "ApplicationServices", kind = "framework")]
extern "C" {
    fn AXIsProcessTrusted() -> bool;
}

/// macOS CGEventPost input injection driver with Accessibility TCC trust verification.
pub struct MacosInputDriver {
    trusted: bool,
    last_pos: CGPoint,
}

impl MacosInputDriver {
    pub fn new() -> Self {
        let trusted = unsafe { AXIsProcessTrusted() };
        Self {
            trusted,
            last_pos: CGPoint { x: 0.0, y: 0.0 },
        }
    }
}

impl OsInputDriver for MacosInputDriver {
    fn inject(&mut self, ev: InputEvent, screen_w: u16, screen_h: u16) {
        if !self.trusted {
            return;
        }
        unsafe {
            match ev {
                InputEvent::MouseMoveAbs { x_norm, y_norm } => {
                    self.last_pos = CGPoint {
                        x: (x_norm as f64 / 65535.0) * (screen_w as f64),
                        y: (y_norm as f64 / 65535.0) * (screen_h as f64),
                    };
                    let e = CGEventCreateMouseEvent(std::ptr::null(), 5, self.last_pos, 0);
                    if !e.is_null() {
                        CGEventPost(0, e);
                        CFRelease(e);
                    }
                }
                InputEvent::MouseMoveRel { dx, dy } => {
                    self.last_pos.x = (self.last_pos.x + dx as f64).clamp(0.0, screen_w as f64);
                    self.last_pos.y = (self.last_pos.y + dy as f64).clamp(0.0, screen_h as f64);
                    let e = CGEventCreateMouseEvent(std::ptr::null(), 5, self.last_pos, 0);
                    if !e.is_null() {
                        CGEventPost(0, e);
                        CFRelease(e);
                    }
                }
                InputEvent::MouseButton { button, pressed } => {
                    let (ev_type, cg_btn) = match (button, pressed) {
                        (1, true) => (1, 0),
                        (1, false) => (2, 0),
                        (3, true) => (3, 1),
                        (3, false) => (4, 1),
                        (2, true) => (25, 2),
                        (2, false) => (26, 2),
                        _ => return,
                    };
                    let e = CGEventCreateMouseEvent(std::ptr::null(), ev_type, self.last_pos, cg_btn);
                    if !e.is_null() {
                        CGEventPost(0, e);
                        CFRelease(e);
                    }
                }
                InputEvent::Key { keycode, pressed, .. } => {
                    let e = CGEventCreateKeyboardEvent(std::ptr::null(), (keycode & 0xFFFF) as u16, pressed);
                    if !e.is_null() {
                        CGEventPost(0, e);
                        CFRelease(e);
                    }
                }
                _ => {}
            }
        }
    }

    fn poll_local_override(&mut self) -> LocalOverrideSignal {
        LocalOverrideSignal::None
    }
}
