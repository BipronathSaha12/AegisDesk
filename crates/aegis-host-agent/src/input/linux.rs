use super::{LocalOverrideSignal, OsInputDriver};
use aegis_core::protocol::frame::InputEvent;
use x11rb::connection::Connection;
use x11rb::protocol::xproto::{
    ConnectionExt as _, BUTTON_PRESS_EVENT, BUTTON_RELEASE_EVENT, KEY_PRESS_EVENT,
    KEY_RELEASE_EVENT, MOTION_NOTIFY_EVENT,
};
use x11rb::protocol::xtest::ConnectionExt as _;
use x11rb::rust_connection::RustConnection;

/// Real Linux X11 XTest input injection driver (`x11rb`).
pub struct LinuxInputDriver {
    conn: Option<RustConnection>,
    root: u32,
}

impl LinuxInputDriver {
    pub fn new() -> Self {
        match x11rb::connect(None) {
            Ok((conn, screen_num)) => {
                let root = conn.setup().roots[screen_num].root;
                Self {
                    conn: Some(conn),
                    root,
                }
            }
            Err(_) => Self {
                conn: None,
                root: 0,
            },
        }
    }
}

impl OsInputDriver for LinuxInputDriver {
    fn inject(&mut self, ev: InputEvent, screen_w: u16, screen_h: u16) {
        let Some(ref conn) = self.conn else { return; };
        let time = x11rb::CURRENT_TIME;
        match ev {
            InputEvent::MouseMoveAbs { x_norm, y_norm } => {
                let px = ((x_norm as u32 * screen_w as u32) / 65535) as i16;
                let py = ((y_norm as u32 * screen_h as u32) / 65535) as i16;
                let _ = conn.xtest_fake_input(MOTION_NOTIFY_EVENT, 0, time, self.root, px, py, 0);
            }
            InputEvent::MouseMoveRel { dx, dy } => {
                if let Ok(cookie) = conn.query_pointer(self.root) {
                    if let Ok(ptr) = cookie.reply() {
                        let nx = ptr.root_x.saturating_add(dx);
                        let ny = ptr.root_y.saturating_add(dy);
                        let _ = conn.xtest_fake_input(MOTION_NOTIFY_EVENT, 0, time, self.root, nx, ny, 0);
                    }
                }
            }
            InputEvent::MouseButton { button, pressed } => {
                let ev_type = if pressed { BUTTON_PRESS_EVENT } else { BUTTON_RELEASE_EVENT };
                let _ = conn.xtest_fake_input(ev_type, button, time, self.root, 0, 0, 0);
            }
            InputEvent::MouseWheel { dx: _, dy } => {
                let btn = if dy > 0 { 4u8 } else { 5u8 };
                let _ = conn.xtest_fake_input(BUTTON_PRESS_EVENT, btn, time, self.root, 0, 0, 0);
                let _ = conn.xtest_fake_input(BUTTON_RELEASE_EVENT, btn, time, self.root, 0, 0, 0);
            }
            InputEvent::Key { keycode, pressed, .. } => {
                let ev_type = if pressed { KEY_PRESS_EVENT } else { KEY_RELEASE_EVENT };
                let kc = (keycode & 0xFF) as u8;
                if kc >= 8 {
                    let _ = conn.xtest_fake_input(ev_type, kc, time, self.root, 0, 0, 0);
                }
            }
            InputEvent::ReleaseAllKeys => {}
        }
        let _ = conn.flush();
    }

    fn poll_local_override(&mut self) -> LocalOverrideSignal {
        LocalOverrideSignal::None
    }
}
