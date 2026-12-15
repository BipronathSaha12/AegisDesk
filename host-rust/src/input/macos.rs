use super::{LocalOverrideSignal, OsInputDriver};
use crate::protocol::frame::InputEvent;

/// macOS CGEventPost input injection adapter.
pub struct MacosInputDriver;
impl MacosInputDriver {
    pub fn new() -> Self {
        Self
    }
}
impl OsInputDriver for MacosInputDriver {
    fn inject(&mut self, _ev: InputEvent, _screen_w: u16, _screen_h: u16) {}
    fn poll_local_override(&mut self) -> LocalOverrideSignal {
        LocalOverrideSignal::None
    }
}
