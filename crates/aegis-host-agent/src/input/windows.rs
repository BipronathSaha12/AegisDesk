use super::{LocalOverrideSignal, OsInputDriver};
use aegis_core::protocol::frame::InputEvent;
use std::mem::size_of;
use windows::Win32::Foundation::POINT;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT,
    KEYEVENTF_KEYUP, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN,
    MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE,
    MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_WHEEL, MOUSEINPUT, VIRTUAL_KEY,
    VK_CONTROL, VK_MENU, VK_PAUSE,
};
use windows::Win32::UI::WindowsAndMessaging::GetCursorPos;

pub struct WindowsInputDriver {
    last_expected_pos: Option<(i32, i32)>,
}

impl WindowsInputDriver {
    pub fn new() -> Self {
        Self {
            last_expected_pos: None,
        }
    }
}

impl OsInputDriver for WindowsInputDriver {
    fn poll_local_override(&mut self) -> LocalOverrideSignal {
        unsafe {
            // Ctrl + Alt + Pause emergency kill switch
            let ctrl = (GetAsyncKeyState(VK_CONTROL.0 as i32) as u16 & 0x8000) != 0;
            let alt = (GetAsyncKeyState(VK_MENU.0 as i32) as u16 & 0x8000) != 0;
            let pause = (GetAsyncKeyState(VK_PAUSE.0 as i32) as u16 & 0x8000) != 0;
            if ctrl && alt && pause {
                return LocalOverrideSignal::EmergencyKillHotkey;
            }

            let mut pt = POINT::default();
            if GetCursorPos(&mut pt).is_ok() {
                if let Some((lx, ly)) = self.last_expected_pos {
                    let dx = (pt.x - lx).abs();
                    let dy = (pt.y - ly).abs();
                    if dx > 16 || dy > 16 {
                        self.last_expected_pos = Some((pt.x, pt.y));
                        return LocalOverrideSignal::LocalMouseMoved;
                    }
                } else {
                    self.last_expected_pos = Some((pt.x, pt.y));
                }
            }
        }
        LocalOverrideSignal::None
    }

    fn inject(&mut self, ev: InputEvent, screen_w: u16, screen_h: u16) {
        unsafe {
            match ev {
                InputEvent::MouseMoveAbs { x_norm, y_norm } => {
                    let input = INPUT {
                        r#type: INPUT_MOUSE,
                        Anonymous: INPUT_0 {
                            mi: MOUSEINPUT {
                                dx: x_norm as i32,
                                dy: y_norm as i32,
                                mouseData: 0,
                                dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE,
                                time: 0,
                                dwExtraInfo: 0,
                            },
                        },
                    };
                    let _ = SendInput(&[input], size_of::<INPUT>() as i32);
                    let px = ((x_norm as u32 * screen_w as u32) / 65535) as i32;
                    let py = ((y_norm as u32 * screen_h as u32) / 65535) as i32;
                    self.last_expected_pos = Some((px, py));
                }
                InputEvent::MouseMoveRel { dx, dy } => {
                    let input = INPUT {
                        r#type: INPUT_MOUSE,
                        Anonymous: INPUT_0 {
                            mi: MOUSEINPUT {
                                dx: dx as i32,
                                dy: dy as i32,
                                mouseData: 0,
                                dwFlags: MOUSEEVENTF_MOVE,
                                time: 0,
                                dwExtraInfo: 0,
                            },
                        },
                    };
                    let _ = SendInput(&[input], size_of::<INPUT>() as i32);
                    let mut pt = POINT::default();
                    if GetCursorPos(&mut pt).is_ok() {
                        self.last_expected_pos = Some((pt.x, pt.y));
                    }
                }
                InputEvent::MouseButton { button, pressed } => {
                    let flag = match (button, pressed) {
                        (1, true) => MOUSEEVENTF_LEFTDOWN,
                        (1, false) => MOUSEEVENTF_LEFTUP,
                        (2, true) => MOUSEEVENTF_MIDDLEDOWN,
                        (2, false) => MOUSEEVENTF_MIDDLEUP,
                        (3, true) => MOUSEEVENTF_RIGHTDOWN,
                        (3, false) => MOUSEEVENTF_RIGHTUP,
                        _ => return,
                    };
                    let input = INPUT {
                        r#type: INPUT_MOUSE,
                        Anonymous: INPUT_0 {
                            mi: MOUSEINPUT {
                                dx: 0,
                                dy: 0,
                                mouseData: 0,
                                dwFlags: flag,
                                time: 0,
                                dwExtraInfo: 0,
                            },
                        },
                    };
                    let _ = SendInput(&[input], size_of::<INPUT>() as i32);
                }
                InputEvent::MouseWheel { dx, dy } => {
                    let mut list = Vec::with_capacity(2);
                    if dy != 0 {
                        list.push(INPUT {
                            r#type: INPUT_MOUSE,
                            Anonymous: INPUT_0 {
                                mi: MOUSEINPUT {
                                    dx: 0,
                                    dy: 0,
                                    mouseData: (dy as i32) as u32,
                                    dwFlags: MOUSEEVENTF_WHEEL,
                                    time: 0,
                                    dwExtraInfo: 0,
                                },
                            },
                        });
                    }
                    if dx != 0 {
                        list.push(INPUT {
                            r#type: INPUT_MOUSE,
                            Anonymous: INPUT_0 {
                                mi: MOUSEINPUT {
                                    dx: 0,
                                    dy: 0,
                                    mouseData: (dx as i32) as u32,
                                    dwFlags: MOUSEEVENTF_HWHEEL,
                                    time: 0,
                                    dwExtraInfo: 0,
                                },
                            },
                        });
                    }
                    if !list.is_empty() {
                        let _ = SendInput(&list, size_of::<INPUT>() as i32);
                    }
                }
                InputEvent::Key {
                    keycode,
                    pressed,
                    modifiers: _,
                } => {
                    // Keycode carries Windows VK code in lower 16 bits
                    let vk = (keycode & 0xFFFF) as u16;
                    if vk == 0 {
                        return;
                    }
                    let flags = if pressed {
                        Default::default()
                    } else {
                        KEYEVENTF_KEYUP
                    };
                    let input = INPUT {
                        r#type: INPUT_KEYBOARD,
                        Anonymous: INPUT_0 {
                            ki: KEYBDINPUT {
                                wVk: VIRTUAL_KEY(vk),
                                wScan: 0,
                                dwFlags: flags,
                                time: 0,
                                dwExtraInfo: 0,
                            },
                        },
                    };
                    let _ = SendInput(&[input], size_of::<INPUT>() as i32);
                }
                InputEvent::ReleaseAllKeys => {
                    for vk in [0x10u16, 0x11, 0x12, 0x5B] {
                        let input = INPUT {
                            r#type: INPUT_KEYBOARD,
                            Anonymous: INPUT_0 {
                                ki: KEYBDINPUT {
                                    wVk: VIRTUAL_KEY(vk),
                                    wScan: 0,
                                    dwFlags: KEYEVENTF_KEYUP,
                                    time: 0,
                                    dwExtraInfo: 0,
                                },
                            },
                        };
                        let _ = SendInput(&[input], size_of::<INPUT>() as i32);
                    }
                }
            }
        }
    }
}
