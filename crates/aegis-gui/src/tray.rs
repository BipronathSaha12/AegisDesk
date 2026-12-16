use tray_icon::menu::{Menu, MenuEvent, MenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    ShowWindow,
    CopyDeviceId,
    RegeneratePin,
    EmergencyKill,
    Quit,
}

pub struct TrayController {
    _tray: TrayIcon,
    id_show: tray_icon::menu::MenuId,
    id_copy: tray_icon::menu::MenuId,
    id_pin: tray_icon::menu::MenuId,
    id_kill: tray_icon::menu::MenuId,
    id_quit: tray_icon::menu::MenuId,
}

impl TrayController {
    pub fn init() -> Option<Self> {
        let menu = Menu::new();
        let item_show = MenuItem::new("Open AegisDesk", true, None);
        let item_copy = MenuItem::new("Copy Device ID", true, None);
        let item_pin = MenuItem::new("Regenerate One-Time PIN", true, None);
        let item_kill = MenuItem::new("Emergency Kill Session", true, None);
        let item_quit = MenuItem::new("Quit AegisDesk", true, None);

        let id_show = item_show.id().clone();
        let id_copy = item_copy.id().clone();
        let id_pin = item_pin.id().clone();
        let id_kill = item_kill.id().clone();
        let id_quit = item_quit.id().clone();

        let _ = menu.append_items(&[
            &item_show,
            &item_copy,
            &item_pin,
            &item_kill,
            &item_quit,
        ]);

        let icon = build_shield_icon();
        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("AegisDesk — Zero-Knowledge Remote Control")
            .with_icon(icon)
            .build()
            .ok()?;

        Some(Self {
            _tray: tray,
            id_show,
            id_copy,
            id_pin,
            id_kill,
            id_quit,
        })
    }

    pub fn poll_action(&self) -> Option<TrayAction> {
        if let Ok(ev) = MenuEvent::receiver().try_recv() {
            if ev.id == self.id_show {
                return Some(TrayAction::ShowWindow);
            } else if ev.id == self.id_copy {
                return Some(TrayAction::CopyDeviceId);
            } else if ev.id == self.id_pin {
                return Some(TrayAction::RegeneratePin);
            } else if ev.id == self.id_kill {
                return Some(TrayAction::EmergencyKill);
            } else if ev.id == self.id_quit {
                return Some(TrayAction::Quit);
            }
        }
        None
    }
}

fn build_shield_icon() -> Icon {
    let w = 16u32;
    let h = 16u32;
    let mut rgba = vec![0u8; (w * h * 4) as usize];
    for y in 0..h {
        for x in 0..w {
            let i = ((y * w + x) * 4) as usize;
            let in_shield = (2..=13).contains(&x) && (1..=14).contains(&y)
                && !(y > 10 && (x < (y - 9) + 2 || x > 13 - (y - 9)));
            if in_shield {
                let is_border = x == 2 || x == 13 || y == 1;
                if is_border {
                    rgba[i] = 56;
                    rgba[i + 1] = 189;
                    rgba[i + 2] = 248;
                } else {
                    rgba[i] = 19;
                    rgba[i + 1] = 26;
                    rgba[i + 2] = 38;
                }
                rgba[i + 3] = 255;
            }
        }
    }
    Icon::from_rgba(rgba, w, h).expect("valid 16x16 tray icon")
}
