use tracing::info;

/// Visual active-session safety indicator + Low-Spec wallpaper suppressor (restored on Drop).
pub struct SessionSafetyIndicator {
    low_spec_wallpaper_hidden: bool,
    #[cfg(windows)]
    saved_wallpaper: Option<Vec<u16>>,
    #[cfg(windows)]
    stop_flag: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

impl SessionSafetyIndicator {
    pub fn activate(session_id: u32, suppress_wallpaper: bool, headless: bool) -> Self {
        info!(
            "Session #{:08X} ACTIVE — Remote session border/indicator enabled (Ctrl+Alt+Pause to emergency kill)",
            session_id
        );

        #[cfg(windows)]
        {
            let mut saved_wallpaper = None;
            let mut hidden = false;
            if suppress_wallpaper && !headless {
                saved_wallpaper = hide_windows_wallpaper();
                hidden = saved_wallpaper.is_some();
            }
            let stop_flag = if !headless {
                Some(spawn_windows_border_indicator(session_id))
            } else {
                None
            };
            Self {
                low_spec_wallpaper_hidden: hidden,
                saved_wallpaper,
                stop_flag,
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (suppress_wallpaper, headless);
            Self {
                low_spec_wallpaper_hidden: false,
            }
        }
    }
}

impl Drop for SessionSafetyIndicator {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            if let Some(ref flag) = self.stop_flag {
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            if self.low_spec_wallpaper_hidden {
                if let Some(ref path) = self.saved_wallpaper {
                    restore_windows_wallpaper(path);
                }
            }
        }
        info!("Remote session visual indicator deactivated");
    }
}

#[cfg(windows)]
fn hide_windows_wallpaper() -> Option<Vec<u16>> {
    use windows::Win32::UI::WindowsAndMessaging::{
        SystemParametersInfoW, SPIF_SENDCHANGE, SPI_GETDESKWALLPAPER, SPI_SETDESKWALLPAPER,
    };
    let mut buf = vec![0u16; 260];
    unsafe {
        if SystemParametersInfoW(
            SPI_GETDESKWALLPAPER,
            buf.len() as u32,
            Some(buf.as_mut_ptr() as *mut _),
            Default::default(),
        )
        .is_ok()
        {
            let empty: [u16; 1] = [0];
            let _ = SystemParametersInfoW(
                SPI_SETDESKWALLPAPER,
                0,
                Some(empty.as_ptr() as *mut _),
                SPIF_SENDCHANGE,
            );
            return Some(buf);
        }
    }
    None
}

#[cfg(windows)]
fn restore_windows_wallpaper(saved: &[u16]) {
    use windows::Win32::UI::WindowsAndMessaging::{
        SystemParametersInfoW, SPIF_SENDCHANGE, SPI_SETDESKWALLPAPER,
    };
    unsafe {
        let _ = SystemParametersInfoW(
            SPI_SETDESKWALLPAPER,
            0,
            Some(saved.as_ptr() as *mut _),
            SPIF_SENDCHANGE,
        );
    }
}

#[cfg(windows)]
fn spawn_windows_border_indicator(session_id: u32) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::Graphics::Gdi::{CreateSolidBrush, GetStockObject, BLACK_BRUSH};
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetSystemMetrics,
        PeekMessageW, RegisterClassW, SetLayeredWindowAttributes, ShowWindow, TranslateMessage,
        CS_HREDRAW, CS_VREDRAW, LWA_COLORKEY, MSG, PM_REMOVE, SM_CXSCREEN, SM_CYSCREEN, SW_SHOWNOACTIVATE,
        WNDCLASSW, WS_EX_LAYERED, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST,
        WS_EX_TRANSPARENT, WS_POPUP,
    };

    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = stop.clone();

    std::thread::spawn(move || unsafe {
        let cls_name: Vec<u16> = format!("AegisBorder_{}\0", session_id).encode_utf16().collect();
        unsafe extern "system" fn wnd_proc(
            hwnd: HWND,
            msg: u32,
            wparam: WPARAM,
            lparam: LPARAM,
        ) -> LRESULT {
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }

        let wc = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wnd_proc),
            hbrBackground: CreateSolidBrush(COLORREF(0x0038BDF8)), // subtle sky-cyan border accent
            lpszClassName: PCWSTR(cls_name.as_ptr()),
            ..Default::default()
        };
        RegisterClassW(&wc);
        let sw = GetSystemMetrics(SM_CXSCREEN);
        let sh = GetSystemMetrics(SM_CYSCREEN);
        // Subtle 3px top indicator bar, click-through & non-activating
        let hwnd = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TRANSPARENT | WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
            PCWSTR(cls_name.as_ptr()),
            PCWSTR(cls_name.as_ptr()),
            WS_POPUP,
            0,
            0,
            sw.max(100),
            3,
            None,
            None,
            None,
            None,
        );
        let _ = (sh, GetStockObject(BLACK_BRUSH));
        if let Ok(hwnd) = hwnd {
            let _ = SetLayeredWindowAttributes(hwnd, COLORREF(0), 210, LWA_COLORKEY);
            let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
            let mut msg = MSG::default();
            while !stop_clone.load(Ordering::SeqCst) {
                while PeekMessageW(&mut msg, Some(hwnd), 0, 0, PM_REMOVE).as_bool() {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            let _ = DestroyWindow(hwnd);
        }
    });

    stop
}
