use aegis_core::crypto::auth::{
    SessionPermissions, PERM_CLIPBOARD, PERM_FILE_TRANSFER, PERM_INPUT, PERM_VIEW,
};
use aegis_core::identity::format_device_id;
use aegis_core::ipc_proto::ConsentPromptEvent;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct ConsentRequest {
    pub requester_name: String,
    pub remote_device_id: u32,
    pub remote_fingerprint_hex: String,
    pub short_auth_code: String,
    pub requested_perms: SessionPermissions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsentDecision {
    pub accepted: bool,
    pub granted_perms: SessionPermissions,
}

pub trait ConsentPrompter: Send + Sync {
    fn prompt(&self, req: &ConsentRequest) -> ConsentDecision;
}

/// Bridges incoming host consent requests to `aegis-gui` over Local IPC when a GUI is attached,
/// falling back to the native Win32/CLI `InteractiveConsentPrompter` otherwise.
pub struct ConsentPromptBridge {
    pub gui_connected: AtomicBool,
    next_id: AtomicU64,
    pending: Mutex<Option<(ConsentPromptEvent, std::sync::mpsc::Sender<ConsentDecision>)>>,
}

impl ConsentPromptBridge {
    pub fn new() -> Self {
        Self {
            gui_connected: AtomicBool::new(false),
            next_id: AtomicU64::new(1),
            pending: Mutex::new(None),
        }
    }

    pub fn peek_pending(&self) -> Option<ConsentPromptEvent> {
        self.pending
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|(ev, _)| ev.clone()))
    }

    pub fn submit_reply(&self, request_id: u64, decision: ConsentDecision) {
        if let Ok(mut guard) = self.pending.lock() {
            if let Some((ev, _)) = guard.as_ref() {
                if ev.request_id == request_id {
                    if let Some((_, tx)) = guard.take() {
                        let _ = tx.send(decision);
                    }
                }
            }
        }
    }
}

pub struct IpcConsentPrompter {
    pub bridge: Arc<ConsentPromptBridge>,
    pub fallback: InteractiveConsentPrompter,
}

impl ConsentPrompter for IpcConsentPrompter {
    fn prompt(&self, req: &ConsentRequest) -> ConsentDecision {
        if !self.bridge.gui_connected.load(Ordering::SeqCst) {
            return self.fallback.prompt(req);
        }
        let req_id = self.bridge.next_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = std::sync::mpsc::channel();
        let ev = ConsentPromptEvent {
            request_id: req_id,
            requester_name: req.requester_name.clone(),
            remote_device_id: req.remote_device_id,
            remote_fingerprint_hex: req.remote_fingerprint_hex.clone(),
            short_auth_code: req.short_auth_code.clone(),
            requested_perms: req.requested_perms.0,
        };
        if let Ok(mut guard) = self.bridge.pending.lock() {
            *guard = Some((ev, tx));
        }
        let decision = rx
            .recv_timeout(Duration::from_secs(30))
            .unwrap_or(ConsentDecision {
                accepted: false,
                granted_perms: SessionPermissions(0),
            });
        if let Ok(mut guard) = self.bridge.pending.lock() {
            if guard.as_ref().map_or(false, |(e, _)| e.request_id == req_id) {
                *guard = None;
            }
        }
        decision
    }
}

/// Runs `ConsentPrompter::prompt` off the Tokio async executor (`spawn_blocking`)
/// and enforces an automatic reject timeout (default 30s) so unattended sessions cannot hang.
pub async fn prompt_async_with_timeout(
    prompter: Arc<dyn ConsentPrompter>,
    req: ConsentRequest,
    timeout: Duration,
) -> ConsentDecision {
    let handle = tokio::task::spawn_blocking(move || prompter.prompt(&req));
    match tokio::time::timeout(timeout, handle).await {
        Ok(Ok(decision)) => decision,
        _ => ConsentDecision {
            accepted: false,
            granted_perms: SessionPermissions(0),
        },
    }
}

/// Interactive host-side consent dialog with granular permission checkboxes and 30s timeout on Windows.
pub struct InteractiveConsentPrompter;

impl ConsentPrompter for InteractiveConsentPrompter {
    fn prompt(&self, req: &ConsentRequest) -> ConsentDecision {
        #[cfg(windows)]
        {
            win32_granular_consent_dialog(req)
        }
        #[cfg(not(windows))]
        {
            use std::io::{self, Write};
            println!(
                "\n[SECURITY CONSENT] Incoming request from '{}' ({}) | FP: {}... | SAS: {} | Perms: {}",
                req.requester_name,
                format_device_id(req.remote_device_id),
                &req.remote_fingerprint_hex[..16.min(req.remote_fingerprint_hex.len())],
                req.short_auth_code,
                req.requested_perms.describe()
            );
            print!("Accept connection? [y/N]: ");
            let _ = io::stdout().flush();
            let mut line = String::new();
            if io::stdin().read_line(&mut line).is_ok() && line.trim().eq_ignore_ascii_case("y") {
                ConsentDecision {
                    accepted: true,
                    granted_perms: req.requested_perms,
                }
            } else {
                ConsentDecision {
                    accepted: false,
                    granted_perms: SessionPermissions(0),
                }
            }
        }
    }
}

#[cfg(windows)]
fn win32_granular_consent_dialog(req: &ConsentRequest) -> ConsentDecision {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::Graphics::Gdi::{GetStockObject, DEFAULT_GUI_FONT};
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
        GetSystemMetrics, KillTimer, PostQuitMessage, RegisterClassW, SendMessageW, SetTimer,
        ShowWindow, TranslateMessage, MSG, SM_CXSCREEN, SM_CYSCREEN, SW_SHOW, WM_CLOSE,
        WM_COMMAND, WM_SETFONT, WM_TIMER, WNDCLASSW, WS_CAPTION, WS_CHILD, WS_SYSMENU, WS_TABSTOP,
        WS_VISIBLE,
    };

    const ID_CHK_VIEW: usize = 101;
    const ID_CHK_INPUT: usize = 102;
    const ID_CHK_CLIP: usize = 103;
    const ID_CHK_FILE: usize = 104;
    const ID_BTN_ACCEPT: usize = 201;
    const ID_BTN_REJECT: usize = 202;
    const BM_GETCHECK: u32 = 0x00F0;
    const BM_SETCHECK: u32 = 0x00F1;
    const BS_AUTOCHECKBOX: u32 = 0x0003;
    const BS_DEFPUSHBUTTON: u32 = 0x0001;
    const BST_CHECKED: usize = 1;

    struct DialogState {
        accepted: bool,
        chk_view: HWND,
        chk_input: HWND,
        chk_clip: HWND,
        chk_file: HWND,
        granted: u8,
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        use windows::Win32::UI::WindowsAndMessaging::{GetWindowLongPtrW, GWLP_USERDATA};
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut DialogState;
        match msg {
            WM_COMMAND => {
                let id = wparam.0 & 0xFFFF;
                if !ptr.is_null() {
                    let st = &mut *ptr;
                    if id == ID_BTN_ACCEPT {
                        let mut mask = 0u8;
                        if SendMessageW(st.chk_view, BM_GETCHECK, None, None).0 as usize == BST_CHECKED {
                            mask |= PERM_VIEW;
                        }
                        if SendMessageW(st.chk_input, BM_GETCHECK, None, None).0 as usize == BST_CHECKED {
                            mask |= PERM_INPUT;
                        }
                        if SendMessageW(st.chk_clip, BM_GETCHECK, None, None).0 as usize == BST_CHECKED {
                            mask |= PERM_CLIPBOARD;
                        }
                        if SendMessageW(st.chk_file, BM_GETCHECK, None, None).0 as usize == BST_CHECKED {
                            mask |= PERM_FILE_TRANSFER;
                        }
                        st.accepted = true;
                        st.granted = mask;
                        let _ = KillTimer(Some(hwnd), 1);
                        let _ = DestroyWindow(hwnd);
                        return LRESULT(0);
                    } else if id == ID_BTN_REJECT {
                        st.accepted = false;
                        st.granted = 0;
                        let _ = KillTimer(Some(hwnd), 1);
                        let _ = DestroyWindow(hwnd);
                        return LRESULT(0);
                    }
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_TIMER | WM_CLOSE => {
                if !ptr.is_null() {
                    (*ptr).accepted = false;
                    (*ptr).granted = 0;
                }
                let _ = KillTimer(Some(hwnd), 1);
                let _ = DestroyWindow(hwnd);
                LRESULT(0)
            }
            windows::Win32::UI::WindowsAndMessaging::WM_DESTROY => {
                PostQuitMessage(0);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    unsafe {
        use windows::Win32::UI::WindowsAndMessaging::{SetWindowLongPtrW, GWLP_USERDATA, WS_EX_TOPMOST};
        let cls: Vec<u16> = "AegisConsentDlg\0".encode_utf16().collect();
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wnd_proc),
            lpszClassName: PCWSTR(cls.as_ptr()),
            hbrBackground: windows::Win32::Graphics::Gdi::HBRUSH(6 as *mut _),
            ..Default::default()
        };
        RegisterClassW(&wc);

        let w = 440;
        let h = 300;
        let x = (GetSystemMetrics(SM_CXSCREEN) - w) / 2;
        let y = (GetSystemMetrics(SM_CYSCREEN) - h) / 2;
        let title: Vec<u16> = "AegisDesk — Incoming Remote Session (30s timeout)\0"
            .encode_utf16()
            .collect();
        let Ok(hwnd) = CreateWindowExW(
            WS_EX_TOPMOST,
            PCWSTR(cls.as_ptr()),
            PCWSTR(title.as_ptr()),
            WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
            x,
            y,
            w,
            h,
            None,
            None,
            None,
            None,
        ) else {
            return ConsentDecision {
                accepted: false,
                granted_perms: SessionPermissions(0),
            };
        };

        let font = GetStockObject(DEFAULT_GUI_FONT);
        let static_cls: Vec<u16> = "STATIC\0".encode_utf16().collect();
        let btn_cls: Vec<u16> = "BUTTON\0".encode_utf16().collect();

        let info_txt = format!(
            "Requester: {} ({})\nEd25519 FP: {}...\nVerification SAS: {}\nSelect permissions to grant:\0",
            req.requester_name,
            format_device_id(req.remote_device_id),
            &req.remote_fingerprint_hex[..24.min(req.remote_fingerprint_hex.len())],
            req.short_auth_code
        );
        let info_w: Vec<u16> = info_txt.encode_utf16().collect();
        if let Ok(lbl) = CreateWindowExW(
            Default::default(),
            PCWSTR(static_cls.as_ptr()),
            PCWSTR(info_w.as_ptr()),
            WS_CHILD | WS_VISIBLE,
            16,
            14,
            400,
            72,
            Some(hwnd),
            None,
            None,
            None,
        ) {
            SendMessageW(lbl, WM_SETFONT, Some(WPARAM(font.0 as usize)), Some(LPARAM(1)));
        }

        let make_chk = |label: &str, id: usize, cy: i32, checked: bool| -> HWND {
            let lw: Vec<u16> = format!("{label}\0").encode_utf16().collect();
            let h_ctl = CreateWindowExW(
                Default::default(),
                PCWSTR(btn_cls.as_ptr()),
                PCWSTR(lw.as_ptr()),
                windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(
                    (WS_CHILD | WS_VISIBLE | WS_TABSTOP).0 | BS_AUTOCHECKBOX,
                ),
                20,
                cy,
                360,
                22,
                Some(hwnd),
                Some(windows::Win32::UI::WindowsAndMessaging::HMENU(id as *mut _)),
                None,
                None,
            )
            .unwrap_or_default();
            SendMessageW(h_ctl, WM_SETFONT, Some(WPARAM(font.0 as usize)), Some(LPARAM(1)));
            if checked {
                SendMessageW(h_ctl, BM_SETCHECK, Some(WPARAM(BST_CHECKED)), None);
            }
            h_ctl
        };

        let chk_view = make_chk("View Screen", ID_CHK_VIEW, 94, req.requested_perms.can_view());
        let chk_input = make_chk("Keyboard & Mouse Control", ID_CHK_INPUT, 120, req.requested_perms.can_input());
        let chk_clip = make_chk("Clipboard Sync", ID_CHK_CLIP, 146, req.requested_perms.can_clipboard());
        let chk_file = make_chk("File Transfer", ID_CHK_FILE, 172, req.requested_perms.can_file_transfer());

        let make_btn = |label: &str, id: usize, bx: i32, is_def: bool| {
            let lw: Vec<u16> = format!("{label}\0").encode_utf16().collect();
            let style = (WS_CHILD | WS_VISIBLE | WS_TABSTOP).0 | if is_def { BS_DEFPUSHBUTTON } else { 0 };
            if let Ok(b) = CreateWindowExW(
                Default::default(),
                PCWSTR(btn_cls.as_ptr()),
                PCWSTR(lw.as_ptr()),
                windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(style),
                bx,
                214,
                110,
                32,
                Some(hwnd),
                Some(windows::Win32::UI::WindowsAndMessaging::HMENU(id as *mut _)),
                None,
                None,
            ) {
                SendMessageW(b, WM_SETFONT, Some(WPARAM(font.0 as usize)), Some(LPARAM(1)));
            }
        };
        make_btn("Accept", ID_BTN_ACCEPT, 184, false);
        make_btn("Reject", ID_BTN_REJECT, 304, true);

        let mut state = DialogState {
            accepted: false,
            chk_view,
            chk_input,
            chk_clip,
            chk_file,
            granted: 0,
        };
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, &mut state as *mut DialogState as isize);
        let _ = SetTimer(Some(hwnd), 1, 30_000, None);
        let _ = ShowWindow(hwnd, SW_SHOW);

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        ConsentDecision {
            accepted: state.accepted,
            granted_perms: SessionPermissions(state.granted),
        }
    }
}

/// Deterministic prompter for automated tests and verified unattended policy.
pub struct PolicyConsentPrompter {
    pub accept: bool,
    pub max_perms: SessionPermissions,
}

impl ConsentPrompter for PolicyConsentPrompter {
    fn prompt(&self, req: &ConsentRequest) -> ConsentDecision {
        ConsentDecision {
            accepted: self.accept,
            granted_perms: SessionPermissions(req.requested_perms.0 & self.max_perms.0),
        }
    }
}
