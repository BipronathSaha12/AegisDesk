use std::sync::atomic::{AtomicBool, Ordering};
use tracing::{error, info};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{DuplicateTokenEx, SecurityIdentification, TokenPrimary, SECURITY_ATTRIBUTES};
use windows::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken};
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
    SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};
use windows::Win32::System::Threading::{
    CreateProcessAsUserW, CREATE_NO_WINDOW, PROCESS_INFORMATION, STARTUPINFOW,
};

static SERVICE_STOP: AtomicBool = AtomicBool::new(false);
static mut STATUS_HANDLE: SERVICE_STATUS_HANDLE = SERVICE_STATUS_HANDLE(std::ptr::null_mut());

/// Returns the active Windows console session ID (used by Session-0 service to target
/// the logged-in user's desktop or Winlogon UAC desktop).
pub fn active_console_session_id() -> Option<u32> {
    let sid = unsafe { WTSGetActiveConsoleSessionId() };
    if sid == 0xFFFF_FFFF {
        None
    } else {
        Some(sid)
    }
}

/// Launches a capture/input helper process inside the target Windows session (`WinSta0\Default`),
/// enabling Session-0 services to handle UAC and lock-screen transitions cleanly.
pub fn spawn_session_helper(exe_path: &str, session_id: u32, extra_args: &str) -> Result<u32, String> {
    unsafe {
        let mut user_token = HANDLE::default();
        WTSQueryUserToken(session_id, &mut user_token)
            .map_err(|e| format!("WTSQueryUserToken({session_id}): {e}"))?;

        let mut primary_token = HANDLE::default();
        let dup_res = DuplicateTokenEx(
            user_token,
            windows::Win32::Security::TOKEN_ACCESS_MASK(0x0200_0000), // MAXIMUM_ALLOWED
            None::<*const SECURITY_ATTRIBUTES>,
            SecurityIdentification,
            TokenPrimary,
            &mut primary_token,
        );
        let _ = CloseHandle(user_token);
        dup_res.map_err(|e| format!("DuplicateTokenEx: {e}"))?;

        let mut desktop: Vec<u16> = "winsta0\\default\0".encode_utf16().collect();
        let mut si = STARTUPINFOW::default();
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        si.lpDesktop = windows::core::PWSTR(desktop.as_mut_ptr());

        let cmd = format!("\"{exe_path}\" --helper --session-id {session_id} {extra_args}\0");
        let mut cmd_w: Vec<u16> = cmd.encode_utf16().collect();
        let mut pi = PROCESS_INFORMATION::default();

        let created = CreateProcessAsUserW(
            Some(primary_token),
            None,
            Some(windows::core::PWSTR(cmd_w.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_NO_WINDOW,
            None,
            None,
            &si,
            &mut pi,
        );
        let _ = CloseHandle(primary_token);
        created.map_err(|e| format!("CreateProcessAsUserW: {e}"))?;
        let pid = pi.dwProcessId;
        let _ = CloseHandle(pi.hThread);
        let _ = CloseHandle(pi.hProcess);
        Ok(pid)
    }
}

/// Runs as a Windows Service under Service Control Manager (SCM) when invoked with `--service`.
pub fn run_windows_service() -> Result<(), String> {
    let mut svc_name: Vec<u16> = "AegisDeskHostService\0".encode_utf16().collect();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: windows::core::PWSTR(svc_name.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    unsafe {
        StartServiceCtrlDispatcherW(table.as_ptr())
            .map_err(|e| format!("StartServiceCtrlDispatcherW failed (run via SCM): {e}"))
    }
}

unsafe extern "system" fn service_ctrl_handler(
    ctrl: u32,
    _event_type: u32,
    _event_data: *mut std::ffi::c_void,
    _ctx: *mut std::ffi::c_void,
) -> u32 {
    match ctrl {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            SERVICE_STOP.store(true, Ordering::SeqCst);
            report_status(SERVICE_STOPPED, 0);
            0
        }
        _ => 0,
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows::core::PWSTR) {
    let name: Vec<u16> = "AegisDeskHostService\0".encode_utf16().collect();
    if let Ok(h) = RegisterServiceCtrlHandlerExW(
        PCWSTR(name.as_ptr()),
        Some(service_ctrl_handler),
        None,
    ) {
        STATUS_HANDLE = h;
    } else {
        error!("Failed to register Windows Service control handler");
        return;
    }

    report_status(SERVICE_START_PENDING, 1000);
    report_status(SERVICE_RUNNING, 0);
    info!("AegisDesk Windows Service (Session 0) running");

    let exe = std::env::current_exe()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| "aegisdesk-host.exe".to_string());
    let mut active_session: Option<u32> = None;

    while !SERVICE_STOP.load(Ordering::SeqCst) {
        if let Some(sid) = active_console_session_id() {
            if active_session != Some(sid) {
                info!("Detected console session {sid}; spawning user-session helper");
                match spawn_session_helper(&exe, sid, "") {
                    Ok(pid) => {
                        info!("Spawned session helper pid={pid} in session {sid}");
                        active_session = Some(sid);
                    }
                    Err(e) => {
                        error!("Helper spawn error in session {sid}: {e}");
                    }
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
    }

    report_status(SERVICE_STOPPED, 0);
}

unsafe fn report_status(state: windows::Win32::System::Services::SERVICE_STATUS_CURRENT_STATE, wait_ms: u32) {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: wait_ms,
    };
    let _ = SetServiceStatus(STATUS_HANDLE, &status);
}
