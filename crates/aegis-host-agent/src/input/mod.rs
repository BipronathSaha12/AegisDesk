#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(windows)]
pub mod windows;

use aegis_core::audit::AuditLog;
use aegis_core::crypto::auth::SessionPermissions;
use aegis_core::protocol::frame::InputEvent;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tracing::warn;

pub trait OsInputDriver: Send {
    fn inject(&mut self, ev: InputEvent, screen_w: u16, screen_h: u16);
    /// Polls local user mouse movement or Ctrl+Alt+Pause emergency kill hotkey.
    fn poll_local_override(&mut self) -> LocalOverrideSignal;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalOverrideSignal {
    None,
    LocalMouseMoved,
    EmergencyKillHotkey,
}

pub struct NoopInputDriver;
impl OsInputDriver for NoopInputDriver {
    fn inject(&mut self, _ev: InputEvent, _screen_w: u16, _screen_h: u16) {}
    fn poll_local_override(&mut self) -> LocalOverrideSignal {
        LocalOverrideSignal::None
    }
}

pub fn create_os_input_driver(dry_run: bool) -> Box<dyn OsInputDriver> {
    if dry_run {
        return Box::new(NoopInputDriver);
    }
    #[cfg(windows)]
    {
        return Box::new(windows::WindowsInputDriver::new());
    }
    #[cfg(target_os = "linux")]
    {
        return Box::new(linux::LinuxInputDriver::new());
    }
    #[cfg(target_os = "macos")]
    {
        return Box::new(macos::MacosInputDriver::new());
    }
    #[allow(unreachable_code)]
    Box::new(NoopInputDriver)
}

/// Privilege-separated input boundary: validates host-enforced permissions,
/// enforces local mouse / Ctrl+Alt+Pause override, and executes on an isolated worker.
#[derive(Clone)]
pub struct InputBoundaryHandle {
    tx: mpsc::Sender<InputCommand>,
    pub kill_requested: Arc<AtomicBool>,
    pub remote_paused: Arc<AtomicBool>,
}

struct InputCommand {
    event: InputEvent,
    screen_w: u16,
    screen_h: u16,
}

impl InputBoundaryHandle {
    pub fn spawn(
        perms: SessionPermissions,
        session_id: u32,
        audit: Arc<AuditLog>,
        mut driver: Box<dyn OsInputDriver>,
    ) -> Self {
        let (tx, mut rx) = mpsc::channel::<InputCommand>(128);
        let kill_requested = Arc::new(AtomicBool::new(false));
        let remote_paused = Arc::new(AtomicBool::new(false));
        let kill_clone = kill_requested.clone();
        let paused_clone = remote_paused.clone();

        tokio::spawn(async move {
            let mut override_until: Option<Instant> = None;
            let mut tick = tokio::time::interval(Duration::from_millis(25));
            loop {
                tokio::select! {
                    _ = tick.tick() => {
                        match driver.poll_local_override() {
                            LocalOverrideSignal::EmergencyKillHotkey => {
                                warn!("Emergency kill hotkey (Ctrl+Alt+Pause) pressed! Terminating remote session.");
                                kill_clone.store(true, Ordering::SeqCst);
                                let _ = audit.record("EMERGENCY_KILL", session_id, None, None, "Ctrl+Alt+Pause triggered by local host user");
                                break;
                            }
                            LocalOverrideSignal::LocalMouseMoved => {
                                override_until = Some(Instant::now() + Duration::from_secs(3));
                                paused_clone.store(true, Ordering::SeqCst);
                            }
                            LocalOverrideSignal::None => {
                                if let Some(until) = override_until {
                                    if Instant::now() >= until {
                                        override_until = None;
                                        paused_clone.store(false, Ordering::SeqCst);
                                    }
                                }
                            }
                        }
                    }
                    maybe_cmd = rx.recv() => {
                        let Some(cmd) = maybe_cmd else { break; };
                        // Non-negotiable host-side permission check
                        if !perms.can_input() {
                            warn!("Blocked unauthorized InputEvent (host View-Only enforced)");
                            let _ = audit.record("BLOCKED_INPUT", session_id, None, None, "Client attempted input without PERM_INPUT");
                            continue;
                        }
                        if kill_clone.load(Ordering::SeqCst) || paused_clone.load(Ordering::SeqCst) {
                            continue;
                        }
                        driver.inject(cmd.event, cmd.screen_w, cmd.screen_h);
                    }
                }
            }
        });

        Self {
            tx,
            kill_requested,
            remote_paused,
        }
    }

    /// Submits an input event to the isolated boundary worker (only if host permits input).
    pub fn submit(&self, perms: SessionPermissions, event: InputEvent, screen_w: u16, screen_h: u16) -> bool {
        if !perms.can_input() {
            return false;
        }
        self.tx
            .try_send(InputCommand {
                event,
                screen_w,
                screen_h,
            })
            .is_ok()
    }
}
