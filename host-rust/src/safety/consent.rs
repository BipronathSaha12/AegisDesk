use crate::crypto::auth::SessionPermissions;
use crate::identity::format_device_id;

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

/// Interactive host-side consent dialog (native Win32 MessageBoxW on Windows, CLI stdin elsewhere).
pub struct InteractiveConsentPrompter;

impl ConsentPrompter for InteractiveConsentPrompter {
    fn prompt(&self, req: &ConsentRequest) -> ConsentDecision {
        #[cfg(windows)]
        {
            use windows::core::PCWSTR;
            use windows::Win32::UI::WindowsAndMessaging::{
                MessageBoxW, IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_SYSTEMMODAL, MB_YESNO,
            };

            let title: Vec<u16> = "AegisDesk — Incoming Remote Session Request\0"
                .encode_utf16()
                .collect();
            let body_str = format!(
                "Allow remote connection?\n\n\
                 Requester: {}\n\
                 Device ID: {}\n\
                 Fingerprint: {}...\n\
                 Verification Code: {}\n\
                 Requested Permissions: {}\n\n\
                 Press YES to Accept, NO to Reject.",
                req.requester_name,
                format_device_id(req.remote_device_id),
                &req.remote_fingerprint_hex[..24.min(req.remote_fingerprint_hex.len())],
                req.short_auth_code,
                req.requested_perms.describe()
            );
            let mut body: Vec<u16> = body_str.encode_utf16().collect();
            body.push(0);

            let res = unsafe {
                MessageBoxW(
                    None,
                    PCWSTR(body.as_ptr()),
                    PCWSTR(title.as_ptr()),
                    MB_YESNO | MB_ICONWARNING | MB_SYSTEMMODAL | MB_DEFBUTTON2,
                )
            };
            if res == IDYES {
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
