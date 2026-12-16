use aegis_core::crypto::auth::{
    PERM_CLIPBOARD, PERM_FILE_TRANSFER, PERM_INPUT, PERM_VIEW,
};
use aegis_core::identity::format_device_id;
use aegis_core::ipc_proto::ConsentPromptEvent;
use eframe::egui;

pub struct ConsentModalState {
    pub active_request_id: u64,
    pub allow_view: bool,
    pub allow_input: bool,
    pub allow_clipboard: bool,
    pub allow_file: bool,
}

impl ConsentModalState {
    pub fn from_event(ev: &ConsentPromptEvent) -> Self {
        Self {
            active_request_id: ev.request_id,
            allow_view: (ev.requested_perms & PERM_VIEW) != 0,
            allow_input: (ev.requested_perms & PERM_INPUT) != 0,
            allow_clipboard: (ev.requested_perms & PERM_CLIPBOARD) != 0,
            allow_file: (ev.requested_perms & PERM_FILE_TRANSFER) != 0,
        }
    }

    pub fn permission_mask(&self) -> u8 {
        let mut m = 0u8;
        if self.allow_view {
            m |= PERM_VIEW;
        }
        if self.allow_input {
            m |= PERM_INPUT;
        }
        if self.allow_clipboard {
            m |= PERM_CLIPBOARD;
        }
        if self.allow_file {
            m |= PERM_FILE_TRANSFER;
        }
        m
    }
}

/// Renders an always-on-top native Rust consent modal with granular permission toggles.
/// Returns `Some((accepted, granted_perms))` when the host user clicks Accept or Reject.
pub fn render_consent_modal(
    ctx: &egui::Context,
    ev: &ConsentPromptEvent,
    state: &mut ConsentModalState,
) -> Option<(bool, u8)> {
    let mut decision = None;
    egui::Window::new("Incoming Remote Session Request")
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.set_min_width(360.0);
            ui.label(
                egui::RichText::new(format!(
                    "{} ({})",
                    ev.requester_name,
                    format_device_id(ev.remote_device_id)
                ))
                .strong()
                .size(16.0),
            );
            ui.add_space(4.0);
            ui.monospace(format!(
                "Ed25519 FP: {}...",
                &ev.remote_fingerprint_hex[..24.min(ev.remote_fingerprint_hex.len())]
            ));
            ui.label(
                egui::RichText::new(format!("Verification SAS: {}", ev.short_auth_code))
                    .color(egui::Color32::from_rgb(56, 189, 248))
                    .strong(),
            );
            ui.separator();
            ui.label("Grant host permissions:");
            ui.checkbox(&mut state.allow_view, "View Screen");
            ui.checkbox(&mut state.allow_input, "Keyboard & Mouse Control");
            ui.checkbox(&mut state.allow_clipboard, "Clipboard Sync");
            ui.checkbox(&mut state.allow_file, "File Transfer");
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui
                    .add(
                        egui::Button::new("Reject")
                            .fill(egui::Color32::from_rgb(127, 29, 29)),
                    )
                    .clicked()
                {
                    decision = Some((false, 0));
                }
                if ui
                    .add(
                        egui::Button::new("Accept Session")
                            .fill(egui::Color32::from_rgb(14, 116, 144)),
                    )
                    .clicked()
                {
                    decision = Some((true, state.permission_mask()));
                }
            });
        });
    decision
}
