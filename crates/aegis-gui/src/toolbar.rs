use eframe::egui;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolbarAction {
    SwitchMonitor,
    ToggleLowSpec,
    ToggleViewOnly,
    SyncClipboard,
    SendFile,
    Disconnect,
}

pub struct FloatingToolbar {
    last_hover_at: Instant,
    pub monitor_index: u16,
    pub monitor_count: u16,
    pub low_spec: bool,
    pub view_only: bool,
}

impl FloatingToolbar {
    pub fn new() -> Self {
        Self {
            last_hover_at: Instant::now(),
            monitor_index: 0,
            monitor_count: 1,
            low_spec: false,
            view_only: false,
        }
    }

    pub fn render(&mut self, ctx: &egui::Context) -> Option<ToolbarAction> {
        let pointer_top = ctx
            .input(|i| i.pointer.hover_pos())
            .map_or(false, |p| p.y < 52.0);
        if pointer_top {
            self.last_hover_at = Instant::now();
        }
        let visible = self.last_hover_at.elapsed().as_secs_f32() < 3.0;
        if !visible {
            return None;
        }

        let mut action = None;
        egui::Area::new(egui::Id::new("aegis_floating_pill"))
            .anchor(egui::Align2::CENTER_TOP, [0.0, 10.0])
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                egui::Frame::none()
                    .fill(egui::Color32::from_rgba_unmultiplied(19, 26, 38, 235))
                    .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(36, 48, 68)))
                    .rounding(999.0)
                    .inner_margin(egui::Margin::symmetric(12.0, 6.0))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            if ui
                                .button(format!("Monitor {}", self.monitor_index + 1))
                                .clicked()
                            {
                                action = Some(ToolbarAction::SwitchMonitor);
                            }
                            let ls_lbl = if self.low_spec {
                                "Low-Spec: On"
                            } else {
                                "Low-Spec: Off"
                            };
                            if ui.selectable_label(self.low_spec, ls_lbl).clicked() {
                                action = Some(ToolbarAction::ToggleLowSpec);
                            }
                            let vo_lbl = if self.view_only {
                                "View-Only"
                            } else {
                                "Control: On"
                            };
                            if ui.selectable_label(self.view_only, vo_lbl).clicked() {
                                action = Some(ToolbarAction::ToggleViewOnly);
                            }
                            if ui.button("Clipboard").clicked() {
                                action = Some(ToolbarAction::SyncClipboard);
                            }
                            if ui.button("Send File").clicked() {
                                action = Some(ToolbarAction::SendFile);
                            }
                            if ui
                                .add(
                                    egui::Button::new("Disconnect")
                                        .fill(egui::Color32::from_rgb(153, 27, 27)),
                                )
                                .clicked()
                            {
                                action = Some(ToolbarAction::Disconnect);
                            }
                        });
                    });
            });
        action
    }
}
