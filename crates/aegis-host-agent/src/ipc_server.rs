use crate::net::session::HostRuntimeState;
use crate::safety::consent::{ConsentDecision, ConsentPromptBridge};
use aegis_core::config::default_ipc_endpoint;
use aegis_core::crypto::auth::SessionPermissions;
use aegis_core::ipc_proto::{
    constant_time_token_eq, load_or_create_ipc_token, HostStatusSnapshot, IpcRequest, IpcResponse,
};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tracing::{error, info, warn};

/// Authenticated local IPC server (`\\.\pipe\aegisdesk-ipc-<user>` on Windows,
/// UDS `0600` on Unix) guarded by a DPAPI-sealed per-user 256-bit cookie.
pub async fn serve_ipc(
    state: Arc<HostRuntimeState>,
    consent_bridge: Arc<ConsentPromptBridge>,
) {
    let token_path = state.config.data_dir.join("ipc.token");
    let expected_token = match load_or_create_ipc_token(&token_path) {
        Ok(t) => t,
        Err(e) => {
            error!("Failed to initialize IPC auth token: {}", e);
            return;
        }
    };
    let endpoint = default_ipc_endpoint();
    info!("Local authenticated IPC listening on {}", endpoint);

    #[cfg(windows)]
    {
        use tokio::net::windows::named_pipe::ServerOptions;
        let mut first = true;
        loop {
            let mut opts = ServerOptions::new();
            opts.first_pipe_instance(first);
            opts.reject_remote_clients(true);
            first = false;
            let server = match opts.create(&endpoint) {
                Ok(s) => s,
                Err(e) => {
                    warn!("Named pipe create error on {}: {}", endpoint, e);
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            };
            if server.connect().await.is_err() {
                continue;
            }
            let st = state.clone();
            let br = consent_bridge.clone();
            let tok = expected_token.clone();
            tokio::spawn(async move {
                handle_ipc_stream(server, st, br, tok).await;
            });
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::remove_file(&endpoint);
        let Ok(listener) = tokio::net::UnixListener::bind(&endpoint) else {
            error!("Failed to bind Unix IPC socket {}", endpoint);
            return;
        };
        let _ = std::fs::set_permissions(&endpoint, std::fs::Permissions::from_mode(0o600));
        while let Ok((stream, _)) = listener.accept().await {
            let st = state.clone();
            let br = consent_bridge.clone();
            let tok = expected_token.clone();
            tokio::spawn(async move {
                handle_ipc_stream(stream, st, br, tok).await;
            });
        }
    }
}

async fn handle_ipc_stream<S>(
    stream: S,
    state: Arc<HostRuntimeState>,
    consent_bridge: Arc<ConsentPromptBridge>,
    expected_token: String,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    let mut authenticated = false;

    consent_bridge.gui_connected.store(true, Ordering::SeqCst);
    loop {
        line.clear();
        let Ok(n) = reader.read_line(&mut line).await else {
            break;
        };
        if n == 0 {
            break;
        }
        let req: IpcRequest = match serde_json::from_str(line.trim()) {
            Ok(r) => r,
            Err(e) => {
                let _ = write_resp(
                    &mut write_half,
                    &IpcResponse::Err {
                        message: format!("bad json: {e}"),
                    },
                )
                .await;
                continue;
            }
        };

        if !authenticated {
            if let IpcRequest::Auth { token_hex } = req {
                if constant_time_token_eq(&token_hex, &expected_token) {
                    authenticated = true;
                    let _ = write_resp(&mut write_half, &IpcResponse::Ok).await;
                    continue;
                }
            }
            let _ = write_resp(
                &mut write_half,
                &IpcResponse::Err {
                    message: "unauthorized ipc client".into(),
                },
            )
            .await;
            break;
        }

        let resp = match req {
            IpcRequest::Auth { .. } => IpcResponse::Ok,
            IpcRequest::GetStatus => {
                let ttl = state.pin_manager.lock().await.remaining_ttl_secs();
                let pin_opt = if ttl > 0 {
                    state.visible_pin.lock().await.clone()
                } else {
                    None
                };
                IpcResponse::Status(HostStatusSnapshot {
                    device_id: state.identity.device_id,
                    formatted_id: state.identity.formatted_device_id(),
                    fingerprint_hex: state.identity.fingerprint_hex(),
                    one_time_pin: pin_opt,
                    pin_ttl_secs: ttl,
                    low_spec_mode: state.low_spec_override.load(Ordering::SeqCst),
                    active_sessions: state.active_sessions.load(Ordering::SeqCst),
                    quic_port: state.quic_port.load(Ordering::SeqCst),
                    direct_ws: state
                        .config
                        .direct_ws_bind
                        .as_ref()
                        .map(|a| format!("ws://{a}"))
                        .unwrap_or_default(),
                    signaling_connected: state.signaling_connected.load(Ordering::SeqCst),
                    signaling_url: state.signaling_url_tx.borrow().clone(),
                })
            }
            IpcRequest::RegeneratePin => {
                let new_pin = state
                    .pin_manager
                    .lock()
                    .await
                    .generate_pin(Duration::from_secs(300));
                *state.visible_pin.lock().await = Some((*new_pin).clone());
                let ttl = state.pin_manager.lock().await.remaining_ttl_secs();
                IpcResponse::Status(HostStatusSnapshot {
                    device_id: state.identity.device_id,
                    formatted_id: state.identity.formatted_device_id(),
                    fingerprint_hex: state.identity.fingerprint_hex(),
                    one_time_pin: Some((*new_pin).clone()),
                    pin_ttl_secs: ttl,
                    low_spec_mode: state.low_spec_override.load(Ordering::SeqCst),
                    active_sessions: state.active_sessions.load(Ordering::SeqCst),
                    quic_port: state.quic_port.load(Ordering::SeqCst),
                    direct_ws: state
                        .config
                        .direct_ws_bind
                        .as_ref()
                        .map(|a| format!("ws://{a}"))
                        .unwrap_or_default(),
                    signaling_connected: state.signaling_connected.load(Ordering::SeqCst),
                    signaling_url: state.signaling_url_tx.borrow().clone(),
                })
            }
            IpcRequest::SetLowSpec { enabled } => {
                state.low_spec_override.store(enabled, Ordering::SeqCst);
                IpcResponse::Ok
            }
            IpcRequest::SetSignalingUrl { url } => {
                let trimmed = url.trim().to_string();
                if trimmed.starts_with("ws://") || trimmed.starts_with("wss://") {
                    state.signaling_connected.store(false, Ordering::SeqCst);
                    let _ = state.signaling_url_tx.send(trimmed);
                    IpcResponse::Ok
                } else {
                    IpcResponse::Err {
                        message: "signaling url must start with ws:// or wss://".into(),
                    }
                }
            }
            IpcRequest::EmergencyKill => {
                state.emergency_kill.store(true, Ordering::SeqCst);
                let _ = state.audit.record(
                    "EMERGENCY_KILL_GUI",
                    0,
                    None,
                    None,
                    "Emergency kill triggered from AegisDesk GUI / Tray",
                );
                IpcResponse::Ok
            }
            IpcRequest::PollConsentPrompt => IpcResponse::PendingConsent {
                prompt: consent_bridge.peek_pending(),
            },
            IpcRequest::ConsentReply {
                request_id,
                accepted,
                granted_perms,
            } => {
                consent_bridge.submit_reply(
                    request_id,
                    ConsentDecision {
                        accepted,
                        granted_perms: SessionPermissions(granted_perms),
                    },
                );
                IpcResponse::Ok
            }
        };

        if write_resp(&mut write_half, &resp).await.is_err() {
            break;
        }
    }
    consent_bridge.gui_connected.store(false, Ordering::SeqCst);
}

async fn write_resp<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    resp: &IpcResponse,
) -> std::io::Result<()> {
    let mut json = serde_json::to_string(resp).unwrap_or_else(|_| "{}".to_string());
    json.push('\n');
    w.write_all(json.as_bytes()).await?;
    w.flush().await
}
