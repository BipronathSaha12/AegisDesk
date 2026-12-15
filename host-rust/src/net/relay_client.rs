use crate::identity::DeviceIdentity;
use crate::net::session::{run_host_session, HostRuntimeState};
use crate::safety::consent::ConsentPrompter;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Mutex};
use tokio_tungstenite::{accept_async, connect_async, tungstenite::Message};
use tracing::{error, info, warn};

#[derive(Debug, Serialize, Deserialize)]
struct SignalMsg {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    device_id: u32,
    #[serde(default)]
    target_id: u32,
    #[serde(default)]
    session_id: u32,
    #[serde(default)]
    pubkey_b64: String,
    #[serde(default)]
    sig_b64: String,
    #[serde(default)]
    timestamp: i64,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    relay_token: String,
}

/// Runs the direct local/LAN WebSocket listener (for zero-install browser viewers without a relay hop)
/// while maintaining full Noise_XX E2EE and PIN/Consent protection.
pub async fn serve_direct_ws(
    bind_addr: String,
    state: Arc<HostRuntimeState>,
    prompter: Arc<dyn ConsentPrompter>,
) {
    let Ok(listener) = TcpListener::bind(&bind_addr).await else {
        error!("Failed to bind direct WS listener on {}", bind_addr);
        return;
    };
    info!("Direct E2EE WebSocket viewer bridge listening on ws://{}", bind_addr);

    while let Ok((stream, peer_addr)) = listener.accept().await {
        let state = state.clone();
        let prompter = prompter.clone();
        tokio::spawn(async move {
            let Ok(ws_stream) = accept_async(stream).await else {
                return;
            };
            info!("Direct WS peer connected from {}", peer_addr);
            let (mut ws_tx, mut ws_rx) = ws_stream.split();
            let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(128);
            let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(128);

            // Send server greeting containing our Device ID & Ed25519 key for browser verification
            let hello = serde_json::json!({
                "type": "host_hello",
                "device_id": state.identity.device_id,
                "pubkey_b64": B64.encode(state.identity.public_key_bytes()),
                "display_name": state.config.display_name,
            });
            let _ = ws_tx.send(Message::Text(hello.to_string())).await;

            let session_task = tokio::spawn(run_host_session(
                state,
                prompter,
                1,
                in_rx,
                out_tx,
            ));

            let write_task = tokio::spawn(async move {
                while let Some(pkt) = out_rx.recv().await {
                    if ws_tx.send(Message::Binary(pkt)).await.is_err() {
                        break;
                    }
                }
            });

            while let Some(Ok(msg)) = ws_rx.next().await {
                if let Message::Binary(bin) = msg {
                    if in_tx.send(bin).await.is_err() {
                        break;
                    }
                } else if matches!(msg, Message::Close(_)) {
                    break;
                }
            }
            drop(in_tx);
            let _ = session_task.await;
            write_task.abort();
        });
    }
}

/// Connects to the Go signaling/relay server, registers signed Ed25519 identity,
/// and dispatches relayed encrypted sessions.
pub async fn run_signaling_client(
    url: String,
    state: Arc<HostRuntimeState>,
    prompter: Arc<dyn ConsentPrompter>,
) {
    loop {
        match connect_async(&url).await {
            Ok((ws_stream, _)) => {
                info!("Connected to Go signaling/relay server at {}", url);
                let (mut ws_tx, mut ws_rx) = ws_stream.split();
                let ts = chrono_unix();
                let reg = build_register_msg(&state.identity, &state.config.display_name, ts);
                if ws_tx.send(Message::Text(reg)).await.is_err() {
                    continue;
                }

                let (relay_out_tx, mut relay_out_rx) = mpsc::channel::<Vec<u8>>(256);
                let active_sessions: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>> =
                    Arc::new(Mutex::new(HashMap::new()));

                let writer = tokio::spawn(async move {
                    while let Some(frame) = relay_out_rx.recv().await {
                        if ws_tx.send(Message::Binary(frame)).await.is_err() {
                            break;
                        }
                    }
                });

                while let Some(Ok(msg)) = ws_rx.next().await {
                    match msg {
                        Message::Text(txt) => {
                            if let Ok(sig) = serde_json::from_str::<SignalMsg>(&txt) {
                                if sig.kind == "incoming_session" {
                                    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(128);
                                    let (sess_out_tx, mut sess_out_rx) = mpsc::channel::<Vec<u8>>(128);
                                    active_sessions.lock().await.insert(sig.session_id, in_tx);

                                    let tok_bytes = sig.relay_token.into_bytes();
                                    let target_id = sig.device_id;
                                    let r_tx = relay_out_tx.clone();
                                    tokio::spawn(async move {
                                        while let Some(opaque) = sess_out_rx.recv().await {
                                            let mut wrapped = Vec::with_capacity(2 + tok_bytes.len() + 4 + opaque.len());
                                            wrapped.extend_from_slice(&(tok_bytes.len() as u16).to_be_bytes());
                                            wrapped.extend_from_slice(&tok_bytes);
                                            wrapped.extend_from_slice(&target_id.to_be_bytes());
                                            wrapped.extend_from_slice(&opaque);
                                            if r_tx.send(wrapped).await.is_err() {
                                                break;
                                            }
                                        }
                                    });

                                    let st = state.clone();
                                    let pr = prompter.clone();
                                    let sessions_map = active_sessions.clone();
                                    let sid = sig.session_id;
                                    tokio::spawn(async move {
                                        if let Err(e) = run_host_session(st, pr, sid, in_rx, sess_out_tx).await {
                                            warn!("Relayed session {} ended: {}", sid, e);
                                        }
                                        sessions_map.lock().await.remove(&sid);
                                    });
                                }
                            }
                        }
                        Message::Binary(bin) => {
                            if bin.len() >= 20 {
                                let sid = u32::from_be_bytes([bin[4], bin[5], bin[6], bin[7]]);
                                if let Some(tx) = active_sessions.lock().await.get(&sid) {
                                    let _ = tx.try_send(bin);
                                }
                            }
                        }
                        Message::Close(_) => break,
                        _ => {}
                    }
                }
                writer.abort();
            }
            Err(e) => {
                warn!("Signaling server unreachable ({}): retrying in 5s", e);
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    }
}

fn build_register_msg(id: &DeviceIdentity, display_name: &str, ts: i64) -> String {
    let sig = id.sign_registration(ts);
    serde_json::json!({
        "type": "register",
        "device_id": id.device_id,
        "pubkey_b64": B64.encode(id.public_key_bytes()),
        "sig_b64": B64.encode(sig),
        "timestamp": ts,
        "display_name": display_name,
    })
    .to_string()
}

fn chrono_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
