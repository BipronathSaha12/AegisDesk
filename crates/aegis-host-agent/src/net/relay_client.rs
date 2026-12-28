use aegis_core::identity::DeviceIdentity;
use crate::net::quic::{probe_stun_reflexive_addr, punch_udp_hole};
use crate::net::session::{run_host_session, HostRuntimeState};
use crate::safety::consent::ConsentPrompter;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Mutex, Semaphore};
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
    #[serde(default)]
    candidate: String,
    #[serde(default)]
    stun_addr: String,
    #[serde(default)]
    udp_relay: String,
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
    let conn_limit = Arc::new(Semaphore::new(8));

    while let Ok((stream, peer_addr)) = listener.accept().await {
        let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
            warn!("Direct WS connection limit reached; rejecting {}", peer_addr);
            continue;
        };
        let state = state.clone();
        let prompter = prompter.clone();
        tokio::spawn(async move {
            let _permit = permit;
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
/// dispatches relayed encrypted sessions, and hot-reloads whenever `url_rx` changes.
pub async fn run_signaling_client(
    mut url_rx: tokio::sync::watch::Receiver<String>,
    state: Arc<HostRuntimeState>,
    prompter: Arc<dyn ConsentPrompter>,
) {
    loop {
        let url = url_rx.borrow_and_update().clone();
        match connect_async(&url).await {
            Ok((ws_stream, _)) => {
                info!("Connected to Go signaling/relay server at {}", url);
                state.signaling_connected.store(true, std::sync::atomic::Ordering::SeqCst);
                let (mut ws_tx, mut ws_rx) = ws_stream.split();
                let ts = chrono_unix();
                let reg = build_register_msg(&state.identity, &state.config.display_name, ts);
                if ws_tx.send(Message::Text(reg)).await.is_err() {
                    continue;
                }

                let (relay_out_tx, mut relay_out_rx) = mpsc::channel::<Vec<u8>>(256);
                let (signal_out_tx, mut signal_out_rx) = mpsc::channel::<String>(32);
                let active_sessions: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>> =
                    Arc::new(Mutex::new(HashMap::new()));
                let mut reflexive_candidate: Option<String> = None;

                let writer = tokio::spawn(async move {
                    let mut ping_tick = tokio::time::interval(Duration::from_secs(30));
                    ping_tick.tick().await;
                    loop {
                        tokio::select! {
                            Some(frame) = relay_out_rx.recv() => {
                                if ws_tx.send(Message::Binary(frame)).await.is_err() {
                                    break;
                                }
                            }
                            Some(txt) = signal_out_rx.recv() => {
                                if ws_tx.send(Message::Text(txt)).await.is_err() {
                                    break;
                                }
                            }
                            _ = ping_tick.tick() => {
                                if ws_tx.send(Message::Ping(Vec::new())).await.is_err() {
                                    break;
                                }
                            }
                            else => break,
                        }
                    }
                });

                loop {
                    let msg = tokio::select! {
                        changed = url_rx.changed() => {
                            if changed.is_ok() {
                                info!("Signaling URL changed; reconnecting immediately");
                            }
                            break;
                        }
                        item = ws_rx.next() => match item {
                            Some(Ok(m)) => m,
                            _ => break,
                        }
                    };
                    match msg {
                        Message::Text(txt) => {
                            if let Ok(sig) = serde_json::from_str::<SignalMsg>(&txt) {
                                if sig.kind == "registered" && !sig.stun_addr.is_empty() {
                                    if let Ok(addr) = probe_stun_reflexive_addr(&sig.stun_addr).await {
                                        info!("STUN reflexive candidate discovered: {}", addr);
                                        reflexive_candidate = Some(addr);
                                    }
                                } else if sig.kind == "ice_candidate" && !sig.candidate.is_empty() {
                                    if let Ok(peer_addr) = sig.candidate.parse::<SocketAddr>() {
                                        tokio::spawn(async move {
                                            match punch_udp_hole(peer_addr, Duration::from_secs(2)).await {
                                                Ok(_) => info!("P2P UDP hole punch succeeded to {}", peer_addr),
                                                Err(e) => warn!("{}", e),
                                            }
                                        });
                                    }
                                } else if sig.kind == "incoming_session" {
                                    if let Some(ref cand) = reflexive_candidate {
                                        let ice_reply = serde_json::json!({
                                            "type": "ice_candidate",
                                            "target_id": sig.device_id,
                                            "session_id": sig.session_id,
                                            "candidate": cand,
                                        })
                                        .to_string();
                                        let _ = signal_out_tx.try_send(ice_reply);
                                    }
                                    if let Ok(peer_addr) = sig.candidate.parse::<SocketAddr>() {
                                        tokio::spawn(async move {
                                            let _ = punch_udp_hole(peer_addr, Duration::from_secs(2)).await;
                                        });
                                    }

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
                state.signaling_connected.store(false, std::sync::atomic::Ordering::SeqCst);
                warn!("Signaling server unreachable ({}): retrying in 5s", e);
            }
        }
        state.signaling_connected.store(false, std::sync::atomic::Ordering::SeqCst);
        tokio::select! {
            _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
            _ = url_rx.changed() => {
                info!("Signaling URL updated; retrying immediately");
            }
        }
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
