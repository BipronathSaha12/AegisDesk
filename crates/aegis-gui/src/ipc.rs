use aegis_core::config::default_ipc_endpoint;
use aegis_core::ipc_proto::{
    load_or_create_ipc_token, ConsentPromptEvent, HostStatusSnapshot, IpcRequest, IpcResponse,
};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use tracing::{info, warn};

#[derive(Clone)]
pub struct HostIpcHandle {
    cmd_tx: mpsc::Sender<IpcRequest>,
    pub status: Arc<Mutex<Option<HostStatusSnapshot>>>,
    pub pending_consent: Arc<Mutex<Option<ConsentPromptEvent>>>,
    pub connected: Arc<Mutex<bool>>,
}

impl HostIpcHandle {
    pub fn spawn(rt: &tokio::runtime::Runtime, data_dir: &Path) -> Self {
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<IpcRequest>(32);
        let status = Arc::new(Mutex::new(None));
        let pending_consent = Arc::new(Mutex::new(None));
        let connected = Arc::new(Mutex::new(false));

        let st_clone = status.clone();
        let co_clone = pending_consent.clone();
        let conn_clone = connected.clone();
        let token_path = data_dir.join("ipc.token");

        rt.spawn(async move {
            let mut spawned_host = false;
            loop {
                let endpoint = default_ipc_endpoint();
                let Ok(token_hex) = load_or_create_ipc_token(&token_path) else {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    continue;
                };

                match connect_ipc_endpoint(&endpoint).await {
                    Ok(mut stream) => {
                        *conn_clone.lock().unwrap() = true;
                        let auth = IpcRequest::Auth { token_hex };
                        if send_req(&mut stream, &auth).await.is_err() {
                            *conn_clone.lock().unwrap() = false;
                            tokio::time::sleep(Duration::from_secs(1)).await;
                            continue;
                        }
                        let (r_half, mut w_half) = tokio::io::split(stream);
                        let mut reader = BufReader::new(r_half);
                        let mut line = String::new();
                        let _ = reader.read_line(&mut line).await;

                        let mut poll_tick = tokio::time::interval(Duration::from_millis(500));
                        loop {
                            tokio::select! {
                                _ = poll_tick.tick() => {
                                    if send_req_half(&mut w_half, &IpcRequest::GetStatus).await.is_err() {
                                        break;
                                    }
                                    line.clear();
                                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                                        break;
                                    }
                                    if let Ok(IpcResponse::Status(snap)) = serde_json::from_str(line.trim()) {
                                        *st_clone.lock().unwrap() = Some(snap);
                                    }

                                    if send_req_half(&mut w_half, &IpcRequest::PollConsentPrompt).await.is_err() {
                                        break;
                                    }
                                    line.clear();
                                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                                        break;
                                    }
                                    if let Ok(IpcResponse::PendingConsent { prompt }) = serde_json::from_str(line.trim()) {
                                        *co_clone.lock().unwrap() = prompt;
                                    }
                                }
                                Some(req) = cmd_rx.recv() => {
                                    if send_req_half(&mut w_half, &req).await.is_err() {
                                        break;
                                    }
                                    line.clear();
                                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                                        break;
                                    }
                                    if let Ok(IpcResponse::Status(snap)) = serde_json::from_str(line.trim()) {
                                        *st_clone.lock().unwrap() = Some(snap);
                                    }
                                }
                            }
                        }
                        *conn_clone.lock().unwrap() = false;
                    }
                    Err(_) => {
                        *conn_clone.lock().unwrap() = false;
                        if !spawned_host {
                            spawned_host = true;
                            try_spawn_sibling_host_daemon();
                        }
                        tokio::time::sleep(Duration::from_millis(900)).await;
                    }
                }
            }
        });

        Self {
            cmd_tx,
            status,
            pending_consent,
            connected,
        }
    }

    pub fn send(&self, req: IpcRequest) {
        let _ = self.cmd_tx.try_send(req);
    }
}

fn try_spawn_sibling_host_daemon() {
    let Ok(cur) = std::env::current_exe() else { return; };
    let host_name = if cfg!(windows) {
        "aegisdesk-host.exe"
    } else {
        "aegisdesk-host"
    };
    let candidate = cur.parent().map(|p| p.join(host_name));
    if let Some(path) = candidate.filter(|p| p.exists()) {
        info!("Auto-starting background host daemon at {:?}", path);
        let mut cmd = std::process::Command::new(path);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        if let Err(e) = cmd.spawn() {
            warn!("Failed to auto-start host daemon: {}", e);
        }
    }
}

#[cfg(windows)]
async fn connect_ipc_endpoint(
    endpoint: &str,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    use tokio::net::windows::named_pipe::ClientOptions;
    ClientOptions::new().open(endpoint)
}

#[cfg(unix)]
async fn connect_ipc_endpoint(endpoint: &str) -> std::io::Result<tokio::net::UnixStream> {
    tokio::net::UnixStream::connect(endpoint).await
}

async fn send_req<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    req: &IpcRequest,
) -> std::io::Result<()> {
    send_req_half(w, req).await
}

async fn send_req_half<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    req: &IpcRequest,
) -> std::io::Result<()> {
    let mut s = serde_json::to_string(req).unwrap_or_default();
    s.push('\n');
    w.write_all(s.as_bytes()).await?;
    w.flush().await
}
