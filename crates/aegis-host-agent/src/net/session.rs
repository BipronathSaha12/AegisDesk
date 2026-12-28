use aegis_core::audit::AuditLog;
use crate::capture::{create_os_capturer, ScreenCapturer};
use aegis_core::config::HostConfig;
use aegis_core::crypto::auth::{
    current_unix_secs, PeerBackoffLimiter, SessionPermissions, SessionPinManager,
    UnattendedVerifier, PERM_ALL,
};
use aegis_core::crypto::noise::{NoiseHandshake, Role};
use aegis_core::engine::codec::TileEncoder;
use aegis_core::engine::pacing::AdaptivePacer;
use aegis_core::engine::tiler::{DirtyTile, TileDiffer};
use aegis_core::identity::{pubkey_fingerprint_hex, short_auth_code, DeviceIdentity};
use crate::input::{create_os_input_driver, InputBoundaryHandle};
use aegis_core::protocol::frame::{
    InnerMessage, OuterEnvelope, OuterType, CODEC_CAP_LZ4, CODEC_CAP_RAW, MAX_OUTER_PAYLOAD,
};
use aegis_core::protocol::replay::ReplayWindow;
use crate::safety::consent::{
    prompt_async_with_timeout, ConsentDecision, ConsentPrompter, ConsentRequest,
};
use crate::safety::indicator::SessionSafetyIndicator;
use aegis_core::transfer::FileTransferManager;
use bytes::BytesMut;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch, Mutex};
use tracing::{info, warn};

pub struct HostRuntimeState {
    pub identity: DeviceIdentity,
    pub config: HostConfig,
    pub pin_manager: Mutex<SessionPinManager>,
    pub visible_pin: Mutex<Option<String>>,
    pub unattended: Mutex<UnattendedVerifier>,
    pub backoff: Mutex<PeerBackoffLimiter>,
    pub audit: Arc<AuditLog>,
    pub prefer_synthetic_capture: bool,
    pub headless: bool,
    pub low_spec_override: AtomicBool,
    pub active_sessions: AtomicU32,
    pub quic_port: AtomicU16,
    pub signaling_connected: AtomicBool,
    pub signaling_url_tx: watch::Sender<String>,
    pub emergency_kill: AtomicBool,
}

impl HostRuntimeState {
    pub fn new(
        identity: DeviceIdentity,
        config: HostConfig,
        pin_manager: SessionPinManager,
        visible_pin: Option<String>,
        unattended: UnattendedVerifier,
        audit: Arc<AuditLog>,
        prefer_synthetic_capture: bool,
        headless: bool,
    ) -> Self {
        let low_spec = config.low_spec_mode;
        let (signaling_url_tx, _rx) = watch::channel(config.signaling_url.clone());
        Self {
            identity,
            config,
            pin_manager: Mutex::new(pin_manager),
            visible_pin: Mutex::new(visible_pin),
            unattended: Mutex::new(unattended),
            backoff: Mutex::new(Default::default()),
            audit,
            prefer_synthetic_capture,
            headless,
            low_spec_override: AtomicBool::new(low_spec),
            active_sessions: AtomicU32::new(0),
            quic_port: AtomicU16::new(0),
            signaling_connected: AtomicBool::new(false),
            signaling_url_tx,
            emergency_kill: AtomicBool::new(false),
        }
    }
}

/// Runs a complete end-to-end encrypted Noise_XX host session over any binary packet transport.
pub async fn run_host_session(
    state: Arc<HostRuntimeState>,
    prompter: Arc<dyn ConsentPrompter>,
    session_id: u32,
    mut inbound_rx: mpsc::Receiver<Vec<u8>>,
    outbound_tx: mpsc::Sender<Vec<u8>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut seq_out: u64 = 1;
    let mut replay = ReplayWindow::new();
    let mut encode_scratch = Vec::with_capacity(MAX_OUTER_PAYLOAD);
    let mut inner_scratch = BytesMut::with_capacity(MAX_OUTER_PAYLOAD);
    let mut plain_scratch = Vec::with_capacity(MAX_OUTER_PAYLOAD);
    let mut cipher_scratch = Vec::with_capacity(MAX_OUTER_PAYLOAD);
    let start_instant = Instant::now();

    let send_outer = |outer_type: OuterType,
                      payload: Vec<u8>,
                      seq: &mut u64,
                      scratch: &mut Vec<u8>,
                      tx: &mpsc::Sender<Vec<u8>>|
     -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let env = OuterEnvelope {
            outer_type,
            session_id,
            seq: *seq,
            flags: 0,
            payload,
        };
        *seq += 1;
        env.encode(scratch)?;
        tx.try_send(scratch.clone())
            .map_err(|_| "outbound transport channel full or closed")?;
        Ok(())
    };

    // 1. Noise_XX Handshake (Responder: <- e, -> e ee s es, <- s se)
    let mut hs = NoiseHandshake::new(Role::Responder)?;

    // Receive msg 1 (-> e)
    let pkt1 = inbound_rx.recv().await.ok_or("peer disconnected during handshake msg1")?;
    let env1 = OuterEnvelope::decode(&pkt1)?;
    if env1.outer_type != OuterType::NoiseHandshake
        || env1.session_id != session_id
        || !replay.check_and_accept(env1.seq)
    {
        return Err("invalid handshake packet 1".into());
    }
    hs.read_message(&env1.payload)?;

    // Send msg 2 (<- e, ee, s, es)
    let msg2 = hs.write_message(&[])?;
    send_outer(OuterType::NoiseHandshake, msg2, &mut seq_out, &mut encode_scratch, &outbound_tx)?;

    // Receive msg 3 (-> s, se)
    let pkt3 = inbound_rx.recv().await.ok_or("peer disconnected during handshake msg3")?;
    let env3 = OuterEnvelope::decode(&pkt3)?;
    if env3.outer_type != OuterType::NoiseHandshake
        || env3.session_id != session_id
        || !replay.check_and_accept(env3.seq)
    {
        return Err("invalid handshake packet 3".into());
    }
    hs.read_message(&env3.payload)?;

    let mut noise = hs.into_transport()?;

    // 2. Mutual Ed25519 Identity Binding Exchange inside E2EE channel
    let id_msg = noise.build_identity_msg(&state.identity, &state.config.display_name);
    noise.encrypt_inner(&id_msg, 0, &mut inner_scratch, &mut cipher_scratch)?;
    send_outer(
        OuterType::NoiseTransport,
        cipher_scratch.clone(),
        &mut seq_out,
        &mut encode_scratch,
        &outbound_tx,
    )?;

    let peer_id_pkt = inbound_rx.recv().await.ok_or("peer disconnected before identity")?;
    let env_pid = OuterEnvelope::decode(&peer_id_pkt)?;
    if env_pid.outer_type != OuterType::NoiseTransport
        || env_pid.session_id != session_id
        || !replay.check_and_accept(env_pid.seq)
    {
        return Err("invalid identity outer envelope".into());
    }
    noise.decrypt(&env_pid.payload, &mut plain_scratch)?;
    let (_, peer_id_msg) = InnerMessage::decode(&plain_scratch)?;
    let (peer_ed_pk, peer_dev_id, peer_name) = match peer_id_msg {
        InnerMessage::HandshakeIdentity {
            ed25519_pk,
            device_id,
            sig,
            display_name,
        } => {
            noise.verify_peer_identity(&ed25519_pk, device_id, &sig)?;
            (ed25519_pk, device_id, display_name)
        }
        _ => return Err("expected HandshakeIdentity".into()),
    };

    let peer_fp = pubkey_fingerprint_hex(&peer_ed_pk);
    let sas = short_auth_code(&Sha256::digest(state.identity.public_key_bytes()).into(), &Sha256::digest(peer_ed_pk).into());
    info!("Noise_XX E2EE established with '{}' ({:09}) SAS={}", peer_name, peer_dev_id, sas);

    // 3. Authentication (Single-Use Argon2id PIN OR Unattended Password+TOTP) + Explicit Consent
    let auth_pkt = inbound_rx.recv().await.ok_or("peer disconnected before auth")?;
    let env_auth = OuterEnvelope::decode(&auth_pkt)?;
    if env_auth.outer_type != OuterType::NoiseTransport
        || env_auth.session_id != session_id
        || !replay.check_and_accept(env_auth.seq)
    {
        return Err("invalid auth outer envelope".into());
    }
    noise.decrypt(&env_auth.payload, &mut plain_scratch)?;
    let (_, auth_msg) = InnerMessage::decode(&plain_scratch)?;
    let (auth_mode, requested_perms_bits, secret, totp_code) = match auth_msg {
        InnerMessage::AuthChallengeResp {
            auth_mode,
            requested_perms,
            secret,
            totp_code,
        } => (auth_mode, requested_perms, secret, totp_code),
        _ => return Err("expected AuthChallengeResp".into()),
    };

    {
        let backoff = state.backoff.lock().await;
        if let Err(wait) = backoff.check_allowed(&peer_fp) {
            let res = InnerMessage::AuthResult {
                status: 0x03,
                granted_perms: 0,
                retry_after_ms: wait.as_millis() as u32,
                monitor_count: 0,
                active_monitor: 0,
                width: 0,
                height: 0,
                supported_codecs: 0,
            };
            noise.encrypt_inner(&res, 0, &mut inner_scratch, &mut cipher_scratch)?;
            let _ = send_outer(OuterType::NoiseTransport, cipher_scratch.clone(), &mut seq_out, &mut encode_scratch, &outbound_tx);
            return Err("peer rate-limited".into());
        }
    }

    let auth_ok = match auth_mode {
        // 0x00: Interactive Consent Mode (AnyDesk/TeamViewer-style: host user decides Accept/Reject)
        0x00 => {
            if !state.config.allow_interactive_consent {
                let res = InnerMessage::AuthResult {
                    status: 0x04,
                    granted_perms: 0,
                    retry_after_ms: 0,
                    monitor_count: 0,
                    active_monitor: 0,
                    width: 0,
                    height: 0,
                    supported_codecs: 0,
                };
                noise.encrypt_inner(&res, 0, &mut inner_scratch, &mut cipher_scratch)?;
                let _ = send_outer(
                    OuterType::NoiseTransport,
                    cipher_scratch.clone(),
                    &mut seq_out,
                    &mut encode_scratch,
                    &outbound_tx,
                );
                return Err("interactive consent disabled; PIN or password required".into());
            }
            true
        }
        0x01 => {
            let mut pin_mgr = state.pin_manager.lock().await;
            pin_mgr.verify_and_consume(&secret)
        }
        0x02 => {
            let mut unatt = state.unattended.lock().await;
            if !unatt.enabled {
                let res = InnerMessage::AuthResult {
                    status: 0x04,
                    granted_perms: 0,
                    retry_after_ms: 0,
                    monitor_count: 0,
                    active_monitor: 0,
                    width: 0,
                    height: 0,
                    supported_codecs: 0,
                };
                noise.encrypt_inner(&res, 0, &mut inner_scratch, &mut cipher_scratch)?;
                let _ = send_outer(
                    OuterType::NoiseTransport,
                    cipher_scratch.clone(),
                    &mut seq_out,
                    &mut encode_scratch,
                    &outbound_tx,
                );
                return Err("unattended access disabled".into());
            }
            let totp_str = String::from_utf8_lossy(&totp_code);
            unatt.verify(&secret, &totp_str, current_unix_secs())
        }
        _ => false,
    };

    if !auth_ok {
        let wait = state.backoff.lock().await.record_failure(&peer_fp);
        let _ = state.audit.record(
            "AUTH_FAILED",
            session_id,
            Some(peer_dev_id),
            Some(peer_fp.clone()),
            format!("mode={} backoff_ms={}", auth_mode, wait.as_millis()),
        );
        let res = InnerMessage::AuthResult {
            status: 0x01,
            granted_perms: 0,
            retry_after_ms: wait.as_millis() as u32,
            monitor_count: 0,
            active_monitor: 0,
            width: 0,
            height: 0,
            supported_codecs: 0,
        };
        noise.encrypt_inner(&res, 0, &mut inner_scratch, &mut cipher_scratch)?;
        let _ = send_outer(
            OuterType::NoiseTransport,
            cipher_scratch.clone(),
            &mut seq_out,
            &mut encode_scratch,
            &outbound_tx,
        );
        return Err("authentication failed".into());
    }
    state.backoff.lock().await.reset(&peer_fp);

    let req_perms = SessionPermissions(requested_perms_bits & PERM_ALL);
    let decision = if auth_mode == 0x02 {
        // Unattended Password + TOTP bypasses interactive host click-through
        ConsentDecision {
            accepted: true,
            granted_perms: req_perms,
        }
    } else {
        prompt_async_with_timeout(
            prompter,
            ConsentRequest {
                requester_name: peer_name.clone(),
                remote_device_id: peer_dev_id,
                remote_fingerprint_hex: peer_fp.clone(),
                short_auth_code: sas,
                requested_perms: req_perms,
            },
            Duration::from_secs(45),
        )
        .await
    };

    if !decision.accepted {
        let _ = state.audit.record(
            "SESSION_REJECTED_BY_HOST",
            session_id,
            Some(peer_dev_id),
            Some(peer_fp),
            "Host user declined consent dialog",
        );
        let res = InnerMessage::AuthResult {
            status: 0x02,
            granted_perms: 0,
            retry_after_ms: 0,
            monitor_count: 0,
            active_monitor: 0,
            width: 0,
            height: 0,
            supported_codecs: 0,
        };
        noise.encrypt_inner(&res, 0, &mut inner_scratch, &mut cipher_scratch)?;
        let _ = send_outer(OuterType::NoiseTransport, cipher_scratch.clone(), &mut seq_out, &mut encode_scratch, &outbound_tx);
        return Err("rejected by host user".into());
    }

    let granted_perms = decision.granted_perms;
    state.active_sessions.fetch_add(1, Ordering::SeqCst);
    state.emergency_kill.store(false, Ordering::SeqCst);
    struct SessionCounterGuard(Arc<HostRuntimeState>);
    impl Drop for SessionCounterGuard {
        fn drop(&mut self) {
            self.0.active_sessions.fetch_sub(1, Ordering::SeqCst);
        }
    }
    let _session_count_guard = SessionCounterGuard(state.clone());

    let _ = state.audit.record(
        "SESSION_STARTED",
        session_id,
        Some(peer_dev_id),
        Some(peer_fp.clone()),
        format!("perms=[{}]", granted_perms.describe()),
    );

    // 4. Initialize Capture, Tile Engine, Safety Indicator, and Privilege-Separated Input Worker
    let mut capturer: Box<dyn ScreenCapturer> = create_os_capturer(state.prefer_synthetic_capture);
    let (init_w, init_h) = capturer.dimensions();
    let _safety_indicator = SessionSafetyIndicator::activate(
        session_id,
        state.config.low_spec_mode,
        state.headless,
    );

    let input_boundary = InputBoundaryHandle::spawn(
        granted_perms,
        session_id,
        state.audit.clone(),
        create_os_input_driver(state.headless),
    );
    let mut file_mgr = FileTransferManager::new(
        state.config.data_dir.join("inbox"),
        state.config.max_file_transfer_bytes,
    );

    let host_codecs = TileEncoder::host_supported_codecs();
    let auth_ok_msg = InnerMessage::AuthResult {
        status: 0x00,
        granted_perms: granted_perms.0,
        retry_after_ms: 0,
        monitor_count: capturer.monitor_count(),
        active_monitor: capturer.active_monitor(),
        width: init_w,
        height: init_h,
        supported_codecs: host_codecs,
    };
    noise.encrypt_inner(&auth_ok_msg, 0, &mut inner_scratch, &mut cipher_scratch)?;
    send_outer(
        OuterType::NoiseTransport,
        cipher_scratch.clone(),
        &mut seq_out,
        &mut encode_scratch,
        &outbound_tx,
    )?;

    let mut differ = TileDiffer::new(init_w, init_h);
    // Start conservatively with universal Raw|LZ4 until ViewerCaps negotiates Zstd/YUV420/RGB565.
    let mut encoder = TileEncoder::new(CODEC_CAP_RAW | CODEC_CAP_LZ4, state.config.low_spec_mode);
    let mut pacer = AdaptivePacer::new(state.config.low_spec_mode);
    let mut frame_rgba = Vec::with_capacity((init_w as usize) * (init_h as usize) * 4);
    let mut dirty_tiles: Vec<DirtyTile> = Vec::with_capacity(256);
    let mut frame_id: u32 = 1;

    // Host OS clipboard watcher + writer (only active if granted_perms.can_clipboard() & !headless)
    let (clip_out_tx, mut clip_out_rx) = mpsc::channel::<String>(16);
    let (clip_in_tx, mut clip_in_rx) = mpsc::channel::<String>(16);
    let last_written_clip: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    if granted_perms.can_clipboard() && !state.headless {
        let last_written_clone = last_written_clip.clone();
        std::thread::spawn(move || {
            let Ok(mut cb) = arboard::Clipboard::new() else { return; };
            let mut last_seen = cb.get_text().unwrap_or_default();
            loop {
                while let Ok(incoming_txt) = clip_in_rx.try_recv() {
                    if let Ok(mut guard) = last_written_clone.try_lock() {
                        *guard = Some(incoming_txt.clone());
                    }
                    last_seen = incoming_txt.clone();
                    let _ = cb.set_text(incoming_txt);
                }
                if let Ok(cur) = cb.get_text() {
                    if cur != last_seen && !cur.is_empty() && cur.len() <= 32_768 {
                        last_seen = cur.clone();
                        if clip_out_tx.try_send(cur).is_err() {
                            break;
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(400));
            }
        });
    }

    loop {
        if input_boundary.kill_requested.load(Ordering::SeqCst)
            || state.emergency_kill.load(Ordering::SeqCst)
        {
            break;
        }
        let runtime_low_spec = state.low_spec_override.load(Ordering::SeqCst);
        encoder.set_low_spec_mode(runtime_low_spec);
        pacer.set_low_spec(runtime_low_spec);

        // Drain any inbound encrypted control/input/clipboard/file messages first
        while let Ok(pkt) = inbound_rx.try_recv() {
            let Ok(env) = OuterEnvelope::decode(&pkt) else { continue; };
            if env.outer_type == OuterType::RelayKeepalive {
                continue;
            }
            if env.outer_type != OuterType::NoiseTransport
                || env.session_id != session_id
                || !replay.check_and_accept(env.seq)
            {
                continue;
            }
            if noise.decrypt(&env.payload, &mut plain_scratch).is_err() {
                warn!("AEAD decryption failed on inbound packet; dropping");
                continue;
            }
            let Ok((_, msg)) = InnerMessage::decode(&plain_scratch) else {
                continue;
            };
            match msg {
                InnerMessage::ViewerCaps {
                    supported_codecs,
                    low_spec_mode,
                    preferred_max_fps,
                } => {
                    encoder.set_peer_caps(supported_codecs & host_codecs);
                    encoder.set_low_spec_mode(low_spec_mode || state.config.low_spec_mode);
                    pacer.set_low_spec(low_spec_mode || state.config.low_spec_mode);
                    pacer.set_preferred_max_fps(preferred_max_fps);
                    differ.request_keyframe();
                }
                InnerMessage::Input(ev) => {
                    let (sw, sh) = capturer.dimensions();
                    input_boundary.submit(granted_perms, ev, sw, sh);
                }
                InnerMessage::ClipboardSync { mime_type: _, text } => {
                    if granted_perms.can_clipboard() {
                        info!("Clipboard sync applied to host ({} bytes)", text.len());
                        let _ = clip_in_tx.try_send(text);
                    } else {
                        let _ = state.audit.record("BLOCKED_CLIPBOARD", session_id, Some(peer_dev_id), None, "PERM_CLIPBOARD denied");
                    }
                }
                InnerMessage::FileChunk {
                    transfer_id,
                    chunk_kind,
                    chunk_index,
                    total_size,
                    sha256,
                    data,
                } => {
                    if let Ok(outcome) = file_mgr.handle_chunk_with_ack(
                        granted_perms,
                        session_id,
                        &state.audit,
                        transfer_id,
                        chunk_kind,
                        chunk_index,
                        total_size,
                        sha256,
                        &data,
                    ) {
                        if let Some(ack) = outcome.ack_msg {
                            let ts = start_instant.elapsed().as_millis() as u32;
                            if noise.encrypt_inner(&ack, ts, &mut inner_scratch, &mut cipher_scratch).is_ok() {
                                let _ = send_outer(OuterType::NoiseTransport, cipher_scratch.clone(), &mut seq_out, &mut encode_scratch, &outbound_tx);
                            }
                        }
                    }
                }
                InnerMessage::Control(op) => match op {
                    aegis_core::protocol::frame::ControlOp::SwitchMonitor(idx) => {
                        if capturer.select_monitor(idx).is_ok() {
                            let (nw, nh) = capturer.dimensions();
                            differ.resize(nw, nh);
                            differ.request_keyframe();
                        }
                    }
                    aegis_core::protocol::frame::ControlOp::SetLowSpec(on) => {
                        encoder.set_low_spec_mode(on);
                        pacer.set_low_spec(on);
                        differ.request_keyframe();
                    }
                    aegis_core::protocol::frame::ControlOp::RequestKeyframe => {
                        differ.request_keyframe();
                    }
                    aegis_core::protocol::frame::ControlOp::Disconnect => {
                        let _ = state.audit.record("SESSION_ENDED", session_id, Some(peer_dev_id), Some(peer_fp), "Peer disconnected cleanly");
                        return Ok(());
                    }
                },
                InnerMessage::Heartbeat { echo_timestamp_us, is_pong } if !is_pong => {
                    let pong = InnerMessage::Heartbeat {
                        echo_timestamp_us,
                        is_pong: true,
                    };
                    let ts = start_instant.elapsed().as_millis() as u32;
                    if noise.encrypt_inner(&pong, ts, &mut inner_scratch, &mut cipher_scratch).is_ok() {
                        let _ = send_outer(OuterType::NoiseTransport, cipher_scratch.clone(), &mut seq_out, &mut encode_scratch, &outbound_tx);
                    }
                }
                _ => {}
            }
        }

        // Forward local host clipboard changes to viewer if PERM_CLIPBOARD is granted
        while let Ok(host_clip) = clip_out_rx.try_recv() {
            if granted_perms.can_clipboard() {
                let msg = InnerMessage::ClipboardSync {
                    mime_type: 0x01,
                    text: host_clip,
                };
                let ts = start_instant.elapsed().as_millis() as u32;
                if noise.encrypt_inner(&msg, ts, &mut inner_scratch, &mut cipher_scratch).is_ok() {
                    let _ = send_outer(OuterType::NoiseTransport, cipher_scratch.clone(), &mut seq_out, &mut encode_scratch, &outbound_tx);
                }
            }
        }

        // Capture & dirty-tile diff
        let mut dirty_count = 0usize;
        if granted_perms.can_view() {
            if let Ok(status) = capturer.capture_rgba(&mut frame_rgba) {
                if status.changed {
                    differ.resize(status.width, status.height);
                    differ.diff_frame(&frame_rgba, &mut dirty_tiles);
                    dirty_count = dirty_tiles.len();

                    if dirty_count > 0 {
                        let mut batch = Vec::with_capacity(16);
                        let mut batch_bytes = 24usize;
                        let total = dirty_tiles.len();

                        for (idx, tile) in dirty_tiles.iter().enumerate() {
                            let enc = encoder.encode_tile(&frame_rgba, status.width, tile);
                            let tile_wire_len = 10 + enc.data.len();
                            if !batch.is_empty() && batch_bytes + tile_wire_len > 48_000 {
                                let delta = InnerMessage::TileDelta {
                                    end_of_frame: false,
                                    frame_id,
                                    screen_width: status.width,
                                    screen_height: status.height,
                                    tiles: std::mem::take(&mut batch),
                                };
                                let ts = start_instant.elapsed().as_millis() as u32;
                                noise.encrypt_inner(&delta, ts, &mut inner_scratch, &mut cipher_scratch)?;
                                send_outer(OuterType::NoiseTransport, cipher_scratch.clone(), &mut seq_out, &mut encode_scratch, &outbound_tx)?;
                                batch_bytes = 24;
                            }
                            batch_bytes += tile_wire_len;
                            batch.push(enc);

                            if idx + 1 == total && !batch.is_empty() {
                                let delta = InnerMessage::TileDelta {
                                    end_of_frame: true,
                                    frame_id,
                                    screen_width: status.width,
                                    screen_height: status.height,
                                    tiles: std::mem::take(&mut batch),
                                };
                                let ts = start_instant.elapsed().as_millis() as u32;
                                noise.encrypt_inner(&delta, ts, &mut inner_scratch, &mut cipher_scratch)?;
                                send_outer(OuterType::NoiseTransport, cipher_scratch.clone(), &mut seq_out, &mut encode_scratch, &outbound_tx)?;
                            }
                        }
                        frame_id = frame_id.wrapping_add(1);
                    }
                }
            }
        }

        let sleep_dur = pacer.next_interval(dirty_count);
        tokio::select! {
            _ = tokio::time::sleep(sleep_dur) => {}
            maybe_pkt = inbound_rx.recv() => {
                match maybe_pkt {
                    Some(pkt) => {
                        // Process immediate packet (e.g. responsive input event) on next loop pass
                        if let Ok(env) = OuterEnvelope::decode(&pkt) {
                            if env.outer_type == OuterType::NoiseTransport
                                && env.session_id == session_id
                                && replay.check_and_accept(env.seq)
                            {
                                if noise.decrypt(&env.payload, &mut plain_scratch).is_ok() {
                                    if let Ok((_, InnerMessage::Input(ev))) = InnerMessage::decode(&plain_scratch) {
                                        let (sw, sh) = capturer.dimensions();
                                        input_boundary.submit(granted_perms, ev, sw, sh);
                                    } else if let Ok((_, InnerMessage::Control(aegis_core::protocol::frame::ControlOp::Disconnect))) = InnerMessage::decode(&plain_scratch) {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    None => break,
                }
            }
        }
    }

    let _ = state.audit.record(
        "SESSION_ENDED",
        session_id,
        Some(peer_dev_id),
        Some(peer_fp),
        "Session closed",
    );
    Ok(())
}
