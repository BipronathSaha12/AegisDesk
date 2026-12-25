use aegis_core::audit::AuditLog;
use aegis_core::config::HostConfig;
use aegis_core::crypto::auth::{SessionPermissions, SessionPinManager, UnattendedVerifier, PERM_VIEW};
use aegis_core::crypto::noise::{NoiseHandshake, Role};
use aegis_core::identity::DeviceIdentity;
use aegis_core::protocol::frame::{ControlOp, InnerMessage, InputEvent, OuterEnvelope, OuterType};
use aegis_host_agent::input::{InputBoundaryHandle, NoopInputDriver};
use aegis_host_agent::net::session::{run_host_session, HostRuntimeState};
use aegis_host_agent::safety::consent::{
    prompt_async_with_timeout, ConsentDecision, ConsentPrompter, ConsentRequest,
    PolicyConsentPrompter,
};
use bytes::BytesMut;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

#[tokio::test]
async fn test_host_enforces_view_only_permissions() {
    let dir = std::env::temp_dir().join(format!("aegis_host_perm_{}", rand::random::<u32>()));
    let audit_path = dir.join("audit.jsonl");
    let audit = Arc::new(AuditLog::open(&audit_path).unwrap());

    let view_only = SessionPermissions::view_only();
    let boundary =
        InputBoundaryHandle::spawn(view_only, 99, audit.clone(), Box::new(NoopInputDriver));
    assert!(!boundary.submit(
        view_only,
        InputEvent::MouseButton {
            button: 1,
            pressed: true
        },
        1280,
        720
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_nonblocking_consent_auto_rejects_on_timeout() {
    struct HangingPrompter;
    impl ConsentPrompter for HangingPrompter {
        fn prompt(&self, _req: &ConsentRequest) -> ConsentDecision {
            std::thread::sleep(Duration::from_millis(500));
            ConsentDecision {
                accepted: true,
                granted_perms: SessionPermissions::full_control(),
            }
        }
    }

    let decision = prompt_async_with_timeout(
        Arc::new(HangingPrompter),
        ConsentRequest {
            requester_name: "Test".into(),
            remote_device_id: 100000001,
            remote_fingerprint_hex: "aa".repeat(32),
            short_auth_code: "1234-5678".into(),
            requested_perms: SessionPermissions::full_control(),
        },
        Duration::from_millis(40),
    )
    .await;
    assert!(!decision.accepted);
}

#[tokio::test]
async fn test_end_to_end_encrypted_tile_streaming_session() {
    let dir = std::env::temp_dir().join(format!("aegis_host_e2e_{}", rand::random::<u32>()));
    let mut cfg = HostConfig::default();
    cfg.data_dir = dir.clone();

    let host_id = DeviceIdentity::generate_ephemeral();
    let viewer_id = DeviceIdentity::generate_ephemeral();
    let audit = Arc::new(AuditLog::open(&dir.join("audit.jsonl")).unwrap());

    let mut pin_mgr = SessionPinManager::new();
    let pin = pin_mgr.generate_pin(Duration::from_secs(60));

    let state = Arc::new(HostRuntimeState::new(
        host_id,
        cfg,
        pin_mgr,
        Some((*pin).clone()),
        UnattendedVerifier::disabled(),
        audit,
        true,
        true,
    ));
    let prompter = Arc::new(PolicyConsentPrompter {
        accept: true,
        max_perms: SessionPermissions(PERM_VIEW),
    });

    let (to_host_tx, to_host_rx) = mpsc::channel::<Vec<u8>>(64);
    let (to_viewer_tx, mut to_viewer_rx) = mpsc::channel::<Vec<u8>>(64);

    let host_task = tokio::spawn(run_host_session(
        state,
        prompter,
        55,
        to_host_rx,
        to_viewer_tx,
    ));

    let mut hs = NoiseHandshake::new(Role::Initiator).unwrap();
    let mut seq = 1u64;
    let mut enc_buf = Vec::new();
    let mut scratch = BytesMut::new();
    let mut cipher = Vec::new();

    let send_pkt = |outer_type: OuterType,
                    payload: Vec<u8>,
                    seq: &mut u64,
                    buf: &mut Vec<u8>|
     -> Vec<u8> {
        let env = OuterEnvelope {
            outer_type,
            session_id: 55,
            seq: *seq,
            flags: 0,
            payload,
        };
        *seq += 1;
        env.encode(buf).unwrap();
        buf.clone()
    };

    let m1 = hs.write_message(&[]).unwrap();
    to_host_tx
        .send(send_pkt(OuterType::NoiseHandshake, m1, &mut seq, &mut enc_buf))
        .await
        .unwrap();

    let pkt2 = to_viewer_rx.recv().await.unwrap();
    let env2 = OuterEnvelope::decode(&pkt2).unwrap();
    hs.read_message(&env2.payload).unwrap();

    let m3 = hs.write_message(&[]).unwrap();
    to_host_tx
        .send(send_pkt(OuterType::NoiseHandshake, m3, &mut seq, &mut enc_buf))
        .await
        .unwrap();

    let mut noise = hs.into_transport().unwrap();

    let pkt_hid = to_viewer_rx.recv().await.unwrap();
    let env_hid = OuterEnvelope::decode(&pkt_hid).unwrap();
    let mut plain = Vec::new();
    noise.decrypt(&env_hid.payload, &mut plain).unwrap();
    let (_, msg_hid) = InnerMessage::decode(&plain).unwrap();
    if let InnerMessage::HandshakeIdentity {
        ed25519_pk,
        device_id,
        sig,
        ..
    } = msg_hid
    {
        noise.verify_peer_identity(&ed25519_pk, device_id, &sig).unwrap();
    } else {
        panic!("expected host identity");
    }

    let vid_msg = noise.build_identity_msg(&viewer_id, "RustGuiViewer");
    noise
        .encrypt_inner(&vid_msg, 1, &mut scratch, &mut cipher)
        .unwrap();
    to_host_tx
        .send(send_pkt(
            OuterType::NoiseTransport,
            cipher.clone(),
            &mut seq,
            &mut enc_buf,
        ))
        .await
        .unwrap();

    let auth = InnerMessage::AuthChallengeResp {
        auth_mode: 0x01,
        requested_perms: 0x0F,
        secret: pin.to_string(),
        totp_code: [0u8; 8],
    };
    noise
        .encrypt_inner(&auth, 2, &mut scratch, &mut cipher)
        .unwrap();
    to_host_tx
        .send(send_pkt(
            OuterType::NoiseTransport,
            cipher.clone(),
            &mut seq,
            &mut enc_buf,
        ))
        .await
        .unwrap();

    let pkt_res = to_viewer_rx.recv().await.unwrap();
    let env_res = OuterEnvelope::decode(&pkt_res).unwrap();
    noise.decrypt(&env_res.payload, &mut plain).unwrap();
    let (_, msg_res) = InnerMessage::decode(&plain).unwrap();
    match msg_res {
        InnerMessage::AuthResult {
            status,
            granted_perms,
            ..
        } => {
            assert_eq!(status, 0);
            assert_eq!(granted_perms, PERM_VIEW);
        }
        _ => panic!("expected AuthResult"),
    }

    let pkt_tile = to_viewer_rx.recv().await.unwrap();
    let env_tile = OuterEnvelope::decode(&pkt_tile).unwrap();
    noise.decrypt(&env_tile.payload, &mut plain).unwrap();
    let (_, msg_tile) = InnerMessage::decode(&plain).unwrap();
    match msg_tile {
        InnerMessage::TileDelta {
            screen_width,
            screen_height,
            tiles,
            ..
        } => {
            assert_eq!((screen_width, screen_height), (1280, 720));
            assert!(!tiles.is_empty());
        }
        _ => panic!("expected TileDelta"),
    }

    let disc = InnerMessage::Control(ControlOp::Disconnect);
    noise
        .encrypt_inner(&disc, 3, &mut scratch, &mut cipher)
        .unwrap();
    to_host_tx
        .send(send_pkt(
            OuterType::NoiseTransport,
            cipher,
            &mut seq,
            &mut enc_buf,
        ))
        .await
        .unwrap();

    let _ = host_task.await.unwrap();
    assert!(AuditLog::verify_chain(&dir.join("audit.jsonl")).unwrap());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_interactive_consent_session_without_upfront_pin() {
    let dir = std::env::temp_dir().join(format!("aegis_host_consent_{}", rand::random::<u32>()));
    let mut cfg = HostConfig::default();
    cfg.data_dir = dir.clone();
    cfg.allow_interactive_consent = true;

    let host_id = DeviceIdentity::generate_ephemeral();
    let viewer_id = DeviceIdentity::generate_ephemeral();
    let audit = Arc::new(AuditLog::open(&dir.join("audit.jsonl")).unwrap());

    let state = Arc::new(HostRuntimeState::new(
        host_id,
        cfg,
        SessionPinManager::new(),
        None,
        UnattendedVerifier::disabled(),
        audit,
        true,
        true,
    ));
    let prompter = Arc::new(PolicyConsentPrompter {
        accept: true,
        max_perms: SessionPermissions::full_control(),
    });

    let (to_host_tx, to_host_rx) = mpsc::channel::<Vec<u8>>(64);
    let (to_viewer_tx, mut to_viewer_rx) = mpsc::channel::<Vec<u8>>(64);

    let host_task = tokio::spawn(run_host_session(
        state,
        prompter,
        77,
        to_host_rx,
        to_viewer_tx,
    ));

    let mut hs = NoiseHandshake::new(Role::Initiator).unwrap();
    let mut seq = 1u64;
    let mut enc_buf = Vec::new();
    let mut scratch = BytesMut::new();
    let mut cipher = Vec::new();
    let send_pkt = |outer_type: OuterType,
                    payload: Vec<u8>,
                    seq: &mut u64,
                    buf: &mut Vec<u8>|
     -> Vec<u8> {
        let env = OuterEnvelope {
            outer_type,
            session_id: 77,
            seq: *seq,
            flags: 0,
            payload,
        };
        *seq += 1;
        env.encode(buf).unwrap();
        buf.clone()
    };

    let m1 = hs.write_message(&[]).unwrap();
    to_host_tx
        .send(send_pkt(OuterType::NoiseHandshake, m1, &mut seq, &mut enc_buf))
        .await
        .unwrap();
    let pkt2 = to_viewer_rx.recv().await.unwrap();
    hs.read_message(&OuterEnvelope::decode(&pkt2).unwrap().payload)
        .unwrap();
    let m3 = hs.write_message(&[]).unwrap();
    to_host_tx
        .send(send_pkt(OuterType::NoiseHandshake, m3, &mut seq, &mut enc_buf))
        .await
        .unwrap();

    let mut noise = hs.into_transport().unwrap();
    let pkt_hid = to_viewer_rx.recv().await.unwrap();
    let mut plain = Vec::new();
    noise
        .decrypt(&OuterEnvelope::decode(&pkt_hid).unwrap().payload, &mut plain)
        .unwrap();

    let vid_msg = noise.build_identity_msg(&viewer_id, "ConsentViewer");
    noise
        .encrypt_inner(&vid_msg, 1, &mut scratch, &mut cipher)
        .unwrap();
    to_host_tx
        .send(send_pkt(
            OuterType::NoiseTransport,
            cipher.clone(),
            &mut seq,
            &mut enc_buf,
        ))
        .await
        .unwrap();

    // Empty secret + auth_mode 0x00 triggers host-side Accept/Reject consent dialog directly
    let auth = InnerMessage::AuthChallengeResp {
        auth_mode: 0x00,
        requested_perms: 0x0F,
        secret: String::new(),
        totp_code: [0u8; 8],
    };
    noise
        .encrypt_inner(&auth, 2, &mut scratch, &mut cipher)
        .unwrap();
    to_host_tx
        .send(send_pkt(
            OuterType::NoiseTransport,
            cipher.clone(),
            &mut seq,
            &mut enc_buf,
        ))
        .await
        .unwrap();

    let pkt_res = to_viewer_rx.recv().await.unwrap();
    noise
        .decrypt(&OuterEnvelope::decode(&pkt_res).unwrap().payload, &mut plain)
        .unwrap();
    let (_, msg_res) = InnerMessage::decode(&plain).unwrap();
    match msg_res {
        InnerMessage::AuthResult {
            status,
            granted_perms,
            ..
        } => {
            assert_eq!(status, 0);
            assert_eq!(granted_perms, 0x0F);
        }
        _ => panic!("expected AuthResult"),
    }

    let disc = InnerMessage::Control(ControlOp::Disconnect);
    noise
        .encrypt_inner(&disc, 3, &mut scratch, &mut cipher)
        .unwrap();
    to_host_tx
        .send(send_pkt(
            OuterType::NoiseTransport,
            cipher,
            &mut seq,
            &mut enc_buf,
        ))
        .await
        .unwrap();
    let _ = host_task.await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_host_rejects_mismatched_session_id_envelope() {
    let dir = std::env::temp_dir().join(format!("aegis_host_sid_{}", rand::random::<u32>()));
    let mut cfg = HostConfig::default();
    cfg.data_dir = dir.clone();

    let state = Arc::new(HostRuntimeState::new(
        DeviceIdentity::generate_ephemeral(),
        cfg,
        SessionPinManager::new(),
        None,
        UnattendedVerifier::disabled(),
        Arc::new(AuditLog::open(&dir.join("audit.jsonl")).unwrap()),
        true,
        true,
    ));
    let prompter = Arc::new(PolicyConsentPrompter {
        accept: true,
        max_perms: SessionPermissions::full_control(),
    });
    let (to_host_tx, to_host_rx) = mpsc::channel::<Vec<u8>>(8);
    let (to_viewer_tx, _to_viewer_rx) = mpsc::channel::<Vec<u8>>(8);

    let mut hs = NoiseHandshake::new(Role::Initiator).unwrap();
    let m1 = hs.write_message(&[]).unwrap();
    let mut env_buf = Vec::new();
    OuterEnvelope {
        outer_type: OuterType::NoiseHandshake,
        session_id: 999, // Wrong session_id (host expects 77)
        seq: 1,
        flags: 0,
        payload: m1,
    }
    .encode(&mut env_buf)
    .unwrap();
    to_host_tx.send(env_buf).await.unwrap();

    let res = run_host_session(state, prompter, 77, to_host_rx, to_viewer_tx).await;
    assert!(res.is_err());
    let _ = std::fs::remove_dir_all(&dir);
}
