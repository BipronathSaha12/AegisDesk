use aegisdesk_host::audit::AuditLog;
use aegisdesk_host::capture::SyntheticCapturer;
use aegisdesk_host::config::HostConfig;
use aegisdesk_host::crypto::auth::{
    compute_totp, hash_secret_argon2id, SessionPermissions, SessionPinManager, UnattendedVerifier,
    PERM_VIEW,
};
use aegisdesk_host::crypto::noise::{NoiseHandshake, Role};
use aegisdesk_host::crypto::secrets::{seal_secret_bytes, unseal_secret_bytes};
use aegisdesk_host::engine::codec::{coalesce_motion_tiles, TileEncoder};
use aegisdesk_host::engine::tiler::{DirtyTile, TileDiffer, TileKind};
use aegisdesk_host::identity::DeviceIdentity;
use aegisdesk_host::input::{InputBoundaryHandle, NoopInputDriver};
use aegisdesk_host::net::session::{run_host_session, HostRuntimeState};
use aegisdesk_host::protocol::frame::{
    ControlOp, InnerMessage, InputEvent, OuterEnvelope, OuterType, TileCodec, CODEC_CAP_LZ4,
    CODEC_CAP_RAW, CODEC_CAP_RGB565, CODEC_CAP_YUV420_LZ4, CODEC_CAP_ZSTD,
};
use aegisdesk_host::protocol::replay::ReplayWindow;
use aegisdesk_host::safety::consent::{
    prompt_async_with_timeout, ConsentDecision, ConsentPrompter, ConsentRequest,
    PolicyConsentPrompter,
};
use aegisdesk_host::transfer::{
    FileTransferManager, OutboundFileTransfer, CHUNK_KIND_ACK, CHUNK_KIND_COMPLETE,
    CHUNK_KIND_DATA, CHUNK_KIND_OFFER,
};
use bytes::BytesMut;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Mutex};

#[test]
fn test_noise_xx_handshake_and_identity_binding_prevents_mitm() {
    let host_id = DeviceIdentity::generate_ephemeral();
    let viewer_id = DeviceIdentity::generate_ephemeral();

    let mut initiator = NoiseHandshake::new(Role::Initiator).unwrap();
    let mut responder = NoiseHandshake::new(Role::Responder).unwrap();

    let m1 = initiator.write_message(&[]).unwrap();
    responder.read_message(&m1).unwrap();
    let m2 = responder.write_message(&[]).unwrap();
    initiator.read_message(&m2).unwrap();
    let m3 = initiator.write_message(&[]).unwrap();
    responder.read_message(&m3).unwrap();

    assert!(initiator.is_handshake_finished());
    assert!(responder.is_handshake_finished());

    let mut tx_init = initiator.into_transport().unwrap();
    let mut tx_resp = responder.into_transport().unwrap();
    assert_eq!(tx_init.handshake_hash, tx_resp.handshake_hash);

    // Host sends signed identity binding proof over encrypted channel
    let host_bind = tx_resp.build_identity_msg(&host_id, "Office-i3");
    let mut scratch = BytesMut::new();
    let mut cipher = Vec::new();
    tx_resp
        .encrypt_inner(&host_bind, 10, &mut scratch, &mut cipher)
        .unwrap();

    let mut plain = Vec::new();
    tx_init.decrypt(&cipher, &mut plain).unwrap();
    let (_, decoded) = InnerMessage::decode(&plain).unwrap();
    match decoded {
        InnerMessage::HandshakeIdentity {
            ed25519_pk,
            device_id,
            sig,
            ..
        } => {
            // Valid proof passes
            tx_init
                .verify_peer_identity(&ed25519_pk, device_id, &sig)
                .unwrap();

            // MITM spoofed device ID or wrong Ed25519 key must fail
            assert!(tx_init
                .verify_peer_identity(&ed25519_pk, device_id ^ 1, &sig)
                .is_err());
            assert!(tx_init
                .verify_peer_identity(&viewer_id.public_key_bytes(), viewer_id.device_id, &sig)
                .is_err());
        }
        _ => panic!("expected HandshakeIdentity"),
    }

    // Tampered ciphertext must fail ChaCha20-Poly1305 AEAD tag verification
    cipher[0] ^= 0xFF;
    assert!(tx_init.decrypt(&cipher, &mut plain).is_err());
}

#[test]
fn test_tile_differ_static_vs_motion_and_codecs() {
    let w = 192u16;
    let h = 128u16; // 3x2 grid of 64x64 tiles
    let mut differ = TileDiffer::new(w, h);
    let mut frame = vec![30u8; (w as usize) * (h as usize) * 4];
    let mut dirty: Vec<DirtyTile> = Vec::new();

    // First frame is a full keyframe (6 tiles)
    differ.diff_frame(&frame, &mut dirty);
    assert_eq!(dirty.len(), 6);
    assert!(dirty.iter().all(|t| t.is_keyframe));

    // Identical second frame emits 0 dirty tiles
    differ.diff_frame(&frame, &mut dirty);
    assert_eq!(dirty.len(), 0);

    // Mutate only top-left tile (0,0) smoothly for 3 frames -> StaticUi then Motion
    for step in 1..=3u8 {
        for y in 8..32 {
            for x in 8..32 {
                let idx = (y * (w as usize) + x) * 4;
                frame[idx] = 40 + step * 5;
                frame[idx + 1] = 80 + step * 5;
                frame[idx + 2] = 120;
                frame[idx + 3] = 255;
            }
        }
        differ.diff_frame(&frame, &mut dirty);
        assert_eq!(dirty.len(), 1);
        assert_eq!((dirty[0].x, dirty[0].y), (0, 0));
    }
    assert_eq!(dirty[0].kind, TileKind::Motion);

    // Test Zstd/LZ4/YUV420/RGB565 encoding
    let mut enc_normal = TileEncoder::new(
        CODEC_CAP_RAW | CODEC_CAP_LZ4 | CODEC_CAP_ZSTD | CODEC_CAP_YUV420_LZ4,
        false,
    );
    let motion_encoded = enc_normal.encode_tile(&frame, w, &dirty[0]);
    assert_eq!(motion_encoded.codec, TileCodec::Yuv420Lz4);

    let mut enc_lowspec = TileEncoder::new(CODEC_CAP_LZ4 | CODEC_CAP_RGB565, true);
    let low_spec_encoded = enc_lowspec.encode_tile(&frame, w, &dirty[0]);
    assert_eq!(low_spec_encoded.codec, TileCodec::Lz4Rgb565);
}

#[test]
fn test_replay_window_blocks_duplicates_and_stale() {
    let mut rw = ReplayWindow::new();
    assert!(!rw.check_and_accept(0));
    assert!(rw.check_and_accept(1));
    assert!(!rw.check_and_accept(1)); // duplicate
    assert!(rw.check_and_accept(10));
    assert!(rw.check_and_accept(5)); // out-of-order within window
    assert!(!rw.check_and_accept(5)); // duplicate out-of-order
    assert!(rw.check_and_accept(200));
    assert!(!rw.check_and_accept(10)); // too stale
}

#[test]
fn test_single_use_pin_and_unattended_totp_security() {
    let mut pin_mgr = SessionPinManager::new();
    let pin = pin_mgr.generate_pin(Duration::from_secs(60));
    assert!(!pin_mgr.verify_and_consume("WRONGPIN"));
    assert!(pin_mgr.verify_and_consume(&pin));
    // Single-use: second verification with same PIN fails
    assert!(!pin_mgr.verify_and_consume(&pin));

    // Brute-force lockout after 3 wrong guesses
    let pin2 = pin_mgr.generate_pin(Duration::from_secs(60));
    assert!(!pin_mgr.verify_and_consume("BAD1"));
    assert!(!pin_mgr.verify_and_consume("BAD2"));
    assert!(!pin_mgr.verify_and_consume("BAD3"));
    assert!(!pin_mgr.verify_and_consume(&pin2));

    // Unattended disabled by default
    let mut disabled = UnattendedVerifier::disabled();
    assert!(!disabled.verify("StrongPassword123!", "000000", 1_700_000_000));

    let pw_hash = hash_secret_argon2id("VeryStrong!Pass99").unwrap();
    let secret_b32 = "JBSWY3DPEHPK3PXP";
    let mut unatt = UnattendedVerifier::from_config(true, Some(&pw_hash), Some(secret_b32));
    let raw_secret = b"Hello!\xDE\xAD\xBE\xEF";
    let step = 1_700_000_010u64 / 30;
    let code = compute_totp(raw_secret, step);
    assert!(unatt.verify("VeryStrong!Pass99", &code, 1_700_000_010));
    // Same TOTP step cannot be replayed
    assert!(!unatt.verify("VeryStrong!Pass99", &code, 1_700_000_012));
}

#[tokio::test]
async fn test_host_enforces_view_only_permissions_and_tamper_evident_audit() {
    let dir = std::env::temp_dir().join(format!("aegis_test_{}", rand::random::<u32>()));
    let audit_path = dir.join("audit.jsonl");
    let audit = Arc::new(AuditLog::open(&audit_path).unwrap());

    let view_only = SessionPermissions::view_only();
    let boundary = InputBoundaryHandle::spawn(view_only, 99, audit.clone(), Box::new(NoopInputDriver));
    assert!(!boundary.submit(
        view_only,
        InputEvent::MouseButton {
            button: 1,
            pressed: true
        },
        1280,
        720
    ));

    let mut ft = FileTransferManager::new(dir.join("inbox"), 1024 * 1024);
    let err = ft
        .handle_chunk(
            view_only,
            99,
            &audit,
            1,
            CHUNK_KIND_OFFER,
            0,
            10,
            [0u8; 32],
            b"evil.exe",
        )
        .unwrap_err();
    assert_eq!(err, "permission denied");

    assert!(AuditLog::verify_chain(&audit_path).unwrap());

    // Tamper with log line -> chain verification must fail
    let content = std::fs::read_to_string(&audit_path).unwrap();
    let tampered = content.replacen("evil.exe", "good.txt", 1);
    if content != tampered {
        std::fs::write(&audit_path, tampered).unwrap();
        assert!(!AuditLog::verify_chain(&audit_path).unwrap());
    } else {
        // Modify blocked message field
        let tampered2 = content.replacen("BLOCKED_FILE_TRANSFER", "ALLOWED_FILE_TRANSFER", 1);
        std::fs::write(&audit_path, tampered2).unwrap();
        assert!(!AuditLog::verify_chain(&audit_path).unwrap());
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_end_to_end_encrypted_tile_streaming_session() {
    let dir = std::env::temp_dir().join(format!("aegis_e2e_{}", rand::random::<u32>()));
    let mut cfg = HostConfig::default();
    cfg.data_dir = dir.clone();

    let host_id = DeviceIdentity::generate_ephemeral();
    let viewer_id = DeviceIdentity::generate_ephemeral();
    let audit = Arc::new(AuditLog::open(&dir.join("audit.jsonl")).unwrap());

    let mut pin_mgr = SessionPinManager::new();
    let pin = pin_mgr.generate_pin(Duration::from_secs(60));

    let state = Arc::new(HostRuntimeState {
        identity: host_id,
        config: cfg,
        pin_manager: Mutex::new(pin_mgr),
        unattended: Mutex::new(UnattendedVerifier::disabled()),
        backoff: Mutex::new(Default::default()),
        audit: audit.clone(),
        prefer_synthetic_capture: true,
        headless: true,
    });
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

    // Simulated Viewer executes Noise_XX Initiator + Auth + receives encrypted TileDelta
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

    // Receive Host identity & send Viewer identity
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

    let vid_msg = noise.build_identity_msg(&viewer_id, "TabletViewer");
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

    // Send PIN auth requesting full perms; host policy caps to PERM_VIEW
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
            assert_eq!(granted_perms, PERM_VIEW); // Strictly capped by host
        }
        _ => panic!("expected AuthResult"),
    }

    // Receive at least one encrypted TileDelta frame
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

    // Disconnect cleanly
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
    let _ = SyntheticCapturer::new(64, 64);
    let _ = Sha256::digest(b"done");
    assert!(AuditLog::verify_chain(&dir.join("audit.jsonl")).unwrap());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_dpapi_secret_seal_and_motion_macro_coalesce() {
    let raw = [0x42u8; 32];
    let sealed = seal_secret_bytes(&raw).unwrap();
    let (unsealed, _) = unseal_secret_bytes(&sealed).unwrap();
    assert_eq!(unsealed, raw);

    let tiles = vec![
        DirtyTile {
            x: 64,
            y: 64,
            w: 64,
            h: 64,
            kind: TileKind::Motion,
            is_keyframe: false,
        },
        DirtyTile {
            x: 128,
            y: 64,
            w: 32,
            h: 64,
            kind: TileKind::Motion,
            is_keyframe: false,
        },
    ];
    let rect = coalesce_motion_tiles(&tiles).unwrap();
    assert_eq!((rect.x, rect.y, rect.w, rect.h), (64, 64, 96, 64));
}

#[test]
fn test_bidirectional_file_transfer_with_acks() {
    let dir = std::env::temp_dir().join(format!("aegis_ft_{}", rand::random::<u32>()));
    std::fs::create_dir_all(&dir).unwrap();
    let src_file = dir.join("report.txt");
    std::fs::write(&src_file, b"hello zero-knowledge file transfer").unwrap();

    let audit = AuditLog::open(&dir.join("audit.jsonl")).unwrap();
    let mut outbound = OutboundFileTransfer::open(7, &src_file, 1024 * 1024).unwrap();
    let mut inbound = FileTransferManager::new(dir.join("inbox"), 1024 * 1024);
    let perms = SessionPermissions::full_control();

    // Send OFFER
    if let InnerMessage::FileChunk {
        transfer_id,
        chunk_kind,
        chunk_index,
        total_size,
        sha256,
        data,
    } = outbound.offer_msg()
    {
        let out = inbound
            .handle_chunk_with_ack(
                perms,
                1,
                &audit,
                transfer_id,
                chunk_kind,
                chunk_index,
                total_size,
                sha256,
                &data,
            )
            .unwrap();
        assert!(out.ack_msg.is_some());
    }

    // Stream chunks + COMPLETE
    while let Some(InnerMessage::FileChunk {
        transfer_id,
        chunk_kind,
        chunk_index,
        total_size,
        sha256,
        data,
    }) = outbound.next_chunk_msg().unwrap()
    {
        let outcome = inbound
            .handle_chunk_with_ack(
                perms,
                1,
                &audit,
                transfer_id,
                chunk_kind,
                chunk_index,
                total_size,
                sha256,
                &data,
            )
            .unwrap();
        if let Some(InnerMessage::FileChunk {
            chunk_kind: ack_kind,
            chunk_index: ack_idx,
            ..
        }) = outcome.ack_msg
        {
            assert_eq!(ack_kind, CHUNK_KIND_ACK);
            outbound.record_ack(ack_idx);
        }
        if chunk_kind == CHUNK_KIND_COMPLETE {
            let saved = outcome.completed_path.unwrap();
            assert_eq!(
                std::fs::read(saved).unwrap(),
                b"hello zero-knowledge file transfer"
            );
            break;
        }
        assert_eq!(chunk_kind, CHUNK_KIND_DATA);
    }
    assert!(outbound.last_acked().is_some());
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
    assert_eq!(decision.granted_perms.0, 0);
}
