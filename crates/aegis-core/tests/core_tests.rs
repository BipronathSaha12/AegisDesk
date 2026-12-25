use aegis_core::audit::AuditLog;
use aegis_core::crypto::auth::{
    compute_totp, hash_secret_argon2id, SessionPermissions, SessionPinManager, UnattendedVerifier,
};
use aegis_core::crypto::noise::{NoiseHandshake, Role};
use aegis_core::crypto::secrets::{seal_secret_bytes, unseal_secret_bytes};
use aegis_core::engine::codec::{coalesce_motion_tiles, TileEncoder};
use aegis_core::engine::decoder::TileDecoder;
use aegis_core::engine::tiler::{DirtyTile, TileDiffer, TileKind};
use aegis_core::identity::DeviceIdentity;
use aegis_core::ipc_proto::{constant_time_token_eq, load_or_create_ipc_token};
use aegis_core::protocol::frame::{
    InnerMessage, TileCodec, CODEC_CAP_LZ4, CODEC_CAP_RAW, CODEC_CAP_RGB565, CODEC_CAP_YUV420_LZ4,
    CODEC_CAP_ZSTD,
};
use aegis_core::protocol::replay::ReplayWindow;
use aegis_core::transfer::{
    FileTransferManager, OutboundFileTransfer, CHUNK_KIND_ACK, CHUNK_KIND_COMPLETE,
    CHUNK_KIND_DATA,
};
use bytes::BytesMut;
use std::time::Duration;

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

    let mut tx_init = initiator.into_transport().unwrap();
    let mut tx_resp = responder.into_transport().unwrap();
    assert_eq!(tx_init.handshake_hash, tx_resp.handshake_hash);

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
            tx_init
                .verify_peer_identity(&ed25519_pk, device_id, &sig)
                .unwrap();
            assert!(tx_init
                .verify_peer_identity(&ed25519_pk, device_id ^ 1, &sig)
                .is_err());
            assert!(tx_init
                .verify_peer_identity(&viewer_id.public_key_bytes(), viewer_id.device_id, &sig)
                .is_err());
        }
        _ => panic!("expected HandshakeIdentity"),
    }

    cipher[0] ^= 0xFF;
    assert!(tx_init.decrypt(&cipher, &mut plain).is_err());
}

#[test]
fn test_tile_differ_encoder_and_decoder_roundtrip() {
    let w = 192u16;
    let h = 128u16;
    let mut differ = TileDiffer::new(w, h);
    let mut frame = vec![30u8; (w as usize) * (h as usize) * 4];
    let mut dirty: Vec<DirtyTile> = Vec::new();

    differ.diff_frame(&frame, &mut dirty);
    assert_eq!(dirty.len(), 6);

    differ.diff_frame(&frame, &mut dirty);
    assert_eq!(dirty.len(), 0);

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
    }
    assert_eq!(dirty[0].kind, TileKind::Motion);

    let mut enc = TileEncoder::new(
        CODEC_CAP_RAW | CODEC_CAP_LZ4 | CODEC_CAP_ZSTD | CODEC_CAP_YUV420_LZ4,
        false,
    );
    let motion_encoded = enc.encode_tile(&frame, w, &dirty[0]);
    assert_eq!(motion_encoded.codec, TileCodec::Yuv420Lz4);

    let mut dec = TileDecoder::new();
    let decoded_rgba = dec.decode_tile_rgba(&motion_encoded).unwrap();
    assert_eq!(decoded_rgba.len(), 64 * 64 * 4);

    let mut enc_low = TileEncoder::new(CODEC_CAP_LZ4 | CODEC_CAP_RGB565, true);
    let low_encoded = enc_low.encode_tile(&frame, w, &dirty[0]);
    assert_eq!(low_encoded.codec, TileCodec::Lz4Rgb565);
    assert_eq!(dec.decode_tile_rgba(&low_encoded).unwrap().len(), 64 * 64 * 4);
}

#[test]
fn test_replay_window_pin_totp_dpapi_and_ipc_token() {
    let mut rw = ReplayWindow::new();
    assert!(!rw.check_and_accept(0));
    assert!(rw.check_and_accept(1));
    assert!(!rw.check_and_accept(1));
    assert!(rw.check_and_accept(200));
    assert!(!rw.check_and_accept(10));

    let mut pin_mgr = SessionPinManager::new();
    let pin = pin_mgr.generate_pin(Duration::from_secs(60));
    assert!(pin_mgr.remaining_ttl_secs() > 0);
    assert!(pin_mgr.verify_and_consume(&pin));
    assert!(!pin_mgr.verify_and_consume(&pin));

    let pw_hash = hash_secret_argon2id("VeryStrong!Pass99").unwrap();
    let mut unatt = UnattendedVerifier::from_config(true, Some(&pw_hash), Some("JBSWY3DPEHPK3PXP"));
    let code = compute_totp(b"Hello!\xDE\xAD\xBE\xEF", 1_700_000_010u64 / 30);
    assert!(unatt.verify("VeryStrong!Pass99", &code, 1_700_000_010));
    assert!(!unatt.verify("VeryStrong!Pass99", &code, 1_700_000_012));

    let raw = [0x42u8; 32];
    let sealed = seal_secret_bytes(&raw).unwrap();
    let (unsealed, _) = unseal_secret_bytes(&sealed).unwrap();
    assert_eq!(unsealed, raw);

    let dir = std::env::temp_dir().join(format!("aegis_core_tok_{}", rand::random::<u32>()));
    let t1 = load_or_create_ipc_token(&dir.join("ipc.token")).unwrap();
    let t2 = load_or_create_ipc_token(&dir.join("ipc.token")).unwrap();
    assert!(constant_time_token_eq(&t1, &t2));
    let _ = std::fs::remove_dir_all(&dir);

    let rect = coalesce_motion_tiles(&[DirtyTile {
        x: 64,
        y: 64,
        w: 64,
        h: 64,
        kind: TileKind::Motion,
        is_keyframe: false,
    }])
    .unwrap();
    assert_eq!((rect.x, rect.y, rect.w, rect.h), (64, 64, 64, 64));
}

#[test]
fn test_bidirectional_file_transfer_and_audit_chain() {
    let dir = std::env::temp_dir().join(format!("aegis_core_ft_{}", rand::random::<u32>()));
    std::fs::create_dir_all(&dir).unwrap();
    let src_file = dir.join("report.txt");
    std::fs::write(&src_file, b"hello zero-knowledge file transfer").unwrap();
    let audit_path = dir.join("audit.jsonl");
    let audit = AuditLog::open(&audit_path).unwrap();

    let mut outbound = OutboundFileTransfer::open(7, &src_file, 1024 * 1024).unwrap();
    let mut inbound = FileTransferManager::new(dir.join("inbox"), 1024 * 1024);
    let perms = SessionPermissions::full_control();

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
            assert_eq!(
                std::fs::read(outcome.completed_path.unwrap()).unwrap(),
                b"hello zero-knowledge file transfer"
            );
            break;
        }
        assert_eq!(chunk_kind, CHUNK_KIND_DATA);
    }

    assert!(AuditLog::verify_chain(&audit_path).unwrap());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_lan_discovery_sign_verify_and_config_roundtrip() {
    let dir = std::env::temp_dir().join(format!("aegis_core_lan_{}", rand::random::<u32>()));
    let mut cfg = aegis_core::config::HostConfig::load_or_default(&dir);
    cfg.signaling_url = "wss://relay.example.com/ws".to_string();
    cfg.allow_interactive_consent = true;
    cfg.unattended_totp_secret_b32 = Some("JBSWY3DPEHPK3PXP".to_string());
    cfg.save().unwrap();

    #[cfg(windows)]
    {
        let raw_disk = std::fs::read_to_string(dir.join("config.json")).unwrap();
        assert!(raw_disk.contains("DPAPI_HEX:"));
        assert!(!raw_disk.contains("JBSWY3DPEHPK3PXP"));
    }

    let reloaded = aegis_core::config::HostConfig::load_or_default(&dir);
    assert_eq!(reloaded.signaling_url, "wss://relay.example.com/ws");
    assert!(reloaded.allow_interactive_consent);
    assert_eq!(reloaded.lan_discovery_port, 3480);
    assert_eq!(
        reloaded.unattended_totp_secret_b32.as_deref(),
        Some("JBSWY3DPEHPK3PXP")
    );

    let id = DeviceIdentity::generate_ephemeral();
    let nonce = 424242u64;
    let query = aegis_core::lan_discovery::build_lan_query(id.device_id, nonce);
    assert_eq!(
        aegis_core::lan_discovery::parse_lan_query(&query),
        Some((id.device_id, nonce))
    );

    let mut reply = aegis_core::lan_discovery::sign_lan_reply(&id, 55123, 9001, nonce, |msg| {
        id.sign_arbitrary(msg)
    });
    assert!(aegis_core::lan_discovery::verify_lan_reply(
        &reply,
        id.device_id,
        nonce
    ));
    assert!(!aegis_core::lan_discovery::verify_lan_reply(
        &reply,
        id.device_id,
        nonce + 1
    ));
    reply.quic_port = 55999;
    assert!(!aegis_core::lan_discovery::verify_lan_reply(
        &reply,
        id.device_id,
        nonce
    ));

    let _ = std::fs::remove_dir_all(&dir);
}
