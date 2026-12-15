use bytes::{Buf, BufMut, BytesMut};
use thiserror::Error;

pub const WIRE_MAGIC: u16 = 0x4147; // "AG"
pub const WIRE_VERSION: u8 = 1;
pub const OUTER_HEADER_LEN: usize = 20;
pub const INNER_HEADER_LEN: usize = 8;
pub const MAX_OUTER_PAYLOAD: usize = 65_500;
pub const TILE_SIZE: u16 = 64;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("packet truncated")]
    Truncated,
    #[error("invalid magic or version")]
    BadHeader,
    #[error("payload exceeds maximum size")]
    Oversized,
    #[error("invalid message type {0}")]
    UnknownMsgType(u8),
    #[error("invalid field bounds: {0}")]
    InvalidBounds(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum OuterType {
    NoiseHandshake = 0x01,
    NoiseTransport = 0x02,
    RelayKeepalive = 0x03,
}

impl TryFrom<u8> for OuterType {
    type Error = ProtoError;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            0x01 => Ok(Self::NoiseHandshake),
            0x02 => Ok(Self::NoiseTransport),
            0x03 => Ok(Self::RelayKeepalive),
            _ => Err(ProtoError::BadHeader),
        }
    }
}

#[derive(Debug, Clone)]
pub struct OuterEnvelope {
    pub outer_type: OuterType,
    pub session_id: u32,
    pub seq: u64,
    pub flags: u16,
    pub payload: Vec<u8>,
}

impl OuterEnvelope {
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        if self.payload.len() > MAX_OUTER_PAYLOAD {
            return Err(ProtoError::Oversized);
        }
        out.clear();
        out.reserve(OUTER_HEADER_LEN + self.payload.len());
        out.put_u16(WIRE_MAGIC);
        out.put_u8(WIRE_VERSION);
        out.put_u8(self.outer_type as u8);
        out.put_u32(self.session_id);
        out.put_u64(self.seq);
        out.put_u16(self.payload.len() as u16);
        out.put_u16(self.flags);
        out.extend_from_slice(&self.payload);
        Ok(())
    }

    pub fn decode(data: &[u8]) -> Result<Self, ProtoError> {
        if data.len() < OUTER_HEADER_LEN {
            return Err(ProtoError::Truncated);
        }
        let mut buf = data;
        let magic = buf.get_u16();
        let ver = buf.get_u8();
        if magic != WIRE_MAGIC || ver != WIRE_VERSION {
            return Err(ProtoError::BadHeader);
        }
        let outer_type = OuterType::try_from(buf.get_u8())?;
        let session_id = buf.get_u32();
        let seq = buf.get_u64();
        let payload_len = buf.get_u16() as usize;
        let flags = buf.get_u16();
        if payload_len > MAX_OUTER_PAYLOAD {
            return Err(ProtoError::Oversized);
        }
        if buf.len() != payload_len {
            return Err(ProtoError::InvalidBounds("outer payload length mismatch"));
        }
        Ok(Self {
            outer_type,
            session_id,
            seq,
            flags,
            payload: buf.to_vec(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TileCodec {
    RawRgba = 0x00,
    Lz4Rgba = 0x01,
    ZstdRgba = 0x02,
    Vp8 = 0x03,
    Yuv420Lz4 = 0x04,
    Lz4Rgb565 = 0x05,
}

impl TryFrom<u8> for TileCodec {
    type Error = ProtoError;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            0x00 => Ok(Self::RawRgba),
            0x01 => Ok(Self::Lz4Rgba),
            0x02 => Ok(Self::ZstdRgba),
            0x03 => Ok(Self::Vp8),
            0x04 => Ok(Self::Yuv420Lz4),
            0x05 => Ok(Self::Lz4Rgb565),
            _ => Err(ProtoError::InvalidBounds("unknown tile codec")),
        }
    }
}

pub const CODEC_CAP_RAW: u16 = 0x01;
pub const CODEC_CAP_LZ4: u16 = 0x02;
pub const CODEC_CAP_ZSTD: u16 = 0x04;
pub const CODEC_CAP_VP8: u16 = 0x08;
pub const CODEC_CAP_YUV420_LZ4: u16 = 0x10;
pub const CODEC_CAP_RGB565: u16 = 0x20;

#[derive(Debug, Clone)]
pub struct EncodedTile {
    pub x: u16,
    pub y: u16,
    pub w: u8,
    pub h: u8,
    pub codec: TileCodec,
    pub tile_flags: u8,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputEvent {
    MouseMoveAbs { x_norm: u16, y_norm: u16 },
    MouseMoveRel { dx: i16, dy: i16 },
    MouseButton { button: u8, pressed: bool },
    MouseWheel { dx: i16, dy: i16 },
    Key { keycode: u32, pressed: bool, modifiers: u8 },
    ReleaseAllKeys,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlOp {
    SwitchMonitor(u16),
    SetLowSpec(bool),
    RequestKeyframe,
    Disconnect,
}

#[derive(Debug, Clone)]
pub enum InnerMessage {
    HandshakeIdentity {
        ed25519_pk: [u8; 32],
        device_id: u32,
        sig: [u8; 64],
        display_name: String,
    },
    AuthChallengeResp {
        auth_mode: u8,
        requested_perms: u8,
        secret: String,
        totp_code: [u8; 8],
    },
    AuthResult {
        status: u8,
        granted_perms: u8,
        retry_after_ms: u32,
        monitor_count: u16,
        active_monitor: u16,
        width: u16,
        height: u16,
        supported_codecs: u16,
    },
    ViewerCaps {
        supported_codecs: u16,
        low_spec_mode: bool,
        preferred_max_fps: u8,
    },
    TileDelta {
        end_of_frame: bool,
        frame_id: u32,
        screen_width: u16,
        screen_height: u16,
        tiles: Vec<EncodedTile>,
    },
    Input(InputEvent),
    ClipboardSync {
        mime_type: u8,
        text: String,
    },
    FileChunk {
        transfer_id: u32,
        chunk_kind: u8,
        chunk_index: u32,
        total_size: u64,
        sha256: [u8; 32],
        data: Vec<u8>,
    },
    Control(ControlOp),
    Heartbeat {
        echo_timestamp_us: u64,
        is_pong: bool,
    },
}

impl InnerMessage {
    pub fn encode(&self, timestamp_ms: u32, out: &mut BytesMut) -> Result<(), ProtoError> {
        out.clear();
        let mut body = BytesMut::new();
        let (msg_type, msg_flags): (u8, u8) = match self {
            Self::HandshakeIdentity {
                ed25519_pk,
                device_id,
                sig,
                display_name,
            } => {
                let name_bytes = display_name.as_bytes();
                let nlen = name_bytes.len().min(64);
                body.put_slice(ed25519_pk);
                body.put_u32(*device_id);
                body.put_slice(sig);
                body.put_u16(nlen as u16);
                body.put_slice(&name_bytes[..nlen]);
                (0x01, 0)
            }
            Self::AuthChallengeResp {
                auth_mode,
                requested_perms,
                secret,
                totp_code,
            } => {
                let sbytes = secret.as_bytes();
                if sbytes.len() > 128 {
                    return Err(ProtoError::InvalidBounds("secret exceeds 128 bytes"));
                }
                body.put_u8(*auth_mode);
                body.put_u8(*requested_perms);
                body.put_u16(sbytes.len() as u16);
                body.put_slice(sbytes);
                body.put_slice(totp_code);
                (0x02, 0)
            }
            Self::AuthResult {
                status,
                granted_perms,
                retry_after_ms,
                monitor_count,
                active_monitor,
                width,
                height,
                supported_codecs,
            } => {
                body.put_u8(*status);
                body.put_u8(*granted_perms);
                body.put_u32(*retry_after_ms);
                body.put_u16(*monitor_count);
                body.put_u16(*active_monitor);
                body.put_u16(*width);
                body.put_u16(*height);
                body.put_u16(*supported_codecs);
                (0x03, 0)
            }
            Self::ViewerCaps {
                supported_codecs,
                low_spec_mode,
                preferred_max_fps,
            } => {
                body.put_u16(*supported_codecs);
                body.put_u8(if *low_spec_mode { 1 } else { 0 });
                body.put_u8(*preferred_max_fps);
                (0x04, 0)
            }
            Self::TileDelta {
                end_of_frame,
                frame_id,
                screen_width,
                screen_height,
                tiles,
            } => {
                body.put_u32(*frame_id);
                body.put_u16(*screen_width);
                body.put_u16(*screen_height);
                body.put_u16(tiles.len() as u16);
                for t in tiles {
                    if t.w == 0 || t.w > 64 || t.h == 0 || t.h > 64 {
                        return Err(ProtoError::InvalidBounds("tile dimensions must be 1..=64"));
                    }
                    if t.data.len() > u16::MAX as usize {
                        return Err(ProtoError::Oversized);
                    }
                    body.put_u16(t.x);
                    body.put_u16(t.y);
                    body.put_u8(t.w);
                    body.put_u8(t.h);
                    body.put_u8(t.codec as u8);
                    body.put_u8(t.tile_flags);
                    body.put_u16(t.data.len() as u16);
                    body.put_slice(&t.data);
                }
                (0x10, if *end_of_frame { 0x01 } else { 0x00 })
            }
            Self::Input(ev) => {
                match ev {
                    InputEvent::MouseMoveAbs { x_norm, y_norm } => {
                        body.put_u8(0x01);
                        body.put_u16(*x_norm);
                        body.put_u16(*y_norm);
                    }
                    InputEvent::MouseMoveRel { dx, dy } => {
                        body.put_u8(0x02);
                        body.put_i16(*dx);
                        body.put_i16(*dy);
                    }
                    InputEvent::MouseButton { button, pressed } => {
                        body.put_u8(0x03);
                        body.put_u8(*button);
                        body.put_u8(if *pressed { 1 } else { 0 });
                    }
                    InputEvent::MouseWheel { dx, dy } => {
                        body.put_u8(0x04);
                        body.put_i16(*dx);
                        body.put_i16(*dy);
                    }
                    InputEvent::Key {
                        keycode,
                        pressed,
                        modifiers,
                    } => {
                        body.put_u8(0x05);
                        body.put_u32(*keycode);
                        body.put_u8(if *pressed { 1 } else { 0 });
                        body.put_u8(*modifiers);
                    }
                    InputEvent::ReleaseAllKeys => {
                        body.put_u8(0x06);
                    }
                }
                (0x20, 0)
            }
            Self::ClipboardSync { mime_type, text } => {
                let bytes = text.as_bytes();
                if bytes.len() > 32_768 {
                    return Err(ProtoError::Oversized);
                }
                body.put_u8(*mime_type);
                body.put_u16(bytes.len() as u16);
                body.put_slice(bytes);
                (0x30, 0)
            }
            Self::FileChunk {
                transfer_id,
                chunk_kind,
                chunk_index,
                total_size,
                sha256,
                data,
            } => {
                if data.len() > 32_768 {
                    return Err(ProtoError::Oversized);
                }
                body.put_u32(*transfer_id);
                body.put_u8(*chunk_kind);
                body.put_u32(*chunk_index);
                body.put_u64(*total_size);
                body.put_slice(sha256);
                body.put_u16(data.len() as u16);
                body.put_slice(data);
                (0x40, 0)
            }
            Self::Control(op) => {
                match op {
                    ControlOp::SwitchMonitor(idx) => {
                        body.put_u8(0x01);
                        body.put_u16(*idx);
                    }
                    ControlOp::SetLowSpec(enabled) => {
                        body.put_u8(0x02);
                        body.put_u16(if *enabled { 1 } else { 0 });
                    }
                    ControlOp::RequestKeyframe => {
                        body.put_u8(0x03);
                        body.put_u16(0);
                    }
                    ControlOp::Disconnect => {
                        body.put_u8(0x04);
                        body.put_u16(0);
                    }
                }
                (0x50, 0)
            }
            Self::Heartbeat {
                echo_timestamp_us,
                is_pong,
            } => {
                body.put_u64(*echo_timestamp_us);
                body.put_u8(if *is_pong { 1 } else { 0 });
                (0x60, 0)
            }
        };

        if body.len() > MAX_OUTER_PAYLOAD - INNER_HEADER_LEN - 16 {
            return Err(ProtoError::Oversized);
        }
        out.reserve(INNER_HEADER_LEN + body.len());
        out.put_u8(msg_type);
        out.put_u8(msg_flags);
        out.put_u16(body.len() as u16);
        out.put_u32(timestamp_ms);
        out.extend_from_slice(&body);
        Ok(())
    }

    pub fn decode(data: &[u8]) -> Result<(u32, Self), ProtoError> {
        if data.len() < INNER_HEADER_LEN {
            return Err(ProtoError::Truncated);
        }
        let mut buf = data;
        let msg_type = buf.get_u8();
        let msg_flags = buf.get_u8();
        let body_len = buf.get_u16() as usize;
        let timestamp_ms = buf.get_u32();
        if buf.len() != body_len {
            return Err(ProtoError::InvalidBounds("inner body length mismatch"));
        }

        let msg = match msg_type {
            0x01 => {
                if buf.len() < 102 {
                    return Err(ProtoError::Truncated);
                }
                let mut ed25519_pk = [0u8; 32];
                buf.copy_to_slice(&mut ed25519_pk);
                let device_id = buf.get_u32();
                let mut sig = [0u8; 64];
                buf.copy_to_slice(&mut sig);
                let nlen = buf.get_u16() as usize;
                if nlen > 64 || buf.len() != nlen {
                    return Err(ProtoError::InvalidBounds("bad display_name length"));
                }
                let display_name = String::from_utf8_lossy(buf).to_string();
                Self::HandshakeIdentity {
                    ed25519_pk,
                    device_id,
                    sig,
                    display_name,
                }
            }
            0x02 => {
                if buf.len() < 12 {
                    return Err(ProtoError::Truncated);
                }
                let auth_mode = buf.get_u8();
                let requested_perms = buf.get_u8();
                let slen = buf.get_u16() as usize;
                if slen > 128 || buf.len() != slen + 8 {
                    return Err(ProtoError::InvalidBounds("bad auth secret length"));
                }
                let secret = String::from_utf8(buf[..slen].to_vec())
                    .map_err(|_| ProtoError::InvalidBounds("non-utf8 secret"))?;
                buf.advance(slen);
                let mut totp_code = [0u8; 8];
                buf.copy_to_slice(&mut totp_code);
                Self::AuthChallengeResp {
                    auth_mode,
                    requested_perms,
                    secret,
                    totp_code,
                }
            }
            0x03 => {
                if buf.len() != 16 {
                    return Err(ProtoError::InvalidBounds("bad auth result len"));
                }
                Self::AuthResult {
                    status: buf.get_u8(),
                    granted_perms: buf.get_u8(),
                    retry_after_ms: buf.get_u32(),
                    monitor_count: buf.get_u16(),
                    active_monitor: buf.get_u16(),
                    width: buf.get_u16(),
                    height: buf.get_u16(),
                    supported_codecs: buf.get_u16(),
                }
            }
            0x04 => {
                if buf.len() != 4 {
                    return Err(ProtoError::InvalidBounds("bad viewer caps len"));
                }
                Self::ViewerCaps {
                    supported_codecs: buf.get_u16(),
                    low_spec_mode: buf.get_u8() != 0,
                    preferred_max_fps: buf.get_u8().clamp(5, 30),
                }
            }
            0x10 => {
                if buf.len() < 10 {
                    return Err(ProtoError::Truncated);
                }
                let frame_id = buf.get_u32();
                let screen_width = buf.get_u16();
                let screen_height = buf.get_u16();
                let tile_count = buf.get_u16() as usize;
                if tile_count > 1024 {
                    return Err(ProtoError::InvalidBounds("too many tiles in single packet"));
                }
                let mut tiles = Vec::with_capacity(tile_count);
                for _ in 0..tile_count {
                    if buf.len() < 10 {
                        return Err(ProtoError::Truncated);
                    }
                    let x = buf.get_u16();
                    let y = buf.get_u16();
                    let w = buf.get_u8();
                    let h = buf.get_u8();
                    let codec = TileCodec::try_from(buf.get_u8())?;
                    let tile_flags = buf.get_u8();
                    let data_len = buf.get_u16() as usize;
                    if w == 0 || w > 64 || h == 0 || h > 64 {
                        return Err(ProtoError::InvalidBounds("tile dimensions out of bounds"));
                    }
                    if x.saturating_add(w as u16) > screen_width
                        || y.saturating_add(h as u16) > screen_height
                    {
                        return Err(ProtoError::InvalidBounds("tile coordinates outside screen"));
                    }
                    if buf.len() < data_len {
                        return Err(ProtoError::Truncated);
                    }
                    let data = buf[..data_len].to_vec();
                    buf.advance(data_len);
                    tiles.push(EncodedTile {
                        x,
                        y,
                        w,
                        h,
                        codec,
                        tile_flags,
                        data,
                    });
                }
                if !buf.is_empty() {
                    return Err(ProtoError::InvalidBounds("trailing bytes in tile delta"));
                }
                Self::TileDelta {
                    end_of_frame: (msg_flags & 0x01) != 0,
                    frame_id,
                    screen_width,
                    screen_height,
                    tiles,
                }
            }
            0x20 => {
                if buf.is_empty() {
                    return Err(ProtoError::Truncated);
                }
                let kind = buf.get_u8();
                let ev = match kind {
                    0x01 if buf.len() == 4 => InputEvent::MouseMoveAbs {
                        x_norm: buf.get_u16(),
                        y_norm: buf.get_u16(),
                    },
                    0x02 if buf.len() == 4 => InputEvent::MouseMoveRel {
                        dx: buf.get_i16(),
                        dy: buf.get_i16(),
                    },
                    0x03 if buf.len() == 2 => InputEvent::MouseButton {
                        button: buf.get_u8(),
                        pressed: buf.get_u8() != 0,
                    },
                    0x04 if buf.len() == 4 => InputEvent::MouseWheel {
                        dx: buf.get_i16(),
                        dy: buf.get_i16(),
                    },
                    0x05 if buf.len() == 6 => InputEvent::Key {
                        keycode: buf.get_u32(),
                        pressed: buf.get_u8() != 0,
                        modifiers: buf.get_u8(),
                    },
                    0x06 if buf.is_empty() => InputEvent::ReleaseAllKeys,
                    _ => return Err(ProtoError::InvalidBounds("invalid input event")),
                };
                Self::Input(ev)
            }
            0x30 => {
                if buf.len() < 3 {
                    return Err(ProtoError::Truncated);
                }
                let mime_type = buf.get_u8();
                let dlen = buf.get_u16() as usize;
                if dlen > 32_768 || buf.len() != dlen {
                    return Err(ProtoError::InvalidBounds("bad clipboard length"));
                }
                let text = String::from_utf8_lossy(buf).to_string();
                Self::ClipboardSync { mime_type, text }
            }
            0x40 => {
                if buf.len() < 51 {
                    return Err(ProtoError::Truncated);
                }
                let transfer_id = buf.get_u32();
                let chunk_kind = buf.get_u8();
                let chunk_index = buf.get_u32();
                let total_size = buf.get_u64();
                let mut sha256 = [0u8; 32];
                buf.copy_to_slice(&mut sha256);
                let dlen = buf.get_u16() as usize;
                if dlen > 32_768 || buf.len() != dlen {
                    return Err(ProtoError::InvalidBounds("bad file chunk length"));
                }
                Self::FileChunk {
                    transfer_id,
                    chunk_kind,
                    chunk_index,
                    total_size,
                    sha256,
                    data: buf.to_vec(),
                }
            }
            0x50 => {
                if buf.len() != 3 {
                    return Err(ProtoError::InvalidBounds("bad control op len"));
                }
                let op = buf.get_u8();
                let arg = buf.get_u16();
                let ctrl = match op {
                    0x01 => ControlOp::SwitchMonitor(arg),
                    0x02 => ControlOp::SetLowSpec(arg != 0),
                    0x03 => ControlOp::RequestKeyframe,
                    0x04 => ControlOp::Disconnect,
                    _ => return Err(ProtoError::InvalidBounds("unknown control op")),
                };
                Self::Control(ctrl)
            }
            0x60 => {
                if buf.len() != 9 {
                    return Err(ProtoError::InvalidBounds("bad heartbeat len"));
                }
                Self::Heartbeat {
                    echo_timestamp_us: buf.get_u64(),
                    is_pong: buf.get_u8() != 0,
                }
            }
            other => return Err(ProtoError::UnknownMsgType(other)),
        };

        Ok((timestamp_ms, msg))
    }
}
