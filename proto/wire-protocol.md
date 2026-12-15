# AegisDesk Binary Wire Protocol Specification (`AEGIS-WP/1`)

All multi-byte integer fields are **network byte order (big-endian)** unless explicitly noted.

---

## 1. Layered Framing Model

Every packet transmitted over P2P QUIC streams, QUIC datagrams, UDP relay, or WebSocket binary frames uses a strict two-layer envelope:

1. **Outer Transport / Relay Envelope** (visible to Go relay when relayed; omitted on direct P2P streams or identical framing with `flags`).
2. **Noise-XX Encrypted Envelope** (encrypted end-to-end; opaque to relay).
3. **Inner Plaintext Application Frame** (validated strictly after AEAD decryption).

---

## 2. Outer Transport Envelope (`16 bytes` header + payload)

Used over UDP/WebSocket relay and datagrams so the Go relay can route and enforce anti-replay/quotas without decrypting anything:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         Magic (0x4147 = "AG") |  Version (1)  |  OuterType    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        Session ID (32-bit)                    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        Sequence / Nonce (64-bit)              |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      Payload Length (16-bit)  |          Reserved (0)         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                  Opaque Encrypted Payload (...)               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

Wait — note header is `2 + 1 + 1 + 4 + 8 + 2 + 2 = 20 bytes`! Exact offsets:
- `0..2`: `magic: u16` = `0x4147` (`"AG"`)
- `2..3`: `version: u8` = `0x01`
- `3..4`: `outer_type: u8`:
  - `0x01` = `NOISE_HANDSHAKE` (Noise_XX message 1, 2, or 3)
  - `0x02` = `NOISE_TRANSPORT` (ChaCha20-Poly1305 AEAD ciphertext)
  - `0x03` = `RELAY_KEEPALIVE` (empty payload, keeps NAT mapping warm)
- `4..8`: `session_id: u32` (random 32-bit session identifier bound during signaling)
- `8..16`: `seq: u64` (strictly monotonic per sender; checked by anti-replay sliding window)
- `16..18`: `payload_len: u16` (strict ceiling: `<= 65500` bytes; packets exceeding limit are dropped immediately)
- `18..20`: `flags: u16` (`bit 0`: `LOW_LATENCY_INPUT`, remaining bits must be `0`)
- `20..20+payload_len`: `payload`

For `NOISE_TRANSPORT`, `payload` is `AEAD_ChaCha20_Poly1305(key, noise_n, ad = [], plaintext_inner_frame)` (`16-byte` Poly1305 tag appended), using standard `Noise_XX_25519_ChaChaPoly_BLAKE2s` transport cipher state so Rust (`snow`) and browser JS interoperate byte-for-byte. The outer `seq` field is independently verified by a 128-packet sliding anti-replay window.

---

## 3. Inner Plaintext Application Frame (`8 bytes` header + body)

Decrypted inside the Noise `CipherState`:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  MsgType (8)  |  MsgFlags (8) |         BodyLength (16)       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Timestamp_ms (32-bit)                   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                           Body (...)                          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- `0..1`: `msg_type: u8`
- `1..2`: `msg_flags: u8`
- `2..4`: `body_len: u16` (must equal `decrypted_len - 8`)
- `4..8`: `timestamp_ms: u32` (monotonic session relative ms)

---

## 4. Message Types & Exact Binary Layouts

### `0x01` — `HANDSHAKE_IDENTITY` (inside Noise_XX payload or immediately post-handshake)
- `0..32`: `ed25519_pubkey: [u8; 32]`
- `32..36`: `device_id: u32` (9-digit ID in `100_000_000..=999_999_999`)
- `36..100`: `ed25519_sig: [u8; 64]` over `"AEGIS_BIND_V1" || device_id (BE) || x25519_static_pk (32B) || noise_handshake_hash (32B)`
- `100..102`: `name_len: u16` (`<= 64`)
- `102..102+name_len`: UTF-8 display name

### `0x02` — `AUTH_CHALLENGE_RESPONSE`
- `0..1`: `auth_mode: u8` (`0x01` = On-Demand PIN, `0x02` = Unattended Password + TOTP)
- `1..2`: `requested_perms: u8` (advisory bitmask; host decides actual permissions)
- `2..4`: `secret_len: u16` (`<= 128`)
- `4..4+secret_len`: UTF-8 PIN or password bytes
- `4+secret_len..4+secret_len+8`: `totp_code: [u8; 8]` (ASCII 6 digits zero-padded, or all zeros for PIN mode)

### `0x03` — `AUTH_RESULT` (Host -> Viewer)
- `0..1`: `status: u8` (`0x00` = Granted, `0x01` = Denied/Bad PIN, `0x02` = Rejected by User, `0x03` = Rate-Limited, `0x04` = Unattended Disabled)
- `1..2`: `granted_perms: u8` (`0x01` View, `0x02` Input, `0x04` Clipboard, `0x08` FileTransfer)
- `2..6`: `retry_after_ms: u32` (backoff hint when rate-limited)
- `6..8`: `monitor_count: u16`
- `8..10`: `active_monitor: u16`
- `10..12`: `width: u16`
- `12..14`: `height: u16`
- `14..16`: `supported_codecs: u16` bitmask (`0x01` Raw, `0x02` LZ4, `0x04` Zstd, `0x08` VP8, `0x10` YUV420-LZ4, `0x20` RGB565)

### `0x04` — `VIEWER_CAPS` (Viewer -> Host)
- `0..2`: `supported_codecs: u16`
- `2..3`: `low_spec_mode: u8` (`0` = Normal, `1` = Low-Spec/Office Mode)
- `3..4`: `preferred_max_fps: u8` (`5..=30`)

### `0x10` — `TILE_DELTA` (Host -> Viewer)
A single `TILE_DELTA` message carries `tile_count` dirty `64×64` tiles (or coalesced macro-tiles up to `payload <= 64 KB`, splitting large frames across multiple `TILE_DELTA` messages with `msg_flags & 0x01 = END_OF_FRAME`):
- `0..4`: `frame_id: u32`
- `4..6`: `screen_width: u16`
- `6..8`: `screen_height: u16`
- `8..10`: `tile_count: u16`
- Followed by `tile_count` Tile Records:
  - `0..2`: `x: u16` (pixel X, multiple of `64`)
  - `2..4`: `y: u16` (pixel Y, multiple of `64`)
  - `4..5`: `w: u8` (`1..=64`, edge tiles may be `< 64`)
  - `5..6`: `h: u8` (`1..=64`)
  - `6..7`: `codec: u8`:
    - `0x00`: Raw RGBA (`w * h * 4`)
    - `0x01`: LZ4-compressed RGBA (4-byte uncompressed len + LZ4 block)
    - `0x02`: Zstd-compressed RGBA
    - `0x03`: VP8 (`libvpx` raw VP8 frame for motion tile/region)
    - `0x04`: YUV420-LZ4 (I420 planar LZ4-compressed motion tile)
    - `0x05`: LZ4-RGB565 (Low-Spec 16-bit reduced color mode)
  - `7..8`: `tile_flags: u8` (`0x01` = Keyframe/FullRefresh)
  - `8..10`: `data_len: u16`
  - `10..10+data_len`: encoded tile bytes

### `0x20` — `INPUT_EVENT` (Viewer -> Host; gated by `PERM_INPUT`)
- `0..1`: `input_kind: u8`:
  - `0x01` = `MOUSE_MOVE_ABS` (`x: u16`, `y: u16` normalized `0..=65535`)
  - `0x02` = `MOUSE_MOVE_REL` (`dx: i16`, `dy: i16` — used for tablet trackpad mode)
  - `0x03` = `MOUSE_BUTTON` (`button: u8` [1=Left,2=Middle,3=Right], `pressed: u8`)
  - `0x04` = `MOUSE_WHEEL` (`dx: i16`, `dy: i16`)
  - `0x05` = `KEY_EVENT` (`keycode: u32` USB HID / DOM `KeyboardEvent.code` hash or scancode, `pressed: u8`, `modifiers: u8`)
  - `0x06` = `RELEASE_ALL_KEYS` (safety reset on focus loss)

### `0x30` — `CLIPBOARD_SYNC` (Bidirectional; gated by `PERM_CLIPBOARD`)
- `0..1`: `mime_type: u8` (`0x01` = UTF-8 text)
- `1..3`: `data_len: u16` (`<= 32768`)
- `3..3+data_len`: payload

### `0x40` — `FILE_CHUNK` (Bidirectional; gated by `PERM_FILE_TRANSFER`)
- `0..4`: `transfer_id: u32`
- `4..5`: `chunk_kind: u8` (`0x01` = OFFER/META, `0x02` = DATA, `0x03` = ACK, `0x04` = CANCEL/COMPLETE)
- `5..9`: `chunk_index: u32`
- `9..17`: `total_size: u64` (`<= 256 MiB` limit in MVP; configurable)
- `17..49`: `sha256: [u8; 32]` (for `OFFER` / `COMPLETE`)
- `49..51`: `data_len: u16` (`<= 32768`)
- `51..51+data_len`: filename UTF-8 (on `OFFER`) or raw chunk bytes (on `DATA`)

### `0x50` — `SESSION_CONTROL`
- `0..1`: `ctrl_op: u8`:
  - `0x01` = `SWITCH_MONITOR` (`arg: u16` monitor index)
  - `0x02` = `SET_LOW_SPEC` (`arg: u16` `0`=normal, `1`=low-spec/office)
  - `0x03` = `REQUEST_KEYFRAME`
  - `0x04` = `DISCONNECT`

### `0x60` — `HEARTBEAT`
- `0..8`: `echo_timestamp_us: u64`
- `8..9`: `is_pong: u8` (`0` = ping, `1` = pong)
