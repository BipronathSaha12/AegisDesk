/*
 * AegisDesk Binary Wire Protocol (AEGIS-WP/1) — C99 Header
 * Enables lightweight legacy C/C++ Win32 GDI Host Agent (Windows 7+).
 * All multi-byte fields on the wire are big-endian (network byte order).
 */

#ifndef AEGIS_WIRE_PROTO_H
#define AEGIS_WIRE_PROTO_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define AEGIS_WIRE_MAGIC        0x4147u /* "AG" */
#define AEGIS_WIRE_VERSION      1u
#define AEGIS_MAX_OUTER_PAYLOAD 65500u
#define AEGIS_TILE_SIZE         64u

/* Outer envelope types */
#define AEGIS_OUTER_NOISE_HANDSHAKE 0x01u
#define AEGIS_OUTER_NOISE_TRANSPORT 0x02u
#define AEGIS_OUTER_RELAY_KEEPALIVE 0x03u

/* Inner message types */
#define AEGIS_MSG_HANDSHAKE_IDENTITY     0x01u
#define AEGIS_MSG_AUTH_CHALLENGE_RESP    0x02u
#define AEGIS_MSG_AUTH_RESULT            0x03u
#define AEGIS_MSG_VIEWER_CAPS            0x04u
#define AEGIS_MSG_TILE_DELTA             0x10u
#define AEGIS_MSG_INPUT_EVENT            0x20u
#define AEGIS_MSG_CLIPBOARD_SYNC         0x30u
#define AEGIS_MSG_FILE_CHUNK             0x40u
#define AEGIS_MSG_SESSION_CONTROL        0x50u
#define AEGIS_MSG_HEARTBEAT              0x60u

/* Inner frame flags */
#define AEGIS_FLAG_END_OF_FRAME 0x01u

/* Tile codecs */
#define AEGIS_CODEC_RAW         0x00u
#define AEGIS_CODEC_LZ4         0x01u
#define AEGIS_CODEC_ZSTD        0x02u
#define AEGIS_CODEC_VP8         0x03u
#define AEGIS_CODEC_YUV420_LZ4  0x04u
#define AEGIS_CODEC_LZ4_RGB565  0x05u

/* Host-enforced session permissions bitmask */
#define AEGIS_PERM_VIEW          0x01u
#define AEGIS_PERM_INPUT         0x02u
#define AEGIS_PERM_CLIPBOARD     0x04u
#define AEGIS_PERM_FILE_TRANSFER 0x08u

/* Input event kinds */
#define AEGIS_INPUT_MOUSE_ABS   0x01u
#define AEGIS_INPUT_MOUSE_REL   0x02u
#define AEGIS_INPUT_MOUSE_BTN   0x03u
#define AEGIS_INPUT_MOUSE_WHEEL 0x04u
#define AEGIS_INPUT_KEY         0x05u
#define AEGIS_INPUT_RELEASE_ALL 0x06u

#if defined(_MSC_VER)
#pragma pack(push, 1)
#define AEGIS_PACKED
#else
#define AEGIS_PACKED __attribute__((packed))
#endif

typedef struct AEGIS_PACKED aegis_outer_header {
    uint16_t magic_be;
    uint8_t  version;
    uint8_t  outer_type;
    uint32_t session_id_be;
    uint64_t seq_be;
    uint16_t payload_len_be;
    uint16_t flags_be;
} aegis_outer_header_t; /* 20 bytes */

typedef struct AEGIS_PACKED aegis_inner_header {
    uint8_t  msg_type;
    uint8_t  msg_flags;
    uint16_t body_len_be;
    uint32_t timestamp_ms_be;
} aegis_inner_header_t; /* 8 bytes */

typedef struct AEGIS_PACKED aegis_tile_header {
    uint16_t x_be;
    uint16_t y_be;
    uint8_t  w;
    uint8_t  h;
    uint8_t  codec;
    uint8_t  tile_flags;
    uint16_t data_len_be;
} aegis_tile_header_t; /* 10 bytes */

#if defined(_MSC_VER)
#pragma pack(pop)
#endif

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_WIRE_PROTO_H */
