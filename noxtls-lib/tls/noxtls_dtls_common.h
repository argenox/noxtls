/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
*
* This file is part of the NoxTLS Library.
*
* Licensed under the GNU General Public License v2.0 or later,
* or alternatively under a commercial license from
* Argenox Technologies LLC.
*
* See the LICENSE file in the project root for full details.
* CONTACT: info@argenox.com
*
*
* File:    noxtls_dtls_common.h
* Summary: DTLS Common Definitions
*
*
*****************************************************************************/

#ifndef NOXTLS_DTLS_COMMON_H_
#define NOXTLS_DTLS_COMMON_H_

#include <stdint.h>

#include "noxtls_common.h"
#include "noxtls_tls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* DTLS Versions */
#define DTLS_VERSION_1_0           0xFEFFU  /* DTLS 1.0 (based on TLS 1.1) */
#define DTLS_VERSION_1_2           0xFEFDU  /* DTLS 1.2 (based on TLS 1.2) */
#define DTLS_VERSION_1_3           0xFEFCU  /* DTLS 1.3 (based on TLS 1.3) */
/* RFC 9147: legacy_record_version in DTLS 1.3 record header (MUST be 0xFEFD; 0xFEFF allowed for initial ClientHello only) */
#define DTLS_1_3_LEGACY_RECORD_VERSION  0xFEFDU

/* RFC 9147 Figure 3: DTLS 1.3 unified header (DTLSCiphertext) first-byte bits */
#define DTLS13_UNIFIED_FIXED_BITS   0x20U    /* bits 7-5 = 001 */
#define DTLS13_UNIFIED_CID_BIT      0x10U    /* C: Connection ID present */
#define DTLS13_UNIFIED_S_BIT        0x08U    /* S: 16-bit sequence number */
#define DTLS13_UNIFIED_L_BIT        0x04U    /* L: length present */
#define DTLS13_UNIFIED_EPOCH_MASK   0x03U    /* E: low 2 bits of epoch */
#define DTLS13_UNIFIED_FIRST_BYTE_MIN 0x20U  /* first byte range 001xxxxx of a DTLSCiphertext */
#define DTLS13_UNIFIED_FIRST_BYTE_MAX 0x3FU
#define DTLS13_UNIFIED_MIN_HEADER   2U       /* minimal: 1 byte + 8-bit seq (no L) */
#define DTLS13_UNIFIED_HEADER_WITH_LEN  4U   /* 1 byte + 8-bit seq + 16-bit length */
#define DTLS13_RECORD_NUMBER_ENC_LEN    16U  /* mask length for record number encryption */

/* DTLS Record Header Structure (13 bytes) */
/* 
 * struct {
 *     ContentType type;
 *     ProtocolVersion version;
 *     uint16 epoch;            - DTLS epoch (0 for unencrypted, 1+ for encrypted)
 *     uint48 sequence_number;  - DTLS sequence number (48 bits)
 *     uint16 length;           - Record length
 *     opaque fragment[DTLSPlaintext.length];
 * } DTLSPlaintext;
 */

/* DTLS Record Header Offsets */
#define DTLS_RECORD_TYPE_OFFSET        0
#define DTLS_RECORD_VERSION_OFFSET     1
#define DTLS_RECORD_EPOCH_OFFSET       3
#define DTLS_RECORD_SEQUENCE_OFFSET    5
#define DTLS_RECORD_LENGTH_OFFSET      11
#define DTLS_RECORD_DATA_OFFSET        13
#define DTLS_RECORD_HEADER_SIZE        13U
/** Most bytes a protected DTLS record adds to its content: a DTLS 1.3 unified header
 *  with a 32-byte connection ID (37), the inner content type (1) and the AEAD tag (16)
 *  (RFC 9147 Section 4). It also covers DTLS 1.2 (header 13, explicit nonce 8, tag 16). */
#define DTLS_MAX_RECORD_EXPANSION      54U
/** Datagram buffer for one record of the largest size this endpoint accepts: content of
 *  TLS_MAX_RECORD_SIZE bytes (record_size_limit TLS_MAX_RECORD_SIZE + 1, RFC 8449) plus
 *  its protection. */
#define DTLS_MAX_RECORD_DATAGRAM       (TLS_MAX_RECORD_SIZE + DTLS_MAX_RECORD_EXPANSION)

/* DTLS Handshake Message Structure */
/*
 * struct {
 *     HandshakeType msg_type;
 *     uint24 length;
 *     uint16 message_seq;         - DTLS sequence number
 *     uint24 fragment_offset;     - Fragment offset
 *     uint24 fragment_length;     - Fragment length
 *     select (HandshakeType) {
 *         case hello_request:       HelloRequest;
 *         case client_hello:        ClientHello;
 *         case hello_verify_request: HelloVerifyRequest;
 *         case server_hello:       ServerHello;
 *         case certificate:        Certificate;
 *         case server_key_exchange: ServerKeyExchange;
 *         case certificate_request: CertificateRequest;
 *         case server_hello_done:   ServerHelloDone;
 *         case certificate_verify: CertificateVerify;
 *         case client_key_exchange: ClientKeyExchange;
 *         case finished:           Finished;
 *     } body;
 * } Handshake;
 */

/* DTLS Handshake Header Offsets */
#define DTLS_HANDSHAKE_TYPE_OFFSET          0U
#define DTLS_HANDSHAKE_LENGTH_OFFSET        1U
#define DTLS_HANDSHAKE_MESSAGE_SEQ_OFFSET   4U
#define DTLS_HANDSHAKE_FRAGMENT_OFFSET      6U
#define DTLS_HANDSHAKE_FRAGMENT_LEN_OFFSET  9U
#define DTLS_HANDSHAKE_BODY_OFFSET          12U
#define DTLS_HANDSHAKE_HEADER_SIZE          12U

/* DTLS Hello Verify Request (Cookie Exchange) */
#define DTLS_HANDSHAKE_HELLO_VERIFY_REQUEST    3U

/* DTLS Maximum Fragment Size */
#define DTLS_MAX_FRAGMENT_SIZE          1500U    /* Typical MTU size */
#define DTLS_MIN_FRAGMENT_SIZE          256U     /* Minimum fragment size */
#define DTLS_MAX_HANDSHAKE_SIZE         TLS_MAX_HANDSHAKE_SIZE

/* DTLS Replay Protection Window */
#define DTLS_REPLAY_WINDOW_SIZE         64U      /* Number of sequence numbers to track */

/* DTLS ACK Range Limits */
#define DTLS_MAX_ACK_RANGES             32U      /* Max ACK ranges to track */
#define DTLS_FINAL_ACK_RETENTION_MS      120000u /* RFC 9147: retain final ACK for 2 MSL */
#define DTLS_MAX_ACK_WIRE_LEN            (4U + 2U + 2U + (12U * DTLS_MAX_ACK_RANGES) + 2U)
#define DTLS_REASSEMBLY_QUEUE_SIZE      4U       /* Future handshake messages retained for reordering */
#define DTLS_RETRANSMIT_RECORD_BURST    10U      /* RFC 9147 Section 5.8.3 send burst cap */
#define DTLS_PEER_IDENTITY_MAX_LEN      32U      /* Max bytes of a peer identity bound into the cookie */
#define DTLS_COOKIE_LIFETIME_MS         60000U   /* Stateful DTLS cookie lifetime (ms) */
#define DTLS_MAX_PEER_RETRANSMITS       16U      /* Max peer-triggered flight resends per flight (clocked) */
#define DTLS_MAX_PEER_RETRANSMITS_UNCLOCKED 4U   /* Max peer-triggered flight resends without a clock */

/* DTLS Epochs */
#define DTLS_EPOCH_UNENCRYPTED          0U      /* Unencrypted handshake */
#define DTLS_EPOCH_ENCRYPTED            1       /* Encrypted handshake */
#define DTLS_EPOCH_APPLICATION          2       /* Application data */

/* RFC 9147 DTLS 1.3 epochs: 0=initial, 1=0-RTT, 2=handshake, 3=application. */
#define DTLS13_EPOCH_INITIAL            0U
#define DTLS13_EPOCH_EARLY_DATA         1U
#define DTLS13_EPOCH_HANDSHAKE          2U
#define DTLS13_EPOCH_APPLICATION        3U

/* DTLS Record Structure */
NOXTLS_MSVC_WARNING_PUSH
NOXTLS_MSVC_DISABLE_PADDING
typedef struct
{
    uint8_t type;               /* Record type */
    uint16_t version;           /* Protocol version */
    uint16_t epoch;             /* DTLS epoch */
    uint64_t sequence_number;   /* DTLS sequence number (48 bits, stored as 64) */
    uint16_t length;            /* Record length */
    uint8_t *data;              /* Record data */
} dtls_record_t;
NOXTLS_MSVC_WARNING_POP

/* DTLS Handshake Fragment Structure */
NOXTLS_MSVC_WARNING_PUSH
NOXTLS_MSVC_DISABLE_PADDING
typedef struct
{
    uint8_t msg_type;           /* Handshake noxtls_message type */
    uint32_t length;            /* Total noxtls_message length */
    uint16_t message_seq;       /* Message sequence number */
    uint32_t fragment_offset;   /* Fragment offset */
    uint32_t fragment_length;   /* Fragment length */
    uint8_t *data;              /* Fragment data */
} dtls_handshake_fragment_t;
NOXTLS_MSVC_WARNING_POP

/* DTLS Replay Protection Window */
NOXTLS_MSVC_WARNING_PUSH
NOXTLS_MSVC_DISABLE_PADDING
typedef struct
{
    uint64_t window_bitmap;     /* Bitmap of received sequence numbers */
    uint64_t last_seq;          /* Last received sequence number */
} dtls_replay_window_t;
NOXTLS_MSVC_WARNING_POP

/* DTLS future handshake reassembly slot */
NOXTLS_MSVC_WARNING_PUSH
NOXTLS_MSVC_DISABLE_PADDING
typedef struct
{
    uint8_t active;
    uint8_t msg_type;
    uint16_t message_seq;
    uint32_t length;
    uint8_t *buffer;
    uint8_t *received;          /* Bitmap of received bytes, (length + 7) / 8 bytes */
    uint32_t capacity;
    uint32_t received_count;
} dtls_reassembly_slot_t;
NOXTLS_MSVC_WARNING_POP

/* DTLS 1.2 sequence numbers are 48 bits (RFC 6347 4.1). */
#define DTLS_SEQ_NUM_MASK               0x0000FFFFFFFFFFFFULL

/* DTLS 1.2: records examined by one noxtls_dtls_recv_record() call before it gives up with
 * NOXTLS_RETURN_TIMEOUT when all of them are discarded (wrong epoch, replayed, malformed). */
#define DTLS12_MAX_RECORDS_PER_READ     64U

/* Flight buffer entry flag: the stored record body is plaintext of a protected record
 * (DTLS 1.2 epoch >= 1); it is re-protected with a fresh sequence number when sent. */
#define DTLS_FLIGHT_ENTRY_PROTECT       0x01U

struct dtls_context_s;

/**
 * Record protection hook used to (re)protect DTLS 1.2 records of the current write epoch
 * (the encrypted Finished of a flight). Must encrypt @p in with the write keys of epoch
 * ctx->epoch and the sequence number ctx->write_seq_num, without advancing it.
 */
typedef noxtls_return_t (*dtls_protect_record_fn)(struct dtls_context_s *ctx, uint8_t type,
                                                  const uint8_t *in, uint32_t in_len,
                                                  uint8_t *out, uint32_t *out_len);

#if NOXTLS_FEATURE_DTLS12_CID
#ifndef NOXTLS_DTLS12_CID_MAX_LEN
#define NOXTLS_DTLS12_CID_MAX_LEN 32U
#endif
#if (NOXTLS_DTLS12_CID_MAX_LEN < 1U) || (NOXTLS_DTLS12_CID_MAX_LEN > 255U)
#error "NOXTLS_DTLS12_CID_MAX_LEN must be in the range 1..255"
#endif

/**
 * DTLS 1.2 (RFC 9146) hook: authenticate and decrypt a tls12_cid record in place and return
 * the content type and position of its content.
 */
typedef noxtls_return_t (*dtls_open_cid_record_fn)(struct dtls_context_s *ctx, uint8_t *data, uint32_t len,
                                                   uint8_t *inner_type, uint32_t *content_off,
                                                   uint32_t *content_len);
#endif

/* DTLS Context Base Structure */
NOXTLS_MSVC_WARNING_PUSH
NOXTLS_MSVC_DISABLE_PADDING
typedef struct dtls_context_s
{
    tls_context_t base;         /* Base TLS context (reused) */
#if NOXTLS_FEATURE_DTLS
    /* DTLS-specific fields */
    uint16_t epoch;             /* Current (write) epoch; DTLS 1.3 also uses it for reading */
    uint16_t read_epoch;        /* DTLS 1.2: epoch of records accepted for reading (RFC 6347 4.1) */
    uint64_t read_seq_num;      /* Read sequence number (48-bit record sequence of the last record) */
    uint64_t write_seq_num;     /* Write sequence number (next record of the current write epoch) */
    uint64_t prev_write_seq_num; /* Next sequence number of the retained previous write epoch */
    dtls_protect_record_fn protect_record; /* DTLS 1.2: protects records of the current write epoch */
    /** DTLS 1.3: resend a saved inner plaintext with fresh record sequence/AEAD. */
    noxtls_return_t (*retransmit_handshake)(struct dtls_context_s *ctx, uint16_t epoch,
        const uint8_t *inner, uint32_t length, uint64_t *sequence);
    uint16_t last_rx_message_seq;  /* message_seq of the last handshake message delivered */
    uint8_t flight_final;       /* DTLS 1.2: buffered flight is our last flight (no retransmit timer) */
    uint8_t flight_peer_next;   /* DTLS 1.2: the peer's next flight started; ours is released when we send again */
    uint8_t *rx_datagram;       /* DTLS 1.2: unread records of the last datagram */
    uint32_t rx_datagram_len;   /* Length of rx_datagram */
    uint16_t send_message_seq;  /* DTLS handshake noxtls_message sequence */
    uint16_t mtu;               /* MTU for fragmentation */
    uint32_t max_fragment;      /* Max fragment size */
    uint8_t anti_amp_factor;    /* Anti-amplification factor */
    uint8_t own_connection_id_len; /* DTLS 1.3: active local CID length (synced by TLS 1.3 engine) */
    
    /* Replay protection */
    dtls_replay_window_t replay_window;  /* Replay protection window */
    dtls_replay_window_t replay_windows[4];  /* DTLS 1.3 per low-epoch replay windows */
    uint64_t highest_recv_seq[4];       /* DTLS 1.3 full record number reconstruction */
    uint8_t highest_recv_seq_valid[4];  /* DTLS 1.3 reconstruction state */
    uint64_t connection_epoch;          /* Full DTLS 1.3 write epoch */
    uint64_t read_connection_epoch;     /* Full DTLS 1.3 read epoch */
    /** DTLS 1.3: records that failed AEAD authentication under the current read key (RFC 9147 4.5.3). */
    uint64_t integrity_failures;
    /** DTLS 1.3: read_connection_epoch whose key integrity_failures counts for. */
    uint64_t integrity_failure_epoch;
    
    /* Handshake fragmentation */
    uint8_t *handshake_buffer;  /* Buffer for reassembling fragmented handshake */
    uint32_t handshake_buffer_len;  /* Length of handshake buffer */
    uint32_t handshake_buffer_capacity;  /* Capacity of handshake buffer */
    uint16_t expected_message_seq;  /* Expected noxtls_message sequence number */
    uint8_t handshake_msg_type;     /* msg_type of the message currently in handshake_buffer */
    uint32_t expected_fragment_offset;  /* Expected fragment offset */
    uint8_t *handshake_received;        /* Bitmap of received bytes (1 bit per message byte) */
    uint32_t handshake_received_len;    /* Bytes allocated for the bitmap */
    uint32_t handshake_received_count;  /* Bytes received so far */
    dtls_reassembly_slot_t reassembly_queue[DTLS_REASSEMBLY_QUEUE_SIZE];
    
    /* Retransmission flight buffer (DTLS handshakes) */
    uint8_t *flight_buffer;     /* Concatenated DTLS records with 2-byte length prefix */
    uint32_t flight_buffer_len; /* Current flight buffer length */
    uint32_t flight_buffer_capacity; /* Capacity of flight buffer */
    uint8_t *flight_buffer_storage; /* Optional caller-managed flight buffer storage */
    uint32_t flight_buffer_storage_capacity; /* Capacity of caller-managed flight buffer storage */
    uint32_t retransmit_max_attempts; /* Max retransmissions of one flight (RFC 9147 5.8) */
    uint32_t retransmit_attempts; /* Timer retransmissions of the current flight so far */
    uint8_t retransmit_exhausted; /* 1 once the last allowed retransmission timed out unanswered */
    uint32_t retransmit_count;  /* Retransmissions (timer and peer triggered) since the last peer progress */
    uint16_t retransmit_progress_seq; /* expected_message_seq when retransmit_count was last reset */
    uint16_t peer_flight_start_seq; /* expected_message_seq when our current flight was sent: first
                                     * message_seq of the peer's answer (DTLS 1.2 retransmit trigger) */
    uint32_t peer_retransmits; /* Resends of the current flight answering a repeated peer flight (RFC 9147 5.8.1) */
    uint64_t peer_retransmit_ms; /* Start of the current flight or its last such resend (rate limit) */
    uint64_t bytes_received;    /* Bytes received (for anti-amplification) */
    uint64_t bytes_sent;        /* Bytes sent (for anti-amplification) */
    uint8_t validated;          /* Peer address validated */
    uint64_t ack_epoch;         /* Latest epoch to acknowledge */
    uint64_t ack_seq;           /* Latest sequence number to acknowledge */
    uint8_t ack_pending;        /* ACK pending flag */
    uint64_t ack_range_min;     /* ACK range start */
    uint64_t ack_range_max;     /* ACK range end */
    uint8_t ack_range_valid;    /* ACK range valid */
    uint8_t ack_range_count;    /* ACK range count */
    uint8_t ack_range_capacity; /* ACK range capacity */
    uint8_t ack_range_limit;    /* ACK range limit */
    uint64_t *ack_ranges_min;   /* ACK ranges start */
    uint64_t *ack_ranges_max;   /* ACK ranges end */
    uint64_t flight_epoch;      /* Epoch for current flight */
    uint64_t flight_min_seq;    /* First seq in current flight */
    uint64_t flight_max_seq;    /* Last seq in current flight */
    uint8_t flight_has_range;   /* Flight range valid */
    uint32_t retransmit_timeout_ms; /* Retransmit timeout in ms */
    uint32_t retransmit_base_timeout_ms; /* Current base RTO before loss backoff */
    uint32_t retransmit_backoff_ms; /* Backoff multiplier in per-mille units (2000 = 2x) */
    uint32_t smoothed_rtt_ms;    /* RTT estimator SRTT */
    uint32_t rttvar_ms;          /* RTT estimator variation */
    uint8_t rtt_estimator_valid; /* RTT estimator has at least one sample */
    uint64_t last_flight_sent_ms;   /* Last flight send time (ms) */
    uint8_t final_ack_active;        /* Final-flight ACK retained for duplicate peer retransmits */
    uint64_t final_ack_until_ms;     /* Monotonic expiry for retained final ACK (0 if no time callback) */
    uint32_t final_ack_len;          /* Retained ACK wire length */
    uint8_t final_ack[DTLS_MAX_ACK_WIRE_LEN]; /* Retained ACK record content (RFC 9147 7) */

    /* Cookie (for Hello Verify Request) */
    uint8_t cookie[TLS_COOKIE_MAX_LEN]; /* Locally generated stateless cookie */
    uint32_t cookie_len;        /* Cookie length */
    uint8_t cookie_secret[32];  /* Per-context secret for DTLS cookie HMAC */
    uint8_t cookie_secret_valid; /* Cookie secret initialized */
    uint8_t peer_identity[DTLS_PEER_IDENTITY_MAX_LEN]; /* Integrator-supplied peer address (cookie binding) */
    uint8_t peer_identity_len;  /* Length of peer_identity (0 = not set) */
    uint8_t cookie_identity[DTLS_PEER_IDENTITY_MAX_LEN]; /* peer_identity the stored cookie was issued to */
    uint8_t cookie_identity_len; /* Length of cookie_identity */
    uint8_t cookie_has_time;     /* 1 when cookie_issued_ms holds a valid timestamp */
    uint32_t cookie_issued_ms;   /* Low 32 bits of monotonic ms when cookie was issued */
    uint8_t *hrr_cookie;       /* Peer HelloRetryRequest cookie to echo */
    uint32_t hrr_cookie_len;    /* Peer HelloRetryRequest cookie length */
#if NOXTLS_FEATURE_DTLS12_CID
    /* DTLS 1.2 Connection ID (RFC 9146). own_connection_id_len above is the local length. */
    uint8_t cid12_enabled;      /* Application asked for the connection_id extension */
    uint8_t cid12_negotiated;
    uint8_t own_connection_id[NOXTLS_DTLS12_CID_MAX_LEN];  /* Expected in records we receive */
    uint8_t peer_connection_id[NOXTLS_DTLS12_CID_MAX_LEN]; /* Put in records we send */
    uint8_t peer_connection_id_len;
    uint8_t cid12_record;       /* The record being sealed or opened uses the RFC 9146 format */
    dtls_open_cid_record_fn open_cid_record;
    uint8_t *cid12_opened_data; /* Content of the last tls12_cid record, already opened */
    uint32_t cid12_opened_len;
    uint8_t cid12_opened_type;
    uint8_t cid12_newest_valid;
    uint8_t cid12_last_newest;  /* The last record delivered was a newest tls12_cid record */
    uint64_t cid12_newest_seq;  /* epoch || sequence number of the newest tls12_cid record */
#endif
    /** DTLS 1.3: next record number of the unprotected epoch. Kept apart from write_seq_num so
     *  that a plaintext flight resent after the write epoch moved on still gets a new number. */
    uint64_t plaintext_write_seq_num;
#endif
} dtls_context_t;
NOXTLS_MSVC_WARNING_POP

/**
 * @brief DTLS Functions
 *
 * @param[in,out] ctx DTLS connection context.
 * @param[in] role TLS endpoint role (client or server).
 * @param[in] version Version.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_dtls_context_init(dtls_context_t *ctx, tls_role_t role, uint16_t version);
/**
 * @brief Handle DTLS context Release.
 *
 * @param[in,out] ctx DTLS connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_dtls_context_free(dtls_context_t *ctx);

/* Initialize / free the record-layer base embedded in the TLS 1.2 and 1.3 contexts. Without
 * DTLS support the base holds only the TLS context, so the DTLS functions are not linked. */
#if NOXTLS_FEATURE_DTLS
#define NOXTLS_DTLS_BASE_INIT(ctx, role, version) noxtls_dtls_context_init((ctx), (role), (version))
#define NOXTLS_DTLS_BASE_FREE(ctx)                noxtls_dtls_context_free(ctx)
#else
#define NOXTLS_DTLS_BASE_INIT(ctx, role, version) noxtls_tls_context_init(&(ctx)->base, (role), (version))
#define NOXTLS_DTLS_BASE_FREE(ctx)                noxtls_tls_context_free(&(ctx)->base)
#endif
/**
 * @brief Configure DTLS MTU.
 *
 * @param[in,out] ctx DTLS connection context.
 * @param[in] mtu MTU.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_dtls_set_mtu(dtls_context_t *ctx, uint16_t mtu);
/**
 * @brief Configure DTLS flight buffer.
 *
 * @param[in,out] ctx DTLS connection context.
 * @param[in,out] buffer Buffer.
 * @param[in] capacity Maximum capacity of the output buffer in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_dtls_set_flight_buffer(dtls_context_t *ctx, uint8_t *buffer, uint32_t capacity);
/**
 * @brief Configure DTLS retransmit.
 *
 * @param[in,out] ctx DTLS connection context.
 * @param[in] timeout_ms Timeout ms.
 * @param[in] backoff_ms Backoff ms.
 * @param[in] max_attempts Max attempts.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t dtls_set_retransmit(dtls_context_t *ctx, uint32_t timeout_ms,
                                    uint32_t backoff_ms, uint32_t max_attempts);
/**
 * @brief Configure DTLS anti amplification limit.
 *
 * @param[in,out] ctx DTLS connection context.
 * @param[in] factor Factor.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_dtls_set_anti_amplification_limit(dtls_context_t *ctx, uint8_t factor);
/**
 * @brief Handle DTLS anti amp allows.
 *
 * @param[in] ctx DTLS connection context.
 * @param[in] len Length of the input data in bytes.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_dtls_anti_amp_allows(const dtls_context_t *ctx, uint32_t len);
/**
 * @brief Handle DTLS flight acked.
 *
 * @param[in] ctx DTLS connection context.
 * @return Computed value.
 */
uint8_t noxtls_dtls_flight_acked(const dtls_context_t *ctx);
/**
 * @brief DTLS 1.3: mark the flight record sent as (@p epoch, @p seq) acknowledged (RFC 9147 7). Returns 1 when the record was buffered and not yet marked; @p msg_type (may be NULL) then receives the handshake type of a protected record.
 *
 * @param[in,out] ctx DTLS connection context.
 * @param[in] epoch Epoch.
 * @param[in] seq Sequence number.
 * @param[in,out] msg_type Message type.
 * @return Computed value.
 */
uint8_t noxtls_dtls_flight_ack_record(dtls_context_t *ctx, uint16_t epoch, uint64_t seq, uint8_t *msg_type);
/**
 * @brief DTLS 1.3: mark every buffered record of @p epoch acknowledged (implicit acknowledgement).
 *
 * @param[in,out] ctx DTLS connection context.
 * @param[in] epoch Epoch.
 */
void noxtls_dtls_flight_ack_epoch(dtls_context_t *ctx, uint16_t epoch);
/**
 * @brief Configure DTLS ACK range limit.
 *
 * @param[in,out] ctx DTLS connection context.
 * @param[in] max_ranges Max ranges.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_dtls_set_ack_range_limit(dtls_context_t *ctx, uint8_t max_ranges);

/**
 * @brief DTLS Record Layer
 *
 * @param[in,out] ctx DTLS connection context.
 * @param[in] type Type.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_dtls_send_record(dtls_context_t *ctx, uint8_t type, const uint8_t *data, uint32_t len);
/**
 * @brief Receive DTLS record.
 *
 * @param[in,out] ctx DTLS connection context.
 * @param[in,out] record Input data buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_dtls_recv_record(dtls_context_t *ctx, dtls_record_t *record);

/**
 * @brief DTLS 1.2: protect @p plaintext with ctx->protect_record under the current write epoch and send it as one record; the plaintext is kept in the flight so a retransmission is re-protected with a fresh record sequence number (RFC 6347 4.2.4).
 *
 * @param[in,out] ctx DTLS connection context.
 * @param[in] type Type.
 * @param[in] plaintext Plaintext.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_dtls_send_protected_record(dtls_context_t *ctx, uint8_t type,
                                                  const uint8_t *plaintext, uint32_t len);
/**
 * @brief DTLS 1.2 64-bit sequence number used in MAC/AEAD input: epoch(16) || sequence_number(48).
 *
 * @param[in] epoch Epoch.
 * @param[in] sequence_number Sequence number.
 * @return Computed value.
 */
uint64_t noxtls_dtls_record_seq64(uint16_t epoch, uint64_t sequence_number);
/**
 * @brief DTLS 1.2: switch the write / read state to the next epoch (ChangeCipherSpec sent / received).
 *
 * @param[in,out] ctx DTLS connection context.
 */
void noxtls_dtls_next_write_epoch(dtls_context_t *ctx);
/**
 * @brief Handle DTLS next read epoch.
 *
 * @param[in,out] ctx DTLS connection context.
 */
void noxtls_dtls_next_read_epoch(dtls_context_t *ctx);
/**
 * @brief Retransmit the buffered flight now (peer retransmitted its previous flight).
 *
 * @param[in,out] ctx DTLS connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_dtls_retransmit_flight(dtls_context_t *ctx);
/**
 * @brief DTLS 1.3: answer a retransmission of the peer's previous flight (RFC 9147 5.8.1).
 *
 * Resends the pending flight at most once per base timeout, backs off and re-arms its timer,
 * and does not use the timer's attempt budget.
 *
 * @param[in,out] ctx The context value.
 * @return NOXTLS_RETURN_SUCCESS when resent or nothing had to be sent, or a failure.
 */
noxtls_return_t noxtls_dtls_answer_repeated_flight(dtls_context_t *ctx);
/**
 * @brief Largest datagram @p ctx reads: its record budget plus DTLS_MAX_RECORD_EXPANSION (DTLS_MAX_RECORD_DATAGRAM without a budget).
 *
 * @param[in] ctx DTLS connection context.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_dtls_datagram_max(const dtls_context_t *ctx);
/**
 * @brief Queue a datagram the application already received; the next receive reads it first.
 *
 * @param[in,out] ctx DTLS connection context.
 * @param[in] dgram Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_dtls_inject_datagram(dtls_context_t *ctx, const uint8_t *dgram, uint32_t len);
/**
 * @brief Forget the buffered flight (the peer's next flight has arrived).
 *
 * @param[in,out] ctx DTLS connection context.
 */
void noxtls_dtls_flight_reset(dtls_context_t *ctx);
/**
 * @brief Retain a DTLS 1.3 encrypted handshake inner plaintext in the existing flight.
 *
 * @param[in,out] ctx Owning DTLS 1.3 context, current write epoch/sequence.
 * @param[in] inner DTLSInnerPlaintext before encryption.
 * @param[in] length Inner plaintext bytes.
 * @return SUCCESS or a binding, length or allocation failure.
 */
noxtls_return_t noxtls_dtls_buffer_handshake(dtls_context_t *ctx,
    const uint8_t *inner, uint32_t length);
/**
 * @brief A message of the peer's next flight arrived: the buffered flight is kept (and retransmitted on timeout) until the peer's flight is complete, and is replaced when our next flight starts.
 *
 * @param[in,out] ctx DTLS connection context.
 */
void noxtls_dtls_flight_peer_progress(dtls_context_t *ctx);
/**
 * @brief Deliver a complete, previously queued handshake message whose message_seq is next.
 *
 * @param[in,out] ctx DTLS connection context.
 * @param[in,out] msg_type Message type.
 * @param[in,out] complete_msg Complete message.
 * @param[in,out] complete_len Complete length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_dtls_take_queued_handshake(dtls_context_t *ctx, uint8_t *msg_type,
                                                  uint8_t **complete_msg, uint32_t *complete_len);
/**
 * @brief DTLS 1.3: drop queued and partially reassembled handshake fragments (called when read keys are first installed, so bytes that arrived unprotected never complete an authenticated message).
 *
 * @param[in,out] ctx DTLS connection context.
 */
void noxtls_dtls_reassembly_discard(dtls_context_t *ctx);

/**
 * Internal: state an unverified ClientHello may change, saved so that a malformed or
 * unnegotiable one can be dropped without a trace (RFC 9147 Section 5.1, RFC 6347 4.2.1).
 */
typedef struct
{
    uint64_t bytes_received;
    uint16_t expected_message_seq;
    uint16_t send_message_seq;
    tls_state_t state;
    dtls_replay_window_t replay_window;
    noxtls_tls_alert_info_t last_alert_sent;
    uint8_t active;
} noxtls_dtls_hello_guard_t;

/**
 * @brief Internal: call before reading a ClientHello. Alerts are not sent while the peer is unverified.
 *
 * @param[in,out] ctx DTLS connection context.
 * @param[in,out] guard Guard.
 */
void noxtls_dtls_hello_guard_begin(dtls_context_t *ctx, noxtls_dtls_hello_guard_t *guard);
/**
 * @brief Internal: returns 1 when the failed ClientHello was discarded and the server keeps waiting.
 *
 * @param[in,out] ctx DTLS connection context.
 * @param[in] guard Guard.
 * @param[in] rc Rc.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_dtls_hello_guard_end(dtls_context_t *ctx, const noxtls_dtls_hello_guard_t *guard,
                                noxtls_return_t rc);

/**
 * @brief DTLS Handshake Fragmentation
 *
 * @param[in,out] ctx DTLS connection context.
 * @param[in] msg_type Message type.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @param[in] message_seq Message sequence number.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t dtls_send_handshake_fragment(dtls_context_t *ctx, 
                                               uint8_t msg_type,
                                               const uint8_t *data,
                                               uint32_t len,
                                               uint16_t message_seq);
/**
 * @brief Receive DTLS handshake fragment.
 *
 * @param[in,out] ctx DTLS connection context.
 * @param[in,out] fragment Fragment.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_dtls_recv_handshake_fragment(dtls_context_t *ctx, dtls_handshake_fragment_t *fragment);
/**
 * @brief Handle DTLS reassemble handshake.
 *
 * @param[in,out] ctx DTLS connection context.
 * @param[in,out] fragment Fragment.
 * @param[in,out] complete_msg Complete message.
 * @param[in,out] complete_len Complete length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_dtls_reassemble_handshake(dtls_context_t *ctx, dtls_handshake_fragment_t *fragment, uint8_t **complete_msg, uint32_t *complete_len);

/**
 * @brief DTLS Replay Protection
 *
 * @param[in] ctx DTLS connection context.
 * @param[in] sequence_number Sequence number.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_dtls_check_replay(const dtls_context_t *ctx, uint64_t sequence_number);
/**
 * @brief Update DTLS replay window.
 *
 * @param[in,out] ctx DTLS connection context.
 * @param[in] sequence_number Sequence number.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_dtls_update_replay_window(dtls_context_t *ctx, uint64_t sequence_number);

/**
 * @brief DTLS Cookie Functions
 *
 * @param[in,out] ctx DTLS connection context.
 * @param[in] client_hello Client hello.
 * @param[in] client_hello_len Client hello length.
 * @param[out] cookie Cookie.
 * @param[in,out] cookie_len Cookie length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_dtls_generate_cookie(dtls_context_t *ctx, const uint8_t *client_hello, uint32_t client_hello_len, uint8_t *cookie, uint32_t *cookie_len);
/**
 * @brief Verify DTLS cookie.
 *
 * @param[in] ctx DTLS connection context.
 * @param[in] cookie Cookie.
 * @param[in] cookie_len Cookie length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_dtls_verify_cookie(const dtls_context_t *ctx, const uint8_t *cookie, uint32_t cookie_len);
/**
 * @brief Handle DTLS mark validated.
 *
 * @param[in,out] ctx DTLS connection context.
 */
void noxtls_dtls_mark_validated(dtls_context_t *ctx);
/**
 * @brief Bind the server's stateless cookie to the transport address of the current peer.
 *
 * RFC 6347 section 4.2.1 / RFC 9147 section 5.1: the cookie must prove that the client can
 * receive at the address it sends from. The record layer only sees bytes, so the integrator
 * supplies the peer's transport identity (for example its IP address and UDP port in a fixed
 * encoding) before the datagrams of that peer are processed, and updates it whenever the
 * context is fed datagrams from another source. The identity is mixed into each cookie issued,
 * and a cookie is accepted only while the identity equals the one it was issued to, so a
 * cookie obtained from one address cannot validate a ClientHello spoofed from another.
 *
 * Without an identity (the default, or @p identity_len 0) the cookie is not address-bound and
 * one context must serve exactly one peer address (a connected socket or a per-peer context).
 *
 * @param[in,out] ctx DTLS context (server).
 * @param[in] identity Peer identity bytes, or NULL with @p identity_len 0 to clear it.
 * @param[in] identity_len 0 to DTLS_PEER_IDENTITY_MAX_LEN bytes.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, or NOXTLS_RETURN_INVALID_PARAM when @p identity_len is too long.
 */
noxtls_return_t noxtls_dtls_set_peer_identity(dtls_context_t *ctx, const uint8_t *identity,
                                              uint32_t identity_len);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_DTLS_COMMON_H_ */
