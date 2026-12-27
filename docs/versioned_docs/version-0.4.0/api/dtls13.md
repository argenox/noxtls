---
sidebar_position: 20
title: DTLS 1.3
description: "NoxTLS DTLS 1.3 API reference: context initialization, connection IDs, stateless HelloRetryRequest, cookie exchange control and record-level helpers."
keywords:
  - noxtls
  - dtls 1.3
  - rfc 9147
  - connection id
  - embedded dtls
---

# DTLS 1.3

DTLS 1.3 (RFC 9147) uses the TLS 1.3 context, handshake and data functions over a datagram transport. This page documents the calls that exist only for DTLS 1.3. For the task-oriented description, see the [DTLS 1.3 guide](../dtls13.md).

## Header and enablement

Header: `noxtls_tls13.h`. Record-level helpers are declared in `noxtls_tls_common.h`.

Build settings: `NOXTLS_CFG_FEATURE_TLS=ON`, `NOXTLS_CFG_FEATURE_TLS13=ON`, `NOXTLS_CFG_FEATURE_DTLS=ON`.

## Features

| Area | Support |
|------|---------|
| Record layer | DTLS 1.3 unified header with optional Connection ID and length fields |
| Handshake | TLS 1.3 handshake over datagrams |
| Key schedule | DTLS 1.3 `dtls13` HKDF labels |
| ACKs | ACK record parsing, ACK range tracking, and retransmission suppression |
| Fragmentation | MTU-aware handshake fragmentation and reassembly |
| Replay protection | Per-epoch replay windows and sequence reconstruction |
| Connection ID | RequestConnectionId and NewConnectionId handling through TLS 1.3 state |
| KeyUpdate | DTLS epoch tracking for application traffic updates |
| 0-RTT and PSK | TLS 1.3 PSK, resumption, and early-data paths where configured |

## Functions shared with TLS 1.3

After `noxtls_dtls13_context_init()` use the same functions as for TLS 1.3:

| Step | Function |
|------|----------|
| Client handshake | [noxtls_tls13_connect](./tls13.md#noxtls_tls13_connect) |
| Server handshake | [noxtls_tls13_accept](./tls13.md#noxtls_tls13_accept) |
| Send | [noxtls_tls13_send](./tls13.md#noxtls_tls13_send) |
| Receive | [noxtls_tls13_recv](./tls13.md#noxtls_tls13_recv) |
| Close | [noxtls_tls13_close](./tls13.md#noxtls_tls13_close) |
| Free | [noxtls_tls13_context_free](./tls13.md#noxtls_tls13_context_free) |

Datagram settings (MTU, retransmission, anti-amplification, peer identity for cookies) are set on `&ctx.base` with the [DTLS common API](./dtls.md).

## Minimal example

A complete translation unit: a DTLS 1.3 PSK client. The receive callback returns one datagram, or 0 when none arrived within its timeout.

```c
#include "noxtls_common.h"
#include "noxtls_tls_common.h"
#include "noxtls_dtls_common.h"
#include "noxtls_tls13.h"

extern int32_t udp_send_cb(void *user, const uint8_t *data, uint32_t len);
extern int32_t udp_recv_cb(void *user, uint8_t *data, uint32_t len);  /* 0: no datagram yet */
extern uint64_t now_ms_cb(void *user);                                /* monotonic milliseconds */

noxtls_return_t dtls13_psk_client(tls13_context_t *ctx, void *udp,
                                  const uint8_t *identity, uint16_t identity_len,
                                  const uint8_t *key, uint16_t key_len,
                                  uint32_t max_polls)
{
    noxtls_return_t rc = noxtls_dtls13_context_init(ctx, TLS_ROLE_CLIENT);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    (void)noxtls_tls_set_io_callbacks(&ctx->base.base, udp_send_cb, udp_recv_cb, udp);
    (void)noxtls_tls_set_time_callback(&ctx->base.base, now_ms_cb);
    (void)noxtls_dtls_set_mtu(&ctx->base, 1200U);
    (void)dtls_set_retransmit(&ctx->base, 1000U, 2000U, 5U);

    rc = tls13_set_external_psk(ctx, identity, identity_len, key, key_len,
                                TLS13_PSK_KE_MODE_PSK_DHE_KE);

    while (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_tls13_connect(ctx);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_SUCCESS;          /* connected */
        }
        if ((rc == NOXTLS_RETURN_TIMEOUT) && (max_polls > 0U)) {
            max_polls -= 1U;                       /* your handshake deadline */
            rc = NOXTLS_RETURN_SUCCESS;            /* poll again */
        }
    }
    (void)noxtls_tls13_context_free(ctx);
    return rc;
}
```

## Constants

| Constant | Value | Meaning |
|----------|-------|---------|
| `DTLS_VERSION_1_3` | `0xFEFC` | Protocol version. |
| `DTLS13_MAX_CID_POOL` | 4 | Spare connection IDs kept per direction. |
| `NOXTLS_DTLS13_STATELESS_COOKIE_MAX` | 255 | Largest cookie accepted by the stateless HelloRetryRequest calls. |
| `NOXTLS_DTLS13_HRR_MESSAGE_FIXED_MAX` | 94 | HelloRetryRequest message size without the cookie bytes. |
| `NOXTLS_DTLS13_STATELESS_HRR_MAX(cookie_len)` | `13 + 8 + 94 + cookie_len` | Datagram buffer that always fits a stateless HelloRetryRequest. |
| `NOXTLS_DTLS13_CH2_BINDER_SCRATCH(ch2_len, cookie_len)` | `ch2_len + 36 + 94 + cookie_len` | Scratch size for `noxtls_dtls13_ch2_binder_check()`. |

## Error codes of the single-association calls

The connection ID, stateless HelloRetryRequest and state-release calls use one set of codes:

| Code | Meaning |
|------|---------|
| `NOXTLS_RETURN_INVALID_PARAM` | Bad parameter, including a NULL pointer or a context of the wrong role or protocol. |
| `NOXTLS_RETURN_BAD_DATA` | Malformed input datagram. |
| `NOXTLS_RETURN_BUFFER_TOO_SMALL` | Output or scratch buffer too small. |
| `NOXTLS_RETURN_AUTH_FAILED` | PSK binder did not verify. |
| `NOXTLS_RETURN_BAD_STATE` | The call is not valid in the current connection state. |

## Context

### `noxtls_dtls13_context_init`

```c
noxtls_return_t noxtls_dtls13_context_init(tls13_context_t *ctx, tls_role_t role);
```

Initialize a `tls13_context_t` for DTLS 1.3.

- `ctx` (out): caller-allocated context.
- `role` (in): `TLS_ROLE_CLIENT` or `TLS_ROLE_SERVER`.

**Returns:** as [noxtls_tls13_context_init](./tls13.md#noxtls_tls13_context_init).

Defaults after init: MTU 1500, anti-amplification factor 3, retransmission budget 4 attempts, initial retransmission timer 1000 ms.

### `noxtls_dtls13_context_init_with_workspaces`

```c
noxtls_return_t noxtls_dtls13_context_init_with_workspaces(tls13_context_t *ctx,
                                                           tls_role_t role,
                                                           uint8_t *record_workspace,
                                                           uint32_t record_workspace_len,
                                                           uint8_t *handshake_workspace,
                                                           uint32_t handshake_workspace_len);
```

Initialize for DTLS 1.3 with caller-provided record and handshake workspaces. The buffers are borrowed for the context lifetime. See [noxtls_tls13_context_init_with_workspaces](./tls13.md#noxtls_tls13_context_init_with_workspaces).

Static-memory builds have further variants that take a memory block: `noxtls_dtls13_context_init_static()`, `noxtls_dtls13_context_init_static_split()` and `noxtls_dtls13_context_init_static_record()`. See [Static memory](../static-memory.md) and [Connection memory](./connection_memory.md).

## Connection ID (RFC 9146, RFC 9147 Section 9)

A client offers an empty connection ID and puts the server's CID in every ciphertext record it sends. No client call is needed for that.

### `noxtls_dtls13_set_own_connection_id`

```c
noxtls_return_t noxtls_dtls13_set_own_connection_id(tls13_context_t *ctx, const uint8_t *cid, uint8_t cid_len);
```

Server: use `cid` as this endpoint's connection ID. The ServerHello `connection_id` extension then carries `cid` instead of an echo of the client's value, and received records with the C bit are parsed with the length of `cid`. When the client does not offer the extension, no CID is negotiated.

- `cid`, `cid_len` (in): 1 to 32 bytes, copied.

Call after context init and before accept.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_INVALID_PARAM` for a NULL argument, a length of 0 or above 32, a client or non-DTLS 1.3 context, or once the handshake started.

### `noxtls_dtls13_last_record_is_newest`

```c
bool noxtls_dtls13_last_record_is_newest(const tls13_context_t *ctx);
```

**Returns:** `true` when the last ciphertext record consumed by the latest `noxtls_tls13_accept()` or `noxtls_tls13_recv()` call authenticated and is newer, in epoch and record number, than every record accepted before it. `false` when that call consumed no ciphertext record. A replayed or invalid record is not consumed.

This is the RFC 9146 Section 6 condition for updating the peer address. Check it before you start sending to a new source address.

### `noxtls_dtls13_send_request_connection_id`

```c
noxtls_return_t noxtls_dtls13_send_request_connection_id(tls13_context_t *ctx, uint8_t num_cids);
```

Send RequestConnectionId to ask the peer for `num_cids` new connection IDs.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED` when the context is not a connected DTLS 1.3 context; `NOXTLS_RETURN_TLS_ERROR` when no peer CID is negotiated or a request is already outstanding; `NOXTLS_RETURN_NOT_SUPPORTED` in a CNSA 2.0 mode.

### `noxtls_dtls13_send_new_connection_id`

```c
noxtls_return_t noxtls_dtls13_send_new_connection_id(tls13_context_t *ctx, const uint8_t *cid, uint8_t cid_len, uint8_t usage);
```

Send NewConnectionId with one CID that you chose.

- `cid`, `cid_len` (in): the new CID. Its length must equal the length of the current own CID. Copied.
- `usage` (in): 0 makes the CID active at once (`cid_immediate`), 1 adds it to the spare pool (`cid_spare`).

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED` when not connected; `NOXTLS_RETURN_INVALID_PARAM` for `usage` above 1 or `cid_len` above 32; `NOXTLS_RETURN_TLS_ERROR` when no own CID is negotiated, the length differs, or a NewConnectionId is still unacknowledged.

### `noxtls_dtls13_send_new_connection_ids`

```c
noxtls_return_t noxtls_dtls13_send_new_connection_ids(tls13_context_t *ctx, uint8_t num_cids, uint8_t usage);
```

Generate up to `num_cids` random CIDs of the current length and send them in one NewConnectionId message. At most `DTLS13_MAX_CID_POOL` are sent.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED`; `NOXTLS_RETURN_TLS_ERROR`.

### `noxtls_dtls13_rotate_connection_id`

```c
noxtls_return_t noxtls_dtls13_rotate_connection_id(tls13_context_t *ctx);
```

Switch to the next spare CID the peer provided, for records this endpoint sends.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED` when not a connected DTLS 1.3 context; `NOXTLS_RETURN_TIMEOUT` when the peer has provided no spare CID yet.

## Cookie exchange and stateless HelloRetryRequest

By default a NoxTLS DTLS 1.3 server answers the first ClientHello with a cookie HelloRetryRequest, which proves that the client can receive at its source address. The calls in this section let an application run that admission step itself, without a context. None of them allocates. The usage pattern is in the [DTLS 1.3 guide](../dtls13.md#single-association-servers).

### `noxtls_dtls13_set_cookie_exchange`

```c
noxtls_return_t noxtls_dtls13_set_cookie_exchange(tls13_context_t *ctx, uint8_t enabled);
```

Server: run (1, the default) or skip (0) the built-in cookie exchange. With 0, a ClientHello that needs no other HelloRetryRequest is answered with the ServerHello at once. Use 0 only when the application validates the peer address itself.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_INVALID_PARAM` for a NULL, client or non-DTLS 1.3 context, or once the handshake started.

### `noxtls_dtls13_client_hello_hash`

```c
noxtls_return_t noxtls_dtls13_client_hello_hash(const uint8_t *ch, uint32_t ch_len, uint8_t hash[32]);
```

SHA-256 over the ClientHello in a datagram, in its transcript form: message type, length and body, without `message_seq` and the fragment fields. This is the value of the synthetic `message_hash` that the binder check and the accept call take as `ch1_hash`. Only the framing is checked: one epoch-0 record with one unfragmented ClientHello.

- `ch`, `ch_len` (in): the datagram.
- `hash` (out): 32 bytes.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_INVALID_PARAM`; `NOXTLS_RETURN_BAD_DATA`.

### `noxtls_dtls13_stateless_hrr`

```c
noxtls_return_t noxtls_dtls13_stateless_hrr(const uint8_t *ch1, uint32_t ch1_len,
                                            const uint8_t *cookie, uint16_t cookie_len,
                                            uint16_t cipher_suite, uint16_t group,
                                            uint8_t *out, uint32_t cap, uint32_t *out_len);
```

Build a complete epoch-0 HelloRetryRequest datagram for a ClientHello datagram, without any context.

- `ch1`, `ch1_len` (in): datagram with exactly one unfragmented ClientHello record.
- `cookie`, `cookie_len` (in): your cookie, 1 to `NOXTLS_DTLS13_STATELESS_COOKIE_MAX` bytes. Its format and checks (expiry, address binding, single use) belong to the application.
- `cipher_suite` (in): a SHA-256 TLS 1.3 suite that the ClientHello offers.
- `group` (in): 0 for none, or a group the ClientHello lists in `supported_groups` without a key share.
- `out`, `cap` (out, in): datagram buffer. `NOXTLS_DTLS13_STATELESS_HRR_MAX(cookie_len)` bytes always suffice.
- `out_len` (out): bytes written, or the size needed when `cap` is short.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_INVALID_PARAM` for a NULL pointer, an empty or too long cookie, or a suite or group the ClientHello does not allow; `NOXTLS_RETURN_BAD_DATA` for a malformed ClientHello; `NOXTLS_RETURN_BUFFER_TOO_SMALL`.

### `noxtls_dtls13_ch2_binder_check`

```c
noxtls_return_t noxtls_dtls13_ch2_binder_check(const uint8_t *ch2, uint32_t len,
                                               const uint8_t ch1_hash[32],
                                               uint16_t cipher_suite, uint16_t group,
                                               const uint8_t *identity, uint16_t identity_len,
                                               const uint8_t *psk, uint16_t psk_len,
                                               uint8_t *scratch, uint32_t scratch_len);
```

Verify the external PSK binder of the second ClientHello over `message_hash(CH1)`, the HelloRetryRequest and the truncated second ClientHello. The HelloRetryRequest is rebuilt from the second ClientHello and from the `cipher_suite` and `group` you gave to `noxtls_dtls13_stateless_hrr()`. No context is touched and nothing is allocated.

- `ch2`, `len` (in): the second ClientHello datagram.
- `ch1_hash` (in): from `noxtls_dtls13_client_hello_hash()`, normally carried in your cookie.
- `identity`, `identity_len`, `psk`, `psk_len` (in): the PSK to check against.
- `scratch`, `scratch_len` (out, in): at least `NOXTLS_DTLS13_CH2_BINDER_SCRATCH(len, cookie length)` bytes. Wiped before the call returns.

**Returns:** `NOXTLS_RETURN_SUCCESS` when the binder verifies; `NOXTLS_RETURN_AUTH_FAILED` for a wrong binder or an identity the ClientHello does not offer; `NOXTLS_RETURN_BAD_DATA` for a malformed ClientHello (no cookie, or a suite or key share that contradicts the HelloRetryRequest); `NOXTLS_RETURN_BUFFER_TOO_SMALL`; `NOXTLS_RETURN_INVALID_PARAM`.

This check always uses the RFC 9147 `dtls13` labels. A server that admits clients with it must leave `noxtls_dtls13_set_legacy_psk_labels()` at 0.

### `noxtls_dtls13_accept_after_stateless_hrr`

```c
noxtls_return_t noxtls_dtls13_accept_after_stateless_hrr(tls13_context_t *ctx, const uint8_t ch1_hash[32],
                                                         uint16_t cipher_suite, uint16_t group,
                                                         const uint8_t *ch2, uint32_t len);
```

Server: continue a fresh DTLS 1.3 context from the second ClientHello. The context must be freshly initialized with its external PSK installed. The call seeds the transcript with `message_hash(CH1)` and the rebuilt HelloRetryRequest, then processes the second ClientHello as `noxtls_tls13_accept()` does. Because the caller verified the cookie, the peer counts as validated. Call `noxtls_tls13_accept()` for all later steps.

**Returns:** as [noxtls_tls13_accept](./tls13.md#noxtls_tls13_accept); `NOXTLS_RETURN_INVALID_PARAM` when the context is not a fresh DTLS 1.3 server context or a parameter is invalid; `NOXTLS_RETURN_BAD_DATA` for a malformed datagram.

### `noxtls_dtls13_set_hrr_observer`

```c
typedef void (*noxtls_dtls13_hrr_observer_fn)(void *arg, const uint8_t *cookie, uint16_t len);

noxtls_return_t noxtls_dtls13_set_hrr_observer(tls13_context_t *ctx, noxtls_dtls13_hrr_observer_fn fn, void *arg);
```

Client: call `fn` synchronously with the cookie of every HelloRetryRequest, before the second ClientHello is sent. `fn` receives NULL and 0 when the HelloRetryRequest carries no cookie. Pass NULL as `fn` to remove the observer. The cookie pointer is valid only during the callback.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_INVALID_PARAM` for a NULL context or a server or non-DTLS 1.3 context.

## Interoperability

### `noxtls_dtls13_set_legacy_psk_labels`

```c
noxtls_return_t noxtls_dtls13_set_legacy_psk_labels(tls13_context_t *ctx, uint8_t legacy);
```

Derive PSK binders and resumption secrets with the TLS 1.3 label prefix `tls13 ` (1), as NoxTLS did before it followed RFC 9147 Section 5.9, so that the context completes PSK handshakes with such peers. 0, the default, uses the RFC 9147 `dtls13` prefix. Every other derivation uses `dtls13` either way. Call before the handshake starts, on the client or the server.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_INVALID_PARAM` for a NULL or non-DTLS 1.3 context, a value other than 0 or 1, or once the handshake started.

## Handshake state

### `noxtls_tls13_release_handshake_state`

DTLS 1.3 keeps the handshake state after the handshake, because retransmitted flights and late epoch-2 records still need it. Call [noxtls_tls13_release_handshake_state](./tls13.md#noxtls_tls13_release_handshake_state) to free it once the association is established. A late epoch-2 record, such as a retransmitted Finished, is discarded afterwards, except by a static-memory DTLS server, which keeps its epoch-2 read key.

[noxtls_tls13_selected_psk_identity](./tls13.md#noxtls_tls13_selected_psk_identity) keeps working after the release.

## Record-level helpers

These are declared in `noxtls_tls_common.h` and are used by the library itself. Applications rarely need them.

```c
noxtls_return_t noxtls_tls13_send_dtls13_encrypted_record(tls13_context_t *ctx,
                                       int32_t use_handshake_keys,
                                       uint8_t content_type,
                                       const uint8_t *inner_plaintext,
                                       uint32_t inner_len,
                                       int32_t omit_length);
noxtls_return_t noxtls_tls13_decrypt_dtls13_record(tls13_context_t *ctx,
                                       const uint8_t *raw, uint32_t raw_len,
                                       uint8_t *out_content_type, uint8_t *out_plaintext, uint32_t *out_plaintext_len);
uint64_t noxtls_dtls13_integrity_limit(uint16_t cipher_suite);
uint32_t noxtls_tls13_dtls13_record_size(const uint8_t *raw, uint32_t raw_len, uint8_t own_connection_id_len);
```

| Function | Purpose |
|----------|---------|
| `noxtls_tls13_send_dtls13_encrypted_record()` | Send one DTLSCiphertext with the unified header and record number encryption. `omit_length` 1 omits the length field, so the record runs to the end of the datagram. |
| `noxtls_tls13_decrypt_dtls13_record()` | Decrypt one DTLSCiphertext. `raw` is the full packet. |
| `noxtls_dtls13_integrity_limit()` | Number of records that may fail authentication under one key before the connection is closed (RFC 9147 Section 4.5.3). 0 for a suite this build does not support. |
| `noxtls_tls13_dtls13_record_size()` | Byte length of the first DTLSCiphertext in `raw`, for datagrams that hold several records. 0 if invalid. |

Results of `noxtls_tls13_decrypt_dtls13_record()` that the caller must act on (RFC 9147 Sections 4.5.1 to 4.5.3):

| Code | Meaning | Action |
|------|---------|--------|
| `NOXTLS_RETURN_DTLS_RECORD_REPLAYED` | Authentic duplicate or stale record. | Discard, no alert. |
| `NOXTLS_RETURN_BAD_DATA` | Invalid record: malformed header or length, unknown CID, or an AEAD failure within the integrity limit. | Discard silently, no alert. |
| `NOXTLS_RETURN_TLS_RECORD_AUTH_FAILED` | AEAD failure beyond the integrity limit. | Close with `bad_record_mac`. |
| `NOXTLS_RETURN_TLS_ERROR` | Authentic record without a content type. | Close with `unexpected_message`. |

`noxtls_tls13_recv()` applies these rules for you.

## Invalid records and alerts

RFC 9147 (April 2022) Section 4.5.2: an invalid DTLS 1.3 record is silently discarded and the association is kept. `noxtls_tls13_recv` and the handshake functions treat every invalid record the same way: no plaintext, no alert, no change to replay or record-number state, and no effect on retransmission timers. A receive call that only discarded records returns `NOXTLS_RETURN_TIMEOUT` with a zero length, like a read that found no data.

| Record | Result |
|--------|--------|
| DTLSCiphertext that fails AEAD deprotection, in the handshake or the application epoch | Discarded and counted (Section 4.5.3) |
| Malformed unified header: wrong fixed bits, CID bit without a negotiated CID, length that overruns the datagram, too short for the record-number sample or tag, longer than 2^14 + 256 | Discarded |
| Duplicate or stale record (Section 4.5.1), records of an epoch whose keys are not installed (Sections 4.2.1, 5.8.1) | Discarded |
| DTLSPlaintext of an unexpected epoch or with an invalid length | Discarded |
| Any unprotected record other than ACK after the handshake, including a plaintext alert | Discarded |
| More deprotection failures under one read key than the AEAD integrity limit | Fatal `bad_record_mac` (20), `NOXTLS_RETURN_TLS_RECORD_AUTH_FAILED` |
| Authentic record without a content type (RFC 8446 Section 5.4) | Fatal `unexpected_message` (10) |
| Authentic but invalid handshake content, for example a legacy_cookie or a KeyUpdate during the handshake (RFC 9147 Sections 5.1, 5.3, RFC 8446 Section 6) | Fatal alert for the error |

The integrity limits (Section 4.5.3, Appendix B) are 2^36 for AES-GCM and ChaCha20-Poly1305, 2^23.5 (11863283) for AES-128-CCM and 2^7 for AES-128-CCM-8. They are set in `noxtls_tls13_config.h` (`NOXTLS_DTLS13_INTEGRITY_LIMIT_*`) and may be lowered; `noxtls_dtls13_integrity_limit()` returns the limit for a cipher suite. The count restarts when the read epoch changes.

`close_notify` is sent protected with the current write keys.

### Reading alerts

```c
noxtls_return_t noxtls_tls_get_last_alert_received(const tls_context_t *ctx, noxtls_tls_alert_info_t *alert);
noxtls_return_t noxtls_tls_get_last_alert_sent(const tls_context_t *ctx, noxtls_tls_alert_info_t *alert);
```

Pass `&ctx.base.base`. `alert->valid` is 0 until an alert was received or generated; `level` and `description` hold the RFC 8446 Section 6 AlertLevel and AlertDescription. A peer's `close_notify` makes `noxtls_tls13_recv` return success with zero bytes and reads back as level 1, description 0; a fatal alert makes it return `NOXTLS_RETURN_FAILED` and reads back as level 2 with its description, for example 20 (`bad_record_mac`) or 10 (`unexpected_message`). The accessors take any `tls_context_t`: TLS 1.3 contexts record alerts in both directions throughout the connection; TLS 1.2 and DTLS 1.2 contexts record the alerts they send and the alerts received after the handshake.

## Security notes

- Keep the cookie exchange on unless you validate the peer address yourself. Without it a server can be used to amplify traffic towards a spoofed address.
- Bind cookies to the peer address. With the built-in exchange, call `noxtls_dtls_set_peer_identity()` for each peer. With your own cookies, include the address in the cookie.
- Update the peer address only when `noxtls_dtls13_last_record_is_newest()` returns `true`.
- Use legacy PSK labels only for the time it takes to upgrade old peers.

## See also

- [DTLS 1.3 guide](../dtls13.md)
- [DTLS common API](./dtls.md)
- [TLS 1.3 API](./tls13.md)
- [Pre-shared keys](../guides/psk.md)
