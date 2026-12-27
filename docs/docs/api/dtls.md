---
sidebar_position: 17
title: DTLS
description: "NoxTLS DTLS common API reference: base context, MTU, retransmission, anti-amplification, cookies, replay protection and flight handling for DTLS 1.2 and 1.3."
keywords:
  - noxtls
  - dtls api
  - rfc 6347
  - rfc 9147
  - udp tls
---

# DTLS

Datagram TLS common definitions and base context used by DTLS 1.2 and 1.3. Header: `noxtls_dtls_common.h`. TLS 1.2 and 1.3 datagram operation use [tls12_context_t](./tls12#tls12_context_t) and [tls13_context_t](./tls13#tls13_context_t) initialized with [noxtls_dtls12_context_init](./dtls12#noxtls_dtls12_context_init) and [noxtls_dtls13_context_init](./dtls13#noxtls_dtls13_context_init) respectively.

## Constants

- **DTLS versions:** `DTLS_VERSION_1_0` (0xFEFF), `DTLS_VERSION_1_2` (0xFEFD), `DTLS_VERSION_1_3` (0xFEFC); `DTLS_1_3_LEGACY_RECORD_VERSION` (0xFEFD).
- **DTLS 1.3 unified header (RFC 9147):** `DTLS13_UNIFIED_FIXED_BITS`, `DTLS13_UNIFIED_CID_BIT`, `DTLS13_UNIFIED_S_BIT`, `DTLS13_UNIFIED_L_BIT`, `DTLS13_UNIFIED_EPOCH_MASK`, `DTLS13_UNIFIED_MIN_HEADER`, `DTLS13_UNIFIED_HEADER_WITH_LEN`, `DTLS13_RECORD_NUMBER_ENC_LEN`.
- **Record header:** `DTLS_RECORD_TYPE_OFFSET`, `DTLS_RECORD_VERSION_OFFSET`, `DTLS_RECORD_EPOCH_OFFSET`, `DTLS_RECORD_SEQUENCE_OFFSET`, `DTLS_RECORD_LENGTH_OFFSET`, `DTLS_RECORD_DATA_OFFSET`, `DTLS_RECORD_HEADER_SIZE` (13).
- **Handshake:** `DTLS_HANDSHAKE_HELLO_VERIFY_REQUEST`, handshake header offsets, `DTLS_HANDSHAKE_BODY_OFFSET`, `DTLS_HANDSHAKE_HEADER_SIZE`.
- **Sizes:** `DTLS_MAX_FRAGMENT_SIZE` (1500), `DTLS_MIN_FRAGMENT_SIZE` (256), `DTLS_MAX_HANDSHAKE_SIZE`, `DTLS_REPLAY_WINDOW_SIZE`, `DTLS_MAX_ACK_RANGES`.
- **Epochs:** `DTLS_EPOCH_UNENCRYPTED` (0), `DTLS_EPOCH_ENCRYPTED` (1), `DTLS_EPOCH_APPLICATION` (2).

## Types

### dtls_record_t

DTLS record: `type`, `version`, `epoch`, `sequence_number` (48-bit as 64-bit), `length`, `data`.

### dtls_handshake_fragment_t

Handshake fragment: `msg_type`, `length`, `message_seq`, `fragment_offset`, `fragment_length`, `data`.

### dtls_replay_window_t

Replay protection: `window_bitmap`, `last_seq`.

### dtls_context_t

DTLS base context: contains [tls_context_t](./tls#tls_context_t) plus epoch, read/write sequence numbers, DTLS message sequence, MTU, max fragment size, anti-amplification factor, replay window, handshake reassembly buffer, flight buffer for retransmission, ACK state, retransmit timeout/backoff, and cookie. Initialized with [noxtls_dtls_context_init](#noxtls_dtls_context_init), freed with [noxtls_dtls_context_free](#noxtls_dtls_context_free). **tls12_context_t** and **tls13_context_t** use this as their `base` (e.g. `ctx->base`).

## API

### Context

### `noxtls_dtls_context_init`

```c
noxtls_return_t noxtls_dtls_context_init(dtls_context_t *ctx, tls_role_t role, uint16_t version);
```

Initialize DTLS base context. Usually you use [noxtls_dtls12_context_init](./dtls12#noxtls_dtls12_context_init) or [noxtls_dtls13_context_init](./dtls13#noxtls_dtls13_context_init) instead, which set up the version-specific context including this base.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED`.

### `noxtls_dtls_context_free`

```c
noxtls_return_t noxtls_dtls_context_free(dtls_context_t *ctx);
```

Free DTLS base context. Prefer [noxtls_tls12_context_free](./tls12#noxtls_tls12_context_free) or [noxtls_tls13_context_free](./tls13#noxtls_tls13_context_free) when using the full TLS 1.2/1.3 DTLS stack.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`.

### Configuration

### `noxtls_dtls_set_mtu`

```c
noxtls_return_t noxtls_dtls_set_mtu(dtls_context_t *ctx, uint16_t mtu);
```

Set MTU for fragmentation (e.g. 1500). Call before handshake.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL` for a NULL context or an MTU of 0. The default MTU is 1500.

### `dtls_set_retransmit`

```c
noxtls_return_t dtls_set_retransmit(dtls_context_t *ctx, uint32_t timeout_ms, uint32_t backoff_ms, uint32_t max_attempts);
```

Set retransmission parameters: initial timeout, backoff multiplier (per mille, 2000 = 2x), and the maximum number of retransmissions of one flight.

The attempt budget (default 4) covers every retransmission of the current flight, both timer driven and those triggered when the peer repeats its previous flight, across receive calls. It restarts when a new flight is sent or the peer's flight advances (the next expected handshake message changes). When it is used up nothing more is sent for that flight and the receive path returns `NOXTLS_RETURN_TIMEOUT`, so a datagram that is lost every time ends the handshake instead of keeping both endpoints retransmitting. (Earlier releases applied the limit per receive call.) A DTLS 1.2 retransmission is triggered by the peer only when it repeats the last message of its previous flight, not when it repeats the flight currently being received.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_INVALID_PARAM` when any of the three values is 0. Defaults: 1000 ms initial timer, 4 attempts. The backed-off timer is capped at 60 seconds.

### `noxtls_dtls_set_anti_amplification_limit`

```c
noxtls_return_t noxtls_dtls_set_anti_amplification_limit(dtls_context_t *ctx, uint8_t factor);
```

Set anti-amplification limit (RFC 6347). Call before handshake on server. Until the client address is validated (cookie), the server sends at most `factor` times the bytes it received; retransmissions count against the same limit. A DTLS 1.2 HelloVerifyRequest is not retransmitted on a timer (RFC 6347 section 4.2.1); it is sent again only when the client repeats its ClientHello.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`. The default factor is 3.

### `noxtls_dtls_set_ack_range_limit`

```c
noxtls_return_t noxtls_dtls_set_ack_range_limit(dtls_context_t *ctx, uint8_t max_ranges);
```

Set maximum ACK ranges for DTLS 1.3 ACK handling.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL` for a NULL context or a limit of 0. Values above `DTLS_MAX_ACK_RANGES` (32) are clamped.

### Record layer

### `noxtls_dtls_send_record`

```c
noxtls_return_t noxtls_dtls_send_record(dtls_context_t *ctx, uint8_t type, const uint8_t *data, uint32_t len);
```

Send one DTLS record (type and payload). Used internally by the TLS 1.2/1.3 DTLS implementations.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_INVALID_PARAM`; `NOXTLS_RETURN_FAILED`; `NOXTLS_RETURN_NOT_ENOUGH_MEMORY`; `NOXTLS_RETURN_TIMEOUT`.

### `noxtls_dtls_recv_record`

```c
noxtls_return_t noxtls_dtls_recv_record(dtls_context_t *ctx, dtls_record_t *record);
```

Receive one DTLS record into `record`. Used internally.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_TIMEOUT` when no datagram is available or every record examined was discarded; `NOXTLS_RETURN_FAILED` on a transport error; `NOXTLS_RETURN_NOT_ENOUGH_MEMORY`.

### Handshake fragmentation

### `dtls_send_handshake_fragment`

```c
noxtls_return_t dtls_send_handshake_fragment(dtls_context_t *ctx, uint8_t msg_type, const uint8_t *data, uint32_t len, uint16_t message_seq);
```

Send a handshake fragment. Used internally.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED`; `NOXTLS_RETURN_NOT_ENOUGH_MEMORY`.

### `noxtls_dtls_recv_handshake_fragment`

```c
noxtls_return_t noxtls_dtls_recv_handshake_fragment(dtls_context_t *ctx, dtls_handshake_fragment_t *fragment);
```

Receive a handshake fragment. Used internally.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_INVALID_PARAM`; `NOXTLS_RETURN_FAILED`; `NOXTLS_RETURN_NOT_ENOUGH_MEMORY`.

### `noxtls_dtls_reassemble_handshake`

```c
noxtls_return_t noxtls_dtls_reassemble_handshake(dtls_context_t *ctx, dtls_handshake_fragment_t *fragment, uint8_t **complete_msg, uint32_t *complete_len);
```

Reassemble fragments into a complete handshake message. Caller must free `*complete_msg` when done (if allocated by this function).

**Returns:** `NOXTLS_RETURN_SUCCESS` when a message is complete; `NOXTLS_RETURN_TIMEOUT` when more fragments are needed; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_INVALID_PARAM`; `NOXTLS_RETURN_FAILED`; `NOXTLS_RETURN_NOT_ENOUGH_MEMORY`; `NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER`.

### Replay protection

### `noxtls_dtls_check_replay`

```c
noxtls_return_t noxtls_dtls_check_replay(const dtls_context_t *ctx, uint64_t sequence_number);
```

Check if sequence number is within replay window (reject duplicates). Used internally.

**Returns:** `NOXTLS_RETURN_SUCCESS` when the record is new; `NOXTLS_RETURN_FAILED` for a duplicate or a record older than the window; `NOXTLS_RETURN_NULL`.

### `noxtls_dtls_update_replay_window`

```c
noxtls_return_t noxtls_dtls_update_replay_window(dtls_context_t *ctx, uint64_t sequence_number);
```

Update replay window after accepting a record. Used internally. DTLS 1.2 records of a protected epoch enter the window only after their MAC or AEAD tag verified (RFC 6347 section 4.1.2.6); epoch 0 records, which carry no protection, enter it on receipt.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`.

### Cookie (Hello Verify Request)

### `noxtls_dtls_generate_cookie`

```c
noxtls_return_t noxtls_dtls_generate_cookie(dtls_context_t *ctx, const uint8_t *client_hello, uint32_t client_hello_len, uint8_t *cookie, uint32_t *cookie_len);
```

Generate a cookie for Hello Verify Request. Server uses this to validate client address before committing state. The cookie is an HMAC over the peer identity set with [noxtls_dtls_set_peer_identity](#noxtls_dtls_set_peer_identity) (if any) and the ClientHello. The record layer has no access to the source address, so without a peer identity the cookie only proves that some client could receive the HelloVerifyRequest sent through this context: use one context per peer address (a connected socket, or a context created per source address), or set the peer identity.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_INVALID_PARAM`; `NOXTLS_RETURN_FAILED`.

### `noxtls_dtls_verify_cookie`

```c
noxtls_return_t noxtls_dtls_verify_cookie(const dtls_context_t *ctx, const uint8_t *cookie, uint32_t cookie_len);
```

Verify cookie from client's second Client Hello. Used internally. The cookie is accepted only while the peer identity equals the one it was issued to.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_FAILED` when the cookie does not verify; `NOXTLS_RETURN_NULL`.

### `noxtls_dtls_set_peer_identity`

```c
noxtls_return_t noxtls_dtls_set_peer_identity(dtls_context_t *ctx, const uint8_t *identity, uint32_t identity_len);
```

Bind the server's cookies to the transport address of the current peer (RFC 6347 section 4.2.1, RFC 9147 section 5.1). Pass a fixed encoding of the datagram's source address, for example the 4- or 16-byte IP address followed by the 2-byte UDP port (at most `DTLS_PEER_IDENTITY_MAX_LEN`, 32 bytes), before the context processes that peer's datagrams, and update it whenever the context is fed datagrams from another source. The identity is mixed into each cookie issued, and a cookie verifies only while the identity is unchanged, so a cookie obtained from one address cannot validate a ClientHello spoofed from another address. Call on `&ctx.base` of a DTLS 1.2 or DTLS 1.3 server context; `identity_len` 0 clears it (the default: cookies are not address-bound).

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL` for a NULL context or identity; `NOXTLS_RETURN_INVALID_PARAM` when `identity_len` exceeds 32.

### `noxtls_dtls_mark_validated`

```c
void noxtls_dtls_mark_validated(dtls_context_t *ctx);
```

Mark peer as validated (e.g. after cookie verification). Used internally.

## Flight, datagram and epoch helpers

These functions are declared in `noxtls_dtls_common.h`. Except for the first three, they are used by the TLS 1.2 and TLS 1.3 engines and are listed for completeness.

### `noxtls_dtls_set_flight_buffer`

```c
noxtls_return_t noxtls_dtls_set_flight_buffer(dtls_context_t *ctx, uint8_t *buffer, uint32_t capacity);
```

Give the context a caller-owned buffer for the retransmission flight, in place of heap storage. The buffer is borrowed until the context is freed. Pass NULL with capacity 0 to return to heap storage. Call before the handshake.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_INVALID_PARAM` when exactly one of `buffer` and `capacity` is zero.

### `noxtls_dtls_inject_datagram`

```c
noxtls_return_t noxtls_dtls_inject_datagram(dtls_context_t *ctx, const uint8_t *dgram, uint32_t len);
```

Queue a datagram that the application already received. The next receive reads it first, exactly as if the transport had returned it. Use it to hand over a datagram the application inspected, such as the second ClientHello after a stateless HelloRetryRequest.

- `dgram`, `len` (in): the datagram, copied. `len` is at least `DTLS_RECORD_HEADER_SIZE` and at most `noxtls_dtls_datagram_max(ctx)`.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_INVALID_PARAM` for a length out of range; `NOXTLS_RETURN_BAD_STATE` when unread datagram bytes are pending; `NOXTLS_RETURN_NOT_ENOUGH_MEMORY`.

### `noxtls_dtls_datagram_max`

```c
uint32_t noxtls_dtls_datagram_max(const dtls_context_t *ctx);
```

**Returns:** the largest datagram the context reads: its record budget plus `DTLS_MAX_RECORD_EXPANSION` (54), or `DTLS_MAX_RECORD_DATAGRAM` without a record budget. Size your receive buffer with it.

### Other helpers

```c
int noxtls_dtls_anti_amp_allows(const dtls_context_t *ctx, uint32_t len);
uint8_t noxtls_dtls_flight_acked(const dtls_context_t *ctx);
noxtls_return_t noxtls_dtls_send_protected_record(dtls_context_t *ctx, uint8_t type,
                                                  const uint8_t *plaintext, uint32_t len);
uint64_t noxtls_dtls_record_seq64(uint16_t epoch, uint64_t sequence_number);
void noxtls_dtls_next_write_epoch(dtls_context_t *ctx);
void noxtls_dtls_next_read_epoch(dtls_context_t *ctx);
noxtls_return_t noxtls_dtls_retransmit_flight(dtls_context_t *ctx);
noxtls_return_t noxtls_dtls_answer_repeated_flight(dtls_context_t *ctx);
void noxtls_dtls_flight_reset(dtls_context_t *ctx);
noxtls_return_t noxtls_dtls_buffer_handshake(dtls_context_t *ctx,
    const uint8_t *inner, uint32_t length);
void noxtls_dtls_flight_peer_progress(dtls_context_t *ctx);
noxtls_return_t noxtls_dtls_take_queued_handshake(dtls_context_t *ctx, uint8_t *msg_type,
                                                  uint8_t **complete_msg, uint32_t *complete_len);
void noxtls_dtls_reassembly_discard(dtls_context_t *ctx);
```

| Function | Purpose |
|----------|---------|
| `noxtls_dtls_anti_amp_allows()` | 1 when sending `len` more bytes stays within the anti-amplification limit. |
| `noxtls_dtls_flight_acked()` | 1 when the peer acknowledged the whole current flight (DTLS 1.3). |
| `noxtls_dtls_send_protected_record()` | DTLS 1.2: protect a plaintext under the current write epoch and send it. The plaintext is kept in the flight so that a retransmission is protected again with a new sequence number (RFC 6347 Section 4.2.4). |
| `noxtls_dtls_record_seq64()` | DTLS 1.2 64-bit sequence number for the MAC or AEAD input: 16-bit epoch followed by the 48-bit sequence number. |
| `noxtls_dtls_next_write_epoch()`, `noxtls_dtls_next_read_epoch()` | DTLS 1.2: switch to the next epoch after ChangeCipherSpec was sent or received. |
| `noxtls_dtls_retransmit_flight()` | Retransmit the buffered flight now. Returns `NOXTLS_RETURN_TIMEOUT` when the attempt budget is used up. |
| `noxtls_dtls_answer_repeated_flight()` | DTLS 1.3: answer a retransmission of the peer's previous flight (RFC 9147 Section 5.8.1). Resends at most once per base timeout and does not use the timer's attempt budget. |
| `noxtls_dtls_flight_reset()` | Forget the buffered flight, because the peer's next flight has arrived. |
| `noxtls_dtls_buffer_handshake()` | DTLS 1.3: keep an encrypted handshake inner plaintext in the flight for retransmission. |
| `noxtls_dtls_flight_peer_progress()` | Note that a message of the peer's next flight arrived. |
| `noxtls_dtls_take_queued_handshake()` | Deliver a complete, previously queued handshake message whose `message_seq` is next. |
| `noxtls_dtls_reassembly_discard()` | DTLS 1.3: drop queued and partially reassembled fragments when read keys are first installed, so that unprotected bytes never complete an authenticated message. |

## Minimal example

A fragment that configures the datagram layer of a DTLS 1.3 server context. `ctx` is a `tls13_context_t` from `noxtls_dtls13_context_init()`. `peer_addr` holds the peer's address and port in a fixed encoding.

```c
/* Fragment */
(void)noxtls_tls_set_time_callback(&ctx.base.base, now_ms_cb);
(void)noxtls_dtls_set_mtu(&ctx.base, 1200U);
(void)dtls_set_retransmit(&ctx.base, 1000U, 2000U, 5U);      /* 1 s, doubling, 5 attempts */
(void)noxtls_dtls_set_anti_amplification_limit(&ctx.base, 3U);
rc = noxtls_dtls_set_peer_identity(&ctx.base, peer_addr, peer_addr_len);
```

## Using DTLS 1.2 or 1.3

- **DTLS 1.2:** Use [noxtls_dtls12_context_init](./dtls12#noxtls_dtls12_context_init), then [noxtls_dtls_set_mtu](#noxtls_dtls_set_mtu), [dtls_set_retransmit](#dtls_set_retransmit), and optionally [noxtls_dtls_set_anti_amplification_limit](#noxtls_dtls_set_anti_amplification_limit). Call [noxtls_tls12_connect](./tls12#noxtls_tls12_connect) or [noxtls_tls12_accept](./tls12#noxtls_tls12_accept) and then [noxtls_tls12_send](./tls12#noxtls_tls12_send) / [noxtls_tls12_recv](./tls12#noxtls_tls12_recv).
- **DTLS 1.3:** Use [noxtls_dtls13_context_init](./dtls13#noxtls_dtls13_context_init), set DTLS options on the base, then [noxtls_tls13_connect](./tls13#noxtls_tls13_connect) or [noxtls_tls13_accept](./tls13#noxtls_tls13_accept) and [noxtls_tls13_send](./tls13#noxtls_tls13_send) / [noxtls_tls13_recv](./tls13#noxtls_tls13_recv). Connection ID and unified header are handled by the TLS 1.3 implementation.

## See also

- [DTLS 1.2](./dtls12.md), [DTLS 1.3](./dtls13.md)
- [DTLS 1.3 guide](../dtls13.md)
- [Return codes](./return_codes.md)
