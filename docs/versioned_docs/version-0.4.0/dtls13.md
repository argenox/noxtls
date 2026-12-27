---
sidebar_position: 8
title: "DTLS 1.3"
description: How to run DTLS 1.3 with NoxTLS over UDP, including datagram callbacks, retransmission timing, cookies, connection IDs and single-association servers.
keywords:
  - noxtls
  - dtls 1.3
  - rfc 9147
  - udp tls
  - connection id
---

# DTLS 1.3

DTLS 1.3 brings the TLS 1.3 handshake model to datagram transports such as UDP. NoxTLS exposes DTLS 1.3 through the TLS 1.3 context and send/receive APIs, with DTLS-specific record handling, retransmission, replay protection, ACKs, and Connection ID support underneath.

Use [noxtls_dtls13_context_init](./api/dtls13.md#noxtls_dtls13_context_init) to initialize a [tls13_context_t](./api/tls13.md#tls13_context_t) for datagram operation, then configure the shared [DTLS API](./api/dtls.md) before calling the normal TLS 1.3 client or server handshake functions.

## Features

| Area | Support |
|------|---------|
| Handshake | TLS 1.3 client and server handshake over datagram records |
| Key schedule | DTLS 1.3 HKDF labels using the `dtls13` prefix (RFC 9147 Section 5.9), PSK binders and resumption secrets included; DTLS 1.3 peers that derived binders with `tls13 ` labels (NoxTLS before this change) cannot complete a PSK handshake with this version |
| Record layer | RFC 9147 unified header with optional length and Connection ID fields |
| Record number protection | Truncated wire sequence numbers with full number reconstruction |
| AEAD protection | TLS 1.3 AEAD ciphers over DTLS epochs |
| ACK handling | ACK record parsing, ACK range tracking, and retransmission suppression |
| Loss recovery | Flight buffering, retransmission timers, RTT estimation, and final ACK retention |
| Fragmentation | MTU-aware handshake fragmentation and reassembly |
| Replay protection | Per-epoch replay windows for received records |
| Connection ID | RequestConnectionId and NewConnectionId support in the TLS 1.3 implementation |
| KeyUpdate | Independent read and write epoch tracking during application traffic |
| Anti-amplification | Configurable server-side response limits until the peer is validated |

## Typical setup

The example is a complete translation unit for a DTLS 1.3 server that serves one peer on a connected UDP socket and authenticates with an external PSK. A certificate-based server sets `ctx->server_cert` and a private key instead of the PSK, exactly as for TLS 1.3.

```c
#include "noxtls_common.h"
#include "noxtls_tls_common.h"
#include "noxtls_dtls_common.h"
#include "noxtls_tls13.h"

/* One datagram per call. recv returns 0 when nothing arrived within its timeout. */
extern int32_t udp_send_cb(void *user, const uint8_t *data, uint32_t len);
extern int32_t udp_recv_cb(void *user, uint8_t *data, uint32_t len);
extern uint64_t now_ms_cb(void *user);              /* monotonic milliseconds */

noxtls_return_t dtls13_serve_one(tls13_context_t *ctx, void *udp,
                                 const uint8_t *peer_addr, uint32_t peer_addr_len,
                                 const uint8_t *identity, uint16_t identity_len,
                                 const uint8_t *key, uint16_t key_len,
                                 uint32_t max_polls)
{
    uint8_t buf[512];
    uint32_t len = sizeof(buf);
    noxtls_return_t rc = noxtls_dtls13_context_init(ctx, TLS_ROLE_SERVER);

    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    (void)noxtls_tls_set_io_callbacks(&ctx->base.base, udp_send_cb, udp_recv_cb, udp);
    (void)noxtls_tls_set_time_callback(&ctx->base.base, now_ms_cb);
    (void)noxtls_dtls_set_mtu(&ctx->base, 1200U);
    (void)dtls_set_retransmit(&ctx->base, 1000U, 2000U, 5U);   /* 1 s, doubling, 5 attempts */

    /* Bind the cookie to the peer address so that it cannot be replayed from another one. */
    (void)noxtls_dtls_set_peer_identity(&ctx->base, peer_addr, peer_addr_len);

    rc = tls13_set_external_psk(ctx, identity, identity_len, key, key_len,
                                TLS13_PSK_KE_MODE_PSK_DHE_KE);

    /* Handshake: TIMEOUT means "no datagram yet", so poll again until your deadline. */
    while (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_tls13_accept(ctx);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            break;
        }
        if ((rc == NOXTLS_RETURN_TIMEOUT) && (max_polls > 0U)) {
            max_polls -= 1U;
            rc = NOXTLS_RETURN_SUCCESS;
        }
    }

    /* Echo one message. */
    while (rc == NOXTLS_RETURN_SUCCESS) {
        len = sizeof(buf);
        rc = noxtls_tls13_recv(ctx, buf, &len);
        if ((rc == NOXTLS_RETURN_TIMEOUT) && (max_polls > 0U)) {
            max_polls -= 1U;
            rc = NOXTLS_RETURN_SUCCESS;
            continue;
        }
        if ((rc == NOXTLS_RETURN_SUCCESS) && (len > 0U)) {
            rc = noxtls_tls13_send(ctx, buf, len);
            break;
        }
    }

    (void)noxtls_tls13_close(ctx);
    (void)noxtls_tls13_context_free(ctx);
    return rc;
}
```

A client is the same with `TLS_ROLE_CLIENT` and [noxtls_tls13_connect](./api/tls13.md#noxtls_tls13_connect). A complete client is in the [DTLS 1.3 API reference](./api/dtls13.md#minimal-example).

## Datagram callbacks and timing

The callbacks have the same signatures as for TLS, with datagram semantics:

| Callback | Contract |
|----------|----------|
| Send | Send `len` bytes as one datagram. Return `len`, or a negative value on error. |
| Receive | Return one whole datagram, at most `len` bytes. Return 0 when no datagram arrived within your receive timeout. Return a negative value on error. |
| Time | Return monotonic milliseconds. Set it with `noxtls_tls_set_time_callback()`. |

Retransmission is driven by the receive callback returning 0:

1. When a flight is outstanding and the receive callback returns 0, the library reads the time callback.
2. If the retransmission timer has not expired, the call returns `NOXTLS_RETURN_TIMEOUT`. Call the handshake function again.
3. If it has expired, the library resends the flight, backs the timer off and waits again.
4. After `max_attempts` unanswered retransmissions the library stops resending and keeps returning `NOXTLS_RETURN_TIMEOUT`. It does not close the association. Your own handshake deadline ends it.

Choose a receive timeout that is shorter than the retransmission timer, for example 100 to 250 ms for a 1 second timer, so that the timer is checked often enough. Without a time callback the library cannot measure elapsed time, and every 0 return from the receive callback counts as an expired timer.

`dtls_set_retransmit(&ctx->base, timeout_ms, backoff, max_attempts)` sets the initial timer, the back-off factor in thousandths (2000 doubles the timer) and the attempt budget. The defaults are 1000 ms and 4 attempts. The backed-off timer is capped at 60 seconds. With DTLS 1.3 ACKs the timer adapts to the measured round-trip time.

Source: `dtls_read_datagram()` in `noxtls-lib/tls/noxtls_dtls_common.c`.

Size the receive buffer of your callback for the largest datagram: `noxtls_dtls_datagram_max(&ctx->base)` returns it.

## Single-association servers

A server that holds one association at a time and admits clients itself (for example a
device that must not lose its current session to a stray ClientHello) can take the
admission decision outside the context. The calls are in `noxtls_tls13.h`; none of them
allocates.

| Call | Purpose | Reference |
|------|---------|-----------|
| `noxtls_dtls13_set_own_connection_id()` | Server: send its own CID in the ServerHello instead of echoing the client's; incoming records are parsed with its length | RFC 9146 Section 3, RFC 9147 Sections 4 and 9 |
| `noxtls_dtls13_last_record_is_newest()` | After `accept`/`recv`: the last record authenticated and is newer in epoch and record number than any before (the condition for a peer address update) | RFC 9146 Section 6 |
| `noxtls_dtls13_set_cookie_exchange()` | Server: skip the NoxTLS cookie HelloRetryRequest, so a ClientHello is answered with the ServerHello at once | RFC 9147 Section 5.1 |
| `noxtls_dtls13_client_hello_hash()` | SHA-256 of a ClientHello datagram as the transcript's `message_hash` holds it | RFC 8446 Section 4.4.1, RFC 9147 Section 5.2 |
| `noxtls_dtls13_stateless_hrr()` | Build a HelloRetryRequest datagram with a cookie, without a context | RFC 9147 Section 5.1, RFC 8446 Sections 4.1.4 and 4.2.2 |
| `noxtls_dtls13_ch2_binder_check()` | Verify the second ClientHello's PSK binder over `message_hash(CH1)`, the HelloRetryRequest and CH2, in caller scratch | RFC 8446 Sections 4.2.11.2 and 4.4.1 |
| `noxtls_dtls13_accept_after_stateless_hrr()` | Continue a fresh server context from the second ClientHello | RFC 8446 Section 4.1.4 |
| `noxtls_dtls13_set_hrr_observer()` | Client: see the cookie of a HelloRetryRequest before the second ClientHello is sent | RFC 9147 Section 5.1 |
| `noxtls_tls13_release_handshake_state()` | Release the handshake state of a connected context now; traffic keys and `exporter_master_secret` stay | RFC 8446 Section 7.5 |
| `noxtls_tls13_selected_psk_identity()` | The selected PSK identity, before and after the release | RFC 8446 Section 4.2.11 |
| `noxtls_dtls13_set_legacy_psk_labels()` | Binders and resumption secrets with the pre-RFC 9147 `tls13 ` labels, for NoxTLS peers built before them (not for the stateless binder check) | RFC 9147 Section 5.9 |
| `noxtls_dtls13_context_init_static_record()` | Static memory: record buffers sized for a smaller record budget than `NOXTLS_TLS_MAX_RECORD_SIZE` (see Static Memory) | RFC 8449 |

The stateless HelloRetryRequest is a function of the echoed `legacy_session_id`, the
cookie, the cipher suite (a SHA-256 TLS 1.3 suite) and the group (0 for none), so the
binder check and the accept rebuild it from the second ClientHello: pass them the same
suite and group as `noxtls_dtls13_stateless_hrr()`. The cookie format and its checks
(expiry, address binding, single use) belong to the application.

```c
/* Fragment: return values of the first two calls are not checked here for brevity. */
/* First ClientHello (no cookie): answer statelessly. */
noxtls_dtls13_client_hello_hash(ch1, ch1_len, ch1_hash);
/* ... build a cookie that carries ch1_hash and binds the peer address ... */
noxtls_dtls13_stateless_hrr(ch1, ch1_len, cookie, cookie_len, suite, 0U, hrr, sizeof(hrr), &hrr_len);

/* Second ClientHello: check the cookie, then the binder, then hand it to a fresh context. */
if(noxtls_dtls13_ch2_binder_check(ch2, ch2_len, ch1_hash, suite, 0U, identity, identity_len,
                                  psk, psk_len, scratch, sizeof(scratch)) == NOXTLS_RETURN_SUCCESS) {
    noxtls_dtls13_set_own_connection_id(&ctx, cid, sizeof(cid));
    rc = noxtls_dtls13_accept_after_stateless_hrr(&ctx, ch1_hash, suite, 0U, ch2, ch2_len);
    /* then noxtls_tls13_accept(&ctx) until connected, as usual */
}
```

## API references

- [DTLS common API](./api/dtls.md): MTU, retransmission, ACK limits, cookies, replay helpers, and base context.
- [DTLS 1.3 API](./api/dtls13.md): DTLS 1.3 initialization and the TLS 1.3 APIs used with datagram transport.
- [TLS 1.3 API](./api/tls13.md): handshake, data, PSK, 0-RTT, session tickets, ALPN, SNI, and certificate APIs.
