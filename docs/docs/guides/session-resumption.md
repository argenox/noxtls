---
title: "Session resumption and 0-RTT"
description: Resume TLS 1.3 and TLS 1.2 sessions in NoxTLS, store client sessions safely, size the server stores, and decide whether to enable 0-RTT early data.
keywords:
  - noxtls
  - session resumption
  - session ticket
  - 0-rtt
  - early data
---

# Session resumption and 0-RTT

Resumption lets a client that connected before skip the certificate exchange on its next connection. On a small device this saves the most expensive part of the handshake: no certificate chain to receive, parse and verify, and no signature to check.

## Summary

| | TLS 1.3 and DTLS 1.3 | TLS 1.2 |
|-|----------------------|---------|
| Mechanism | NewSessionTicket and a resumption PSK | Session ID cache and RFC 5077 tickets |
| Client state | In the context. Export it with `noxtls_tls13_session_export()`. | One process-global client session |
| Server state | Process-global ticket store, `NOXTLS_TLS13_PSK_TICKET_STORE_MAX` entries (default 64) | Process-global caches: `NOXTLS_TLS12_SESSION_CACHE_SIZE` (16) and `NOXTLS_TLS12_TICKET_CACHE_SIZE` (32) |
| Ticket lifetime | 86400 seconds | 86400 seconds |
| 0-RTT | Optional, server opt-in | Not available |

## TLS 1.3 client

### How the client gets a ticket

The server sends NewSessionTicket after the handshake. The client processes it while it reads application data, so the ticket exists only after at least one `noxtls_tls13_recv()` call has consumed it. `noxtls_tls13_session_export()` returns `NOXTLS_RETURN_FAILED` until then.

The client keeps one ticket per context. It stores a ticket only when the ticket identity and the ticket nonce are each at most 32 bytes. A larger ticket is valid on the wire and is skipped without error, and the next connection is a full handshake. Tickets from a NoxTLS server are 16 bytes and always fit. Tickets from other server implementations are often larger than 32 bytes.

A ticket with `ticket_lifetime` 0 is discarded. A lifetime above 604800 seconds (7 days) is a protocol error. In CNSA 2.0 strict mode the client never stores a ticket.

Source: the NewSessionTicket handler and `noxtls_tls13_session_export()` in `noxtls-lib/tls/noxtls_tls13.c`.

### Export, store, import

`noxtls_tls13_session_t` is a plain structure of 140 bytes on a 64-bit host. It holds the ticket identity, the nonce, the resumption PSK, `ticket_age_add` and the cipher suite. Copy it wherever you keep state between connections.

This is a complete translation unit. `send_cb` and `recv_cb` are your transport callbacks.

```c
#include <string.h>
#include "noxtls_common.h"
#include "noxtls_tls_common.h"
#include "noxtls_tls13.h"

extern int32_t send_cb(void *user, const uint8_t *data, uint32_t len);
extern int32_t recv_cb(void *user, uint8_t *data, uint32_t len);

/* Application storage for one session. Treat it as a secret. */
static noxtls_tls13_session_t saved_session;
static int have_saved_session;

noxtls_return_t request_with_resumption(tls13_context_t *ctx, void *transport, const char *host,
                                        const uint8_t *req, uint32_t req_len,
                                        uint8_t *resp, uint32_t *resp_len)
{
    noxtls_return_t rc = noxtls_tls13_context_init(ctx, TLS_ROLE_CLIENT);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    (void)noxtls_tls_set_io_callbacks(&ctx->base.base, send_cb, recv_cb, transport);
    ctx->server_name = (const uint8_t *)host;
    ctx->server_name_len = (uint16_t)strlen(host);

    /* Offer the saved ticket. Import must happen before the handshake starts. */
    if (have_saved_session != 0) {
        if (noxtls_tls13_session_import(ctx, &saved_session) != NOXTLS_RETURN_SUCCESS) {
            have_saved_session = 0;     /* unusable: fall back to a full handshake */
        }
    }

    rc = noxtls_tls13_connect(ctx);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        /* ctx->psk_in_use is 1 when the server accepted the ticket. */
        rc = noxtls_tls13_send(ctx, req, req_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        /* Reading application data also processes NewSessionTicket. */
        rc = noxtls_tls13_recv(ctx, resp, resp_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        /* A ticket is used once. Save the replacement, or forget the old one. */
        if (noxtls_tls13_session_export(ctx, &saved_session) == NOXTLS_RETURN_SUCCESS) {
            have_saved_session = 1;
        } else {
            memset(&saved_session, 0, sizeof(saved_session));
            have_saved_session = 0;
        }
        (void)noxtls_tls13_close(ctx);
    }
    (void)noxtls_tls13_context_free(ctx);
    return rc;
}
```

Return codes:

| Function | Code | Meaning |
|----------|------|---------|
| `noxtls_tls13_session_export()` | `NOXTLS_RETURN_NULL` | `ctx` or `session` is NULL. |
| | `NOXTLS_RETURN_FAILED` | The context is a server, or it holds no ticket. |
| `noxtls_tls13_session_import()` | `NOXTLS_RETURN_NULL` | `ctx` or `session` is NULL. |
| | `NOXTLS_RETURN_INVALID_PARAM` | The context is not a client in `TLS_STATE_INIT`, a length is out of range, the cipher suite is not a TLS 1.3 suite of this build, or the PSK length does not match the suite hash. |

### What happens when the server declines

By default the client sends a key share together with the ticket, so a server that does not recognise the ticket continues with a full handshake in the same round trip. The client then verifies the server certificate as usual. Resumption never weakens the fallback path. Your trust anchors must still be installed.

### Storing the session

The resumption PSK in `noxtls_tls13_session_t` lets its holder resume as you. Handle it like a key.

- Keep it in RAM when possible. If you write it to flash, encrypt it or use protected storage.
- Bind it to the server you got it from. Store the host name next to it and import it only for that host. The ticket identity is an opaque cache key, not an authentication identity.
- Bind it to your TLS policy. If you change trust anchors, pinning or client certificate, discard saved sessions.
- Erase it when it is used, when it expires (24 hours for a NoxTLS server), and at logout or factory reset. Use `noxtls_secure_zero()` from `noxtls_ct.h`.

### Unified API

```c
/* Fragment: conn is a noxtls_tls_connection_t initialized as a client, before connect.
 * saved_session was exported from an earlier connection. */
rc = noxtls_tls_connection_set_tls13_session(&conn, &saved_session);   /* copied */
if (rc == NOXTLS_RETURN_SUCCESS) {
    rc = noxtls_tls_connection_connect(&conn);
}
if ((rc == NOXTLS_RETURN_SUCCESS) && (noxtls_tls_connection_is_resumed(&conn) != 0)) {
    /* Abbreviated handshake. */
}

/* After reading application data on a TLS 1.3 connection, save the replacement ticket. */
if (noxtls_tls_connection_get_version(&conn) == TLS_VERSION_1_3) {
    rc = noxtls_tls13_session_export(&conn.ver.tls13, &saved_session);
}
```

`noxtls_tls_connection_set_tls13_session()` returns `NOXTLS_RETURN_FAILED` on a server or after the handshake started, and `NOXTLS_RETURN_NOT_SUPPORTED` when a CNSA 2.0 mode is selected. `noxtls_tls_connection_get_session_identity()` and `noxtls_tls_connection_get_resumption_identity()` borrow the opaque identities for use as cache keys.

## TLS 1.3 server

A server issues tickets without any call from you, as long as the ticket store is compiled in.

| Property | Value | Source |
|----------|-------|--------|
| Store size | `NOXTLS_TLS13_PSK_TICKET_STORE_MAX`, 0 to 64, default 64, about 120 bytes per entry | `noxtls_config.h` |
| Disable tickets | Build with `NOXTLS_TLS13_PSK_TICKET_STORE_MAX=0`. No NewSessionTicket is sent and resumption PSKs are not accepted. | `noxtls_config.h` |
| Lifetime | 86400 seconds, advertised in the ticket and enforced by the store | `TLS13_TICKET_LIFETIME_S` in `noxtls_tls13.c` |
| Uses | One. The entry is removed as soon as its binder verifies. | `noxtls_tls13_recv_client_hello()` in `noxtls_tls13.c` |
| Ticket content | A 16-byte random identity that indexes the store. The resumption PSK never leaves the server. | `noxtls_tls13_psk.h` |

A ticket resumes only on a server context with the same configuration as the one that issued it. The store binds each ticket to:

- the server certificate, or the whole ECDSA identity set when several are configured
- the transport (TLS or DTLS)
- the client's SNI host name
- the negotiated ALPN protocol
- the client authentication setting (not requested, requested, required, and whether the client actually sent a certificate) and the chain-verification opt-out
- the CNSA 2.0 mode

The ticket's cipher suite must also be in the server allowlist and in the client's offer. When any of these does not match, the server ignores the ticket and runs a full handshake.

### Scope and locking

The store is process-global and lives in static memory. All server contexts in the process share it.

- Access is serialised by the lock you install with `noxtls_drbg_set_lock_callbacks()`. A multi-threaded server must install it. See [Threading](./threading.md).
- `noxtls_tls13_psk_ticket_store_clear()` wipes every entry. Call it at shutdown, when you rotate the server key or certificate, and when you retire a configuration. It is not synchronised: call it when no TLS 1.3 server handshake is running. Clients that hold tickets then get a full handshake.
- Tickets do not survive a restart, because the store is RAM only.

## 0-RTT early data

With 0-RTT a resuming client sends application data in its first flight, before the server has answered. It saves a round trip. It also gives up two properties that the rest of TLS 1.3 has.

:::danger Early data can be replayed and is not forward secret
An attacker who records the first flight can send it again. Early data is encrypted only under the resumption PSK, so it is not protected by the new key exchange. Send only requests that are safe to execute twice, such as an idempotent read. Never send a command that changes state.
:::

NoxTLS limits the exposure as follows:

- The server does not accept early data unless you opt in per context. The default limit is 0.
- Early data is accepted only on a resumption ticket, never on an external PSK, and only when the ticket is the first identity the client offers.
- Every ticket is single use. A replayed first flight finds no ticket, the server falls back to a full handshake, and it skips the early data it cannot decrypt.
- Early data is refused in CNSA 2.0 strict mode. `noxtls_tls13_set_max_early_data_size()` returns `NOXTLS_RETURN_NOT_SUPPORTED` for a non-zero limit.
- After a HelloRetryRequest the client stops sending early data, and the server rejects a second ClientHello that offers it.

Source: the `NX-B01` acceptance condition in `noxtls_tls13_recv_client_hello()`, `noxtls-lib/tls/noxtls_tls13.c`.

The single-use store protects one process. If several server processes or devices share tickets by some other means, you need your own replay protection.

### Server opt-in

```c
/* Fragment: ctx is an initialized TLS 1.3 server context, before accept. */
rc = noxtls_tls13_set_max_early_data_size(&ctx, 4096U);
```

Pass 0 to disable it again. The function returns `NOXTLS_RETURN_INVALID_PARAM` on a client context. The build constant `NOXTLS_TLS13_SERVER_MAX_EARLY_DATA` (default 16384) is the upper bound. The server delivers accepted early data as the first bytes returned by `noxtls_tls13_recv()`. The application cannot tell early data from later data through the API, so apply the replay rule to everything a 0-RTT-enabled endpoint receives first.

### Client

A resuming client offers `early_data` in its ClientHello. To send early data you must write it between the ClientHello and the rest of the handshake, which requires a handshake that returns to you after the first flight. Use nonblocking mode.

The following is a partial example. It shows the order of calls. The wait functions and error paths are omitted.

```c
/* Fragment: ctx is a TLS 1.3 client context in TLS_IO_MODE_NON_BLOCKING with a session
 * imported. early and early_len hold an idempotent request. */
rc = noxtls_tls13_connect(&ctx);            /* sends ClientHello, derives early keys */
if ((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE)) {
    if (noxtls_tls13_send_early_data(&ctx, early, early_len) != NOXTLS_RETURN_SUCCESS) {
        /* 0-RTT not available on this connection: send the request after the handshake. */
    }
}
do {
    rc = noxtls_tls13_connect(&ctx);        /* continue the handshake */
    /* wait for the socket on WANT_READ / WANT_WRITE */
} while ((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE));

if ((rc == NOXTLS_RETURN_SUCCESS) && (ctx.early_data_accepted == 0U)) {
    /* The server rejected early data. Send the request again with noxtls_tls13_send(). */
}
```

`noxtls_tls13_send_early_data()` returns `NOXTLS_RETURN_FAILED` when the context is not a client in the early-data phase, and `NOXTLS_RETURN_INVALID_PARAM` when `len` is 0 or larger than `NOXTLS_TLS_MAX_RECORD_SIZE`. The library sends EndOfEarlyData itself when the server accepted early data.

This sequence is exercised by `t_early_data` in `ut/tls_loopback/tls13_loopback_test.c`.

## TLS 1.2

### Server

| Cache | Size macro | Default | Per entry | Notes |
|-------|------------|---------|-----------|-------|
| Session ID | `NOXTLS_TLS12_SESSION_CACHE_SIZE` | 16 | about 150 bytes | 0 compiles it out. |
| Session ticket | `NOXTLS_TLS12_TICKET_CACHE_SIZE` | 32 | about 210 bytes | 0 compiles it out. The server then neither issues nor accepts tickets. |

- Tickets are 48-byte random lookup keys into the ticket cache (`TLS12_SERVER_TICKET_LEN`). The master secret stays on the server.
- A cache entry lives for `TLS12_SESSION_LIFETIME_SECONDS` (86400). Without a working clock, session-ID resumption is refused.
- Entries are bound to the client SNI, the negotiated ALPN protocol, the server configuration and whether Extended Master Secret was used.
- Resumption is declined while a client verify policy is set with `noxtls_tls12_set_client_verify_policy()`, so that every connection authenticates the client.
- Both caches are process-global. Define `NOXTLS_TLS12_CACHE_LOCK()` and `NOXTLS_TLS12_CACHE_UNLOCK()` in your configuration when several threads run TLS 1.2 handshakes. They default to nothing.
- `noxtls_tls12_session_stores_clear()` wipes both server caches and the client session. Call it when no TLS 1.2 handshake is running.

### Client

The TLS 1.2 client keeps one process-global session: the last ticket it received and the master secret, tagged with the server name. A later TLS 1.2 connection to the same server name offers it. A ticket longer than `NOXTLS_TLS12_TICKET_MAX_LEN` (default 256) is not stored.

| Function | Use |
|----------|-----|
| `noxtls_tls12_client_session_has_ticket()` | 1 when a ticket is cached. |
| `noxtls_tls12_client_session_ticket_len()` | Length of the cached ticket, or 0. |
| `noxtls_tls12_client_session_matches_name()` | 1 when the cached session belongs to exactly this server name. NULL with length 0 matches only a session stored without a name. |
| `noxtls_tls12_client_session_copy_ticket()` | Copies the ticket bytes for inspection. |

Because there is one slot, a client that talks to several TLS 1.2 servers resumes only with the server it used last.

## Checklist

1. Client: call `recv` before you export, and export after every connection.
2. Client: store the session as a secret, tagged with the host.
3. Server: size the store for the number of clients that reconnect within 24 hours.
4. Server: install the lock when handshakes run on more than one thread.
5. Server: clear the stores when the certificate or key changes.
6. Leave 0-RTT off unless every early request is idempotent.

## See also

- [Pre-shared keys](./psk.md)
- [Mutual TLS](./mutual-tls.md#resumption-and-client-identity)
- [TLS 1.3 API](../api/tls13.md), [TLS 1.2 API](../api/tls12.md)
