---
title: "Pre-shared keys"
description: Use an external pre-shared key with TLS 1.3 and DTLS 1.3 in NoxTLS, choose the key exchange mode, handle identities, and size the key.
keywords:
  - noxtls
  - psk
  - pre-shared key
  - tls 1.3
  - dtls 1.3
---

# Pre-shared keys

A pre-shared key (PSK) handshake authenticates both ends with a secret they already share. It needs no certificates, so it is the smallest and fastest handshake NoxTLS offers. It suits devices that are provisioned with a key at manufacture or during commissioning.

## Where PSK is available

| Protocol | External PSK | Function |
|----------|--------------|----------|
| TLS 1.3 | Yes | `tls13_set_external_psk()` |
| DTLS 1.3 | Yes | `tls13_set_external_psk()` on a context from `noxtls_dtls13_context_init()` |
| TLS 1.2, DTLS 1.2 | No | There are no PSK cipher suites in the TLS 1.2 stack. |

For password-based authentication on DTLS 1.2 (Thread commissioning), use EC-JPAKE. See [EC-JPAKE](../ecjpake.md).

The function name has no `noxtls_` prefix. It is declared in `noxtls_tls13.h`.

## Key exchange modes

| Constant | Mode | Forward secrecy | Cost |
|----------|------|-----------------|------|
| `TLS13_PSK_KE_MODE_PSK_DHE_KE` (1) | PSK with an ephemeral (EC)DHE exchange | Yes | One key generation and one shared-secret computation per handshake |
| `TLS13_PSK_KE_MODE_PSK_KE` (0) | PSK only | No | Symmetric operations only |

With `psk_dhe_ke`, recording traffic today and stealing the PSK later does not reveal the traffic. With `psk_ke` it does. Use `psk_dhe_ke` unless the device cannot afford the elliptic-curve operations.

How the mode is negotiated:

- The client offers `psk_ke` only when you pass `TLS13_PSK_KE_MODE_PSK_KE` as the preferred mode. With `TLS13_PSK_KE_MODE_PSK_DHE_KE` the client offers `psk_dhe_ke` only and always sends a key share.
- The server uses ECDHE when its preferred mode is `TLS13_PSK_KE_MODE_PSK_DHE_KE` and the client offered that mode with a key share. Otherwise it uses `psk_ke` if the client offered it. If no common mode exists, the PSK is not selected.
- A client rejects a ServerHello that selects PSK-only when it did not offer `psk_ke`. The handshake fails with `NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER`.

Sources: `noxtls_tls13_send_client_hello()`, `noxtls_tls13_recv_client_hello()` and `noxtls_tls13_recv_server_hello()` in `noxtls-lib/tls/noxtls_tls13.c`.

## The call

```c
noxtls_return_t tls13_set_external_psk(tls13_context_t *ctx,
                                       const uint8_t *identity, uint16_t identity_len,
                                       const uint8_t *psk_key, uint16_t psk_key_len,
                                       uint8_t preferred_mode);
```

| Parameter | Direction | Constraint |
|-----------|-----------|------------|
| `ctx` | in, out | Initialized TLS 1.3 or DTLS 1.3 context, before the handshake starts. |
| `identity` | in | 1 to 256 bytes. Copied into the context. |
| `psk_key` | in | 1 to 64 bytes. Copied into the context. |
| `preferred_mode` | in | `TLS13_PSK_KE_MODE_PSK_KE` or `TLS13_PSK_KE_MODE_PSK_DHE_KE`. |

| Return code | Meaning |
|-------------|---------|
| `NOXTLS_RETURN_SUCCESS` | The PSK is installed. |
| `NOXTLS_RETURN_NULL` | `ctx`, `identity` or `psk_key` is NULL. |
| `NOXTLS_RETURN_NOT_INITIALIZED` | The context is not initialized, or its handshake state was already released after a completed handshake. |
| `NOXTLS_RETURN_INVALID_PARAM` | A length is 0 or too long, or the mode is not one of the two constants. |

Both the identity and the key are copied, so you can wipe your own copy as soon as the call returns. The copies live in the handshake-only state. On TLS that state is wiped when the handshake completes. On DTLS 1.3 it is kept until the context is freed or until you call `noxtls_tls13_release_handshake_state()`.

Call it on both ends with the same identity and key. A context holds one external PSK. Calling the function again replaces it.

## Complete example: TLS 1.3 PSK client and server

This is a complete translation unit. `send_cb` and `recv_cb` are your transport callbacks. In blocking mode over TCP they must transfer exactly the number of bytes requested. See [Nonblocking I/O](./nonblocking-io.md) for the callback contract.

```c
#include <string.h>
#include "noxtls_common.h"
#include "noxtls_tls_common.h"
#include "noxtls_tls13.h"

extern int32_t send_cb(void *user, const uint8_t *data, uint32_t len);
extern int32_t recv_cb(void *user, uint8_t *data, uint32_t len);

static const uint8_t psk_identity[] = "sensor-0042";

static noxtls_return_t psk_handshake(tls13_context_t *ctx, tls_role_t role, void *transport,
                                     const uint8_t *key, uint16_t key_len)
{
    noxtls_return_t rc = noxtls_tls13_context_init(ctx, role);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    (void)noxtls_tls_set_io_callbacks(&ctx->base.base, send_cb, recv_cb, transport);

    rc = tls13_set_external_psk(ctx,
                                psk_identity, (uint16_t)(sizeof(psk_identity) - 1U),
                                key, key_len,
                                TLS13_PSK_KE_MODE_PSK_DHE_KE);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = (role == TLS_ROLE_CLIENT) ? noxtls_tls13_connect(ctx) : noxtls_tls13_accept(ctx);
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_tls13_context_free(ctx);
    }
    return rc;
}

noxtls_return_t psk_client(tls13_context_t *ctx, void *transport,
                           const uint8_t key[32])
{
    static const uint8_t request[] = "ping";
    uint8_t reply[64];
    uint32_t reply_len = sizeof(reply);
    noxtls_return_t rc = psk_handshake(ctx, TLS_ROLE_CLIENT, transport, key, 32U);

    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = noxtls_tls13_send(ctx, request, (uint32_t)(sizeof(request) - 1U));
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_tls13_recv(ctx, reply, &reply_len);   /* reply_len is updated */
    }
    (void)noxtls_tls13_close(ctx);
    (void)noxtls_tls13_context_free(ctx);
    return rc;
}

noxtls_return_t psk_server(tls13_context_t *ctx, void *transport,
                           const uint8_t key[32])
{
    const uint8_t *selected = NULL;
    uint16_t selected_len = 0U;
    noxtls_return_t rc = psk_handshake(ctx, TLS_ROLE_SERVER, transport, key, 32U);

    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    /* Confirm that the handshake used the PSK and not a certificate. */
    rc = noxtls_tls13_selected_psk_identity(ctx, &selected, &selected_len);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_tls13_close(ctx);
        (void)noxtls_tls13_context_free(ctx);
        return rc;
    }
    /* ... noxtls_tls13_recv() / noxtls_tls13_send() ... */
    return NOXTLS_RETURN_SUCCESS;
}
```

`noxtls_tls13_selected_psk_identity()` returns `NOXTLS_RETURN_BAD_STATE` when the handshake selected no PSK. It keeps identities up to `NOXTLS_TLS13_SELECTED_PSK_IDENTITY_MAX` bytes (default 64) and returns `NOXTLS_RETURN_BUFFER_TOO_SMALL` for a longer one. The returned pointer is valid until the context is freed.

## DTLS 1.3 with a PSK

The PSK call is the same. Only the context initialization and the datagram settings differ.

```c
/* Fragment: ctx is a tls13_context_t, key is a 32-byte PSK, transport is your UDP state.
 * now_ms_cb is a tls_time_callback_t that returns monotonic milliseconds. */
rc = noxtls_dtls13_context_init(&ctx, TLS_ROLE_CLIENT);
if (rc == NOXTLS_RETURN_SUCCESS) {
    (void)noxtls_tls_set_io_callbacks(&ctx.base.base, send_cb, recv_cb, transport);
    (void)noxtls_tls_set_time_callback(&ctx.base.base, now_ms_cb);
    (void)noxtls_dtls_set_mtu(&ctx.base, 1200U);
    (void)dtls_set_retransmit(&ctx.base, 1000U, 2000U, 5U);   /* 1 s, double each time, 5 tries */

    rc = tls13_set_external_psk(&ctx, psk_identity, (uint16_t)(sizeof(psk_identity) - 1U),
                                key, 32U, TLS13_PSK_KE_MODE_PSK_DHE_KE);
}
while (rc == NOXTLS_RETURN_SUCCESS) {
    rc = noxtls_tls13_connect(&ctx);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        break;                            /* connected */
    }
    if (rc == NOXTLS_RETURN_TIMEOUT) {
        rc = NOXTLS_RETURN_SUCCESS;       /* no datagram yet: call connect again */
        /* Apply your own overall handshake deadline here. */
    }
}
```

In DTLS the receive callback returns one whole datagram per call, or 0 when no datagram arrived within your receive timeout. The library uses the 0 return to drive its retransmission timer. See the [DTLS 1.3 guide](../dtls13.md).

DTLS 1.3 peers derive PSK binders with the `dtls13` label prefix (RFC 9147 Section 5.9). A NoxTLS peer built before that change used the `tls13 ` prefix and cannot complete a PSK handshake with 0.4.0 unless you call `noxtls_dtls13_set_legacy_psk_labels(&ctx, 1)` on the new side.

## What the server does with the identity

- The server compares each offered identity with its configured identity in constant time.
- When the identity matches, the server verifies the PSK binder. A binder that does not verify ends the handshake with a fatal `decrypt_error` alert.
- When no offered identity matches, the PSK is not selected. A server that also has a certificate then continues with certificate authentication. A server without a certificate fails the handshake.
- A ClientHello may carry at most `NOXTLS_TLS13_PSK_MAX_IDENTITIES` (default 8) identities.

A server context holds one external PSK. To serve many devices with individual keys over DTLS, the application can read the identity from the ClientHello, look up the key, and then create the context with that key. The stateless HelloRetryRequest calls in the [DTLS 1.3 guide](../dtls13.md#single-association-servers) are built for this.

:::caution A client with a trust store can still complete a certificate handshake
If the server does not select the PSK and sends a certificate, a client built with certificate support verifies that certificate against its trust anchors as usual. With an empty trust store the handshake fails. With anchors installed it can succeed without the PSK. When the PSK is your only intended authentication, check `noxtls_tls13_selected_psk_identity()` after the handshake, or build with `NOXTLS_TLS13_PEER_CERTIFICATES=0`.
:::

## PSK-only builds

Set `NOXTLS_TLS13_PEER_CERTIFICATES=0` in `noxtls_config.h`, or pass `-DNOXTLS_TLS13_PEER_CERTIFICATES=OFF` to CMake, to compile certificate-based peer authentication out of TLS 1.3 and DTLS 1.3. Do this only when every TLS 1.3 context authenticates with an external PSK. In that build:

- A client aborts the handshake with `NOXTLS_RETURN_NOT_SUPPORTED` and a `handshake_failure` alert when the server does not select the offered PSK, before any Certificate is read.
- A server never sends CertificateRequest.
- The peer Certificate and CertificateVerify receive paths are not built.

See [Footprint tuning](./footprint-tuning.md) for the effect on size.

## Identity and key guidance

Key:

- Generate the key from a cryptographic random source. Use at least 16 bytes (128 bits). Use 32 bytes when the build offers 256-bit cipher suites.
- A PSK is a key, not a password. Do not use a human-chosen string. If all you have is a low-entropy secret, use a PAKE such as [SPAKE2+](../spake2p.md) or EC-JPAKE instead.
- Give each device its own key. A key shared by a fleet is lost for every device when one device is opened.
- The binder for an external PSK uses the hash of the first cipher suite the client offers. In a default build that is SHA-256 (`TLS_AES_128_GCM_SHA256`). Configure a third-party peer to associate the PSK with the same hash.

Identity:

- The identity is sent in the clear in the ClientHello. Do not put a serial number, a MAC address or anything else you want to keep private into it unless that exposure is acceptable. An opaque random identifier that the server maps to the device is the safer choice.
- The identity is not a secret and is not authenticated on its own. Authentication comes from the binder.

Lifetime:

- Rotate keys through your provisioning channel. A context reads the key once, when the handshake runs.
- 0-RTT early data is not accepted on an external PSK handshake. The server accepts early data only on a resumption ticket. See [Session resumption](./session-resumption.md).

## Troubleshooting

| Symptom | Cause |
|---------|-------|
| `tls13_set_external_psk()` returns `NOXTLS_RETURN_NOT_INITIALIZED` | Called before `noxtls_tls13_context_init()`, or after the handshake completed. |
| Server reports `decrypt_error`, client sees a fatal alert | The keys differ, or the two ends use different binder hashes or label prefixes. |
| Handshake completes with a certificate instead of the PSK | The identities differ, or no common key exchange mode was offered. |
| Client returns `NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER` after ServerHello | The server selected PSK-only but the client offered only `psk_dhe_ke`. Use the same preferred mode on both ends. |

## See also

- [Session resumption and 0-RTT](./session-resumption.md)
- [DTLS 1.3 guide](../dtls13.md)
- [TLS 1.3 API](../api/tls13.md#tls13_set_external_psk)
