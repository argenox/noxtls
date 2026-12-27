---
sidebar_position: 18
title: DTLS 1.2
description: "NoxTLS DTLS 1.2 API reference: context initialization and the TLS 1.2 functions used over a datagram transport."
keywords:
  - noxtls
  - dtls 1.2
  - udp handshake
---

# DTLS 1.2

DTLS 1.2 uses the TLS 1.2 handshake and cipher suite implementation over the DTLS datagram record layer. Header: `noxtls_tls12.h` with shared DTLS declarations in `noxtls_dtls_common.h`.

Use [noxtls_dtls12_context_init](#noxtls_dtls12_context_init) to initialize a [tls12_context_t](./tls12#tls12_context_t) for datagram transport. Configure MTU, retransmission, cookies, replay handling, and anti-amplification settings with the shared [DTLS API](./dtls).

## Features

| Area | Support |
|------|---------|
| Record layer | DTLS 1.2 13-byte record header with epoch and 48-bit sequence number |
| Handshake | TLS 1.2 handshake over datagrams |
| Fragmentation | Handshake fragmentation and reassembly |
| Loss recovery | Flight buffering and retransmission timer configuration |
| Replay protection | Sliding replay window |
| DoS mitigation | HelloVerifyRequest cookie generation and verification |
| Transport | Callback-based datagram I/O using the TLS common callback API |

**RFC 6347 conformance (0.3.0).** The handshake transcript uses 12-byte DTLS handshake headers, Finished is a DTLS handshake message, the MAC and AEAD sequence number include the epoch, read and write epochs are separate, every record in a datagram is processed, records from another epoch and replays are discarded silently, and retransmissions use new record sequence numbers. DTLS 1.2 interoperates with OpenSSL; earlier NoxTLS builds used a NoxTLS-only wire format and cannot complete a handshake with 0.3.0. Not supported: several handshake messages in one record, cookies longer than 32 bytes, and max_fragment_length applied to DTLS fragmentation.

## API

### `noxtls_dtls12_context_init`

```c
noxtls_return_t noxtls_dtls12_context_init(tls12_context_t *ctx, tls_role_t role);
```

Initialize a TLS 1.2 context for DTLS 1.2 operation.

**Returns:** as [noxtls_tls12_context_init](./tls12.md#noxtls_tls12_context_init).

Defaults after init: MTU 1500, anti-amplification factor 3, retransmission budget 4 attempts, initial retransmission timer 1000 ms.

## Minimal example

A complete translation unit: a DTLS 1.2 client handshake. The receive callback returns one datagram, or 0 when none arrived within its timeout. DTLS 1.2 authenticates with certificates (or EC-JPAKE). It has no PSK cipher suites.

```c
#include <string.h>
#include "noxtls_common.h"
#include "noxtls_tls_common.h"
#include "noxtls_dtls_common.h"
#include "noxtls_tls12.h"

extern int32_t udp_send_cb(void *user, const uint8_t *data, uint32_t len);
extern int32_t udp_recv_cb(void *user, uint8_t *data, uint32_t len);  /* 0: no datagram yet */
extern uint64_t now_ms_cb(void *user);                                /* monotonic milliseconds */

noxtls_return_t dtls12_client_connect(tls12_context_t *ctx, void *udp, const char *host)
{
    noxtls_return_t rc = noxtls_dtls12_context_init(ctx, TLS_ROLE_CLIENT);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    (void)noxtls_tls_set_io_callbacks(&ctx->base.base, udp_send_cb, udp_recv_cb, udp);
    (void)noxtls_tls_set_time_callback(&ctx->base.base, now_ms_cb);
    (void)noxtls_dtls_set_mtu(&ctx->base, 1200U);
    (void)dtls_set_retransmit(&ctx->base, 1000U, 2000U, 5U);

    ctx->server_name = (const uint8_t *)host;      /* borrowed */
    ctx->server_name_len = (uint16_t)strlen(host);

    rc = noxtls_tls12_connect(ctx);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_tls12_context_free(ctx);
    }
    return rc;
}
```

## Handshake and data

After initialization, use the TLS 1.2 handshake and data functions on the same context:

- [noxtls_tls12_connect](./tls12#noxtls_tls12_connect)
- [noxtls_tls12_accept](./tls12#noxtls_tls12_accept)
- [noxtls_tls12_send](./tls12#noxtls_tls12_send)
- [noxtls_tls12_recv](./tls12#noxtls_tls12_recv)
- [noxtls_tls12_close](./tls12#noxtls_tls12_close)

## Related functions

See the [DTLS common API](./dtls.md) for record, fragmentation, cookie, and replay helper functions.

## See also

- [TLS 1.2 API](./tls12.md)
- [DTLS common API](./dtls.md)
- [EC-JPAKE](../ecjpake.md)
