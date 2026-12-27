---
sidebar_position: 5
title: Your first DTLS endpoint
description: A complete DTLS 1.3 client and server in C with NoxTLS, using a pre-shared key over UDP. Covers datagram callbacks, the timer, MTU, retransmission and cookies.
keywords:
  - dtls
  - dtls 1.3
  - udp
  - psk
  - embedded
  - tutorial
---

# Your first DTLS endpoint

DTLS is TLS for datagram transports such as UDP. Use it for CoAP, for sensor and control protocols that cannot afford TCP, and for links where packets are lost or reordered. This tutorial builds a DTLS 1.3 client and server that authenticate with a pre-shared key (PSK), which is the usual choice for a closed fleet of constrained devices.

The code on this page is the file [`applications/examples/dtls_psk_min/main.c`](https://github.com/argenox/noxtls/blob/master/applications/examples/dtls_psk_min/main.c). It is compiled on every CI platform.

## Run it first

Build the library as described in the [Quickstart](./quickstart.md). Start the server in one terminal:

```bash
./build/applications/examples/dtls_psk_min/dtls_psk_min server 5684
```

Run the client in a second terminal:

```bash
./build/applications/examples/dtls_psk_min/dtls_psk_min client 127.0.0.1 5684
```

The client prints:

```text
DTLS 1.3 handshake complete, cipher suite 0x1301
Server replied: ping
```

You can also start the client first. It retransmits its first message until the server appears, which shows the retransmission timer at work.

## How DTLS differs from TLS in the API

DTLS 1.3 uses the same `tls13_context_t` and the same `noxtls_tls13_connect()`, `noxtls_tls13_accept()`, `noxtls_tls13_send()` and `noxtls_tls13_recv()` functions as TLS 1.3. Four things change:

| Topic | TLS over TCP | DTLS over UDP |
|-------|--------------|---------------|
| Initialization | `noxtls_tls13_context_init()` | `noxtls_dtls13_context_init()` |
| Callback unit | A byte stream. Receive returns exactly `len` bytes | One whole datagram per call. Receive returns the datagram length |
| No data available | The receive callback blocks | The receive callback returns 0 after a short wait |
| Time | Not needed for the handshake | A millisecond clock drives retransmission |

The DTLS settings live in the DTLS base of the context, `&ctx.base`. The I/O and time callbacks are set on the TLS base, `&ctx.base.base`.

## Step 1: datagram and time callbacks

```c
/* One call moves one whole datagram. The socket is connected to the peer, so
 * plain send() and recv() are enough. */
static int32_t send_cb(void *user_data, const uint8_t *data, uint32_t len)
{
    socket_t sock = *(const socket_t *)user_data;
    int n = (int)send(sock, (const char *)data, (int)len, 0);

    return (n == (int)len) ? (int32_t)len : -1;
}

/* Return the datagram length, 0 when nothing arrived within RECV_POLL_MS, or
 * a negative value on a socket error. The 0 return is what lets the stack run
 * its retransmission timer. */
static int32_t recv_cb(void *user_data, uint8_t *data, uint32_t len)
{
    socket_t sock = *(const socket_t *)user_data;
    int n = (int)recv(sock, (char *)data, (int)len, 0);

    if(n >= 0) {
        return (int32_t)n;
    }
    /* A connected UDP socket also reports "port unreachable" when the peer is
     * not listening yet. Treat that like a lost datagram and keep waiting. */
#ifdef _WIN32
    {
        int err = WSAGetLastError();

        return ((err == WSAETIMEDOUT) || (err == WSAECONNRESET)) ? 0 : -1;
    }
#else
    return ((errno == EAGAIN) || (errno == EWOULDBLOCK) || (errno == EINTR) ||
            (errno == ECONNREFUSED)) ? 0 : -1;
#endif
}

/* Monotonic milliseconds. The stack uses it to decide when a flight is due
 * for retransmission. */
static uint64_t time_cb(void *user_data)
{
    (void)user_data;
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;

    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return ((uint64_t)ts.tv_sec * 1000U) + ((uint64_t)ts.tv_nsec / 1000000U);
#endif
}
```

The contract:

| Callback | Must do | Return value |
|----------|---------|--------------|
| Send | Send `len` bytes as one datagram | `len` on success, negative on error |
| Receive | Deliver one datagram of at most `len` bytes | Its length, 0 if none arrived within your wait time, negative on error |
| Time | Read a monotonic clock | Milliseconds as `uint64_t` |

The 0 return from the receive callback is essential. It gives control back to the stack so that it can check whether a handshake flight must be sent again. The example sets a socket receive timeout of 100 ms for this. On an RTOS, wait on your receive queue with a timeout.

If you do not register a time callback, the stack retransmits the pending flight every time the receive callback returns 0. The receive wait time is then the retransmission interval.

## Step 2: configure the context

```c
/* Settings shared by client and server. */
static noxtls_return_t dtls_setup(tls13_context_t *ctx, tls_role_t role, socket_t *sock)
{
    noxtls_return_t rc = noxtls_dtls13_context_init(ctx, role);

    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = noxtls_tls_set_io_callbacks(&ctx->base.base, send_cb, recv_cb, sock);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_tls_set_time_callback(&ctx->base.base, time_cb);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_dtls_set_mtu(&ctx->base, (uint16_t)PATH_MTU);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        /* First retransmission after 1000 ms, timeout multiplied by 2000/1000
         * after each one, give up after 5 retransmissions of a flight. */
        rc = dtls_set_retransmit(&ctx->base, 1000U, 2000U, 5U);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        /* PSK with an ephemeral key exchange gives forward secrecy. */
        rc = tls13_set_external_psk(ctx, psk_identity, (uint16_t)(sizeof(psk_identity) - 1U),
                                    psk_key, (uint16_t)sizeof(psk_key),
                                    TLS13_PSK_KE_MODE_PSK_DHE_KE);
    }
    return rc;
}
```

What each call does:

- `noxtls_dtls_set_mtu()` sets the largest datagram the stack sends. Pass the UDP payload size of your path, not the link MTU: the function does not subtract IP and UDP headers. For IPv4 over Ethernet that is 1500 minus 28, so 1472. For a 6LoWPAN or cellular link use the value your network guarantees. The default is 1500. Handshake messages larger than the limit are fragmented and reassembled by the stack.
- `dtls_set_retransmit()` takes the first timeout in milliseconds, a backoff multiplier in thousandths (2000 doubles the timeout after each retransmission) and the number of retransmissions per flight. The defaults are 1000 ms, 2000 and 4. The timeout never exceeds 60 seconds.
- `tls13_set_external_psk()` sets the identity and the key. Both sides must use the same pair. `TLS13_PSK_KE_MODE_PSK_DHE_KE` adds an ephemeral key exchange, so a key that leaks later does not expose recorded sessions. `TLS13_PSK_KE_MODE_PSK_KE` skips the key exchange and saves time and code, without that protection.

The key in the example is a fixed array so that the program runs out of the box. In a product, give each device its own random key of at least 16 bytes and keep it out of the firmware image. See [Pre-shared keys](../guides/psk.md).

## Step 3: run the handshake

```c
/* connect and accept return NOXTLS_RETURN_TIMEOUT when recv_cb reported no
 * datagram and nothing was due. Call again until the handshake completes, a
 * fatal code is returned, or the application's own deadline passes. */
static noxtls_return_t dtls_handshake(tls13_context_t *ctx, tls_role_t role)
{
    uint64_t deadline = time_cb(NULL) + HANDSHAKE_BUDGET_MS;
    noxtls_return_t rc;

    do {
        rc = (role == TLS_ROLE_CLIENT) ? noxtls_tls13_connect(ctx) : noxtls_tls13_accept(ctx);
    } while((rc == NOXTLS_RETURN_TIMEOUT) && (time_cb(NULL) < deadline));
    return rc;
}

/* Wait for one application datagram. NOXTLS_RETURN_TIMEOUT means "nothing
 * yet"; NOXTLS_RETURN_DTLS_RECORD_REPLAYED means a duplicate was dropped. */
static noxtls_return_t dtls_recv_message(tls13_context_t *ctx, uint8_t *buf, uint32_t *len,
                                         uint32_t budget_ms)
{
    uint64_t deadline = time_cb(NULL) + budget_ms;
    uint32_t capacity = *len;
    noxtls_return_t rc;

    do {
        *len = capacity;
        rc = noxtls_tls13_recv(ctx, buf, len);
        if((rc == NOXTLS_RETURN_SUCCESS) && (*len > 0U)) {
            return rc;
        }
        if((rc == NOXTLS_RETURN_SUCCESS) && (ctx->base.base.state != TLS_STATE_CONNECTED)) {
            return NOXTLS_RETURN_FAILED; /* peer closed the association */
        }
    } while(((rc == NOXTLS_RETURN_SUCCESS) || (rc == NOXTLS_RETURN_TIMEOUT) ||
             (rc == NOXTLS_RETURN_DTLS_RECORD_REPLAYED)) &&
            (time_cb(NULL) < deadline));
    return (rc == NOXTLS_RETURN_SUCCESS) ? NOXTLS_RETURN_TIMEOUT : rc;
}
```

`noxtls_tls13_connect()` and `noxtls_tls13_accept()` return `NOXTLS_RETURN_TIMEOUT` when the receive callback returned 0 and no retransmission was due. This is not an error. Call the function again. The stack retransmits on its own schedule and gives up on a flight after the configured number of attempts, but it keeps returning `NOXTLS_RETURN_TIMEOUT`, so the application sets the overall deadline. The example allows 15 seconds.

`noxtls_tls13_recv()` behaves the same way for application data: `NOXTLS_RETURN_TIMEOUT` means that no datagram arrived, and `NOXTLS_RETURN_DTLS_RECORD_REPLAYED` means that a duplicate or old record was dropped. Neither closes the association. Any other error is fatal for it.

## Step 4: the client

```c
static int run_client(const char *host, const char *port)
{
    static const uint8_t ping[] = "ping";
    tls13_context_t ctx;
    uint8_t reply[64];
    uint32_t reply_len = (uint32_t)sizeof(reply);
    noxtls_return_t rc;
    socket_t sock = udp_client(host, port);

    if(sock == INVALID_SOCKET) {
        printf("Cannot open UDP socket to %s:%s\n", host, port);
        return 1;
    }
    set_recv_timeout(sock, RECV_POLL_MS);

    rc = dtls_setup(&ctx, TLS_ROLE_CLIENT, &sock);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = dtls_handshake(&ctx, TLS_ROLE_CLIENT);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        printf("DTLS 1.3 handshake complete, cipher suite 0x%04X\n", (unsigned)ctx.cipher_suite);
        rc = noxtls_tls13_send(&ctx, ping, (uint32_t)(sizeof(ping) - 1U));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = dtls_recv_message(&ctx, reply, &reply_len, 5000U);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        printf("Server replied: %.*s\n", (int)reply_len, (const char *)reply);
        (void)noxtls_tls13_close(&ctx);
    } else {
        printf("DTLS client failed: %d\n", (int)rc);
    }
    (void)noxtls_tls13_context_free(&ctx);
    CLOSESOCK(sock);
    return (rc == NOXTLS_RETURN_SUCCESS) ? 0 : 1;
}
```

The MTU setting applies to handshake messages only. The stack does not split application data to fit it: one `noxtls_tls13_send()` call becomes one record in one datagram. Keep each application message smaller than the MTU minus `DTLS_MAX_RECORD_EXPANSION` (54 bytes).

## Step 5: the server

```c
static int run_server(uint16_t port)
{
    tls13_context_t ctx;
    struct sockaddr_in peer;
    uint8_t peer_id[6];
    uint8_t msg[64];
    uint32_t msg_len = (uint32_t)sizeof(msg);
    noxtls_return_t rc;
    socket_t sock;

    memset(&peer, 0, sizeof(peer));
    sock = udp_server(port, &peer);
    if(sock == INVALID_SOCKET) {
        printf("Cannot open UDP port %u\n", (unsigned)port);
        return 1;
    }
    set_recv_timeout(sock, RECV_POLL_MS);

    rc = dtls_setup(&ctx, TLS_ROLE_SERVER, &sock);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        /* Bind the HelloRetryRequest cookie to the client's address and port,
         * so a cookie issued to one address is not accepted from another. */
        memcpy(&peer_id[0], &peer.sin_addr, 4U);
        memcpy(&peer_id[4], &peer.sin_port, 2U);
        rc = noxtls_dtls_set_peer_identity(&ctx.base, peer_id, (uint32_t)sizeof(peer_id));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        /* Until the cookie comes back, send at most 3 bytes per byte received. */
        rc = noxtls_dtls_set_anti_amplification_limit(&ctx.base, 3U);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = dtls_handshake(&ctx, TLS_ROLE_SERVER);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        printf("DTLS 1.3 handshake complete, cipher suite 0x%04X\n", (unsigned)ctx.cipher_suite);
        rc = dtls_recv_message(&ctx, msg, &msg_len, 5000U);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        printf("Client sent: %.*s\n", (int)msg_len, (const char *)msg);
        rc = noxtls_tls13_send(&ctx, msg, msg_len); /* echo */
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_tls13_close(&ctx);
    } else {
        printf("DTLS server failed: %d\n", (int)rc);
    }
    (void)noxtls_tls13_context_free(&ctx);
    CLOSESOCK(sock);
    return (rc == NOXTLS_RETURN_SUCCESS) ? 0 : 1;
}
```

The server adds two protections against spoofed source addresses:

- Cookie exchange. A DTLS 1.3 server answers the first ClientHello with a HelloRetryRequest that carries a cookie, and continues only when the client returns it. This is on by default. `noxtls_dtls_set_peer_identity()` binds the cookie to the client address and port, so a cookie issued to one address is not accepted from another. Without it, use one context per connected socket, as this example also does.
- Anti-amplification limit. Until the client address is validated, the server sends at most `factor` bytes for each byte it received. The default factor is 3, which is the value RFC 9147 requires. `noxtls_dtls_set_anti_amplification_limit()` changes it.

The example serves one client and exits. A real server keeps one context per peer and routes each incoming datagram to the right context by source address or by Connection ID. `noxtls_dtls_inject_datagram()` hands a datagram that you already received to a context.

## DTLS 1.2, certificates and Connection ID

| You need | Use |
|----------|-----|
| DTLS 1.2 | `noxtls_dtls12_context_init()` with a `tls12_context_t`, then the `noxtls_tls12_` connect, accept, send and receive functions. See the [DTLS 1.2 API](../api/dtls12.md). |
| Certificates instead of a PSK | Leave out `tls13_set_external_psk()`. Configure the trust store on the client and the certificate and key on the server as in the TLS tutorials. |
| Connection ID for clients behind NAT | `noxtls_dtls13_set_own_connection_id()` and the other `noxtls_dtls13_` Connection ID functions in `noxtls_tls13.h`. See the [DTLS 1.3 guide](../dtls13.md). |
| A server that holds exactly one association | The stateless HelloRetryRequest functions described in the [DTLS 1.3 guide](../dtls13.md). |
| No heap | `noxtls_dtls13_context_init_static()`. See [Static memory](../static-memory.md). |

## Memory

[Memory usage](../memory-usage.md) reports figures measured on the host with the default configuration: a TLS 1.3 client uses about 33 KB of heap at the handshake peak and about 17 KB afterwards, most of it the 16 KB record buffer. With `NOXTLS_TLS_MAX_RECORD_SIZE=4096` the steady state is about 4.7 KB. A DTLS 1.3 PSK endpoint has no certificate chain to parse and can use small records. For exact numbers for your build, size a static block with `NOXTLS_CONNECTION_MEMORY_SIZE()` as shown in [Static memory](../static-memory.md), and follow [Footprint tuning](../guides/footprint-tuning.md).

## Build configuration

DTLS is part of the default build. It is controlled by `NOXTLS_CFG_FEATURE_DTLS` and needs `NOXTLS_CFG_FEATURE_TLS13` for DTLS 1.3. The `minimal_tls_client` and `fips_like_profile` presets turn DTLS off, so do not start from them for a DTLS product.

The CMake setup for your own project is the same as for TLS: add NoxTLS with `add_subdirectory` and link `noxtls_tls`. See [Build it in your own project](./tls-client.md#build-it-in-your-own-project).

## Move it to a device

1. Replace the socket calls in the callbacks with your UDP API. Keep the three return conventions.
2. Use a real monotonic millisecond counter for the time callback, for example the RTOS tick count.
3. Provide an entropy source. See [Entropy and RNG](../guides/entropy.md).
4. Set the MTU to what your radio or modem link carries, then test with packet loss. The retransmission settings are the first thing to tune on a slow link.

## Next step

Read [Certificates and trust](./configure-certificates.md) if your product uses certificates, or go to [Port to your platform](./port-to-platform.md).
