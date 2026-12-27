---
title: "Nonblocking I/O"
description: The NoxTLS I/O callback contract in blocking and nonblocking mode, and a complete poll loop for handshake, send, receive and flush.
keywords:
  - noxtls
  - nonblocking
  - WANT_READ
  - WANT_WRITE
  - event loop
  - io callbacks
---

# Nonblocking I/O

NoxTLS never touches a socket. It calls two functions that you provide, one to send bytes and one to receive bytes. In the default blocking mode those functions block until the transfer is complete. In nonblocking mode they return at once, and the library tells you when to call it again.

Use nonblocking mode when one thread serves several connections, when you run inside an event loop, or when a bare-metal main loop must not stall in a handshake.

## The callback contract

```c
typedef int32_t (*tls_send_callback_t)(void *send_user_data, const uint8_t *send_data, uint32_t send_len);
typedef int32_t (*tls_recv_callback_t)(void *recv_user_data, uint8_t *recv_data, uint32_t recv_len);
```

What the return value means depends on the I/O mode and on the transport.

### TLS over a stream, blocking mode (default)

| Callback | Must return | Anything else |
|----------|-------------|---------------|
| send | Exactly `send_len`, after all bytes were written | The operation fails with `NOXTLS_RETURN_FAILED`. |
| recv | Exactly `recv_len`, after all bytes were read | The operation fails with `NOXTLS_RETURN_FAILED`. |

The library asks for the 5-byte record header and then for the record body, and it expects each request to be filled completely. A plain `recv()` on a TCP socket may return fewer bytes than asked, so a blocking callback must loop:

```c
/* sock_read() stands for your blocking socket read. */
extern long sock_read(int fd, void *buf, uint32_t len);

int32_t blocking_recv(void *user, uint8_t *recv_data, uint32_t recv_len)
{
    int fd = *(int *)user;
    uint32_t done = 0U;

    while (done < recv_len) {
        long n = sock_read(fd, &recv_data[done], recv_len - done);
        if (n <= 0) {
            return -1;              /* error or connection closed */
        }
        done += (uint32_t)n;
    }
    return (int32_t)done;
}
```

Source: `noxtls_tls_recv_record()` and `tls_send_record_body()` in `noxtls-lib/tls/noxtls_tls_common.c`.

### TLS over a stream, nonblocking mode

| Callback returns | Meaning |
|------------------|---------|
| 1 to `len` | That many bytes were transferred. Short counts are fine. |
| `TLS_IO_WOULD_BLOCK` (-2) or 0 | No progress is possible now. The library returns `NOXTLS_RETURN_WANT_READ` or queues the output. |
| Any other negative value | Transport error. The operation fails with `NOXTLS_RETURN_FAILED`. |

:::caution Zero does not mean end of file
In nonblocking mode a return of 0 from the receive callback means "nothing available yet". When the peer closed the TCP connection, return -1, not 0. Otherwise the library keeps reporting `NOXTLS_RETURN_WANT_READ` on a dead connection.
:::

### DTLS

The datagram contract is the same in both modes. The send callback sends one datagram. The receive callback returns one whole datagram, or 0 when none arrived within your receive timeout, or a negative value on error. A 0 return drives the DTLS retransmission timer and surfaces as `NOXTLS_RETURN_TIMEOUT`. See the [DTLS 1.3 guide](../dtls13.md).

## Enabling nonblocking mode

| API level | Call | When |
|-----------|------|------|
| Unified | `noxtls_tls_connection_set_io_mode(&conn, TLS_IO_MODE_NON_BLOCKING)` | After init, before the handshake starts. Later it returns `NOXTLS_RETURN_FAILED`. |
| Version-specific | `noxtls_tls_set_io_mode(&ctx.base.base, TLS_IO_MODE_NON_BLOCKING)` | After context init, before connect or accept. |

Both return `NOXTLS_RETURN_INVALID_PARAM` for a mode other than `TLS_IO_MODE_BLOCKING` or `TLS_IO_MODE_NON_BLOCKING`.

## The calls you repeat

| Operation | Unified API | TLS 1.3 | TLS 1.2 |
|-----------|-------------|---------|---------|
| Handshake | `noxtls_tls_connection_handshake()` | `noxtls_tls13_connect()`, `noxtls_tls13_accept()` | `noxtls_tls12_connect_poll()`, `noxtls_tls12_accept_poll()` |
| Flush queued output | `noxtls_tls_connection_flush()` | `noxtls_tls_flush(&ctx.base.base)` | `noxtls_tls_flush(&ctx.base.base)` |
| Output pending? | Flush returns `NOXTLS_RETURN_WANT_WRITE` | `noxtls_tls_has_pending_output(&ctx.base.base)` | `noxtls_tls_has_pending_output(&ctx.base.base)` |
| Send | `noxtls_tls_connection_send()` | `noxtls_tls13_send()` | `noxtls_tls12_send()` |
| Receive | `noxtls_tls_connection_recv()` | `noxtls_tls13_recv()` | `noxtls_tls12_recv()` |

`noxtls_tls_connection_handshake()` calls connect for a client and accept for a server, so one loop serves both roles.

Return values of the handshake call:

| Code | Do this |
|------|---------|
| `NOXTLS_RETURN_SUCCESS` | The handshake is complete and all handshake output has been written. |
| `NOXTLS_RETURN_WANT_READ` | Wait until the socket is readable, then call the handshake function again. |
| `NOXTLS_RETURN_WANT_WRITE` | Encrypted output is queued. Wait until the socket is writable, then call the handshake function again. It flushes first. |
| Anything else | Fatal. Free the connection. |

Calling the handshake function again after it returned `NOXTLS_RETURN_WANT_WRITE` with the handshake already finished is safe. It flushes the queue and does not restart the handshake.

## How output queuing works

In nonblocking mode a record is encrypted once. If the send callback takes only part of it, the rest is copied to a per-connection queue, and later calls drain the queue before they send anything new. Application data is never encrypted twice.

- A send call returns `NOXTLS_RETURN_SUCCESS` when the record was written or queued. Success does not mean that the bytes left the device.
- The queue holds at most `NOXTLS_TLS_IO_TX_QUEUE_LIMIT` bytes (default 262144). When a record does not fit, the send call returns `NOXTLS_RETURN_NOT_ENOUGH_MEMORY`.
- Change the limit per connection with `noxtls_tls_connection_set_io_tx_queue_limit()` or `noxtls_tls_set_io_tx_queue_limit()`. The limit must be at least one protected record (5 bytes plus `TLS_MAX_PROTECTED_RECORD_FRAGMENT`) and not below what is already queued. Otherwise the call returns `NOXTLS_RETURN_INVALID_PARAM`.
- With static memory the queue is a fixed slot in the connection memory instead of a heap block.

Keep the queue short: flush until it is empty before you send more. That gives your application natural back-pressure.

Input works the same way in reverse. A record may arrive in any number of pieces. The library keeps the partial header and body in the context and returns `NOXTLS_RETURN_WANT_READ` until the record is complete.

Source: `tls_nonblocking_send_record()`, `tls_queue_pending_output()`, `tls_flush_body()` and `tls_nonblocking_read()` in `noxtls-lib/tls/noxtls_tls_common.c`.

## Complete example: one connection in a poll loop

This is a complete translation unit for a POSIX system. It runs a client handshake, sends one request and reads until the peer closes. It uses the unified API, so the same code handles TLS 1.2 and TLS 1.3. Set the trust anchors before you call it. See [Certificate verification](./certificate-verification.md).

```c
#include <errno.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include "noxtls_common.h"
#include "noxtls_tls_common.h"
#include "noxtls_tls_unified.h"

typedef struct {
    int fd;                      /* a connected, nonblocking TCP socket */
} transport_t;

static int32_t nb_send(void *user, const uint8_t *data, uint32_t len)
{
    transport_t *t = (transport_t *)user;
    long n = (long)send(t->fd, data, len, 0);

    if (n > 0) {
        return (int32_t)n;
    }
    if ((n < 0) && ((errno == EAGAIN) || (errno == EWOULDBLOCK))) {
        return TLS_IO_WOULD_BLOCK;
    }
    return -1;
}

static int32_t nb_recv(void *user, uint8_t *data, uint32_t len)
{
    transport_t *t = (transport_t *)user;
    long n = (long)recv(t->fd, data, len, 0);

    if (n > 0) {
        return (int32_t)n;
    }
    if ((n < 0) && ((errno == EAGAIN) || (errno == EWOULDBLOCK))) {
        return TLS_IO_WOULD_BLOCK;
    }
    return -1;                   /* error, or n == 0: the peer closed the socket */
}

/* Block in poll() until the socket is ready for what the library asked for. */
static int wait_for(transport_t *t, noxtls_return_t want, int timeout_ms)
{
    struct pollfd p;

    p.fd = t->fd;
    p.events = (want == NOXTLS_RETURN_WANT_WRITE) ? POLLOUT : POLLIN;
    p.revents = 0;
    return (poll(&p, 1, timeout_ms) > 0) ? 0 : -1;
}

/* Drain the encrypted output queue. Returns SUCCESS when it is empty. */
static noxtls_return_t flush_all(noxtls_tls_connection_t *conn, transport_t *t)
{
    for (;;) {
        noxtls_return_t rc = noxtls_tls_connection_flush(conn);
        if (rc != NOXTLS_RETURN_WANT_WRITE) {
            return rc;
        }
        if (wait_for(t, rc, 5000) != 0) {
            return NOXTLS_RETURN_TIMEOUT;
        }
    }
}

noxtls_return_t nb_https_get(transport_t *t, const char *host,
                             const uint8_t *request, uint32_t request_len)
{
    /* static: the connection object is several kilobytes. */
    static noxtls_tls_connection_t conn;
    uint8_t buf[512];
    noxtls_return_t rc;

    rc = noxtls_tls_connection_init(&conn, TLS_ROLE_CLIENT);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    (void)noxtls_tls_connection_set_io_callbacks(&conn, nb_send, nb_recv, t);
    (void)noxtls_tls_connection_set_sni(&conn, (const uint8_t *)host, (uint16_t)strlen(host));

    /* Must be set before the handshake starts. */
    rc = noxtls_tls_connection_set_io_mode(&conn, TLS_IO_MODE_NON_BLOCKING);

    /* 1. Handshake. */
    while (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_tls_connection_handshake(&conn);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            break;
        }
        if ((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE)) {
            rc = (wait_for(t, rc, 10000) == 0) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_TIMEOUT;
        }
    }

    /* 2. Send. SUCCESS means written or queued, so flush afterwards. */
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_tls_connection_send(&conn, request, request_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = flush_all(&conn, t);
    }

    /* 3. Receive until close_notify. */
    while (rc == NOXTLS_RETURN_SUCCESS) {
        uint32_t len = sizeof(buf);             /* in: capacity, out: bytes read */

        rc = noxtls_tls_connection_recv(&conn, buf, &len);
        if ((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE)) {
            rc = (wait_for(t, rc, 10000) == 0) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_TIMEOUT;
            continue;
        }
        if ((rc == NOXTLS_RETURN_SUCCESS) && (len == 0U)) {
            break;                              /* the peer sent close_notify */
        }
        /* ... use buf[0 .. len-1] ... */
    }

    /* 4. Close. The close_notify alert may be queued too. */
    if (noxtls_tls_connection_close(&conn) == NOXTLS_RETURN_SUCCESS) {
        (void)flush_all(&conn, t);
    }
    (void)noxtls_tls_connection_free(&conn);
    return rc;
}
```

Points to take from the example:

- Handle both `WANT` codes after every call, as the loops above do. Which one you get depends on what the library needs next, not on which function you called.
- Every wait has a timeout. NoxTLS has no handshake timer for TLS over a stream. Your loop enforces the deadline.
- In an event loop that serves many connections, replace `wait_for()` with registration of interest in your reactor and return to the loop. The state needed to continue is kept in the connection object.

## Version-specific contexts

The same pattern works without the unified API.

```c
/* Fragment: ctx12 is an initialized tls12_context_t client with callbacks set. */
(void)noxtls_tls_set_io_mode(&ctx12.base.base, TLS_IO_MODE_NON_BLOCKING);

do {
    rc = noxtls_tls12_connect_poll(&ctx12);
    /* wait for the socket on WANT_READ / WANT_WRITE */
} while ((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE));

while (noxtls_tls_has_pending_output(&ctx12.base.base) != 0) {
    rc = noxtls_tls_flush(&ctx12.base.base);
    if (rc != NOXTLS_RETURN_WANT_WRITE) {
        break;
    }
    /* wait until writable */
}
```

For TLS 1.3 call `noxtls_tls13_connect()` or `noxtls_tls13_accept()` repeatedly. They keep their progress in the context and resume where they stopped. For TLS 1.2 use the `_poll` variants: `noxtls_tls12_connect()` and `noxtls_tls12_accept()` are the blocking entry points.

On a server that accepts both versions with version-specific contexts, `noxtls_tls_detect_version()` is also resumable in nonblocking mode. Call it again while it returns `NOXTLS_RETURN_WANT_READ`. The unified API does this for you.

## Common mistakes

| Mistake | Effect |
|---------|--------|
| Treating every non-zero return as fatal | The connection is dropped on the first `NOXTLS_RETURN_WANT_READ`. |
| Returning a short count from a blocking-mode callback | `NOXTLS_RETURN_FAILED` in the middle of a handshake. Loop in the callback, or switch to nonblocking mode. |
| Returning 0 for a closed socket in nonblocking mode | Endless `NOXTLS_RETURN_WANT_READ`. Return -1. |
| Not flushing after send | Data stays in the queue until the next call that happens to flush. |
| Calling `set_io_mode` after the handshake started | `NOXTLS_RETURN_FAILED` from the unified API. The mode is unchanged. |
| Sending while the queue is full | `NOXTLS_RETURN_NOT_ENOUGH_MEMORY`. Flush first. |

## See also

- [Error handling and return codes](./error-handling.md)
- [Unified TLS API](../api/tls_unified.md)
- [TLS (common) API](../api/tls.md)
