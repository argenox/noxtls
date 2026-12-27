---
title: Migrating from Mbed TLS
description: "Map Mbed TLS 3.x concepts, functions, error codes and mbedtls_config.h options to their NoxTLS equivalents, with a ported client and a list of what has no equivalent."
---

# Migrating from Mbed TLS

This guide is for a team that has working Mbed TLS 3.x code and wants to move it to NoxTLS. It maps the calls you already use to the NoxTLS call that does the same job, and it says plainly where NoxTLS has no equivalent.

The NoxTLS side of every table uses the unified connection API (`noxtls_tls_connection_*` in `noxtls_tls_unified.h`), which negotiates TLS 1.3 or TLS 1.2 on one connection object. Version-specific contexts (`tls13_context_t`, `tls12_context_t`) expose more controls and are named where you need them.

## What is different

Read this section before the tables. These are the differences that change how you structure the code.

| Topic | Mbed TLS 3.x | NoxTLS |
|---|---|---|
| Objects | `mbedtls_ssl_config` shared by many `mbedtls_ssl_context` | One `noxtls_tls_connection_t` per connection holds both configuration and state. There is no shared config object. Apply the same setters to each connection. |
| RNG | You create an entropy context and a DRBG and pass them with `mbedtls_ssl_conf_rng()` | The library owns its DRBGs. You install an entropy source once for the process, or do nothing on a hosted OS. |
| Trust anchors | Per config: `mbedtls_ssl_conf_ca_chain()` | A process-wide trust store set with `noxtls_x509_trust_store_set()`, or a per-connection verify policy |
| Verification mode | `mbedtls_ssl_conf_authmode()` selects none, optional or required | A client always verifies the server chain. The unified API has no call that turns server verification off. |
| Return values | `int`: 0 on success, negative `MBEDTLS_ERR_*`; read and write return a byte count | `noxtls_return_t`: `NOXTLS_RETURN_SUCCESS` is 0 and every other code is a small positive number. Byte counts come back through a length pointer. |
| Buffers | `mbedtls_ssl_set_hostname()` copies the name. Certificate and key objects are referenced. | Setters borrow, including the SNI name. The name, certificate DER, key objects and suite lists you pass must stay valid until the connection is freed. |
| Threading | `MBEDTLS_THREADING_C` with a mutex abstraction | No internal mutexes. One optional lock installed with `noxtls_drbg_set_lock_callbacks()`. |
| Configuration | One header, `mbedtls_config.h`, with `MBEDTLS_*_C` module switches | CMake options `NOXTLS_CFG_FEATURE_*` that map to `NOXTLS_FEATURE_*` macros in `noxtls_config.h`, plus named profiles |
| Crypto API | Legacy `mbedtls_*` functions and the PSA Crypto API | Direct functions per algorithm. There is no PSA Crypto API. |

Two consequences are easy to miss:

- A test such as `if (ret < 0)` never fires on a `noxtls_return_t`. Compare with `NOXTLS_RETURN_SUCCESS`.
- `mbedtls_ssl_read()` returns the number of bytes. `noxtls_tls_connection_recv()` returns a status, and writes the number of bytes to the `uint32_t` you pass. Set that variable to the buffer size before every call.

## A ported client

This is a complete file. It was compiled against the 0.4.0 headers and linked with `target_link_libraries(app PRIVATE noxtls_tls)`. The comment above each step names the Mbed TLS call it replaces.

```c
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

#include "noxtls_common.h"
#include "noxtls_x509.h"
#include "noxtls_tls_unified.h"

/*
 * Replace the mbedtls_ssl_send_t / mbedtls_ssl_recv_t pair given to mbedtls_ssl_set_bio().
 * In blocking mode each callback must move all len bytes, or return a negative value.
 * Mbed TLS accepts a short count and calls again. NoxTLS in blocking mode does not.
 */
static int32_t net_send(void *user, const uint8_t *data, uint32_t len)
{
    int fd = *(const int *)user;
    uint32_t done = 0U;

    while (done < len) {
        long n = (long)send(fd, &data[done], (size_t)(len - done), 0);
        if (n <= 0) {
            return -1;
        }
        done += (uint32_t)n;
    }
    return (int32_t)done;
}

static int32_t net_recv(void *user, uint8_t *data, uint32_t len)
{
    int fd = *(const int *)user;
    uint32_t done = 0U;

    while (done < len) {
        long n = (long)recv(fd, &data[done], (size_t)(len - done), 0);
        if (n <= 0) {
            return -1;   /* error, or the peer closed the socket */
        }
        done += (uint32_t)n;
    }
    return (int32_t)done;
}

/* Replaces mbedtls_x509_crt_parse() + mbedtls_ssl_conf_ca_chain(). */
static noxtls_return_t load_trust_anchor(const uint8_t *ca_der, uint32_t ca_der_len)
{
    x509_certificate_chain_t anchors;
    noxtls_return_t rc = noxtls_x509_certificate_chain_init(&anchors);

    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_x509_certificate_chain_add_der(&anchors, ca_der, ca_der_len);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_x509_trust_store_set(&anchors); /* the store keeps its own copy */
        }
        (void)noxtls_x509_certificate_chain_free(&anchors);
    }
    return rc;
}

/* fd is a connected TCP socket. host must stay valid until the connection is freed. */
noxtls_return_t https_get(int fd, const char *host,
                          const uint8_t *ca_der, uint32_t ca_der_len,
                          uint8_t *reply, uint32_t *reply_len)
{
    static const char request[] = "GET / HTTP/1.0\r\n\r\n";
    noxtls_tls_connection_t conn;
    noxtls_return_t rc;

    rc = load_trust_anchor(ca_der, ca_der_len);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    /* mbedtls_ssl_init + mbedtls_ssl_config_defaults + mbedtls_ssl_setup */
    rc = noxtls_tls_connection_init(&conn, TLS_ROLE_CLIENT);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    /* mbedtls_ssl_set_bio */
    rc = noxtls_tls_connection_set_io_callbacks(&conn, net_send, net_recv, &fd);

    /* mbedtls_ssl_set_hostname */
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_tls_connection_set_sni(&conn, (const uint8_t *)host, (uint16_t)strlen(host));
    }

    /* mbedtls_ssl_handshake */
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_tls_connection_connect(&conn);
    }

    /* mbedtls_ssl_write */
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_tls_connection_send(&conn, (const uint8_t *)request, (uint32_t)(sizeof(request) - 1U));
    }

    /* mbedtls_ssl_read: *reply_len is the buffer size on entry and the byte count on return */
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_tls_connection_recv(&conn, reply, reply_len);
    }

    /* mbedtls_ssl_close_notify + mbedtls_ssl_free */
    (void)noxtls_tls_connection_close(&conn);
    (void)noxtls_tls_connection_free(&conn);
    return rc;
}
```

What disappeared in the port:

- `mbedtls_entropy_init()`, `mbedtls_ctr_drbg_init()`, `mbedtls_ctr_drbg_seed()` and `mbedtls_ssl_conf_rng()`. On a hosted OS the entropy source is already wired. On an MCU you install it once. See [Entropy and RNG](./entropy.md).
- `mbedtls_ssl_config_init()` and `mbedtls_ssl_config_defaults()`. The role is an argument of `noxtls_tls_connection_init()`. The transport (stream or datagram) is chosen by the context type.
- `mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED)`. Verification is always on.
- The loop around `mbedtls_ssl_handshake()`. In blocking mode `noxtls_tls_connection_connect()` returns when the handshake is done.

## TLS connection functions

| Mbed TLS 3.x | NoxTLS | Notes |
|---|---|---|
| `mbedtls_ssl_init()`, `mbedtls_ssl_config_init()`, `mbedtls_ssl_config_defaults()`, `mbedtls_ssl_setup()` | `noxtls_tls_connection_init(&conn, TLS_ROLE_CLIENT)` or `TLS_ROLE_SERVER` | One call. `noxtls_tls_connection_init_version()` pins one protocol version. |
| `mbedtls_ssl_set_bio()` | `noxtls_tls_connection_set_io_callbacks()` | See [I/O callbacks](#io-callbacks). There is no separate receive-with-timeout callback. |
| `mbedtls_ssl_set_hostname()` | `noxtls_tls_connection_set_sni()` | Sets the SNI and the name checked against the certificate. The string is borrowed, not copied. |
| `mbedtls_ssl_handshake()` | `noxtls_tls_connection_connect()` (client), `noxtls_tls_connection_accept()` (server), `noxtls_tls_connection_handshake()` (either, nonblocking) | |
| `mbedtls_ssl_read()` | `noxtls_tls_connection_recv(&conn, buf, &len)` | `len` is the buffer size on entry and the byte count on return |
| `mbedtls_ssl_write()` | `noxtls_tls_connection_send(&conn, data, len)` | Returns a status, not a count |
| `mbedtls_ssl_close_notify()` | `noxtls_tls_connection_close()` | |
| `mbedtls_ssl_free()`, `mbedtls_ssl_config_free()` | `noxtls_tls_connection_free()` | Frees the connection and clears the structure |
| `mbedtls_ssl_conf_min_tls_version()`, `mbedtls_ssl_conf_max_tls_version()` | `noxtls_tls_connection_set_version_range(&conn, TLS_VERSION_1_2, TLS_VERSION_1_3)` | |
| `mbedtls_ssl_conf_ciphersuites()` | `noxtls_tls_connection_set_client_cipher_suites()`, `noxtls_tls_connection_set_server_cipher_suites()` | Wire IDs. The client list applies to TLS 1.2 only. |
| `mbedtls_ssl_conf_groups()` | `noxtls_tls_connection_set_client_groups()` | |
| `mbedtls_ssl_conf_sig_algs()` | `noxtls_tls_connection_set_client_signature_algorithms()` | |
| `mbedtls_ssl_conf_alpn_protocols()` on a server | `noxtls_tls_connection_set_server_alpn_protocols()` | |
| `mbedtls_ssl_conf_alpn_protocols()` on a client | No equivalent | 0.4.0 has no call for a client to offer ALPN |
| `mbedtls_ssl_conf_max_frag_len()` | `noxtls_tls_connection_set_maximum_record_payload()` | Also negotiates `record_size_limit` in TLS 1.3 |
| `mbedtls_ssl_get_version()`, `mbedtls_ssl_get_ciphersuite()` | `noxtls_tls_connection_get_version()`, `noxtls_tls_connection_get_cipher_suite()` | Return the wire values, not strings |
| `mbedtls_ssl_get_peer_cert()` | `noxtls_tls_connection_get_peer_certificate()` | Returns the peer leaf as DER |
| `mbedtls_ssl_get_verify_result()` | The handshake return code, then `noxtls_cert_verify_failure_get()` | See [Error codes](#error-codes) |
| `mbedtls_ssl_conf_read_timeout()` | No equivalent | Implement the timeout in your receive callback |
| `mbedtls_ssl_conf_renegotiation()`, `mbedtls_ssl_renegotiate()` | No equivalent in the unified API | A TLS 1.2 server context can send a HelloRequest (see the [TLS 1.2 API](../api/tls12.md)). In TLS 1.3, refresh keys with `noxtls_tls13_send_key_update()`. |
| `mbedtls_ssl_set_export_keys_cb()` | `noxtls_tls_connection_export_keying_material()` | An RFC 5705 and RFC 8446 exporter. The raw traffic secrets are not handed to the application. |

## I/O callbacks

| | Mbed TLS 3.x | NoxTLS |
|---|---|---|
| Send | `int f_send(void *ctx, const unsigned char *buf, size_t len)` | `int32_t send_cb(void *user, const uint8_t *data, uint32_t len)` |
| Receive | `int f_recv(void *ctx, unsigned char *buf, size_t len)` | `int32_t recv_cb(void *user, uint8_t *data, uint32_t len)` |
| Success | Bytes moved. A short count is allowed and the library calls again. | Blocking mode: exactly `len`. A short count fails the operation. Nonblocking mode: any count from 1 to `len`. |
| Would block | Return `MBEDTLS_ERR_SSL_WANT_READ` or `MBEDTLS_ERR_SSL_WANT_WRITE` | Nonblocking mode only: return `TLS_IO_WOULD_BLOCK` or `0` |
| Error | Negative error code | Any other negative value |

The short-count rule is the one that breaks ported callbacks. A callback that wraps a single `recv()` works with Mbed TLS and fails at random with NoxTLS in blocking mode, whenever TCP delivers a record in two pieces. Loop inside the callback, as the example above does, or use nonblocking mode.

`mbedtls_net_send()` and `mbedtls_net_recv()` have no counterpart. NoxTLS has no socket module. Write the two callbacks over your own sockets, as the example above does.

### Nonblocking handshakes

The Mbed TLS loop that retries on `MBEDTLS_ERR_SSL_WANT_READ` and `MBEDTLS_ERR_SSL_WANT_WRITE` ports directly. NoxTLS needs one extra call to select nonblocking mode. This file compiles as is. Supply `wait_readable()` and `wait_writable()` from your event loop.

```c
#include "noxtls_common.h"
#include "noxtls_tls_unified.h"

/* Your event loop: block until the socket is readable or writable. */
extern void wait_readable(void *io);
extern void wait_writable(void *io);

/* conn is initialized and its I/O callbacks return TLS_IO_WOULD_BLOCK when they cannot progress. */
noxtls_return_t handshake_nonblocking(noxtls_tls_connection_t *conn, void *io)
{
    noxtls_return_t rc = noxtls_tls_connection_set_io_mode(conn, TLS_IO_MODE_NON_BLOCKING);

    while (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_tls_connection_handshake(conn);
        if (rc == NOXTLS_RETURN_WANT_READ) {
            wait_readable(io);
            rc = NOXTLS_RETURN_SUCCESS;
        } else if (rc == NOXTLS_RETURN_WANT_WRITE) {
            wait_writable(io);
            rc = NOXTLS_RETURN_SUCCESS;
        } else {
            break;   /* NOXTLS_RETURN_SUCCESS: handshake complete. Anything else: fatal. */
        }
    }
    return rc;
}
```

`noxtls_tls_connection_recv()` and `noxtls_tls_connection_send()` return the same two codes in nonblocking mode. `noxtls_tls_connection_flush()` pushes pending encrypted output without advancing the handshake. More in [Nonblocking I/O](./nonblocking-io.md).

## Certificates and keys

| Mbed TLS 3.x | NoxTLS | Notes |
|---|---|---|
| `mbedtls_x509_crt_init()`, `mbedtls_x509_crt_free()` | `noxtls_x509_certificate_init()`, `noxtls_x509_certificate_free()` | Type `x509_certificate_t` |
| `mbedtls_x509_crt_parse()` | `noxtls_x509_certificate_parse_der()` or `noxtls_x509_certificate_parse_pem()` | One certificate per call. The Mbed TLS function accepts a concatenated PEM bundle and builds a linked list. In NoxTLS add each certificate to an `x509_certificate_chain_t` with `noxtls_x509_certificate_chain_add_der()`. |
| `mbedtls_x509_crt_parse_der_nocopy()` | `noxtls_x509_certificate_parse_der_nocopy()` | For certificates held in flash |
| `mbedtls_x509_crt_parse_file()` | `noxtls_x509_certificate_load_file()` | Needs `NOXTLS_HAVE_FILE_IO=1` |
| `mbedtls_ssl_conf_ca_chain()` | `noxtls_x509_trust_store_set()` (process-wide), or `noxtls_tls_connection_set_tls13_peer_verify_policy()` (per connection) | Flash-resident anchors: `noxtls_x509_trust_store_set_der_nocopy()` |
| CRL argument of `mbedtls_ssl_conf_ca_chain()`, `mbedtls_x509_crl_parse()` | `noxtls_tls_connection_set_verify_crl()` | |
| `mbedtls_x509_crt_verify()` | `noxtls_x509_verify_cert_with_policy()` | |
| `mbedtls_ssl_conf_own_cert()` on a server | `noxtls_tls_connection_set_server_cert()`, `noxtls_tls_connection_set_server_cert_chain()`, and `noxtls_tls_connection_set_server_private_key_ecdsa()` or `noxtls_tls_connection_set_server_private_key()` (RSA) | Certificates are DER |
| `mbedtls_ssl_conf_own_cert()` on a client | `noxtls_tls_connection_set_client_cert_ecdsa()` or `noxtls_tls_connection_set_client_cert_rsa()` | |
| `mbedtls_ssl_conf_authmode()` on a server | `noxtls_tls_connection_set_request_client_auth()`, `noxtls_tls_connection_set_require_client_auth()` | See [Mutual TLS](./mutual-tls.md) |
| `mbedtls_pk_init()`, `mbedtls_pk_free()` | `noxtls_x509_private_key_init()`, `noxtls_x509_private_key_free()` | Type `x509_private_key_t` |
| `mbedtls_pk_parse_key()` | `noxtls_x509_private_key_parse_der()`, `noxtls_x509_private_key_parse_pem()`, and the `_with_password` variants | No RNG argument |
| `mbedtls_pk_parse_keyfile()` | `noxtls_x509_private_key_load_file()` | |
| `mbedtls_pk_context` passed to TLS | Convert with `noxtls_x509_private_key_to_ecc_key()` or `noxtls_x509_private_key_to_rsa_key()`, then pass the `ecc_key_t` or RSA key to the TLS setter | There is no algorithm-neutral key type in the TLS setters |
| `mbedtls_pk_sign()`, `mbedtls_pk_verify()` | `noxtls_ecdsa_sign()`, `noxtls_ecdsa_verify()`, `noxtls_rsa_sign()`, `noxtls_rsa_verify()`, `noxtls_rsa_sign_pss()`, `noxtls_rsa_verify_pss()` | Call the function for the algorithm. There is no `mbedtls_pk_*` style dispatcher. |
| `mbedtls_pk_setup_opaque()` (key held in a secure element) | `noxtls_ecc_opaque_bind()`; for ATECC608, `noxtls_atecc608_bind_ecc_key()` | See [ATECC608 secure element](../atecc608-secure-element.md) |

Details of verification, hostname checks and time handling are in [Certificate verification](./certificate-verification.md).

## Random numbers

| Mbed TLS 3.x | NoxTLS | Notes |
|---|---|---|
| `mbedtls_entropy_init()`, `mbedtls_entropy_func()` | Nothing to call | The library reads the selected entropy source itself |
| `mbedtls_entropy_add_source()`, or `mbedtls_hardware_poll()` with `MBEDTLS_ENTROPY_HARDWARE_ALT` | `noxtls_drbg_set_entropy_callback()` and `noxtls_drbg_set_entropy_source(NOXTLS_ENTROPY_SOURCE_CUSTOM)` | One callback for the process. It must return full-entropy bytes. Mbed TLS accumulates several weak sources. NoxTLS does not. |
| `MBEDTLS_NO_PLATFORM_ENTROPY` | Define `NOXTLS_CUSTOM_ENTROPY_ONLY` | |
| `mbedtls_ctr_drbg_init()`, `mbedtls_ctr_drbg_seed()` | Not needed for TLS. For your own use: `drbg_instantiate()` | Pass `NULL` entropy input to draw from the entropy source |
| `mbedtls_ctr_drbg_random()` | `drbg_generate()` | The length is in bits |
| `mbedtls_ctr_drbg_reseed()` | `drbg_reseed()` | |
| `mbedtls_ctr_drbg_free()` | `noxtls_drbg_uninstantiate()` | |
| `mbedtls_ssl_conf_rng()` | No equivalent, not needed | |

See [Entropy and RNG](./entropy.md) and the [DRBG API](../api/drbg.md).

## Sessions, PSK and DTLS

| Mbed TLS 3.x | NoxTLS | Notes |
|---|---|---|
| `mbedtls_ssl_conf_psk()` | `tls13_set_external_psk()` on a `tls13_context_t` | TLS 1.3 and DTLS 1.3 external PSK. See [Pre-shared keys](./psk.md). |
| `mbedtls_ssl_get_session()`, `mbedtls_ssl_session_save()` | `noxtls_tls13_session_export()` | |
| `mbedtls_ssl_set_session()`, `mbedtls_ssl_session_load()` | `noxtls_tls13_session_import()`, or `noxtls_tls_connection_set_tls13_session()` on the unified API | See [Session resumption](./session-resumption.md) |
| `mbedtls_ssl_conf_session_tickets()` | Build-time: `NOXTLS_TLS13_PSK_TICKET_STORE_MAX`, `NOXTLS_TLS12_TICKET_CACHE_SIZE` | |
| `mbedtls_ssl_conf_early_data()` | `noxtls_tls13_set_max_early_data_size()`, `noxtls_tls13_send_early_data()` | 0-RTT is opt-in |
| `MBEDTLS_SSL_TRANSPORT_DATAGRAM` in `mbedtls_ssl_config_defaults()` | `noxtls_dtls13_context_init()` or `noxtls_dtls12_context_init()` | DTLS uses the version-specific contexts, not the unified connection |
| `mbedtls_ssl_set_mtu()` | `noxtls_dtls_set_mtu()` | |
| `mbedtls_ssl_conf_handshake_timeout()` | `dtls_set_retransmit()` | |
| `mbedtls_ssl_set_timer_cb()` | `noxtls_tls_set_time_callback()` | One monotonic millisecond clock callback. No set-timer and get-timer pair. |
| `mbedtls_ssl_conf_dtls_cookies()`, `mbedtls_ssl_set_client_transport_id()` | `noxtls_dtls13_set_cookie_exchange()`, `noxtls_dtls_set_peer_identity()` | |
| `mbedtls_ssl_conf_cid()`, `mbedtls_ssl_set_cid()` | `noxtls_dtls13_set_own_connection_id()` | DTLS 1.3 connection IDs |

A complete DTLS endpoint is in [Your first DTLS endpoint](../start-here/dtls-embedded.md) and [DTLS 1.3](../dtls13.md).

## Error codes

Mbed TLS errors are negative integers that combine a module and a reason. NoxTLS return codes are a single flat list, documented in [Return codes](../api/return_codes.md).

| Mbed TLS 3.x | NoxTLS | Handling |
|---|---|---|
| `0` | `NOXTLS_RETURN_SUCCESS` | |
| `MBEDTLS_ERR_SSL_WANT_READ` | `NOXTLS_RETURN_WANT_READ` | Retry when the transport is readable |
| `MBEDTLS_ERR_SSL_WANT_WRITE` | `NOXTLS_RETURN_WANT_WRITE` | Retry when the transport is writable |
| `MBEDTLS_ERR_SSL_ALLOC_FAILED` | `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` | `noxtls_mem_get_last_error()` gives the failing request |
| `MBEDTLS_ERR_SSL_BAD_INPUT_DATA` | `NOXTLS_RETURN_INVALID_PARAM`, `NOXTLS_RETURN_NULL` | |
| `MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL` | `NOXTLS_RETURN_BUFFER_TOO_SMALL` | |
| `MBEDTLS_ERR_SSL_INVALID_MAC` | `NOXTLS_RETURN_TLS_RECORD_AUTH_FAILED` | Fatal |
| `MBEDTLS_ERR_SSL_TIMEOUT` | `NOXTLS_RETURN_TIMEOUT` | |
| `MBEDTLS_ERR_X509_CERT_VERIFY_FAILED` | `NOXTLS_RETURN_CERT_VERIFY_FAILED`, or one of the specific codes in the next rows | Fatal |
| `MBEDTLS_X509_BADCERT_EXPIRED` flag | `NOXTLS_RETURN_CERT_EXPIRED` | |
| `MBEDTLS_X509_BADCERT_FUTURE` flag | `NOXTLS_RETURN_CERT_NOT_YET_VALID` | |
| `MBEDTLS_X509_BADCERT_CN_MISMATCH` flag | `NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH` | |
| `MBEDTLS_X509_BADCERT_NOT_TRUSTED` flag | `NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED`, `NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED` | |
| `MBEDTLS_X509_BADCERT_REVOKED` flag | `NOXTLS_RETURN_CERT_REVOKED` | |
| `MBEDTLS_ERR_SSL_NO_CLIENT_CERTIFICATE` | `NOXTLS_RETURN_CERT_REQUIRED` | |
| `MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE` | A protocol error code. Read the alert with `noxtls_tls_get_last_alert_received()` | |
| `MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY` | No dedicated code | Check the last received alert with `noxtls_tls_get_last_alert_received()` |
| `mbedtls_strerror()` | `noxtls_tls_return_name()` | Returns a short constant name such as `"RECORD_OVERFLOW"` |

Mbed TLS reports verification problems as a bit mask from `mbedtls_ssl_get_verify_result()`. NoxTLS returns the first failure as the handshake return code and keeps the detail in one record. This file compiles as is:

```c
#include <stdio.h>

#include "noxtls_common.h"
#include "noxtls_tls_common.h"
#include "noxtls_x509.h"

void report_tls_error(noxtls_return_t rc)
{
    noxtls_cert_verify_failure_info_t info;

    printf("TLS error %u (%s)\n", (unsigned)rc, noxtls_tls_return_name(rc));

    noxtls_cert_verify_failure_get(&info);
    if (info.populated != 0) {
        printf("certificate %u failed with %u, subject %s\n",
               (unsigned)info.cert_index, (unsigned)info.return_code,
               (const char *)info.subject_dn);
    }
}
```

The text fields need `NOXTLS_X509_FAIL_INFO=1`, which is the default outside the `minimal_tls_client` profile. See [Error handling](./error-handling.md).

## mbedtls_config.h options

| `mbedtls_config.h` | NoxTLS CMake option or macro |
|---|---|
| `MBEDTLS_SSL_TLS_C` | `NOXTLS_CFG_FEATURE_TLS` |
| `MBEDTLS_SSL_PROTO_TLS1_2` | `NOXTLS_CFG_FEATURE_TLS12` |
| `MBEDTLS_SSL_PROTO_TLS1_3` | `NOXTLS_CFG_FEATURE_TLS13` |
| `MBEDTLS_SSL_PROTO_DTLS` | `NOXTLS_CFG_FEATURE_DTLS` |
| `MBEDTLS_SSL_CLI_C` | `NOXTLS_FEATURE_TLS_CLIENT` |
| `MBEDTLS_SSL_SRV_C` | `NOXTLS_FEATURE_TLS_SERVER` |
| `MBEDTLS_SSL_IN_CONTENT_LEN`, `MBEDTLS_SSL_OUT_CONTENT_LEN` | `NOXTLS_TLS_MAX_RECORD_SIZE` (one value for both directions) |
| `MBEDTLS_SSL_MAX_FRAGMENT_LENGTH` | Always built. Request it with `noxtls_tls_connection_set_maximum_record_payload()`. |
| `MBEDTLS_SSL_SESSION_TICKETS` | `NOXTLS_TLS13_PSK_TICKET_STORE_MAX`, `NOXTLS_TLS12_TICKET_CACHE_SIZE` (0 removes the store) |
| `MBEDTLS_SSL_EARLY_DATA` | `NOXTLS_TLS13_SERVER_MAX_EARLY_DATA` and the run-time opt-in |
| `MBEDTLS_SSL_KEEP_PEER_CERTIFICATE` | `NOXTLS_TLS_RETAIN_PEER_CERT` |
| `MBEDTLS_X509_CRT_PARSE_C` | `NOXTLS_CFG_FEATURE_CERT` |
| `MBEDTLS_X509_CRT_WRITE_C`, `MBEDTLS_X509_CSR_WRITE_C` | `NOXTLS_CFG_HAVE_CERT_WRITE` |
| `MBEDTLS_RSA_C` | `NOXTLS_CFG_FEATURE_RSA` |
| `MBEDTLS_ECP_C` | `NOXTLS_CFG_FEATURE_ECC` |
| `MBEDTLS_ECDSA_C`, `MBEDTLS_ECDH_C` | `NOXTLS_CFG_FEATURE_ECDSA`, `NOXTLS_CFG_FEATURE_ECDH` |
| `MBEDTLS_ECP_DP_SECP256R1_ENABLED` and the other curve switches | `NOXTLS_ECC_ENABLE_SECP256R1` and the other `NOXTLS_ECC_ENABLE_<curve>` macros; `NOXTLS_CFG_FEATURE_X25519`, `NOXTLS_CFG_FEATURE_X448` |
| `MBEDTLS_DHM_C` | `NOXTLS_CFG_FEATURE_DH` |
| `MBEDTLS_AES_C`, `MBEDTLS_GCM_C`, `MBEDTLS_CCM_C` | `NOXTLS_CFG_FEATURE_AES`, `NOXTLS_CFG_FEATURE_AES_GCM`, `NOXTLS_CFG_FEATURE_AES_CCM` |
| `MBEDTLS_CHACHAPOLY_C` | `NOXTLS_CFG_FEATURE_CHACHA20_POLY1305` |
| `MBEDTLS_CMAC_C` | `NOXTLS_CFG_FEATURE_AES_CMAC` |
| `MBEDTLS_AES_ROM_TABLES` | `NOXTLS_AES_ROM_TABLES` (applies only with `NOXTLS_AES_CONSTANT_TIME=0`) |
| `MBEDTLS_AES_FEWER_TABLES` | `NOXTLS_AES_COMPACT_TABLES` (same condition) |
| `MBEDTLS_SHA256_C`, `MBEDTLS_SHA384_C`, `MBEDTLS_SHA512_C`, `MBEDTLS_SHA3_C` | `NOXTLS_CFG_FEATURE_SHA256`, `_SHA384`, `_SHA512`, `_SHA3` |
| `MBEDTLS_SHA1_C`, `MBEDTLS_MD5_C` | `NOXTLS_CFG_FEATURE_SHA1`, `NOXTLS_CFG_FEATURE_MD5` |
| `MBEDTLS_MD_C` (HMAC), `MBEDTLS_HKDF_C` | `NOXTLS_CFG_FEATURE_HMAC`, `NOXTLS_CFG_FEATURE_HKDF` |
| `MBEDTLS_CTR_DRBG_C` | `NOXTLS_CFG_FEATURE_DRBG` |
| `MBEDTLS_ECJPAKE_C`, `MBEDTLS_KEY_EXCHANGE_ECJPAKE_ENABLED` | `NOXTLS_CFG_FEATURE_ECJPAKE`, `NOXTLS_CFG_FEATURE_DTLS_ECJPAKE` |
| `MBEDTLS_LMS_C` | `NOXTLS_CFG_FEATURE_LMS_HSS` |
| `MBEDTLS_HAVE_TIME`, `MBEDTLS_HAVE_TIME_DATE` | `NOXTLS_HAVE_TIME` |
| `MBEDTLS_FS_IO` | `NOXTLS_HAVE_FILE_IO` |
| `MBEDTLS_PLATFORM_MEMORY` with `mbedtls_platform_set_calloc_free()` | No run-time hook. Choose the allocator at build time. |
| `MBEDTLS_MEMORY_BUFFER_ALLOC_C` with `mbedtls_memory_buffer_alloc_init()` | `NOXTLS_USE_STATIC_BUFFERS=1` with `noxtls_mem_init()`; or `NOXTLS_CONFIG_STATIC_MEMORY` for no heap at all |
| `MBEDTLS_THREADING_C`, `MBEDTLS_THREADING_ALT` with `mbedtls_threading_set_alt()` | `noxtls_drbg_set_lock_callbacks()` at run time. See [Threading](./threading.md). |
| `MBEDTLS_ENTROPY_HARDWARE_ALT` | `noxtls_drbg_set_entropy_callback()` at run time |
| `MBEDTLS_DEBUG_C` with `mbedtls_debug_set_threshold()` | `NOXTLS_DEBUG_PRINTF_STDIO=ON` with `noxtls_debug_set_level()` |
| `MBEDTLS_NET_C` | No equivalent. Write the two I/O callbacks. |
| `MBEDTLS_USE_PSA_CRYPTO`, `MBEDTLS_PSA_CRYPTO_C` | No equivalent |

NoxTLS profiles replace most hand editing of a config header. Start from `-DNOXTLS_PROFILE=minimal_tls_client` or another profile and adjust from there. See the [configuration reference](../configuration-guide.md).

## Crypto primitives

If your application also calls Mbed TLS crypto directly, these are the nearest NoxTLS functions. Follow the link for prototypes and buffer sizes.

| Job | Mbed TLS 3.x | NoxTLS | Reference |
|---|---|---|---|
| SHA-256 | `mbedtls_sha256()`, `mbedtls_sha256_starts()`, `_update()`, `_finish()` | `noxtls_sha256_init()`, `noxtls_sha256_update()`, `noxtls_sha256_finish()` | [SHA-256](../api/sha256.md) |
| HMAC | `mbedtls_md_hmac()` | `noxtls_hmac_compute()`, or `noxtls_hmac_init()`, `_update()`, `_final()` | [HMAC](../api/hmac.md) |
| HKDF | `mbedtls_hkdf()` | `noxtls_hkdf_extract()`, `noxtls_hkdf_expand()` | [KDF](../api/kdf.md) |
| AES-GCM | `mbedtls_gcm_crypt_and_tag()`, `mbedtls_gcm_auth_decrypt()` | `noxtls_aes_gcm_encrypt()`, `noxtls_aes_gcm_decrypt()` | [AES-GCM](../api/aes_gcm.md) |
| ECDSA | `mbedtls_ecdsa_sign()`, `mbedtls_ecdsa_verify()` | `noxtls_ecdsa_sign()`, `noxtls_ecdsa_verify()` | [ECC](../api/ecc.md) |
| ECDH | `mbedtls_ecdh_compute_shared()` | `noxtls_ecdh_compute_shared_secret()` | [ECC](../api/ecc.md) |
| X25519 | `mbedtls_ecdh_*` with Curve25519 | `noxtls_x25519_public_key()`, `noxtls_x25519_shared_secret()` | [X25519](../api/x25519.md) |
| RSA | `mbedtls_rsa_pkcs1_sign()`, `mbedtls_rsa_pkcs1_verify()` | `noxtls_rsa_sign()`, `noxtls_rsa_verify()` | [RSA](../api/rsa.md) |

## What has no equivalent

- The PSA Crypto API (`psa_*`) and PSA key IDs. Secure-element keys use the opaque ECC binding described in [ATECC608 secure element](../atecc608-secure-element.md).
- A shared configuration object. Write one function that applies your settings to a connection and call it for each one.
- An option to skip server certificate verification on a client. For tests, add your test CA to the trust store.
- The `mbedtls_net_*` socket helpers.
- Client-side ALPN.
- Renegotiation control in the unified API.
- The generic `mbedtls_pk_*`, `mbedtls_md_*` and `mbedtls_cipher_*` dispatch layers. Call the algorithm functions directly.
- Run-time allocator replacement.

## Features to consider after the port

Mbed TLS 3.x does not implement DTLS 1.3 or the NIST post-quantum algorithms ML-KEM and ML-DSA. If you carried a second library or a vendor patch for one of these, the port may let you remove it. Each feature below is off by default unless noted.

- DTLS 1.3, including connection IDs. On by default with `NOXTLS_CFG_FEATURE_DTLS`. See [DTLS 1.3](../dtls13.md).
- Post-quantum algorithms: ML-KEM, ML-DSA, SLH-DSA, HQC, Falcon, LMS and XMSS, and post-quantum groups and signatures in TLS 1.3. See the [post-quantum overview](../quantum-crypto.md).
- A CNSA 2.0 TLS 1.3 profile. See [CNSA 2.0 integration](../cnsa2-integration.md).
- SPAKE2+ with a Matter profile. See [SPAKE2+](../spake2p.md).
- Build-time sized memory that returns the handshake memory after the handshake. See [Static memory](../static-memory.md).

## Porting order

1. Build NoxTLS for your host and run its tests. See the [quickstart](../start-here/quickstart.md).
2. Port the transport callbacks. Make them loop until all bytes are moved, or switch to nonblocking mode.
3. Replace the entropy and DRBG set-up with nothing on a host, or with one entropy callback on an MCU.
4. Replace the trust anchor loading.
5. Replace the connection set-up, handshake, read and write calls. Fix every `ret < 0` test.
6. Map your `mbedtls_config.h` to a profile and a few options, then measure. See [Footprint tuning](./footprint-tuning.md).
7. Install the lock if you use more than one thread.
