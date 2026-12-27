---
sidebar_position: 15
title: TLS 1.2
description: "NoxTLS TLS 1.2 API reference: context lifetime, blocking and polled handshakes, certificates, client authentication, session resumption, OCSP stapling and exporters."
keywords:
  - noxtls
  - tls 1.2
  - dtls 1.2
  - ecdhe
  - aes-gcm
  - embedded tls
---

# TLS 1.2

:::warning
TLS 1.2 is a legacy protocol version. New deployments should use TLS 1.3 where possible, and existing TLS 1.2 deployments should plan an upgrade path to TLS 1.3.
:::

TLS 1.2 (RFC 5246) client and server. The same context type also carries DTLS 1.2, and, when enabled at build time, TLS 1.0 and TLS 1.1.

## Header and enablement

Header: `noxtls_tls12.h`. It includes `noxtls_tls_common.h` and `noxtls_dtls_common.h`.

| Feature | Build setting |
|---------|---------------|
| TLS 1.2 | `NOXTLS_CFG_FEATURE_TLS=ON` and `NOXTLS_CFG_FEATURE_TLS12=ON` |
| Legacy cipher suites (CBC, 3DES, RSA key transport) | `NOXTLS_CFG_TLS12_ENABLE_LEGACY_CIPHER_SUITES` (default off) |
| SHA-1 signatures | `NOXTLS_CFG_TLS12_ENABLE_SHA1_SIGNATURES` (default off) |
| Server session caches | `NOXTLS_TLS12_SESSION_CACHE_SIZE` (16), `NOXTLS_TLS12_TICKET_CACHE_SIZE` (32) |
| EC-JPAKE for DTLS 1.2 | `NOXTLS_FEATURE_DTLS_ECJPAKE`, see [EC-JPAKE](../ecjpake.md) |

With both legacy switches off, a TLS 1.2 handshake negotiates only forward-secret AEAD suites and never signs or accepts a SHA-1 signature. See the [configuration guide](../configuration-guide.md#tls-12-secure-defaults-and-legacy-compatibility).

## Minimal example

A complete translation unit: a TLS 1.2 client. Install trust anchors first. See [Certificate verification](../guides/certificate-verification.md).

```c
#include <string.h>
#include "noxtls_common.h"
#include "noxtls_tls_common.h"
#include "noxtls_tls12.h"

extern int32_t send_cb(void *user, const uint8_t *data, uint32_t len);
extern int32_t recv_cb(void *user, uint8_t *data, uint32_t len);

noxtls_return_t tls12_client_roundtrip(void *transport, const char *host,
                                       const uint8_t *req, uint32_t req_len,
                                       uint8_t *resp, uint32_t *resp_len)
{
    static tls12_context_t ctx;          /* several kilobytes: keep it off small stacks */
    noxtls_return_t rc;

    /* Detect a noxtls_config.h mismatch between the application and the library. */
    if (noxtls_tls12_context_size() != (uint32_t)sizeof(tls12_context_t)) {
        return NOXTLS_RETURN_FAILED;
    }

    rc = noxtls_tls12_context_init(&ctx, TLS_ROLE_CLIENT);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    (void)noxtls_tls_set_io_callbacks(&ctx.base.base, send_cb, recv_cb, transport);

    ctx.server_name = (const uint8_t *)host;       /* borrowed, not copied */
    ctx.server_name_len = (uint16_t)strlen(host);

    rc = noxtls_tls12_connect(&ctx);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_tls12_send(&ctx, req, req_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_tls12_recv(&ctx, resp, resp_len);   /* *resp_len: capacity in, bytes out */
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_tls12_close(&ctx);
    }
    (void)noxtls_tls12_context_free(&ctx);
    return rc;
}
```

## Context lifetime and ownership

| Item | Rule |
|------|------|
| `tls12_context_t` | Caller-allocated. Initialize, use, then free with `noxtls_tls12_context_free()`. |
| `ctx.server_name` | Borrowed. Enables SNI and the hostname check on a client. |
| `ctx.server_cert` on a server | Borrowed DER leaf (or SubjectPublicKeyInfo for raw public keys). You keep the buffer. |
| `ctx.server_cert` on a client | The received server leaf. Owned by the context. |
| RSA and ECDSA key objects | Borrowed (`rsa_key_t *`, `ecc_key_t *`). |
| Client certificate set with `noxtls_tls12_set_client_cert_*()` | Borrowed DER. This differs from TLS 1.3, which copies it. |
| Chains, allow-lists, ALPN lists, CRL, OCSP response, verify policy | Borrowed pointers. |
| Received client certificate and stapled OCSP response | Owned by the context, valid until it is freed. |

Make configuration calls after context init and before the handshake starts.

## Types and constants

### tls12_context_t

The connection context. The first member is `dtls_context_t base`, so `&ctx.base.base` is the [common TLS context](./tls.md#tls_context_t) and `&ctx.base` is the [DTLS base](./dtls.md#dtls_context_t). It holds the handshake state (randoms, cipher suite, keys, IVs, MAC keys, sequence numbers), certificates, key exchange state, extensions, SNI, renegotiation state, RFC 6066 maximum fragment length, raw public key options and workspaces.

Fields that applications read or set directly:

| Field | Use |
|-------|-----|
| `server_name`, `server_name_len` | Client: SNI host name. |
| `server_cert`, `server_cert_len` | Server: DER leaf to present. Client: the peer leaf after the handshake. |
| `cipher_suite` | Negotiated suite. |
| `negotiated_alpn`, `negotiated_alpn_len` | Negotiated ALPN protocol. |
| `session_resume` | 1 when the handshake resumed a session. |

### Constants

| Constant | Value | Meaning |
|----------|-------|---------|
| `TLS12_SESSION_CACHE_SIZE`, `TLS12_TICKET_CACHE_SIZE` | From configuration, 0 in a client-only build | Server cache sizes. |
| `TLS12_TICKET_MAX_LEN` | `NOXTLS_TLS12_TICKET_MAX_LEN` (256) | Largest ticket a client stores. |
| `TLS12_SERVER_TICKET_LEN` | 48 | Length of tickets this server issues. |
| `TLS12_TICKET_LIFETIME_HINT` | 86400 | Ticket lifetime hint in seconds. |
| `TLS12_SESSION_LIFETIME_SECONDS` | 86400 | Lifetime of a session-ID cache entry. |
| `NOXTLS_TLS12_CACHE_LOCK()`, `NOXTLS_TLS12_CACHE_UNLOCK()` | Empty by default | Hooks for locking the process-global caches. |

## Context

### `noxtls_tls12_context_init`

```c
noxtls_return_t noxtls_tls12_context_init(tls12_context_t *ctx, tls_role_t role);
```

Initialize a TLS 1.2 context. Set I/O callbacks on `ctx->base.base` before connect or accept.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_NOT_ENOUGH_MEMORY`; `NOXTLS_RETURN_NOT_SUPPORTED` when the role is compiled out.

### `noxtls_tls12_context_init_with_version`

```c
noxtls_return_t noxtls_tls12_context_init_with_version(tls12_context_t *ctx, tls_role_t role, uint16_t version);
```

Initialize for a specific version: `TLS_VERSION_1_0`, `TLS_VERSION_1_1` or `TLS_VERSION_1_2`. The older versions need `NOXTLS_FEATURE_TLS10` or `NOXTLS_FEATURE_TLS11`. Same return codes.

### `noxtls_dtls12_context_init`

```c
noxtls_return_t noxtls_dtls12_context_init(tls12_context_t *ctx, tls_role_t role);
```

Initialize for DTLS 1.2. Use [noxtls_dtls_set_mtu](./dtls.md#noxtls_dtls_set_mtu) and related DTLS options as needed. See [DTLS 1.2](./dtls12.md).

### `noxtls_tls12_context_free`

```c
noxtls_return_t noxtls_tls12_context_free(tls12_context_t *ctx);
```

Free the context and the resources it owns. Since 0.3.0 this also erases, with `noxtls_secure_zero()`, the secrets held in the caller-owned context: premaster and master secret, traffic keys, IVs, MAC keys, Finished data and buffered application plaintext.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`.

### `noxtls_tls12_context_size`

```c
uint32_t noxtls_tls12_context_size(void);
```

**Returns:** `sizeof(tls12_context_t)` as compiled into the library. Compare it with `sizeof(tls12_context_t)` in your own translation units to detect a `noxtls_config.h` mismatch, such as a different `NOXTLS_TLS_MAX_RECORD_SIZE`. Such a mismatch otherwise corrupts memory silently.

### `tls12_set_workspaces`

```c
noxtls_return_t tls12_set_workspaces(tls12_context_t *ctx,
                                     uint8_t *record_workspace,
                                     uint32_t record_workspace_len,
                                     uint8_t *handshake_workspace,
                                     uint32_t handshake_workspace_len);
```

Replace internally allocated workspaces with caller buffers. Call after context init and before connect or accept. The buffers are borrowed. The record workspace must be at least `TLS_MAX_RECORD_SIZE + TLS_RECORD_WORKSPACE_OVERHEAD` bytes and the handshake workspace at least `NOXTLS_TLS_HANDSHAKE_WORKSPACE_SIZE` (default 8192) bytes.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_INVALID_PARAM` for a buffer that is too small.

## Handshake and data

### `noxtls_tls12_connect`

```c
noxtls_return_t noxtls_tls12_connect(tls12_context_t *ctx);
```

Run the full client handshake, ClientHello through Finished, in blocking mode. Set SNI and any client certificate before calling.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED`; `NOXTLS_RETURN_CERT_*` and `NOXTLS_RETURN_CRL_*` for certificate verification failures (a hostname mismatch is `NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH`); `NOXTLS_RETURN_TLS_*` for protocol errors; `NOXTLS_RETURN_TLS_WEAK_DHE_PARAMS` for unacceptable DHE parameters.

### `noxtls_tls12_connect_poll`

```c
noxtls_return_t noxtls_tls12_connect_poll(tls12_context_t *ctx);
```

Advance an initial client handshake when the base context uses `TLS_IO_MODE_NON_BLOCKING`. Call it repeatedly until it returns success or a terminal error. `NOXTLS_RETURN_WANT_READ` and `NOXTLS_RETURN_WANT_WRITE` are resumable outcomes. Flush pending output when the transport is writable. See [Nonblocking I/O](../guides/nonblocking-io.md).

**Returns:** as [noxtls_tls12_connect](#noxtls_tls12_connect), plus `NOXTLS_RETURN_WANT_READ`, `NOXTLS_RETURN_WANT_WRITE` and, for DTLS, `NOXTLS_RETURN_TIMEOUT`.

### `noxtls_tls12_accept`

```c
noxtls_return_t noxtls_tls12_accept(tls12_context_t *ctx);
```

Run the full server handshake. Set the server certificate and the private key (or a crypto provider) before calling.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_FAILED`; `NOXTLS_RETURN_CERT_*` for client certificate failures, including `NOXTLS_RETURN_CERT_REQUIRED`; protocol error codes.

### `noxtls_tls12_accept_poll`

```c
noxtls_return_t noxtls_tls12_accept_poll(tls12_context_t *ctx);
```

Server equivalent of [noxtls_tls12_connect_poll](#noxtls_tls12_connect_poll). Configure I/O and server credentials before the first call.

### `noxtls_tls12_send`

```c
noxtls_return_t noxtls_tls12_send(tls12_context_t *ctx, const uint8_t *data, uint32_t len);
```

Encrypt and send application data. Call after the handshake completes.

- `data` (in): `len` bytes of plaintext. Not retained.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED` when not connected or the transport failed; `NOXTLS_RETURN_INVALID_PARAM`.

### `noxtls_tls12_recv`

```c
noxtls_return_t noxtls_tls12_recv(tls12_context_t *ctx, uint8_t *data, uint32_t *len);
```

Receive application data.

- `data` (out): buffer for plaintext.
- `len` (in, out): capacity on entry, bytes read on return.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_WANT_READ` and `NOXTLS_RETURN_WANT_WRITE` in nonblocking mode; `NOXTLS_RETURN_TIMEOUT` for DTLS when no datagram arrived; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_INVALID_PARAM`; `NOXTLS_RETURN_FAILED`; `NOXTLS_RETURN_BAD_DATA`; `NOXTLS_RETURN_RECORD_OVERFLOW`; `NOXTLS_RETURN_TLS_RECORD_AUTH_FAILED`; `NOXTLS_RETURN_NOT_ENOUGH_MEMORY`.

### `noxtls_tls12_close`

```c
noxtls_return_t noxtls_tls12_close(tls12_context_t *ctx);
```

Send `close_notify` and move to the closing state.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED`; `NOXTLS_RETURN_NOT_ENOUGH_MEMORY`.

### `noxtls_tls12_send_hello_request`

```c
noxtls_return_t noxtls_tls12_send_hello_request(tls12_context_t *ctx);
```

Server: send HelloRequest to ask the client to renegotiate (RFC 5746).

It returns `NOXTLS_RETURN_NOT_SUPPORTED` without sending anything when the client did not signal secure renegotiation (`TLS_EMPTY_RENEGOTIATION_INFO_SCSV` or `renegotiation_info`) in the current handshake (RFC 5746 Section 4.4). The renegotiation ClientHello must carry `renegotiation_info` with the previous client `verify_data` and no SCSV. Otherwise the server sends a fatal `handshake_failure` alert under the current keys and closes the connection (RFC 5746 Section 3.7). On an initial handshake a non-empty `renegotiation_info` is also rejected with `handshake_failure` (Section 3.6).

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED`; `NOXTLS_RETURN_NOT_SUPPORTED`.

## Server certificate and key

Set the server leaf through `ctx.server_cert` and `ctx.server_cert_len`, then give the private key.

### `noxtls_tls12_set_server_private_rsa`

```c
void noxtls_tls12_set_server_private_rsa(tls12_context_t *ctx, void *rsa_key);
```

Server RSA private key (`rsa_key_t *`, borrowed) for the ServerKeyExchange signature. Needed for ECDHE_RSA and DHE_RSA suites.

### `noxtls_tls12_set_server_private_ecdsa`

```c
void noxtls_tls12_set_server_private_ecdsa(tls12_context_t *ctx, void *ecc_key);
```

Server ECDSA private key (`ecc_key_t *`, borrowed) for ECDHE_ECDSA suites.

### `noxtls_tls12_set_server_ecdsa_leaf_certificate`

```c
void noxtls_tls12_set_server_ecdsa_leaf_certificate(tls12_context_t *ctx, const uint8_t *der, uint32_t der_len);
```

Optional ECDSA leaf (DER, borrowed) to present when an ECDHE_ECDSA suite is negotiated and `server_cert` holds an RSA certificate.

### `noxtls_tls12_set_server_rsa_pss_leaf_material`

```c
void noxtls_tls12_set_server_rsa_pss_leaf_material(tls12_context_t *ctx, const uint8_t *der, uint32_t der_len, void *rsa_key, void *parsed_cert);
```

Optional RSASSA-PSS leaf and key for clients that offer only `rsa_pss_pss_*` signature schemes. All pointers are borrowed. `parsed_cert` is optional.

### `noxtls_tls12_set_server_certificate_chain`

```c
void noxtls_tls12_set_server_certificate_chain(tls12_context_t *ctx,
                                               const uint8_t **certs,
                                               const uint32_t *cert_lens,
                                               uint32_t cert_count);
```

Intermediate certificates to send after the leaf. Borrowed arrays and DER buffers, leaf excluded.

### `noxtls_tls12_set_crypto_provider_server`

```c
void noxtls_tls12_set_crypto_provider_server(tls12_context_t *ctx, const noxtls_crypto_provider_t *provider, noxtls_crypto_key_handle_t server_key_handle);
```

Use a crypto provider (HSM, TPM) for server signing and for decrypting the ClientKeyExchange, instead of `server_private_rsa`.

### `noxtls_tls12_set_server_cipher_suites`

```c
void noxtls_tls12_set_server_cipher_suites(tls12_context_t *ctx, const uint16_t *suites, uint32_t count);
```

Server: restrict selection to an allowlist of wire identifiers. Borrowed.

### `noxtls_tls12_set_server_alpn_protocols`

```c
void noxtls_tls12_set_server_alpn_protocols(tls12_context_t *ctx, const uint8_t **protocols, uint32_t count);
```

Server: supported ALPN protocol names (NUL-terminated strings) in preference order. Borrowed.

### `noxtls_tls12_set_server_expected_client_sni`

```c
void noxtls_tls12_set_server_expected_client_sni(tls12_context_t *ctx, const uint8_t *ascii_hostname, int mismatch_fatal);
```

Server: require the ClientHello SNI host name to match (case-insensitive). NULL disables the check. A non-zero `mismatch_fatal` sends a fatal `unrecognized_name` alert on mismatch.

### `noxtls_tls12_prepare_rsa_server_key_exchange_scheme`

```c
noxtls_return_t noxtls_tls12_prepare_rsa_server_key_exchange_scheme(tls12_context_t *ctx);
```

Server: choose the RSA ServerKeyExchange signature scheme from the ClientHello `signature_algorithms`. `noxtls_tls12_accept()` calls it. It is public for custom state machines.

## Client configuration

### `noxtls_tls12_set_client_cipher_suites`

```c
void noxtls_tls12_set_client_cipher_suites(tls12_context_t *ctx, const uint16_t *suites, uint32_t count);
void noxtls_tls12_set_client_groups(tls12_context_t *ctx, const uint16_t *groups, uint32_t count);
void noxtls_tls12_set_client_signature_algorithms(tls12_context_t *ctx, const uint16_t *algs, uint32_t count);
```

Client: restrict the ClientHello, and what the client accepts, to allow-lists. The lists are not copied and must stay valid for the life of the context. A NULL list or a zero count restores the built-in defaults. The ServerHello cipher suite, the ServerKeyExchange named group and the ServerKeyExchange signature scheme must be in the respective list. Intended for profiles such as CNSA and WPA3 192-bit (RFC 6460).

### `noxtls_tls12_set_client_fallback_scsv`

```c
void noxtls_tls12_set_client_fallback_scsv(tls12_context_t *ctx, int enable);
```

Client (RFC 7507): include `TLS_FALLBACK_SCSV` in the ClientHello cipher suites.

### `noxtls_tls12_set_client_extended_master_secret`

```c
void noxtls_tls12_set_client_extended_master_secret(tls12_context_t *ctx, int enable);
```

Client (RFC 7627): offer `extended_master_secret`. On by default. Call before connect.

## Client authentication

See [Mutual TLS](../guides/mutual-tls.md#tls-12).

### `noxtls_tls12_request_client_auth`

```c
void noxtls_tls12_request_client_auth(tls12_context_t *ctx, int request);
```

Server: send CertificateRequest. Call before accept.

### `noxtls_tls12_require_client_auth`

```c
void noxtls_tls12_require_client_auth(tls12_context_t *ctx, int require);
```

Server: require a non-empty client certificate. A non-zero value implies `noxtls_tls12_request_client_auth()` and fails the handshake if the client responds with an empty Certificate message.

### `noxtls_tls12_set_client_verify_policy`

```c
void noxtls_tls12_set_client_verify_policy(tls12_context_t *ctx,
                                           const struct noxtls_x509_verify_policy *policy);
```

Server: verify client certificates against an explicit [X.509 verification policy](./certs.md#verify-with-an-explicit-policy) (trust anchors, key usage, EKU, time source) instead of the global trust store. Pass NULL to restore the global behaviour. The policy is not copied and must stay valid for the lifetime of the handshake. `required_eku` must be 0 or exactly `X509_EKU_CLIENT_AUTH`.

While a policy is set:

- The client chain is verified only against `policy->trust_anchors`. A policy with no anchors fails closed.
- Session-ID and session-ticket resumption are declined, so every connection authenticates the client again. The caches keep no peer identity.
- A rejected client certificate is not left in the context.

Combine it with [noxtls_tls12_require_client_auth](#noxtls_tls12_require_client_auth) to reject clients that send no certificate.

Without a policy the client chain is verified against the global trust store, and the handshake fails when that store has no anchors. Earlier releases accepted any key-holding client in that case.

### `noxtls_tls12_get_client_certificate`

```c
noxtls_return_t noxtls_tls12_get_client_certificate(const tls12_context_t *ctx,
                                                    const uint8_t **der,
                                                    uint32_t *der_len,
                                                    const void **parsed);
```

Server: after the handshake, return the accepted client leaf.

- `der`, `der_len` (out): the leaf DER. Borrowed, valid until the context is freed or a renegotiation replaces it.
- `parsed` (out, optional): the parsed `x509_certificate_t` as an opaque pointer.

**Returns:**

| Code | Meaning |
|------|---------|
| `NOXTLS_RETURN_SUCCESS` | Leaf returned. With `NOXTLS_TLS_RETAIN_PEER_CERT=1`, `*parsed` is valid until the context is freed. |
| `NOXTLS_RETURN_NOT_SUPPORTED` | `parsed` was requested but the parsed view was released (default `NOXTLS_TLS_RETAIN_PEER_CERT=0`). `der` and `der_len` are filled and `*parsed` is NULL. Parse the DER with `noxtls_x509_certificate_parse_der_nocopy()`. |
| `NOXTLS_RETURN_FAILED` | No client certificate was accepted. |
| `NOXTLS_RETURN_NULL` | NULL argument. |

### `noxtls_tls12_set_client_cert_rsa`

```c
noxtls_return_t noxtls_tls12_set_client_cert_rsa(tls12_context_t *ctx, const uint8_t *cert_der,
                                                uint32_t cert_len, void *rsa_key);
```

Client: RSA certificate and key (`rsa_key_t *`) to answer a CertificateRequest. Both the DER and the key are borrowed. Call before connect.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_INVALID_PARAM`.

### `noxtls_tls12_set_client_cert_ecdsa`

```c
noxtls_return_t noxtls_tls12_set_client_cert_ecdsa(tls12_context_t *ctx, const uint8_t *cert_der,
                                                  uint32_t cert_len, void *ecc_key);
```

Client: ECDSA certificate and key (`ecc_key_t *`). Same ownership and return codes.

### `noxtls_tls12_send_certificate_request`

```c
noxtls_return_t noxtls_tls12_send_certificate_request(tls12_context_t *ctx);
```

Server handshake step that sends CertificateRequest. `noxtls_tls12_accept()` calls it when client authentication is requested.

## Revocation

### `noxtls_tls12_set_verify_crl`

```c
void noxtls_tls12_set_verify_crl(tls12_context_t *ctx, const noxtls_x509_crl_t *crl);
```

CRL list for revocation checks of the peer certificate chain. Borrowed.

### `noxtls_tls12_set_client_request_ocsp_status`

```c
void noxtls_tls12_set_client_request_ocsp_status(tls12_context_t *ctx, int enable);
```

Client (RFC 6066 `status_request`): ask the server to staple an OCSP response. A stapled response is verified during the handshake.

### `noxtls_tls12_set_server_ocsp_response`

```c
void noxtls_tls12_set_server_ocsp_response(tls12_context_t *ctx, const uint8_t *ocsp_der, uint32_t ocsp_len);
```

Server: the DER OCSP response to staple. Borrowed.

### `noxtls_tls12_get_peer_ocsp_response`

```c
noxtls_return_t noxtls_tls12_get_peer_ocsp_response(const tls12_context_t *ctx,
                                                    const uint8_t **ocsp_der,
                                                    uint32_t *ocsp_len);
```

Client: borrow the stapled OCSP response received from the server.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED` when the server stapled none.

## Session resumption

See [Session resumption](../guides/session-resumption.md#tls-12).

### `noxtls_tls12_session_stores_clear`

```c
void noxtls_tls12_session_stores_clear(void);
```

Wipe the process-global TLS 1.2 resumption state: the server session-ID and ticket caches and the client session (ticket and master secret). Master secrets otherwise stay in static memory until their slot is reused. Not synchronised: call when no TLS 1.2 handshake is in progress. Sessions that negotiated EC-JPAKE are never cached, because they cannot resume.

### Client session queries

```c
int noxtls_tls12_client_session_has_ticket(void);
uint16_t noxtls_tls12_client_session_ticket_len(void);
int noxtls_tls12_client_session_matches_name(const uint8_t *server_name, uint16_t server_name_len);
noxtls_return_t noxtls_tls12_client_session_copy_ticket(uint8_t *out, uint16_t out_cap, uint16_t *out_len);
```

| Function | Returns |
|----------|---------|
| `noxtls_tls12_client_session_has_ticket()` | 1 when the process-global client session holds a ticket. |
| `noxtls_tls12_client_session_ticket_len()` | Ticket length, or 0. |
| `noxtls_tls12_client_session_matches_name()` | 1 when a ticket is cached for exactly this server name. NULL with length 0 matches only a session stored without a name. |
| `noxtls_tls12_client_session_copy_ticket()` | Copies the ticket to `out` (capacity `out_cap`) and sets `*out_len`. `NOXTLS_RETURN_NULL`, `NOXTLS_RETURN_INVALID_PARAM` when the buffer is too small, `NOXTLS_RETURN_FAILED` when no ticket is cached. |

### `noxtls_tls12_client_resume_from_tls13_downgrade`

```c
noxtls_return_t noxtls_tls12_client_resume_from_tls13_downgrade(tls12_context_t *ctx,
                                                                uint8_t *client_hello_transcript,
                                                                uint32_t client_hello_transcript_len,
                                                                uint8_t *server_hello_handshake,
                                                                uint32_t server_hello_handshake_len);
```

Client: continue as TLS 1.2 after a TLS 1.3 ClientHello was answered with a TLS 1.2 ServerHello. On success the context takes ownership of both heap buffers. The [unified API](./tls_unified.md) calls this for you when `noxtls_tls13_connect()` returns `NOXTLS_RETURN_NEGOTIATED_TLS12`.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_INVALID_PARAM`; `NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER`; other handshake codes.

## Extensions

### `noxtls_tls12_set_max_fragment_length`

```c
void noxtls_tls12_set_max_fragment_length(tls12_context_t *ctx, uint8_t code);
```

RFC 6066 maximum fragment length, for a client or a server. `code`: 0 disabled, 1 for 512, 2 for 1024, 3 for 2048, 4 for 4096 bytes. Call before the handshake.

### `noxtls_tls12_set_heartbeat`

```c
void noxtls_tls12_set_heartbeat(tls12_context_t *ctx, int enable);
```

RFC 6520: enable or disable the heartbeat extension and record handling. Off by default.

### Raw public keys (RFC 7250)

```c
void noxtls_tls12_set_server_use_rpk(tls12_context_t *ctx, int use_rpk);
void noxtls_tls12_set_client_accept_server_rpk(tls12_context_t *ctx, int accept);
void noxtls_tls12_set_client_offer_client_rpk(tls12_context_t *ctx, int offer);
```

| Function | Effect |
|----------|--------|
| `noxtls_tls12_set_server_use_rpk()` | Server sends a raw public key. Set `server_cert` and `server_cert_len` to the SubjectPublicKeyInfo (DER). |
| `noxtls_tls12_set_client_accept_server_rpk()` | Client advertises acceptance of a server raw public key (`server_certificate_type` extension). The key must be verified out of band. |
| `noxtls_tls12_set_client_offer_client_rpk()` | Client offers a raw public key for client authentication (`client_certificate_type` extension). |

### EC-JPAKE

`noxtls_tls12_set_ecjpake_password()`, `noxtls_tls12_ecjpake_negotiated()` and `noxtls_tls12_ecjpake_export_key_block()` are declared in `noxtls_tls12_ecjpake.h` and documented in the [EC-JPAKE guide](../ecjpake.md).

## Exporter

### `noxtls_tls12_export_keying_material`

```c
noxtls_return_t noxtls_tls12_export_keying_material(const tls12_context_t *ctx,
                                                    const uint8_t *label, uint32_t label_len,
                                                    const uint8_t *context, uint32_t context_len,
                                                    int use_context,
                                                    uint8_t *output, uint32_t output_len);
```

RFC 5705 keying material exporter for an established TLS 1.0 to 1.2 context. Output is `PRF(master_secret, label, client_random || server_random [|| len16 || context])`. Used by EAP-TLS (RFC 5216 Section 2.3) and EAP-TTLS (RFC 5281 Section 8).

- `label`, `label_len` (in): non-empty label, not NUL-terminated.
- `context`, `context_len` (in): optional context, at most 65535 bytes. NULL when `use_context` is 0.
- `use_context` (in): non-zero mixes the context into the seed.
- `output`, `output_len` (out, in): 1 to 1024 bytes of keying material.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_INVALID_PARAM`; `NOXTLS_RETURN_FAILED` when the handshake is not complete.

## Internal and step functions

These are declared in the header for the library's own state machines and for tests. Applications normally do not call them.

| Group | Functions |
|-------|-----------|
| Key derivation | `tls12_compute_master_secret`, `tls12_derive_keys` |
| Client steps | `noxtls_tls12_send_client_hello`, `noxtls_tls12_recv_server_hello`, `noxtls_tls12_recv_certificate`, `noxtls_tls12_recv_server_key_exchange`, `noxtls_tls12_recv_server_hello_done`, `noxtls_tls12_send_client_key_exchange`, `noxtls_tls12_send_change_cipher_spec`, `noxtls_tls12_send_finished`, `noxtls_tls12_recv_change_cipher_spec`, `noxtls_tls12_recv_finished` |
| Server steps | `noxtls_tls12_recv_client_hello`, `noxtls_tls12_send_server_hello`, `noxtls_tls12_send_certificate`, `noxtls_tls12_send_server_key_exchange`, `noxtls_tls12_send_server_hello_done`, `noxtls_tls12_recv_client_key_exchange`, `noxtls_tls12_recv_change_cipher_spec_client`, `noxtls_tls12_recv_finished_client`, `noxtls_tls12_send_change_cipher_spec_server`, `noxtls_tls12_send_finished_server` |
| Library helpers | `noxtls_tls12_send_handshake_record_internal`, `noxtls_tls12_send_alert_internal` |

```c
noxtls_return_t tls12_compute_master_secret(tls12_context_t *ctx, const uint8_t *premaster_secret, uint32_t premaster_secret_len);
noxtls_return_t tls12_derive_keys(tls12_context_t *ctx);
```

Record encryption and decryption are in the [TLS common API](./tls.md#record-encryptiondecryption-tls-12).

## Security notes

- Keep the legacy cipher suite and SHA-1 switches off unless a peer you cannot upgrade needs them.
- Set `server_name` on every client so that the certificate is checked against the host name.
- A server that requests client certificates must have trust anchors for them. With none, the handshake fails.
- Renegotiation is accepted only with the RFC 5746 binding.
- Raw public keys are not verified by the library. Compare the received key with the expected one.

## See also

- [TLS 1.3 API](./tls13.md), [Unified API](./tls_unified.md), [DTLS 1.2](./dtls12.md)
- [Return codes](./return_codes.md)
- Guides: [Mutual TLS](../guides/mutual-tls.md), [Session resumption](../guides/session-resumption.md), [Nonblocking I/O](../guides/nonblocking-io.md)
