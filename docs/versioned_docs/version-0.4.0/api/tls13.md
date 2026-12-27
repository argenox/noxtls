---
sidebar_position: 16
title: TLS 1.3
description: "NoxTLS TLS 1.3 API reference: context lifetime, handshake, application data, certificates, client authentication, PSK, session tickets, 0-RTT, key update and exporters."
keywords:
  - noxtls
  - tls 1.3
  - dtls 1.3
  - 0-rtt
  - psk
  - embedded tls
---

# TLS 1.3

TLS 1.3 (RFC 8446) client and server. The same context type and the same handshake and data functions also carry DTLS 1.3. The DTLS-only calls are documented in [DTLS 1.3](./dtls13.md).

## Header and enablement

Header: `noxtls_tls13.h`. It includes `noxtls_tls_common.h` and `noxtls_dtls_common.h`.

| Feature | Build setting |
|---------|---------------|
| TLS 1.3 | `NOXTLS_CFG_FEATURE_TLS=ON` and `NOXTLS_CFG_FEATURE_TLS13=ON` |
| Client or server role only | `NOXTLS_FEATURE_TLS_CLIENT`, `NOXTLS_FEATURE_TLS_SERVER` |
| Certificate authentication | `NOXTLS_TLS13_PEER_CERTIFICATES` (default 1). 0 gives a PSK-only build. |
| Post-quantum key exchange and signatures | `NOXTLS_CFG_FEATURE_ML_KEM=ON`, `NOXTLS_CFG_FEATURE_ML_DSA=ON`. Hybrid groups also need `NOXTLS_CFG_FEATURE_X25519=ON`. See [TLS 1.3 PQC](./tls13_pqc.md). |
| Server ticket store | `NOXTLS_TLS13_PSK_TICKET_STORE_MAX` (default 64, 0 disables tickets) |

## Minimal example

A complete translation unit: a TLS 1.3 client that connects, sends a request and reads one response. Install trust anchors first. See [Certificate verification](../guides/certificate-verification.md).

```c
#include <string.h>
#include "noxtls_common.h"
#include "noxtls_tls_common.h"
#include "noxtls_tls13.h"

extern int32_t send_cb(void *user, const uint8_t *data, uint32_t len);
extern int32_t recv_cb(void *user, uint8_t *data, uint32_t len);

noxtls_return_t tls13_client_roundtrip(void *transport, const char *host,
                                       const uint8_t *req, uint32_t req_len,
                                       uint8_t *resp, uint32_t *resp_len)
{
    static tls13_context_t ctx;          /* several kilobytes: keep it off small stacks */
    noxtls_return_t rc;

    rc = noxtls_tls13_context_init(&ctx, TLS_ROLE_CLIENT);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    (void)noxtls_tls_set_io_callbacks(&ctx.base.base, send_cb, recv_cb, transport);

    ctx.server_name = (const uint8_t *)host;       /* borrowed, not copied */
    ctx.server_name_len = (uint16_t)strlen(host);

    rc = noxtls_tls13_connect(&ctx);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_tls13_send(&ctx, req, req_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_tls13_recv(&ctx, resp, resp_len);   /* *resp_len: capacity in, bytes out */
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_tls13_close(&ctx);
    }
    (void)noxtls_tls13_context_free(&ctx);
    return rc;
}
```

## Context lifetime and ownership

| Item | Rule |
|------|------|
| `tls13_context_t` | Caller-allocated. Initialize with one of the `context_init` functions, release with `noxtls_tls13_context_free()`. Do not copy or move an initialized context. |
| I/O callbacks | Set on the base context: `noxtls_tls_set_io_callbacks(&ctx.base.base, ...)`. |
| `ctx.server_name` | Borrowed. The buffer must stay valid until the context is freed. It enables SNI and the hostname check. |
| `ctx.server_cert` on a server | Borrowed DER. You set the pointer and length, you keep the buffer, and the context does not free it. |
| `ctx.server_cert` on a client | The received server leaf (DER). Owned and freed by the context. |
| `ctx.client_cert` on a server | The received client leaf (DER), or NULL. Owned by the context. |
| RSA and ECDSA key objects | Borrowed (`rsa_key_t *`, `ecc_key_t *`). Keep them valid until the handshake completes. |
| Ed25519, Ed448, ML-DSA, SLH-DSA, Falcon private keys | Copied into the handshake state and wiped when that state is released. |
| Certificate chains, allow-lists, ALPN lists, CRLs, verify policies | Borrowed pointers. Keep them valid until the context is freed. |
| External PSK identity and key | Copied. |
| Handshake state (`ctx.hs`) | Released and wiped when a TLS handshake completes. DTLS 1.3 keeps it until the context is freed or `noxtls_tls13_release_handshake_state()` is called. Setters that write into it return `NOXTLS_RETURN_NOT_INITIALIZED` afterwards. |

All configuration calls must be made after context init and before `noxtls_tls13_connect()` or `noxtls_tls13_accept()`, unless an entry says otherwise.

## Types and constants

### tls13_context_t

The connection context. The first member is `dtls_context_t base`, whose first member is `tls_context_t base`, so `&ctx.base.base` is the [common TLS context](./tls.md#tls_context_t) and `&ctx.base` is the [DTLS base](./dtls.md#dtls_context_t).

Fields that applications read or set directly:

| Field | Use |
|-------|-----|
| `server_name`, `server_name_len` | Client: SNI host name. Set before connect. |
| `server_cert`, `server_cert_len` | Server: DER leaf to present. Client: the peer leaf after the handshake. |
| `client_cert`, `client_cert_len` | Server: the verified client leaf after the handshake, or NULL. |
| `cipher_suite` | Negotiated suite after the handshake. |
| `negotiated_alpn`, `negotiated_alpn_len` | Negotiated ALPN protocol, length 0 when none. |
| `psk_in_use` | 1 when the handshake used a PSK or a ticket. |
| `early_data_accepted` | Client: 1 when the server accepted 0-RTT data. |

Treat every other field as internal.

### tls13_key_share_entry_t

One key share: `group` (named group), `key_exchange_len`, `key_exchange` (public key bytes).

### noxtls_tls13_session_t

Caller-owned client resumption state: ticket identity and nonce, resumption PSK, ticket age-add and cipher suite. It is secret material. Protect it at rest and erase it when it is no longer needed. See [Session resumption](../guides/session-resumption.md).

### noxtls_tls13_handshake_diag_t

Sizes seen by the last TLS client handshake, for logs: record types and lengths, the record size limit values, certificate sizes, the failing return code and the static-memory arena high-water mark. It holds no record or certificate contents. Read it with [noxtls_tls13_last_handshake_diag](#noxtls_tls13_last_handshake_diag).

### Constants

| Constant | Value | Meaning |
|----------|-------|---------|
| `TLS13_PSK_KE_MODE_PSK_KE` | 0 | PSK-only key establishment. |
| `TLS13_PSK_KE_MODE_PSK_DHE_KE` | 1 | PSK with (EC)DHE. |
| `NOXTLS_TLS_CHANNEL_BINDING_TLS_UNIQUE` | 1 | Channel binding: first Finished `verify_data`. |
| `NOXTLS_TLS_CHANNEL_BINDING_TLS_SERVER_END_POINT` | 2 | Channel binding: hash of the server certificate. |
| `NOXTLS_TLS13_CNSA2_DISABLED`, `NOXTLS_TLS13_CNSA2_PREFER`, `NOXTLS_TLS13_CNSA2_STRICT` | 0, 1, 2 | CNSA 2.0 profile mode (`noxtls_tls13_cnsa2_mode_t`). |
| `TLS13_SERVER_ECDSA_MATRIX_MAX` | 8 | Maximum ECDSA server identities. |
| `NOXTLS_TLS13_CV_SIGNED_CONTENT_MAX_LEN` | 162 | Buffer size that always fits CertificateVerify signed content. |
| `NOXTLS_TLS13_SELECTED_PSK_IDENTITY_MAX` | 64 | Longest selected PSK identity kept after the handshake. |

Post-quantum key share groups and signature scheme identifiers are in `noxtls_tls_common.h` and documented in [TLS 1.3 PQC](./tls13_pqc.md).

## Context

### `noxtls_tls13_context_init`

```c
noxtls_return_t noxtls_tls13_context_init(tls13_context_t *ctx, tls_role_t role);
```

Initialize a TLS 1.3 context.

- `ctx` (out): caller-allocated context. Previous contents are discarded.
- `role` (in): `TLS_ROLE_CLIENT` or `TLS_ROLE_SERVER`.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL` for a NULL context; `NOXTLS_RETURN_NOT_SUPPORTED` when the role is compiled out; another error code when the handshake state or record buffers cannot be allocated.

### `noxtls_dtls13_context_init`

```c
noxtls_return_t noxtls_dtls13_context_init(tls13_context_t *ctx, tls_role_t role);
```

Initialize for DTLS 1.3 (RFC 9147). Same parameters and return codes as [noxtls_tls13_context_init](#noxtls_tls13_context_init). Configure MTU and retransmission on `&ctx.base`. See [DTLS 1.3](./dtls13.md).

### `noxtls_tls13_context_init_with_workspaces`

```c
noxtls_return_t noxtls_tls13_context_init_with_workspaces(tls13_context_t *ctx,
                                                          tls_role_t role,
                                                          uint8_t *record_workspace,
                                                          uint32_t record_workspace_len,
                                                          uint8_t *handshake_workspace,
                                                          uint32_t handshake_workspace_len);
```

Initialize with caller-provided workspaces instead of heap allocations.

- `record_workspace`, `record_workspace_len` (in): buffer the context uses for DTLS 1.3 record processing, at least `TLS13_RECORD_WORKSPACE_SIZE` bytes (`(NOXTLS_TLS_MAX_RECORD_SIZE + 32) * 2`). Borrowed for the context lifetime.
- `handshake_workspace`, `handshake_workspace_len` (in): buffer for building and parsing handshake messages, at least `NOXTLS_TLS_HANDSHAKE_WORKSPACE_SIZE` (default 8192) bytes. Borrowed.

**Returns:** as [noxtls_tls13_context_init](#noxtls_tls13_context_init), plus `NOXTLS_RETURN_INVALID_PARAM` for a workspace that is too small. `noxtls_dtls13_context_init_with_workspaces()` is the DTLS 1.3 form with the same parameters.

### `tls13_set_workspaces`

```c
noxtls_return_t tls13_set_workspaces(tls13_context_t *ctx,
                                     uint8_t *record_workspace,
                                     uint32_t record_workspace_len,
                                     uint8_t *handshake_workspace,
                                     uint32_t handshake_workspace_len);
```

Replace internally allocated workspaces with caller buffers. Call after context init and before connect or accept. Workspaces the context allocated itself are freed.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL` for a NULL argument; `NOXTLS_RETURN_INVALID_PARAM` for a buffer that is too small.

### `noxtls_tls13_context_free`

```c
noxtls_return_t noxtls_tls13_context_free(tls13_context_t *ctx);
```

Free everything the context owns and wipe the whole `tls13_context_t`, including traffic keys and the exporter and resumption secrets. Initialize it again before reuse. Borrowed buffers are not freed.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`.

## Handshake and data

### `noxtls_tls13_connect`

```c
noxtls_return_t noxtls_tls13_connect(tls13_context_t *ctx);
```

Run the client handshake. In blocking mode it returns when the handshake is complete or has failed. In nonblocking mode, and in DTLS, call it again while it returns a retry code. Progress is kept in the context.

On failure the library sends a fatal alert and sets the state to `TLS_STATE_CLOSED`. See [Error handling](../guides/error-handling.md#alerts-sent-for-each-code-tls-13-and-dtls-13).

**Returns:**

| Code | Meaning |
|------|---------|
| `NOXTLS_RETURN_SUCCESS` | Connected. |
| `NOXTLS_RETURN_WANT_READ`, `NOXTLS_RETURN_WANT_WRITE` | Nonblocking mode: call again when the transport is ready. |
| `NOXTLS_RETURN_TIMEOUT` | DTLS: no datagram yet, call again. |
| `NOXTLS_RETURN_NEGOTIATED_TLS12` | The server answered with TLS 1.2. |
| `NOXTLS_RETURN_NULL`, `NOXTLS_RETURN_FAILED` | NULL context, missing callbacks, or a generic handshake failure (including a hostname mismatch). |
| `NOXTLS_RETURN_CERT_*`, `NOXTLS_RETURN_CRL_*` | Certificate verification failed. |
| `NOXTLS_RETURN_TLS_*`, `NOXTLS_RETURN_RECORD_OVERFLOW`, `NOXTLS_RETURN_BAD_DATA` | Protocol error. |
| `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` | Allocation failed. |

### `noxtls_tls13_accept`

```c
noxtls_return_t noxtls_tls13_accept(tls13_context_t *ctx);
```

Run the server handshake. Before the call, set the certificate and private key, or an external PSK. Same retry behaviour and return codes as [noxtls_tls13_connect](#noxtls_tls13_connect), without `NOXTLS_RETURN_NEGOTIATED_TLS12`. It returns `NOXTLS_RETURN_CERT_REQUIRED` when a client certificate is required and the client sent none.

### `noxtls_tls13_send`

```c
noxtls_return_t noxtls_tls13_send(tls13_context_t *ctx, const uint8_t *data, uint32_t len);
```

Encrypt and send application data. The data is split into records that respect the peer's record size limit.

- `data` (in): `len` bytes of plaintext. Not retained.
- `len` (in): at most `NOXTLS_TLS_MAX_RECORD_SIZE` per call. Split larger payloads across calls.

**Returns:** `NOXTLS_RETURN_SUCCESS` (in nonblocking mode this can mean "queued", see [Nonblocking I/O](../guides/nonblocking-io.md)); `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED` when the context is not connected or the transport failed; `NOXTLS_RETURN_INVALID_PARAM` when `len` is too large; `NOXTLS_RETURN_NOT_ENOUGH_MEMORY`.

### `noxtls_tls13_recv`

```c
noxtls_return_t noxtls_tls13_recv(tls13_context_t *ctx, uint8_t *data, uint32_t *len);
```

Receive application data. Post-handshake messages (NewSessionTicket, KeyUpdate, DTLS ACK) are processed inside this call.

- `data` (out): buffer for plaintext.
- `len` (in, out): capacity on entry, must not be 0. Bytes written on return. If a record holds more than the buffer, the rest is returned by the next call.

**Returns:**

| Code | Meaning |
|------|---------|
| `NOXTLS_RETURN_SUCCESS` with `*len` above 0 | Data was read. |
| `NOXTLS_RETURN_SUCCESS` with `*len == 0` | The peer sent `close_notify`. The state is `TLS_STATE_CLOSING`. |
| `NOXTLS_RETURN_WANT_READ`, `NOXTLS_RETURN_WANT_WRITE` | Nonblocking mode: call again. |
| `NOXTLS_RETURN_TIMEOUT` | DTLS: no datagram yet. |
| `NOXTLS_RETURN_NULL`, `NOXTLS_RETURN_INVALID_PARAM` | NULL argument, or `*len` is 0. |
| `NOXTLS_RETURN_FAILED` | Not connected, transport error, or the peer sent a fatal alert. |
| `NOXTLS_RETURN_TLS_RECORD_AUTH_FAILED`, `NOXTLS_RETURN_RECORD_OVERFLOW`, `NOXTLS_RETURN_TLS_ERROR` | Fatal record error. An alert was sent. |

### `noxtls_tls13_close`

```c
noxtls_return_t noxtls_tls13_close(tls13_context_t *ctx);
```

Send `close_notify` and move to the closing state. It does not free the context.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED`; `NOXTLS_RETURN_NOT_ENOUGH_MEMORY`.

### `noxtls_tls13_send_key_update`

```c
noxtls_return_t noxtls_tls13_send_key_update(tls13_context_t *ctx, uint8_t request_update);
```

Send a KeyUpdate message and switch to the next write key (RFC 8446 Section 4.6.3).

- `request_update` (in): 1 asks the peer to update its write key too, 0 does not.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED` when not connected; `NOXTLS_RETURN_INVALID_PARAM` for a value above 1.

### `noxtls_tls13_release_handshake_state`

```c
noxtls_return_t noxtls_tls13_release_handshake_state(tls13_context_t *ctx);
```

After the handshake, release the handshake state now. The handshake secrets, transcript, key shares, PSK and handshake workspace are wiped and freed. Traffic keys, the selected PSK identity and the exporter secret stay, so send, receive, KeyUpdate and the exporter still work. The call is idempotent. TLS releases this state by itself when the handshake completes. The call is mainly for DTLS 1.3, which otherwise keeps the state until the context is freed.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_INVALID_PARAM` for NULL; `NOXTLS_RETURN_BAD_STATE` when not connected, or for a DTLS client whose final flight is not yet acknowledged.

## Server certificate and key

Set the server leaf through the context fields:

```c
/* Fragment: server_cert_der must stay valid until the context is freed. */
ctx.server_cert = server_cert_der;
ctx.server_cert_len = server_cert_len;
```

Then give the matching private key with one of the functions below.

### `noxtls_tls13_set_server_private_rsa`

```c
void noxtls_tls13_set_server_private_rsa(tls13_context_t *ctx, void *rsa_key);
```

Server RSA private key for CertificateVerify, signed with RSA-PSS.

- `rsa_key` (in): `rsa_key_t *`, borrowed.

### `noxtls_tls13_set_server_private_ecdsa`

```c
void noxtls_tls13_set_server_private_ecdsa(tls13_context_t *ctx, void *ecc_key);
```

Server ECDSA private key for CertificateVerify.

- `ecc_key` (in): `ecc_key_t *`, borrowed.

### `noxtls_tls13_set_server_private_ed25519`

```c
noxtls_return_t noxtls_tls13_set_server_private_ed25519(tls13_context_t *ctx, const uint8_t *private_key_32);
```

Server Ed25519 key.

- `private_key_32` (in): 32-byte seed, copied.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_NOT_INITIALIZED` when the handshake state is not available.

### `noxtls_tls13_set_server_private_ed448`

```c
noxtls_return_t noxtls_tls13_set_server_private_ed448(tls13_context_t *ctx, const uint8_t *private_key_57);
```

Server Ed448 key.

- `private_key_57` (in): 57-byte seed, copied.

**Returns:** as the Ed25519 form, plus `NOXTLS_RETURN_NOT_SUPPORTED` when Ed448 is not built.

### `noxtls_tls13_set_server_private_mldsa`

```c
noxtls_return_t noxtls_tls13_set_server_private_mldsa(tls13_context_t *ctx, noxtls_mldsa_param_t param, const uint8_t *private_key);
```

Server ML-DSA key. Requires `NOXTLS_FEATURE_ML_DSA`.

- `param` (in): ML-DSA parameter set.
- `private_key` (in): secret key of the length the parameter set defines, copied.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_INVALID_PARAM`; `NOXTLS_RETURN_NOT_INITIALIZED`; `NOXTLS_RETURN_NOT_SUPPORTED`.

`noxtls_tls13_set_server_private_slhdsa()` (`NOXTLS_FEATURE_SLH_DSA`, `noxtls_slhdsa_param_t`) and `noxtls_tls13_set_server_private_falcon()` (`NOXTLS_FEATURE_FALCON`, `noxtls_falcon_param_t`) take the same three arguments and return the same codes.

### `noxtls_tls13_set_server_certificate_chain`

```c
void noxtls_tls13_set_server_certificate_chain(tls13_context_t *ctx,
                                               const uint8_t **certs,
                                               const uint32_t *cert_lens,
                                               uint32_t cert_count);
```

Intermediate certificates to send after the leaf.

- `certs`, `cert_lens` (in): arrays of `cert_count` DER pointers and lengths, leaf issuer first, leaf excluded. The arrays and the DER buffers are borrowed until the context is freed.

### `noxtls_tls13_add_server_ecdsa_identity`

```c
noxtls_return_t noxtls_tls13_add_server_ecdsa_identity(tls13_context_t *ctx,
                                                     const uint8_t *cert_der,
                                                     uint32_t cert_len,
                                                     void *ecc_key);
```

Add one ECDSA identity (leaf certificate and key) to the server identity set. After ClientHello the server picks the first identity that matches the client's `signature_algorithms`. At most `TLS13_SERVER_ECDSA_MATRIX_MAX` (8) identities. The set is mutually exclusive with the RSA, Ed25519, Ed448 and ML-DSA server keys.

- `cert_der`, `cert_len` (in): DER leaf, borrowed.
- `ecc_key` (in): `ecc_key_t *`, borrowed.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL` for a NULL or empty argument; `NOXTLS_RETURN_INVALID_PARAM` when the set is full or another server key type is already configured; `NOXTLS_RETURN_NOT_INITIALIZED`.

### `noxtls_tls13_clear_server_ecdsa_identities`

```c
void noxtls_tls13_clear_server_ecdsa_identities(tls13_context_t *ctx);
```

Empty the ECDSA identity set. Keys and certificates are application-owned and are not freed.

### `noxtls_tls13_set_crypto_provider_server`

```c
void noxtls_tls13_set_crypto_provider_server(tls13_context_t *ctx, const noxtls_crypto_provider_t *provider, noxtls_crypto_key_handle_t server_key_handle);
```

Sign the server CertificateVerify through a crypto provider (HSM, TPM, secure element) instead of a software RSA key. With a provider and a non-NULL handle, RSA-PSS CertificateVerify is signed only through `ops->rsa_sign_pss`. There is no fallback to a software RSA key that may also be loaded, and a provider without `rsa_sign_pss` cannot sign RSA, so the handshake fails. Other provider operations are not used by TLS 1.3.

## Peer verification

### `noxtls_tls13_set_server_verify_policy`

```c
void noxtls_tls13_set_server_verify_policy(tls13_context_t *ctx,
    const struct noxtls_x509_verify_policy *policy);
```

Client: verify the server certificate against an explicit policy instead of the global trust store.

- `policy` (in): borrowed until the context is freed. NULL restores the global trust store and system time.

The `serverAuth` purpose, the hostname check and CertificateVerify remain mandatory. A context CRL is used when the policy has none. Two different CRL lists are refused. See [Certificate verification](../guides/certificate-verification.md).

### `noxtls_tls13_set_verify_crl`

```c
void noxtls_tls13_set_verify_crl(tls13_context_t *ctx, const noxtls_x509_crl_t *crl);
```

CRL list for revocation checks of the peer certificate chain. Borrowed. NULL disables CRL checking.

### `noxtls_tls13_set_server_expected_client_sni`

```c
void noxtls_tls13_set_server_expected_client_sni(tls13_context_t *ctx, const uint8_t *ascii_hostname, int mismatch_fatal);
```

Server: require the ClientHello SNI host name to match (ASCII, case-insensitive).

- `ascii_hostname` (in): NUL-terminated name, borrowed. NULL disables the check.
- `mismatch_fatal` (in): non-zero sends a fatal `unrecognized_name` alert on mismatch. 0 sends a warning and continues.

## Client authentication

See [Mutual TLS](../guides/mutual-tls.md) for a complete example.

### `noxtls_tls13_request_client_auth`

```c
void noxtls_tls13_request_client_auth(tls13_context_t *ctx, int request);
```

Server: send CertificateRequest. A client may answer with an empty Certificate. A presented certificate must chain to the client verify policy or the global trust store. With no anchors configured the handshake fails. Passing 0 also clears the require setting.

### `noxtls_tls13_require_client_auth`

```c
void noxtls_tls13_require_client_auth(tls13_context_t *ctx, int require);
```

Server: require a client certificate. Implies request. A missing certificate ends the handshake with `NOXTLS_RETURN_CERT_REQUIRED` and the `certificate_required` alert.

### `noxtls_tls13_set_client_verify_policy`

```c
void noxtls_tls13_set_client_verify_policy(tls13_context_t *ctx,
    const struct noxtls_x509_verify_policy *policy);
```

Server: verify client certificates against an explicit policy.

- `policy` (in): borrowed until the context is freed. NULL uses the global trust store.

With a policy the global store is not consulted, and verification fails closed when the policy has no anchors. The context CRL is used when the policy has none. `policy->required_eku` must be 0 or exactly `X509_EKU_CLIENT_AUTH`.

### `noxtls_tls13_set_client_chain_verify_disabled`

```c
void noxtls_tls13_set_client_chain_verify_disabled(tls13_context_t *ctx, int disable);
```

Server: skip chain validation of client certificates, for applications that validate or pin the certificate in `ctx->client_cert` themselves after the handshake. CertificateVerify still runs. Non-zero skips, 0 restores the default.

### `noxtls_tls13_set_client_cert`

```c
noxtls_return_t noxtls_tls13_set_client_cert(tls13_context_t *ctx, const uint8_t *cert_der, uint32_t cert_len, void *rsa_key);
```

Client: certificate and RSA key for mutual TLS.

- `cert_der`, `cert_len` (in): DER leaf, copied.
- `rsa_key` (in): `rsa_key_t *`, borrowed.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL` for a NULL context; `NOXTLS_RETURN_NOT_INITIALIZED` when the handshake state is not available; `NOXTLS_RETURN_INVALID_PARAM` for a NULL or empty certificate or a NULL key; `NOXTLS_RETURN_FAILED` when the copy cannot be allocated.

### `noxtls_tls13_set_client_cert_ecdsa`

```c
noxtls_return_t noxtls_tls13_set_client_cert_ecdsa(tls13_context_t *ctx, const uint8_t *cert_der, uint32_t cert_len, void *ecc_key);
```

Client: certificate and ECDSA key (`ecc_key_t *`, borrowed), for P-256 and P-384 certificates. Same return codes as [noxtls_tls13_set_client_cert](#noxtls_tls13_set_client_cert).

### `noxtls_tls13_set_client_cert_ed25519`

```c
noxtls_return_t noxtls_tls13_set_client_cert_ed25519(tls13_context_t *ctx, const uint8_t *cert_der, uint32_t cert_len, const uint8_t *private_key_32);
```

Client: certificate and Ed25519 key (32-byte seed, copied). Same return codes.

### `noxtls_tls13_set_client_cert_ed448`

```c
noxtls_return_t noxtls_tls13_set_client_cert_ed448(tls13_context_t *ctx, const uint8_t *cert_der, uint32_t cert_len, const uint8_t *private_key_57);
```

Client: certificate and Ed448 key (57-byte seed, copied). Requires `NOXTLS_FEATURE_ED448` and SHA-3. Same return codes, plus `NOXTLS_RETURN_NOT_SUPPORTED`.

### `tls13_set_client_cert_mldsa`

```c
noxtls_return_t tls13_set_client_cert_mldsa(tls13_context_t *ctx, const uint8_t *cert_der, uint32_t cert_len,
                                            noxtls_mldsa_param_t param, const uint8_t *private_key);
```

Client: certificate and ML-DSA secret key (copied). Requires `NOXTLS_FEATURE_ML_DSA`. Same return codes, plus `NOXTLS_RETURN_NOT_SUPPORTED`.

`tls13_set_client_cert_slhdsa()` (`NOXTLS_FEATURE_SLH_DSA`) and `tls13_set_client_cert_falcon()` (`NOXTLS_FEATURE_FALCON`) take the same arguments with `noxtls_slhdsa_param_t` and `noxtls_falcon_param_t`.

### `noxtls_tls13_set_client_certificate_chain`

```c
noxtls_return_t noxtls_tls13_set_client_certificate_chain(tls13_context_t *ctx,
                                                          const uint8_t **certs,
                                                          const uint32_t *cert_lens,
                                                          uint32_t cert_count);
```

Client: intermediate certificates to send after the client leaf. Borrowed pointers, leaf issuer first, leaf excluded.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_INVALID_PARAM` when the handshake has started or `cert_count` is non-zero with a NULL array.

## PSK

### `tls13_set_external_psk`

```c
noxtls_return_t tls13_set_external_psk(tls13_context_t *ctx,
                                       const uint8_t *identity, uint16_t identity_len,
                                       const uint8_t *psk_key, uint16_t psk_key_len,
                                       uint8_t preferred_mode);
```

Install an external PSK for a PSK or ECDHE-PSK handshake. Call it on the client and on the server.

- `identity`, `identity_len` (in): 1 to 256 bytes, copied.
- `psk_key`, `psk_key_len` (in): 1 to 64 bytes, copied.
- `preferred_mode` (in): `TLS13_PSK_KE_MODE_PSK_KE` or `TLS13_PSK_KE_MODE_PSK_DHE_KE`.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_NOT_INITIALIZED`; `NOXTLS_RETURN_INVALID_PARAM`. See [Pre-shared keys](../guides/psk.md).

### `noxtls_tls13_selected_psk_identity`

```c
noxtls_return_t noxtls_tls13_selected_psk_identity(const tls13_context_t *ctx, const uint8_t **id, uint16_t *len);
```

Identity of the PSK the handshake selected: the external PSK identity or the ticket identity.

- `id` (out): borrowed pointer into the context, valid until the context is freed, also after the handshake state is released.
- `len` (out): identity length.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_INVALID_PARAM` for NULL; `NOXTLS_RETURN_BAD_STATE` when no PSK was selected; `NOXTLS_RETURN_BUFFER_TOO_SMALL` when the identity was longer than `NOXTLS_TLS13_SELECTED_PSK_IDENTITY_MAX` and was not kept.

## Session tickets and 0-RTT

### `noxtls_tls13_session_export` and `noxtls_tls13_session_import`

```c
noxtls_return_t noxtls_tls13_session_export(
    const tls13_context_t *ctx, noxtls_tls13_session_t *session);
noxtls_return_t noxtls_tls13_session_import(
    tls13_context_t *ctx, const noxtls_tls13_session_t *session);
```

Export copies the client's current ticket into caller storage. Import installs it into a new client context before the ClientHello is sent. The application owns storage and cache lifetime. Bind stored state to the intended peer and TLS policy. The opaque ticket identity is not an authentication identity by itself.

**Returns (export):** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED` on a server context or when no ticket is stored.

**Returns (import):** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_INVALID_PARAM` when the context is not a client in `TLS_STATE_INIT` or the session is malformed.

### `noxtls_tls13_psk_ticket_store_clear`

```c
void noxtls_tls13_psk_ticket_store_clear(void);
```

Wipe every resumption PSK in the process-global server ticket store. Server tickets expire after the advertised `ticket_lifetime` (86400 seconds) and each ticket resumes one connection. A ticket is resumed only by a server context with the same certificates, transport, client SNI, negotiated ALPN and client authentication settings, and only when its cipher suite is in that server's allowlist and offered by the client. Otherwise the server runs a full handshake. Not synchronised: call when no TLS 1.3 server handshake is running. See also `noxtls_tls12_session_stores_clear()`.

### `noxtls_tls13_set_max_early_data_size`

```c
noxtls_return_t noxtls_tls13_set_max_early_data_size(tls13_context_t *ctx, uint32_t max_size);
```

Server: opt in to accepting 0-RTT early data, up to `max_size` bytes. 0 disables it and is the default.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_INVALID_PARAM` on a client context; `NOXTLS_RETURN_NOT_SUPPORTED` for a non-zero value in CNSA 2.0 strict mode.

### `noxtls_tls13_send_early_data`

```c
noxtls_return_t noxtls_tls13_send_early_data(tls13_context_t *ctx, const uint8_t *data, uint32_t len);
```

Client: send 0-RTT data. Valid only on a resuming client after the ClientHello was sent and before the handshake completes. The library sends EndOfEarlyData itself. Early data can be replayed. Read [Session resumption and 0-RTT](../guides/session-resumption.md#0-rtt-early-data) first.

- `len` (in): 1 to `NOXTLS_TLS_MAX_RECORD_SIZE`.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED` when not in the early-data phase; `NOXTLS_RETURN_INVALID_PARAM` for a bad length.

## Negotiation controls

### `noxtls_tls13_set_prefer_chacha20`

```c
void noxtls_tls13_set_prefer_chacha20(tls13_context_t *ctx, int prefer_chacha20);
```

0 prefers AES-GCM (default), 1 prefers ChaCha20-Poly1305.

### `noxtls_tls13_set_server_cipher_suites`

```c
void noxtls_tls13_set_server_cipher_suites(tls13_context_t *ctx, const uint16_t *suites, uint32_t count);
```

Server: restrict selection to an allowlist of wire identifiers. The array is borrowed.

### `noxtls_tls13_set_client_supported_groups`

```c
void noxtls_tls13_set_client_supported_groups(tls13_context_t *ctx, const uint16_t *groups, uint32_t count);
```

Client: override the `supported_groups` list of the ClientHello. Borrowed.

### `noxtls_tls13_set_client_signature_algorithms`

```c
void noxtls_tls13_set_client_signature_algorithms(tls13_context_t *ctx, const uint16_t *algorithms, uint32_t count);
```

Client: override the `signature_algorithms` list of the ClientHello. Borrowed.

### `noxtls_tls13_set_server_alpn_protocols`

```c
void noxtls_tls13_set_server_alpn_protocols(tls13_context_t *ctx, const uint8_t **protocols, uint32_t count);
```

Server: supported ALPN protocol names in preference order. `protocols` is an array of `count` NUL-terminated names. Borrowed. When the client offers ALPN and no name overlaps, the handshake ends with `no_application_protocol`.

### `noxtls_tls13_set_client_fallback_scsv`

```c
void noxtls_tls13_set_client_fallback_scsv(tls13_context_t *ctx, int enable);
```

Client (RFC 7507): include `TLS_FALLBACK_SCSV` in the ClientHello cipher suites.

### `noxtls_tls13_set_record_size_limit`

```c
void noxtls_tls13_set_record_size_limit(tls13_context_t *ctx, uint16_t limit);
```

RFC 8449: the largest record plaintext this endpoint is willing to receive. 0 uses the default. A peer `record_size_limit` below 64, or one the client did not offer, ends the handshake with `illegal_parameter` (RFC 8449 Section 4).

### `noxtls_tls13_set_record_size_limit_negotiation`

```c
void noxtls_tls13_set_record_size_limit_negotiation(tls13_context_t *ctx, uint8_t enabled);
```

1 negotiates `record_size_limit` (default). With 0 a client does not offer it and a server neither acknowledges nor honours a client's offer.

### `noxtls_tls13_record_size_limit_acknowledged`

```c
uint8_t noxtls_tls13_record_size_limit_acknowledged(const tls13_context_t *ctx);
```

**Returns:** 1 when the peer acknowledged this endpoint's `record_size_limit`, else 0.

### `noxtls_tls13_set_cnsa2_mode`

```c
noxtls_return_t noxtls_tls13_set_cnsa2_mode(tls13_context_t *ctx, noxtls_tls13_cnsa2_mode_t mode);
```

Select the CNSA 2.0 profile mode before the handshake. A build with `NOXTLS_CNSA2_TLS13` always stays `NOXTLS_TLS13_CNSA2_STRICT`.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_INVALID_PARAM`; `NOXTLS_RETURN_NOT_INITIALIZED`; `NOXTLS_RETURN_NOT_SUPPORTED` when the required algorithms are not built. See [CNSA 2.0 integration](../cnsa2-integration.md).

### `noxtls_tls13_is_cnsa2`

```c
int noxtls_tls13_is_cnsa2(const tls13_context_t *ctx);
```

**Returns:** 1 only after an established handshake that passed the CNSA 2.0 profile checks, else 0.

### `noxtls_tls13_set_hqc_group`

```c
noxtls_return_t noxtls_tls13_set_hqc_group(tls13_context_t *ctx, uint16_t group);
```

Require a private-use HQC group. Set it on both peers. 0 removes the requirement. Requires `NOXTLS_FEATURE_HQC`.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_INVALID_PARAM`; `NOXTLS_RETURN_NOT_INITIALIZED`; `NOXTLS_RETURN_NOT_SUPPORTED`.

## Exporters and channel binding

### `noxtls_tls13_export_keying_material`

```c
noxtls_return_t noxtls_tls13_export_keying_material(
    tls13_context_t *ctx,
    const uint8_t *label, uint32_t label_len,
    const uint8_t *context, uint32_t context_len,
    uint8_t *output, uint32_t output_len);
```

RFC 8446 Section 7.5 exporter. Call only after the handshake completed.

- `label`, `label_len` (in): the label without the `tls13 ` prefix.
- `context`, `context_len` (in): optional context, may be NULL with length 0.
- `output`, `output_len` (out, in): `output_len` bytes of keying material are written.

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_INVALID_PARAM`; `NOXTLS_RETURN_FAILED` before the handshake completes.

### `noxtls_tls13_get_channel_binding`

```c
noxtls_return_t noxtls_tls13_get_channel_binding(tls13_context_t *ctx, uint32_t binding_type, uint8_t *out, uint32_t *out_len);
```

RFC 5929 channel binding data. Call after the handshake.

- `binding_type` (in): `NOXTLS_TLS_CHANNEL_BINDING_TLS_UNIQUE` or `NOXTLS_TLS_CHANNEL_BINDING_TLS_SERVER_END_POINT`.
- `out` (out), `out_len` (in, out): buffer size on entry, bytes written on return (32 or 48).

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_FAILED` when the binding is not available or the type is invalid; `NOXTLS_RETURN_NOT_SUPPORTED`.

## Diagnostics

### `noxtls_tls13_set_keylog_file`

```c
void noxtls_tls13_set_keylog_file(const uint8_t *path);
```

Set the path of an NSS-format key log. The setting is process-wide. In 0.4.0 only `CLIENT_HANDSHAKE_TRAFFIC_SECRET` and `SERVER_HANDSHAKE_TRAFFIC_SECRET` are written, so a tool such as Wireshark can decrypt the handshake records but not application data. No file is written when the library is built with `NOXTLS_HAVE_FILE_IO=0`. Never enable key logging in production: the log contains traffic secrets.

### `noxtls_tls13_last_connect_fail_step` and `noxtls_tls13_last_accept_fail_step`

```c
const uint8_t *noxtls_tls13_last_connect_fail_step(void);
const uint8_t *noxtls_tls13_last_accept_fail_step(void);
```

**Returns:** a constant NUL-terminated name of the last handshake step that failed, such as `recv_encrypted_extensions`, or an empty string. The value is process-wide, not per context.

### `noxtls_tls13_last_handshake_diag`

```c
const noxtls_tls13_handshake_diag_t *noxtls_tls13_last_handshake_diag(void);
```

**Returns:** sizes recorded by the last TLS (stream) client handshake. Reset when a handshake starts. Process-wide.

### `noxtls_tls13_set_force_cert_verify_fail`

```c
void noxtls_tls13_set_force_cert_verify_fail(tls13_context_t *ctx, int enable);
```

Test hook: force peer certificate verification to fail. Do not use in products.

## Peer input limits

- Handshake messages larger than `NOXTLS_TLS_MAX_HANDSHAKE_SIZE` are rejected as soon as their header arrives, during and after the handshake.
- More than 32 consecutive post-handshake handshake records (KeyUpdate, NewSessionTicket and others) without application data end the connection with `unexpected_message`.
- CertificateVerify must use a signature scheme the receiver offered (client `signature_algorithms`, or the server CertificateRequest list), and an ML-DSA scheme must match the certificate's parameter set.
- After a HelloRetryRequest the client stops 0-RTT and omits `early_data`. A server rejects a second ClientHello that offers it.
- DTLS 1.3: once read keys exist, plaintext records (alerts and handshake or ACK records, and after the handshake every plaintext record), records that fail to authenticate, and short or truncated datagrams are discarded silently instead of ending the connection. ACKs are sent protected once write keys exist.

## Handshake step functions

`noxtls_tls13_connect()` and `noxtls_tls13_accept()` call these in order. They are public for tests and custom state machines. Each takes the context and returns `noxtls_return_t`.

| Role | Functions |
|------|-----------|
| Client | `noxtls_tls13_send_client_hello`, `noxtls_tls13_recv_server_hello`, `noxtls_tls13_recv_encrypted_extensions`, `noxtls_tls13_recv_certificate_request`, `noxtls_tls13_recv_certificate`, `noxtls_tls13_recv_certificate_verify`, `noxtls_tls13_recv_finished`, `noxtls_tls13_send_client_certificate`, `noxtls_tls13_send_client_certificate_verify`, `noxtls_tls13_send_finished` |
| Server | `noxtls_tls13_recv_client_hello`, `noxtls_tls13_send_server_hello`, `noxtls_tls13_send_encrypted_extensions`, `noxtls_tls13_send_certificate_request`, `noxtls_tls13_send_certificate`, `noxtls_tls13_send_certificate_verify`, `noxtls_tls13_send_finished_server`, `noxtls_tls13_recv_finished_client` |

### CertificateVerify helpers

```c
noxtls_return_t noxtls_tls13_certificate_verify_transcript_hash_length(uint16_t signature_scheme,
                                                                        uint32_t *hash_len_out);
noxtls_return_t noxtls_tls13_certificate_verify_build_signed_content(const uint8_t *handshake_messages,
                                                                     uint32_t handshake_messages_len,
                                                                     uint16_t signature_scheme,
                                                                     tls_role_t role,
                                                                     uint8_t *out,
                                                                     uint32_t *out_len);
noxtls_return_t noxtls_tls13_certificate_verify_build_signed_content_ex(const uint8_t *handshake_messages,
                                                                        uint32_t handshake_messages_len,
                                                                        uint16_t signature_scheme,
                                                                        uint16_t cipher_suite,
                                                                        tls_role_t role,
                                                                        uint8_t *out,
                                                                        uint32_t *out_len);
```

Helpers for an external signer. `..._transcript_hash_length()` returns the transcript hash size for a signature scheme (32, 48 or 64) and `NOXTLS_RETURN_INVALID_ALGORITHM` for an unknown scheme. `..._build_signed_content()` builds the RFC 8446 Section 4.4.3 content: 64 bytes of 0x20, the context string, a zero byte and the transcript hash. `*out_len` is the capacity on entry and the bytes written on return. When the capacity is too small nothing is written, `*out_len` is set to the required length and `NOXTLS_RETURN_INVALID_PARAM` is returned. `NOXTLS_TLS13_CV_SIGNED_CONTENT_MAX_LEN` bytes always suffice. The `_ex` form takes the negotiated cipher suite, or 0 to use the signature scheme hash only.

Record encryption and decryption, including DTLS 1.3 and early data, are in the [TLS common API](./tls.md#record-encryptiondecryption-tls-13).

## Security notes

- Set `server_name` on every client. Without it the certificate is not checked against a host name.
- An empty trust store fails closed. Do not work around it with the chain-verification opt-out unless you pin.
- Session tickets and exported sessions are secrets.
- Leave 0-RTT off unless every early request is idempotent.
- Do not ship with key logging or the forced-failure test hook enabled.

## See also

- [TLS 1.3 PQC](./tls13_pqc.md), [ML-KEM](./mlkem.md), [ML-DSA](./mldsa.md)
- [DTLS 1.3](./dtls13.md)
- [Return codes](./return_codes.md)
- Guides: [Certificate verification](../guides/certificate-verification.md), [Mutual TLS](../guides/mutual-tls.md), [Pre-shared keys](../guides/psk.md), [Session resumption](../guides/session-resumption.md), [Nonblocking I/O](../guides/nonblocking-io.md), [Error handling](../guides/error-handling.md)
