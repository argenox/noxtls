---
title: "Mutual TLS"
description: Configure client certificate authentication in NoxTLS for TLS 1.3, TLS 1.2 and the unified API, on both the server and the client side.
keywords:
  - noxtls
  - mutual tls
  - mtls
  - client certificate
  - client authentication
---

# Mutual TLS

In mutual TLS (mTLS) the server asks the client for a certificate and the client proves that it holds the matching private key. NoxTLS supports it in TLS 1.3, DTLS 1.3, TLS 1.2 and through the unified connection API.

## How it works

1. The server is configured to request or to require a client certificate.
2. During the handshake the server sends CertificateRequest.
3. A client with a certificate and key configured sends Certificate and CertificateVerify. A client with none sends an empty Certificate.
4. The server verifies the chain against its trust anchors, checks the CertificateVerify signature, and completes the handshake.

| Server setting | Client sends a valid certificate | Client sends no certificate |
|----------------|----------------------------------|-----------------------------|
| Not requested (default) | Not asked | Handshake succeeds |
| Requested | Verified, handshake succeeds | Handshake succeeds, no client identity |
| Required | Verified, handshake succeeds | Fails with `NOXTLS_RETURN_CERT_REQUIRED`, alert `certificate_required` |

A certificate that is presented but does not verify always fails the handshake, also when it was only requested.

## What the server verifies

- The chain must end at a trust anchor. The server uses the per-context client verify policy when one is set, otherwise the global trust store.
- A policy never falls back to the global store.
- When neither has an anchor, the handshake fails. An mTLS server with no anchors does not accept any client.
- When the leaf has an Extended Key Usage extension it must allow `clientAuth`.
- The CertificateVerify signature must verify with the certificate's public key, using a signature scheme the server offered.
- Subject, SAN and any application-level authorization are your responsibility. Read the certificate after the handshake.

Sources: `noxtls_tls13_set_client_verify_policy()` and `noxtls_tls13_set_client_chain_verify_disabled()` in `noxtls-lib/tls/noxtls_tls13.h`; the server handshake in `tls13_accept_body()` in `noxtls_tls13.c`.

## TLS 1.3

### Supported client key types

| Key type | Client function | Key argument |
|----------|-----------------|--------------|
| RSA (signs with RSA-PSS) | `noxtls_tls13_set_client_cert()` | `rsa_key_t *`, borrowed |
| ECDSA (P-256, P-384) | `noxtls_tls13_set_client_cert_ecdsa()` | `ecc_key_t *`, borrowed |
| Ed25519 | `noxtls_tls13_set_client_cert_ed25519()` | 32-byte seed, copied |
| Ed448 | `noxtls_tls13_set_client_cert_ed448()` | 57-byte seed, copied |
| ML-DSA (`NOXTLS_FEATURE_ML_DSA`) | `tls13_set_client_cert_mldsa()` | Secret key, copied |
| SLH-DSA (`NOXTLS_FEATURE_SLH_DSA`) | `tls13_set_client_cert_slhdsa()` | Secret key, copied |
| Falcon (`NOXTLS_FEATURE_FALCON`) | `tls13_set_client_cert_falcon()` | Secret key, copied |

All of these copy the DER certificate into the context. A borrowed key object must stay valid until the handshake completes. Call the function after `noxtls_tls13_context_init()` and before `noxtls_tls13_connect()`. Calling one of them replaces any client identity set earlier.

If the client certificate was issued by an intermediate CA that the server does not have, send the intermediates with `noxtls_tls13_set_client_certificate_chain()`. Pass them leaf issuer first and leave out the leaf. The pointers are borrowed.

### Complete example

This is a complete translation unit. It shows a server that requires an ECDSA client certificate and verifies it against a dedicated CA, and the matching client. `send_cb` and `recv_cb` are your transport callbacks. Loading the DER buffers and keys is outside the example.

```c
#include <string.h>
#include "noxtls_common.h"
#include "noxtls_tls_common.h"
#include "noxtls_tls13.h"
#include "noxtls_x509.h"
#include "noxtls_ecc.h"

extern int32_t send_cb(void *user, const uint8_t *data, uint32_t len);
extern int32_t recv_cb(void *user, uint8_t *data, uint32_t len);

/* Must outlive the server context: the context borrows the policy. */
static noxtls_x509_verify_policy_t client_policy;

noxtls_return_t mtls_server_accept(tls13_context_t *ctx, void *transport,
                                   uint8_t *server_cert_der, uint32_t server_cert_len,
                                   ecc_key_t *server_key,
                                   const x509_certificate_chain_t *client_ca)
{
    noxtls_return_t rc = noxtls_tls13_context_init(ctx, TLS_ROLE_SERVER);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    (void)noxtls_tls_set_io_callbacks(&ctx->base.base, send_cb, recv_cb, transport);

    /* Server identity. The DER buffer and the key are borrowed. */
    ctx->server_cert = server_cert_der;
    ctx->server_cert_len = server_cert_len;
    noxtls_tls13_set_server_private_ecdsa(ctx, server_key);

    /* Trust only client_ca for client certificates. */
    memset(&client_policy, 0, sizeof(client_policy));
    client_policy.trust_anchors = client_ca;
    client_policy.required_eku = X509_EKU_CLIENT_AUTH;
    client_policy.time_mode = NOXTLS_X509_TIME_SYSTEM;
    noxtls_tls13_set_client_verify_policy(ctx, &client_policy);

    /* Require implies request. */
    noxtls_tls13_require_client_auth(ctx, 1);

    rc = noxtls_tls13_accept(ctx);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_tls13_context_free(ctx);
        return rc;
    }

    /* The verified client leaf (DER) is owned by the context. */
    if ((ctx->client_cert != NULL) && (ctx->client_cert_len > 0U)) {
        x509_certificate_t leaf;
        uint8_t subject[256];

        (void)noxtls_x509_certificate_init(&leaf);
        if (noxtls_x509_certificate_parse_der_nocopy(&leaf, ctx->client_cert,
                                                     ctx->client_cert_len) == NOXTLS_RETURN_SUCCESS) {
            if (noxtls_x509_certificate_get_subject_dn(&leaf, subject, sizeof(subject)) ==
                NOXTLS_RETURN_SUCCESS) {
                /* Authorize the client by subject here. */
            }
        }
        (void)noxtls_x509_certificate_free(&leaf);
    }
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t mtls_client_connect(tls13_context_t *ctx, void *transport, const char *host,
                                    const uint8_t *client_cert_der, uint32_t client_cert_len,
                                    ecc_key_t *client_key)
{
    noxtls_return_t rc = noxtls_tls13_context_init(ctx, TLS_ROLE_CLIENT);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    (void)noxtls_tls_set_io_callbacks(&ctx->base.base, send_cb, recv_cb, transport);

    ctx->server_name = (const uint8_t *)host;
    ctx->server_name_len = (uint16_t)strlen(host);

    /* The DER is copied. client_key is borrowed until the handshake completes. */
    rc = noxtls_tls13_set_client_cert_ecdsa(ctx, client_cert_der, client_cert_len, client_key);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_tls13_connect(ctx);
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_tls13_context_free(ctx);
    }
    return rc;
}
```

The client still verifies the server certificate as usual. Install the server's CA in the trust store or in a server verify policy first. See [Certificate verification](./certificate-verification.md).

### Request without requiring

Use `noxtls_tls13_request_client_auth(ctx, 1)` in place of the `require` call. After the handshake, `ctx->client_cert` is NULL when the client sent no certificate. Treat that connection as anonymous.

### Validating the client certificate yourself

A server that pins client certificates, or that validates them against a database after the handshake, can skip chain validation:

```c
/* Fragment: ctx is an initialized TLS 1.3 server context. */
noxtls_tls13_require_client_auth(&ctx, 1);
noxtls_tls13_set_client_chain_verify_disabled(&ctx, 1);
```

CertificateVerify still runs, so the client must hold the private key of whatever certificate it sends. Nothing else about the certificate is checked. You must compare `ctx.client_cert` with your own list before you trust the connection.

### Resumption and client identity

A resumed TLS 1.3 handshake does not repeat certificate authentication. The server sends no CertificateRequest when a PSK or ticket is selected, and `ctx->client_cert` is NULL on that connection. Tickets are bound to the server's client-auth setting: a ticket issued by a server that did not require a certificate, or issued to a client that sent none, cannot resume on a server that requires one. The server runs a full handshake instead.

If you authorize by certificate content on every connection, either keep your own mapping from the session identity to the client, or disable server tickets by building with `NOXTLS_TLS13_PSK_TICKET_STORE_MAX=0`. See [Session resumption](./session-resumption.md).

## TLS 1.2

| Side | Function | Notes |
|------|----------|-------|
| Server | `noxtls_tls12_request_client_auth()` | Sends CertificateRequest. |
| Server | `noxtls_tls12_require_client_auth()` | Fails the handshake when the client sends an empty Certificate. Implies request. |
| Server | `noxtls_tls12_set_client_verify_policy()` | Explicit anchors and leaf constraints. Borrowed for the handshake. |
| Server | `noxtls_tls12_get_client_certificate()` | Returns the accepted leaf after the handshake. |
| Client | `noxtls_tls12_set_client_cert_rsa()` | DER leaf and `rsa_key_t *`. Both borrowed. |
| Client | `noxtls_tls12_set_client_cert_ecdsa()` | DER leaf and `ecc_key_t *`. Both borrowed. |

Unlike TLS 1.3, the TLS 1.2 client setters do not copy the certificate. Keep the DER buffer valid until the context is freed.

```c
/* Fragment: server12 is an initialized TLS 1.2 server context with its certificate and key set.
 * commissioning_ca is an x509_certificate_chain_t. policy must outlive the handshake. */
static noxtls_x509_verify_policy_t policy;

memset(&policy, 0, sizeof(policy));
policy.trust_anchors = &commissioning_ca;
policy.required_key_usage = X509_KEY_USAGE_DIGITAL_SIGNATURE;
policy.required_eku = 0U;                    /* or X509_EKU_CLIENT_AUTH */
policy.time_mode = NOXTLS_X509_TIME_SYSTEM;  /* or NOXTLS_X509_TIME_EXPLICIT with verify_time */

noxtls_tls12_require_client_auth(&server12, 1);
noxtls_tls12_set_client_verify_policy(&server12, &policy);

rc = noxtls_tls12_accept(&server12);
if (rc == NOXTLS_RETURN_SUCCESS) {
    const uint8_t *leaf = NULL;
    uint32_t leaf_len = 0U;
    const void *parsed = NULL;

    rc = noxtls_tls12_get_client_certificate(&server12, &leaf, &leaf_len, &parsed);
    /* With the default NOXTLS_TLS_RETAIN_PEER_CERT=0 this returns
     * NOXTLS_RETURN_NOT_SUPPORTED with leaf and leaf_len filled and parsed NULL.
     * Parse leaf with noxtls_x509_certificate_parse_der_nocopy() when you need fields. */
}
```

Behaviour with a TLS 1.2 client verify policy:

- The chain is verified only against `policy.trust_anchors`. An empty list fails closed.
- All `required_key_usage` bits must be present when the leaf has a Key Usage extension. `require_key_usage_extension = 1` also rejects a leaf without the extension.
- `required_eku` must be 0 or exactly `X509_EKU_CLIENT_AUTH`.
- `NOXTLS_X509_TIME_EXPLICIT` checks validity against `verify_time`, for devices without a clock.
- Session-ID and ticket resumption are declined while a policy is set, because the caches keep no peer identity. Every connection authenticates the client again.
- `noxtls_tls12_get_client_certificate()` returns only an accepted leaf. A rejected certificate is discarded, and the call returns `NOXTLS_RETURN_FAILED` when no client certificate was accepted.

To read custom extensions from the accepted certificate, parse the DER and use the raw extension API in `noxtls_x509_ext.h`. That parser is strict DER: indefinite or non-minimal lengths, malformed OIDs, trailing bytes and duplicate extensions return `NOXTLS_RETURN_BAD_DATA`.

## Unified API

The unified connection applies the same settings to whichever version is negotiated.

| Side | Function |
|------|----------|
| Server | `noxtls_tls_connection_set_request_client_auth()`, `noxtls_tls_connection_set_require_client_auth()` |
| Server, TLS 1.3 policy | `noxtls_tls_connection_set_tls13_peer_verify_policy()` |
| Client | `noxtls_tls_connection_set_client_cert_rsa()`, `noxtls_tls_connection_set_client_cert_ecdsa()` |
| Client, intermediates (TLS 1.3) | `noxtls_tls_connection_set_tls13_client_cert_chain()` |
| Client, ML-DSA-87 (TLS 1.3) | `noxtls_tls_connection_set_client_cert_mldsa87()` |
| Either | `noxtls_tls_connection_get_peer_certificate()` after the handshake |

The unified client setters borrow both the DER certificate and the key. Keep them valid until `noxtls_tls_connection_free()`.

```c
/* Fragment: conn is a noxtls_tls_connection_t initialized as a server, with I/O callbacks,
 * server certificate and key already set. */
(void)noxtls_tls_connection_set_require_client_auth(&conn, 1);

rc = noxtls_tls_connection_accept(&conn);
if (rc == NOXTLS_RETURN_SUCCESS) {
    const uint8_t *client_der = NULL;
    uint32_t client_len = 0U;

    if ((noxtls_tls_connection_get_peer_certificate(&conn, &client_der, &client_len) ==
         NOXTLS_RETURN_SUCCESS) && (client_len > 0U)) {
        /* client_der is borrowed for the connection lifetime. */
    }
}
```

## Checklist

1. Install trust anchors for client certificates on the server: a policy, or the global store.
2. Choose request or require.
3. On the client, set the certificate and key before connecting, and the intermediates if the server does not have them.
4. After the handshake, read the client certificate and apply your own authorization.
5. Decide how resumption interacts with your authorization.

## Troubleshooting

| Symptom | Cause |
|---------|-------|
| Server returns `NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED` for every client | No anchors for client certificates, the client did not send its intermediates, or the client certificate is marked `CA:TRUE` (see [Test certificates](./certificate-verification.md#test-certificates)). |
| Server returns `NOXTLS_RETURN_CERT_REQUIRED` | The client has no certificate configured, or it was set after `connect` started. |
| Client setter returns `NOXTLS_RETURN_NOT_INITIALIZED` | The context is not initialized, or the handshake state was already released. |
| Handshake fails with `NOXTLS_RETURN_INVALID_PARAM` on the server | `required_eku` in the policy is neither 0 nor `X509_EKU_CLIENT_AUTH`, or the policy and the context carry different CRL lists. |

## See also

- [Certificate verification](./certificate-verification.md)
- [TLS 1.3 API](../api/tls13.md), [TLS 1.2 API](../api/tls12.md), [Unified API](../api/tls_unified.md)
- RFC 8446 Sections 4.3.2, 4.4.2 and 4.4.3
