---
title: "Certificate verification"
description: How NoxTLS verifies peer certificates, how to load trust anchors, what is checked by default, and how to control time, revocation, pinning and memory use.
keywords:
  - noxtls
  - x509
  - trust store
  - certificate verification
  - hostname check
  - crl
---

# Certificate verification

A NoxTLS client verifies the server certificate during the handshake. There is no switch that turns verification off, and there is no built-in list of public certificate authorities. You supply the trust anchors. If you supply none, the handshake fails.

This guide covers the two ways to supply anchors, exactly what is checked, and how to tune the checks for a device with no clock or a small heap.

## What is checked by default

The table describes a TLS 1.3 client with no per-connection policy. TLS 1.2 performs the same chain and hostname checks.

| Check | Default | How to change it |
|-------|---------|------------------|
| Chain builds to a trust anchor | Always. An empty trust store fails with `NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED`. | Supply anchors globally or in a policy. |
| Signature of every certificate in the path | Always | Not configurable. |
| Proof of key possession (CertificateVerify) | Always | Not configurable. |
| Leaf is not a CA certificate (`basicConstraints` CA is not TRUE) | Always. Fails with `NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED` (21). | Not configurable. See [Test certificates](#test-certificates). |
| Extended Key Usage allows `serverAuth` when the extension is present | Always | Not configurable for a TLS client. |
| Key Usage, when the extension is present, allows at least one of `digitalSignature`, `keyEncipherment`, `keyAgreement` | Always | A policy can require specific bits or require the extension. |
| Validity period (`notBefore`, `notAfter`) | Checked against system time when `NOXTLS_HAVE_TIME` is 1 (the default). Skipped when it is 0. | Policy time modes, see [Time](#time). |
| Hostname against SAN `dNSName` or subject CN | Only when you set the server name. | Set `server_name` on the context, or call `noxtls_tls_connection_set_sni()`. |
| Wildcard names such as `*.example.com` | Accepted (`NOXTLS_X509_HOSTNAME_ALLOW_WILDCARD` defaults to 1) | `noxtls_x509_set_hostname_wildcard_matching(0)` |
| Name constraints of CA certificates | Enforced during path validation | Not configurable. |
| Revocation by CRL | Not checked unless you supply a CRL | `noxtls_tls13_set_verify_crl()`, see [Revocation](#revocation). |
| OCSP stapling | Not requested | TLS 1.2 only, see [Revocation](#revocation). |
| Certificate pinning | Not done | See [Pinning](#pinning). |

Limits that bound the work a peer can cause: at most `NOXTLS_X509_MAX_PRESENTED_CERTS` (16) intermediates are accepted, the path may be at most `NOXTLS_MAX_CERT_CHAIN_DEPTH` (16) deep, and at most `NOXTLS_X509_MAX_PATH_SIGNATURE_CHECKS` (24) signatures are verified while building one path.

:::caution Set the server name
The hostname check runs only when the context has a server name. A client that never sets one still validates the chain, but it accepts any certificate that chains to one of your anchors, whatever host it was issued to. Always set the name unless your anchors are private and every certificate under them is acceptable.
:::

Sources: `noxtls_tls13_recv_certificate()` and `noxtls_tls13_recv_certificate_verify()` in `noxtls-lib/tls/noxtls_tls13.c`; `x509_verify_cert_trust_internal()` and `x509_leaf_policy_check()` in `noxtls-lib/certs/noxtls_x509.c`; `NOXTLS_HAVE_TIME` in `noxtls_config.h`.

## Test certificates

A peer certificate that is marked as a CA is rejected as a leaf. The check runs before chain building, in `x509_leaf_policy_check()`, and the handshake returns `NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED` (21) with chain index 0 in the failure detail.

This matters for test setups, because `openssl req -x509` writes `basicConstraints = CA:TRUE` into its output unless you tell it otherwise. A certificate made that way works as a trust anchor but not as a server or client certificate. It is rejected even when the same certificate is installed as an anchor, because the leaf check comes first.

For tests, create one of these:

- A test CA (CA:TRUE) and a leaf signed by it with `basicConstraints = CA:FALSE`, `keyUsage = digitalSignature` and `extendedKeyUsage = serverAuth` (or `clientAuth` for a client certificate). Install the CA as the anchor.
- A single self-signed end-entity certificate with `CA:FALSE`, installed as its own anchor. A leaf that is byte-identical to an anchor is accepted.

In both cases put the host name you connect to in `subjectAltName`. A working OpenSSL recipe is in [HTTPS server: Create a test certificate](../applications/app_https_server.md#create-a-test-certificate).

## Option 1: the global trust store

The global store is one process-wide list of anchors. Every TLS context without its own policy uses it. Set it once at startup, before the first handshake.

This example is a complete translation unit. It loads one CA certificate from a DER or PEM file, installs it, and runs a TLS 1.3 handshake with a hostname check. `send_cb` and `recv_cb` are your transport callbacks.

```c
#include <string.h>
#include "noxtls_common.h"
#include "noxtls_tls_common.h"
#include "noxtls_tls13.h"
#include "noxtls_x509.h"

extern int32_t send_cb(void *user, const uint8_t *data, uint32_t len);
extern int32_t recv_cb(void *user, uint8_t *data, uint32_t len);

noxtls_return_t trust_store_load_file(const char *ca_path)
{
    x509_certificate_t ca;
    x509_certificate_chain_t anchors;
    noxtls_return_t rc;

    (void)noxtls_x509_certificate_init(&ca);
    rc = noxtls_x509_certificate_load_file(&ca, (const uint8_t *)ca_path);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_x509_certificate_free(&ca);
        return rc;
    }

    (void)noxtls_x509_certificate_chain_init(&anchors);
    rc = noxtls_x509_certificate_chain_add(&anchors, &ca);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        /* Deep copy: the store keeps its own snapshot. */
        rc = noxtls_x509_trust_store_set(&anchors);
    }

    (void)noxtls_x509_certificate_chain_free(&anchors);
    (void)noxtls_x509_certificate_free(&ca);
    return rc;
}

noxtls_return_t connect_verified(void *transport, const char *host)
{
    /* static: a tls13_context_t is several kilobytes. */
    static tls13_context_t ctx;
    noxtls_return_t rc;

    rc = noxtls_tls13_context_init(&ctx, TLS_ROLE_CLIENT);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    /* Borrowed, not copied: host must stay valid until the context is freed. */
    ctx.server_name = (const uint8_t *)host;
    ctx.server_name_len = (uint16_t)strlen(host);

    (void)noxtls_tls_set_io_callbacks(&ctx.base.base, send_cb, recv_cb, transport);

    rc = noxtls_tls13_connect(&ctx);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_cert_verify_failure_info_t info;
        noxtls_cert_verify_failure_get(&info);
        /* info.populated is 1 when a certificate check failed. */
    }

    (void)noxtls_tls13_context_free(&ctx);
    return rc;
}
```

Check the return value of `noxtls_x509_trust_store_set()`. If the copy cannot be allocated the store is left empty, and every later handshake fails closed.

The four ways to fill the store differ only in who owns the memory:

| Function | Copies the DER | Heap used | Lifetime rule |
|----------|----------------|-----------|---------------|
| `noxtls_x509_trust_store_set()` | Yes | One array of `count` certificates plus one DER copy each | You may free your chain right after the call. |
| `noxtls_x509_trust_store_set_move()` | No | None | Your chain is emptied. The store frees the certificates later. |
| `noxtls_x509_trust_store_set_borrowed()` | No | None | Your chain must stay valid and unchanged until the store is cleared or replaced. |
| `noxtls_x509_trust_store_set_der_nocopy()` | No | One array of `count` certificates | The DER buffers must outlive the store. Use this for CA certificates stored in flash. |

`noxtls_x509_trust_store_clear()` empties the store. `noxtls_x509_trust_store_has_anchors()` returns 1 when at least one anchor is installed.

The store has no internal lock. Do not replace or clear it while another thread is in a handshake that verifies against it.

### Anchors in flash, no copy

```c
/* Fragment: ca_der is a const array linked into the image. */
static const uint8_t *const anchors[] = { ca_der };
static const uint32_t anchor_lens[] = { sizeof(ca_der) };

rc = noxtls_x509_trust_store_set_der_nocopy(anchors, anchor_lens, 1U);
```

## Option 2: a per-connection verify policy

A policy carries its own anchors, time source and leaf constraints. The global store is not consulted for a connection that has a policy. Use a policy when different connections must trust different authorities, for example a commissioning CA for one endpoint and a cloud CA for another, or when the device has no clock.

```c
/* Fragment: cloud_ca_chain is an x509_certificate_chain_t you filled earlier.
 * The policy and the chain are borrowed until the context is freed. */
static noxtls_x509_verify_policy_t policy;

memset(&policy, 0, sizeof(policy));
policy.trust_anchors = &cloud_ca_chain;          /* required, must not be empty */
policy.time_mode = NOXTLS_X509_TIME_SYSTEM;

noxtls_tls13_set_server_verify_policy(&ctx, &policy);
rc = noxtls_tls13_connect(&ctx);
```

Fields of `noxtls_x509_verify_policy_t`:

| Field | Meaning |
|-------|---------|
| `trust_anchors` | Required, non-empty chain. Not copied. An empty list fails closed with `NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED`. |
| `crl` | Optional CRL list, or NULL. |
| `required_eku` | For a server certificate leave it 0 or set `X509_EKU_SERVER_AUTH`. Any other value makes the handshake fail with `NOXTLS_RETURN_INVALID_PARAM`. `serverAuth` is always required. |
| `required_key_usage` | `X509_KEY_USAGE_*` bits that must all be set when the leaf has a Key Usage extension. 0 uses the default. |
| `require_key_usage_extension` | 1 rejects a leaf with no Key Usage extension. |
| `time_mode`, `verify_time` | See [Time](#time). |
| `require_crl_coverage` | 1 requires an applicable CRL for every level of the chain. |

With a policy, the hostname check and CertificateVerify still run. A policy cannot remove them.

Functions that install a policy:

| API | Function |
|-----|----------|
| TLS 1.3 client, server certificate | `noxtls_tls13_set_server_verify_policy()` |
| TLS 1.3 server, client certificate | `noxtls_tls13_set_client_verify_policy()` |
| TLS 1.2 server, client certificate | `noxtls_tls12_set_client_verify_policy()` |
| Unified API, TLS 1.3 peer | `noxtls_tls_connection_set_tls13_peer_verify_policy()` |

A unified client that has a TLS 1.3 peer policy does not fall back to TLS 1.2 silently, because the TLS 1.2 client cannot enforce that policy. It fails the connection instead.

## Time

Validity checking needs the current UTC time. NoxTLS reads it through `noxtls_time_unix_seconds()`.

| Situation | What to do |
|-----------|------------|
| The platform has a real-time clock or synchronized time | Keep `NOXTLS_HAVE_TIME` at 1. Nothing else is needed. |
| No time source at all, ever | Build with `NOXTLS_HAVE_TIME=0`. Validity periods are then not checked. An expired certificate is accepted. |
| Time is known to the application but not to the C library | Use a policy with `time_mode = NOXTLS_X509_TIME_EXPLICIT` and put Unix seconds in `verify_time`. |
| Time becomes known only after the first connection (for example from the server) | Use `NOXTLS_X509_TIME_DEFERRED` for the bootstrap connection, then verify again. |

`NOXTLS_X509_TIME_DEFERRED` parses the validity bounds but does not compare them with the clock. Signatures, issuer, purpose, hostname and CertificateVerify are still checked. It refuses CRLs, because CRL freshness cannot be established without time. It is never a default. An application that uses it must reconnect and verify the full chain with real time once UTC is available.

## Revocation

### CRL

Parse one or more CRLs and attach the list to the context. The list is borrowed.

```c
/* Fragment: crl_der and crl_len hold one DER CRL. crl must outlive the context. */
static noxtls_x509_crl_t crl;

(void)noxtls_x509_crl_init(&crl);
rc = noxtls_x509_crl_parse_der(&crl, crl_der, crl_len);
if (rc == NOXTLS_RETURN_SUCCESS) {
    noxtls_tls13_set_verify_crl(&ctx, &crl);
}
```

Several CRLs are linked through the `next` member. A CRL applies to a chain level when its issuer matches the issuer at that level. The CRL signature and its `thisUpdate` and `nextUpdate` are verified before its entries are used.

| Result | Return code |
|--------|-------------|
| Certificate serial is listed | `NOXTLS_RETURN_CERT_REVOKED` |
| CRL signature does not verify | `NOXTLS_RETURN_CRL_VERIFY_FAILED` |
| CRL is past `nextUpdate` | `NOXTLS_RETURN_CRL_EXPIRED` |
| A chain level has no applicable CRL | Accepted by default (soft fail) |

To make a missing CRL fatal, call `noxtls_x509_set_crl_require_coverage(1)` for the whole process, set `require_crl_coverage` in a policy, or build with `NOXTLS_X509_CRL_REQUIRE_COVERAGE=1`. A CRL holds at most `NOXTLS_X509_CRL_MAX_REVOKED` (2048) entries. Larger CRLs fail to parse.

The equivalent calls are `noxtls_tls12_set_verify_crl()` and `noxtls_tls_connection_set_verify_crl()`. If a policy and the context both carry a CRL list and they differ, the handshake fails with `NOXTLS_RETURN_INVALID_PARAM`.

### OCSP stapling

OCSP stapling is implemented for TLS 1.2 only.

- Client: `noxtls_tls12_set_client_request_ocsp_status(&ctx12, 1)` sends `status_request`. When the server staples a response, the client verifies the responder signature, the certificate identifier, freshness (when `NOXTLS_HAVE_TIME` is 1) and that the status is `good`. A `revoked` status ends the handshake with the `certificate_revoked` alert. After the handshake, `noxtls_tls12_get_peer_ocsp_response()` returns the stored response, or `NOXTLS_RETURN_FAILED` when the server sent none.
- Server: `noxtls_tls12_set_server_ocsp_response()` sets the DER response to staple. The buffer is borrowed.

TLS 1.3 does not request or send stapled OCSP responses in 0.4.0. Use a CRL when you need revocation checking on TLS 1.3.

Source: `tls12_verify_ocsp_response()` in `noxtls-lib/tls/noxtls_tls12.c`.

## Pinning

There is no dedicated pinning call. Two patterns cover the common cases.

Pin the issuer or the leaf through the anchors. Give a policy exactly one anchor: your private CA, or the server's own certificate. A presented leaf that is byte-identical to an anchor is accepted without a further signature check, so a self-signed device certificate can be pinned this way, provided it is an end-entity certificate (`CA:FALSE`). Names and serial numbers are never enough to match an anchor.

Pin a key or certificate hash after the handshake. Borrow the peer leaf and compare it, or a hash of it, with the value you expect. Close the connection before sending anything if it does not match.

```c
/* Fragment: conn is a connected noxtls_tls_connection_t.
 * noxtls_ct_memcmp() is declared in noxtls_ct.h. */
const uint8_t *peer_der = NULL;
uint32_t peer_len = 0U;

rc = noxtls_tls_connection_get_peer_certificate(&conn, &peer_der, &peer_len);
if ((rc != NOXTLS_RETURN_SUCCESS) ||
    (peer_len != sizeof(pinned_der)) ||
    (noxtls_ct_memcmp(peer_der, pinned_der, peer_len) != 0)) {
    (void)noxtls_tls_connection_close(&conn);
}
```

The pointer is valid until the connection is freed. With version-specific contexts the same DER is in `ctx.server_cert` and `ctx.server_cert_len` on a client.

## Memory cost of certificates

Certificate handling is often the largest transient allocation of a handshake on a small device. The figures below are for 0.4.0.

- A parsed certificate (`x509_certificate_t`) is a view into the DER, not a copy of its fields. It is 264 bytes on a 64-bit host build with the default configuration (`sizeof`, MinGW gcc). The size depends on the target ABI.
- A chain starts with no slots. The first add allocates `NOXTLS_X509_CHAIN_INITIAL_CAPACITY` slots (default 1), and the chain grows as certificates are added. `noxtls_x509_certificate_chain_reserve()` sizes it exactly when you know the count.
- During verification the peer leaf is parsed in borrow mode from the copy the context keeps, and intermediates are parsed in borrow mode straight from the handshake message. No second DER copy is made.
- `noxtls_x509_trust_store_set()` makes one DER copy per anchor. Use the move, borrowed or no-copy variants to avoid it.
- A per-connection policy borrows your chain, so it avoids the global store snapshot completely.
- After the handshake the parsed view of the peer leaf is released. Only the DER is kept. Build with `NOXTLS_TLS_RETAIN_PEER_CERT=1` to keep the parsed certificate until the context is freed.
- The whole Certificate message must fit in the handshake buffer. `NOXTLS_TLS_MAX_HANDSHAKE_SIZE` (default 65536) and `NOXTLS_TLS_MAX_RECORD_SIZE` (default 16384) bound it. See [Memory usage](../memory-usage.md) before lowering them.
- With static memory, the leaf plus intermediates must fit `NOXTLS_STATIC_CERT_CHAIN_DEPTH_MAX`. A longer chain fails with `NOXTLS_RETURN_NOT_ENOUGH_MEMORY`. See [Static memory](../static-memory.md).

A PSK-only TLS 1.3 build can drop certificate support completely with `NOXTLS_TLS13_PEER_CERTIFICATES=0`. See [Pre-shared keys](./psk.md).

## Diagnosing a failure

When a handshake returns a `CERT_*` or `CRL_*` code, call `noxtls_cert_verify_failure_get()`. It gives the subject, the validity strings, the expected hostname and the index in the chain of the certificate that failed. The fields and an example are in [Error handling](./error-handling.md#certificate-failure-detail).

| Symptom | Likely cause |
|---------|--------------|
| `NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED` on every connection | The trust store is empty, or the anchor is not the issuer of the server chain. |
| `NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED` with a self-signed test certificate | The certificate is marked `CA:TRUE`. See [Test certificates](#test-certificates). |
| `NOXTLS_RETURN_CERT_NOT_YET_VALID` on a device | The clock is not set. See [Time](#time). |
| `NOXTLS_RETURN_FAILED` at the end of a TLS 1.3 handshake, with `expected_hostname` set in the failure detail | Hostname mismatch. |
| `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` while receiving Certificate | The chain does not fit the heap, the static pool or the configured chain depth. |

## See also

- [Mutual TLS](./mutual-tls.md) for verifying client certificates on a server
- [Certificates API](../api/certs.md)
- [TLS 1.3 API](../api/tls13.md)
