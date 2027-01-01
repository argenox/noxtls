---
sidebar_position: 27
title: "Certificates"
description: "Certificates C API reference for NoxTLS: functions, parameters and return values."
---

# Certificates

X.509 and certificate handling.

This module parses X.509 certificates, private keys and CRLs, builds and validates certification paths against trust anchors, checks host names, and can generate certificates and PKCS#10 requests. The TLS and DTLS handshakes use the same functions, so everything on this page also describes how a handshake treats a peer certificate.

The parser is zero-copy: a parsed certificate is a set of pointers into one DER buffer, and the only heap use is an optional copy of that DER.

## Header and build flags

```c
#include "noxtls_x509.h"       /* certificates, chains, trust store, keys, CRLs, generation */
#include "noxtls_x509_ext.h"   /* raw extension lookup by OID */
#include "certificates.h"      /* PEM and DER conversion */
#include "asn1.h"              /* DER encoding helpers */
```

| Option | Default | Effect |
|---|---|---|
| `NOXTLS_CFG_FEATURE_CERT` (CMake) | `ON` | Builds the certificate module. Needs `NOXTLS_CFG_FEATURE_PKC` and `NOXTLS_CFG_FEATURE_HASH`. |
| `NOXTLS_CFG_HAVE_CERT_WRITE` (CMake), `NOXTLS_HAVE_CERT_WRITE` (macro) | `ON`, 1 | Builds the generators: `noxtls_x509_certificate_generate_*`, `noxtls_x509_csr_create_*`, `noxtls_x509_certificate_write_*`, `noxtls_x509_dn_from_cn`. Turn it off on parse-only devices to save flash. |
| `NOXTLS_HAVE_TIME` | 1 | Validity periods are compared with the system clock. With 0, clock-based checks are skipped and `noxtls_x509_certificate_check_validity_at()` returns `NOXTLS_RETURN_NOT_SUPPORTED`. |
| `NOXTLS_HAVE_FILE_IO` | 1 | Enables the `*_load_file` functions. With 0 they return `NOXTLS_RETURN_FAILED`. |
| `NOXTLS_X509_FAIL_INFO` | 1 | Stores subject, validity and host name text for `noxtls_cert_verify_failure_get()`. With 0 only the code and chain index are stored. |
| `NOXTLS_X509_HOSTNAME_ALLOW_WILDCARD` | 1 | Start-up value of wildcard host name matching. |
| `NOXTLS_X509_CRL_REQUIRE_COVERAGE` | 0 | Start-up value of the CRL coverage requirement. |

Which signature and key algorithms a certificate may use follows the public key features of the build (`NOXTLS_CFG_FEATURE_RSA`, `NOXTLS_CFG_FEATURE_ECC`, `NOXTLS_CFG_FEATURE_ED25519`, `NOXTLS_CFG_FEATURE_ED448`, `NOXTLS_CFG_FEATURE_ML_DSA` and so on). Dependency rules are checked at compile time, see [Build configuration checks](./build_config.md).

CMake targets: link `noxtls_cert` (X.509) and `noxtls_certificates` (ASN.1 and PEM) together with `noxtls_pkc`.

## Sizes and types

| Type | What it holds | Who allocates and frees |
|---|---|---|
| `x509_certificate_t` | A parsed certificate: pointers and lengths into its DER, decoded validity, Key Usage, Extended Key Usage and basicConstraints. | You allocate the structure. `noxtls_x509_certificate_init()` before first use, `noxtls_x509_certificate_free()` when done. |
| `x509_certificate_chain_t` | A growable array of certificates (`certs`, `count`, `capacity`). | You allocate the structure. The slot array is on the heap and is released by `noxtls_x509_certificate_chain_free()`. |
| `x509_private_key_t` | A parsed private key with heap copies of its components. | You allocate the structure. `noxtls_x509_private_key_free()` wipes and frees the components. |
| `noxtls_x509_crl_t` | A parsed CRL, zero-copy like a certificate, with a `next` pointer to form a list. | You allocate each node. `noxtls_x509_crl_free()` releases the whole list. |
| `noxtls_x509_verify_policy_t` | Per-call trust anchors, CRL list, required usages and time source. | You fill it in. Nothing is retained after the call. |
| `noxtls_cert_verify_failure_info_t` | Detail of the last failure. | You allocate it and call `noxtls_cert_verify_failure_get()`. |
| `noxtls_x509_san_iter_t`, `noxtls_x509_extension_iter_t` | Cursors over SAN entries and raw extensions. | Stack objects. No cleanup. |

| Limit | Value | Meaning |
|---|---|---|
| `NOXTLS_MAX_CERT_SIZE` (`X509_MAX_CERT_SIZE`) | 16384 bytes. 32768 with ML-DSA, 65536 with SLH-DSA | Largest certificate DER the parser accepts, for files and for peer certificates. |
| `X509_MAX_CRL_SIZE` | 16 times `X509_MAX_CERT_SIZE` | Largest CRL DER. |
| `X509_MAX_PRIVATE_KEY_SIZE` | 4096 bytes. 8192 with ML-DSA, SLH-DSA or Falcon | Largest private key DER. |
| `X509_MAX_SERIAL_SIZE` | 32 bytes | Longest serial number the parser stores. |
| `X509_KEY_ID_MAX_LEN` | 32 bytes | Longest authority or subject key identifier. |
| `NOXTLS_X509_MAX_PRESENTED_CERTS` | 16 | Most intermediates accepted from a peer. A longer chain is rejected before any signature is verified. |
| `NOXTLS_X509_MAX_PATH_SIGNATURE_CHECKS` | 24 | Most signature verifications in one path validation. |
| `NOXTLS_X509_CHAIN_INITIAL_CAPACITY` | 1 | Slots added each time a full chain grows. |
| `X509_SAN_DNS_MAX` | 8 | Most DNS names the certificate generator writes. The parser has no SAN limit. |

In static-memory builds (`NOXTLS_CONFIG_STATIC_MEMORY`) the copies are bounded by `NOXTLS_STATIC_CERT_DER_MAX`, `NOXTLS_STATIC_CHAIN_CAPACITY` and `NOXTLS_STATIC_TRUST_ANCHORS_MAX`. See [Static memory](../static-memory.md).

### Ownership rules

- `noxtls_x509_certificate_parse_der()`, `_parse_pem()` and `_load_file()` copy the DER to the heap. Your input buffer can be freed as soon as the call returns.
- `noxtls_x509_certificate_parse_der_nocopy()` and the `_nocopy` chain and trust store functions borrow the DER. It must stay valid and unchanged until the certificate, chain or store is freed. Use this for CA certificates in flash.
- Accessors such as `noxtls_x509_certificate_get_serial()` return pointers into the certificate DER. They are valid until `noxtls_x509_certificate_free()`. Never free them.
- `noxtls_x509_certificate_chain_add()` makes a deep copy. The certificate you passed is still yours to free.
- `noxtls_x509_trust_store_set()` makes a deep copy of the chain. `_set_move()` takes over your chain. `_set_borrowed()` and `_set_der_nocopy()` keep pointers to your data.
- Do not copy an `x509_certificate_t` by value and free both copies.
- The trust store, the failure record, the wildcard setting, the CRL coverage setting and the unknown-extension callback are process-wide and unlocked. Configure them at start-up.

## Example

The program creates a CA and a server certificate, installs the CA as the only trust anchor, then parses and verifies the server certificate. It needs the default build (`NOXTLS_CFG_FEATURE_ED25519` and `NOXTLS_CFG_HAVE_CERT_WRITE` on). On a device you would skip steps 1 and 2 and load a CA from flash or a file instead, as shown under [Load trust anchors](#load-trust-anchors).

```c
/* Create a CA and a server certificate, install the CA as the only trust anchor,
 * then parse and verify the server certificate the way a TLS client does. */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "noxtls_common.h"
#include "noxtls_x509.h"
#include "noxtls_ed25519.h"

#define CHECK(call) do { noxtls_return_t rc_ = (call); if (rc_ != NOXTLS_RETURN_SUCCESS) { \
    printf("%s failed: %u\n", #call, (unsigned)rc_); return 1; } } while (0)

/* id-Ed25519 (1.3.101.112) OID contents, used for both the key and the signature. */
static const uint8_t oid_ed25519[] = { 0x2B, 0x65, 0x70 };

/* Wrap a 32-byte Ed25519 seed in the RFC 8410 PKCS#8 structure the signer expects. */
static void make_key(uint8_t key_der[48], uint8_t public_key[32], uint8_t seed_byte)
{
    static const uint8_t prefix[16] = { 0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
                                        0x03, 0x2B, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20 };
    memcpy(key_der, prefix, sizeof(prefix));
    memset(&key_der[16], seed_byte, 32); /* demo seed: a real device uses a random, protected seed */
    (void)noxtls_ed25519_public_key(&key_der[16], public_key);
}

int main(void)
{
    static const uint8_t ca_serial[] = { 0x01 };
    static const uint8_t leaf_serial[] = { 0x02 };
    static const uint8_t *const san[1] = { (const uint8_t *)"device.example.test" };
    uint8_t ca_key[48], ca_pub[32], leaf_key[48], leaf_pub[32];
    uint8_t ca_name[64], leaf_name[64];
    uint32_t ca_name_len = 0, leaf_name_len = 0;
    uint8_t ca_der[512], leaf_der[512];
    uint32_t ca_der_len = 0, leaf_der_len = 0;
    uint8_t text[128];
    const uint8_t *value = NULL;
    uint32_t value_len = 0;
    x509_certificate_t leaf;
    x509_certificate_chain_t anchors;
    noxtls_cert_verify_failure_info_t info;
    noxtls_return_t rc;

    make_key(ca_key, ca_pub, 0x41);
    make_key(leaf_key, leaf_pub, 0x42);
    CHECK(noxtls_x509_dn_from_cn((const uint8_t *)"Example Root CA", ca_name, sizeof(ca_name), &ca_name_len));
    CHECK(noxtls_x509_dn_from_cn((const uint8_t *)"device.example.test", leaf_name, sizeof(leaf_name),
                                 &leaf_name_len));

    /* 1. CA certificate: self-signed, basicConstraints cA=TRUE, keyCertSign. */
    CHECK(noxtls_x509_certificate_generate_self_signed_with_extensions_ex(
        ca_serial, sizeof(ca_serial), ca_name, ca_name_len, ca_name, ca_name_len,
        (const uint8_t *)"250101000000Z", (const uint8_t *)"491231235959Z",
        oid_ed25519, sizeof(oid_ed25519), ca_pub, sizeof(ca_pub),
        oid_ed25519, sizeof(oid_ed25519), ca_key, sizeof(ca_key), NOXTLS_HASH_SHA_512,
        NULL, 0, X509_KEY_USAGE_KEY_CERT_SIGN | X509_KEY_USAGE_CRL_SIGN, 1, 0, 0, NULL, 0,
        ca_der, sizeof(ca_der), &ca_der_len));

    /* 2. Server certificate: issuer name and signing key are the CA's, subject key is the server's. */
    CHECK(noxtls_x509_certificate_generate_self_signed_with_extensions_ex(
        leaf_serial, sizeof(leaf_serial), ca_name, ca_name_len, leaf_name, leaf_name_len,
        (const uint8_t *)"250101000000Z", (const uint8_t *)"350101000000Z",
        oid_ed25519, sizeof(oid_ed25519), leaf_pub, sizeof(leaf_pub),
        oid_ed25519, sizeof(oid_ed25519), ca_key, sizeof(ca_key), NOXTLS_HASH_SHA_512,
        san, 1, X509_KEY_USAGE_DIGITAL_SIGNATURE, 0, X509_BC_PATH_LEN_ABSENT,
        X509_EKU_SERVER_AUTH, NULL, 0, leaf_der, sizeof(leaf_der), &leaf_der_len));
    printf("CA %u bytes, server certificate %u bytes\n", (unsigned)ca_der_len, (unsigned)leaf_der_len);

    /* 3. Trust store: the chain copies the DER, the store copies the chain. */
    CHECK(noxtls_x509_certificate_chain_init(&anchors));
    CHECK(noxtls_x509_certificate_chain_add_der(&anchors, ca_der, ca_der_len));
    CHECK(noxtls_x509_trust_store_set(&anchors));
    (void)noxtls_x509_certificate_chain_free(&anchors); /* the store keeps its own copy */

    /* 4. Parse the peer certificate. parse_der keeps one heap copy of the DER. */
    CHECK(noxtls_x509_certificate_init(&leaf));
    CHECK(noxtls_x509_certificate_parse_der(&leaf, leaf_der, leaf_der_len));
    CHECK(noxtls_x509_certificate_get_subject_dn(&leaf, text, sizeof(text)));
    printf("subject: %s\n", (const char *)text);
    CHECK(noxtls_x509_certificate_get_issuer_dn(&leaf, text, sizeof(text)));
    printf("issuer:  %s\n", (const char *)text);
    CHECK(noxtls_x509_certificate_get_san(&leaf, NOXTLS_X509_SAN_DNS, 0, &value, &value_len));
    printf("SAN dNSName: %.*s\n", (int)value_len, (const char *)value);

    /* 5. Verify: path to an anchor (no intermediates here), then the host name. */
    CHECK(noxtls_x509_verify_server_cert_trust(&leaf, NULL));
    CHECK(noxtls_x509_certificate_matches_hostname(&leaf, (const uint8_t *)"device.example.test", 0));

    /* 6. A failure leaves details behind. */
    noxtls_cert_verify_failure_clear();
    rc = noxtls_x509_certificate_matches_hostname(&leaf, (const uint8_t *)"other.example.test", 0);
    noxtls_cert_verify_failure_get(&info);
    printf("wrong host: rc=%u, recorded=%d\n", (unsigned)rc, info.populated);
    if (rc != NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH) {
        return 1;
    }

    /* 7. Without the anchor the same certificate is rejected. */
    noxtls_x509_trust_store_clear();
    rc = noxtls_x509_verify_server_cert_trust(&leaf, NULL);
    printf("empty trust store: rc=%u\n", (unsigned)rc);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        return 1;
    }

    (void)noxtls_x509_certificate_free(&leaf);
    printf("certificate verified\n");
    return 0;
}
```

Output:

```text
CA 265 bytes, server certificate 313 bytes
subject: CN=device.example.test
issuer:  CN=Example Root CA
SAN dNSName: device.example.test
wrong host: rc=18, recorded=1
empty trust store: rc=21
certificate verified
```

## Common tasks

The snippets in this section are fragments. They assume the includes of the example above and omit error handling that the example shows.

### Load trust anchors

From a file (PEM or DER), with a deep copy into the global store:

```c
x509_certificate_t ca;
x509_certificate_chain_t anchors;

noxtls_x509_certificate_init(&ca);
noxtls_x509_certificate_chain_init(&anchors);
if (noxtls_x509_certificate_load_file(&ca, (const uint8_t *)"ca.pem") == NOXTLS_RETURN_SUCCESS &&
    noxtls_x509_certificate_chain_add(&anchors, &ca) == NOXTLS_RETURN_SUCCESS) {
    (void)noxtls_x509_trust_store_set(&anchors);
}
noxtls_x509_certificate_chain_free(&anchors);  /* the store has its own copy */
noxtls_x509_certificate_free(&ca);
```

From DER arrays in flash, with no copy of the DER:

```c
extern const uint8_t root_ca_der[];
extern const uint32_t root_ca_der_len;

static const uint8_t *const ders[1] = { root_ca_der };
uint32_t lens[1];

lens[0] = root_ca_der_len;
(void)noxtls_x509_trust_store_set_der_nocopy(ders, lens, 1);  /* root_ca_der must outlive the store */
```

| Function | Heap use | Lifetime you must guarantee |
|---|---|---|
| `noxtls_x509_trust_store_set()` | Slot array plus one DER copy per anchor | None. Free your chain after the call. |
| `noxtls_x509_trust_store_set_move()` | None (takes over the chain's allocations) | None. Your chain is empty afterwards. |
| `noxtls_x509_trust_store_set_borrowed()` | None | The chain must outlive the store. |
| `noxtls_x509_trust_store_set_der_nocopy()` | Slot array only | The DER arrays must outlive the store. |

Every setter releases the previous store content first. If a setter fails, the store is left empty, so later verifications fail closed. `noxtls_x509_trust_store_has_anchors()` tells you whether anything is installed.

### Build a chain

A chain starts empty and allocates nothing until the first add. Each add that finds the slot array full grows it by `NOXTLS_X509_CHAIN_INITIAL_CAPACITY` slots, which can move the array. When you know the count, reserve first:

```c
x509_certificate_chain_t chain;

noxtls_x509_certificate_chain_init(&chain);
(void)noxtls_x509_certificate_chain_reserve(&chain, 2);               /* one allocation of 2 slots */
(void)noxtls_x509_certificate_chain_add_der(&chain, int_der, int_len);     /* copies the DER */
(void)noxtls_x509_certificate_chain_add_der_nocopy(&chain, ca_der, ca_len); /* borrows the DER */
/* ... use the chain ... */
noxtls_x509_certificate_chain_free(&chain);
```

| Function | Input | DER storage |
|---|---|---|
| `noxtls_x509_certificate_chain_add()` | A parsed `x509_certificate_t` | New heap copy |
| `noxtls_x509_certificate_chain_add_der()` | DER bytes | New heap copy |
| `noxtls_x509_certificate_chain_add_der_nocopy()` | DER bytes | Borrowed |
| `noxtls_x509_certificate_chain_add_presented_der_nocopy()` | DER bytes from a peer | Borrowed, and limited to `NOXTLS_X509_MAX_PRESENTED_CERTS` |

`noxtls_x509_certificate_chain_verify()` checks that a chain is consistent from leaf to a self-signed root. It does not look at the trust store, so it does not authenticate anything. To authenticate a peer use the functions in the next section.

### Verify a peer certificate

Two calls are needed: a path validation and a host name check.

```c
/* leaf: the peer's certificate. presented: the other certificates the peer sent, or NULL. */
noxtls_return_t rc = noxtls_x509_verify_server_cert_trust(&leaf, &presented);
if (rc == NOXTLS_RETURN_SUCCESS) {
    rc = noxtls_x509_certificate_matches_hostname(&leaf, (const uint8_t *)"device.example.com", 0);
}
```

| Function | Trust anchors | Leaf purpose |
|---|---|---|
| `noxtls_x509_verify_server_cert_trust()` and `_ex()` | Global store | `X509_EKU_SERVER_AUTH` |
| `noxtls_x509_verify_client_cert_trust()` and `_ex()` | Global store | `X509_EKU_CLIENT_AUTH` |
| `noxtls_x509_verify_cert_with_policy()` | `policy->trust_anchors` | `policy->required_eku` |
| `noxtls_x509_verify_cnsa2_tls_peer_cert_with_policy()` | `policy->trust_anchors` | CNSA 2.0 profile, see [CNSA 2.0 integration](../cnsa2-integration.md) |

What path validation checks:

- A path from the leaf to an anchor through the presented certificates, by issuer name and signature. A leaf that is byte-identical to an anchor (a pinned certificate) is accepted.
- Validity periods, when a time source is available.
- CA constraints of every issuer, the anchor included: `cA`, `pathLenConstraint`, Key Usage `keyCertSign`. An anchor without basicConstraints (a v1 root) is accepted as an unconstrained legacy root.
- Name constraints, critical or not, for dNSName, iPAddress, rfc822Name and directoryName. A constraint on a name form that cannot be compared fails the path only when a certificate below carries a name of that form.
- Key Usage and Extended Key Usage of the leaf. A present Extended Key Usage that lists no recognized purpose grants none.
- Work limits: at most `NOXTLS_X509_MAX_PRESENTED_CERTS` presented certificates and `NOXTLS_X509_MAX_PATH_SIGNATURE_CHECKS` signature verifications.

What `noxtls_x509_certificate_matches_hostname()` checks:

- A DNS name is compared, ignoring case, with the SAN dNSName entries. The subject commonName is used only when the certificate has no dNSName entry at all.
- An IPv4 or IPv6 literal (`10.0.0.1`, `::1`, optionally in brackets) is compared in binary form with SAN iPAddress entries only. It never matches a DNS name, a wildcard or the commonName.
- One wildcard in the left-most label (`*.example.com`) matches exactly one label when wildcard matching is enabled. Turn it off with `noxtls_x509_set_hostname_wildcard_matching(0)`.
- A dNSName that contains a NUL byte never matches, and it still disables the commonName fallback.

### Verify with an explicit policy

`noxtls_x509_verify_cert_with_policy()` takes the anchors per call instead of from the global store. Use it when one device has several trust domains (for example a commissioning CA and a web PKI), when threads must not share global state, or when time comes from the application.

```c
noxtls_x509_verify_policy_t policy;
noxtls_x509_verify_flags_t flags = 0;

memset(&policy, 0, sizeof(policy));
policy.trust_anchors = &commissioning_anchors;      /* required, not empty, not owned */
policy.required_eku = X509_EKU_CLIENT_AUTH;         /* 0 means no Extended Key Usage requirement */
policy.time_mode = NOXTLS_X509_TIME_EXPLICIT;
policy.verify_time = now_utc_seconds;               /* seconds since the Unix epoch */

rc = noxtls_x509_verify_cert_with_policy(&leaf, &presented, &policy, &flags);
```

| Field | Meaning |
|---|---|
| `trust_anchors` | Required, not empty. With no anchors the call fails closed with `NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED`. |
| `crl` | Optional CRL list, or NULL. |
| `required_eku` | `X509_EKU_*` purpose the leaf must allow when it has Extended Key Usage. 0 means no requirement. |
| `required_key_usage` | `X509_KEY_USAGE_*` bits that must all be set when the leaf has Key Usage. 0 means the default for the purpose. |
| `require_key_usage_extension` | 1 rejects a leaf without a Key Usage extension. |
| `time_mode` | `NOXTLS_X509_TIME_SYSTEM` (library clock, no time check when `NOXTLS_HAVE_TIME` is 0), `NOXTLS_X509_TIME_EXPLICIT` (use `verify_time` for certificates and CRLs), or `NOXTLS_X509_TIME_DEFERRED`. |
| `verify_time` | Reference time for `NOXTLS_X509_TIME_EXPLICIT`. A negative value is rejected. |
| `require_crl_coverage` | 1 requires an applicable CRL for every path level. 0 uses the process-wide setting. |

`NOXTLS_X509_TIME_DEFERRED` is for a device that has no clock yet. Signatures, the path and purposes are checked; validity dates are parsed but not compared. A CRL list is refused in this mode because CRL freshness cannot be established. Verify again once the device has UTC time. Do not use this mode as a default.

The TLS layer accepts the same policy: [`noxtls_tls12_set_client_verify_policy()`](./tls12.md#noxtls_tls12_set_client_verify_policy) and `noxtls_tls13_set_server_verify_policy()`.

### Check revocation with CRLs

CRL checking is offline: you obtain the CRLs, parse them and pass them to a verification. There is no OCSP client and no CRL download.

```c
noxtls_x509_crl_t crl;
noxtls_x509_verify_flags_t flags = 0;

noxtls_x509_crl_init(&crl);
if (noxtls_x509_crl_parse_der(&crl, crl_der, crl_der_len) == NOXTLS_RETURN_SUCCESS) {
    rc = noxtls_x509_verify_server_cert_trust_ex(&leaf, &presented, &crl, &flags);
    if (rc == NOXTLS_RETURN_CERT_REVOKED) {
        /* flags has NOXTLS_X509_VERIFY_FLAG_CERT_REVOKED */
    }
}
noxtls_x509_crl_free(&crl);
```

- Link several CRLs through `next`. The whole list is considered and its order does not matter.
- A CRL applies to a certificate when the CRL issuer equals the certificate issuer (RFC 5280 name comparison) and the CRL signature verifies with that issuer's key.
- A certificate is revoked when any applicable CRL with a valid signature lists its serial number.
- A CRL outside its thisUpdate and nextUpdate window does not establish status. Verification fails with `NOXTLS_RETURN_CRL_EXPIRED` only when no applicable CRL for that issuer is current. A CRL with a bad signature fails verification with `NOXTLS_RETURN_CRL_VERIFY_FAILED`.
- An `issuingDistributionPoint` with `onlyContainsUserCerts`, `onlyContainsCACerts` or a `fullName` distribution point limits which certificates the CRL applies to.
- Refused at parse with `NOXTLS_RETURN_CRL_PARSE_FAILED`: unknown critical extensions, delta CRLs, critical entry extensions (indirect CRLs), and an `issuingDistributionPoint` with `indirectCRL`, `onlySomeReasons`, `onlyContainsAttributeCerts` or `nameRelativeToCRLIssuer`.
- By default a path level with no applicable CRL is treated as not revoked and reported through `NOXTLS_X509_VERIFY_FLAG_CRL_LEVEL_UNCOVERED`. To make that a failure call `noxtls_x509_set_crl_require_coverage(1)` (process-wide, also used by the handshakes) or set `require_crl_coverage` in a policy.

For TLS, attach the list with `noxtls_tls12_set_verify_crl()` or `noxtls_tls13_set_verify_crl()`.

Verification flags (`noxtls_x509_verify_flags_t`), written when `flags_out` is not NULL:

| Flag | Meaning |
|---|---|
| `NOXTLS_X509_VERIFY_FLAG_CERT_REVOKED` | The serial number matched an entry on an applicable CRL. |
| `NOXTLS_X509_VERIFY_FLAG_CRL_EXPIRED` | A CRL was outside its time window. |
| `NOXTLS_X509_VERIFY_FLAG_CRL_BAD_SIGNATURE` | A CRL signature did not verify with the issuer key. |
| `NOXTLS_X509_VERIFY_FLAG_CRL_NO_MATCH` | CRLs were supplied but none matched an issuer on the path. Informational on success. |
| `NOXTLS_X509_VERIFY_FLAG_CRL_USED` | At least one CRL matched an issuer and was evaluated. |
| `NOXTLS_X509_VERIFY_FLAG_CRL_LEVEL_UNCOVERED` | At least one path level had no applicable, current CRL. Fatal only when coverage is required. |

### Read why a verification failed

Functions that fail with a certificate or CRL code record the detail in a process-wide structure.

```c
noxtls_cert_verify_failure_info_t info;

noxtls_cert_verify_failure_get(&info);
if (info.populated) {
    printf("code %u at chain index %u, subject %s, notAfter %s\n",
           (unsigned)info.return_code, (unsigned)info.cert_index,
           (const char *)info.subject_dn, (const char *)info.not_after);
}
```

| Field | Content |
|---|---|
| `return_code` | The code that was returned, for example `NOXTLS_RETURN_CERT_EXPIRED`. |
| `not_before`, `not_after` | Validity times of the failing certificate as ASN.1 time text. |
| `subject_dn` | Subject of the failing certificate. |
| `expected_hostname` | The host name that was checked, on `NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH`. |
| `cert_index` | Zero-based position in the chain. 0 for a single certificate. |
| `populated` | 1 when a failure was recorded. |

Call `noxtls_cert_verify_failure_clear()` before a verification to be sure the record is not from an earlier one. The record is not thread-safe. The codes are listed in [Return codes](./return_codes.md) and their handling in [Error handling](../guides/error-handling.md).

### Read certificate fields

Use the accessors instead of structure members; they keep working when the layout changes.

```c
uint8_t text[256];
const uint8_t *serial;
uint32_t serial_len;
int64_t not_before, not_after;
noxtls_x509_san_iter_t it;
uint8_t type;
const uint8_t *value;
uint32_t value_len;
int has_entry = 0;

(void)noxtls_x509_certificate_get_subject_dn(&cert, text, sizeof(text));
(void)noxtls_x509_certificate_get_serial(&cert, &serial, &serial_len);
(void)noxtls_x509_certificate_get_validity(&cert, &not_before, &not_after);

(void)noxtls_x509_san_iter_init(&it, &cert);
while (noxtls_x509_san_iter_next(&it, &type, &value, &value_len, &has_entry) == NOXTLS_RETURN_SUCCESS &&
       has_entry) {
    if (type == NOXTLS_X509_SAN_DNS) {
        printf("DNS: %.*s\n", (int)value_len, (const char *)value);
    }
}
```

SAN values are raw bytes and are not NUL-terminated. Print them with a length, and do not pass them to string functions.

### Read a private extension

`noxtls_x509_ext.h` reads any X.509 v3 extension by OID from a parsed certificate, for example the Thread TCAT attributes under 1.3.6.1.4.1.44970, without installing the global unknown-extension callback.

```c
static const uint8_t oid[] = { 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0xDF, 0x2A, 0x01 };
noxtls_x509_extension_t ext;
int found = 0;

if (noxtls_x509_certificate_find_extension(&cert, oid, sizeof(oid), &ext, &found) == NOXTLS_RETURN_SUCCESS &&
    found) {
    /* ext.value, ext.value_len: extnValue contents. ext.critical: 1 when critical. */
}
```

- Decoding is strict DER. Indefinite or non-minimal lengths, non-DER BOOLEANs, unterminated OIDs, trailing bytes and duplicate extensions return `NOXTLS_RETURN_BAD_DATA`.
- The find functions validate the whole extension list, not only the match.
- Returned pointers refer into the certificate DER.
- A critical extension that the parser does not know makes the certificate parse fail unless a callback installed with `noxtls_x509_set_unknown_extension_callback()` accepts it. Install that callback when your certificates carry private critical extensions.

### Load a private key

```c
x509_private_key_t key;
ecc_key_t ecc;

noxtls_x509_private_key_init(&key);
rc = noxtls_x509_private_key_parse_pem_with_password(&key, pem, pem_len,
                                                     (const uint8_t *)"secret", 6);
if (rc == NOXTLS_RETURN_SUCCESS && key.key_type == X509_PRIVATE_KEY_ECC) {
    rc = noxtls_x509_private_key_to_ecc_key(&key, &ecc);   /* ecc has its own copy */
}
noxtls_x509_private_key_free(&key);                        /* always, also after a failed parse */
```

| Input | Accepted forms |
|---|---|
| DER | PKCS#1 `RSAPrivateKey`, SEC1 `ECPrivateKey`, PKCS#8 `PrivateKeyInfo` (RSA, EC, Ed25519, Ed448, and ML-DSA, SLH-DSA, Falcon when compiled in) |
| PEM banners | `RSA PRIVATE KEY`, `EC PRIVATE KEY`, `PRIVATE KEY`, `ENCRYPTED PRIVATE KEY` |
| Encrypted keys | PKCS#8 `EncryptedPrivateKeyInfo` with PBES2, PBKDF2 with HMAC-SHA-1, and AES-128-CBC or AES-256-CBC. Needs `NOXTLS_CFG_FEATURE_AES_CBC`. |

- Parsing an encrypted key without a password fails and sets `key.encrypted` to 1.
- A wrong password or an unsupported scheme fails with `NOXTLS_RETURN_FAILED`.
- When `NOXTLS_CFG_FEATURE_PBKDF2` is on, decryption uses the public [`noxtls_pbkdf2_hmac()`](./kdf.md#noxtls_pbkdf2_hmac). Otherwise the parser uses a private implementation.
- Convert to an algorithm key with `noxtls_x509_private_key_to_rsa_key()` or `noxtls_x509_private_key_to_ecc_key()`, or read the raw secret with `noxtls_x509_private_key_get_eddsa_seed()` or `noxtls_x509_private_key_get_pqc_secret()`.
- `noxtls_x509_private_key_sign_data()` takes the key as DER or PEM bytes and signs in one call.

### Generate certificates and requests

Available when `NOXTLS_HAVE_CERT_WRITE` is 1. The generators encode and sign directly in your output buffer and use no heap workspace. Size the buffer for the result plus 32 bytes.

| Function | Adds |
|---|---|
| `noxtls_x509_certificate_generate_self_signed()` | No extensions |
| `noxtls_x509_certificate_generate_self_signed_ex()` | Explicit public key parameters (the namedCurve OID for EC keys) |
| `noxtls_x509_certificate_generate_self_signed_with_extensions()` | SAN dNSName and Key Usage |
| `noxtls_x509_certificate_generate_self_signed_with_extensions_ex()` | SAN, Key Usage, basicConstraints, Extended Key Usage, custom extensions |
| `noxtls_x509_csr_create_der()`, `noxtls_x509_csr_create_pem()` | A PKCS#10 request signed with the subject key |
| `noxtls_x509_dn_from_cn()` | A DER Name with one commonName, for the name arguments |
| `noxtls_x509_certificate_write_der()`, `noxtls_x509_certificate_write_pem()` | Re-encode a parsed certificate |

All generators take the same leading arguments:

```c
noxtls_return_t noxtls_x509_certificate_generate_self_signed_with_extensions_ex(
    const uint8_t *serial, uint32_t serial_len,
    const uint8_t *issuer_der, uint32_t issuer_len,
    const uint8_t *subject_der, uint32_t subject_len,
    const uint8_t *not_before_utc, const uint8_t *not_after_utc,
    const uint8_t *subject_pk_oid, uint32_t subject_pk_oid_len,
    const uint8_t *subject_pk, uint32_t subject_pk_len,
    const uint8_t *sig_oid, uint32_t sig_oid_len,
    const uint8_t *sign_key, uint32_t sign_key_len,
    noxtls_hash_algos_t hash_algo,
    const uint8_t * const *san_dns, uint32_t san_dns_count,
    uint16_t key_usage_bits,
    int basic_constraints_ca, int basic_constraints_path_len,
    uint32_t ext_key_usage_bits,
    const noxtls_x509_custom_ext_t *custom_exts, uint32_t custom_ext_count,
    uint8_t *out_der, uint32_t out_max, uint32_t *out_len);
```

| Argument | Rule |
|---|---|
| `serial` | Unsigned big-endian, positive, at most 20 bytes once encoded. |
| `issuer_der`, `subject_der` | Complete DER Names, SEQUENCE included. |
| `not_before_utc`, `not_after_utc` | NUL-terminated UTCTime text `YYMMDDHHMMSSZ`. UTCTime covers 1950 to 2049. |
| `subject_pk_oid`, `sig_oid` | OID content octets, without tag and length. |
| `subject_pk` | Raw public key: uncompressed point for EC, raw key for Ed25519 and Ed448. |
| `sign_key` | Private key as unencrypted DER or PEM. |
| `hash_algo` | Hash for ECDSA and RSA. Ignored for Ed25519, Ed448 and post-quantum keys. |
| `san_dns_count` | At most `X509_SAN_DNS_MAX`. |
| `key_usage_bits`, `ext_key_usage_bits` | `X509_KEY_USAGE_*` and `X509_EKU_*` masks. 0 omits the extension. |
| `basic_constraints_ca` | 1 for a CA, 0 for an end entity, negative to omit the extension. |

The generators sign with the key you pass and do not compare it with the subject key or compare issuer with subject. With the same name twice and the subject's own key the result is self-signed. With a CA name and the CA key the result is a certificate issued by that CA, as in the example above. For an EC subject key the `_with_extensions` variants read the curve from `sign_key`, so the signing key must be an EC key on the same curve as the subject key. To issue an EC certificate with a different kind of signing key, use `noxtls_x509_certificate_generate_self_signed_ex()` and pass the namedCurve OID.

ECDSA signing needs a seeded DRBG, see [Entropy](../guides/entropy.md). Ed25519 signatures are deterministic.

### Convert between PEM and DER

```c
uint8_t pem[2048];
uint32_t pem_len = 0;

if (noxtls_certificate_pem_buffer_size(der_len) <= sizeof(pem)) {
    rc = noxtls_certificate_der_to_pem_ex(der, der_len, pem, sizeof(pem), &pem_len);
}
```

- `noxtls_certificate_der_to_pem_ex()` and `noxtls_csr_der_to_pem_ex()` check the output capacity. The versions without `_ex` do not and are deprecated.
- `noxtls_certificate_pem_to_der()` needs the text to start with the begin banner and accepts one certificate. The output buffer must be at least as large as the input.

### Post-quantum certificates

With `NOXTLS_CFG_FEATURE_ML_DSA` on, the parser and the path validation accept ML-DSA-44, ML-DSA-65 and ML-DSA-87 keys and signatures. Signatures are pure ML-DSA (FIPS 204) over the DER TBSCertificate with an empty context, as RFC 9881 specifies, and the signature OID must name the issuer key's parameter set. SLH-DSA and Falcon certificates are handled the same way when those features are on. See [ML-DSA](./mldsa.md) and [TLS 1.3 PQC](./tls13_pqc.md).

### Raw public keys

TLS 1.2 and DTLS 1.2 can exchange a bare SubjectPublicKeyInfo instead of a certificate (RFC 7250). No path validation happens in that case: compare the received key with a pinned value yourself. The setters are `noxtls_tls12_set_server_use_rpk()`, `noxtls_tls12_set_client_accept_server_rpk()` and `noxtls_tls12_set_client_offer_client_rpk()`, see [TLS 1.2](./tls12.md).

## Security notes

- Authenticate with a path validation and a host name check. `noxtls_x509_certificate_verify_signature()` and `noxtls_x509_certificate_chain_verify()` alone do not establish trust.
- An empty trust store rejects every peer. Check the return value of the trust store setters: on failure they leave the store empty.
- Without a time source (`NOXTLS_HAVE_TIME` 0, or `NOXTLS_X509_TIME_DEFERRED`), expired certificates are accepted. Supply time through an explicit policy as soon as the device has it.
- CRL checking is soft-fail by default. Require coverage when revocation matters for your product.
- The parser is strict. It rejects trailing data, malformed or duplicate standard extensions, unknown critical extensions, an invalid Validity, non-canonical ECDSA signature encodings and oversized inputs. Do not relax these with an unknown-extension callback that accepts everything.
- Parsed private keys hold secret material on the heap. Always call `noxtls_x509_private_key_free()`, which wipes it. Wipe your own input buffers too.
- `noxtls_x509_private_key_debug_print()` with `verbose` set prints secret key bytes.
- Global settings and the trust store are not locked. Change them only while no verification or handshake is running. See [Threading](../guides/threading.md).

## Behavior changes

Changes in 0.3.0 and in the audit fixes that followed. Review them when you upgrade.

- Structure layout: `x509_certificate_t` no longer has fixed arrays for the serial number, OIDs, names, keys and SAN tables. They are pointers into the DER. `issuer_dn` and `subject_dn` text is rendered on demand with `noxtls_x509_certificate_get_issuer_dn()` and `noxtls_x509_certificate_get_subject_dn()`. Validity is stored as Unix time. SAN entries are read with the iterator.
- Text arguments and fields are `uint8_t`. Cast string literals, for example `(const uint8_t *)"device.example.com"`.
- Trust store: the store owns exactly one copy of the anchors and frees the previous copy on every set or clear. Earlier releases leaked every replaced copy.
- Host names: IP literals match only iPAddress entries. Earlier releases compared them as text with DNS names and the commonName. A dNSName with a NUL byte never matches. The commonName fallback reads the DER subject and every commonName attribute, not the formatted text.
- Trust anchor constraints are enforced when an anchor issues a certificate: `cA`, `keyCertSign`, `pathLenConstraint`.
- Name constraints are enforced. Earlier releases refused critical name constraints at parse and ignored non-critical ones.
- An Extended Key Usage or Key Usage extension that is present but grants nothing recognized now grants nothing. Presence is recorded in `ext_flags` (`X509_EXT_FLAG_KEY_USAGE`, `X509_EXT_FLAG_EXT_KEY_USAGE`, `X509_EXT_FLAG_NAME_CONSTRAINTS`).
- Extensions: a malformed element, a missing `extnValue`, trailing bytes, a critical extension with an empty value, and duplicate or undecodable standard extensions fail the parse. Earlier releases stopped reading at a malformed element.
- Validity must hold two time values. A missing bound is reported as `NOXTLS_RETURN_BAD_DATA`. Earlier releases treated such a certificate as never expiring.
- ECDSA certificate and CRL signatures must be the single strict DER encoding. Re-encoded signatures are rejected.
- CRLs: the whole list is considered instead of the first match, issuer names are compared per RFC 5280 instead of byte for byte, and CRL extensions are processed.
- ML-DSA certificate signatures are verified over the TBSCertificate directly. Earlier releases verified a signature over its SHA-512 digest, which rejected standard certificates.
- With `NOXTLS_X509_TIME_EXPLICIT`, CRL freshness uses `verify_time`. Earlier releases used the system clock for CRLs.

The full list is in [Security fixes in 0.3.0](../security-fixes-0.3.0.md) and [Security fixes in 0.4.0](../security-fixes-0.4.0.md).

## See also

- [Certificate verification guide](../guides/certificate-verification.md)
- [Mutual TLS guide](../guides/mutual-tls.md)
- [Error handling](../guides/error-handling.md) and [Return codes](./return_codes.md)
- [ECC](./ecc.md), [RSA](./rsa.md), [Ed25519](./ed25519.md), [Ed448](./ed448.md)
- [Static memory](../static-memory.md) and [Memory usage](../memory-usage.md)

## API

### `noxtls_parse_der`

```c
uint32_t noxtls_parse_der(const uint8_t * data, uint32_t len);
```

Parse DER.

**Parameters:**

- `data` (in): Input data buffer.
- `len` (in): Length of the input data in bytes.

**Returns:** Computed length or value, or 0 on error.

### `noxtls_asn1_put_length`

```c
uint32_t noxtls_asn1_put_length(uint8_t *out, uint32_t out_max, uint32_t len);
```

Encode length in DER format into out. Returns bytes written (1 or 2-5), or 0 if length too large.

**Parameters:**

- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `len` (in): Length of the input data in bytes.

**Returns:** Computed length or value, or 0 on error.

### `noxtls_asn1_put_integer`

```c
uint32_t noxtls_asn1_put_integer(uint8_t *out, uint32_t out_max, const uint8_t *int_be, uint32_t int_be_len);
```

Encode INTEGER from big-endian buffer. Skips leading zeros, adds 0x00 if high bit set. Returns bytes written, or 0 on error (buffer too small).

**Parameters:**

- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `int_be` (in): Int be.
- `int_be_len` (in): Int be length.

**Returns:** Computed length or value, or 0 on error.

### `noxtls_asn1_put_sequence`

```c
uint32_t noxtls_asn1_put_sequence(uint8_t *out, uint32_t out_max, const uint8_t *contents, uint32_t contents_len);
```

Encode SEQUENCE: write 0x30 + length + contents. Returns total bytes written, or 0 on error.

**Parameters:**

- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `contents` (in): Contents.
- `contents_len` (in): Contents length.

**Returns:** Computed length or value, or 0 on error.

### `noxtls_asn1_put_oid_raw`

```c
uint32_t noxtls_asn1_put_oid_raw(uint8_t *out, uint32_t out_max, const uint8_t *oid_bytes, uint32_t oid_bytes_len);
```

Encode OBJECT IDENTIFIER from raw DER-encoded OID bytes. Returns bytes written, or 0 on error.

**Parameters:**

- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `oid_bytes` (in): OID bytes.
- `oid_bytes_len` (in): OID bytes length.

**Returns:** Computed length or value, or 0 on error.

### `noxtls_asn1_put_bit_string`

```c
uint32_t noxtls_asn1_put_bit_string(uint8_t *out, uint32_t out_max, const uint8_t *data, uint32_t data_len);
```

Encode BIT STRING: tag 0x03, unused bits 0, then data. Returns bytes written, or 0 on error.

**Parameters:**

- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `data` (in): Input data buffer.
- `data_len` (in): Length of the input data in bytes.

**Returns:** Computed length or value, or 0 on error.

### `noxtls_asn1_put_utc_time`

```c
uint32_t noxtls_asn1_put_utc_time(uint8_t *out, uint32_t out_max, const uint8_t *time_str);
```

Encode UTCTime (0x17): time_str must be "YYMMDDHHMMSSZ" (13 bytes). Returns bytes written, or 0 on error.

**Parameters:**

- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `time_str` (in): Time str.

**Returns:** Computed length or value, or 0 on error.

### `noxtls_asn1_put_explicit`

```c
uint32_t noxtls_asn1_put_explicit(uint8_t *out, uint32_t out_max, uint8_t tag_no, const uint8_t *contents, uint32_t contents_len);
```

Encode context-specific EXPLICIT tag [tag_no]: 0x80|0x20|tag_no, length, contents. Returns bytes written, or 0 on error.

**Parameters:**

- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `tag_no` (in): Tag no.
- `contents` (in): Contents.
- `contents_len` (in): Contents length.

**Returns:** Computed length or value, or 0 on error.

### `noxtls_asn1_put_octet_string`

```c
uint32_t noxtls_asn1_put_octet_string(uint8_t *out, uint32_t out_max, const uint8_t *data, uint32_t data_len);
```

Encode OCTET STRING (0x04): raw bytes. Returns bytes written, or 0 on error.

**Parameters:**

- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `data` (in): Input data buffer.
- `data_len` (in): Length of the input data in bytes.

**Returns:** Computed length or value, or 0 on error.

### `noxtls_asn1_put_set`

```c
uint32_t noxtls_asn1_put_set(uint8_t *out, uint32_t out_max, const uint8_t *contents, uint32_t contents_len);
```

Encode SET (0x31): same as SEQUENCE but tag 0x31. Returns bytes written, or 0 on error.

**Parameters:**

- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `contents` (in): Contents.
- `contents_len` (in): Contents length.

**Returns:** Computed length or value, or 0 on error.

### `noxtls_asn1_put_printable_string`

```c
uint32_t noxtls_asn1_put_printable_string(uint8_t *out, uint32_t out_max, const uint8_t *str);
```

Encode PrintableString (0x13): str is NUL-terminated. Returns bytes written, or 0 on error.

**Parameters:**

- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `str` (in): Str.

**Returns:** Computed length or value, or 0 on error.

### `noxtls_asn1_put_ia5_string`

```c
uint32_t noxtls_asn1_put_ia5_string(uint8_t *out, uint32_t out_max, const uint8_t *str);
```

Encode IA5String (0x16): str is NUL-terminated. Returns bytes written, or 0 on error.

**Parameters:**

- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `str` (in): Str.

**Returns:** Computed length or value, or 0 on error.

### `noxtls_asn1_cursor_init`

```c
noxtls_return_t noxtls_asn1_cursor_init(noxtls_asn1_cursor_t *cursor, const uint8_t *der, uint32_t der_len);
```

Handle ASN.1 cursor Initialize.

**Parameters:**

- `cursor` (in, out): ASN.1 DER cursor.
- `der` (in): Input data buffer.
- `der_len` (in): Length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_asn1_remaining`

```c
uint32_t noxtls_asn1_remaining(const noxtls_asn1_cursor_t *cursor);
```

Octets left at this level (0 when `cursor` is NULL or exhausted).

**Parameters:**

- `cursor` (in): ASN.1 DER cursor.

**Returns:** Computed length or value, or 0 on error.

### `noxtls_asn1_peek_tag`

```c
noxtls_return_t noxtls_asn1_peek_tag(const noxtls_asn1_cursor_t *cursor, uint8_t *tag);
```

Tag octet (class, constructed bit and number) of the next element, without consuming it.

**Parameters:**

- `cursor` (in): ASN.1 DER cursor.
- `tag` (out): Tag.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_asn1_get_tlv`

```c
noxtls_return_t noxtls_asn1_get_tlv(noxtls_asn1_cursor_t *cursor, uint8_t *tag, const uint8_t **value, uint32_t *value_len);
```

Next element of any tag; `value` / `value_len` are its contents.

**Parameters:**

- `cursor` (in, out): ASN.1 DER cursor.
- `tag` (out): Tag.
- `value` (out): Value.
- `value_len` (in, out): Value length.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_asn1_get_expected`

```c
noxtls_return_t noxtls_asn1_get_expected(noxtls_asn1_cursor_t *cursor, uint8_t expected_tag, const uint8_t **value, uint32_t *value_len);
```

Next element, which must carry the tag octet `expected_tag` (e.g. 0xA0 for [0] EXPLICIT).

**Parameters:**

- `cursor` (in, out): ASN.1 DER cursor.
- `expected_tag` (in): Expected tag.
- `value` (out): Value.
- `value_len` (in, out): Value length.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_asn1_get_sequence`

```c
noxtls_return_t noxtls_asn1_get_sequence(noxtls_asn1_cursor_t *cursor, noxtls_asn1_cursor_t *child);
```

Enter a SEQUENCE / SET: `child` covers its contents; iterate until noxtls_asn1_remaining() is 0.

**Parameters:**

- `cursor` (in, out): ASN.1 DER cursor.
- `child` (in, out): Child ASN.1 DER cursor receiving nested contents.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_asn1_get_set`

```c
noxtls_return_t noxtls_asn1_get_set(noxtls_asn1_cursor_t *cursor, noxtls_asn1_cursor_t *child);
```

Retrieve ASN.1 set.

**Parameters:**

- `cursor` (in, out): ASN.1 DER cursor.
- `child` (in, out): Child ASN.1 DER cursor receiving nested contents.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_asn1_get_integer`

```c
noxtls_return_t noxtls_asn1_get_integer(noxtls_asn1_cursor_t *cursor, const uint8_t **value, uint32_t *value_len);
```

INTEGER contents: big-endian two's complement, minimal (a positive value may start with 0x00).

**Parameters:**

- `cursor` (in, out): ASN.1 DER cursor.
- `value` (out): Value.
- `value_len` (in, out): Value length.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_asn1_get_uint32`

```c
noxtls_return_t noxtls_asn1_get_uint32(noxtls_asn1_cursor_t *cursor, uint32_t *value);
```

Non-negative INTEGER that fits 32 bits.

**Parameters:**

- `cursor` (in, out): ASN.1 DER cursor.
- `value` (in, out): Value.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_asn1_get_boolean`

```c
noxtls_return_t noxtls_asn1_get_boolean(noxtls_asn1_cursor_t *cursor, int *value);
```

Retrieve ASN.1 boolean.

**Parameters:**

- `cursor` (in, out): ASN.1 DER cursor.
- `value` (in, out): Value.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_asn1_get_oid`

```c
noxtls_return_t noxtls_asn1_get_oid(noxtls_asn1_cursor_t *cursor, const uint8_t **oid, uint32_t *oid_len);
```

OBJECT IDENTIFIER contents (1..32 octets).

**Parameters:**

- `cursor` (in, out): ASN.1 DER cursor.
- `oid` (out): OID.
- `oid_len` (in, out): OID length.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_asn1_get_bit_string`

```c
noxtls_return_t noxtls_asn1_get_bit_string(noxtls_asn1_cursor_t *cursor, const uint8_t **data, uint32_t *data_len, uint8_t *unused_bits);
```

BIT STRING: `data` excludes the unused-bits octet, whose value (0..7) goes to `unused_bits`.

**Parameters:**

- `cursor` (in, out): ASN.1 DER cursor.
- `data` (in, out): Input data buffer.
- `data_len` (in, out): Length of the buffer in bytes.
- `unused_bits` (in, out): Unused bits.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_asn1_get_octet_string`

```c
noxtls_return_t noxtls_asn1_get_octet_string(noxtls_asn1_cursor_t *cursor, const uint8_t **data, uint32_t *data_len);
```

Retrieve ASN.1 octet string.

**Parameters:**

- `cursor` (in, out): ASN.1 DER cursor.
- `data` (in, out): Input data buffer.
- `data_len` (in, out): Length of the buffer in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_asn1_get_time`

```c
noxtls_return_t noxtls_asn1_get_time(noxtls_asn1_cursor_t *cursor, int64_t *epoch_seconds);
```

UTCTime or GeneralizedTime as seconds since the Unix epoch.

**Parameters:**

- `cursor` (in, out): ASN.1 DER cursor.
- `epoch_seconds` (in, out): Epoch seconds.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_certificate_pem_buffer_size`

```c
uint32_t noxtls_certificate_pem_buffer_size(uint32_t length);
```

Capacity (PEM text plus NUL) that noxtls_certificate_der_to_pem_ex() needs for `length` DER bytes; 0 when `length` is 0 or too large. PEM is not a fixed multiple of the DER size: short inputs need more than twice their length because of the banners.

**Parameters:**

- `length` (in): Length of the input data in bytes.

**Returns:** Computed length or value, or 0 on error.

### `noxtls_certificate_der_to_pem_ex`

```c
noxtls_return_t noxtls_certificate_der_to_pem_ex(const uint8_t *data, uint32_t length, uint8_t *output, uint32_t out_max, uint32_t *out_len);
```

DER -&gt; PEM ("CERTIFICATE" banners). `out_max` is the capacity of `output` including the NUL terminator; when the PEM text plus NUL does not fit, NOXTLS_RETURN_FAILED is returned and `output` is not written. *out_len receives the PEM length without the NUL.

**Parameters:**

- `data` (in): Input data buffer.
- `length` (in): Length of the input data in bytes.
- `output` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_certificate_der_to_pem`

```c
noxtls_return_t noxtls_certificate_der_to_pem(const uint8_t * data, uint32_t length, uint8_t * output, uint32_t * out_len);
```

Legacy unbounded forms (deprecated): `output` must hold the complete PEM text plus NUL (noxtls_certificate_pem_buffer_size(length) bytes for certificates). Prefer the _ex variants, which enforce the capacity.

**Parameters:**

- `data` (in): Input data buffer.
- `length` (in): Length of the input data in bytes.
- `output` (out): Output buffer.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_csr_der_to_pem_ex`

```c
noxtls_return_t noxtls_csr_der_to_pem_ex(const uint8_t *data, uint32_t length, uint8_t *output, uint32_t out_max, uint32_t *out_len);
```

DER -&gt; PEM ("CERTIFICATE REQUEST" banners); same contract as noxtls_certificate_der_to_pem_ex().

**Parameters:**

- `data` (in): Input data buffer.
- `length` (in): Length of the input data in bytes.
- `output` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_csr_der_to_pem`

```c
noxtls_return_t noxtls_csr_der_to_pem(const uint8_t *data, uint32_t length, uint8_t *output, uint32_t *out_len);
```

Handle CSR DER to PEM.

**Parameters:**

- `data` (in): Input data buffer.
- `length` (in): Length of the input data in bytes.
- `output` (out): Output buffer.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_certificate_pem_to_der`

```c
noxtls_return_t noxtls_certificate_pem_to_der(const uint8_t * data, uint32_t length, uint8_t * output, uint32_t * out_len);
```

PEM -&gt; DER. `output` must hold at least `length` bytes (decoded DER is always shorter).

**Parameters:**

- `data` (in): Input data buffer.
- `length` (in): Length of the input data in bytes.
- `output` (out): Output buffer.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_pem_next`

```c
noxtls_return_t noxtls_pem_next(const uint8_t *data, uint32_t length, uint32_t *offset, noxtls_pem_block_t *block);
```

Find the next PEM block at or after *offset (text around blocks is ignored) and move *offset past it.

**Parameters:**

- `data` (in): Input data buffer.
- `length` (in): Length of the input data in bytes.
- `offset` (in, out): Offset.
- `block` (in, out): Block.

**Returns:** NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_FAILED when no further block exists; NOXTLS_RETURN_BAD_DATA for a BEGIN line without a matching END line (*offset then moves past that BEGIN line); NOXTLS_RETURN_NULL.

### `noxtls_pem_label_is`

```c
int noxtls_pem_label_is(const noxtls_pem_block_t *block, const uint8_t *label);
```

1 when the label of `block` equals the NUL-terminated `label`.

**Parameters:**

- `block` (in): Block.
- `label` (in): Label.

**Returns:** Non-zero / status value on success, or 0 / negative on failure.

### `noxtls_pem_decode`

```c
noxtls_return_t noxtls_pem_decode(const noxtls_pem_block_t *block, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

Base64-decode the body of `block`. Blocks with RFC 1421 headers (legacy encrypted PEM) are rejected with NOXTLS_RETURN_NOT_SUPPORTED. `out_max` of block-&gt;body_len always suffices.

**Parameters:**

- `block` (in): Block.
- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_pem_buffer_size`

```c
uint32_t noxtls_pem_buffer_size(uint32_t label_len, uint32_t der_len);
```

Capacity (including NUL) that noxtls_pem_encode() needs; 0 on invalid sizes.

**Parameters:**

- `label_len` (in): Label length.
- `der_len` (in): Length in bytes.

**Returns:** Computed length or value, or 0 on error.

### `noxtls_pem_encode`

```c
noxtls_return_t noxtls_pem_encode(const uint8_t *label, const uint8_t *der, uint32_t der_len, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

DER -&gt; PEM with the NUL-terminated `label` (at most 40 characters), 64 characters per line, ending with a newline and a NUL. *out_len excludes the NUL. NOXTLS_RETURN_FAILED when `out_max` is too small (nothing is written).

**Parameters:**

- `label` (in): Label.
- `der` (in): Input data buffer.
- `der_len` (in): Length in bytes.
- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_cms_sign`

```c
noxtls_return_t noxtls_cms_sign(const noxtls_cms_sign_params_t *params, const noxtls_x509_signer_t *signer, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

Write a DER ContentInfo holding a SignedData with one signer (RFC 5652). The signer info identifies the certificate by issuer and serial number and carries the content-type and message-digest signed attributes. The digest is the signature hash for RSA and ECDSA and SHA-512 for Ed25519 (RFC 8419) and ML-DSA (RFC 9882). Ed448 and SLH-DSA are not supported. The signature is checked against `params->signer_cert` before returning.

**Parameters:**

- `params` (in): Params.
- `signer` (in): Cryptographic signer handle.
- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_cms_verify`

```c
noxtls_return_t noxtls_cms_verify(const uint8_t *cms, uint32_t cms_len, const noxtls_cms_verify_params_t *params, noxtls_cms_result_t *result);
```

Verify a DER SignedData. Succeeds when one SignerInfo verifies and is trusted. SHA-256, SHA-384 and SHA-512 digests with RSA PKCS#1 v1.5, ECDSA, Ed25519 and ML-DSA signatures are accepted. BER indefinite lengths are not. Signed attributes are required unless `params->allow_missing_signed_attrs` is set. NOXTLS_RETURN_BAD_DATA is returned for inconsistent fields: SignedData or SignerInfo version, a signer digest missing from digestAlgorithms, Ed25519 without SHA-512 (RFC 8419), or data other than unsignedAttrs after a signature. NOXTLS_RETURN_CERT_VERIFY_FAILED when the content type is not the expected one. A signer certificate with a key usage extension must allow digitalSignature or nonRepudiation. On failure `result` is zero.

**Parameters:**

- `cms` (in): CMS.
- `cms_len` (in): CMS length.
- `params` (in): Params.
- `result` (out): Result.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_cms_encrypt`

```c
noxtls_return_t noxtls_cms_encrypt(const noxtls_cms_encrypt_params_t *params, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

Build a DER CMS AuthEnvelopedData (RFC 5083) with AES-GCM content encryption (RFC 5084, 96-bit nonce, 128-bit tag). The receiver detects changes of the content, but not who sent it: anyone can encrypt to a certificate. Sign the content (noxtls_cms_sign()) when the origin matters. Needs NOXTLS_FEATURE_AES_GCM. `out` needs about content_len plus 700 octets per recipient.

**Parameters:**

- `params` (in): Params.
- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_CERT_VERIFY_FAILED when a certificate's Key Usage does not allow the operation, NOXTLS_RETURN_BUFFER_TOO_SMALL or another error.

### `noxtls_cms_encrypt_cbc`

```c
noxtls_return_t noxtls_cms_encrypt_cbc(const noxtls_cms_encrypt_params_t *params, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

Build a DER CMS EnvelopedData (RFC 5652 section 6) with AES-CBC content encryption. The content is not authenticated: use it only for receivers that cannot read AuthEnvelopedData. Needs NOXTLS_FEATURE_AES_CBC. Parameters and return values as noxtls_cms_encrypt().

**Parameters:**

- `params` (in): Params.
- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_cms_decrypt`

```c
noxtls_return_t noxtls_cms_decrypt(const uint8_t *cms, uint32_t cms_len, const x509_certificate_t *recipient, const uint8_t *key, uint32_t key_len, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

Decrypt a DER CMS AuthEnvelopedData (AES-GCM) addressed to `recipient`. Accepts RSAES-OAEP key transport (PKCS#1 v1.5 is refused) and ECDH key agreement with the X9.63 KDF. GCM needs a 96-bit nonce and a 128-bit tag; authAttrs are authenticated with the content. A successful return does not authenticate the sender. EnvelopedData is refused. The inner content type must be id-data. unauthAttrs (unprotectedAttrs for CBC) must be a well-formed SET OF Attribute; it is not authenticated or interpreted, and nothing may follow it.

**Parameters:**

- `cms` (in): CMS.
- `cms_len` (in): CMS length.
- `recipient` (in): Recipient.
- `key` (in): DER or PEM private key of `recipient`.
- `key_len` (in): Key length.
- `out` (out): Content; needs room for the whole ciphertext. Must not overlap `cms`.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_FAILED for every failure to recover the content key or to decrypt or authenticate the content; NOXTLS_RETURN_NOT_SUPPORTED for EnvelopedData or an unsupported algorithm; NOXTLS_RETURN_CERT_VERIFY_FAILED when no RecipientInfo names `recipient`; NOXTLS_RETURN_BAD_DATA or another error.

### `noxtls_cms_decrypt_unauthenticated_cbc`

```c
noxtls_return_t noxtls_cms_decrypt_unauthenticated_cbc(const uint8_t *cms, uint32_t cms_len, const x509_certificate_t *recipient, const uint8_t *key, uint32_t key_len, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

Decrypt a DER CMS EnvelopedData with AES-CBC content encryption. The content is not authenticated and this is unsafe against an active attacker, who can change the plaintext and, from any observable difference in how the application treats the result, recover it (padding oracle). Use it only for stored data or messages from a trusted channel. Every padding, content key or decryption failure returns NOXTLS_RETURN_FAILED after the same work; callers must not reveal to a peer why, or whether, decryption failed. Otherwise as noxtls_cms_decrypt(), which this function does not replace: AuthEnvelopedData is refused.

**Parameters:**

- `cms` (in): CMS.
- `cms_len` (in): CMS length.
- `recipient` (in): Recipient.
- `key` (in): Key.
- `key_len` (in): Key length.
- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_cose_sign1_sign`

```c
noxtls_return_t noxtls_cose_sign1_sign(const noxtls_cose_sign1_params_t *params, const noxtls_x509_signer_t *signer, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

Write a COSE_Sign1 message (RFC 9052). The algorithm is in the protected header. ES256, ES384 and ES512 expect a P-256, P-384 or P-521 sized key.

**Parameters:**

- `params` (in): Params.
- `signer` (in): Cryptographic signer handle.
- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_cose_sign1_verify`

```c
noxtls_return_t noxtls_cose_sign1_verify(const uint8_t *msg, uint32_t msg_len, const noxtls_cose_verify_params_t *params, noxtls_cose_result_t *result);
```

Verify a COSE_Sign1 message. Messages with critical headers, indefinite-length items or trailing bytes are refused. On failure `result` is zero.

**Parameters:**

- `msg` (in): Input data buffer.
- `msg_len` (in): Length of the input data in bytes.
- `params` (in): Params.
- `result` (out): Result.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_cose_sign1_get_kid`

```c
noxtls_return_t noxtls_cose_sign1_get_kid(const uint8_t *msg, uint32_t msg_len, const uint8_t **kid, uint32_t *kid_len);
```

Read the unprotected kid so the caller can select a key before verifying.

**Parameters:**

- `msg` (in): Input data buffer.
- `msg_len` (in): Length of the input data in bytes.
- `kid` (out): Kid.
- `kid_len` (in, out): Kid length.

**Returns:** NOXTLS_RETURN_FAILED when the message has no kid.

### `noxtls_der_next`

```c
int noxtls_der_next(const uint8_t **ptr, const uint8_t *end, uint8_t *tag_out, const uint8_t **val_out, uint32_t *val_len_out, const uint8_t **tlv_start_out, uint32_t *tlv_len_out);
```

Read one strict DER TLV (single-octet tag, minimal definite length).

**Parameters:**

- `ptr` (in, out): Cursor; advanced past the element on success.
- `end` (in): One past the last readable octet.
- `tag_out` (out): Tag octet (may be NULL).
- `val_out` (out): Contents (may be NULL).
- `val_len_out` (out): Contents length (may be NULL).
- `tlv_start_out` (out): Start of the element (may be NULL).
- `tlv_len_out` (out): Length of the whole element (may be NULL).

**Returns:** 1 on success, 0 on a truncated or non-DER element.

### `noxtls_der_expect`

```c
int noxtls_der_expect(const uint8_t **ptr, const uint8_t *end, uint8_t tag, const uint8_t **val_out, uint32_t *val_len_out);
```

Read one element that must carry `tag`.

**Parameters:**

- `ptr` (in, out): Ptr.
- `end` (in): Pointer one past the end of the input buffer.
- `tag` (in): Tag.
- `val_out` (out): Val out.
- `val_len_out` (out): Val length out.

**Returns:** 1 on success, 0 otherwise (the cursor may have advanced).

### `noxtls_der_equal`

```c
int noxtls_der_equal(const uint8_t *a, uint32_t a_len, const uint8_t *b, uint32_t b_len);
```

1 when the two octet strings have the same length and contents.

**Parameters:**

- `a` (in): A.
- `a_len` (in): A length.
- `b` (in): B.
- `b_len` (in): B length.

**Returns:** Non-zero / status value on success, or 0 / negative on failure.

### `noxtls_key_write_private_der`

```c
noxtls_return_t noxtls_key_write_private_der(const noxtls_key_material_t *material, noxtls_key_format_t format, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

Writers. On success *out_len is the encoding length (PEM: without the terminating NUL, which is written). NOXTLS_RETURN_FAILED when `out_max` is too small (`out` is left zeroed), NOXTLS_RETURN_INVALID_PARAM for inconsistent material or a format that does not apply, NOXTLS_RETURN_NOT_SUPPORTED for a compiled-out algorithm.

**Parameters:**

- `material` (in): Material.
- `format` (in): Format.
- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_key_write_public_der`

```c
noxtls_return_t noxtls_key_write_public_der(const noxtls_key_material_t *material, noxtls_key_format_t format, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

Handle key write public DER.

**Parameters:**

- `material` (in): Material.
- `format` (in): Format.
- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_key_write_private_pem`

```c
noxtls_return_t noxtls_key_write_private_pem(const noxtls_key_material_t *material, noxtls_key_format_t format, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

Handle key write private PEM.

**Parameters:**

- `material` (in): Material.
- `format` (in): Format.
- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_key_write_public_pem`

```c
noxtls_return_t noxtls_key_write_public_pem(const noxtls_key_material_t *material, noxtls_key_format_t format, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

Handle key write public PEM.

**Parameters:**

- `material` (in): Material.
- `format` (in): Format.
- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_key_write_encrypted_pkcs8_der`

```c
noxtls_return_t noxtls_key_write_encrypted_pkcs8_der(const noxtls_key_material_t *material, const uint8_t *password, uint32_t password_len, uint32_t iterations, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

EncryptedPrivateKeyInfo: PBES2 with PBKDF2-HMAC-SHA256, AES-256-CBC, random 16-octet salt and IV. `iterations` of 0 selects NOXTLS_KEY_WRITE_PBKDF2_ITERATIONS (or NOXTLS_CERT_KDF_MAX_WORK when that is lower); other values below NOXTLS_KEY_WRITE_PBKDF2_MIN_ITERATIONS or above NOXTLS_CERT_KDF_MAX_WORK (noxtls_cert_kdf.h) are rejected. Needs NOXTLS_FEATURE_PBKDF2 and NOXTLS_FEATURE_AES_CBC (NOXTLS_RETURN_NOT_SUPPORTED otherwise).

**Parameters:**

- `material` (in): Material.
- `password` (in): Password.
- `password_len` (in): Password length.
- `iterations` (in): Iterations.
- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_key_write_encrypted_pkcs8_pem`

```c
noxtls_return_t noxtls_key_write_encrypted_pkcs8_pem(const noxtls_key_material_t *material, const uint8_t *password, uint32_t password_len, uint32_t iterations, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

Handle key write encrypted PKCS#8 PEM.

**Parameters:**

- `material` (in): Material.
- `password` (in): Password.
- `password_len` (in): Password length.
- `iterations` (in): Iterations.
- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_public_key_parse_der`

```c
noxtls_return_t noxtls_public_key_parse_der(noxtls_public_key_t *key, const uint8_t *der, uint32_t der_len);
```

Parse a SubjectPublicKeyInfo or a PKCS#1 RSAPublicKey (detected from the encoding). `key` is overwritten; it must be zeroed or already freed.

**Parameters:**

- `key` (in, out): Key.
- `der` (in): Input data buffer.
- `der_len` (in): Length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_NOT_SUPPORTED for an unknown or compiled-out algorithm or curve; NOXTLS_RETURN_BAD_DATA / NOXTLS_RETURN_CERT_PARSE_FAILED for malformed input (including an EC point that is not on its curve).

### `noxtls_public_key_parse_pem`

```c
noxtls_return_t noxtls_public_key_parse_pem(noxtls_public_key_t *key, const uint8_t *pem, uint32_t pem_len);
```

As noxtls_public_key_parse_der() on the first "PUBLIC KEY", "RSA PUBLIC KEY" or "EC PUBLIC KEY" PEM block.

**Parameters:**

- `key` (in, out): Key.
- `pem` (in): Input data buffer.
- `pem_len` (in): Length of the input data in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_public_key_free`

```c
void noxtls_public_key_free(noxtls_public_key_t *key);
```

Handle public key Release.

**Parameters:**

- `key` (in, out): Key.

### `noxtls_public_key_to_rsa_key`

```c
noxtls_return_t noxtls_public_key_to_rsa_key(const noxtls_public_key_t *key, rsa_key_t *rsa);
```

Build a public-only rsa_key_t (NOXTLS_KEY_TYPE_RSA or _RSA_PSS); free with noxtls_rsa_key_free().

**Parameters:**

- `key` (in): Key.
- `rsa` (in, out): RSA.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_public_key_to_ecc_key`

```c
noxtls_return_t noxtls_public_key_to_ecc_key(const noxtls_public_key_t *key, ecc_key_t *ecc);
```

Build an ecc_key_t holding the public point; free with noxtls_ecc_key_free().

**Parameters:**

- `key` (in): Key.
- `ecc` (in, out): ECC.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_chain_add_pem`

```c
noxtls_return_t noxtls_x509_certificate_chain_add_pem(x509_certificate_chain_t *chain, const uint8_t *pem, uint32_t pem_len, uint32_t *added, uint32_t *failed);
```

Append every certificate of a PEM bundle ("CERTIFICATE" and "X509 CERTIFICATE" blocks; other blocks and surrounding text are skipped) to `chain`.

**Parameters:**

- `chain` (in, out): Initialized chain.
- `pem` (in): Input data buffer.
- `pem_len` (in): Length of the input data in bytes.
- `added` (out): Certificates appended (may be NULL).
- `failed` (out): Certificate blocks that could not be decoded or parsed (may be NULL).

**Returns:** NOXTLS_RETURN_SUCCESS when at least one certificate was added and none failed; NOXTLS_RETURN_CERT_PARSE_FAILED when any failed (the others stay in `chain`) or the bundle holds no certificate; NOXTLS_RETURN_BAD_DATA for a block without END line; NOXTLS_RETURN_NOT_ENOUGH_MEMORY.

### `noxtls_x509_trust_store_set_pem`

```c
noxtls_return_t noxtls_x509_trust_store_set_pem(const uint8_t *pem, uint32_t pem_len, uint32_t *added, uint32_t *failed);
```

Replace the global trust store with the certificates of a PEM CA bundle. Unparsable certificates are counted in `failed` and left out; the store is changed only when at least one certificate was loaded. Return values as noxtls_x509_certificate_chain_add_pem().

**Parameters:**

- `pem` (in): Input data buffer.
- `pem_len` (in): Length of the input data in bytes.
- `added` (out): Added.
- `failed` (out): Failed.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_key_material_from_private_key`

```c
noxtls_return_t noxtls_key_material_from_private_key(const x509_private_key_t *key, rsa_key_t *rsa, noxtls_key_material_t *material);
```

Describe a parsed private key for writing. RSA components are converted into `rsa`, which the caller releases with noxtls_rsa_key_free() when material-&gt;rsa is non-NULL; the other pointers reference `key`, which must outlive `material`.

**Parameters:**

- `key` (in): Key.
- `rsa` (in, out): RSA.
- `material` (in, out): Material.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_ocsp_verify_response_find_issuer`

```c
noxtls_return_t noxtls_ocsp_verify_response_find_issuer(const uint8_t *ocsp_der, uint32_t ocsp_len, const x509_certificate_t *cert, const x509_certificate_t *issuer_hint, const noxtls_ocsp_verify_params_t *params, noxtls_ocsp_result_t *result);
```

Same checks, with the issuer optionally unknown (used by TLS stapling). When `issuer_hint` is NULL the issuer is a certificate from the response that signed `cert`, or `cert` itself when it is self-signed. A non-NULL `issuer_hint` is used as given, so it must come from a validated path.

**Parameters:**

- `ocsp_der` (in): OCSP DER.
- `ocsp_len` (in): OCSP length.
- `cert` (in): X.509 certificate structure.
- `issuer_hint` (in): Issuer hint.
- `params` (in): Params.
- `result` (out): Result.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_ocsp_verify_response`

```c
noxtls_return_t noxtls_ocsp_verify_response(const uint8_t *ocsp_der, uint32_t ocsp_len, const x509_certificate_t *cert, const x509_certificate_t *issuer, const noxtls_ocsp_verify_params_t *params, noxtls_ocsp_result_t *result);
```

Verify a DER OCSPResponse (RFC 6960) for one certificate. Checks that `issuer` issued `cert`, that the response is successful and of type id-pkix-ocsp-basic, that it is signed by `issuer` or by a responder certificate issued by `issuer` with id-kp-OCSPSigning, that one SingleResponse matches the CertID of `cert`, that it is fresh (5 minutes of clock skew; 7 days maximum age without nextUpdate) and that the status is good. Freshness is not checked when NOXTLS_HAVE_TIME is 0 and no verify_time is given. Path validation of `cert` and `issuer` is the caller's job.

**Parameters:**

- `ocsp_der` (in): DER OCSPResponse.
- `ocsp_len` (in): Length of `ocsp_der`.
- `cert` (in): Parsed certificate whose status is asked.
- `issuer` (in): Parsed certificate of its issuer.
- `params` (in): Optional settings, or NULL.
- `result` (out): Optional details, or NULL. status is set only from an authenticated response.

**Returns:** NOXTLS_RETURN_SUCCESS only for a verified good status, NOXTLS_RETURN_CERT_REVOKED for a verified revoked status, otherwise an error.

### `noxtls_ocsp_build_request`

```c
noxtls_return_t noxtls_ocsp_build_request(const x509_certificate_t *cert, const x509_certificate_t *issuer, noxtls_hash_algos_t hash_algo, const uint8_t *nonce, uint32_t nonce_len, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

Build a DER OCSPRequest for one certificate.

**Parameters:**

- `cert` (in): Parsed certificate.
- `issuer` (in): Parsed certificate of its issuer.
- `hash_algo` (in): CertID hash: NOXTLS_HASH_SHA1 (the form every responder supports), SHA-256, SHA-384 or SHA-512.
- `nonce` (in): Optional nonce (random bytes from a DRBG), or NULL.
- `nonce_len` (in): 0, or 1 to NOXTLS_OCSP_NONCE_MAX.
- `out` (out): Output buffer.
- `out_max` (in): Capacity of `out`.
- `out_len` (out): Length written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_get_aia_uri`

```c
noxtls_return_t noxtls_x509_certificate_get_aia_uri(const x509_certificate_t *cert, uint32_t method, uint32_t entry, const uint8_t **aia_uri, uint32_t *aia_uri_len);
```

The `entry-th` URI of an access method in the certificate's AIA extension.

**Parameters:**

- `cert` (in): Parsed certificate.
- `method` (in): NOXTLS_X509_AIA_OCSP or NOXTLS_X509_AIA_CA_ISSUERS.
- `entry` (in): 0-based.
- `aia_uri` (out): Points into the certificate DER; not NUL terminated. The bytes come from the certificate and must be validated before use as a network address.
- `aia_uri_len` (out): Length of `aia_uri`.

**Returns:** NOXTLS_RETURN_FAILED when there is no such entry.

### `noxtls_pkcs12_parse`

```c
noxtls_return_t noxtls_pkcs12_parse(const uint8_t *pfx, uint32_t pfx_len, const uint8_t *password, uint32_t password_len, uint8_t *out, uint32_t out_max, noxtls_pkcs12_contents_t *contents);
```

Import a DER PKCS#12 file in password integrity and privacy mode. The MAC is verified before anything is decrypted; a file without MacData is refused. Accepted protection: PBES2 (PBKDF2-HMAC-SHA1/SHA2 with AES-CBC) and, when NOXTLS_FEATURE_DES and NOXTLS_FEATURE_SHA1 are 1, the legacy pbeWithSHAAnd3-KeyTripleDES-CBC. RC2 is not supported. BER indefinite lengths are not accepted. One private key is allowed.

**Parameters:**

- `pfx` (in): Pfx.
- `pfx_len` (in): Pfx length.
- `password` (in): UTF-8 (Basic Multilingual Plane).
- `password_len` (in): Password length.
- `out` (out): Receives the key and certificates; pfx_len octets are always enough. It holds private key material: wipe it after use.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `contents` (in, out): Contents.

**Returns:** NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_AUTH_FAILED (wrong password or modified file), NOXTLS_RETURN_BAD_DATA, NOXTLS_RETURN_NOT_SUPPORTED, NOXTLS_RETURN_BUFFER_TOO_SMALL or another error.

### `noxtls_pkcs12_create`

```c
noxtls_return_t noxtls_pkcs12_create(const noxtls_pkcs12_create_params_t *params, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

Export a key and its certificate chain: PBES2 with PBKDF2-HMAC-SHA256 and AES-256-CBC for the key and the certificates, HMAC-SHA256 integrity. `out` needs about the key and certificate sizes plus 600 octets.

**Parameters:**

- `params` (in): Params.
- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_cert_verify_failure_clear`

```c
void noxtls_cert_verify_failure_clear(void);
```

Clear the last certificate failure detail (e.g. before a new verification).

### `noxtls_cert_verify_failure_get`

```c
void noxtls_cert_verify_failure_get(noxtls_cert_verify_failure_info_t *out);
```

Get the last certificate verification/parse failure detail. Copy the stored failure info into `out`; sets out-&gt;populated to 1 if a failure was ever stored, 0 otherwise. Safe to call after any X.509 API that returns a CERT_* or verification failure.

**Parameters:**

- `out` (out): Output buffer.

### `noxtls_x509_set_unknown_extension_callback`

```c
void noxtls_x509_set_unknown_extension_callback(noxtls_x509_unknown_ext_cb_t cb, void *ext_user_ctx);
```

Set global callback for unknown extension OIDs. Pass NULL to clear.

**Parameters:**

- `cb` (in): Callback.
- `ext_user_ctx` (in, out): Extension user context.

### `noxtls_x509_set_hostname_wildcard_matching`

```c
void noxtls_x509_set_hostname_wildcard_matching(int enabled);
```

Enable or disable wildcard hostname matching at runtime.

**Parameters:**

- `enabled` (in): 1 to allow "*.example.com" matching, 0 to require exact DNS names.

### `noxtls_x509_get_hostname_wildcard_matching`

```c
int noxtls_x509_get_hostname_wildcard_matching(void);
```

Get current runtime wildcard hostname matching state.

**Returns:** 1 if wildcard DNS matching is enabled, 0 otherwise.

### `noxtls_x509_set_hostname_cn_fallback`

```c
void noxtls_x509_set_hostname_cn_fallback(int enabled);
```

Enable or disable host name matching against the subject commonName (process-wide). A commonName is only ever compared for a certificate without a subjectAltName extension (RFC 6125 6.4.4). Disabling it leaves subjectAltName as the only source of names (RFC 9525). The default is NOXTLS_X509_HOSTNAME_CN_FALLBACK (1).

**Parameters:**

- `enabled` (in): 1 for the RFC 6125 behaviour, 0 to never compare the commonName.

### `noxtls_x509_get_hostname_cn_fallback`

```c
int noxtls_x509_get_hostname_cn_fallback(void);
```

Get the current commonName matching state.

**Returns:** 1 when certificates without a subjectAltName are matched by commonName, 0 otherwise.

### `noxtls_x509_set_crl_require_coverage`

```c
void noxtls_x509_set_crl_require_coverage(int enabled);
```

Require CRL coverage of every chain level when a CRL list is supplied (process-wide). Applies to every verification that receives a CRL list, including the TLS 1.2 / TLS 1.3 handshake paths. With coverage required, a chain level whose issuer has no applicable CRL in the list fails verification with NOXTLS_RETURN_CRL_VERIFY_FAILED instead of being treated as not revoked. The default is NOXTLS_X509_CRL_REQUIRE_COVERAGE (0, soft-fail).

**Parameters:**

- `enabled` (in): 1 to require coverage, 0 for the soft-fail default.

### `noxtls_x509_get_crl_require_coverage`

```c
int noxtls_x509_get_crl_require_coverage(void);
```

Get the process-wide CRL coverage requirement.

**Returns:** 1 when every chain level must be covered by a CRL, 0 otherwise.

### `noxtls_x509_parse_extensions`

```c
noxtls_return_t noxtls_x509_parse_extensions(x509_certificate_t *cert);
```

Parse certificate extensions (SAN, Key Usage, EKU, Basic Constraints, AKI, SKI, etc.) from cert-&gt;extensions.

**Parameters:**

- `cert` (in, out): X.509 certificate structure.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_san_iter_init`

```c
noxtls_return_t noxtls_x509_san_iter_init(noxtls_x509_san_iter_t *iter, const x509_certificate_t *cert);
```

Start iterating the SAN entries of a parsed certificate (empty when there is no SAN).

**Parameters:**

- `iter` (in, out): Iter.
- `cert` (in): X.509 certificate structure.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_san_iter_next`

```c
noxtls_return_t noxtls_x509_san_iter_next(noxtls_x509_san_iter_t *iter, uint8_t *type, const uint8_t **value, uint32_t *value_len, int *has_entry);
```

Return the next GeneralName: `type` is the context tag number (NOXTLS_X509_SAN_*), `value` / `value_len` the raw contents (not NUL-terminated, may contain any octet). *has_entry is 0 at the end; a malformed entry ends the iteration.

**Parameters:**

- `iter` (in, out): Iter.
- `type` (in, out): Type.
- `value` (out): Value.
- `value_len` (in, out): Value length.
- `has_entry` (in, out): Has entry.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_san_count`

```c
uint32_t noxtls_x509_certificate_san_count(const x509_certificate_t *cert, uint8_t type);
```

Number of SAN entries of `type` (NOXTLS_X509_SAN_ANY counts all).

**Parameters:**

- `cert` (in): X.509 certificate structure.
- `type` (in): Type.

**Returns:** Computed length or value, or 0 on error.

### `noxtls_x509_certificate_get_san`

```c
noxtls_return_t noxtls_x509_certificate_get_san(const x509_certificate_t *cert, uint8_t type, uint32_t san_index, const uint8_t **value, uint32_t *value_len);
```

The `index-th` (0-based) SAN entry of `type`; NOXTLS_RETURN_FAILED when out of range.

**Parameters:**

- `cert` (in): X.509 certificate structure.
- `type` (in): Type.
- `san_index` (in): Subject Alternative Name index.
- `value` (out): Value.
- `value_len` (in, out): Value length.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_matches_hostname`

```c
noxtls_return_t noxtls_x509_certificate_matches_hostname(const x509_certificate_t *cert, const uint8_t *hostname, uint32_t hostname_len);
```

Check whether certificate is valid for hostname (SAN dNSName, or the subject CN when there is no subjectAltName extension and noxtls_x509_set_hostname_cn_fallback() allows it; case-insensitive). hostname_len may be 0 to use noxtls_u8_strlen(hostname).

**Parameters:**

- `cert` (in): X.509 certificate structure.
- `hostname` (in): Hostname.
- `hostname_len` (in): Hostname length.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_init`

```c
noxtls_return_t noxtls_x509_certificate_init(x509_certificate_t *cert);
```

X.509 Certificate Functions

**Parameters:**

- `cert` (in, out): X.509 certificate structure.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_parse_spki`

```c
noxtls_return_t noxtls_x509_certificate_parse_spki(x509_certificate_t *cert, const uint8_t *spki, uint32_t spki_len);
```

Fill the public key view of an initialized certificate object from a bare SubjectPublicKeyInfo DER (RFC 7250 raw public keys). The fields borrow `spki`, which must outlive the object; there is no name, validity or extension.

**Parameters:**

- `cert` (in, out): X.509 certificate structure.
- `spki` (in): SubjectPublicKeyInfo.
- `spki_len` (in): SubjectPublicKeyInfo length.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_free`

```c
noxtls_return_t noxtls_x509_certificate_free(x509_certificate_t *cert);
```

Handle X.509 certificate Release.

**Parameters:**

- `cert` (in, out): X.509 certificate structure.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_parse_der`

```c
noxtls_return_t noxtls_x509_certificate_parse_der(x509_certificate_t *cert, const uint8_t *data, uint32_t len);
```

Handle X.509 certificate parse DER.

**Parameters:**

- `cert` (in, out): X.509 certificate structure.
- `data` (in): Input data buffer.
- `len` (in): Length of the input data in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_parse_der_nocopy`

```c
noxtls_return_t noxtls_x509_certificate_parse_der_nocopy(x509_certificate_t *cert, const uint8_t *data, uint32_t len);
```

Parse a DER certificate without copying it (borrow mode). Same checks as noxtls_x509_certificate_parse_der(), but `data` is referenced instead of copied: it must stay valid and unchanged until noxtls_x509_certificate_free() (flash-resident CAs, TLS handshake buffers). No heap is used.

**Parameters:**

- `cert` (in, out): X.509 certificate structure.
- `data` (in): Input data buffer.
- `len` (in): Length of the input data in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_get_der`

```c
noxtls_return_t noxtls_x509_certificate_get_der(const x509_certificate_t *cert, const uint8_t **der, uint32_t *der_len);
```

Complete certificate DER.

**Parameters:**

- `cert` (in): X.509 certificate structure.
- `der` (out): Input data buffer.
- `der_len` (in, out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_get_tbs`

```c
noxtls_return_t noxtls_x509_certificate_get_tbs(const x509_certificate_t *cert, const uint8_t **tbs, uint32_t *tbs_len);
```

TBSCertificate TLV (the signed bytes).

**Parameters:**

- `cert` (in): X.509 certificate structure.
- `tbs` (out): To-be-signed.
- `tbs_len` (in, out): To-be-signed length.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_get_serial`

```c
noxtls_return_t noxtls_x509_certificate_get_serial(const x509_certificate_t *cert, const uint8_t **serial, uint32_t *serial_len);
```

Serial number INTEGER contents.

**Parameters:**

- `cert` (in): X.509 certificate structure.
- `serial` (out): Serial.
- `serial_len` (in, out): Serial length.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_get_issuer_der`

```c
noxtls_return_t noxtls_x509_certificate_get_issuer_der(const x509_certificate_t *cert, const uint8_t **name, uint32_t *name_len);
```

Issuer Name as DER RDNSequence contents (no outer SEQUENCE header).

**Parameters:**

- `cert` (in): X.509 certificate structure.
- `name` (out): Name.
- `name_len` (in, out): Name length.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_get_subject_der`

```c
noxtls_return_t noxtls_x509_certificate_get_subject_der(const x509_certificate_t *cert, const uint8_t **name, uint32_t *name_len);
```

Subject Name as DER RDNSequence contents (no outer SEQUENCE header).

**Parameters:**

- `cert` (in): X.509 certificate structure.
- `name` (out): Name.
- `name_len` (in, out): Name length.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_get_issuer_dn`

```c
noxtls_return_t noxtls_x509_certificate_get_issuer_dn(const x509_certificate_t *cert, uint8_t *out, uint32_t out_size);
```

Render the issuer / subject Name as text ("CN=..., O=...") into `out` (NUL-terminated, truncated to `out_size`). Formerly the issuer_dn / subject_dn members (256 bytes each).

**Parameters:**

- `cert` (in): X.509 certificate structure.
- `out` (out): Output buffer.
- `out_size` (in): Out size.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_get_subject_dn`

```c
noxtls_return_t noxtls_x509_certificate_get_subject_dn(const x509_certificate_t *cert, uint8_t *out, uint32_t out_size);
```

Handle X.509 certificate get subject Distinguished Name.

**Parameters:**

- `cert` (in): X.509 certificate structure.
- `out` (out): Output buffer.
- `out_size` (in): Out size.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_get_validity`

```c
noxtls_return_t noxtls_x509_certificate_get_validity(const x509_certificate_t *cert, int64_t *not_before, int64_t *not_after);
```

notBefore / notAfter in seconds since the Unix epoch. Returns NOXTLS_RETURN_BAD_DATA when a time is present but malformed, NOXTLS_RETURN_FAILED when the certificate has no validity.

**Parameters:**

- `cert` (in): X.509 certificate structure.
- `not_before` (in, out): Not before.
- `not_after` (in, out): Not after.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_get_validity_raw`

```c
noxtls_return_t noxtls_x509_certificate_get_validity_raw(const x509_certificate_t *cert, const uint8_t **not_before, uint32_t *not_before_len, const uint8_t **not_after, uint32_t *not_after_len);
```

notBefore / notAfter raw ASN.1 time contents (UTCTime / GeneralizedTime, not NUL-terminated), for noxtls_x509_parse_time(). Outputs may be NULL; an absent time yields NULL / 0.

**Parameters:**

- `cert` (in): X.509 certificate structure.
- `not_before` (out): Not before.
- `not_before_len` (in, out): Not before length.
- `not_after` (out): Not after.
- `not_after_len` (in, out): Not after length.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_get_signature_algorithm`

```c
noxtls_return_t noxtls_x509_certificate_get_signature_algorithm(const x509_certificate_t *cert, const uint8_t **oid, uint32_t *oid_len);
```

Outer signatureAlgorithm OID contents.

**Parameters:**

- `cert` (in): X.509 certificate structure.
- `oid` (out): OID.
- `oid_len` (in, out): OID length.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_get_signature`

```c
noxtls_return_t noxtls_x509_certificate_get_signature(const x509_certificate_t *cert, const uint8_t **sig, uint32_t *sig_len);
```

Signature value (BIT STRING contents after the unused-bits octet).

**Parameters:**

- `cert` (in): X.509 certificate structure.
- `sig` (out): Signature.
- `sig_len` (in, out): Signature length.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_get_public_key_info`

```c
noxtls_return_t noxtls_x509_certificate_get_public_key_info(const x509_certificate_t *cert, const uint8_t **alg_oid, uint32_t *alg_oid_len, const uint8_t **key, uint32_t *key_len);
```

SubjectPublicKeyInfo: algorithm OID contents and subjectPublicKey bytes (after the unused-bits octet). Either output pair may be NULL.

**Parameters:**

- `cert` (in): X.509 certificate structure.
- `alg_oid` (out): Algorithm OID.
- `alg_oid_len` (in, out): Algorithm OID length.
- `key` (out): Key.
- `key_len` (in, out): Key length.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_get_authority_key_id`

```c
noxtls_return_t noxtls_x509_certificate_get_authority_key_id(const x509_certificate_t *cert, const uint8_t **kid, uint32_t *kid_len);
```

Authority / Subject Key Identifier octets; NOXTLS_RETURN_FAILED when absent.

**Parameters:**

- `cert` (in): X.509 certificate structure.
- `kid` (out): Kid.
- `kid_len` (in, out): Kid length.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_get_subject_key_id`

```c
noxtls_return_t noxtls_x509_certificate_get_subject_key_id(const x509_certificate_t *cert, const uint8_t **kid, uint32_t *kid_len);
```

Handle X.509 certificate get subject key id.

**Parameters:**

- `cert` (in): X.509 certificate structure.
- `kid` (out): Kid.
- `kid_len` (in, out): Kid length.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_der_get_spki_algorithm`

```c
noxtls_return_t noxtls_x509_der_get_spki_algorithm(const uint8_t *der, uint32_t der_len, const uint8_t **oid, uint32_t *oid_len);
```

Read the SubjectPublicKeyInfo algorithm OID straight from certificate DER with a small ASN.1 walk (no parse, no heap, &lt; 100 bytes of stack). `oid` points into `der`.

**Parameters:**

- `der` (in): Input data buffer.
- `der_len` (in): Length in bytes.
- `oid` (out): OID.
- `oid_len` (in, out): OID length.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_parse_pem`

```c
noxtls_return_t noxtls_x509_certificate_parse_pem(x509_certificate_t *cert, const uint8_t *data, uint32_t len);
```

Handle X.509 certificate parse PEM.

**Parameters:**

- `cert` (in, out): X.509 certificate structure.
- `data` (in): Input data buffer.
- `len` (in): Length of the input data in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_load_file`

```c
noxtls_return_t noxtls_x509_certificate_load_file(x509_certificate_t *cert, const uint8_t *filename);
```

Handle X.509 certificate load file.

**Parameters:**

- `cert` (in, out): X.509 certificate structure.
- `filename` (in): Filename.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_get_channel_binding_hash_algo`

```c
noxtls_return_t noxtls_x509_get_channel_binding_hash_algo(const x509_certificate_t *cert, noxtls_hash_algos_t *hash_algo);
```

RFC 5929 tls-server-end-point: get hash algorithm for hashing the server certificate. MD5/SHA-1 to SHA-256; else cert's signature hash.

**Parameters:**

- `cert` (in): X.509 certificate structure.
- `hash_algo` (in, out): Hash algorithm identifier.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_der_get_channel_binding_hash_algo`

```c
noxtls_return_t noxtls_x509_der_get_channel_binding_hash_algo(const uint8_t *der, uint32_t der_len, noxtls_hash_algos_t *hash_algo);
```

Same as noxtls_x509_get_channel_binding_hash_algo() but read from certificate DER (ASN.1 walk, no parse).

**Parameters:**

- `der` (in): Input data buffer.
- `der_len` (in): Length in bytes.
- `hash_algo` (in, out): Hash algorithm identifier.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_verify_signature`

```c
noxtls_return_t noxtls_x509_certificate_verify_signature(const x509_certificate_t *cert, const x509_certificate_t *issuer);
```

Handle X.509 certificate verify signature.

**Parameters:**

- `cert` (in): X.509 certificate structure.
- `issuer` (in): Issuer X.509 certificate.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_check_validity`

```c
noxtls_return_t noxtls_x509_certificate_check_validity(const x509_certificate_t *cert);
```

Handle X.509 certificate check validity.

**Parameters:**

- `cert` (in): X.509 certificate structure.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_check_validity_at`

```c
noxtls_return_t noxtls_x509_certificate_check_validity_at(const x509_certificate_t *cert, int64_t now);
```

Check certificate validity at an explicit time (seconds since the Unix epoch). The caller supplies the time, so this works with NOXTLS_HAVE_TIME 0 too.

**Parameters:**

- `cert` (in): X.509 certificate structure.
- `now` (in): Now.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_get_public_key`

```c
noxtls_return_t noxtls_x509_certificate_get_public_key(const x509_certificate_t *cert, void **key, uint32_t *key_type);
```

Handle X.509 certificate get public key.

**Parameters:**

- `cert` (in): X.509 certificate structure.
- `key` (out): Key.
- `key_type` (in, out): Key type.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `x509_certificate_get_public_key`

```c
noxtls_return_t x509_certificate_get_public_key(const x509_certificate_t *cert, void **key, uint32_t *key_type);
```

Handle X.509 certificate get public key.

**Parameters:**

- `cert` (in): X.509 certificate structure.
- `key` (out): Key.
- `key_type` (in, out): Key type.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_parse_distinguished_name`

```c
noxtls_return_t noxtls_x509_parse_distinguished_name(const uint8_t *dn_data, uint32_t dn_len, uint8_t *output, uint32_t output_size);
```

Helper Functions

**Parameters:**

- `dn_data` (in): Distinguished Name data.
- `dn_len` (in): Distinguished Name length.
- `output` (out): Output buffer.
- `output_size` (in): Maximum capacity of the output buffer in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_parse_time`

```c
noxtls_return_t noxtls_x509_parse_time(const uint8_t *time_data, uint32_t time_len, uint8_t *output, uint32_t output_size);
```

Format an ASN.1 UTCTime/GeneralizedTime as "YYYY-MM-DD HH:MM:SS" (unrecognised forms are copied raw). The output is NUL-terminated whenever output_size &gt; 0. Returns NOXTLS_RETURN_INVALID_PARAM when output_size is smaller than 20 bytes for a recognised time form, NOXTLS_RETURN_BAD_DATA for an unrepresentable year; output is then the empty string.

**Parameters:**

- `time_data` (in): Time data.
- `time_len` (in): Time length.
- `output` (out): Output buffer.
- `output_size` (in): Maximum capacity of the output buffer in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_chain_init`

```c
noxtls_return_t noxtls_x509_certificate_chain_init(x509_certificate_chain_t *chain);
```

Initialize an empty chain. Allocates nothing: slots are allocated by the first add.

**Parameters:**

- `chain` (in, out): X.509 certificate chain.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_chain_reserve`

```c
noxtls_return_t noxtls_x509_certificate_chain_reserve(x509_certificate_chain_t *chain, uint32_t capacity);
```

Grow the slot array to at least `capacity` slots (exact size; use before adding a known count).

**Parameters:**

- `chain` (in, out): X.509 certificate chain.
- `capacity` (in): Maximum capacity of the output buffer in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_chain_free`

```c
noxtls_return_t noxtls_x509_certificate_chain_free(x509_certificate_chain_t *chain);
```

Handle X.509 certificate chain Release.

**Parameters:**

- `chain` (in, out): X.509 certificate chain.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_chain_add`

```c
noxtls_return_t noxtls_x509_certificate_chain_add(x509_certificate_chain_t *chain, const x509_certificate_t *cert);
```

Append a deep copy of `cert` (re-parsed from its DER into one owned DER copy). The slot array grows linearly by NOXTLS_X509_CHAIN_INITIAL_CAPACITY slots; a capacity-0 (just initialized) chain is valid.

**Parameters:**

- `chain` (in, out): X.509 certificate chain.
- `cert` (in): X.509 certificate structure.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_chain_add_der`

```c
noxtls_return_t noxtls_x509_certificate_chain_add_der(x509_certificate_chain_t *chain, const uint8_t *der, uint32_t der_len);
```

Parse DER straight into a new chain slot (one owned DER copy, no temporary certificate).

**Parameters:**

- `chain` (in, out): X.509 certificate chain.
- `der` (in): Input data buffer.
- `der_len` (in): Length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_chain_add_der_nocopy`

```c
noxtls_return_t noxtls_x509_certificate_chain_add_der_nocopy(x509_certificate_chain_t *chain, const uint8_t *der, uint32_t der_len);
```

Parse DER into a new chain slot in borrow mode (no copy): `der` must outlive the chain (TLS Certificate message during verification, flash-resident CAs).

**Parameters:**

- `chain` (in, out): X.509 certificate chain.
- `der` (in): Input data buffer.
- `der_len` (in): Length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_chain_add_presented_der_nocopy`

```c
noxtls_return_t noxtls_x509_certificate_chain_add_presented_der_nocopy(x509_certificate_chain_t *chain, const uint8_t *der, uint32_t der_len);
```

Append a peer-presented intermediate (leaf excluded) in borrow mode. Reject certificates beyond NOXTLS_X509_MAX_PRESENTED_CERTS before parsing. Heap builds reserve that many slots on the first append. Static builds keep their fixed chain capacity.

**Parameters:**

- `chain` (in, out): X.509 certificate chain.
- `der` (in): Input data buffer.
- `der_len` (in): Length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_chain_verify`

```c
noxtls_return_t noxtls_x509_certificate_chain_verify(const x509_certificate_chain_t *chain);
```

Check the internal consistency of an ordered chain [leaf, intermediate..., root]: name chaining, signatures, validity, BasicConstraints, KeyUsage and NameConstraints.

**Parameters:**

- `chain` (in): X.509 certificate chain.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

**Warning:** This does NOT establish trust. The last certificate is taken as the root without consulting the trust store, so a chain an attacker builds and signs with their own self-signed root passes. To decide whether a peer is trusted use noxtls_x509_verify_server_cert_trust_ex(), noxtls_x509_verify_client_cert_trust_ex() or noxtls_x509_verify_cert_with_policy() (the TLS stack uses these).

### `noxtls_x509_crl_init`

```c
noxtls_return_t noxtls_x509_crl_init(noxtls_x509_crl_t *crl);
```

Handle X.509 CRL Initialize.

**Parameters:**

- `crl` (in, out): X.509 Certificate Revocation List.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_crl_free`

```c
void noxtls_x509_crl_free(noxtls_x509_crl_t *crl);
```

Free this CRL and any linked CRLs in `next`.

**Parameters:**

- `crl` (in, out): X.509 Certificate Revocation List.

### `noxtls_x509_crl_parse_der`

```c
noxtls_return_t noxtls_x509_crl_parse_der(noxtls_x509_crl_t *crl, const uint8_t *data, uint32_t len);
```

Parse a DER CRL (one heap copy of the DER, at most X509_MAX_CRL_SIZE bytes; no other allocation).

**Parameters:**

- `crl` (in, out): X.509 Certificate Revocation List.
- `data` (in): Input data buffer.
- `len` (in): Length of the input data in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_crl_parse_der_nocopy`

```c
noxtls_return_t noxtls_x509_crl_parse_der_nocopy(noxtls_x509_crl_t *crl, const uint8_t *data, uint32_t len);
```

Parse a DER CRL without copying it: `data` must outlive the CRL (no heap).

**Parameters:**

- `crl` (in, out): X.509 Certificate Revocation List.
- `data` (in): Input data buffer.
- `len` (in): Length of the input data in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_crl_parse_pem`

```c
noxtls_return_t noxtls_x509_crl_parse_pem(noxtls_x509_crl_t *crl, const uint8_t *data, uint32_t len);
```

Handle X.509 CRL parse PEM.

**Parameters:**

- `crl` (in, out): X.509 Certificate Revocation List.
- `data` (in): Input data buffer.
- `len` (in): Length of the input data in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_crl_load_file`

```c
noxtls_return_t noxtls_x509_crl_load_file(noxtls_x509_crl_t *crl, const uint8_t *filename);
```

Handle X.509 CRL load file.

**Parameters:**

- `crl` (in, out): X.509 Certificate Revocation List.
- `filename` (in): Filename.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_crl_get_revoked_serial`

```c
noxtls_return_t noxtls_x509_crl_get_revoked_serial(const noxtls_x509_crl_t *crl, uint32_t entry_index, const uint8_t **serial, uint32_t *serial_len);
```

The `index-th` revoked serial number (INTEGER contents, in CRL order).

**Parameters:**

- `crl` (in): X.509 Certificate Revocation List.
- `entry_index` (in): Entry index.
- `serial` (out): Serial.
- `serial_len` (in, out): Serial length.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_crl_serial_is_revoked`

```c
int noxtls_x509_crl_serial_is_revoked(const noxtls_x509_crl_t *crl, const x509_certificate_t *cert);
```

Returns 1 if `cert` serial appears on `crl` (requires parsed CRL).

**Parameters:**

- `crl` (in): X.509 Certificate Revocation List.
- `cert` (in): X.509 certificate structure.

**Returns:** Non-zero / status value on success, or 0 / negative on failure.

### `noxtls_x509_crl_verify_signature`

```c
noxtls_return_t noxtls_x509_crl_verify_signature(const noxtls_x509_crl_t *crl, const x509_certificate_t *issuer, noxtls_x509_verify_flags_t *flags_out);
```

Verify a CRL signature against the issuer certificate.

**Parameters:**

- `crl` (in): Parsed CRL.
- `issuer` (in): Parsed issuer certificate (Key Usage, if present, must allow cRLSign).
- `flags_out` (in, out): Optional verification flags; ORed with NOXTLS_X509_VERIFY_FLAG_CRL_BAD_SIGNATURE on signature failure.

**Returns:** NOXTLS_RETURN_SUCCESS on valid signature, NOXTLS_RETURN_CRL_VERIFY_FAILED or an algorithm/parameter error otherwise.

### `noxtls_x509_trust_store_clear`

```c
void noxtls_x509_trust_store_clear(void);
```

Clear global trust store used by noxtls_x509_verify_server_cert_trust and free its snapshot (see noxtls_x509_trust_store_set()).

### `noxtls_x509_trust_store_has_anchors`

```c
int noxtls_x509_trust_store_has_anchors(void);
```

Return 1 when the global trust store has at least one configured trust anchor, 0 otherwise.

**Returns:** Non-zero / status value on success, or 0 / negative on failure.

### `noxtls_x509_trust_store_set`

```c
noxtls_return_t noxtls_x509_trust_store_set(const x509_certificate_chain_t *trust_anchors);
```

Replace global trust store with a deep copy of provided trust anchors. Pass NULL or empty chain to clear. The caller keeps ownership of `trust_anchors` and may free it right after the call. The copy has exactly trust_anchors-&gt;count slots (one allocation of count * sizeof(x509_certificate_t)) plus one owned DER copy per anchor. To avoid the copy see noxtls_x509_trust_store_set_borrowed(), noxtls_x509_trust_store_set_move() and noxtls_x509_trust_store_set_der_nocopy().

**Parameters:**

- `trust_anchors` (in): Trust anchors.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

**Note:** Snapshot lifetime: the store owns exactly one copy of the anchors. Each call (and noxtls_x509_trust_store_clear()) frees the previous copy before installing the new one, so repeated calls do not grow the heap. Verification functions that use the global store read it only for the duration of the call (TLS contexts do not cache it); the library has no internal locking, so do not call set/clear while another thread is inside noxtls_x509_verify_server_cert_trust*() / noxtls_x509_verify_client_cert_trust*() or a TLS handshake that verifies against the global store. Per-call anchors can instead be passed through noxtls_x509_verify_cert_with_policy(), whose lifetime the caller controls. On allocation failure the store is left empty (fail closed).

### `noxtls_x509_trust_store_set_borrowed`

```c
noxtls_return_t noxtls_x509_trust_store_set_borrowed(const x509_certificate_chain_t *trust_anchors);
```

Use `trust_anchors` as the global trust store without copying it (0 bytes of heap). The chain must stay valid and unchanged until the store is cleared or replaced. NULL or empty clears.

**Parameters:**

- `trust_anchors` (in): Trust anchors.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_trust_store_set_move`

```c
noxtls_return_t noxtls_x509_trust_store_set_move(x509_certificate_chain_t *trust_anchors);
```

Move `trust_anchors` into the global trust store (no copy, no allocation). On return the caller's chain is empty; the store frees the certificates on clear/replace.

**Parameters:**

- `trust_anchors` (in, out): Trust anchors.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_trust_store_set_der_nocopy`

```c
noxtls_return_t noxtls_x509_trust_store_set_der_nocopy(const uint8_t *const *ders, const uint32_t *lens, uint32_t count);
```

Lightweight trust anchors over const DER (e.g. flash): parses `count` certificates in borrow mode into one allocation of count * sizeof(x509_certificate_t); the DER is not copied and must outlive the store.

**Parameters:**

- `ders` (in, out): Ders.
- `lens` (in): Lens.
- `count` (in): Count.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_cnsa2_tls_auth_certificate_is_compliant`

```c
noxtls_return_t noxtls_x509_cnsa2_tls_auth_certificate_is_compliant(const x509_certificate_t *cert, uint32_t required_eku);
```

Check the CNSA 2.0 TLS authentication leaf profile for a local identity certificate. The profile needs a purpose: required_eku is X509_EKU_SERVER_AUTH or X509_EKU_CLIENT_AUTH, and 0 (unset elsewhere) is NOXTLS_RETURN_INVALID_PARAM.

**Parameters:**

- `cert` (in): X.509 certificate structure.
- `required_eku` (in): Required Extended Key Usage.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_cnsa2_tls_auth_chain_is_compliant`

```c
noxtls_return_t noxtls_x509_cnsa2_tls_auth_chain_is_compliant(const x509_certificate_t *leaf, const x509_certificate_chain_t *presented_chain, uint32_t required_eku);
```

Validate a configured local TLS authentication chain (intermediates ordered leaf issuer first). required_eku as for noxtls_x509_cnsa2_tls_auth_certificate_is_compliant().

**Parameters:**

- `leaf` (in): Leaf X.509 certificate.
- `presented_chain` (in): Presented chain.
- `required_eku` (in): Required Extended Key Usage.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_verify_server_cert_trust`

```c
noxtls_return_t noxtls_x509_verify_server_cert_trust(const x509_certificate_t *leaf, const x509_certificate_chain_t *presented_chain);
```

Verify a server certificate against the configured trust store. presented_chain contains intermediate issuers sent by peer (leaf not included); may be NULL.

**Parameters:**

- `leaf` (in): Leaf X.509 certificate.
- `presented_chain` (in): Presented chain.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_verify_server_cert_trust_ex`

```c
noxtls_return_t noxtls_x509_verify_server_cert_trust_ex(const x509_certificate_t *leaf, const x509_certificate_chain_t *presented_chain, const noxtls_x509_crl_t *crl, noxtls_x509_verify_flags_t *flags_out);
```

Verify a server certificate against the configured trust store with optional CRL list. When `crl` is NULL, behavior matches noxtls_x509_verify_server_cert_trust(). When `crl` is non-NULL, each CRL may be chained via `crl->next`; issuer DN must match a chain issuer for revocation and CRL signature/time checks to apply.

**Parameters:**

- `leaf` (in): Leaf X.509 certificate.
- `presented_chain` (in): Presented chain.
- `crl` (in): X.509 Certificate Revocation List.
- `flags_out` (out): optional; if non-NULL, cleared then ORed with NOXTLS_X509_VERIFY_FLAG_* bits.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_verify_client_cert_trust`

```c
noxtls_return_t noxtls_x509_verify_client_cert_trust(const x509_certificate_t *leaf, const x509_certificate_chain_t *presented_chain);
```

Verify a client certificate (mTLS) against the configured trust store.

**Parameters:**

- `leaf` (in): Leaf X.509 certificate.
- `presented_chain` (in): Presented chain.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_verify_client_cert_trust_ex`

```c
noxtls_return_t noxtls_x509_verify_client_cert_trust_ex(const x509_certificate_t *leaf, const x509_certificate_chain_t *presented_chain, const noxtls_x509_crl_t *crl, noxtls_x509_verify_flags_t *flags_out);
```

Client certificate trust verification with optional CRL list (see noxtls_x509_verify_server_cert_trust_ex).

**Parameters:**

- `leaf` (in): Leaf X.509 certificate.
- `presented_chain` (in): Presented chain.
- `crl` (in): X.509 Certificate Revocation List.
- `flags_out` (out): Flags out.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_verify_cert_with_policy`

```c
noxtls_return_t noxtls_x509_verify_cert_with_policy(const x509_certificate_t *leaf, const x509_certificate_chain_t *presented_chain, const noxtls_x509_verify_policy_t *policy, noxtls_x509_verify_flags_t *flags_out);
```

Verify a leaf (plus optional peer-presented intermediates, leaf excluded) against the trust anchors and leaf constraints in `policy`. Fails closed with NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED when the policy has no anchors.

**Parameters:**

- `leaf` (in): Leaf X.509 certificate.
- `presented_chain` (in): Presented chain.
- `policy` (in): X.509 certificate verification policy.
- `flags_out` (out): optional; cleared then ORed with NOXTLS_X509_VERIFY_FLAG_* bits.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_path_free`

```c
void noxtls_x509_path_free(noxtls_x509_path_t *path);
```

Release the anchors held by `path` and clear it. NULL is ignored.

**Parameters:**

- `path` (in, out): Path.

### `noxtls_x509_verify_cert_path`

```c
noxtls_return_t noxtls_x509_verify_cert_path(const x509_certificate_t *leaf, const x509_certificate_chain_t *presented_chain, const noxtls_x509_verify_params_t *params, noxtls_x509_verify_flags_t *flags_out);
```

Path validation as noxtls_x509_verify_cert_with_policy() / *_trust_ex(), with on-demand trust anchors and the validated path returned to the caller.

**Parameters:**

- `leaf` (in): Parsed leaf certificate.
- `presented_chain` (in): Peer-presented intermediates (leaf excluded), or NULL.
- `params` (in): Inputs; params-&gt;path must be released with noxtls_x509_path_free().
- `flags_out` (out): Optional NOXTLS_X509_VERIFY_FLAG_* bits.

**Returns:** NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, NOXTLS_RETURN_INVALID_PARAM or a CERT_* / CRL verification failure. A leaf that may not be used for the purpose (basic constraints, extended key usage or key usage) is NOXTLS_RETURN_CERT_VERIFY_PURPOSE, here and in the other chain verification functions. A required_eku of 0 (params-&gt;required_eku, or the policy's) is unset: no EKU check, and the leaf may carry any Extended Key Usage or none.

### `noxtls_x509_check_untrusted_chain`

```c
noxtls_return_t noxtls_x509_check_untrusted_chain(const x509_certificate_t *leaf, const x509_certificate_chain_t *presented_chain, const noxtls_x509_verify_params_t *params);
```

The checks that still apply when an application accepts a chain that did not validate (no trusted path), since path validation may have stopped before making them.

**Parameters:**

- `leaf` (in): Parsed leaf certificate.
- `presented_chain` (in): Peer-presented intermediates (leaf excluded), or NULL.
- `params` (in): Inputs as for noxtls_x509_verify_cert_path(); ca_lookup and path are not used. A required_eku of 0 is unset: no EKU check.

**Returns:** NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_CERT_REVOKED when any of the certificates is listed by a configured CRL (params-&gt;crl or the policy's) of its issuer name; NOXTLS_RETURN_CERT_VERIFY_PURPOSE when the leaf may not be used for the purpose (basic constraints, extended key usage or key usage); NOXTLS_RETURN_NULL. When CRL coverage is required (the policy, or noxtls_x509_set_crl_require_coverage()), NOXTLS_RETURN_CRL_VERIFY_FAILED unless the leaf and each presented certificate other than a self-signed root is covered by an applicable CRL, checked with an issuer that is presented or among the trust anchors.

### `noxtls_x509_verify_cert_path_issuer`

```c
noxtls_return_t noxtls_x509_verify_cert_path_issuer(const x509_certificate_t *leaf, const x509_certificate_chain_t *presented_chain, const noxtls_x509_verify_params_t *params, uint8_t **issuer_der, uint32_t *issuer_len);
```

Validate the path as noxtls_x509_verify_cert_path() and return a copy of the certificate that issued `leaf` on it (the trust anchor itself for a directly issued leaf). The copy is taken before the global trust store is unlocked, so a concurrent store update cannot invalidate it.

**Parameters:**

- `leaf` (in): Parsed leaf certificate.
- `presented_chain` (in): Peer-presented intermediates (leaf excluded), or NULL.
- `params` (in): Inputs as for noxtls_x509_verify_cert_path().
- `issuer_der` (out): Receives an allocated DER copy; release it with noxtls_free().
- `issuer_len` (out): Receives its length.

**Returns:** NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, NOXTLS_RETURN_NOT_ENOUGH_MEMORY, or the path validation failure. NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED when the path has no issuer.

### `noxtls_x509_verify_cnsa2_tls_peer_cert_with_policy`

```c
noxtls_return_t noxtls_x509_verify_cnsa2_tls_peer_cert_with_policy(const x509_certificate_t *leaf, const x509_certificate_chain_t *presented_chain, const noxtls_x509_verify_policy_t *policy, noxtls_x509_verify_flags_t *flags_out);
```

Verify a CNSA 2.0 TLS authentication peer certificate with the caller's explicit PKIX policy. This is a TLS-specific profile gate layered on the normal RFC 5280 path builder. The required EKU must be exactly X509_EKU_SERVER_AUTH or X509_EKU_CLIENT_AUTH. It requires explicit time, non-empty caller-supplied trust anchors and a CRL list with current, applicable coverage for every non-anchor path certificate. The selected path and applicable CRL signatures must use ML-DSA-87 and conform to the CNSA 2.0 / RFC 9881 algorithm identifier rules. Generic PKIX verification remains unchanged and may process other supported subject public key algorithms. The existing path builder selects a signature-valid issuer path before these strict checks; if that selected path fails the profile or CRL gate, this API fails closed without exploring alternate cross-signed paths.

**Parameters:**

- `leaf` (in): Leaf X.509 certificate.
- `presented_chain` (in): Presented chain.
- `policy` (in): X.509 certificate verification policy.
- `flags_out` (out): Flags out.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_private_key_init`

```c
noxtls_return_t noxtls_x509_private_key_init(x509_private_key_t *key);
```

Private Key Functions

**Parameters:**

- `key` (in, out): Key.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_private_key_free`

```c
noxtls_return_t noxtls_x509_private_key_free(x509_private_key_t *key);
```

Handle X.509 private key Release.

**Parameters:**

- `key` (in, out): Key.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_private_key_parse_der_with_password`

```c
noxtls_return_t noxtls_x509_private_key_parse_der_with_password(x509_private_key_t *key, const uint8_t *data, uint32_t len, const uint8_t *password, uint32_t password_len);
```

Handle X.509 private key parse DER with password.

**Parameters:**

- `key` (in, out): Key.
- `data` (in): Input data buffer.
- `len` (in): Length of the input data in bytes.
- `password` (in): Password.
- `password_len` (in): Password length.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_private_key_parse_der`

```c
noxtls_return_t noxtls_x509_private_key_parse_der(x509_private_key_t *key, const uint8_t *data, uint32_t len);
```

Handle X.509 private key parse DER.

**Parameters:**

- `key` (in, out): Key.
- `data` (in): Input data buffer.
- `len` (in): Length of the input data in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_private_key_parse_pem`

```c
noxtls_return_t noxtls_x509_private_key_parse_pem(x509_private_key_t *key, const uint8_t *data, uint32_t len);
```

Handle X.509 private key parse PEM.

**Parameters:**

- `key` (in, out): Key.
- `data` (in): Input data buffer.
- `len` (in): Length of the input data in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_private_key_parse_pem_with_password`

```c
noxtls_return_t noxtls_x509_private_key_parse_pem_with_password(x509_private_key_t *key, const uint8_t *data, uint32_t len, const uint8_t *password, uint32_t password_len);
```

Handle X.509 private key parse PEM with password.

**Parameters:**

- `key` (in, out): Key.
- `data` (in): Input data buffer.
- `len` (in): Length of the input data in bytes.
- `password` (in): Password.
- `password_len` (in): Password length.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_private_key_load_file`

```c
noxtls_return_t noxtls_x509_private_key_load_file(x509_private_key_t *key, const uint8_t *filename);
```

Handle X.509 private key load file.

**Parameters:**

- `key` (in, out): Key.
- `filename` (in): Filename.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_private_key_to_rsa_key`

```c
noxtls_return_t noxtls_x509_private_key_to_rsa_key(const x509_private_key_t *key, void *rsa_key);
```

Handle X.509 private key to RSA key.

**Parameters:**

- `key` (in): Key.
- `rsa_key` (in, out): RSA key.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_private_key_to_ecc_key`

```c
noxtls_return_t noxtls_x509_private_key_to_ecc_key(const x509_private_key_t *key, ecc_key_t *ecc_key);
```

Handle X.509 private key to ECC key.

**Parameters:**

- `key` (in): Key.
- `ecc_key` (in, out): ECC key.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_private_key_sign_data`

```c
noxtls_return_t noxtls_x509_private_key_sign_data(const uint8_t *key, uint32_t key_len, const uint8_t *data, uint32_t data_len, noxtls_hash_algos_t hash_algo, uint8_t *out_der, uint32_t out_max, uint32_t *out_len);
```

High-level sign data with X.509 private key. Key may be DER or PEM. Supports ECC (ECDSA DER) and Ed25519/Ed448 (raw 64- or 114-byte signature). For Ed keys, hash_algo is ignored; the noxtls_message is signed with PureEdDSA (RFC 8032 / RFC 8410 certificates). Output is ECDSA signature in DER form (SEQUENCE of two INTEGERs r, s) for ECC, or raw R||S for Ed.

**Parameters:**

- `key` (in): Private key bytes (DER or PEM)
- `key_len` (in): Length of key buffer
- `data` (in): Data to sign (e.g. hash or noxtls_message)
- `data_len` (in): Length of data
- `hash_algo` (in): Hash used for ECDSA (e.g. NOXTLS_HASH_SHA_256)
- `out_der` (out): Output buffer for DER signature
- `out_max` (in): Size of out_der
- `out_len` (out): On success, set to signature length in bytes

**Returns:** NOXTLS_RETURN_SUCCESS on success

### `noxtls_x509_private_key_get_eddsa_seed`

```c
const uint8_t *noxtls_x509_private_key_get_eddsa_seed(const x509_private_key_t *key, uint32_t *out_len);
```

When key_type is Ed25519 or Ed448, returns the raw PKCS#8 seed (32 or 57 bytes); otherwise NULL and *out_len is set to 0.

**Parameters:**

- `key` (in): Key.
- `out_len` (out): Receives the number of bytes written.

**Returns:** Pointer to the result on success, or NULL on failure.

### `noxtls_x509_private_key_get_pqc_secret`

```c
const uint8_t *noxtls_x509_private_key_get_pqc_secret(const x509_private_key_t *key, uint32_t *out_len, uint32_t *out_param);
```

When key_type is ML-DSA or SLH-DSA, returns the raw PKCS#8 OCTET-STRING secret key bytes (full expanded form per FIPS 204 / FIPS 205) and writes the parameter set value into `out_param`. Returns NULL and sets both output lengths to 0 for non-PQC keys.

**Parameters:**

- `key` (in): Key.
- `out_len` (out): Receives the number of bytes written.
- `out_param` (out): Out param.

**Returns:** Pointer to the result on success, or NULL on failure.

### `x509_private_key_to_ecc_key`

```c
noxtls_return_t x509_private_key_to_ecc_key(const x509_private_key_t *key, void *ecc_key);
```

Handle X.509 private key to ECC key.

**Parameters:**

- `key` (in): Key.
- `ecc_key` (in, out): ECC key.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_debug_print_oid`

```c
void noxtls_x509_debug_print_oid(const uint8_t *label, const uint8_t *oid_bytes, uint32_t oid_bytes_len);
```

Handle X.509 debug print OID.

**Parameters:**

- `label` (in): Label.
- `oid_bytes` (in): OID bytes.
- `oid_bytes_len` (in): OID bytes length.

### `noxtls_x509_debug_print_hex`

```c
void noxtls_x509_debug_print_hex(const uint8_t *label, const uint8_t *data, uint32_t len, uint8_t verbose);
```

Handle X.509 debug print hex.

**Parameters:**

- `label` (in): Label.
- `data` (in): Input data buffer.
- `len` (in): Length of the input data in bytes.
- `verbose` (in): Verbose.

### `noxtls_x509_certificate_debug_print`

```c
noxtls_return_t noxtls_x509_certificate_debug_print(x509_certificate_t *cert, uint8_t verbose);
```

Debug Functions

**Parameters:**

- `cert` (in, out): X.509 certificate structure.
- `verbose` (in): Verbose.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_private_key_debug_print`

```c
noxtls_return_t noxtls_x509_private_key_debug_print(x509_private_key_t *key, uint8_t verbose);
```

Handle X.509 private key debug print.

**Parameters:**

- `key` (in, out): Key.
- `verbose` (in): Verbose.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_write_der`

```c
noxtls_return_t noxtls_x509_certificate_write_der(const x509_certificate_t *cert, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

Certificate writing and generation (optional; enabled when NOXTLS_HAVE_CERT_WRITE is nonzero). The generators encode straight into the caller's buffer (no heap workspace); out_max must cover the result plus 32 bytes of encoding slack.

**Parameters:**

- `cert` (in): X.509 certificate structure.
- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_write_pem`

```c
noxtls_return_t noxtls_x509_certificate_write_pem(const x509_certificate_t *cert, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

Handle X.509 certificate write PEM.

**Parameters:**

- `cert` (in): X.509 certificate structure.
- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_dn_from_cn`

```c
noxtls_return_t noxtls_x509_dn_from_cn(const uint8_t *cn, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

Handle X.509 Distinguished Name from cn.

**Parameters:**

- `cn` (in): Cn.
- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_generate_self_signed`

```c
noxtls_return_t noxtls_x509_certificate_generate_self_signed( const uint8_t *serial, uint32_t serial_len, const uint8_t *issuer_der, uint32_t issuer_len, const uint8_t *subject_der, uint32_t subject_len, const uint8_t *not_before_utc, const uint8_t *not_after_utc, const uint8_t *subject_pk_oid, uint32_t subject_pk_oid_len, const uint8_t *subject_pk, uint32_t subject_pk_len, const uint8_t *sig_oid, uint32_t sig_oid_len, const uint8_t *sign_key, uint32_t sign_key_len, noxtls_hash_algos_t hash_algo, uint8_t *out_der, uint32_t out_max, uint32_t *out_len);
```

Handle X.509 certificate generate self signed.

**Parameters:**

- `serial` (in): Serial.
- `serial_len` (in): Serial length.
- `issuer_der` (in): Issuer DER.
- `issuer_len` (in): Issuer length.
- `subject_der` (in): Subject DER.
- `subject_len` (in): Subject length.
- `not_before_utc` (in): Not before utc.
- `not_after_utc` (in): Not after utc.
- `subject_pk_oid` (in): Subject pk OID.
- `subject_pk_oid_len` (in): Subject pk OID length.
- `subject_pk` (in): Subject pk.
- `subject_pk_len` (in): Subject pk length.
- `sig_oid` (in): Signature OID.
- `sig_oid_len` (in): Signature OID length.
- `sign_key` (in): Sign key.
- `sign_key_len` (in): Sign key length.
- `hash_algo` (in): Hash algorithm identifier.
- `out_der` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_generate_self_signed_ex`

```c
noxtls_return_t noxtls_x509_certificate_generate_self_signed_ex( const uint8_t *serial, uint32_t serial_len, const uint8_t *issuer_der, uint32_t issuer_len, const uint8_t *subject_der, uint32_t subject_len, const uint8_t *not_before_utc, const uint8_t *not_after_utc, const uint8_t *subject_pk_oid, uint32_t subject_pk_oid_len, const uint8_t *subject_pk_params, uint32_t subject_pk_params_len, const uint8_t *subject_pk, uint32_t subject_pk_len, const uint8_t *sig_oid, uint32_t sig_oid_len, const uint8_t *sign_key, uint32_t sign_key_len, noxtls_hash_algos_t hash_algo, uint8_t *out_der, uint32_t out_max, uint32_t *out_len);
```

Extended self-signed certificate generator that accepts optional AlgorithmIdentifier parameters for the subjectPublicKeyInfo. For EC keys (id-ecPublicKey), pass the DER-encoded namedCurve OID (e.g. `06 08 2A 86 48 CE 3D 03 01 07` for prime256v1) as `subject_pk_params`. For algorithms whose AlgorithmIdentifier has no parameters (Ed25519, Ed448, ML-DSA, SLH-DSA) or where NULL is the required parameter (RSA / PKCS#1), pass `NULL, 0` and the implementation will emit the correct value.

**Parameters:**

- `serial` (in): Serial.
- `serial_len` (in): Serial length.
- `issuer_der` (in): Issuer DER.
- `issuer_len` (in): Issuer length.
- `subject_der` (in): Subject DER.
- `subject_len` (in): Subject length.
- `not_before_utc` (in): Not before utc.
- `not_after_utc` (in): Not after utc.
- `subject_pk_oid` (in): Subject pk OID.
- `subject_pk_oid_len` (in): Subject pk OID length.
- `subject_pk_params` (in): Subject pk params.
- `subject_pk_params_len` (in): Subject pk params length.
- `subject_pk` (in): Subject pk.
- `subject_pk_len` (in): Subject pk length.
- `sig_oid` (in): Signature OID.
- `sig_oid_len` (in): Signature OID length.
- `sign_key` (in): Sign key.
- `sign_key_len` (in): Sign key length.
- `hash_algo` (in): Hash algorithm identifier.
- `out_der` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_generate_self_signed_with_extensions`

```c
noxtls_return_t noxtls_x509_certificate_generate_self_signed_with_extensions( const uint8_t *serial, uint32_t serial_len, const uint8_t *issuer_der, uint32_t issuer_len, const uint8_t *subject_der, uint32_t subject_len, const uint8_t *not_before_utc, const uint8_t *not_after_utc, const uint8_t *subject_pk_oid, uint32_t subject_pk_oid_len, const uint8_t *subject_pk, uint32_t subject_pk_len, const uint8_t *sig_oid, uint32_t sig_oid_len, const uint8_t *sign_key, uint32_t sign_key_len, noxtls_hash_algos_t hash_algo, const uint8_t * const *san_dns, uint32_t san_dns_count, uint16_t key_usage_bits, uint8_t *out_der, uint32_t out_max, uint32_t *out_len);
```

Generate self-signed certificate with optional extensions (SAN dNSName, Key Usage). san_dns may be NULL if san_dns_count is 0. key_usage_bits uses X509_KEY_USAGE_*; 0 = omit extension.

**Parameters:**

- `serial` (in): Serial.
- `serial_len` (in): Serial length.
- `issuer_der` (in): Issuer DER.
- `issuer_len` (in): Issuer length.
- `subject_der` (in): Subject DER.
- `subject_len` (in): Subject length.
- `not_before_utc` (in): Not before utc.
- `not_after_utc` (in): Not after utc.
- `subject_pk_oid` (in): Subject pk OID.
- `subject_pk_oid_len` (in): Subject pk OID length.
- `subject_pk` (in): Subject pk.
- `subject_pk_len` (in): Subject pk length.
- `sig_oid` (in): Signature OID.
- `sig_oid_len` (in): Signature OID length.
- `sign_key` (in): Sign key.
- `sign_key_len` (in): Sign key length.
- `hash_algo` (in): Hash algorithm identifier.
- `san_dns` (in, out): Subject Alternative Name dns.
- `san_dns_count` (in): Subject Alternative Name dns count.
- `key_usage_bits` (in): Key usage bits.
- `out_der` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_certificate_generate_self_signed_with_extensions_ex`

```c
noxtls_return_t noxtls_x509_certificate_generate_self_signed_with_extensions_ex( const uint8_t *serial, uint32_t serial_len, const uint8_t *issuer_der, uint32_t issuer_len, const uint8_t *subject_der, uint32_t subject_len, const uint8_t *not_before_utc, const uint8_t *not_after_utc, const uint8_t *subject_pk_oid, uint32_t subject_pk_oid_len, const uint8_t *subject_pk, uint32_t subject_pk_len, const uint8_t *sig_oid, uint32_t sig_oid_len, const uint8_t *sign_key, uint32_t sign_key_len, noxtls_hash_algos_t hash_algo, const uint8_t * const *san_dns, uint32_t san_dns_count, uint16_t key_usage_bits, int basic_constraints_ca, int basic_constraints_path_len, uint32_t ext_key_usage_bits, const noxtls_x509_custom_ext_t *custom_exts, uint32_t custom_ext_count, uint8_t *out_der, uint32_t out_max, uint32_t *out_len);
```

Generate self-signed certificate with full extensions (SAN, Key Usage, Basic Constraints, EKU, custom). basic_constraints_ca: 0 = not CA, 1 = CA, negative = omit. basic_constraints_path_len: pathLenConstraint or X509_BC_PATH_LEN_ABSENT to omit. ext_key_usage_bits: X509_EKU_* mask; 0 = omit. custom_exts may be NULL if custom_ext_count is 0.

**Parameters:**

- `serial` (in): Serial.
- `serial_len` (in): Serial length.
- `issuer_der` (in): Issuer DER.
- `issuer_len` (in): Issuer length.
- `subject_der` (in): Subject DER.
- `subject_len` (in): Subject length.
- `not_before_utc` (in): Not before utc.
- `not_after_utc` (in): Not after utc.
- `subject_pk_oid` (in): Subject pk OID.
- `subject_pk_oid_len` (in): Subject pk OID length.
- `subject_pk` (in): Subject pk.
- `subject_pk_len` (in): Subject pk length.
- `sig_oid` (in): Signature OID.
- `sig_oid_len` (in): Signature OID length.
- `sign_key` (in): Sign key.
- `sign_key_len` (in): Sign key length.
- `hash_algo` (in): Hash algorithm identifier.
- `san_dns` (in, out): Subject Alternative Name dns.
- `san_dns_count` (in): Subject Alternative Name dns count.
- `key_usage_bits` (in): Key usage bits.
- `basic_constraints_ca` (in): Basic constraints ca.
- `basic_constraints_path_len` (in): Basic constraints path length.
- `ext_key_usage_bits` (in): Extension key usage bits.
- `custom_exts` (in): Custom extensions.
- `custom_ext_count` (in): Custom extension count.
- `out_der` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_csr_create_der`

```c
noxtls_return_t noxtls_x509_csr_create_der( const uint8_t *subject_der, uint32_t subject_len, const uint8_t *subject_pk_oid, uint32_t subject_pk_oid_len, const uint8_t *subject_pk, uint32_t subject_pk_len, const uint8_t *sig_oid, uint32_t sig_oid_len, const uint8_t *sign_key, uint32_t sign_key_len, noxtls_hash_algos_t hash_algo, uint8_t *out_der, uint32_t out_max, uint32_t *out_len);
```

Create a PKCS#10 Certificate Signing Request (CSR) in DER form. subject_der: DER-encoded Name (e.g. from noxtls_x509_dn_from_cn). subject_pk_oid / subject_pk: SubjectPublicKeyInfo algorithm OID and raw public key (e.g. ECC point). sig_oid: signature algorithm OID (e.g. ecdsa-with-SHA256). sign_key: private key (DER or PEM) of any type noxtls_x509_private_key_sign_data() accepts (ECC, RSA, Ed25519, Ed448, ML-DSA, SLH-DSA). The request has no attributes; use noxtls_x509_write_csr() for requested extensions, challengePassword or a key held in a secure element.

**Parameters:**

- `subject_der` (in): Subject DER.
- `subject_len` (in): Subject length.
- `subject_pk_oid` (in): Subject pk OID.
- `subject_pk_oid_len` (in): Subject pk OID length.
- `subject_pk` (in): Subject pk.
- `subject_pk_len` (in): Subject pk length.
- `sig_oid` (in): Signature OID.
- `sig_oid_len` (in): Signature OID length.
- `sign_key` (in): Sign key.
- `sign_key_len` (in): Sign key length.
- `hash_algo` (in): Hash algorithm identifier.
- `out_der` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_csr_create_pem`

```c
noxtls_return_t noxtls_x509_csr_create_pem( const uint8_t *subject_der, uint32_t subject_len, const uint8_t *subject_pk_oid, uint32_t subject_pk_oid_len, const uint8_t *subject_pk, uint32_t subject_pk_len, const uint8_t *sig_oid, uint32_t sig_oid_len, const uint8_t *sign_key, uint32_t sign_key_len, noxtls_hash_algos_t hash_algo, uint8_t *out_pem, uint32_t out_max, uint32_t *out_len);
```

Create a PKCS#10 CSR and encode as PEM.

**Parameters:**

- `subject_der` (in): Subject DER.
- `subject_len` (in): Subject length.
- `subject_pk_oid` (in): Subject pk OID.
- `subject_pk_oid_len` (in): Subject pk OID length.
- `subject_pk` (in): Subject pk.
- `subject_pk_len` (in): Subject pk length.
- `sig_oid` (in): Signature OID.
- `sig_oid_len` (in): Signature OID length.
- `sign_key` (in): Sign key.
- `sign_key_len` (in): Sign key length.
- `hash_algo` (in): Hash algorithm identifier.
- `out_pem` (out): Out PEM.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_dn_write`

```c
noxtls_return_t noxtls_x509_dn_write(const noxtls_x509_dn_attr_t *attrs, uint32_t count, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

Encode a DER Name, one single-valued RDN per attribute, in the given order. PrintableString is used when the value allows it and UTF8String otherwise. countryName and serialNumber must be printable; emailAddress and domainComponent are IA5String. Lengths are limited to the RFC 5280 upper bounds and control characters are rejected.

**Parameters:**

- `attrs` (in): Attrs.
- `count` (in): Count.
- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_dn_from_string`

```c
noxtls_return_t noxtls_x509_dn_from_string(const uint8_t *text, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

Encode a DER Name from "/C=US/O=Example/CN=device 1" text. Keys: C, ST, L, O, OU, CN, serialNumber, emailAddress, DC. A backslash escapes the next character. At most 16 attributes.

**Parameters:**

- `text` (in): Text.
- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_write_spki`

```c
noxtls_return_t noxtls_x509_write_spki(const uint8_t *alg_oid, uint32_t alg_oid_len, const uint8_t *params, uint32_t params_len, const uint8_t *public_key, uint32_t public_key_len, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

Encode a SubjectPublicKeyInfo. `params` is the DER AlgorithmIdentifier parameter (the namedCurve OID for EC keys), or NULL. rsaEncryption gets the mandatory NULL.

**Parameters:**

- `alg_oid` (in): Algorithm OID.
- `alg_oid_len` (in): Algorithm OID length.
- `params` (in): Params.
- `params_len` (in): Params length.
- `public_key` (in): Public key.
- `public_key_len` (in): Public key length.
- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_key_id`

```c
noxtls_return_t noxtls_x509_key_id(const uint8_t *spki, uint32_t spki_len, uint8_t key_id[20]);
```

Key identifier of a SubjectPublicKeyInfo: SHA-1 of the subjectPublicKey bits (RFC 5280 4.2.1.2), or the leftmost 160 bits of SHA-256 without SHA-1 (RFC 7093).

**Parameters:**

- `spki` (in): SubjectPublicKeyInfo.
- `spki_len` (in): SubjectPublicKeyInfo length.
- `key_id` (out): 20 octets.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_key_id_from_public_key`

```c
noxtls_return_t noxtls_x509_key_id_from_public_key(const uint8_t *public_key, uint32_t public_key_len, uint8_t key_id[20]);
```

Same identifier from the subjectPublicKey bits (as kept by a parsed certificate).

**Parameters:**

- `public_key` (in): Public key.
- `public_key_len` (in): Public key length.
- `key_id` (out): Key id.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_write_certificate`

```c
noxtls_return_t noxtls_x509_write_certificate(const noxtls_x509_cert_params_t *params, const noxtls_x509_signer_t *signer, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

Write a signed v3 certificate. `out_max` needs 32 bytes of slack. For a CA-issued certificate, check the result against the issuer certificate with noxtls_x509_certificate_verify_signature(); noxtls_x509_issue_certificate() does this.

**Parameters:**

- `params` (in): Params.
- `signer` (in): Cryptographic signer handle.
- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_write_csr`

```c
noxtls_return_t noxtls_x509_write_csr(const noxtls_x509_csr_params_t *params, const noxtls_x509_signer_t *signer, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

Write a signed PKCS#10 request (DER). `out_max` needs 32 bytes of slack.

**Parameters:**

- `params` (in): Params.
- `signer` (in): Cryptographic signer handle.
- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_write_csr_pem`

```c
noxtls_return_t noxtls_x509_write_csr_pem(const noxtls_x509_csr_params_t *params, const noxtls_x509_signer_t *signer, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

Write a signed PKCS#10 request (PEM, NUL terminated).

**Parameters:**

- `params` (in): Params.
- `signer` (in): Cryptographic signer handle.
- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_write_crl`

```c
noxtls_return_t noxtls_x509_write_crl(const noxtls_x509_crl_params_t *params, const noxtls_x509_signer_t *signer, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

Write a signed v2 CRL with cRLNumber and authorityKeyIdentifier. Fails when the issuer is not a CA, its key usage forbids CRL signing, or the signature does not verify with the issuer key. `out_max` needs 32 bytes of slack.

**Parameters:**

- `params` (in): Params.
- `signer` (in): Cryptographic signer handle.
- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_csr_parse_der`

```c
noxtls_return_t noxtls_x509_csr_parse_der(noxtls_x509_csr_t *csr, const uint8_t *der, uint32_t der_len);
```

Parse a DER PKCS#10 request without copying it. `der` must outlive `csr`. Parsing does not authenticate anything: call noxtls_x509_csr_verify_signature().

**Parameters:**

- `csr` (in, out): CSR.
- `der` (in): Input data buffer.
- `der_len` (in): Length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_csr_parse_pem`

```c
noxtls_return_t noxtls_x509_csr_parse_pem(noxtls_x509_csr_t *csr, const uint8_t *pem, uint32_t pem_len, uint8_t *der, uint32_t der_max);
```

Decode a PEM request ("CERTIFICATE REQUEST" or "NEW CERTIFICATE REQUEST") into `der` and parse it there.

**Parameters:**

- `csr` (in, out): CSR.
- `pem` (in): Input data buffer.
- `pem_len` (in): Length of the input data in bytes.
- `der` (out): Input data buffer.
- `der_max` (in): DER max.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_csr_verify_signature`

```c
noxtls_return_t noxtls_x509_csr_verify_signature(const noxtls_x509_csr_t *csr);
```

Verify the proof-of-possession signature with the request's own public key.

**Parameters:**

- `csr` (in): CSR.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_csr_get_extension`

```c
noxtls_return_t noxtls_x509_csr_get_extension(const noxtls_x509_csr_t *csr, const uint8_t *oid, uint32_t oid_len, int *critical, const uint8_t **value, uint32_t *value_len);
```

Find a requested extension by OID.

**Parameters:**

- `csr` (in): CSR.
- `oid` (in): OID.
- `oid_len` (in): OID length.
- `critical` (in, out): Critical.
- `value` (out): Value.
- `value_len` (in, out): Value length.

**Returns:** NOXTLS_RETURN_FAILED when it was not requested.

### `noxtls_x509_csr_get_san`

```c
noxtls_return_t noxtls_x509_csr_get_san(const noxtls_x509_csr_t *csr, uint32_t entry, uint8_t *san_type, const uint8_t **san_value, uint32_t *san_value_len);
```

The `entry-th` requested subjectAltName entry (NOXTLS_X509_SAN_*, raw contents).

**Parameters:**

- `csr` (in): CSR.
- `entry` (in): Entry.
- `san_type` (in, out): Subject Alternative Name type.
- `san_value` (out): Subject Alternative Name value.
- `san_value_len` (in, out): Subject Alternative Name value length.

**Returns:** NOXTLS_RETURN_FAILED when out of range.

### `noxtls_x509_issue_certificate`

```c
noxtls_return_t noxtls_x509_issue_certificate(const noxtls_x509_issue_params_t *params, const noxtls_x509_signer_t *signer, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

Issue a certificate for a request. Verifies the request signature, checks that the issuer is a CA allowed to sign certificates, applies the policy, signs and verifies the result against the issuer. The caller remains responsible for authorising the requested subject name and alternative names. `out_max` needs 32 bytes of slack. With NOXTLS_X509_COPY_KEY_USAGE or NOXTLS_X509_COPY_EXT_KEY_USAGE set, a non-empty allowed set and no CA value for that extension in the policy, at least one requested usage must be allowed. NOXTLS_RETURN_INVALID_PARAM is returned when none is (also when the request asks for none), because a certificate without the extension is valid for every purpose. An empty allowed set grants nothing from the request and the extension is left out: set a CA value to restrict it. Names are checked on the finished certificate, NOXTLS_RETURN_INVALID_PARAM on failure: - no dNSName with a wildcard the policy does not permit (see refuse_wildcard_names); - an end-entity certificate needs a subjectAltName (the request's, copied with NOXTLS_X509_COPY_SAN, or the CA's); - when it can authenticate a TLS server (no extended key usage, serverAuth or anyExtendedKeyUsage) and has no dNSName, its subject commonName must not read as a DNS name, because verifiers that predate RFC 6125 6.4.4 would fall back to it. The issuer's own restrictions are applied to the result: - notAfter is capped at the issuer's notAfter; NOXTLS_RETURN_CERT_EXPIRED when notBefore is already past it. - pathLenConstraint n: NOXTLS_RETURN_CERT_VERIFY_FAILED for a CA certificate when n is 0 or the requested path length exceeds n - 1; an omitted path length is set to n - 1. - nameConstraints: NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED when the certificate's names are not permitted. Constraints of CAs above the issuer are not known here.

**Parameters:**

- `params` (in): Params.
- `signer` (in): Cryptographic signer handle.
- `out` (out): Output buffer.
- `out_max` (in): Maximum capacity of the output buffer in bytes.
- `out_len` (out): Receives the number of bytes written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_extension_iter_init_der`

```c
noxtls_return_t noxtls_x509_extension_iter_init_der(noxtls_x509_extension_iter_t *iter, const uint8_t *extensions_der, uint32_t extensions_len);
```

Start iterating a raw Extensions DER value (SEQUENCE OF Extension).

**Parameters:**

- `iter` (out): Iterator to initialize.
- `extensions_der` (in): Extensions SEQUENCE TLV, or NULL when `extensions_len` is 0.
- `extensions_len` (in): Length of `extensions_der`; 0 yields an empty iterator.

**Returns:** NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, or NOXTLS_RETURN_BAD_DATA when the outer SEQUENCE is malformed or has trailing bytes.

### `noxtls_x509_extension_iter_init`

```c
noxtls_return_t noxtls_x509_extension_iter_init(noxtls_x509_extension_iter_t *iter, const x509_certificate_t *cert);
```

Start iterating the extensions of a parsed certificate.

**Parameters:**

- `iter` (out): Iterator to initialize.
- `cert` (in): Parsed certificate; a certificate without extensions yields an empty iterator.

**Returns:** NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, NOXTLS_RETURN_FAILED when the certificate is not parsed, or NOXTLS_RETURN_BAD_DATA for malformed DER.

### `noxtls_x509_extension_iter_next`

```c
noxtls_return_t noxtls_x509_extension_iter_next(noxtls_x509_extension_iter_t *iter, noxtls_x509_extension_t *ext, int *has_ext);
```

Decode the next extension with strict DER checks.

**Parameters:**

- `iter` (in, out): Iterator state; left at the end after an error.
- `ext` (out): Decoded extension (valid only when `has_ext` is 1).
- `has_ext` (out): Set to 1 when `ext` was filled, 0 at the end of the list.

**Returns:** NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, or NOXTLS_RETURN_BAD_DATA.

### `noxtls_x509_extensions_find_der`

```c
noxtls_return_t noxtls_x509_extensions_find_der(const uint8_t *extensions_der, uint32_t extensions_len, const uint8_t *oid, uint32_t oid_len, noxtls_x509_extension_t *ext, int *found);
```

Find one extension by exact OID in a raw Extensions DER value. The whole list is validated, and a second instance of the same OID is rejected (RFC 5280 Section 4.2).

**Parameters:**

- `extensions_der` (in): Extensions SEQUENCE TLV, or NULL when `extensions_len` is 0.
- `extensions_len` (in): Length of `extensions_der`.
- `oid` (in): OID content octets to match.
- `oid_len` (in): Length of `oid` (must be non-zero).
- `ext` (out): Matching extension (valid only when `found` is 1).
- `found` (out): Set to 1 when the extension is present, 0 otherwise.

**Returns:** NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, NOXTLS_RETURN_INVALID_PARAM, or NOXTLS_RETURN_BAD_DATA for malformed DER or duplicates.

### `noxtls_x509_certificate_find_extension`

```c
noxtls_return_t noxtls_x509_certificate_find_extension(const x509_certificate_t *cert, const uint8_t *oid, uint32_t oid_len, noxtls_x509_extension_t *ext, int *found);
```

Find one extension by exact OID in a parsed certificate.

**Parameters:**

- `cert` (in): Parsed certificate.
- `oid` (in): OID content octets to match.
- `oid_len` (in): Length of `oid` (must be non-zero).
- `ext` (out): Matching extension; pointers alias `cert` storage.
- `found` (out): Set to 1 when the extension is present, 0 otherwise.

**Returns:** As noxtls_x509_extensions_find_der(), plus NOXTLS_RETURN_FAILED for an unparsed certificate.

### `noxtls_x509_oid_is_under_arc`

```c
int noxtls_x509_oid_is_under_arc(const uint8_t *oid, uint32_t oid_len, const uint8_t *arc, uint32_t arc_len);
```

Test whether an OID lies strictly below an arc. Both values are OID content octets. The arc must end on a sub-identifier boundary (last octet below 0x80) so byte prefix matching is exact.

**Parameters:**

- `oid` (in): OID content octets.
- `oid_len` (in): Length of `oid`.
- `arc` (in): Arc content octets.
- `arc_len` (in): Length of `arc`.

**Returns:** 1 when `oid` has `arc` as a proper prefix, else 0.

### `noxtls_x509_der_get_spki`

```c
noxtls_return_t noxtls_x509_der_get_spki(const uint8_t *cert_der, uint32_t cert_der_len, const uint8_t **spki, uint32_t *spki_len);
```

Locate the SubjectPublicKeyInfo TLV inside certificate DER, without parsing the certificate.

**Parameters:**

- `cert_der` (in): Certificate DER.
- `cert_der_len` (in): Length of `cert_der`.
- `spki` (out): First octet of the SubjectPublicKeyInfo SEQUENCE (points into `cert_der`).
- `spki_len` (out): Length of the whole TLV.

**Returns:** NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL or NOXTLS_RETURN_CERT_PARSE_FAILED.

### `noxtls_x509_spki_sha256`

```c
noxtls_return_t noxtls_x509_spki_sha256(const uint8_t *cert_der, uint32_t cert_der_len, uint8_t *digest);
```

SHA-256 of the SubjectPublicKeyInfo of a DER certificate.

**Parameters:**

- `cert_der` (in): Certificate DER.
- `cert_der_len` (in): Length of `cert_der`.
- `digest` (out): NOXTLS_X509_SPKI_PIN_LEN bytes.

**Returns:** NOXTLS_RETURN_SUCCESS or an error.

### `noxtls_x509_spki_pin_check`

```c
noxtls_return_t noxtls_x509_spki_pin_check(const uint8_t *cert_der, uint32_t cert_der_len, const noxtls_x509_spki_pin_set_t *set);
```

Check one certificate against a pin set.

**Parameters:**

- `cert_der` (in): Certificate DER.
- `cert_der_len` (in): Length of `cert_der`.
- `set` (in): Pins; an empty set matches nothing.

**Returns:** NOXTLS_RETURN_SUCCESS on a match, NOXTLS_RETURN_CERT_VERIFY_FAILED on a mismatch, or NULL / parse errors.

### `noxtls_x509_spki_pin_check_path`

```c
noxtls_return_t noxtls_x509_spki_pin_check_path(const x509_certificate_t *const *certs, uint32_t count, const noxtls_x509_spki_pin_set_t *set);
```

Check a certification path against a pin set. Pass only certificates that were validated (for example noxtls_x509_path_t::certs): matching a certificate the peer merely sent along proves nothing.

**Parameters:**

- `certs` (in): certs[0] is the leaf.
- `count` (in): Number of certificates.
- `set` (in): Pins; with leaf_only set only certs[0] is considered.

**Returns:** NOXTLS_RETURN_SUCCESS on a match, NOXTLS_RETURN_CERT_VERIFY_FAILED otherwise.

### `noxtls_x509_signer_init`

```c
noxtls_return_t noxtls_x509_signer_init(noxtls_x509_signer_t *signer, noxtls_x509_sig_alg_t alg, noxtls_x509_sign_cb_t sign_cb, void *sign_ctx);
```

Signer backed by an application callback.

**Parameters:**

- `signer` (in, out): Cryptographic signer handle.
- `alg` (in): Algorithm.
- `sign_cb` (in): Sign callback.
- `sign_ctx` (in, out): Sign context.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_signer_init_key`

```c
noxtls_return_t noxtls_x509_signer_init_key(noxtls_x509_signer_t *signer, const uint8_t *key, uint32_t key_len, noxtls_hash_algos_t hash_algo);
```

Signer backed by a software private key (DER or PEM). The algorithm follows the key type. `hash_algo` selects SHA-256, SHA-384 or SHA-512 for RSA and ECDSA keys and is ignored otherwise.

**Parameters:**

- `signer` (in, out): Cryptographic signer handle.
- `key` (in): Key.
- `key_len` (in): Key length.
- `hash_algo` (in): Hash algorithm identifier.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_signer_init_key_alg`

```c
noxtls_return_t noxtls_x509_signer_init_key_alg(noxtls_x509_signer_t *signer, const uint8_t *key, uint32_t key_len, noxtls_x509_sig_alg_t alg);
```

Signer backed by a software private key with an explicit algorithm, for example RSASSA-PSS with an rsaEncryption key. The algorithm must fit the key type; an id-RSASSA-PSS key accepts only NOXTLS_X509_SIG_RSA_PSS_* within its parameters.

**Parameters:**

- `signer` (in, out): Cryptographic signer handle.
- `key` (in): Key.
- `key_len` (in): Key length.
- `alg` (in): Algorithm.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_signer_init_provider`

```c
noxtls_return_t noxtls_x509_signer_init_provider(noxtls_x509_signer_t *signer, noxtls_x509_sig_alg_t alg, const noxtls_crypto_provider_t *provider, noxtls_crypto_key_handle_t handle);
```

Signer backed by a crypto provider key (secure element, PKCS#11, TPM). Uses the provider's rsa_sign, ecdsa_sign, ed25519_sign or mldsa_sign operation according to `alg`. There is no software fallback.

**Parameters:**

- `signer` (in, out): Cryptographic signer handle.
- `alg` (in): Algorithm.
- `provider` (in): Provider.
- `handle` (in): Handle.

**Returns:** NOXTLS_RETURN_NOT_SUPPORTED when the provider lacks the operation for `alg`.

### `noxtls_x509_signer_init_ecc`

```c
noxtls_return_t noxtls_x509_signer_init_ecc(noxtls_x509_signer_t *signer, const ecc_key_t *key, noxtls_hash_algos_t hash_algo);
```

ECDSA signer backed by an ecc_key_t, including opaque keys bound with noxtls_ecc_opaque_bind().

**Parameters:**

- `signer` (in, out): Cryptographic signer handle.
- `key` (in): Key.
- `hash_algo` (in): Hash algorithm identifier.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_signer_sign`

```c
noxtls_return_t noxtls_x509_signer_sign(const noxtls_x509_signer_t *signer, const uint8_t *data, uint32_t data_len, uint8_t *sig, uint32_t sig_max, uint32_t *sig_len);
```

Sign `data` with `signer`.

**Parameters:**

- `signer` (in): Initialised signer.
- `data` (in): Message.
- `data_len` (in): Length of `data`.
- `sig` (out): Signature (X.509 form).
- `sig_max` (in): Capacity of `sig`.
- `sig_len` (out): Length written.

**Returns:** NOXTLS_RETURN_SUCCESS on success, or an error code on failure.

### `noxtls_x509_public_key_view`

```c
noxtls_return_t noxtls_x509_public_key_view(const uint8_t *spki, uint32_t spki_len, x509_certificate_t *view);
```

Fill a verification-only key view from a DER SubjectPublicKeyInfo. Supports RSA, EC, Ed25519, Ed448, ML-DSA and SLH-DSA (as enabled). The view borrows `spki`, owns no memory and must not be passed to noxtls_x509_certificate_free().

**Parameters:**

- `spki` (in): DER SubjectPublicKeyInfo SEQUENCE.
- `spki_len` (in): Length of `spki`.
- `view` (out): Zeroed and filled with the public key fields.

**Returns:** NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_BAD_DATA or NOXTLS_RETURN_NOT_SUPPORTED.

### `noxtls_x509_verify_data`

```c
noxtls_return_t noxtls_x509_verify_data(const x509_certificate_t *signer, const uint8_t *alg_oid, uint32_t alg_oid_len, const uint8_t *data, uint32_t data_len, const uint8_t *sig, uint32_t sig_len);
```

Verify a signature over `data` with the public key of `signer`. The signature algorithm is given by its OID and is interpreted as in certificate verification: ECDSA signatures are DER, RSA PKCS#1 v1.5 and EdDSA/PQ signatures are raw. This checks the signature only. The caller decides whether `signer` is trusted.

**Parameters:**

- `signer` (in): Parsed certificate or a view from noxtls_x509_public_key_view().
- `alg_oid` (in): Signature algorithm OID contents.
- `alg_oid_len` (in): Length of `alg_oid` (at most 255).
- `data` (in): Signed bytes.
- `data_len` (in): Length of `data`.
- `sig` (in): Signature value.
- `sig_len` (in): Length of `sig`.

**Returns:** NOXTLS_RETURN_SUCCESS only when the signature is valid.

