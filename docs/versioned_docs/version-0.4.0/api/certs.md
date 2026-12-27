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

Walk a DER buffer and check that every TLV is well formed.

Structural validation only: no value is decoded or returned. The pretty-printing of the decoded tree is compiled in only when NOXTLS_ASN1_DEBUG is enabled. Note that the return type is a plain integer status, not noxtls_return_t.

**Parameters:**

- `data` (in): DER bytes to check. Not modified and not retained.
- `len` (in): Length of data in bytes.

**Returns:** 0 when every tag, length and nested value is consistent and the buffer is consumed exactly. 1 when data is NULL, len is 0, or a TLV is malformed or truncated.

### `noxtls_asn1_put_length`

```c
uint32_t noxtls_asn1_put_length(uint8_t *out, uint32_t out_max, uint32_t len);
```

Encode a DER length field.

**Parameters:**

- `out` (out): Receives the length octets. Caller-allocated, out_max bytes; 5 bytes always suffice.
- `out_max` (in): Capacity of out in bytes.
- `len` (in): Length value to encode. Short form (1 byte) below 128, otherwise long form with 1 to 4 length octets.

**Returns:** Number of bytes written (1 to 5), or 0 when out is NULL or out_max is too small.

### `noxtls_asn1_put_integer`

```c
uint32_t noxtls_asn1_put_integer(uint8_t *out, uint32_t out_max, const uint8_t *int_be, uint32_t int_be_len);
```

Encode a DER INTEGER (tag 0x02) from an unsigned big-endian value.

Leading zero bytes are removed and a single 0x00 is prepended when the top bit of the first remaining byte is set, so the value always encodes as a non-negative minimal INTEGER. Worst-case output is int_be_len + 6 bytes.

**Parameters:**

- `out` (out): Output buffer, caller-allocated, out_max bytes.
- `out_max` (in): Capacity of out in bytes.
- `int_be` (in): Unsigned magnitude, big-endian, int_be_len bytes. Not retained.
- `int_be_len` (in): Length of int_be in bytes. Must be 1 or more.

**Returns:** Number of bytes written to out, or 0 on error (NULL pointer, value too large or out_max too small). Nothing useful is in out when 0 is returned.

### `noxtls_asn1_put_sequence`

```c
uint32_t noxtls_asn1_put_sequence(uint8_t *out, uint32_t out_max, const uint8_t *contents, uint32_t contents_len);
```

Wrap already-encoded contents in a DER SEQUENCE (tag 0x30).

Output size is 1 tag byte, 1 to 5 length bytes and contents_len bytes.

**Parameters:**

- `out` (out): Output buffer, caller-allocated, out_max bytes. Must not overlap contents.
- `out_max` (in): Capacity of out in bytes.
- `contents` (in): Concatenated DER elements that form the SEQUENCE body. May be NULL only when contents_len is 0.
- `contents_len` (in): Length of contents in bytes.

**Returns:** Number of bytes written to out, or 0 on error (NULL pointer, value too large or out_max too small). Nothing useful is in out when 0 is returned.

### `noxtls_asn1_put_oid_raw`

```c
uint32_t noxtls_asn1_put_oid_raw(uint8_t *out, uint32_t out_max, const uint8_t *oid_bytes, uint32_t oid_bytes_len);
```

Encode a DER OBJECT IDENTIFIER (tag 0x06) from its content octets.

**Parameters:**

- `out` (out): Output buffer, caller-allocated, out_max bytes.
- `out_max` (in): Capacity of out in bytes.
- `oid_bytes` (in): OID content octets (the base-128 encoded arcs, without tag and length), for example 2A 86 48 CE 3D 02 01 for id-ecPublicKey.
- `oid_bytes_len` (in): Length of oid_bytes in bytes. Must be 1 or more.

**Returns:** Number of bytes written to out, or 0 on error (NULL pointer, value too large or out_max too small). Nothing useful is in out when 0 is returned.

### `noxtls_asn1_put_bit_string`

```c
uint32_t noxtls_asn1_put_bit_string(uint8_t *out, uint32_t out_max, const uint8_t *data, uint32_t data_len);
```

Encode a DER BIT STRING (tag 0x03) with zero unused bits.

The encoder writes the unused-bits octet (0x00) followed by data. Output size is data_len + 1 plus the tag and length bytes.

**Parameters:**

- `out` (out): Output buffer, caller-allocated, out_max bytes.
- `out_max` (in): Capacity of out in bytes.
- `data` (in): Bit string payload, a whole number of bytes. May be NULL only when data_len is 0.
- `data_len` (in): Length of data in bytes.

**Returns:** Number of bytes written to out, or 0 on error (NULL pointer, value too large or out_max too small). Nothing useful is in out when 0 is returned.

### `noxtls_asn1_put_utc_time`

```c
uint32_t noxtls_asn1_put_utc_time(uint8_t *out, uint32_t out_max, const uint8_t *time_str);
```

Encode a DER UTCTime (tag 0x17) from a text string.

**Parameters:**

- `out` (out): Output buffer, caller-allocated, out_max bytes.
- `out_max` (in): Capacity of out in bytes.
- `time_str` (in): NUL-terminated time text in the form YYMMDDHHMMSSZ (13 characters). The text is copied as is and is not validated; strings of 1 to 32 characters are accepted.

**Returns:** Number of bytes written to out, or 0 on error (NULL pointer, value too large or out_max too small). Nothing useful is in out when 0 is returned.

### `noxtls_asn1_put_explicit`

```c
uint32_t noxtls_asn1_put_explicit(uint8_t *out, uint32_t out_max, uint8_t tag_no, const uint8_t *contents, uint32_t contents_len);
```

Wrap contents in a context-specific constructed tag (EXPLICIT [tag_no]).

**Parameters:**

- `out` (out): Output buffer, caller-allocated, out_max bytes. Must not overlap contents.
- `out_max` (in): Capacity of out in bytes.
- `tag_no` (in): Context tag number, 0 to 30. The identifier octet written is 0xA0 plus tag_no.
- `contents` (in): Encoded inner element. May be NULL only when contents_len is 0.
- `contents_len` (in): Length of contents in bytes.

**Returns:** Number of bytes written to out, or 0 on error (NULL pointer, value too large or out_max too small). Nothing useful is in out when 0 is returned.

### `noxtls_asn1_put_octet_string`

```c
uint32_t noxtls_asn1_put_octet_string(uint8_t *out, uint32_t out_max, const uint8_t *data, uint32_t data_len);
```

Encode a DER OCTET STRING (tag 0x04).

**Parameters:**

- `out` (out): Output buffer, caller-allocated, out_max bytes.
- `out_max` (in): Capacity of out in bytes.
- `data` (in): Payload bytes. May be NULL only when data_len is 0.
- `data_len` (in): Length of data in bytes.

**Returns:** Number of bytes written to out, or 0 on error (NULL pointer, value too large or out_max too small). Nothing useful is in out when 0 is returned.

### `noxtls_asn1_put_set`

```c
uint32_t noxtls_asn1_put_set(uint8_t *out, uint32_t out_max, const uint8_t *contents, uint32_t contents_len);
```

Wrap already-encoded contents in a DER SET (tag 0x31).

**Parameters:**

- `out` (out): Output buffer, caller-allocated, out_max bytes. Must not overlap contents.
- `out_max` (in): Capacity of out in bytes.
- `contents` (in): Concatenated DER elements. The caller is responsible for DER SET ordering. May be NULL only when contents_len is 0.
- `contents_len` (in): Length of contents in bytes.

**Returns:** Number of bytes written to out, or 0 on error (NULL pointer, value too large or out_max too small). Nothing useful is in out when 0 is returned.

### `noxtls_asn1_put_printable_string`

```c
uint32_t noxtls_asn1_put_printable_string(uint8_t *out, uint32_t out_max, const uint8_t *str);
```

Encode a DER PrintableString (tag 0x13) from a C string.

**Parameters:**

- `out` (out): Output buffer, caller-allocated, out_max bytes.
- `out_max` (in): Capacity of out in bytes.
- `str` (in): NUL-terminated text, at most 65535 bytes. The character set is not checked: pass only PrintableString characters (letters, digits, space and ' ( ) + , - . / : = ?).

**Returns:** Number of bytes written to out, or 0 on error (NULL pointer, value too large or out_max too small). Nothing useful is in out when 0 is returned.

### `noxtls_asn1_put_ia5_string`

```c
uint32_t noxtls_asn1_put_ia5_string(uint8_t *out, uint32_t out_max, const uint8_t *str);
```

Encode a DER IA5String (tag 0x16) from a C string.

**Parameters:**

- `out` (out): Output buffer, caller-allocated, out_max bytes.
- `out_max` (in): Capacity of out in bytes.
- `str` (in): NUL-terminated 7-bit ASCII text, at most 65535 bytes. The character set is not checked.

**Returns:** Number of bytes written to out, or 0 on error (NULL pointer, value too large or out_max too small). Nothing useful is in out when 0 is returned.

### `noxtls_certificate_pem_buffer_size`

```c
uint32_t noxtls_certificate_pem_buffer_size(uint32_t length);
```

Compute the buffer size that noxtls_certificate_der_to_pem_ex() needs.

PEM is not a fixed multiple of the DER size: short inputs need more than twice their length because of the banner lines.

**Parameters:**

- `length` (in): DER length in bytes.

**Returns:** Required capacity in bytes (PEM text plus NUL terminator), or 0 when length is 0 or the size does not fit in 32 bits.

### `noxtls_certificate_der_to_pem_ex`

```c
noxtls_return_t noxtls_certificate_der_to_pem_ex(const uint8_t *data, uint32_t length, uint8_t *output, uint32_t out_max, uint32_t *out_len);
```

Encode a DER certificate as PEM text with CERTIFICATE banners.

The Base64 body is wrapped at 64 characters per line. The DER is not parsed, so any byte string is accepted.

**Parameters:**

- `data` (in): DER bytes to encode. Not retained.
- `length` (in): Length of data in bytes. Must be 1 or more.
- `output` (out): Receives the PEM text followed by a NUL terminator. Caller-allocated. Must not overlap data.
- `out_max` (in): Capacity of output in bytes, including the NUL terminator. Use noxtls_certificate_pem_buffer_size(length).
- `out_len` (out): Receives the PEM text length in bytes, not counting the NUL terminator.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_PARAM when a pointer is NULL or length is 0. NOXTLS_RETURN_FAILED when the PEM text plus NUL does not fit in out_max or the Base64 encoder fails; output is then not written.

### `noxtls_certificate_der_to_pem`

```c
noxtls_return_t noxtls_certificate_der_to_pem(const uint8_t * data, uint32_t length, uint8_t * output, uint32_t * out_len);
```

Encode a DER certificate as PEM without a capacity check (deprecated).

**Parameters:**

- `data` (in): DER bytes to encode. Not retained.
- `length` (in): Length of data in bytes. Must be 1 or more.
- `output` (out): Receives the PEM text followed by a NUL terminator. Caller-allocated. Must not overlap data.
- `out_len` (out): Receives the PEM text length in bytes, not counting the NUL terminator.

**Returns:** Same codes as noxtls_certificate_der_to_pem_ex().

**Warning:** The function cannot check the size of output. The buffer must hold noxtls_certificate_pem_buffer_size(length) bytes or the call writes past its end. Use noxtls_certificate_der_to_pem_ex() in new code.

### `noxtls_csr_der_to_pem_ex`

```c
noxtls_return_t noxtls_csr_der_to_pem_ex(const uint8_t *data, uint32_t length, uint8_t *output, uint32_t out_max, uint32_t *out_len);
```

Encode a DER PKCS#10 request as PEM text with CERTIFICATE REQUEST banners.

Same contract as noxtls_certificate_der_to_pem_ex(). The request banners are longer than the certificate banners, so allow noxtls_certificate_pem_buffer_size(length) + 16 bytes.

**Parameters:**

- `data` (in): DER bytes to encode. Not retained.
- `length` (in): Length of data in bytes. Must be 1 or more.
- `output` (out): Receives the PEM text followed by a NUL terminator. Caller-allocated. Must not overlap data.
- `out_max` (in): Capacity of output in bytes, including the NUL terminator.
- `out_len` (out): Receives the PEM text length in bytes, not counting the NUL terminator.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_PARAM when a pointer is NULL or length is 0. NOXTLS_RETURN_FAILED when the PEM text plus NUL does not fit in out_max; output is then not written.

### `noxtls_csr_der_to_pem`

```c
noxtls_return_t noxtls_csr_der_to_pem(const uint8_t *data, uint32_t length, uint8_t *output, uint32_t *out_len);
```

Encode a DER PKCS#10 request as PEM without a capacity check (deprecated).

**Parameters:**

- `data` (in): DER bytes to encode. Not retained.
- `length` (in): Length of data in bytes. Must be 1 or more.
- `output` (out): Receives the PEM text followed by a NUL terminator. Caller-allocated. Must not overlap data.
- `out_len` (out): Receives the PEM text length in bytes, not counting the NUL terminator.

**Returns:** Same codes as noxtls_csr_der_to_pem_ex().

**Warning:** The function cannot check the size of output. Use noxtls_csr_der_to_pem_ex() in new code.

### `noxtls_certificate_pem_to_der`

```c
noxtls_return_t noxtls_certificate_pem_to_der(const uint8_t * data, uint32_t length, uint8_t * output, uint32_t * out_len);
```

Decode one PEM certificate to DER.

Only the first certificate is decoded: a bundle with several certificates is rejected because the text must end with a single end banner. The decoded bytes are not parsed as a certificate.

**Parameters:**

- `data` (in): PEM text. Must start with the line -----BEGIN CERTIFICATE----- (no leading white space or other text) and end with -----END CERTIFICATE-----; trailing white space after the end banner is ignored. A NUL terminator is not required.
- `length` (in): Length of data in bytes.
- `output` (out): Receives the DER bytes. Caller-allocated; must hold at least length bytes (the decoded DER is always shorter than the PEM text). Must not overlap data.
- `out_len` (out): Receives the DER length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_PARAM when a pointer is NULL or length is 0. NOXTLS_RETURN_BAD_DATA when a banner is missing or the Base64 body does not decode.

### `noxtls_cert_verify_failure_clear`

```c
void noxtls_cert_verify_failure_clear(void);
```

Clears the certificate verification failure information. This function clears the certificate verification failure information by setting the s_cert_fail_info structure to zero.

### `noxtls_cert_verify_failure_get`

```c
void noxtls_cert_verify_failure_get(noxtls_cert_verify_failure_info_t *out);
```

Copy the detail of the last certificate parse or verification failure.

X.509 functions that fail with a CERT or CRL code record the code, the chain index and, when NOXTLS_X509_FAIL_INFO is 1, the subject, validity times and expected host name. With NOXTLS_X509_FAIL_INFO set to 0 only return_code, cert_index and populated are filled and the text fields are zero. The record is process-wide: read it on the thread that ran the verification, before another verification runs.

**Parameters:**

- `out` (out): Receives a copy of the stored record. Caller-allocated. NULL is ignored. out-&gt;populated is 1 when a failure was recorded since the last clear, else 0.

### `noxtls_x509_set_unknown_extension_callback`

```c
void noxtls_x509_set_unknown_extension_callback(noxtls_x509_unknown_ext_cb_t cb, void *ext_user_ctx);
```

Install a process-wide callback for certificate extensions the parser does not know.

The callback runs during certificate parsing. For a critical unknown extension, returning NOXTLS_RETURN_SUCCESS accepts it and any other value makes the parse fail; with no callback installed every unknown critical extension fails the parse. For a non-critical extension the return value is ignored. The registration is a global variable without locking: install it before parsing starts on any thread. To read a private extension without a global callback use noxtls_x509_certificate_find_extension().

**Parameters:**

- `cb` (in): Callback, or NULL to remove it. It receives the extension OID content octets, the extnValue contents, the critical flag and ext_user_ctx. The pointers are valid only during the callback.
- `ext_user_ctx` (in): Opaque pointer passed to every callback invocation. Not dereferenced by the library; it must stay valid while the callback is installed.

### `noxtls_x509_set_hostname_wildcard_matching`

```c
void noxtls_x509_set_hostname_wildcard_matching(int enabled);
```

Enable or disable wildcard host name matching for the whole process.

The start-up default is NOXTLS_X509_HOSTNAME_ALLOW_WILDCARD (1). The setting is a process-wide variable without locking: set it before any verification runs. It affects noxtls_x509_certificate_matches_hostname() and the TLS handshakes that use it.

**Parameters:**

- `enabled` (in): Non-zero allows a left-most wildcard label, so that a certificate name of the form *.example.com matches one label such as www.example.com. 0 requires exact DNS names.

### `noxtls_x509_get_hostname_wildcard_matching`

```c
int noxtls_x509_get_hostname_wildcard_matching(void);
```

Get the process-wide wildcard host name matching setting.

**Returns:** 1 when wildcard matching is enabled, 0 otherwise.

### `noxtls_x509_set_crl_require_coverage`

```c
void noxtls_x509_set_crl_require_coverage(int enabled);
```

Require a CRL for every certificate path level when a CRL list is supplied (process-wide).

Applies to every verification that receives a CRL list, including the TLS 1.2 and TLS 1.3 handshakes. With coverage required, a path level whose issuer has no applicable, current CRL in the list fails with NOXTLS_RETURN_CRL_VERIFY_FAILED. Without it such a level is treated as not revoked and reported only through NOXTLS_X509_VERIFY_FLAG_CRL_LEVEL_UNCOVERED. The start-up default is NOXTLS_X509_CRL_REQUIRE_COVERAGE (0). No locking: set it at start-up.

**Parameters:**

- `enabled` (in): Non-zero requires coverage. 0 selects the soft-fail behavior.

### `noxtls_x509_get_crl_require_coverage`

```c
int noxtls_x509_get_crl_require_coverage(void);
```

Get the process-wide CRL coverage requirement.

**Returns:** 1 when every path level must be covered by a CRL, 0 otherwise.

### `noxtls_x509_parse_extensions`

```c
noxtls_return_t noxtls_x509_parse_extensions(x509_certificate_t *cert);
```

Decode the standard extensions of a certificate from its raw Extensions DER.

The certificate parsers call this function themselves. Applications do not need to call it after noxtls_x509_certificate_parse_der() and should treat it as internal.

**Parameters:**

- `cert` (in, out): Certificate whose extensions member points to the Extensions SEQUENCE. The Key Usage, Extended Key Usage, basicConstraints, key identifier and SAN count members are filled in.

**Returns:** NOXTLS_RETURN_SUCCESS on success or when there are no extensions. NOXTLS_RETURN_BAD_DATA when the list is malformed, a standard extension is duplicated or undecodable, or a critical extension is unknown and not accepted by the unknown-extension callback.

### `noxtls_x509_san_iter_init`

```c
noxtls_return_t noxtls_x509_san_iter_init(noxtls_x509_san_iter_t *iter, const x509_certificate_t *cert);
```

Start iterating the Subject Alternative Name entries of a certificate.

The iterator is valid while the certificate is. No cleanup call is needed.

**Parameters:**

- `iter` (out): Iterator state, caller-allocated. Holds pointers into the certificate DER and owns no memory.
- `cert` (in): Parsed certificate.

**Returns:** NOXTLS_RETURN_SUCCESS on success, including a certificate with no SAN (the iterator is then empty). NOXTLS_RETURN_NULL when a pointer is NULL. NOXTLS_RETURN_FAILED when the certificate is not parsed.

### `noxtls_x509_san_iter_next`

```c
noxtls_return_t noxtls_x509_san_iter_next(noxtls_x509_san_iter_t *iter, uint8_t *type, const uint8_t **value, uint32_t *value_len, int *has_entry);
```

Return the next Subject Alternative Name entry.

A malformed entry ends the iteration (has_entry is 0). Loop until has_entry is 0.

**Parameters:**

- `iter` (in, out): Iterator from noxtls_x509_san_iter_init().
- `type` (out): Receives the GeneralName tag number: one of the NOXTLS_X509_SAN_* values.
- `value` (out): Receives a pointer to the raw entry contents: ASCII text for DNS, email and URI names, 4 or 16 address bytes for IP. Not NUL-terminated and may contain any byte value, including NUL. Points into the certificate DER.
- `value_len` (out): Receives the entry length in bytes.
- `has_entry` (out): Receives 1 when an entry was returned, 0 at the end of the list.

**Returns:** NOXTLS_RETURN_SUCCESS, also at the end of the list. NOXTLS_RETURN_NULL when a pointer is NULL.

### `noxtls_x509_certificate_san_count`

```c
uint32_t noxtls_x509_certificate_san_count(const x509_certificate_t *cert, uint8_t type);
```

Count the Subject Alternative Name entries of one type.

**Parameters:**

- `cert` (in): Parsed certificate.
- `type` (in): NOXTLS_X509_SAN_* value to count, or NOXTLS_X509_SAN_ANY for all entries.

**Returns:** Number of matching entries. 0 when there are none, cert is NULL or the certificate is not parsed.

### `noxtls_x509_certificate_get_san`

```c
noxtls_return_t noxtls_x509_certificate_get_san(const x509_certificate_t *cert, uint8_t type, uint32_t index, const uint8_t **value, uint32_t *value_len);
```

Get one Subject Alternative Name entry by type and index.

Each call walks the extension from the start. Use the iterator to visit every entry.

**Parameters:**

- `cert` (in): Parsed certificate.
- `type` (in): NOXTLS_X509_SAN_* value to select, or NOXTLS_X509_SAN_ANY.
- `index` (in): Zero-based index among the entries of that type.
- `value` (out): Receives a pointer to the raw entry contents (not NUL-terminated). Points into the certificate DER; do not free it.
- `value_len` (out): Receives the entry length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL. NOXTLS_RETURN_FAILED when the certificate is not parsed or index is out of range; the outputs are then NULL and 0.

### `noxtls_x509_certificate_matches_hostname`

```c
noxtls_return_t noxtls_x509_certificate_matches_hostname(const x509_certificate_t *cert, const uint8_t *hostname, uint32_t hostname_len);
```

Check that a certificate is valid for a host name or IP address.

DNS names are compared without regard to case against the SAN dNSName entries. The subject commonName is used only when the certificate has no dNSName entry at all. An IPv4 or IPv6 literal (optionally in brackets) is compared in binary form with the SAN iPAddress entries only; it never matches a DNS name, a wildcard or the commonName. A dNSName that contains a NUL byte never matches. A single left-most wildcard label is honored when wildcard matching is enabled. This call does not establish trust: combine it with a path validation. On mismatch the expected host name is recorded for noxtls_cert_verify_failure_get().

**Parameters:**

- `cert` (in): Parsed certificate.
- `hostname` (in): Expected DNS name or IP address literal as ASCII text. A NUL terminator is needed only when hostname_len is 0. Not retained.
- `hostname_len` (in): Length of hostname in bytes, or 0 to use the NUL-terminated length (at most 255).

**Returns:** NOXTLS_RETURN_SUCCESS when a name matches. NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH when none matches or the host name is empty. NOXTLS_RETURN_NULL when a pointer is NULL.

### `noxtls_x509_certificate_init`

```c
noxtls_return_t noxtls_x509_certificate_init(x509_certificate_t *cert);
```

Initialize a certificate object to the empty state.

Call once before the first parse. Do not call on a certificate that already holds parsed data: that would lose its heap copy. Use noxtls_x509_certificate_free() instead.

**Parameters:**

- `cert` (out): Certificate object, caller-allocated. Zeroed by this call.

**Returns:** NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_NULL when cert is NULL.

### `noxtls_x509_certificate_free`

```c
noxtls_return_t noxtls_x509_certificate_free(x509_certificate_t *cert);
```

Release a certificate object.

Safe on an initialized but unparsed certificate and safe to call twice. Every pointer obtained from the accessors becomes invalid.

**Parameters:**

- `cert` (in, out): Certificate to release. Its owned DER copy, if any, is freed and the structure is zeroed. Borrowed DER (nocopy parse) is left untouched. The structure itself belongs to the caller.

**Returns:** NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_NULL when cert is NULL.

### `noxtls_x509_certificate_parse_der`

```c
noxtls_return_t noxtls_x509_certificate_parse_der(x509_certificate_t *cert, const uint8_t *data, uint32_t len);
```

Parse a DER certificate and keep one heap copy of it.

The only allocation is the DER copy: every field of the structure points into it. Parsing is strict. Trailing bytes, malformed or duplicate extensions, unknown critical extensions (unless accepted by the unknown-extension callback) and an invalid Validity are rejected. Parsing does not verify the signature, the validity period or trust. Release with noxtls_x509_certificate_free(). On failure the details are available from noxtls_cert_verify_failure_get().

**Parameters:**

- `cert` (in, out): Initialized certificate object that receives the parsed view. Any earlier content is released first.
- `data` (in): Certificate DER (the complete Certificate SEQUENCE). Copied; the caller may free or reuse the buffer after the call.
- `len` (in): Length of data in bytes. At most NOXTLS_MAX_CERT_SIZE.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or len is 0. NOXTLS_RETURN_CERT_PARSE_FAILED when the input is larger than NOXTLS_MAX_CERT_SIZE or is not a well-formed certificate. NOXTLS_RETURN_NOT_ENOUGH_MEMORY when the copy cannot be allocated, or in static-memory builds when len exceeds NOXTLS_STATIC_CERT_DER_MAX. On any error cert is left empty.

### `noxtls_x509_certificate_parse_der_nocopy`

```c
noxtls_return_t noxtls_x509_certificate_parse_der_nocopy(x509_certificate_t *cert, const uint8_t *data, uint32_t len);
```

Parse a DER certificate in place, without copying it.

Same checks as noxtls_x509_certificate_parse_der() but no heap is used. Intended for CA certificates stored in flash and for certificates inside a TLS handshake buffer.

**Parameters:**

- `cert` (in, out): Initialized certificate object that receives the parsed view. Any earlier content is released first.
- `data` (in): Certificate DER. Borrowed: the buffer must stay valid and unchanged until noxtls_x509_certificate_free().
- `len` (in): Length of data in bytes. At most NOXTLS_MAX_CERT_SIZE.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or len is 0. NOXTLS_RETURN_CERT_PARSE_FAILED when the input is larger than NOXTLS_MAX_CERT_SIZE or is not a well-formed certificate. On any error cert is left empty.

### `noxtls_x509_certificate_get_der`

```c
noxtls_return_t noxtls_x509_certificate_get_der(const x509_certificate_t *cert, const uint8_t **der, uint32_t *der_len);
```

Get the complete certificate DER.

**Parameters:**

- `cert` (in): Parsed certificate.
- `der` (out): Receives a pointer to the Certificate SEQUENCE. The pointer refers into the certificate DER: do not free it, and do not use it after noxtls_x509_certificate_free().
- `der_len` (out): Receives the length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL. NOXTLS_RETURN_FAILED when the certificate is not parsed or the field is absent; the outputs are then NULL and 0.

### `noxtls_x509_certificate_get_tbs`

```c
noxtls_return_t noxtls_x509_certificate_get_tbs(const x509_certificate_t *cert, const uint8_t **tbs, uint32_t *tbs_len);
```

Get the TBSCertificate, the bytes covered by the signature.

**Parameters:**

- `cert` (in): Parsed certificate.
- `tbs` (out): Receives a pointer to the TBSCertificate TLV (tag, length and contents). The pointer refers into the certificate DER: do not free it, and do not use it after noxtls_x509_certificate_free().
- `tbs_len` (out): Receives the length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL. NOXTLS_RETURN_FAILED when the certificate is not parsed or the field is absent; the outputs are then NULL and 0.

### `noxtls_x509_certificate_get_serial`

```c
noxtls_return_t noxtls_x509_certificate_get_serial(const x509_certificate_t *cert, const uint8_t **serial, uint32_t *serial_len);
```

Get the certificate serial number.

**Parameters:**

- `cert` (in): Parsed certificate.
- `serial` (out): Receives a pointer to the serial INTEGER contents (big-endian, at most X509_MAX_SERIAL_SIZE bytes, may carry a leading 0x00). The pointer refers into the certificate DER: do not free it, and do not use it after noxtls_x509_certificate_free().
- `serial_len` (out): Receives the length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL. NOXTLS_RETURN_FAILED when the certificate is not parsed or the field is absent; the outputs are then NULL and 0.

### `noxtls_x509_certificate_get_issuer_der`

```c
noxtls_return_t noxtls_x509_certificate_get_issuer_der(const x509_certificate_t *cert, const uint8_t **name, uint32_t *name_len);
```

Get the issuer Name in DER form.

**Parameters:**

- `cert` (in): Parsed certificate.
- `name` (out): Receives a pointer to the RDNSequence contents, without the outer SEQUENCE tag and length. The pointer refers into the certificate DER: do not free it, and do not use it after noxtls_x509_certificate_free().
- `name_len` (out): Receives the length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL. NOXTLS_RETURN_FAILED when the certificate is not parsed or the field is absent; the outputs are then NULL and 0.

### `noxtls_x509_certificate_get_subject_der`

```c
noxtls_return_t noxtls_x509_certificate_get_subject_der(const x509_certificate_t *cert, const uint8_t **name, uint32_t *name_len);
```

Get the subject Name in DER form.

**Parameters:**

- `cert` (in): Parsed certificate.
- `name` (out): Receives a pointer to the RDNSequence contents, without the outer SEQUENCE tag and length. The pointer refers into the certificate DER: do not free it, and do not use it after noxtls_x509_certificate_free().
- `name_len` (out): Receives the length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL. NOXTLS_RETURN_FAILED when the certificate is not parsed or the field is absent; the outputs are then NULL and 0.

### `noxtls_x509_certificate_get_issuer_dn`

```c
noxtls_return_t noxtls_x509_certificate_get_issuer_dn(const x509_certificate_t *cert, uint8_t *out, uint32_t out_size);
```

Render the issuer Name as text, for example CN=Example CA, O=Example.

The text is for display and logging. Do not compare names through it: use the DER form or the verification functions.

**Parameters:**

- `cert` (in): Parsed certificate.
- `out` (out): Receives the NUL-terminated text. Caller-allocated. The text is truncated to fit; 256 bytes hold typical names.
- `out_size` (in): Capacity of out in bytes, including the NUL terminator. Must be 1 or more.

**Returns:** NOXTLS_RETURN_SUCCESS on success (an empty Name gives an empty string). NOXTLS_RETURN_NULL when a pointer is NULL or out_size is 0. NOXTLS_RETURN_FAILED when the certificate is not parsed.

### `noxtls_x509_certificate_get_subject_dn`

```c
noxtls_return_t noxtls_x509_certificate_get_subject_dn(const x509_certificate_t *cert, uint8_t *out, uint32_t out_size);
```

Render the subject Name as text, for example CN=device.example.com, O=Example.

The text is for display and logging. Do not use it for host name checks: call noxtls_x509_certificate_matches_hostname().

**Parameters:**

- `cert` (in): Parsed certificate.
- `out` (out): Receives the NUL-terminated text. Caller-allocated. The text is truncated to fit; 256 bytes hold typical names.
- `out_size` (in): Capacity of out in bytes, including the NUL terminator. Must be 1 or more.

**Returns:** NOXTLS_RETURN_SUCCESS on success (an empty Name gives an empty string). NOXTLS_RETURN_NULL when a pointer is NULL or out_size is 0. NOXTLS_RETURN_FAILED when the certificate is not parsed.

### `noxtls_x509_certificate_get_validity`

```c
noxtls_return_t noxtls_x509_certificate_get_validity(const x509_certificate_t *cert, int64_t *not_before, int64_t *not_after);
```

Get notBefore and notAfter as Unix time.

**Parameters:**

- `cert` (in): Parsed certificate.
- `not_before` (out): Receives notBefore in seconds since the Unix epoch (UTC).
- `not_after` (out): Receives notAfter in seconds since the Unix epoch (UTC).

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL. NOXTLS_RETURN_FAILED when the certificate is not parsed or has no validity. NOXTLS_RETURN_BAD_DATA when a time is present but malformed. On error both outputs are 0.

### `noxtls_x509_certificate_get_validity_raw`

```c
noxtls_return_t noxtls_x509_certificate_get_validity_raw(const x509_certificate_t *cert, const uint8_t **not_before, uint32_t *not_before_len, const uint8_t **not_after, uint32_t *not_after_len);
```

Get the raw ASN.1 notBefore and notAfter time strings.

Pass the result to noxtls_x509_parse_time() to format it for display.

**Parameters:**

- `cert` (in): Parsed certificate.
- `not_before` (out): Receives a pointer to the notBefore contents (UTCTime or GeneralizedTime text, not NUL-terminated), or NULL when absent. May be NULL together with not_before_len to skip. The pointer refers into the certificate DER: do not free it, and do not use it after noxtls_x509_certificate_free().
- `not_before_len` (out): Receives the notBefore length in bytes, or 0 when absent.
- `not_after` (out): Receives a pointer to the notAfter contents, or NULL when absent. May be NULL together with not_after_len to skip.
- `not_after_len` (out): Receives the notAfter length in bytes, or 0 when absent.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when cert is NULL. NOXTLS_RETURN_FAILED when the certificate is not parsed or the Validity cannot be located.

### `noxtls_x509_certificate_get_signature_algorithm`

```c
noxtls_return_t noxtls_x509_certificate_get_signature_algorithm(const x509_certificate_t *cert, const uint8_t **oid, uint32_t *oid_len);
```

Get the outer signatureAlgorithm OID.

**Parameters:**

- `cert` (in): Parsed certificate.
- `oid` (out): Receives a pointer to the OID content octets (no tag or length). The pointer refers into the certificate DER: do not free it, and do not use it after noxtls_x509_certificate_free().
- `oid_len` (out): Receives the length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL. NOXTLS_RETURN_FAILED when the certificate is not parsed or the field is absent; the outputs are then NULL and 0.

### `noxtls_x509_certificate_get_signature`

```c
noxtls_return_t noxtls_x509_certificate_get_signature(const x509_certificate_t *cert, const uint8_t **sig, uint32_t *sig_len);
```

Get the signature value.

**Parameters:**

- `cert` (in): Parsed certificate.
- `sig` (out): Receives a pointer to the signature BIT STRING contents after the unused-bits octet. The pointer refers into the certificate DER: do not free it, and do not use it after noxtls_x509_certificate_free().
- `sig_len` (out): Receives the length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL. NOXTLS_RETURN_FAILED when the certificate is not parsed or the field is absent; the outputs are then NULL and 0.

### `noxtls_x509_certificate_get_public_key_info`

```c
noxtls_return_t noxtls_x509_certificate_get_public_key_info(const x509_certificate_t *cert, const uint8_t **alg_oid, uint32_t *alg_oid_len, const uint8_t **key, uint32_t *key_len);
```

Get the SubjectPublicKeyInfo algorithm OID and raw key bytes.

**Parameters:**

- `cert` (in): Parsed certificate.
- `alg_oid` (out): Receives a pointer to the algorithm OID content octets. May be NULL together with alg_oid_len to skip. The pointer refers into the certificate DER: do not free it, and do not use it after noxtls_x509_certificate_free().
- `alg_oid_len` (out): Receives the OID length in bytes.
- `key` (out): Receives a pointer to the subjectPublicKey BIT STRING contents after the unused-bits octet: an uncompressed point for EC, an RSAPublicKey SEQUENCE for RSA, the raw key for Ed25519, Ed448 and post-quantum algorithms. May be NULL together with key_len to skip.
- `key_len` (out): Receives the key length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when cert is NULL. NOXTLS_RETURN_FAILED when the certificate is not parsed.

### `noxtls_x509_certificate_get_authority_key_id`

```c
noxtls_return_t noxtls_x509_certificate_get_authority_key_id(const x509_certificate_t *cert, const uint8_t **kid, uint32_t *kid_len);
```

Get the Authority Key Identifier.

**Parameters:**

- `cert` (in): Parsed certificate.
- `kid` (out): Receives a pointer to the keyIdentifier octets (at most X509_KEY_ID_MAX_LEN bytes). The pointer refers into the certificate DER: do not free it, and do not use it after noxtls_x509_certificate_free().
- `kid_len` (out): Receives the length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL. NOXTLS_RETURN_FAILED when the certificate is not parsed or the field is absent; the outputs are then NULL and 0.

### `noxtls_x509_certificate_get_subject_key_id`

```c
noxtls_return_t noxtls_x509_certificate_get_subject_key_id(const x509_certificate_t *cert, const uint8_t **kid, uint32_t *kid_len);
```

Get the Subject Key Identifier.

**Parameters:**

- `cert` (in): Parsed certificate.
- `kid` (out): Receives a pointer to the keyIdentifier octets (at most X509_KEY_ID_MAX_LEN bytes). The pointer refers into the certificate DER: do not free it, and do not use it after noxtls_x509_certificate_free().
- `kid_len` (out): Receives the length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL. NOXTLS_RETURN_FAILED when the certificate is not parsed or the field is absent; the outputs are then NULL and 0.

### `noxtls_x509_der_get_spki_algorithm`

```c
noxtls_return_t noxtls_x509_der_get_spki_algorithm(const uint8_t *der, uint32_t der_len, const uint8_t **oid, uint32_t *oid_len);
```

Read the public key algorithm OID straight from certificate DER.

A small ASN.1 walk with no certificate object, no heap and under 100 bytes of stack. Use it to choose a key type before committing memory to a full parse. The certificate is not validated.

**Parameters:**

- `der` (in): Certificate DER. Not retained beyond the returned pointer.
- `der_len` (in): Length of der in bytes.
- `oid` (out): Receives a pointer to the algorithm OID content octets inside der. Valid while der is.
- `oid_len` (out): Receives the OID length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL. NOXTLS_RETURN_CERT_PARSE_FAILED when the DER structure cannot be walked; the outputs are then NULL and 0.

### `noxtls_x509_certificate_parse_pem`

```c
noxtls_return_t noxtls_x509_certificate_parse_pem(x509_certificate_t *cert, const uint8_t *data, uint32_t len);
```

Parse one PEM certificate.

Decodes into a temporary heap buffer of len bytes, then behaves like noxtls_x509_certificate_parse_der(): the certificate keeps its own DER copy. Only a single certificate is accepted. For a bundle, split the text and add each certificate to a chain.

**Parameters:**

- `cert` (in, out): Initialized certificate object that receives the parsed view. Any earlier content is released first.
- `data` (in): PEM text that starts with -----BEGIN CERTIFICATE----- and ends with -----END CERTIFICATE----- (trailing white space allowed). Not retained.
- `len` (in): Length of data in bytes. At most twice NOXTLS_MAX_CERT_SIZE.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or len is 0. NOXTLS_RETURN_CERT_PARSE_FAILED when the text is too large or the DER is malformed. NOXTLS_RETURN_BAD_DATA when the banners or the Base64 body are invalid. NOXTLS_RETURN_NOT_ENOUGH_MEMORY when a buffer cannot be allocated.

### `noxtls_x509_certificate_load_file`

```c
noxtls_return_t noxtls_x509_certificate_load_file(x509_certificate_t *cert, const uint8_t *filename);
```

Read a certificate file (PEM or DER) and parse it.

Requires NOXTLS_HAVE_FILE_IO. The content is tried as DER first, then as PEM. The file is read into a temporary heap buffer; the certificate keeps its own DER copy.

**Parameters:**

- `cert` (in, out): Initialized certificate object that receives the parsed view. Any earlier content is released first.
- `filename` (in): NUL-terminated path of the file.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL. NOXTLS_RETURN_FAILED when the file cannot be opened or read, is empty or too large, or when NOXTLS_HAVE_FILE_IO is 0. NOXTLS_RETURN_NOT_ENOUGH_MEMORY when the file buffer cannot be allocated. NOXTLS_RETURN_BAD_DATA when the content parses neither as DER nor as PEM.

### `noxtls_x509_get_channel_binding_hash_algo`

```c
noxtls_return_t noxtls_x509_get_channel_binding_hash_algo(const x509_certificate_t *cert, noxtls_hash_algos_t *hash_algo);
```

Select the hash for the tls-server-end-point channel binding of a certificate (RFC 5929).

The hash is the one in the certificate signature algorithm, except that MD5 and SHA-1 are replaced by SHA-256, as RFC 5929 requires. Signature algorithms without a hash in their identifier also give SHA-256.

**Parameters:**

- `cert` (in): Parsed certificate.
- `hash_algo` (out): Receives the hash algorithm to apply to the certificate DER.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL.

### `noxtls_x509_der_get_channel_binding_hash_algo`

```c
noxtls_return_t noxtls_x509_der_get_channel_binding_hash_algo(const uint8_t *der, uint32_t der_len, noxtls_hash_algos_t *hash_algo);
```

Select the tls-server-end-point channel binding hash straight from certificate DER.

Same result as noxtls_x509_get_channel_binding_hash_algo() without a certificate object or heap.

**Parameters:**

- `der` (in): Certificate DER. Not retained.
- `der_len` (in): Length of der in bytes.
- `hash_algo` (out): Receives the hash algorithm to apply to the certificate DER.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL. NOXTLS_RETURN_CERT_PARSE_FAILED when the DER structure cannot be walked.

### `noxtls_x509_certificate_verify_signature`

```c
noxtls_return_t noxtls_x509_certificate_verify_signature(const x509_certificate_t *cert, const x509_certificate_t *issuer);
```

Verify the signature of a certificate with an issuer's public key.

Checks the cryptographic signature over the TBSCertificate only. It does not compare issuer and subject names, check validity dates, CA constraints or trust. Use the noxtls_x509_verify_*_cert_trust functions for a full path validation. Supported signature algorithms depend on the build: RSA PKCS#1 v1.5 and RSA-PSS, ECDSA, Ed25519, Ed448, ML-DSA, SLH-DSA and Falcon. ECDSA signatures must be the strict DER encoding of two minimal INTEGERs. On failure the details are available from noxtls_cert_verify_failure_get().

**Parameters:**

- `cert` (in): Parsed certificate whose signature is checked.
- `issuer` (in): Parsed certificate that holds the issuer public key. Pass cert itself to check a self-signed certificate.

**Returns:** NOXTLS_RETURN_SUCCESS when the signature is valid. NOXTLS_RETURN_NULL when a pointer is NULL. NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED when either certificate is not parsed or the signature does not verify. NOXTLS_RETURN_INVALID_ALGORITHM or NOXTLS_RETURN_NOT_SUPPORTED when the signature algorithm is unknown or its feature is not compiled in. NOXTLS_RETURN_BAD_DATA or NOXTLS_RETURN_INVALID_PARAM when the issuer key or the signature encoding is malformed.

### `noxtls_x509_certificate_check_validity`

```c
noxtls_return_t noxtls_x509_certificate_check_validity(const x509_certificate_t *cert);
```

Check that the current system time is inside the certificate validity period.

Uses the library time source. When NOXTLS_HAVE_TIME is 0 the function performs no check and returns NOXTLS_RETURN_SUCCESS; use noxtls_x509_certificate_check_validity_at() on devices that get time from the application.

**Parameters:**

- `cert` (in): Parsed certificate.

**Returns:** NOXTLS_RETURN_SUCCESS when notBefore is not in the future and notAfter is not in the past. NOXTLS_RETURN_NULL when cert is NULL. NOXTLS_RETURN_CERT_NOT_YET_VALID or NOXTLS_RETURN_CERT_EXPIRED when outside the period. NOXTLS_RETURN_BAD_DATA when a bound is missing, malformed or notBefore is later than notAfter. NOXTLS_RETURN_FAILED when the certificate is not parsed or the clock cannot be read.

### `noxtls_x509_certificate_check_validity_at`

```c
noxtls_return_t noxtls_x509_certificate_check_validity_at(const x509_certificate_t *cert, int64_t now);
```

Check the certificate validity period against an explicit time.

**Parameters:**

- `cert` (in): Parsed certificate.
- `now` (in): Reference time in seconds since the Unix epoch (UTC). Must not be negative.

**Returns:** NOXTLS_RETURN_SUCCESS when now is inside the period. NOXTLS_RETURN_NULL when cert is NULL. NOXTLS_RETURN_FAILED when the certificate is not parsed. NOXTLS_RETURN_INVALID_PARAM when now is negative. NOXTLS_RETURN_CERT_NOT_YET_VALID or NOXTLS_RETURN_CERT_EXPIRED when outside the period. NOXTLS_RETURN_BAD_DATA when a bound is missing or malformed. NOXTLS_RETURN_NOT_SUPPORTED when NOXTLS_HAVE_TIME is 0.

### `noxtls_x509_certificate_get_public_key`

```c
noxtls_return_t noxtls_x509_certificate_get_public_key(const x509_certificate_t *cert, void **key, uint32_t *key_type);
```

Extract the EC subject public key of a certificate as an ecc_key_t.

Only id-ecPublicKey keys are converted. For RSA, Ed25519, Ed448 and post-quantum keys read the raw key with noxtls_x509_certificate_get_public_key_info() or the matching structure members.

**Parameters:**

- `cert` (in): Parsed certificate.
- `key` (out): Receives a newly allocated ecc_key_t holding the public point, or NULL when the certificate has no EC key. The caller owns it: call noxtls_ecc_key_free() and then noxtls_free() on the pointer.
- `key_type` (out): Receives 2 when an EC key was returned, 0 otherwise.

**Returns:** NOXTLS_RETURN_SUCCESS on success, including the case where the certificate has no EC key (key is then NULL and key_type 0). NOXTLS_RETURN_NULL when a pointer is NULL. NOXTLS_RETURN_FAILED when the certificate is not parsed or the curve is not supported. NOXTLS_RETURN_NOT_ENOUGH_MEMORY when the key cannot be allocated. NOXTLS_RETURN_INVALID_PARAM when the point is not an uncompressed point on the curve.

### `x509_certificate_get_public_key`

```c
noxtls_return_t x509_certificate_get_public_key(const x509_certificate_t *cert, void **key, uint32_t *key_type);
```

Legacy name of noxtls_x509_certificate_get_public_key().

Kept for source compatibility. New code should call noxtls_x509_certificate_get_public_key().

**Parameters:**

- `cert` (in): Parsed certificate.
- `key` (out): Receives a newly allocated ecc_key_t holding the public point, or NULL when the certificate has no EC key. The caller owns it: call noxtls_ecc_key_free() and then noxtls_free() on the pointer.
- `key_type` (out): Receives 2 when an EC key was returned, 0 otherwise.

**Returns:** Same codes as noxtls_x509_certificate_get_public_key().

### `noxtls_x509_parse_distinguished_name`

```c
noxtls_return_t noxtls_x509_parse_distinguished_name(const uint8_t *dn_data, uint32_t dn_len, uint8_t *output, uint32_t output_size);
```

Render a DER Name as text, for example CN=device, O=Example.

Attributes are written in certificate order as short name, equals sign and value, separated by a comma and a space. Malformed input ends the rendering early without an error. The text is for display only.

**Parameters:**

- `dn_data` (in): RDNSequence contents (the Name without its outer SEQUENCE tag and length), as returned by noxtls_x509_certificate_get_subject_der().
- `dn_len` (in): Length of dn_data in bytes.
- `output` (out): Receives the NUL-terminated text. Caller-allocated. Text that does not fit is truncated.
- `output_size` (in): Capacity of output in bytes, including the NUL terminator.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or a length is 0; output is then the empty string when it can be written.

### `noxtls_x509_parse_time`

```c
noxtls_return_t noxtls_x509_parse_time(const uint8_t *time_data, uint32_t time_len, uint8_t *output, uint32_t output_size);
```

Format an ASN.1 time value as YYYY-MM-DD HH:MM:SS.

UTCTime years 00 to 49 map to 2000 to 2049 and 50 to 99 to 1950 to 1999. Input in any other form is copied as printable text, truncated to fit. The function formats only: it does not validate the calendar date.

**Parameters:**

- `time_data` (in): UTCTime (13 characters, YYMMDDHHMMSSZ) or GeneralizedTime (15 characters, YYYYMMDDHHMMSSZ) contents, not NUL-terminated, as returned by noxtls_x509_certificate_get_validity_raw().
- `time_len` (in): Length of time_data in bytes.
- `output` (out): Receives the NUL-terminated text. Caller-allocated; 20 bytes hold the formatted time.
- `output_size` (in): Capacity of output in bytes, including the NUL terminator.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or a length is 0. NOXTLS_RETURN_INVALID_PARAM when output_size is below 20 for a recognized time form. NOXTLS_RETURN_BAD_DATA for a year that cannot be represented. On error output is the empty string.

### `noxtls_x509_certificate_chain_init`

```c
noxtls_return_t noxtls_x509_certificate_chain_init(x509_certificate_chain_t *chain);
```

Initialize an empty certificate chain.

Allocates nothing: the slot array is allocated by the first add or by noxtls_x509_certificate_chain_reserve(). Do not call on a chain that already holds certificates; use noxtls_x509_certificate_chain_free().

**Parameters:**

- `chain` (out): Chain object, caller-allocated. Zeroed by this call.

**Returns:** NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_NULL when chain is NULL.

### `noxtls_x509_certificate_chain_reserve`

```c
noxtls_return_t noxtls_x509_certificate_chain_reserve(x509_certificate_chain_t *chain, uint32_t capacity);
```

Grow the slot array of a chain to a given capacity.

Allocates exactly capacity slots of sizeof(x509_certificate_t) bytes in one block, so later adds up to that count allocate only the DER copies. The count of stored certificates does not change. The array may move.

**Parameters:**

- `chain` (in, out): Initialized chain.
- `capacity` (in): Wanted total number of slots. A value not larger than the current capacity is a no-op.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when chain is NULL. NOXTLS_RETURN_FAILED when the size overflows. NOXTLS_RETURN_NOT_ENOUGH_MEMORY when the array cannot be allocated, or in static-memory builds when capacity exceeds NOXTLS_STATIC_CHAIN_CAPACITY.

### `noxtls_x509_certificate_chain_free`

```c
noxtls_return_t noxtls_x509_certificate_chain_free(x509_certificate_chain_t *chain);
```

Release every certificate of a chain and its slot array.

DER that was added in borrow mode is not freed. Safe to call twice.

**Parameters:**

- `chain` (in, out): Chain to release. Each slot is released as by noxtls_x509_certificate_free(), the slot array is freed and the structure is zeroed, so it can be reused without another init.

**Returns:** NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_NULL when chain is NULL.

### `noxtls_x509_certificate_chain_add`

```c
noxtls_return_t noxtls_x509_certificate_chain_add(x509_certificate_chain_t *chain, const x509_certificate_t *cert);
```

Append a deep copy of a parsed certificate to a chain.

The certificate is parsed again from its DER into the new slot, which gets its own heap copy of the DER. When the slot array is full it grows by NOXTLS_X509_CHAIN_INITIAL_CAPACITY slots, which may move the array: do not keep pointers to chain-&gt;certs entries across an add. For a known number of certificates call noxtls_x509_certificate_chain_reserve() first.

**Parameters:**

- `chain` (in, out): Initialized chain.
- `cert` (in): Parsed certificate to copy. The caller keeps ownership and may free it after the call.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or the length is 0. NOXTLS_RETURN_FAILED when the slot array cannot grow. Otherwise the code of the certificate parser. On error the chain is unchanged.

### `noxtls_x509_certificate_chain_add_der`

```c
noxtls_return_t noxtls_x509_certificate_chain_add_der(x509_certificate_chain_t *chain, const uint8_t *der, uint32_t der_len);
```

Parse a DER certificate directly into a new chain slot.

Cheaper than parsing into a temporary certificate and calling noxtls_x509_certificate_chain_add(): one DER copy, one parse.

**Parameters:**

- `chain` (in, out): Initialized chain.
- `der` (in): Certificate DER. Copied into the slot; the caller may free the buffer after the call.
- `der_len` (in): Length of der in bytes. At most NOXTLS_MAX_CERT_SIZE.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or the length is 0. NOXTLS_RETURN_FAILED when the slot array cannot grow. Otherwise the code of the certificate parser. On error the chain is unchanged.

### `noxtls_x509_certificate_chain_add_der_nocopy`

```c
noxtls_return_t noxtls_x509_certificate_chain_add_der_nocopy(x509_certificate_chain_t *chain, const uint8_t *der, uint32_t der_len);
```

Parse a DER certificate into a new chain slot without copying it.

Only the slot array uses heap. Intended for CA certificates in flash and for certificates inside a received TLS Certificate message.

**Parameters:**

- `chain` (in, out): Initialized chain.
- `der` (in): Certificate DER. Borrowed: it must stay valid and unchanged until the chain is freed.
- `der_len` (in): Length of der in bytes. At most NOXTLS_MAX_CERT_SIZE.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or the length is 0. NOXTLS_RETURN_FAILED when the slot array cannot grow. Otherwise the code of the certificate parser. On error the chain is unchanged.

### `noxtls_x509_certificate_chain_add_presented_der_nocopy`

```c
noxtls_return_t noxtls_x509_certificate_chain_add_presented_der_nocopy(x509_certificate_chain_t *chain, const uint8_t *der, uint32_t der_len);
```

Append a peer-presented intermediate certificate in borrow mode, with a count limit.

Used by the TLS handshake for the certificates that follow the leaf. The limit is checked before the certificate is parsed, so an oversized peer chain costs no parsing work. Heap builds reserve NOXTLS_X509_MAX_PRESENTED_CERTS slots on the first call; static-memory builds keep their fixed capacity.

**Parameters:**

- `chain` (in, out): Initialized chain.
- `der` (in): Certificate DER. Borrowed: it must stay valid and unchanged until the chain is freed.
- `der_len` (in): Length of der in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or der_len is 0. NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED when the chain already holds NOXTLS_X509_MAX_PRESENTED_CERTS certificates. NOXTLS_RETURN_FAILED when the slot array cannot be allocated. Otherwise the code of the certificate parser.

### `noxtls_x509_certificate_chain_verify`

```c
noxtls_return_t noxtls_x509_certificate_chain_verify(const x509_certificate_chain_t *chain);
```

Check that a chain is internally consistent, from leaf to a self-signed root.

For each link the function checks the issuer name, the signature, the validity period, the issuer's CA constraints and path length, and name constraints. A single-certificate chain must be self-signed. On failure the details are available from noxtls_cert_verify_failure_get().

**Parameters:**

- `chain` (in): Chain ordered leaf first: certs[0] is the end entity, each certificate is issued by the next one, and the last one is self-signed.

**Returns:** NOXTLS_RETURN_SUCCESS when every link verifies. NOXTLS_RETURN_NULL when chain is NULL. NOXTLS_RETURN_FAILED when the chain is empty. NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED when a name, signature, CA constraint or name constraint check fails. NOXTLS_RETURN_CERT_EXPIRED, NOXTLS_RETURN_CERT_NOT_YET_VALID or NOXTLS_RETURN_BAD_DATA from the validity check.

**Warning:** This function does not consult the trust store: a chain that ends in any self-signed certificate passes. It does not establish trust. Use noxtls_x509_verify_server_cert_trust(), noxtls_x509_verify_client_cert_trust() or noxtls_x509_verify_cert_with_policy() to authenticate a peer.

### `noxtls_x509_crl_init`

```c
noxtls_return_t noxtls_x509_crl_init(noxtls_x509_crl_t *crl);
```

Initialize a CRL object to the empty state.

Call once before the first parse. Do not call on a CRL that already holds parsed data: that would lose its heap copy. Use noxtls_x509_crl_free() instead.

**Parameters:**

- `crl` (out): CRL object, caller-allocated. Zeroed by this call.

**Returns:** NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_NULL when crl is NULL.

### `noxtls_x509_crl_free`

```c
void noxtls_x509_crl_free(noxtls_x509_crl_t *crl);
```

Release a CRL and every CRL linked through its next member.

Safe to call on an initialized but unparsed CRL and safe to call twice.

**Parameters:**

- `crl` (in, out): Head of the CRL list, or NULL (no effect). Each node's owned DER copy is freed and the node is zeroed. The node structures themselves belong to the caller and are not freed.

### `noxtls_x509_crl_parse_der`

```c
noxtls_return_t noxtls_x509_crl_parse_der(noxtls_x509_crl_t *crl, const uint8_t *data, uint32_t len);
```

Parse a DER CertificateList and keep one heap copy of it.

The only allocation is the DER copy. Revoked serial numbers are validated at parse time and scanned in place later. The signature is not checked here: it is checked against the issuer during path validation. Release with noxtls_x509_crl_free().

**Parameters:**

- `crl` (in, out): Initialized CRL object that receives the parsed view. Any earlier content is released first.
- `data` (in): CRL DER bytes. Copied; the caller may free or reuse the buffer after the call.
- `len` (in): Length of data in bytes. At most X509_MAX_CRL_SIZE.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or len is 0. NOXTLS_RETURN_CRL_PARSE_FAILED when the CRL is too large, malformed, or carries an unsupported critical extension, a delta CRL indicator or an unsupported issuingDistributionPoint. NOXTLS_RETURN_NOT_ENOUGH_MEMORY when the copy cannot be allocated.

### `noxtls_x509_crl_parse_der_nocopy`

```c
noxtls_return_t noxtls_x509_crl_parse_der_nocopy(noxtls_x509_crl_t *crl, const uint8_t *data, uint32_t len);
```

Parse a DER CertificateList in place, without copying it.

Uses no heap. Intended for CRLs stored in flash.

**Parameters:**

- `crl` (in, out): Initialized CRL object that receives the parsed view. Any earlier content is released first.
- `data` (in): CRL DER bytes. Borrowed: the buffer must stay valid and unchanged until noxtls_x509_crl_free().
- `len` (in): Length of data in bytes. At most X509_MAX_CRL_SIZE.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or len is 0. NOXTLS_RETURN_CRL_PARSE_FAILED when the CRL is too large or malformed.

### `noxtls_x509_crl_parse_pem`

```c
noxtls_return_t noxtls_x509_crl_parse_pem(noxtls_x509_crl_t *crl, const uint8_t *data, uint32_t len);
```

Parse a PEM CRL (X509 CRL banners).

Decodes into a temporary heap buffer of len bytes, then behaves like noxtls_x509_crl_parse_der(): the CRL keeps its own DER copy.

**Parameters:**

- `crl` (in, out): Initialized CRL object that receives the parsed view. Any earlier content is released first.
- `data` (in): PEM text with -----BEGIN X509 CRL----- and -----END X509 CRL----- banners. Not retained.
- `len` (in): Length of data in bytes. At most twice X509_MAX_CRL_SIZE.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or len is 0. NOXTLS_RETURN_CRL_PARSE_FAILED when the text is too large, the banners or Base64 are invalid, or the DER is malformed. NOXTLS_RETURN_NOT_ENOUGH_MEMORY when a buffer cannot be allocated.

### `noxtls_x509_crl_load_file`

```c
noxtls_return_t noxtls_x509_crl_load_file(noxtls_x509_crl_t *crl, const uint8_t *filename);
```

Read a CRL file (PEM or DER) and parse it.

Requires NOXTLS_HAVE_FILE_IO. The content is tried as DER first, then as PEM. The file is read into a temporary heap buffer; the CRL keeps its own DER copy.

**Parameters:**

- `crl` (in, out): Initialized CRL object that receives the parsed view. Any earlier content is released first.
- `filename` (in): NUL-terminated path of the file.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL. NOXTLS_RETURN_FAILED when the file cannot be opened or read, is empty or too large, or when NOXTLS_HAVE_FILE_IO is 0. NOXTLS_RETURN_NOT_ENOUGH_MEMORY when the file buffer cannot be allocated. Otherwise the code of the PEM parser.

### `noxtls_x509_crl_get_revoked_serial`

```c
noxtls_return_t noxtls_x509_crl_get_revoked_serial(const noxtls_x509_crl_t *crl, uint32_t index, const uint8_t **serial, uint32_t *serial_len);
```

Read one revoked serial number from a parsed CRL.

Each call walks the list from the start, so reading all entries by index costs quadratic time. Use noxtls_x509_crl_serial_is_revoked() to test one certificate.

**Parameters:**

- `crl` (in): Parsed CRL.
- `index` (in): Zero-based entry index in CRL order, less than crl-&gt;revoked_count.
- `serial` (out): Receives a pointer to the serial INTEGER contents (big-endian, may carry a leading 0x00). The pointer refers into the CRL DER; do not free it.
- `serial_len` (out): Receives the serial length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL. NOXTLS_RETURN_FAILED when the CRL is not parsed, has no entries or index is out of range.

### `noxtls_x509_crl_serial_is_revoked`

```c
int noxtls_x509_crl_serial_is_revoked(const noxtls_x509_crl_t *crl, const x509_certificate_t *cert);
```

Test whether a certificate serial number is listed on a CRL.

Compares serial numbers only, ignoring leading zero bytes. It does not check that the CRL was issued by the certificate's issuer, that its signature is valid or that it is current. Path validation with a CRL list does all of that.

**Parameters:**

- `crl` (in): Parsed CRL. Only this node is searched, not the nodes linked through next.
- `cert` (in): Parsed certificate whose serial number is looked up.

**Returns:** 1 when the serial is listed. 0 when it is not listed, or when a pointer is NULL, the CRL is not parsed or it has no entries.

### `noxtls_x509_trust_store_clear`

```c
void noxtls_x509_trust_store_clear(void);
```

Empty the global trust store.

Frees the anchors the store owns. A chain installed with noxtls_x509_trust_store_set_borrowed() is detached but not freed. After the call every verification against the global store fails closed. Not safe to call while another thread verifies against the store.

### `noxtls_x509_trust_store_has_anchors`

```c
int noxtls_x509_trust_store_has_anchors(void);
```

Report whether the global trust store holds at least one trust anchor.

**Returns:** 1 when at least one anchor is configured, 0 otherwise.

### `noxtls_x509_trust_store_set`

```c
noxtls_return_t noxtls_x509_trust_store_set(const x509_certificate_chain_t *trust_anchors);
```

Replace the global trust store with a deep copy of a chain of trust anchors.

The copy uses one allocation of count slots plus one DER copy per anchor. The previous store content is freed first, so repeated calls do not grow the heap. To avoid the copy use noxtls_x509_trust_store_set_borrowed(), noxtls_x509_trust_store_set_move() or noxtls_x509_trust_store_set_der_nocopy(). The store is process-wide and is used by the noxtls_x509_verify_*_cert_trust functions and by TLS handshakes that verify against the global store.

**Parameters:**

- `trust_anchors` (in): Trust anchors to install. NULL or an empty chain clears the store. The caller keeps ownership and may free the chain right after the call.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_FAILED when the copy cannot be allocated or an anchor does not parse. NOXTLS_RETURN_INVALID_PARAM when trust_anchors is the store itself. NOXTLS_RETURN_NOT_ENOUGH_MEMORY in static-memory builds when the count exceeds NOXTLS_STATIC_TRUST_ANCHORS_MAX. On any error the store is left empty (fail closed).

**Note:** The library has no internal locking. Verification reads the store only for the duration of the call, but set and clear free the copy that a concurrent verification may be reading. Configure the store at start-up or serialize updates with your own lock. Per-call anchors can instead be passed through noxtls_x509_verify_cert_with_policy().

### `noxtls_x509_trust_store_set_borrowed`

```c
noxtls_return_t noxtls_x509_trust_store_set_borrowed(const x509_certificate_chain_t *trust_anchors);
```

Use an application chain as the global trust store without copying it.

Uses no heap. The previous store content is released first. Clearing or replacing the store later does not free the borrowed chain; the application frees it.

**Parameters:**

- `trust_anchors` (in): Trust anchors. Borrowed: the chain and its certificates must stay valid and unchanged until the store is cleared or replaced. NULL or an empty chain clears the store.

**Returns:** NOXTLS_RETURN_SUCCESS always.

### `noxtls_x509_trust_store_set_move`

```c
noxtls_return_t noxtls_x509_trust_store_set_move(x509_certificate_chain_t *trust_anchors);
```

Move a chain of trust anchors into the global trust store.

No copy and no allocation. The store frees the certificates when it is cleared or replaced. Certificates that were added to the chain in borrow mode stay borrowed: their DER must outlive the store.

**Parameters:**

- `trust_anchors` (in, out): Chain to hand over. On return it is empty (as after init) and the store owns the certificates and the slot array. NULL or an empty chain clears the store.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_PARAM when trust_anchors is the store itself. NOXTLS_RETURN_NOT_ENOUGH_MEMORY in static-memory builds when the count exceeds NOXTLS_STATIC_TRUST_ANCHORS_MAX; the chain is then freed and the store left empty.

### `noxtls_x509_trust_store_set_der_nocopy`

```c
noxtls_return_t noxtls_x509_trust_store_set_der_nocopy(const uint8_t *const *ders, const uint32_t *lens, uint32_t count);
```

Build the global trust store from an array of DER certificates without copying them.

Each certificate is parsed in borrow mode into one allocation of count slots. This is the lowest-memory way to install CA certificates that live in flash.

**Parameters:**

- `ders` (in): Array of count pointers to certificate DER. Each DER is borrowed and must stay valid and unchanged until the store is cleared or replaced. The pointer array itself is not retained.
- `lens` (in): Array of count DER lengths in bytes. Not retained.
- `count` (in): Number of certificates. 0 clears the store.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when ders or lens is NULL and count is not 0. NOXTLS_RETURN_NOT_ENOUGH_MEMORY when the slot array cannot be allocated or count exceeds NOXTLS_STATIC_TRUST_ANCHORS_MAX in static-memory builds. Otherwise the code of the certificate parser. On any error the store is left empty.

### `noxtls_x509_cnsa2_tls_auth_certificate_is_compliant`

```c
noxtls_return_t noxtls_x509_cnsa2_tls_auth_certificate_is_compliant(const x509_certificate_t *cert, uint32_t required_eku);
```

Check a local TLS identity certificate against the CNSA 2.0 leaf profile.

A configuration-time check for the certificate a device presents. It does not build a path or consult any trust anchors.

**Parameters:**

- `cert` (in): Parsed certificate that the application intends to present.
- `required_eku` (in): X509_EKU_SERVER_AUTH or X509_EKU_CLIENT_AUTH.

**Returns:** NOXTLS_RETURN_SUCCESS when compliant. NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED when the certificate has no CRL distribution point or fails the profile. NOXTLS_RETURN_INVALID_PARAM for an invalid required_eku. NOXTLS_RETURN_NOT_SUPPORTED when ML-DSA is not compiled in.

### `noxtls_x509_cnsa2_tls_auth_chain_is_compliant`

```c
noxtls_return_t noxtls_x509_cnsa2_tls_auth_chain_is_compliant(const x509_certificate_t *leaf, const x509_certificate_chain_t *presented_chain, uint32_t required_eku);
```

Check a local TLS identity chain against the CNSA 2.0 profile.

Checks the leaf as noxtls_x509_cnsa2_tls_auth_certificate_is_compliant() does, then each CA certificate and the signature links between them. Use it when you configure a server or client identity, before any handshake.

**Parameters:**

- `leaf` (in): Parsed end-entity certificate.
- `presented_chain` (in): Intermediates that will be sent with the leaf, ordered with the leaf's issuer first. May be NULL or empty. At most NOXTLS_X509_MAX_PRESENTED_CERTS entries.
- `required_eku` (in): X509_EKU_SERVER_AUTH or X509_EKU_CLIENT_AUTH.

**Returns:** NOXTLS_RETURN_SUCCESS when compliant. NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED when a certificate fails the profile, a signature link fails or the chain is too long. NOXTLS_RETURN_INVALID_PARAM when the chain structure is inconsistent.

### `noxtls_x509_verify_server_cert_trust`

```c
noxtls_return_t noxtls_x509_verify_server_cert_trust(const x509_certificate_t *leaf, const x509_certificate_chain_t *presented_chain);
```

Verify a server certificate against the global trust store.

Builds a path from the leaf through the presented intermediates to an anchor in the global trust store and validates it per RFC 5280: signatures, validity periods (when NOXTLS_HAVE_TIME is 1), basicConstraints and path length, Key Usage, name constraints and the leaf Extended Key Usage for server authentication (X509_EKU_SERVER_AUTH). A leaf that is byte-identical to an anchor (a pinned certificate) is accepted. At most NOXTLS_X509_MAX_PATH_SIGNATURE_CHECKS signatures are verified. The host name is not checked: call noxtls_x509_certificate_matches_hostname() as well. On failure the details are available from noxtls_cert_verify_failure_get().

**Parameters:**

- `leaf` (in): Parsed end-entity certificate to verify. Borrowed for the call.
- `presented_chain` (in): Intermediate certificates sent by the peer, leaf excluded, in any order. May be NULL or empty. At most NOXTLS_X509_MAX_PRESENTED_CERTS entries. Borrowed for the call.

**Returns:** NOXTLS_RETURN_SUCCESS when a path to a trust anchor validates. NOXTLS_RETURN_NULL when leaf is NULL. NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED when no anchor is configured, no valid path exists, a path limit is exceeded or the leaf does not allow the purpose. NOXTLS_RETURN_CERT_EXPIRED or NOXTLS_RETURN_CERT_NOT_YET_VALID when a certificate on the path is outside its validity period.

### `noxtls_x509_verify_server_cert_trust_ex`

```c
noxtls_return_t noxtls_x509_verify_server_cert_trust_ex(const x509_certificate_t *leaf, const x509_certificate_chain_t *presented_chain, const noxtls_x509_crl_t *crl, noxtls_x509_verify_flags_t *flags_out);
```

Verify a server certificate against the global trust store, with optional CRL checks.

With crl NULL this is noxtls_x509_verify_server_cert_trust(). With a CRL list, every CRL whose issuer matches a certificate on the path is checked for signature and freshness and its revoked list is searched. A path level with no applicable CRL is treated as not revoked unless CRL coverage is required with noxtls_x509_set_crl_require_coverage().

**Parameters:**

- `leaf` (in): Parsed end-entity certificate to verify. Borrowed for the call.
- `presented_chain` (in): Intermediate certificates sent by the peer, leaf excluded, in any order. May be NULL or empty. At most NOXTLS_X509_MAX_PRESENTED_CERTS entries. Borrowed for the call.
- `crl` (in): Optional head of a CRL list linked through next, or NULL for no revocation check. Borrowed for the call.
- `flags_out` (out): Optional, may be NULL. Cleared first, then ORed with NOXTLS_X509_VERIFY_FLAG_* bits on failure and on success.

**Returns:** NOXTLS_RETURN_SUCCESS when a path to a trust anchor validates. NOXTLS_RETURN_NULL when leaf is NULL. NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED when no anchor is configured, no valid path exists, a path limit is exceeded or the leaf does not allow the purpose. NOXTLS_RETURN_CERT_EXPIRED or NOXTLS_RETURN_CERT_NOT_YET_VALID when a certificate on the path is outside its validity period. With a CRL list: NOXTLS_RETURN_CERT_REVOKED, NOXTLS_RETURN_CRL_EXPIRED or NOXTLS_RETURN_CRL_VERIFY_FAILED.

### `noxtls_x509_verify_client_cert_trust`

```c
noxtls_return_t noxtls_x509_verify_client_cert_trust(const x509_certificate_t *leaf, const x509_certificate_chain_t *presented_chain);
```

Verify a client certificate (mutual TLS) against the global trust store.

Builds a path from the leaf through the presented intermediates to an anchor in the global trust store and validates it per RFC 5280: signatures, validity periods (when NOXTLS_HAVE_TIME is 1), basicConstraints and path length, Key Usage, name constraints and the leaf Extended Key Usage for client authentication (X509_EKU_CLIENT_AUTH). A leaf that is byte-identical to an anchor (a pinned certificate) is accepted. At most NOXTLS_X509_MAX_PATH_SIGNATURE_CHECKS signatures are verified. The host name is not checked: call noxtls_x509_certificate_matches_hostname() as well. On failure the details are available from noxtls_cert_verify_failure_get().

**Parameters:**

- `leaf` (in): Parsed end-entity certificate to verify. Borrowed for the call.
- `presented_chain` (in): Intermediate certificates sent by the peer, leaf excluded, in any order. May be NULL or empty. At most NOXTLS_X509_MAX_PRESENTED_CERTS entries. Borrowed for the call.

**Returns:** NOXTLS_RETURN_SUCCESS when a path to a trust anchor validates. NOXTLS_RETURN_NULL when leaf is NULL. NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED when no anchor is configured, no valid path exists, a path limit is exceeded or the leaf does not allow the purpose. NOXTLS_RETURN_CERT_EXPIRED or NOXTLS_RETURN_CERT_NOT_YET_VALID when a certificate on the path is outside its validity period.

### `noxtls_x509_verify_client_cert_trust_ex`

```c
noxtls_return_t noxtls_x509_verify_client_cert_trust_ex(const x509_certificate_t *leaf, const x509_certificate_chain_t *presented_chain, const noxtls_x509_crl_t *crl, noxtls_x509_verify_flags_t *flags_out);
```

Verify a client certificate against the global trust store, with optional CRL checks.

Client-authentication counterpart of noxtls_x509_verify_server_cert_trust_ex().

**Parameters:**

- `leaf` (in): Parsed end-entity certificate to verify. Borrowed for the call.
- `presented_chain` (in): Intermediate certificates sent by the peer, leaf excluded, in any order. May be NULL or empty. At most NOXTLS_X509_MAX_PRESENTED_CERTS entries. Borrowed for the call.
- `crl` (in): Optional head of a CRL list linked through next, or NULL for no revocation check. Borrowed for the call.
- `flags_out` (out): Optional, may be NULL. Cleared first, then ORed with NOXTLS_X509_VERIFY_FLAG_* bits on failure and on success.

**Returns:** NOXTLS_RETURN_SUCCESS when a path to a trust anchor validates. NOXTLS_RETURN_NULL when leaf is NULL. NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED when no anchor is configured, no valid path exists, a path limit is exceeded or the leaf does not allow the purpose. NOXTLS_RETURN_CERT_EXPIRED or NOXTLS_RETURN_CERT_NOT_YET_VALID when a certificate on the path is outside its validity period. With a CRL list: NOXTLS_RETURN_CERT_REVOKED, NOXTLS_RETURN_CRL_EXPIRED or NOXTLS_RETURN_CRL_VERIFY_FAILED.

### `noxtls_x509_verify_cert_with_policy`

```c
noxtls_return_t noxtls_x509_verify_cert_with_policy(const x509_certificate_t *leaf, const x509_certificate_chain_t *presented_chain, const noxtls_x509_verify_policy_t *policy, noxtls_x509_verify_flags_t *flags_out);
```

Verify a certificate against caller-supplied trust anchors and leaf constraints.

Same path building as the global-store functions, but the anchors come from policy-&gt;trust_anchors, so several trust domains can coexist and no global state is read. Fails closed with NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED when the policy has no anchors. With NOXTLS_X509_TIME_EXPLICIT, certificate and CRL times are compared with policy-&gt;verify_time. The host name is not checked.

**Parameters:**

- `leaf` (in): Parsed end-entity certificate to verify. Borrowed for the call.
- `presented_chain` (in): Intermediate certificates sent by the peer, leaf excluded, in any order. May be NULL or empty. At most NOXTLS_X509_MAX_PRESENTED_CERTS entries. Borrowed for the call.
- `policy` (in): Verification policy: trust anchors (required, not empty), optional CRL list, required Extended Key Usage and Key Usage, time mode and time. Borrowed for the call; everything it points to must stay valid during the call.
- `flags_out` (out): Optional, may be NULL. Cleared first, then ORed with NOXTLS_X509_VERIFY_FLAG_* bits on failure and on success.

**Returns:** NOXTLS_RETURN_SUCCESS when a path to a trust anchor validates. NOXTLS_RETURN_NULL when leaf is NULL. NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED when no anchor is configured, no valid path exists, a path limit is exceeded or the leaf does not allow the purpose. NOXTLS_RETURN_CERT_EXPIRED or NOXTLS_RETURN_CERT_NOT_YET_VALID when a certificate on the path is outside its validity period. With a CRL list: NOXTLS_RETURN_CERT_REVOKED, NOXTLS_RETURN_CRL_EXPIRED or NOXTLS_RETURN_CRL_VERIFY_FAILED. NOXTLS_RETURN_NULL also when policy is NULL. NOXTLS_RETURN_INVALID_PARAM when time_mode is not a valid value or a CRL list is combined with NOXTLS_X509_TIME_DEFERRED.

### `noxtls_x509_verify_cnsa2_tls_peer_cert_with_policy`

```c
noxtls_return_t noxtls_x509_verify_cnsa2_tls_peer_cert_with_policy(const x509_certificate_t *leaf, const x509_certificate_chain_t *presented_chain, const noxtls_x509_verify_policy_t *policy, noxtls_x509_verify_flags_t *flags_out);
```

Verify a TLS peer certificate under the CNSA 2.0 profile.

A TLS-specific gate on top of the normal RFC 5280 path builder. It requires non-empty caller-supplied anchors, a Key Usage extension with digitalSignature on the leaf, and a current, applicable CRL for every non-anchor certificate. The selected path and the CRL signatures must use ML-DSA-87 with the CNSA 2.0 and RFC 9881 algorithm identifier rules. The path builder selects a signature-valid path first; if that path fails the profile or the CRL gate the call fails closed without trying alternate cross-signed paths.

**Parameters:**

- `leaf` (in): Parsed end-entity certificate to verify. Borrowed for the call.
- `presented_chain` (in): Intermediate certificates sent by the peer, leaf excluded, in any order. May be NULL or empty. At most NOXTLS_X509_MAX_PRESENTED_CERTS entries. Borrowed for the call.
- `policy` (in): Verification policy. required_eku must be exactly X509_EKU_SERVER_AUTH or X509_EKU_CLIENT_AUTH, time_mode must be NOXTLS_X509_TIME_EXPLICIT and crl must not be NULL. Borrowed for the call.
- `flags_out` (out): Optional, may be NULL. Cleared first, then ORed with NOXTLS_X509_VERIFY_FLAG_* bits on failure and on success.

**Returns:** NOXTLS_RETURN_SUCCESS when the path validates and meets the profile. NOXTLS_RETURN_NULL when leaf or policy is NULL. NOXTLS_RETURN_INVALID_PARAM when the policy does not meet the requirements above. NOXTLS_RETURN_NOT_SUPPORTED when ML-DSA is not compiled in. NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED, NOXTLS_RETURN_CRL_VERIFY_FAILED and the other path validation codes otherwise.

### `noxtls_x509_private_key_init`

```c
noxtls_return_t noxtls_x509_private_key_init(x509_private_key_t *key);
```

Initialize a private key object to the empty state.

Call once before the first parse. Do not call on an object that already holds a key: use noxtls_x509_private_key_free(), which wipes the secret material.

**Parameters:**

- `key` (out): Private key object, caller-allocated. Zeroed by this call.

**Returns:** NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_NULL when key is NULL.

### `noxtls_x509_private_key_free`

```c
noxtls_return_t noxtls_x509_private_key_free(x509_private_key_t *key);
```

Wipe and release a private key object.

Safe on an initialized but unparsed key and safe to call twice. Pointers returned by noxtls_x509_private_key_get_eddsa_seed() and noxtls_x509_private_key_get_pqc_secret() become invalid.

**Parameters:**

- `key` (in, out): Key to release. Every component buffer is zeroed and freed and the structure is zeroed. The structure itself belongs to the caller.

**Returns:** NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_NULL when key is NULL.

### `noxtls_x509_private_key_parse_der_with_password`

```c
noxtls_return_t noxtls_x509_private_key_parse_der_with_password(x509_private_key_t *key, const uint8_t *data, uint32_t len, const uint8_t *password, uint32_t password_len);
```

Parse a DER private key that may be an encrypted PKCS#8 key.

Encrypted keys must use PBES2 with PBKDF2 (HMAC-SHA-1) and AES-128-CBC or AES-256-CBC, and need NOXTLS_FEATURE_AES_CBC. An unencrypted key is parsed as by noxtls_x509_private_key_parse_der() and the password is ignored. Key material is copied into heap buffers owned by the object. Call noxtls_x509_private_key_free() in every case, including after a failed parse, to wipe and release it.

**Parameters:**

- `key` (in, out): Initialized private key object that receives the parsed key.
- `data` (in): Key DER, plain or PKCS#8 EncryptedPrivateKeyInfo. Copied.
- `len` (in): Length of data in bytes. At most X509_MAX_PRIVATE_KEY_SIZE.
- `password` (in): Password bytes, or NULL when the key is not encrypted. Not retained.
- `password_len` (in): Length of password in bytes, without any NUL terminator.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when key or data is NULL or len is 0. NOXTLS_RETURN_FAILED when the input is too large, the format is not supported, the password is wrong or missing, or the encryption scheme is not supported. NOXTLS_RETURN_NOT_ENOUGH_MEMORY when a buffer cannot be allocated.

### `noxtls_x509_private_key_parse_der`

```c
noxtls_return_t noxtls_x509_private_key_parse_der(x509_private_key_t *key, const uint8_t *data, uint32_t len);
```

Parse an unencrypted DER private key.

The format is detected from the content. On success key-&gt;key_type and key-&gt;format describe what was found. Key material is copied into heap buffers owned by the object. Call noxtls_x509_private_key_free() in every case, including after a failed parse, to wipe and release it.

**Parameters:**

- `key` (in, out): Initialized private key object that receives the parsed key.
- `data` (in): Key DER: PKCS#1 RSAPrivateKey, SEC1 ECPrivateKey, or PKCS#8 PrivateKeyInfo (RSA, EC, Ed25519, Ed448 and, when compiled in, ML-DSA, SLH-DSA and Falcon). Copied; the caller should wipe its buffer after the call.
- `len` (in): Length of data in bytes. At most X509_MAX_PRIVATE_KEY_SIZE.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or len is 0. NOXTLS_RETURN_FAILED when the input is too large, is not a supported key format, or is an encrypted PKCS#8 key (key-&gt;encrypted is then 1). NOXTLS_RETURN_NOT_ENOUGH_MEMORY when a buffer cannot be allocated.

### `noxtls_x509_private_key_parse_pem`

```c
noxtls_return_t noxtls_x509_private_key_parse_pem(x509_private_key_t *key, const uint8_t *data, uint32_t len);
```

Parse an unencrypted PEM private key.

The Base64 body is decoded into a temporary heap buffer that is wiped before it is freed, then parsed as by noxtls_x509_private_key_parse_der(). For ENCRYPTED PRIVATE KEY use noxtls_x509_private_key_parse_pem_with_password(). Key material is copied into heap buffers owned by the object. Call noxtls_x509_private_key_free() in every case, including after a failed parse, to wipe and release it.

**Parameters:**

- `key` (in, out): Initialized private key object that receives the parsed key.
- `data` (in): PEM text with RSA PRIVATE KEY, EC PRIVATE KEY or PRIVATE KEY banners. Text before the begin banner is ignored. Not retained.
- `len` (in): Length of data in bytes. At most twice X509_MAX_PRIVATE_KEY_SIZE.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or len is 0. NOXTLS_RETURN_FAILED when no supported banner is found, the Base64 body is invalid, the key is encrypted or the DER is not a supported key. NOXTLS_RETURN_NOT_ENOUGH_MEMORY when a buffer cannot be allocated.

### `noxtls_x509_private_key_parse_pem_with_password`

```c
noxtls_return_t noxtls_x509_private_key_parse_pem_with_password(x509_private_key_t *key, const uint8_t *data, uint32_t len, const uint8_t *password, uint32_t password_len);
```

Parse a PEM private key that may be encrypted.

See noxtls_x509_private_key_parse_der_with_password() for the supported encryption schemes. Key material is copied into heap buffers owned by the object. Call noxtls_x509_private_key_free() in every case, including after a failed parse, to wipe and release it.

**Parameters:**

- `key` (in, out): Initialized private key object that receives the parsed key.
- `data` (in): PEM text with ENCRYPTED PRIVATE KEY, RSA PRIVATE KEY, EC PRIVATE KEY or PRIVATE KEY banners. Not retained.
- `len` (in): Length of data in bytes. At most twice X509_MAX_PRIVATE_KEY_SIZE.
- `password` (in): Password bytes, or NULL when the key is not encrypted. Not retained.
- `password_len` (in): Length of password in bytes, without any NUL terminator.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when key or data is NULL or len is 0. NOXTLS_RETURN_FAILED when no supported banner is found, the Base64 body is invalid, the password is wrong or missing, or the key format or encryption scheme is not supported. NOXTLS_RETURN_NOT_ENOUGH_MEMORY when a buffer cannot be allocated.

### `noxtls_x509_private_key_load_file`

```c
noxtls_return_t noxtls_x509_private_key_load_file(x509_private_key_t *key, const uint8_t *filename);
```

Read an unencrypted private key file (PEM or DER) and parse it.

Requires NOXTLS_HAVE_FILE_IO. The file content is held in a temporary heap buffer that is wiped before it is freed. Encrypted keys are not supported by this function: read the file yourself and call noxtls_x509_private_key_parse_pem_with_password(). Key material is copied into heap buffers owned by the object. Call noxtls_x509_private_key_free() in every case, including after a failed parse, to wipe and release it.

**Parameters:**

- `key` (in, out): Initialized private key object that receives the parsed key.
- `filename` (in): NUL-terminated path of the file.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL. NOXTLS_RETURN_FAILED when the file cannot be opened or read, is empty or too large, or when NOXTLS_HAVE_FILE_IO is 0. NOXTLS_RETURN_NOT_ENOUGH_MEMORY when the file buffer cannot be allocated. NOXTLS_RETURN_BAD_DATA when the content parses neither as DER nor as PEM.

### `noxtls_x509_private_key_to_rsa_key`

```c
noxtls_return_t noxtls_x509_private_key_to_rsa_key(const x509_private_key_t *key, void *rsa_key);
```

Convert a parsed RSA private key to an rsa_key_t for the RSA functions.

The key components are checked for consistency (n equals p times q, CRT exponents and coefficient) before success is returned. The rsa_key_t holds its own copy: the x509_private_key_t may be freed afterwards.

**Parameters:**

- `key` (in): Parsed private key of type X509_PRIVATE_KEY_RSA.
- `rsa_key` (out): Pointer to a caller-allocated rsa_key_t (declared void pointer so the header does not depend on the RSA header). The function initializes it for the key size and copies n, e, d and the CRT components. Release with noxtls_rsa_key_free().

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL. NOXTLS_RETURN_FAILED when the key is not a parsed RSA key, a component is missing, or the RSA key cannot be initialized. NOXTLS_RETURN_BAD_DATA when the modulus size is not 1024, 2048, 3072 or 4096 bits or the components are inconsistent. NOXTLS_RETURN_NOT_SUPPORTED when RSA is not compiled in.

### `noxtls_x509_private_key_to_ecc_key`

```c
noxtls_return_t noxtls_x509_private_key_to_ecc_key(const x509_private_key_t *key, ecc_key_t *ecc_key);
```

Convert a parsed EC private key to an ecc_key_t for ECDSA and ECDH.

The curve is taken from the key's curve OID. A key without a curve OID is rejected: the function never assumes P-256. The ecc_key_t holds its own copy: the x509_private_key_t may be freed afterwards.

**Parameters:**

- `key` (in): Parsed private key of type X509_PRIVATE_KEY_ECC with a named curve.
- `ecc_key` (out): Caller-allocated ecc_key_t. The function initializes it for the curve and copies the private scalar and, when available, the public point. Release with noxtls_ecc_key_free().

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL. NOXTLS_RETURN_FAILED when the key is not a parsed EC key or has no private scalar. NOXTLS_RETURN_BAD_DATA when the key carries no curve identifier or the scalar does not fit the curve. Otherwise the code of the curve lookup or key initialization.

### `noxtls_x509_private_key_sign_data`

```c
noxtls_return_t noxtls_x509_private_key_sign_data(const uint8_t *key, uint32_t key_len, const uint8_t *data, uint32_t data_len, noxtls_hash_algos_t hash_algo, uint8_t *out_der, uint32_t out_max, uint32_t *out_len);
```

Sign data with a private key supplied as DER or PEM.

The signature format follows X.509 usage: ECDSA gives a DER SEQUENCE of two INTEGERs, RSA gives a PKCS#1 v1.5 signature of modulus size, Ed25519 and Ed448 give the raw PureEdDSA signature, and post-quantum algorithms give their raw signature. This is the signer used by the certificate and CSR generators. ECDSA signing draws its nonce from the library DRBG, which must be seeded.

**Parameters:**

- `key` (in): Private key bytes, DER or PEM, unencrypted. Parsed for this call only and wiped afterwards. Not retained.
- `key_len` (in): Length of key in bytes.
- `data` (in): Message to sign. The function hashes it itself where the algorithm needs a hash: pass the message, not a digest.
- `data_len` (in): Length of data in bytes.
- `hash_algo` (in): Hash for ECDSA and RSA signatures, for example NOXTLS_HASH_SHA_256. Ignored for Ed25519, Ed448, ML-DSA, SLH-DSA and Falcon.
- `out_der` (out): Receives the signature. Caller-allocated, out_max bytes.
- `out_max` (in): Capacity of out_der in bytes. Needs the full signature size: up to 2 times the curve size plus 9 for ECDSA, the modulus size for RSA, 64 for Ed25519, 114 for Ed448, and the parameter-set signature size for post-quantum keys.
- `out_len` (out): Receives the signature length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL. NOXTLS_RETURN_FAILED when out_max is too small or the key cannot be parsed or used. NOXTLS_RETURN_NOT_SUPPORTED when the key algorithm is not compiled in. Otherwise the code of the signing primitive.

### `noxtls_x509_private_key_get_eddsa_seed`

```c
const uint8_t *noxtls_x509_private_key_get_eddsa_seed(const x509_private_key_t *key, uint32_t *out_len);
```

Get the raw seed of a parsed Ed25519 or Ed448 private key.

The seed is the private key in the RFC 8032 sense and can be passed to noxtls_ed25519_sign() or noxtls_ed448_sign().

**Parameters:**

- `key` (in): Parsed private key.
- `out_len` (out): Receives the seed length in bytes: 32 for Ed25519, 57 for Ed448, 0 when no seed is returned.

**Returns:** Pointer to the seed inside the key object, or NULL when key or out_len is NULL, the key is not an EdDSA key, or the algorithm is not compiled in. The pointer is valid until noxtls_x509_private_key_free(); do not free it.

### `noxtls_x509_private_key_get_pqc_secret`

```c
const uint8_t *noxtls_x509_private_key_get_pqc_secret(const x509_private_key_t *key, uint32_t *out_len, uint32_t *out_param);
```

Get the raw secret key of a parsed ML-DSA, SLH-DSA or Falcon private key.

**Parameters:**

- `key` (in): Parsed private key.
- `out_len` (out): Receives the secret key length in bytes, 0 when no key is returned.
- `out_param` (out): Receives the parameter set value. Cast it to noxtls_mldsa_param_t, noxtls_slhdsa_param_t or noxtls_falcon_param_t according to key-&gt;key_type.

**Returns:** Pointer to the secret key bytes inside the key object (the expanded form defined by FIPS 204 or FIPS 205), or NULL when a pointer is NULL or the key is not a post-quantum key. The pointer is valid until noxtls_x509_private_key_free(); do not free it.

### `x509_private_key_to_ecc_key`

```c
noxtls_return_t x509_private_key_to_ecc_key(const x509_private_key_t *key, void *ecc_key);
```

Legacy name of noxtls_x509_private_key_to_ecc_key() with an untyped output pointer.

Kept for source compatibility. New code should call noxtls_x509_private_key_to_ecc_key().

**Parameters:**

- `key` (in): Parsed private key of type X509_PRIVATE_KEY_ECC.
- `ecc_key` (out): Pointer to a caller-allocated ecc_key_t.

**Returns:** Same codes as noxtls_x509_private_key_to_ecc_key().

### `noxtls_x509_debug_print_oid`

```c
void noxtls_x509_debug_print_oid(const uint8_t *label, const uint8_t *oid_bytes, uint32_t oid_bytes_len);
```

Print a labelled OID in dotted-decimal form through the library debug output.

**Parameters:**

- `label` (in): NUL-terminated label printed before the OID, or NULL.
- `oid_bytes` (in): OID content octets (no tag or length). NULL prints nothing.
- `oid_bytes_len` (in): Length of oid_bytes in bytes.

### `noxtls_x509_debug_print_hex`

```c
void noxtls_x509_debug_print_hex(const uint8_t *label, const uint8_t *data, uint32_t len, uint8_t verbose);
```

Print a labelled hex dump through the library debug output.

**Parameters:**

- `label` (in): NUL-terminated label printed before the bytes, or NULL.
- `data` (in): Bytes to print. NULL prints nothing.
- `len` (in): Length of data in bytes.
- `verbose` (in): Non-zero prints all bytes, 16 per line. 0 prints at most the first 32 bytes.

### `noxtls_x509_certificate_debug_print`

```c
noxtls_return_t noxtls_x509_certificate_debug_print(x509_certificate_t *cert, uint8_t verbose);
```

Print the fields of a parsed certificate through the library debug output.

Output goes through noxtls_debug_printf() and is empty in builds where debug printing is compiled out. Uses about 256 bytes of stack for name rendering.

**Parameters:**

- `cert` (in): Parsed certificate. Not modified.
- `verbose` (in): 0 for a summary, non-zero to also dump key, extension and signature bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when cert is NULL. NOXTLS_RETURN_FAILED when the certificate is not parsed.

### `noxtls_x509_private_key_debug_print`

```c
noxtls_return_t noxtls_x509_private_key_debug_print(x509_private_key_t *key, uint8_t verbose);
```

Print the type and sizes of a parsed private key through the library debug output.

**Parameters:**

- `key` (in): Parsed private key. Not modified.
- `verbose` (in): 0 for a summary, non-zero to also dump key component bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when key is NULL. NOXTLS_RETURN_FAILED when the key is not parsed.

**Warning:** With verbose set, secret key material is written to the debug output. Use only on a development bench.

### `noxtls_x509_certificate_write_der`

```c
noxtls_return_t noxtls_x509_certificate_write_der(const x509_certificate_t *cert, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

Copy the DER encoding of a parsed certificate to a buffer.

The bytes are the ones that were parsed, so the output is identical to the input of the parser.

**Parameters:**

- `cert` (in): Parsed certificate.
- `out` (out): Receives the certificate DER. Caller-allocated.
- `out_max` (in): Capacity of out in bytes. Must be at least cert-&gt;raw_data_len.
- `out_len` (out): Receives the DER length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL. NOXTLS_RETURN_FAILED when the certificate holds no DER or out_max is too small.

### `noxtls_x509_certificate_write_pem`

```c
noxtls_return_t noxtls_x509_certificate_write_pem(const x509_certificate_t *cert, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

Encode a parsed certificate as PEM text.

**Parameters:**

- `cert` (in): Parsed certificate.
- `out` (out): Receives the PEM text followed by a NUL terminator. Caller-allocated.
- `out_max` (in): Capacity of out in bytes, including the NUL terminator. Use noxtls_certificate_pem_buffer_size(cert-&gt;raw_data_len).
- `out_len` (out): Receives the PEM text length in bytes, not counting the NUL terminator.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL. NOXTLS_RETURN_FAILED when the certificate holds no DER or the PEM text plus NUL does not fit in out_max.

### `noxtls_x509_dn_from_cn`

```c
noxtls_return_t noxtls_x509_dn_from_cn(const uint8_t *cn, uint8_t *out, uint32_t out_max, uint32_t *out_len);
```

Build a DER Name that contains a single commonName attribute.

The result can be passed as issuer_der or subject_der to the certificate and CSR generators.

**Parameters:**

- `cn` (in): NUL-terminated common name. Encoded as a PrintableString without checking the character set.
- `out` (out): Receives the complete DER Name (SEQUENCE included). Caller-allocated.
- `out_max` (in): Capacity of out in bytes. The common name length plus 48 bytes is enough.
- `out_len` (out): Receives the Name length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or out_max is 0. NOXTLS_RETURN_FAILED when out_max is too small.

### `noxtls_x509_certificate_generate_self_signed`

```c
noxtls_return_t noxtls_x509_certificate_generate_self_signed( const uint8_t *serial, uint32_t serial_len, const uint8_t *issuer_der, uint32_t issuer_len, const uint8_t *subject_der, uint32_t subject_len, const uint8_t *not_before_utc, const uint8_t *not_after_utc, const uint8_t *subject_pk_oid, uint32_t subject_pk_oid_len, const uint8_t *subject_pk, uint32_t subject_pk_len, const uint8_t *sig_oid, uint32_t sig_oid_len, const uint8_t *sign_key, uint32_t sign_key_len, noxtls_hash_algos_t hash_algo, uint8_t *out_der, uint32_t out_max, uint32_t *out_len);
```

Generate and sign an X.509 v3 certificate without extensions.

Produces an X.509 v3 certificate with no heap workspace. The function signs with sign_key and does not check that it corresponds to subject_pk or that issuer and subject are equal: pass the same name twice and the subject's own key for a self-signed certificate, or a CA name and CA key to issue a certificate for another subject. Available when NOXTLS_HAVE_CERT_WRITE is 1. The SubjectPublicKeyInfo AlgorithmIdentifier is written without explicit parameters (PKCS#1 RSA identifiers get the required NULL). For an EC key use noxtls_x509_certificate_generate_self_signed_ex(), which takes the namedCurve parameter.

**Parameters:**

- `serial` (in): Serial number, unsigned big-endian. Must be positive and at most 20 bytes once DER-encoded.
- `serial_len` (in): Length of serial in bytes.
- `issuer_der` (in): Issuer Name as a complete DER Name (SEQUENCE included), for example from noxtls_x509_dn_from_cn().
- `issuer_len` (in): Length of issuer_der in bytes.
- `subject_der` (in): Subject Name as a complete DER Name.
- `subject_len` (in): Length of subject_der in bytes.
- `not_before_utc` (in): notBefore as NUL-terminated UTCTime text, YYMMDDHHMMSSZ.
- `not_after_utc` (in): notAfter as NUL-terminated UTCTime text, YYMMDDHHMMSSZ. UTCTime covers years 1950 to 2049.
- `subject_pk_oid` (in): Subject public key algorithm OID content octets (no tag or length).
- `subject_pk_oid_len` (in): Length of subject_pk_oid in bytes.
- `subject_pk` (in): Raw subject public key that becomes the subjectPublicKey BIT STRING contents: uncompressed point for EC, RSAPublicKey DER for RSA, raw key for Ed25519, Ed448 and post-quantum keys.
- `subject_pk_len` (in): Length of subject_pk in bytes.
- `sig_oid` (in): Signature algorithm OID content octets, for example ecdsa-with-SHA256. Must agree with the type of sign_key and with hash_algo.
- `sig_oid_len` (in): Length of sig_oid in bytes.
- `sign_key` (in): Signing private key, DER or PEM, unencrypted. Parsed for this call only. Not retained.
- `sign_key_len` (in): Length of sign_key in bytes.
- `hash_algo` (in): Hash for ECDSA and RSA signatures. Ignored for Ed25519, Ed448 and post-quantum keys.
- `out_der` (out): Receives the certificate DER. Caller-allocated. The certificate is built and signed in place in this buffer.
- `out_max` (in): Capacity of out_der in bytes. Must cover the finished certificate plus 32 bytes of encoding slack.
- `out_len` (out): Receives the certificate length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a required pointer is NULL or a required length is 0. NOXTLS_RETURN_INVALID_PARAM when the serial number is zero or longer than 20 bytes. NOXTLS_RETURN_FAILED when out_max is too small or signing fails.

### `noxtls_x509_certificate_generate_self_signed_ex`

```c
noxtls_return_t noxtls_x509_certificate_generate_self_signed_ex( const uint8_t *serial, uint32_t serial_len, const uint8_t *issuer_der, uint32_t issuer_len, const uint8_t *subject_der, uint32_t subject_len, const uint8_t *not_before_utc, const uint8_t *not_after_utc, const uint8_t *subject_pk_oid, uint32_t subject_pk_oid_len, const uint8_t *subject_pk_params, uint32_t subject_pk_params_len, const uint8_t *subject_pk, uint32_t subject_pk_len, const uint8_t *sig_oid, uint32_t sig_oid_len, const uint8_t *sign_key, uint32_t sign_key_len, noxtls_hash_algos_t hash_algo, uint8_t *out_der, uint32_t out_max, uint32_t *out_len);
```

Generate and sign an X.509 v3 certificate with explicit public key algorithm parameters.

Produces an X.509 v3 certificate with no heap workspace. The function signs with sign_key and does not check that it corresponds to subject_pk or that issuer and subject are equal: pass the same name twice and the subject's own key for a self-signed certificate, or a CA name and CA key to issue a certificate for another subject. Available when NOXTLS_HAVE_CERT_WRITE is 1. No extensions are written.

**Parameters:**

- `serial` (in): Serial number, unsigned big-endian. Must be positive and at most 20 bytes once DER-encoded.
- `serial_len` (in): Length of serial in bytes.
- `issuer_der` (in): Issuer Name as a complete DER Name (SEQUENCE included), for example from noxtls_x509_dn_from_cn().
- `issuer_len` (in): Length of issuer_der in bytes.
- `subject_der` (in): Subject Name as a complete DER Name.
- `subject_len` (in): Length of subject_der in bytes.
- `not_before_utc` (in): notBefore as NUL-terminated UTCTime text, YYMMDDHHMMSSZ.
- `not_after_utc` (in): notAfter as NUL-terminated UTCTime text, YYMMDDHHMMSSZ. UTCTime covers years 1950 to 2049.
- `subject_pk_oid` (in): Subject public key algorithm OID content octets (no tag or length).
- `subject_pk_oid_len` (in): Length of subject_pk_oid in bytes.
- `subject_pk_params` (in): DER-encoded AlgorithmIdentifier parameters for the subject key, or NULL. For EC keys pass the namedCurve OID TLV, for example 06 08 2A 86 48 CE 3D 03 01 07 for prime256v1. Pass NULL for Ed25519, Ed448, ML-DSA, SLH-DSA and RSA.
- `subject_pk_params_len` (in): Length of subject_pk_params in bytes, 0 with NULL.
- `subject_pk` (in): Raw subject public key that becomes the subjectPublicKey BIT STRING contents: uncompressed point for EC, RSAPublicKey DER for RSA, raw key for Ed25519, Ed448 and post-quantum keys.
- `subject_pk_len` (in): Length of subject_pk in bytes.
- `sig_oid` (in): Signature algorithm OID content octets, for example ecdsa-with-SHA256. Must agree with the type of sign_key and with hash_algo.
- `sig_oid_len` (in): Length of sig_oid in bytes.
- `sign_key` (in): Signing private key, DER or PEM, unencrypted. Parsed for this call only. Not retained.
- `sign_key_len` (in): Length of sign_key in bytes.
- `hash_algo` (in): Hash for ECDSA and RSA signatures. Ignored for Ed25519, Ed448 and post-quantum keys.
- `out_der` (out): Receives the certificate DER. Caller-allocated. The certificate is built and signed in place in this buffer.
- `out_max` (in): Capacity of out_der in bytes. Must cover the finished certificate plus 32 bytes of encoding slack.
- `out_len` (out): Receives the certificate length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a required pointer is NULL or a required length is 0. NOXTLS_RETURN_INVALID_PARAM when the serial number is zero or longer than 20 bytes. NOXTLS_RETURN_FAILED when out_max is too small or signing fails.

### `noxtls_x509_certificate_generate_self_signed_with_extensions`

```c
noxtls_return_t noxtls_x509_certificate_generate_self_signed_with_extensions( const uint8_t *serial, uint32_t serial_len, const uint8_t *issuer_der, uint32_t issuer_len, const uint8_t *subject_der, uint32_t subject_len, const uint8_t *not_before_utc, const uint8_t *not_after_utc, const uint8_t *subject_pk_oid, uint32_t subject_pk_oid_len, const uint8_t *subject_pk, uint32_t subject_pk_len, const uint8_t *sig_oid, uint32_t sig_oid_len, const uint8_t *sign_key, uint32_t sign_key_len, noxtls_hash_algos_t hash_algo, const uint8_t * const *san_dns, uint32_t san_dns_count, uint16_t key_usage_bits, uint8_t *out_der, uint32_t out_max, uint32_t *out_len);
```

Generate and sign an X.509 v3 certificate with SAN and Key Usage extensions.

Produces an X.509 v3 certificate with no heap workspace. The function signs with sign_key and does not check that it corresponds to subject_pk or that issuer and subject are equal: pass the same name twice and the subject's own key for a self-signed certificate, or a CA name and CA key to issue a certificate for another subject. Available when NOXTLS_HAVE_CERT_WRITE is 1. For an EC subject key the namedCurve parameter is taken from sign_key, so sign_key must then be an EC key on the same curve as the subject key. No basicConstraints or Extended Key Usage is written; use the _ex variant for those.

**Parameters:**

- `serial` (in): Serial number, unsigned big-endian. Must be positive and at most 20 bytes once DER-encoded.
- `serial_len` (in): Length of serial in bytes.
- `issuer_der` (in): Issuer Name as a complete DER Name (SEQUENCE included), for example from noxtls_x509_dn_from_cn().
- `issuer_len` (in): Length of issuer_der in bytes.
- `subject_der` (in): Subject Name as a complete DER Name.
- `subject_len` (in): Length of subject_der in bytes.
- `not_before_utc` (in): notBefore as NUL-terminated UTCTime text, YYMMDDHHMMSSZ.
- `not_after_utc` (in): notAfter as NUL-terminated UTCTime text, YYMMDDHHMMSSZ. UTCTime covers years 1950 to 2049.
- `subject_pk_oid` (in): Subject public key algorithm OID content octets (no tag or length).
- `subject_pk_oid_len` (in): Length of subject_pk_oid in bytes.
- `subject_pk` (in): Raw subject public key that becomes the subjectPublicKey BIT STRING contents: uncompressed point for EC, RSAPublicKey DER for RSA, raw key for Ed25519, Ed448 and post-quantum keys.
- `subject_pk_len` (in): Length of subject_pk in bytes.
- `sig_oid` (in): Signature algorithm OID content octets, for example ecdsa-with-SHA256. Must agree with the type of sign_key and with hash_algo.
- `sig_oid_len` (in): Length of sig_oid in bytes.
- `sign_key` (in): Signing private key, DER or PEM, unencrypted. Parsed for this call only. Not retained.
- `sign_key_len` (in): Length of sign_key in bytes.
- `hash_algo` (in): Hash for ECDSA and RSA signatures. Ignored for Ed25519, Ed448 and post-quantum keys.
- `san_dns` (in): Array of san_dns_count NUL-terminated DNS names for the subjectAltName extension. May be NULL when san_dns_count is 0.
- `san_dns_count` (in): Number of DNS names, at most X509_SAN_DNS_MAX (8). 0 omits the extension.
- `key_usage_bits` (in): X509_KEY_USAGE_* mask for the Key Usage extension. 0 omits the extension.
- `out_der` (out): Receives the certificate DER. Caller-allocated. The certificate is built and signed in place in this buffer.
- `out_max` (in): Capacity of out_der in bytes. Must cover the finished certificate plus 32 bytes of encoding slack.
- `out_len` (out): Receives the certificate length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a required pointer is NULL or a required length is 0. NOXTLS_RETURN_INVALID_PARAM when the serial number is zero or longer than 20 bytes. NOXTLS_RETURN_FAILED when out_max is too small or signing fails. NOXTLS_RETURN_INVALID_PARAM also when san_dns_count exceeds X509_SAN_DNS_MAX or san_dns is NULL with a non-zero count, or the curve of an EC subject key cannot be determined from sign_key.

### `noxtls_x509_certificate_generate_self_signed_with_extensions_ex`

```c
noxtls_return_t noxtls_x509_certificate_generate_self_signed_with_extensions_ex( const uint8_t *serial, uint32_t serial_len, const uint8_t *issuer_der, uint32_t issuer_len, const uint8_t *subject_der, uint32_t subject_len, const uint8_t *not_before_utc, const uint8_t *not_after_utc, const uint8_t *subject_pk_oid, uint32_t subject_pk_oid_len, const uint8_t *subject_pk, uint32_t subject_pk_len, const uint8_t *sig_oid, uint32_t sig_oid_len, const uint8_t *sign_key, uint32_t sign_key_len, noxtls_hash_algos_t hash_algo, const uint8_t * const *san_dns, uint32_t san_dns_count, uint16_t key_usage_bits, int basic_constraints_ca, int basic_constraints_path_len, uint32_t ext_key_usage_bits, const noxtls_x509_custom_ext_t *custom_exts, uint32_t custom_ext_count, uint8_t *out_der, uint32_t out_max, uint32_t *out_len);
```

Generate and sign an X.509 v3 certificate with SAN, Key Usage, basicConstraints, Extended Key Usage and custom extensions.

Produces an X.509 v3 certificate with no heap workspace. The function signs with sign_key and does not check that it corresponds to subject_pk or that issuer and subject are equal: pass the same name twice and the subject's own key for a self-signed certificate, or a CA name and CA key to issue a certificate for another subject. Available when NOXTLS_HAVE_CERT_WRITE is 1. For an EC subject key the namedCurve parameter is taken from sign_key, so sign_key must then be an EC key on the same curve as the subject key.

**Parameters:**

- `serial` (in): Serial number, unsigned big-endian. Must be positive and at most 20 bytes once DER-encoded.
- `serial_len` (in): Length of serial in bytes.
- `issuer_der` (in): Issuer Name as a complete DER Name (SEQUENCE included), for example from noxtls_x509_dn_from_cn().
- `issuer_len` (in): Length of issuer_der in bytes.
- `subject_der` (in): Subject Name as a complete DER Name.
- `subject_len` (in): Length of subject_der in bytes.
- `not_before_utc` (in): notBefore as NUL-terminated UTCTime text, YYMMDDHHMMSSZ.
- `not_after_utc` (in): notAfter as NUL-terminated UTCTime text, YYMMDDHHMMSSZ. UTCTime covers years 1950 to 2049.
- `subject_pk_oid` (in): Subject public key algorithm OID content octets (no tag or length).
- `subject_pk_oid_len` (in): Length of subject_pk_oid in bytes.
- `subject_pk` (in): Raw subject public key that becomes the subjectPublicKey BIT STRING contents: uncompressed point for EC, RSAPublicKey DER for RSA, raw key for Ed25519, Ed448 and post-quantum keys.
- `subject_pk_len` (in): Length of subject_pk in bytes.
- `sig_oid` (in): Signature algorithm OID content octets, for example ecdsa-with-SHA256. Must agree with the type of sign_key and with hash_algo.
- `sig_oid_len` (in): Length of sig_oid in bytes.
- `sign_key` (in): Signing private key, DER or PEM, unencrypted. Parsed for this call only. Not retained.
- `sign_key_len` (in): Length of sign_key in bytes.
- `hash_algo` (in): Hash for ECDSA and RSA signatures. Ignored for Ed25519, Ed448 and post-quantum keys.
- `san_dns` (in): Array of san_dns_count NUL-terminated DNS names for the subjectAltName extension. May be NULL when san_dns_count is 0.
- `san_dns_count` (in): Number of DNS names, at most X509_SAN_DNS_MAX (8). 0 omits the extension.
- `key_usage_bits` (in): X509_KEY_USAGE_* mask for the Key Usage extension. 0 omits the extension.
- `basic_constraints_ca` (in): 1 writes basicConstraints with cA TRUE, 0 writes cA FALSE, a negative value omits the extension.
- `basic_constraints_path_len` (in): pathLenConstraint value, or X509_BC_PATH_LEN_ABSENT to omit it. Used only with cA TRUE.
- `ext_key_usage_bits` (in): X509_EKU_* mask for the Extended Key Usage extension. 0 omits the extension.
- `custom_exts` (in): Array of custom_ext_count extensions, each with OID content octets, the DER value that goes inside the extnValue OCTET STRING, and a critical flag. May be NULL when custom_ext_count is 0. Borrowed for the call.
- `custom_ext_count` (in): Number of custom extensions.
- `out_der` (out): Receives the certificate DER. Caller-allocated. The certificate is built and signed in place in this buffer.
- `out_max` (in): Capacity of out_der in bytes. Must cover the finished certificate plus 32 bytes of encoding slack.
- `out_len` (out): Receives the certificate length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a required pointer is NULL or a required length is 0. NOXTLS_RETURN_INVALID_PARAM when the serial number is zero or longer than 20 bytes. NOXTLS_RETURN_FAILED when out_max is too small or signing fails. NOXTLS_RETURN_INVALID_PARAM also when san_dns_count exceeds X509_SAN_DNS_MAX or san_dns is NULL with a non-zero count, custom_exts is NULL with a non-zero count, or the curve of an EC subject key cannot be determined from sign_key.

### `noxtls_x509_csr_create_der`

```c
noxtls_return_t noxtls_x509_csr_create_der( const uint8_t *subject_der, uint32_t subject_len, const uint8_t *subject_pk_oid, uint32_t subject_pk_oid_len, const uint8_t *subject_pk, uint32_t subject_pk_len, const uint8_t *sig_oid, uint32_t sig_oid_len, const uint8_t *sign_key, uint32_t sign_key_len, noxtls_hash_algos_t hash_algo, uint8_t *out_der, uint32_t out_max, uint32_t *out_len);
```

Create a PKCS#10 certificate signing request in DER form.

The request has version 0 and an empty attribute set (no extension request). It is signed with the subject key as proof of possession. Available when NOXTLS_HAVE_CERT_WRITE is 1.

**Parameters:**

- `subject_der` (in): Subject Name as a complete DER Name, for example from noxtls_x509_dn_from_cn().
- `subject_len` (in): Length of subject_der in bytes.
- `subject_pk_oid` (in): Subject public key algorithm OID content octets.
- `subject_pk_oid_len` (in): Length of subject_pk_oid in bytes.
- `subject_pk` (in): Raw subject public key (uncompressed point for EC).
- `subject_pk_len` (in): Length of subject_pk in bytes.
- `sig_oid` (in): Signature algorithm OID content octets, for example ecdsa-with-SHA256.
- `sig_oid_len` (in): Length of sig_oid in bytes.
- `sign_key` (in): The subject's private key, DER or PEM, unencrypted. For an EC subject key it must be an EC key with a named curve, which supplies the curve parameter. Not retained.
- `sign_key_len` (in): Length of sign_key in bytes.
- `hash_algo` (in): Hash for ECDSA and RSA signatures. Ignored for EdDSA and post-quantum keys.
- `out_der` (out): Receives the request DER. Caller-allocated. Built and signed in place.
- `out_max` (in): Capacity of out_der in bytes. Must cover the finished request plus 32 bytes of encoding slack.
- `out_len` (out): Receives the request length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when a pointer is NULL or a length is 0. NOXTLS_RETURN_FAILED when the EC curve cannot be read from sign_key, out_max is too small or signing fails.

### `noxtls_x509_csr_create_pem`

```c
noxtls_return_t noxtls_x509_csr_create_pem( const uint8_t *subject_der, uint32_t subject_len, const uint8_t *subject_pk_oid, uint32_t subject_pk_oid_len, const uint8_t *subject_pk, uint32_t subject_pk_len, const uint8_t *sig_oid, uint32_t sig_oid_len, const uint8_t *sign_key, uint32_t sign_key_len, noxtls_hash_algos_t hash_algo, uint8_t *out_pem, uint32_t out_max, uint32_t *out_len);
```

Create a PKCS#10 certificate signing request as PEM text.

The DER request is built in out_pem, moved to the end of the buffer and encoded forward in place, so no second buffer is needed.

**Parameters:**

- `subject_der` (in): Subject Name as a complete DER Name, for example from noxtls_x509_dn_from_cn().
- `subject_len` (in): Length of subject_der in bytes.
- `subject_pk_oid` (in): Subject public key algorithm OID content octets.
- `subject_pk_oid_len` (in): Length of subject_pk_oid in bytes.
- `subject_pk` (in): Raw subject public key (uncompressed point for EC).
- `subject_pk_len` (in): Length of subject_pk in bytes.
- `sig_oid` (in): Signature algorithm OID content octets, for example ecdsa-with-SHA256.
- `sig_oid_len` (in): Length of sig_oid in bytes.
- `sign_key` (in): The subject's private key, DER or PEM, unencrypted. For an EC subject key it must be an EC key with a named curve, which supplies the curve parameter. Not retained.
- `sign_key_len` (in): Length of sign_key in bytes.
- `hash_algo` (in): Hash for ECDSA and RSA signatures. Ignored for EdDSA and post-quantum keys.
- `out_pem` (out): Receives the PEM text (CERTIFICATE REQUEST banners) followed by a NUL terminator. Caller-allocated. Also used as the DER workspace.
- `out_max` (in): Capacity of out_pem in bytes. Must cover the PEM text plus NUL and at least the DER request plus 32 bytes.
- `out_len` (out): Receives the PEM text length in bytes, not counting the NUL terminator.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL when out_pem or out_len is NULL. NOXTLS_RETURN_FAILED when the DER request cannot be created or the PEM text does not fit.

### `noxtls_x509_extension_iter_init_der`

```c
noxtls_return_t noxtls_x509_extension_iter_init_der(noxtls_x509_extension_iter_t *iter, const uint8_t *extensions_der, uint32_t extensions_len);
```

Start iterating a raw Extensions DER value (SEQUENCE OF Extension).

**Parameters:**

- `iter` (out): Iterator to initialize.
- `extensions_der` (in): Extensions SEQUENCE TLV, or NULL when extensions_len is 0.
- `extensions_len` (in): Length of extensions_der; 0 yields an empty iterator.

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
- `ext` (out): Decoded extension (valid only when has_ext is 1).
- `has_ext` (out): Set to 1 when ext was filled, 0 at the end of the list.

**Returns:** NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, or NOXTLS_RETURN_BAD_DATA.

### `noxtls_x509_extensions_find_der`

```c
noxtls_return_t noxtls_x509_extensions_find_der(const uint8_t *extensions_der, uint32_t extensions_len, const uint8_t *oid, uint32_t oid_len, noxtls_x509_extension_t *ext, int *found);
```

Find one extension by exact OID in a raw Extensions DER value. The whole list is validated, and a second instance of the same OID is rejected (RFC 5280 Section 4.2).

**Parameters:**

- `extensions_der` (in): Extensions SEQUENCE TLV, or NULL when extensions_len is 0.
- `extensions_len` (in): Length of extensions_der.
- `oid` (in): OID content octets to match.
- `oid_len` (in): Length of oid (must be non-zero).
- `ext` (out): Matching extension (valid only when found is 1).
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
- `oid_len` (in): Length of oid (must be non-zero).
- `ext` (out): Matching extension; pointers alias cert storage.
- `found` (out): Set to 1 when the extension is present, 0 otherwise.

**Returns:** As noxtls_x509_extensions_find_der(), plus NOXTLS_RETURN_FAILED for an unparsed certificate.

### `noxtls_x509_oid_is_under_arc`

```c
int noxtls_x509_oid_is_under_arc(const uint8_t *oid, uint32_t oid_len, const uint8_t *arc, uint32_t arc_len);
```

Test whether an OID lies strictly below an arc. Both values are OID content octets. The arc must end on a sub-identifier boundary (last octet below 0x80) so byte prefix matching is exact.

**Parameters:**

- `oid` (in): OID content octets.
- `oid_len` (in): Length of oid.
- `arc` (in): Arc content octets.
- `arc_len` (in): Length of arc.

**Returns:** 1 when oid has arc as a proper prefix, else 0.

