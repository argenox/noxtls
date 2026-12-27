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
