---
title: ATECC608 Secure Element
description: "Use a Microchip ATECC608B or ATECC608C with NoxTLS: keep the TLS device key in the chip, run ECDHE in the chip, seed the DRBG from the chip RNG, and know the limits."
---

# ATECC608 secure element

NoxTLS can authenticate with a private key that lives in a Microchip ATECC608B or ATECC608C and never leaves the chip. It can also run the TLS ECDHE key exchange inside the chip and seed the DRBG from the chip RNG. The feature is off by default, and the software path is unchanged unless you turn it on.

## Build options

| CMake option | Macro | Default | Meaning |
|---|---|---|---|
| `NOXTLS_CFG_FEATURE_ATECC608` | `NOXTLS_FEATURE_ATECC608` | `OFF` | Opaque ECDSA P-256 keys and chip-generated ECDHE keys through the crypto provider interface. Needs ECC, ECDSA and ECDH. |
| `NOXTLS_CFG_FEATURE_ATECC608_ENTROPY` | `NOXTLS_FEATURE_ATECC608_ENTROPY` | `OFF` | The chip RNG seeds the DRBG through `noxtls_drbg_entropy_accel_port()`. Needs `NOXTLS_CFG_FEATURE_ATECC608`. Cannot be combined with the nRF54 entropy port. |
| `NOXTLS_CFG_ATECC608_NOXSENSOR` | none | `OFF` | Build the adapter to the NoxSensor ATECC608 driver. Set `NOXTLS_ATECC608_NOXSENSOR_INCLUDE_DIR` to the NoxSensor root. |

The sources are in `noxtls-lib/vendor/microchip/atecc608/`. The header is `noxtls_atecc608.h`.

## How it connects to the chip

NoxTLS does not contain an I2C driver. The provider talks to the chip through a table of six operations, `noxtls_atecc608_backend_t`, that you fill in for your transport:

| Operation | Purpose |
|---|---|
| `get_public_key` | Read the public key of a slot |
| `sign_digest` | ECDSA sign a 32-byte digest with a slot key |
| `ecdh_keygen` | Generate an ephemeral key in a slot or in TempKey |
| `ecdh` | Derive a shared secret with that key |
| `random` | Read the chip RNG |
| `ecdh_release` | Optional clean-up when an ephemeral key is released |

Every operation returns 0 on success. The backend must serialize access to the device. A mutex around each call is enough.

`noxtls_atecc608_noxsensor.c` binds the table to the NoxSensor `noxsensor_atecc608_*` driver with `noxtls_atecc608_noxsensor_backend()`. Any other driver can supply its own table.

## What is delegated to the chip

### Signatures

`noxtls_atecc608_bind_ecc_key()` reads the public key of a slot into an `ecc_key_t` and binds that key object to the provider. You then pass the key to the normal setters:

- `noxtls_tls13_set_server_private_ecdsa()`
- `noxtls_tls13_set_client_cert_ecdsa()`
- `noxtls_tls12_set_server_private_ecdsa()`
- `noxtls_tls12_set_client_cert_ecdsa()`

Every ECDSA signature NoxTLS makes with that key is produced by the chip: the TLS 1.3 CertificateVerify, the TLS 1.2 ServerKeyExchange and the TLS 1.2 client CertificateVerify. The provider hashes the message with SHA-256, or with SHA-384 or SHA-512 truncated to the leftmost 256 bits, and the chip signs the 32-byte digest.

### ECDHE

`noxtls_atecc608_register_ecdhe()` makes the TLS key exchange generate its `secp256r1` ephemeral key in the chip and derive the shared secret there. Other groups (X25519, P-384, hybrids) stay in software.

Ephemeral keys use the key IDs you give to `noxtls_atecc608_provider_init()`: slots configured for GenKey and ECDH, one per concurrent handshake, or `NOXTLS_ATECC608_KEYID_TEMPKEY`. At most `NOXTLS_ATECC608_EPHEMERAL_MAX` (4) IDs are used.

### Entropy

With `NOXTLS_CFG_FEATURE_ATECC608_ENTROPY=ON`, call `noxtls_atecc608_set_entropy_backend()` with your backend. The CTR-DRBG stays in place on top of the chip output. See [Entropy and RNG](./guides/entropy.md).

## Example

This file compiles against the 0.4.0 headers with `NOXTLS_FEATURE_ATECC608=1`. You supply the backend table for your I2C driver.

```c
#include <stdint.h>

#include "noxtls_common.h"
#include "noxtls_ecc.h"
#include "noxtls_tls13.h"
#include "noxtls_atecc608.h"

/* These objects must outlive every TLS context that uses them, and must not move. */
static noxtls_atecc608_provider_t s_provider;
static noxtls_atecc608_key_t s_device_key;
static ecc_key_t s_device_ecc_key;

/*
 * backend: your table of chip operations (see noxtls_atecc608_backend_t).
 * ctx:     an initialized TLS 1.3 server context.
 * Slot 0 holds the device key. Slots 2 and 3 are configured for GenKey and ECDH.
 */
noxtls_return_t tls_use_secure_element(tls13_context_t *ctx, const noxtls_atecc608_backend_t *backend)
{
    static const uint16_t ephemeral_slots[2] = { 2U, 3U };
    noxtls_return_t rc;

    rc = noxtls_atecc608_provider_init(&s_provider, backend, ephemeral_slots, 2U);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    /* Read the public key of slot 0 and bind it. The private key stays in the chip. */
    noxtls_atecc608_key_init(&s_device_key, backend, 0U);
    rc = noxtls_atecc608_bind_ecc_key(&s_provider, &s_device_key, &s_device_ecc_key);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    /* Optional: run the secp256r1 ECDHE key exchange inside the chip. */
    noxtls_atecc608_register_ecdhe(&s_provider);

    /* The key is passed like a software key. Set the matching certificate as usual. */
    noxtls_tls13_set_server_private_ecdsa(ctx, &s_device_ecc_key);
    return NOXTLS_RETURN_SUCCESS;
}
```

The certificate for the chip key is an ordinary certificate. Issue it from the public key the chip reports, or use a compressed certificate stored in the chip as in the Microchip Trust&GO flow.

`noxtls_ecc_key_free()` on the bound key removes the binding.

## Limits and design decisions

- Only NIST P-256. RSA, Ed25519 and other curves are unaffected and stay in software.
- One command at a time. The chip handles one command at a time, so the backend must serialize access.
- No SHA-256 or HKDF offload. Every chip command costs a protocol round trip and tens of milliseconds, while software SHA-256 on a Cortex-M class MCU takes microseconds per block. The TLS key schedule hands its keys to the record layer in MCU RAM in any case, so deriving them in the chip would gain nothing.
- TempKey ephemerals are volatile. With `NOXTLS_ATECC608_KEYID_TEMPKEY` the key exists only while the chip stays awake. A handshake slower than the chip watchdog (about 1.3 s) loses the key, and the handshake fails. It does not fall back to software.
- Slot ephemerals wear the EEPROM. They survive the watchdog, but each handshake writes a slot. Prefer them on slow links and rotate several IDs.
- Binding table size. At most `NOXTLS_ECC_OPAQUE_MAX` (default 8) bound keys exist at once, counting device keys and in-flight ephemeral keys.
- No allocation. The binding table is static storage and the provider structures are yours, so the feature works with [static memory](./static-memory.md).
- Session keys are not protected by the chip. The chip protects the long-term device key. Traffic keys are in MCU RAM for the life of the connection.

## Implementation notes

For reviewers and for anyone who writes another provider. All changes are guarded by `NOXTLS_FEATURE_ATECC608`, except the provider header.

| File under `noxtls-lib/` | Role |
|---|---|
| `common/noxtls_crypto_provider.h` | Not guarded. Defines `NOXTLS_CRYPTO_HASH_PREHASHED` and the optional `ecdh_keygen` and `ecdh_shared` operations at the end of the operations table. |
| `pkc/ecc/noxtls_ecc_opaque.h`, `.c` | The binding table from a key address to a provider and a key handle |
| `pkc/ecdsa/noxtls_ecdsa.c` | ECDSA signing delegates a bound key to the provider |
| `pkc/ecdh/noxtls_ecdh.c` | `noxtls_ecdh_compute_shared_secret_ex()` delegates a bound key to the provider |
| `pkc/ecc/noxtls_ecc.c` | `noxtls_ecc_key_free()` removes a binding |
| `tls/noxtls_tls_key_exchange.c` | Ephemeral key generation asks the ECDHE provider first, for P-256 only |
| `common/noxtls_accel_port.h` | `NOXTLS_PORT_ENTROPY_ACCEL` is also set by `NOXTLS_FEATURE_ATECC608_ENTROPY` |

The provider header is not conditional on purpose. A structure whose layout depends on a feature option would describe two different tables in two translation units. The two ECDH operations were appended, so a provider that uses designated or zero initializers compiles and behaves as before: unset fields are `NULL`, which keeps the software path. A provider compiled separately against an older header must be rebuilt, because NoxTLS reads two more pointers from the table.

NoxTLS passes `NOXTLS_CRYPTO_HASH_PREHASHED` to the provider when it has already hashed the message, which is the case for the TLS 1.2 client.

Cost figures behind the decision not to offload SHA-256: a chip command needs at least a 64-byte block and about 1 ms of wake and poll overhead on I2C, and a SHA command takes 25 to 75 ms at the slowest clock setting.

## Security hardening in 0.4.0

The provider rejects an all-zero ECDH result from the chip and releases the ephemeral slot on every path. See [Security fixes in 0.4.0](./security-fixes-0.4.0.md#hardware-crypto-backends-and-platform-ports).

## Tests

`ut/atecc608` (CTest names starting with `atecc608_`) runs the provider against a simulated chip on the host: provider unit tests, DER edge cases, binding table limits, and in-memory TLS 1.2 and TLS 1.3 handshakes in which the server key, the client key and the ECDHE keys live in the simulated chip. It also covers chip failures, which must fail the handshake cleanly.

## Related

- [Porting reference](./porting-guide.md#hardware-acceleration)
- [Threading](./guides/threading.md)
- [Mutual TLS](./guides/mutual-tls.md)
