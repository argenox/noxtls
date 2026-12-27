---
title: ECC opaque keys
description: "Opaque ECC keys in NoxTLS: bind an ecc_key_t to a private key held by a secure element or other crypto provider so ECDSA and ECDH run without the private scalar in host memory."
---

# ECC opaque keys

An opaque key is an `ecc_key_t` that carries only the public point. The private scalar stays inside a crypto provider such as a secure element. After you bind the key to a provider, the normal [ECDSA and ECDH functions](./ecc.md) route private-key operations to the provider:

- `noxtls_ecdsa_sign()` and `noxtls_ecdsa_sign_digest()` call the provider `ecdsa_sign` operation.
- `noxtls_ecdh_compute_shared_secret()` and `noxtls_ecdh_compute_shared_secret_ex()` call the provider `ecdh_shared` operation.

TLS (client and server, 1.2 and 1.3) reaches the provider through those functions, so you pass a bound key to the usual TLS private key setters and no TLS code needs to know about opaque keys. A provider can also generate the TLS ECDHE ephemeral key, so that no handshake private key exists in host memory either.

For the Microchip ATECC608 you normally do not call this API directly: `noxtls_atecc608_bind_ecc_key()` and `noxtls_atecc608_register_ecdhe()` do it for you. See [ATECC608 secure element](../atecc608-secure-element.md). Use the functions on this page to connect another secure element or key store.

## Header and build flags

```c
#include "pkc/ecc/noxtls_ecc_opaque.h"
#include "common/noxtls_crypto_provider.h"
```

| Item | Value |
|---|---|
| CMake option | `NOXTLS_CFG_FEATURE_ATECC608` (default `OFF`), defines `NOXTLS_FEATURE_ATECC608`. The whole API is compiled only when it is on. |
| Requires | `NOXTLS_CFG_FEATURE_ECC`, `NOXTLS_CFG_FEATURE_ECDSA` and `NOXTLS_CFG_FEATURE_ECDH` |
| Library target | `noxtls_pkc` |
| Memory | A static table of `NOXTLS_ECC_OPAQUE_MAX` bindings. No heap use. |

## Types and constants

| Name | Value or definition | Meaning |
|---|---|---|
| `NOXTLS_ECC_OPAQUE_MAX` | 8 (override at build time) | Maximum number of keys bound at the same time |
| `noxtls_crypto_provider_t` | `ctx` and `ops` | A provider: an opaque context pointer and a pointer to its operations table |
| `noxtls_crypto_provider_ops_t` | function pointers | Set unused operations to NULL. This API uses `ecdsa_sign`, `ecdh_shared`, `ecdh_keygen` and `ecdh_release`. |
| `noxtls_crypto_key_handle_t` | `void *` | Names a key inside the provider. The library passes it back unchanged. |
| `NOXTLS_CRYPTO_HASH_PREHASHED` | `0xFFFFFFFF` | Hash id that tells the provider the input is already a digest |

The provider `ecdsa_sign` operation returns a DER-encoded signature. The library converts it to fixed-width `r` and `s`. The `ecdh_keygen` operation returns the public point as X followed by Y, big-endian.

Lifetime rules:

- A binding is keyed by the address of the `ecc_key_t`. Do not move or copy a bound key.
- The provider and its operations table are borrowed. They must outlive every binding.
- `noxtls_ecc_key_free()` removes the binding. If the provider has an `ecdh_release` operation, it is called for the handle.

## Example

The program below compiles against the 0.4.0 headers with `NOXTLS_FEATURE_ATECC608` enabled. It was syntax-checked only (`gcc -fsyntax-only`), not linked or run, because it needs a library built with `NOXTLS_CFG_FEATURE_ATECC608=ON` and a real provider. The provider here is a stub that returns `NOXTLS_RETURN_NOT_SUPPORTED`.

```c
/* Opaque ECC key: the private scalar lives in a secure element behind a crypto provider.
 * Requires a build with NOXTLS_CFG_FEATURE_ATECC608=ON. */
#include <stdio.h>
#include <string.h>
#include "noxtls_common.h"
#include "common/noxtls_crypto_provider.h"
#include "pkc/ecc/noxtls_ecc.h"
#include "pkc/ecc/noxtls_ecc_opaque.h"
#include "pkc/ecdsa/noxtls_ecdsa.h"

/* Provider operation: sign with the key the handle refers to and return a DER signature.
 * Replace the body with a call into your secure element driver. */
static noxtls_return_t se_ecdsa_sign(noxtls_crypto_provider_ctx_t prov_ctx,
                                     noxtls_crypto_key_handle_t key,
                                     const uint8_t *message, uint32_t message_len,
                                     uint8_t *signature_der, uint32_t *signature_der_len,
                                     noxtls_crypto_hash_algo_t hash_algo)
{
    (void)prov_ctx; (void)key; (void)message; (void)message_len;
    (void)signature_der; (void)signature_der_len; (void)hash_algo;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

/* The provider and its ops table must outlive every binding: keep them static. */
static const noxtls_crypto_provider_ops_t k_se_ops = {
    .ecdsa_sign = se_ecdsa_sign,
};
static const noxtls_crypto_provider_t k_se_provider = { NULL, &k_se_ops };

/* device_key must stay at the same address while it is bound. */
static ecc_key_t device_key;
static int slot0; /* whatever your driver uses to name the key; passed back unchanged */

int main(void)
{
    static const uint8_t msg[] = "attestation";
    static const uint8_t pub_x[32] = { 0 }; /* public key read from the secure element */
    static const uint8_t pub_y[32] = { 0 };
    ecdsa_signature_t sig;
    noxtls_return_t rc;

    if (noxtls_ecc_key_init(&device_key, NOXTLS_ECC_SECP256R1) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    memcpy(device_key.Q.x, pub_x, sizeof(pub_x));
    memcpy(device_key.Q.y, pub_y, sizeof(pub_y));

    rc = noxtls_ecc_opaque_bind(&device_key, &k_se_provider, &slot0);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        /* The normal signing call is now routed to se_ecdsa_sign(). */
        (void)noxtls_ecdsa_signature_init(&sig, device_key.curve->size);
        rc = noxtls_ecdsa_sign(&device_key, msg, (uint32_t)sizeof(msg) - 1U, &sig, NOXTLS_HASH_SHA_256);
        printf("sign through provider: rc=%d, bound=%d\n", (int)rc, noxtls_ecc_opaque_is_bound(&device_key));
    }

    /* key_free also removes the binding. */
    (void)noxtls_ecc_key_free(&device_key);
    return 0;
}
```

## Functions

### `noxtls_ecc_opaque_bind`

```c
noxtls_return_t noxtls_ecc_opaque_bind(const ecc_key_t *key,
                                       const noxtls_crypto_provider_t *provider,
                                       noxtls_crypto_key_handle_t handle);
```

Bind a public-only ECC key to a private key held by a crypto provider.

After binding, `noxtls_ecdsa_sign()`, `noxtls_ecdsa_sign_digest()` and `noxtls_ecdh_compute_shared_secret()` on this key call the provider instead of using `key->d`. The binding is keyed by the address of the key structure, so the key must stay at the same address while bound. The table holds `NOXTLS_ECC_OPAQUE_MAX` entries. Rebinding a key that is already bound replaces its entry.

**Parameters:**

- `key` (in): Key whose address identifies the binding. Initialize it with `noxtls_ecc_key_init()` and load the public point into `key->Q`.
- `provider` (in): Provider with an ecdsa_sign operation and optionally an ecdh_shared operation. Borrowed: it and its ops table must outlive the binding.
- `handle` (in): Provider key handle. Passed back to the provider unchanged.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` if key, provider or `provider->ops` is NULL. `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` when the binding table is full.

### `noxtls_ecc_opaque_unbind`

```c
void noxtls_ecc_opaque_unbind(const ecc_key_t *key);
```

Remove the binding of a key.

No effect if the key is not bound. If the provider has an ecdh_release operation it is called for the handle. `noxtls_ecc_key_free()` calls this function itself.

**Parameters:**

- `key` (in): Key to unbind. May be NULL.

### `noxtls_ecc_opaque_is_bound`

```c
int noxtls_ecc_opaque_is_bound(const ecc_key_t *key);
```

Report whether a key is bound to a crypto provider.

**Parameters:**

- `key` (in): Key to look up. May be NULL.

**Returns:** Non-zero when the key is bound, 0 otherwise.

### `noxtls_ecc_opaque_ecdsa_sign`

```c
noxtls_return_t noxtls_ecc_opaque_ecdsa_sign(const ecc_key_t *key,
                                             const uint8_t *message,
                                             uint32_t message_len,
                                             ecdsa_signature_t *signature,
                                             uint32_t hash_algo);
```

ECDSA sign through the provider of a bound key.

Applications normally call `noxtls_ecdsa_sign()` or `noxtls_ecdsa_sign_digest()`, which route here for bound keys. The DER signature returned by the provider is converted to fixed-width r and s.

**Parameters:**

- `key` (in): Bound key.
- `message` (in): Message, or the digest when hash_algo is `NOXTLS_CRYPTO_HASH_PREHASHED`.
- `message_len` (in): Length of message in bytes.
- `signature` (out): Receives r and s, curve coordinate size each, big-endian.
- `hash_algo` (in): A `NOXTLS_HASH_` value, or `NOXTLS_CRYPTO_HASH_PREHASHED`.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NOT_SUPPORTED` when the key is not bound or the provider lacks ecdsa_sign. `NOXTLS_RETURN_NULL` for NULL pointers or a key without a curve. Otherwise the provider or DER parsing error.

### `noxtls_ecc_opaque_ecdh`

```c
noxtls_return_t noxtls_ecc_opaque_ecdh(const ecc_key_t *key,
                                       const ecc_point_t *peer,
                                       uint8_t *secret,
                                       uint32_t *secret_len);
```

ECDH through the provider of a bound key.

Applications normally call `noxtls_ecdh_compute_shared_secret()`, which routes here for bound keys.

**Parameters:**

- `key` (in): Bound key.
- `peer` (in): Peer public point on the same curve.
- `secret` (out): Receives the shared secret (x coordinate), big-endian.
- `secret_len` (in, out): In: capacity of secret in bytes. Out: bytes written.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NOT_SUPPORTED` when the key is not bound or the provider lacks ecdh_shared. `NOXTLS_RETURN_NULL`, `NOXTLS_RETURN_INVALID_PARAM` or `NOXTLS_RETURN_BAD_DATA` for rejected arguments or peer point. Otherwise the provider result.

### `noxtls_ecc_opaque_set_ecdhe_provider`

```c
void noxtls_ecc_opaque_set_ecdhe_provider(const noxtls_crypto_provider_t *provider);
```

Select the provider that generates TLS ECDHE ephemeral keys.

Process-wide setting. With a provider selected, TLS generates its secp256r1 ECDHE key inside the provider and falls back to software for other groups.

**Parameters:**

- `provider` (in): Provider with ecdh_keygen and ecdh_shared operations, or NULL to restore software key generation. Borrowed: it must stay valid while selected.

### `noxtls_ecc_opaque_ecdhe_generate`

```c
noxtls_return_t noxtls_ecc_opaque_ecdhe_generate(ecc_key_t *key, uint16_t named_group);
```

Generate an ephemeral ECDHE key in the selected provider and bind the key to it.

**Parameters:**

- `key` (in, out): Key initialized with `noxtls_ecc_key_init()` for secp256r1. Receives the public point in `key->Q`. The private scalar stays in the provider.
- `named_group` (in): TLS NamedGroup. Only secp256r1 (23) is served.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NOT_SUPPORTED` when no provider is selected, the provider lacks the operations or the group is not secp256r1 (the caller then uses software). `NOXTLS_RETURN_INVALID_PARAM` for a NULL key or a key on another curve. Otherwise the provider or binding error.

## Security notes

- The binding table and the ECDHE provider selection are process-wide and are not locked. Bind and unbind from one thread, or serialize the calls yourself. See [Threading](../guides/threading.md).
- A bound key still has a `d` buffer from `noxtls_ecc_key_init()`. It stays zero and is never used.
- Verification and public-point checks run in software on the host. Load the correct public point into `key->Q`, because certificate and group checks use it.
- Provider-generated ECDHE keys are served for secp256r1 only. Other groups fall back to software key generation.

## See also

- [ATECC608 secure element](../atecc608-secure-element.md)
- [ECC, ECDH and ECDSA](./ecc.md)
- [Return codes](./return_codes.md)
