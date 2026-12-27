---
sidebar_position: 26
title: ECC (Elliptic curve crypto)
description: "Elliptic curve cryptography in NoxTLS: curves, points and keys, ECDH key agreement, ECDSA signatures, and the supporting big-integer helpers."
---

# ECC (Elliptic curve crypto)

This page covers the short Weierstrass curve code: curve parameters, point arithmetic, key management, ECDH key agreement and ECDSA signatures. TLS uses these functions for ECDHE key shares and for ECDSA certificates.

Elliptic curve keys and signatures are much smaller than RSA at the same security level, and private-key operations are faster. P-256 is the best supported and fastest curve in NoxTLS. For Curve25519 and Curve448 see [X25519](./x25519.md), [X448](./x448.md), [Ed25519](./ed25519.md) and [Ed448](./ed448.md).

## Header and build flags

```c
#include "pkc/ecc/noxtls_ecc.h"      /* curves, points, keys */
#include "pkc/ecdh/noxtls_ecdh.h"    /* key agreement */
#include "pkc/ecdsa/noxtls_ecdsa.h"  /* signatures */
```

| Item | Value |
|---|---|
| CMake options | `NOXTLS_CFG_FEATURE_ECC`, `NOXTLS_CFG_FEATURE_ECDH`, `NOXTLS_CFG_FEATURE_ECDSA` (all default `ON`) |
| Requires | `NOXTLS_CFG_FEATURE_PKC` and `NOXTLS_CFG_FEATURE_BIGNUM` |
| Library target | `noxtls_pkc` |
| Per-curve switches | `NOXTLS_ECC_ENABLE_SECP256R1` and the other `NOXTLS_ECC_ENABLE_` macros in the table below. Each defaults to 1. Some size profiles in `noxtls_config.h` set every curve except P-256 to 0. A disabled curve is rejected by `noxtls_ecc_curve_init()` and `noxtls_ecc_key_init()` and its constants are not linked. |
| Memory | The private scalar of a key and working buffers come from the library allocator. Points, signatures and curve descriptors hold no heap memory. |
| Random source | Key generation and ECDSA nonces draw from the PKC DRBG. See [RNG and entropy](../guides/entropy.md). |

Other build-time settings in `noxtls_ecc.h`:

| Macro | Default | Effect |
|---|---|---|
| `NOXTLS_ECC_POINT_MUL_WINDOW_SIZE` | 4 | Window width for scalar multiplication. Below 2 selects the ladder only. |
| `NOXTLS_ECC_P256_FLASH_PRECOMPUTE` | 1 | Use the read-only P-256 generator table |
| `NOXTLS_ECC_P256_LOW_RAM_VERIFY` | follows `NOXTLS_ECC_P256_FLASH_PRECOMPUTE` | Low-RAM P-256 verification path |
| `NOXTLS_ECC_GLOBAL_PRECOMPUTE_CACHE` | 0 | Keep process-global precompute tables. This is shared mutable state: serialize ECC callers when you enable it. |
| `NOXTLS_ECC_STATUS_WORDS` | 1 | Keep the on-target diagnostic status words (36 bytes of RAM) |
| `NOXTLS_ECC_PERFORMANCE_DIAGNOSTICS` | 0 | Record timing and accelerator counters |

## Types and constants

### Curves

`ecc_curve_t` is a `uint32_t` curve id.

| Curve id | Curve | Coordinate size in bytes | Enable macro |
|---|---|---|---|
| `NOXTLS_ECC_SECP192R1` | NIST P-192 | 24 | `NOXTLS_ECC_ENABLE_SECP192R1` |
| `NOXTLS_ECC_SECP224R1` | NIST P-224 | 28 | `NOXTLS_ECC_ENABLE_SECP224R1` |
| `NOXTLS_ECC_SECP256R1` | NIST P-256 | 32 | `NOXTLS_ECC_ENABLE_SECP256R1` |
| `NOXTLS_ECC_SECP384R1` | NIST P-384 | 48 | `NOXTLS_ECC_ENABLE_SECP384R1` |
| `NOXTLS_ECC_SECP521R1` | NIST P-521 | 66 | `NOXTLS_ECC_ENABLE_SECP521R1` |
| `NOXTLS_ECC_BP256R1` | brainpoolP256r1 | 32 | `NOXTLS_ECC_ENABLE_BP256R1` |
| `NOXTLS_ECC_BP384R1` | brainpoolP384r1 | 48 | `NOXTLS_ECC_ENABLE_BP384R1` |
| `NOXTLS_ECC_BP512R1` | brainpoolP512r1 | 64 | `NOXTLS_ECC_ENABLE_BP512R1` |
| `NOXTLS_ECC_SECP192K1` | secp192k1 | 24 | `NOXTLS_ECC_ENABLE_SECP192K1` |
| `NOXTLS_ECC_SECP224K1` | secp224k1 | 28 (order: 29) | `NOXTLS_ECC_ENABLE_SECP224K1` |
| `NOXTLS_ECC_SECP256K1` | secp256k1 | 32 | `NOXTLS_ECC_ENABLE_SECP256K1` |

`ECC_MAX_KEY_SIZE` is the size of every coordinate array. It is derived from the enabled curves: 66 with every curve enabled, 32 for a P-256-only build. Because it changes structure layouts, every translation unit must see the same configuration.

### Structures

| Type | Contents | Ownership |
|---|---|---|
| `ecc_point_t` | `x` and `y` (`ECC_MAX_KEY_SIZE` bytes each, big-endian, the first `size` bytes are used) and `size` | Plain value, no heap memory. All zero means the point at infinity. |
| `ecc_curve_params_t` | Pointers `p`, `a`, `b`, `n`, the generator `G`, `size` (coordinate bytes) and `n_size` (order bytes) | Library descriptors point at shared read-only constants. Never write through them. |
| `ecc_key_t` | `d` (private scalar, `d_size` bytes, heap), `Q` (public point), `curve` (shared descriptor, not owned) and `curve_kind` | Initialize with `noxtls_ecc_key_init()`, `noxtls_ecc_key_generate()` or `noxtls_ecc_key_import_private()`. Release with `noxtls_ecc_key_free()`. |
| `ecdsa_signature_t` | `r` and `s` (`ECC_MAX_KEY_SIZE` bytes each, big-endian, the first `size` bytes are used) and `size` | Plain value, no heap memory |
| `noxtls_ecdh_diagnostic_t` | `stage` (a `NOXTLS_ECDH_DIAGNOSTIC_` value) and `internal_rc` | Optional output of `noxtls_ecdh_compute_shared_secret_ex()`. Never contains key material. |

To use a peer public key, call `noxtls_ecc_key_init()` and copy the big-endian coordinates into `key.Q.x` and `key.Q.y`. To load keys from certificates, PEM or DER use the functions on the [Certificates](./certs.md) page.

## Example

The program below compiles against the 0.4.0 headers and runs as shown. It generates two P-256 keys, signs and verifies a message with ECDSA, and checks that both sides derive the same ECDH secret.

```c
/* ECDSA P-256 sign and verify, then ECDH between two P-256 keys. */
#include <stdio.h>
#include <string.h>
#include "noxtls_common.h"
#include "noxtls_memory.h"
#include "pkc/ecc/noxtls_ecc.h"
#include "pkc/ecdsa/noxtls_ecdsa.h"
#include "pkc/ecdh/noxtls_ecdh.h"

int main(void)
{
    static const uint8_t msg[] = "firmware manifest v7";
    ecc_key_t alice;
    ecc_key_t bob;
    ecdsa_signature_t sig;
    uint8_t secret_a[ECC_MAX_KEY_SIZE];
    uint8_t secret_b[ECC_MAX_KEY_SIZE];
    uint32_t len_a = sizeof(secret_a);
    uint32_t len_b = sizeof(secret_b);
    int ok = 0;

    /* key_generate initializes the key itself; do not call key_init first. */
    if (noxtls_ecc_key_generate(&alice, NOXTLS_ECC_SECP256R1) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    if (noxtls_ecc_key_generate(&bob, NOXTLS_ECC_SECP256R1) != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_ecc_key_free(&alice);
        return 1;
    }

    /* ECDSA: Alice signs, anyone holding alice.Q verifies. */
    (void)noxtls_ecdsa_signature_init(&sig, alice.curve->size);
    if ((noxtls_ecdsa_sign(&alice, msg, (uint32_t)sizeof(msg) - 1U, &sig, NOXTLS_HASH_SHA_256) == NOXTLS_RETURN_SUCCESS) &&
        (noxtls_ecdsa_verify(&alice, msg, (uint32_t)sizeof(msg) - 1U, &sig, NOXTLS_HASH_SHA_256) == NOXTLS_RETURN_SUCCESS)) {
        printf("ECDSA P-256 signature verified (r and s are %u bytes each)\n", (unsigned)sig.size);

        /* ECDH: each side combines its private key with the other public point. */
        if ((noxtls_ecdh_compute_shared_secret(&alice, &bob.Q, secret_a, &len_a) == NOXTLS_RETURN_SUCCESS) &&
            (noxtls_ecdh_compute_shared_secret(&bob, &alice.Q, secret_b, &len_b) == NOXTLS_RETURN_SUCCESS) &&
            (len_a == len_b) && (memcmp(secret_a, secret_b, len_a) == 0)) {
            printf("ECDH shared secrets match (%u bytes)\n", (unsigned)len_a);
            ok = 1;
        }
    }

    noxtls_secure_zero(secret_a, sizeof(secret_a));
    noxtls_secure_zero(secret_b, sizeof(secret_b));
    (void)noxtls_ecc_key_free(&alice);
    (void)noxtls_ecc_key_free(&bob);
    return (ok != 0) ? 0 : 1;
}
```

## Curve functions

### `noxtls_ecc_curve_get`

```c
const ecc_curve_params_t *noxtls_ecc_curve_get(ecc_curve_t curve_type);
```

Return the shared read-only parameters of a built-in curve.

**Parameters:**

- `curve_type` (in): Curve id (`NOXTLS_ECC_SECP256R1`, `NOXTLS_ECC_SECP384R1` and so on).

**Returns:** Pointer to library-owned constant parameters, or NULL when the curve is unknown or disabled at build time (its `NOXTLS_ECC_ENABLE_` macro is 0). Never free or modify the result. Valid for the lifetime of the program.

### `noxtls_ecc_curve_init`

```c
noxtls_return_t noxtls_ecc_curve_init(ecc_curve_params_t *curve, ecc_curve_t curve_type);
```

Fill a caller-owned parameter structure with the parameters of a built-in curve.

p, a, b and n in the result point at shared read-only constants. Nothing is allocated. Most code can use `noxtls_ecc_curve_get()` instead and avoid the copy.

**Parameters:**

- `curve` (out): Structure to fill. Caller-allocated.
- `curve_type` (in): Curve id (`NOXTLS_ECC_SECP256R1` and so on).

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` if curve is NULL. `NOXTLS_RETURN_FAILED` for an unknown or disabled curve.

### `noxtls_ecc_curve_free`

```c
noxtls_return_t noxtls_ecc_curve_free(ecc_curve_params_t *curve);
```

Clear a curve parameter structure.

Parameter buffers are not freed: library parameters are read-only constants and caller-built buffers stay owned by the caller.

**Parameters:**

- `curve` (in, out): Structure to clear.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` if curve is NULL.

### `noxtls_ecc_curve_order_size`

```c
uint32_t noxtls_ecc_curve_order_size(const ecc_curve_params_t *curve);
```

Return the length in bytes of the group order n of a curve.

**Parameters:**

- `curve` (in): Curve parameters. May be NULL.

**Returns:** `curve->n_size` when set, otherwise `curve->size`. Equal to the coordinate size for every curve except secp224k1 (29 instead of 28). 0 if curve is NULL.

### `noxtls_ecc_random_scalar`

```c
noxtls_return_t noxtls_ecc_random_scalar(uint8_t *out,
                                         const ecc_curve_params_t *curve,
                                         uint32_t rng_slot);
```

Draw a uniformly random scalar in [1, n-1] by rejection sampling.

FIPS 186-5 A.2.2 / A.3.2: draws bitlen(n) bits from the PKC DRBG and accepts the draw when 0 &lt; k &lt; n (decided in constant time), so the result carries no modulo bias on any order (brainpool orders are about 0.66 * 2^bitlen(n)). For secp224k1, whose 225-bit order exceeds the 28-octet coordinate, the scalar is drawn from [1, 2^224 - 1]. Used for EC private keys and ECDSA nonces.

**Parameters:**

- `out` (out): Scalar, `noxtls_ecc_curve_order_size`(curve) octets big-endian (wiped on failure)
- `curve` (in): Curve parameters (n required)
- `rng_slot` (in): PKC DRBG slot (`NOXTLS_PKC_RNG_SLOT_`*, see `noxtls_pkc_rng`.h)

**Returns:** `NOXTLS_RETURN_SUCCESS`; `NOXTLS_RETURN_NULL`; `NOXTLS_RETURN_INVALID_PARAM`; the DRBG error; or `NOXTLS_RETURN_FAILED` after `NOXTLS_ECC_KEYGEN_MAX_ATTEMPTS` rejected draws

## Point functions

### `noxtls_ecc_point_init`

```c
noxtls_return_t noxtls_ecc_point_init(ecc_point_t *point, uint32_t size);
```

Zero a point and set its coordinate size.

An all-zero point represents the point at infinity.

**Parameters:**

- `point` (out): Point to initialize. Caller-allocated. Holds no heap memory.
- `size` (in): Coordinate size in bytes (`curve->size`, at most `ECC_MAX_KEY_SIZE`). Stored without a range check.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` if point is NULL.

### `noxtls_ecc_point_add`

```c
noxtls_return_t noxtls_ecc_point_add(ecc_point_t *result,
                                     const ecc_point_t *p1,
                                     const ecc_point_t *p2,
                                     const ecc_curve_params_t *curve);
```

Add two affine points: result = p1 + p2.

Handles the point at infinity, doubling (p1 equal to p2) and inverse points. Inputs are not checked to be on the curve. Not constant time with respect to the points: use it for public data.

**Parameters:**

- `result` (out): Receives the sum. May alias p1 or p2.
- `p1` (in): First point, coordinates big-endian, `curve->size` bytes each.
- `p2` (in): Second point.
- `curve` (in): Curve parameters.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` for NULL pointers. `NOXTLS_RETURN_FAILED` for an invalid curve size or an arithmetic failure.

### `noxtls_ecc_point_double`

```c
noxtls_return_t noxtls_ecc_point_double(ecc_point_t *result,
                                        const ecc_point_t *p,
                                        const ecc_curve_params_t *curve);
```

Double an affine point: result = 2 * p.

**Parameters:**

- `result` (out): Receives the doubled point. May alias p.
- `p` (in): Point to double.
- `curve` (in): Curve parameters.

**Returns:** Same as `noxtls_ecc_point_add`(result, p, p, curve).

### `noxtls_ecc_point_multiply`

```c
noxtls_return_t noxtls_ecc_point_multiply(ecc_point_t *result,
                                          const uint8_t *scalar,
                                          const ecc_point_t *point,
                                          const ecc_curve_params_t *curve);
```

Scalar multiplication: result = scalar * point.

This is the secret-scalar primitive behind key generation, ECDH and ECDSA signing. A registered accelerator port is tried first. On any failure the result is wiped, so a caller never sees a partially computed point together with an error. The point is not validated here: validate untrusted points with `noxtls_ecc_point_validate_public()` first.

**Parameters:**

- `result` (out): Receives the product as an affine point.
- `scalar` (in): Scalar, big-endian, `curve->size` bytes. Treated as secret.
- `point` (in): Point to multiply (for example `&curve->G`).
- `curve` (in): Curve parameters.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success, `NOXTLS_RETURN_NULL` for NULL pointers, or another error code if the inputs are rejected or the arithmetic fails.

### `noxtls_ecc_point_muladd`

```c
noxtls_return_t noxtls_ecc_point_muladd(ecc_point_t *result,
                                        const uint8_t *scalar1,
                                        const ecc_point_t *point1,
                                        const uint8_t *scalar2,
                                        const ecc_point_t *point2,
                                        const ecc_curve_params_t *curve);
```

Joint scalar multiplication: result = scalar1 * point1 + scalar2 * point2.

Used by ECDSA verification (u1 * G + u2 * Q). Intended for public scalars: do not pass secret scalars. On any failure the result is wiped.

**Parameters:**

- `result` (out): Receives the sum as an affine point.
- `scalar1` (in): First scalar, big-endian, `curve->size` bytes.
- `point1` (in): First point.
- `scalar2` (in): Second scalar, big-endian, `curve->size` bytes.
- `point2` (in): Second point.
- `curve` (in): Curve parameters.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success, `NOXTLS_RETURN_NULL` for NULL pointers, or another error code if the inputs are rejected or the arithmetic fails.

### `noxtls_ecc_point_is_on_curve`

```c
noxtls_return_t noxtls_ecc_point_is_on_curve(const ecc_point_t *point,
                                             const ecc_curve_params_t *curve);
```

Check that a point satisfies the curve equation y^2 = x^3 + a`*x` + b (mod p).

The point at infinity (all zero) is accepted. For untrusted peer keys use `noxtls_ecc_point_validate_public()`, which also rejects infinity and out-of-range coordinates.

**Parameters:**

- `point` (in): Point to check.
- `curve` (in): Curve parameters.

**Returns:** `NOXTLS_RETURN_SUCCESS` if the point is on the curve or is the point at infinity. `NOXTLS_RETURN_NULL` for NULL pointers. `NOXTLS_RETURN_FAILED` if it is not on the curve or the curve parameters are incomplete.

### `noxtls_ecc_point_validate_public`

```c
noxtls_return_t noxtls_ecc_point_validate_public(const ecc_point_t *point,
                                                 const ecc_curve_params_t *curve);
```

Full public-key validation of a point before it is used with a secret scalar.

Checks that `point->size` matches the curve, that the point is not the point at infinity, that both coordinates are below p, and that the point is on the curve. All built-in curves have cofactor 1, so no further subgroup check is needed.

**Parameters:**

- `point` (in): Point to validate.
- `curve` (in): Curve parameters.

**Returns:** `NOXTLS_RETURN_SUCCESS` if the point is a valid public key. `NOXTLS_RETURN_NULL` for NULL pointers. `NOXTLS_RETURN_INVALID_PARAM` for a size mismatch. `NOXTLS_RETURN_FAILED` for infinity, out-of-range coordinates or a point off the curve. `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` if working memory cannot be allocated.

### `noxtls_ecc_point_multiply_uses_ref`

```c
int noxtls_ecc_point_multiply_uses_ref(void);
```

Report whether point multiplication was built to use the reference implementation.

**Returns:** 1 if the library was built with `NOXTLS_ECC_USE_REF_POINT_MUL`, otherwise 0 (the default in-house implementation).

### `noxtls_ecc_point_mul_window_size`

```c
int noxtls_ecc_point_mul_window_size(void);
```

Return the configured window size for point multiplication.

**Returns:** `NOXTLS_ECC_POINT_MUL_WINDOW_SIZE` when it is 2 or more (windowed), otherwise 0 (ladder only).

### `noxtls_ecc_yield`

```c
void noxtls_ecc_yield(void);
```

Cooperative service hook called at software ECC arithmetic boundaries.

The portable implementation is a weak no-op. An integrator may override it, for example to feed a watchdog or yield to a scheduler during long operations. It is never called with scalar bits as arguments. An override must preserve all inputs, run in task context, and either serialize other ECC callers or disable global precompute caches and shared scratch. Hardware accelerator calls and individual field multiplications are not sliced. `NOXTLS_ECC_COOPERATIVE_SERVICE_VERSION` identifies the hook contract.

## Key management

### `noxtls_ecc_key_init`

```c
noxtls_return_t noxtls_ecc_key_init(ecc_key_t *key, ecc_curve_t curve_type);
```

Initialize an ECC key for a curve: zero the structure and allocate the private scalar.

Sets `key->curve` to the library's shared descriptor for the curve and allocates `key->d` (`curve->size` bytes, zeroed). The public point Q is set to the point at infinity. To load a public key, copy the coordinates into `key->Q.x` and `key->Q.y` (big-endian, `curve->size` bytes). Any previous content of key is overwritten without being freed.

**Parameters:**

- `key` (out): Key structure. Caller-allocated. Release with `noxtls_ecc_key_free()`. The key must stay at the same address while it is bound with `noxtls_ecc_opaque_bind()`.
- `curve_type` (in): Curve id (`NOXTLS_ECC_SECP256R1` and so on).

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` if key is NULL. `NOXTLS_RETURN_FAILED` for an unknown or disabled curve. `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` if the scalar cannot be allocated.

### `noxtls_ecc_key_generate`

```c
noxtls_return_t noxtls_ecc_key_generate(ecc_key_t *key, ecc_curve_t curve_type);
```

Generate an ECC key pair on a curve.

Calls `noxtls_ecc_key_init()` itself, so key must be uninitialized. The private scalar is drawn uniformly from [1, n-1] by rejection sampling from the PKC DRBG, so an entropy source must be available, and Q = d * G. On failure the scalar is wiped: call `noxtls_ecc_key_free()`.

**Parameters:**

- `key` (out): Key structure. Caller-allocated. Release with `noxtls_ecc_key_free()`.
- `curve_type` (in): Curve id (`NOXTLS_ECC_SECP256R1` and so on).

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` if key is NULL. Otherwise the `noxtls_ecc_key_init()` error, or `NOXTLS_RETURN_FAILED` or another error code for a DRBG or arithmetic failure.

### `noxtls_ecc_key_import_private`

```c
noxtls_return_t noxtls_ecc_key_import_private(ecc_key_t *key,
                                              ecc_curve_t curve_type,
                                              const uint8_t *private_scalar,
                                              uint32_t private_scalar_len);
```

Import a big-endian private scalar and derive its public point.

Like `noxtls_ecc_key_generate()`, this initializes key, which must be uninitialized. The scalar must be in [1, n-1]. Shorter values are left-padded with zeros. If the import fails after initialization, the key material is wiped: call `noxtls_ecc_key_free()`.

**Parameters:**

- `key` (out): Key structure. Caller-allocated. Release with `noxtls_ecc_key_free()`.
- `curve_type` (in): Curve id (`NOXTLS_ECC_SECP256R1` and so on).
- `private_scalar` (in): Private scalar, big-endian. Copied.
- `private_scalar_len` (in): Length in bytes, 1 to the curve coordinate size.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` for NULL pointers. `NOXTLS_RETURN_INVALID_KEY_SIZE` for a zero or oversized length. `NOXTLS_RETURN_INVALID_PARAM` for a scalar of zero or not below n. Otherwise the `noxtls_ecc_key_init()` or point multiplication error.

### `noxtls_ecc_key_free`

```c
noxtls_return_t noxtls_ecc_key_free(ecc_key_t *key);
```

Wipe and free the private scalar of an ECC key and remove any opaque binding.

Wipes `key->d_size` bytes of the scalar before freeing it. The curve descriptor is shared library data and is not freed. The structure itself is not freed or fully zeroed.

**Parameters:**

- `key` (in, out): Key initialized by `noxtls_ecc_key_init()`, `noxtls_ecc_key_generate()` or `noxtls_ecc_key_import_private()`.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` if key is NULL.

## ECDH

The shared secret is the x coordinate of the product of your private scalar and the peer public point. The failure codes are specific to ECDH (`NOXTLS_RETURN_ECDH_PEER_PUBLIC_KEY_INVALID` and so on) so that field logs can tell a bad peer key from an internal failure.

### `noxtls_ecdh_compute_shared_secret_ex`

```c
noxtls_return_t noxtls_ecdh_compute_shared_secret_ex(ecc_key_t *private_key,
                                                     const ecc_point_t *peer_public_key,
                                                     uint8_t *shared_secret,
                                                     uint32_t *shared_secret_len,
                                                     noxtls_ecdh_diagnostic_t *diagnostic);
```

Compute an ECDH shared secret and report non-secret failure provenance.

Diagnostic form of `noxtls_ecdh_compute_shared_secret()`. The peer point is validated (not the point at infinity, coordinates below p, on the curve) before the secret scalar is used. A registered accelerator port is tried first and the portable scalar multiplication is used when it declines. With `NOXTLS_FEATURE_ATECC608`, a key bound with `noxtls_ecc_opaque_bind()` is routed to its crypto provider.

**Parameters:**

- `private_key` (in): Local ECC key with private scalar d and curve set.
- `peer_public_key` (in): Peer public point on the same curve. size must equal the curve coordinate size.
- `shared_secret` (out): Receives the x coordinate of the shared point, big-endian, curve coordinate size in bytes (32 for P-256, 48 for P-384, 66 for P-521). Caller-allocated. Secret: wipe after use. Feed it to a KDF, do not use it directly as a key.
- `shared_secret_len` (in, out): In: capacity of shared_secret in bytes. Out: bytes written.
- `diagnostic` (out): Optional. Receives the failing stage (`NOXTLS_ECDH_DIAGNOSTIC_`*) and the internal result. May be NULL. Never contains key material.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` for NULL pointers. `NOXTLS_RETURN_ECDH_PRIVATE_KEY_INVALID` if the key has no curve. `NOXTLS_RETURN_ECDH_OUTPUT_TOO_SMALL` if the buffer is smaller than the coordinate size. `NOXTLS_RETURN_ECDH_PEER_PUBLIC_KEY_INVALID` if the peer point fails validation. `NOXTLS_RETURN_ECDH_SCALAR_MULTIPLY_FAILED` if the multiplication fails. `NOXTLS_RETURN_ECDH_SHARED_POINT_INFINITY` if the result is the point at infinity.

### `noxtls_ecdh_compute_shared_secret`

```c
noxtls_return_t noxtls_ecdh_compute_shared_secret(ecc_key_t *private_key,
                                                  const ecc_point_t *peer_public_key,
                                                  uint8_t *shared_secret,
                                                  uint32_t *shared_secret_len);
```

Compute an ECDH shared secret: the x coordinate of private_key * peer_public_key.

Equivalent to `noxtls_ecdh_compute_shared_secret_ex()` with a NULL diagnostic.

**Parameters:**

- `private_key` (in): Local ECC key with private scalar d and curve set.
- `peer_public_key` (in): Peer public point on the same curve. Validated before use.
- `shared_secret` (out): Receives the x coordinate of the shared point, big-endian, curve coordinate size in bytes. Caller-allocated. Secret: wipe after use.
- `shared_secret_len` (in, out): In: capacity of shared_secret in bytes. Out: bytes written.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success, otherwise the same codes as `noxtls_ecdh_compute_shared_secret_ex()`.

### `noxtls_ecdh_compute_shared_secret_accel_port`

```c
noxtls_return_t noxtls_ecdh_compute_shared_secret_accel_port(const ecc_key_t *private_key,
                                                             const ecc_point_t *peer_public_key,
                                                             uint8_t *shared_secret,
                                                             uint32_t *shared_secret_len);
```

Platform hook: compute the ECDH shared secret with a hardware accelerator.

Implemented by the selected accelerator port. The portable build provides a version that returns `NOXTLS_RETURN_NOT_SUPPORTED`. Applications call `noxtls_ecdh_compute_shared_secret()` instead of this function.

**Parameters:**

- `private_key` (in): Local ECC key.
- `peer_public_key` (in): Peer public point, already validated by the caller.
- `shared_secret` (out): Receives the x coordinate of the shared point, big-endian.
- `shared_secret_len` (in, out): In: capacity of shared_secret in bytes. Out: bytes written.

**Returns:** `NOXTLS_RETURN_SUCCESS` if the accelerator produced the secret. Any other value, normally `NOXTLS_RETURN_NOT_SUPPORTED`, makes the caller use the portable implementation.

## ECDSA

Signatures are stored as fixed-width `r` and `s`. X.509 and TLS carry them DER-encoded: convert with `noxtls_ecdsa_signature_parse_der()`. `noxtls_ecdsa_sign_digest()` and `noxtls_ecdsa_verify_digest()` return `NOXTLS_RETURN_INVALID_PARAM` for a digest length of 0 or above 64.

### `noxtls_ecdsa_sign`

```c
noxtls_return_t noxtls_ecdsa_sign(const ecc_key_t *key,
                                  const uint8_t *noxtls_message,
                                  uint32_t message_len,
                                  ecdsa_signature_t *signature,
                                  noxtls_hash_algos_t hash_algo);
```

Sign a message with ECDSA: the message is hashed, then signed.

The per-signature nonce is a uniformly random scalar from the PKC DRBG (`noxtls_ecc_random_scalar()`), so an entropy source must be available. With `NOXTLS_FEATURE_ATECC608`, a key bound with `noxtls_ecc_opaque_bind()` is signed by its crypto provider.

**Parameters:**

- `key` (in): ECC key with private scalar d and curve set.
- `noxtls_message` (in): Message bytes. Must not be NULL.
- `message_len` (in): Message length in bytes.
- `signature` (out): Receives r and s (curve coordinate size each, big-endian) and size. Caller-allocated. Holds no heap memory.
- `hash_algo` (in): Digest: `NOXTLS_HASH_MD5`, `NOXTLS_HASH_SHA1`, `NOXTLS_HASH_SHA_224`, `NOXTLS_HASH_SHA_256`, `NOXTLS_HASH_SHA_384` or `NOXTLS_HASH_SHA_512`. The digest must be enabled in the build.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` for NULL pointers. `NOXTLS_RETURN_INVALID_ALGORITHM` for an unknown hash_algo. `NOXTLS_RETURN_NOT_SUPPORTED` for a digest that ECDSA does not support or that is compiled out. `NOXTLS_RETURN_FAILED` or another error code for a key without a private scalar or curve, or a DRBG, allocation or arithmetic failure.

### `noxtls_ecdsa_verify`

```c
noxtls_return_t noxtls_ecdsa_verify(const ecc_key_t *key,
                                    const uint8_t *noxtls_message,
                                    uint32_t message_len,
                                    const ecdsa_signature_t *signature,
                                    noxtls_hash_algos_t hash_algo);
```

Verify an ECDSA signature over a message.

The public point is validated (`noxtls_ecc_point_validate_public()`) and r and s are range-checked before any point arithmetic.

**Parameters:**

- `key` (in): ECC key with public point Q and curve set. The private scalar is not used.
- `noxtls_message` (in): Message bytes. Must not be NULL.
- `message_len` (in): Message length in bytes.
- `signature` (in): Signature with r and s as curve coordinate size big-endian values.
- `hash_algo` (in): Digest used by the signer (same set as `noxtls_ecdsa_sign()`).

**Returns:** `NOXTLS_RETURN_SUCCESS` if the signature is valid. `NOXTLS_RETURN_NULL` for NULL pointers. `NOXTLS_RETURN_INVALID_ALGORITHM` or `NOXTLS_RETURN_NOT_SUPPORTED` for an unusable hash_algo. `NOXTLS_RETURN_FAILED` or another error code for an invalid public key or a signature that does not verify. Treat every value other than `NOXTLS_RETURN_SUCCESS` as an invalid signature.

### `noxtls_ecdsa_sign_digest`

```c
noxtls_return_t noxtls_ecdsa_sign_digest(const ecc_key_t *key,
                                         const uint8_t *digest,
                                         uint32_t digest_len,
                                         ecdsa_signature_t *signature);
```

Sign a precomputed message digest with ECDSA.

Same as `noxtls_ecdsa_sign()` but the caller supplies the digest, for example a running TLS 1.2 transcript hash for CertificateVerify. A digest longer than the curve order is truncated to its leftmost bits as FIPS 186 requires.

**Parameters:**

- `key` (in): ECC key with private scalar d and curve set.
- `digest` (in): Digest bytes. Must not be NULL.
- `digest_len` (in): Digest length in bytes, 1 to 64.
- `signature` (out): Receives r and s (curve coordinate size each, big-endian) and size.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success, otherwise an error code as for `noxtls_ecdsa_sign()`.

### `noxtls_ecdsa_verify_digest`

```c
noxtls_return_t noxtls_ecdsa_verify_digest(const ecc_key_t *key,
                                           const uint8_t *digest,
                                           uint32_t digest_len,
                                           const ecdsa_signature_t *signature);
```

Verify an ECDSA signature against a precomputed message digest.

**Parameters:**

- `key` (in): ECC key with public point Q and curve set.
- `digest` (in): Digest bytes. Must not be NULL.
- `digest_len` (in): Digest length in bytes, 1 to 64.
- `signature` (in): Signature with r and s as curve coordinate size big-endian values.

**Returns:** `NOXTLS_RETURN_SUCCESS` if the signature is valid, otherwise an error code as for `noxtls_ecdsa_verify()`. Treat every value other than `NOXTLS_RETURN_SUCCESS` as an invalid signature.

### `noxtls_ecdsa_signature_init`

```c
noxtls_return_t noxtls_ecdsa_signature_init(ecdsa_signature_t *sig, uint32_t size);
```

Zero an ECDSA signature structure and set its coordinate size.

**Parameters:**

- `sig` (out): Signature structure. Caller-allocated. Holds no heap memory.
- `size` (in): Length of r and s in bytes (the curve coordinate size, at most `ECC_MAX_KEY_SIZE`). The value is stored without a range check.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` if sig is NULL.

### `noxtls_ecdsa_signature_free`

```c
noxtls_return_t noxtls_ecdsa_signature_free(ecdsa_signature_t *sig);
```

Zero an ECDSA signature structure.

**Parameters:**

- `sig` (in, out): Signature structure. r, s and size are cleared. Nothing is freed.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` if sig is NULL.

### `noxtls_ecdsa_signature_parse_der`

```c
noxtls_return_t noxtls_ecdsa_signature_parse_der(const uint8_t *der,
                                                 uint32_t der_len,
                                                 ecdsa_signature_t *out,
                                                 uint32_t coord_size);
```

Parse a DER ECDSA-Sig-Value (SEQUENCE of two INTEGERs r and s) into fixed-width r and s.

This is the signature encoding used in X.509 certificates and TLS. Each integer is right-aligned into coord_size bytes. Trailing data and integers that do not fit are rejected.

**Parameters:**

- `der` (in): DER-encoded signature.
- `der_len` (in): Length of der in bytes.
- `out` (out): Receives r, s and size = coord_size. Caller-allocated.
- `coord_size` (in): Curve coordinate size in bytes (32 for P-256, 48 for P-384, 66 for P-521). 1 to `ECC_MAX_KEY_SIZE`.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` for NULL pointers or a coord_size of 0 or above `ECC_MAX_KEY_SIZE`. `NOXTLS_RETURN_BAD_DATA` for malformed DER.

### `noxtls_ecdsa_last_sign_timing`

```c
const noxtls_ecdsa_sign_timing_t *noxtls_ecdsa_last_sign_timing(void);
```

Return the timing breakdown of the most recent `noxtls_ecdsa_sign()` call.

Timing is recorded only when the library is built with `NOXTLS_ECDSA_PROFILE` or `NOXTLS_ECC_PERFORMANCE_DIAGNOSTICS`. Otherwise the record is all zero. The record is process global and is not protected against concurrent signers.

**Returns:** Pointer to a library-owned record. Never NULL. Do not free it.

## Accelerator telemetry

A platform port can replace point multiplication with a hardware accelerator. These functions report what the accelerator did. With the portable port they report that no accelerator is present.

### `noxtls_ecc_accel_is_ready`

```c
int noxtls_ecc_accel_is_ready(void);
```

Report whether a point-multiplication accelerator is present and initialized.

This and the other `noxtls_ecc_accel_` functions are telemetry for the optional platform accelerator. They expose control flow only: no key, scalar or point material is retained or reported. The portable port reports no accelerator.

**Returns:** Non-zero when the accelerator is ready, 0 otherwise.

### `noxtls_ecc_accel_operation_count`

```c
uint32_t noxtls_ecc_accel_operation_count(void);
```

Return the number of point multiplications completed by the accelerator.

**Returns:** Operation count since start. A growing count is the authoritative indication that the accelerator is being used. 0 with the portable port.

### `noxtls_ecc_accel_fallback_count`

```c
uint32_t noxtls_ecc_accel_fallback_count(void);
```

Return the number of operations that fell back from the accelerator to software.

**Returns:** Fallback count since start.

### `noxtls_ecc_accel_note_fallback`

```c
void noxtls_ecc_accel_note_fallback(void);
```

Record one accelerator fallback (called by the library when it uses the software path).

### `noxtls_ecc_accel_last_rc`

```c
int32_t noxtls_ecc_accel_last_rc(void);
```

Return the result code of the most recent accelerator request.

**Returns:** A `noxtls_return_t` value as int32_t. `NOXTLS_RETURN_NOT_SUPPORTED` with the portable port.

### `noxtls_ecc_accel_last_status`

```c
uint32_t noxtls_ecc_accel_last_status(void);
```

Return the raw status word of the most recent accelerator request.

**Returns:** Port-specific status. 0 with the portable port.

### `noxtls_ecc_accel_last_stage`

```c
uint32_t noxtls_ecc_accel_last_stage(void);
```

Return the stage reached by the most recent accelerator request.

**Returns:** Port-specific stage number. 0 with the portable port.

### `noxtls_ecc_accel_input_echo_ok`

```c
int noxtls_ecc_accel_input_echo_ok(void);
```

Report whether the accelerator input read-back self check passed.

**Returns:** Non-zero when the check passed, 0 otherwise or with the portable port.

## Bignum helpers

```c
#include "pkc/rsa/noxtls_bignum.h"
```

The ECC, RSA, DH and DSA code share a set of big-integer helpers that work on big-endian byte arrays. The header marks them as internal: they are documented here because port and test code sometimes needs them, but they are not a stable API. Lengths are in bytes. Functions that return `noxtls_return_t` return `NOXTLS_RETURN_SUCCESS` on success.

```c
int32_t noxtls_bn_cmp(const uint8_t *a, const uint8_t *b, uint32_t len);
int32_t noxtls_bn_is_zero(const uint8_t *a, uint32_t len);
int32_t noxtls_bn_is_one(const uint8_t *a, uint32_t len);
noxtls_return_t noxtls_bn_copy(uint8_t *dst, const uint8_t *src, uint32_t len);
noxtls_return_t noxtls_bn_add(uint8_t *result, const uint8_t *a, const uint8_t *b, uint32_t len);
noxtls_return_t noxtls_bn_sub(uint8_t *result, const uint8_t *a, const uint8_t *b, uint32_t len);
noxtls_return_t noxtls_bn_mul(uint8_t *result, const uint8_t *a, uint32_t a_len, const uint8_t *b, uint32_t b_len);
noxtls_return_t noxtls_bn_rshift1(uint8_t *a, uint32_t len);
noxtls_return_t noxtls_bn_mod(uint8_t *result, const uint8_t *a, uint32_t a_len, const uint8_t *mod, uint32_t mod_len);
noxtls_return_t noxtls_bn_mod_exp(uint8_t *result, const uint8_t *base, const uint8_t *exp, uint32_t exp_len, const uint8_t *mod, uint32_t mod_len);
noxtls_return_t noxtls_bn_mod_inv(uint8_t *result, const uint8_t *a, uint32_t a_len, const uint8_t *m, uint32_t m_len);
```

| Function | What it does |
|---|---|
| `noxtls_bn_cmp` | Compares two `len`-byte integers. Returns 1 if a is greater than b, -1 if a is less than b, 0 if they are equal. |
| `noxtls_bn_is_zero` | Returns 1 if the integer is zero, 0 otherwise |
| `noxtls_bn_is_one` | Returns 1 if the integer is one, 0 otherwise |
| `noxtls_bn_copy` | Copies `len` bytes from `src` to `dst` |
| `noxtls_bn_add` | result = a + b, all `len` bytes |
| `noxtls_bn_sub` | result = a - b, all `len` bytes. Assumes a is not less than b. |
| `noxtls_bn_mul` | result = a * b. `result` must hold `a_len + b_len` bytes. Limb-based schoolbook multiplication with 32-bit limbs. |
| `noxtls_bn_rshift1` | Shifts `a` right by one bit in place |
| `noxtls_bn_mod` | result = a mod `mod`, `mod_len` bytes. Variable time: use it for public operands only. `noxtls_bn_mod_ct()` is the constant-time form. |
| `noxtls_bn_mod_exp` | result = base ^ exp mod `mod`, `mod_len` bytes |
| `noxtls_bn_mod_inv` | result = a^-1 mod m by the binary extended Euclidean algorithm. Variable time: `noxtls_bn_mod_inv_prime_ct()` is the constant-time form for a prime modulus. |

## Performance notes

- P-521 (secp521r1). Since 0.3.0, P-521 field multiplication uses a dedicated reduction modulo the Mersenne prime 2^521 - 1, on the stack and with no heap use, instead of generic bignum division. Measured with GCC -O2 on a host machine, ECDSA P-521 signing went from 378 ms to 13 ms (about 29 times faster) and verification from 1,020 ms to 26 ms (about 39 times faster). Define `NOXTLS_P521_GENERIC_ARITHMETIC=1` to use the generic path instead.
- brainpoolP512r1 still uses generic bignum division for each field multiplication, about 0.2 to 0.5 s per scalar multiplication at -O2 on a host machine and much longer on small cores. P-521 and brainpoolP512r1 scalar multiplication uses a Montgomery ladder (one addition and one doubling per bit of n) without windowing. Prefer P-256 or P-384 on constrained targets.

## Security notes

- Validate peer keys. `noxtls_ecdh_compute_shared_secret()` and `noxtls_ecdsa_verify()` validate the public point themselves. If you call `noxtls_ecc_point_multiply()` directly with a point from outside, call `noxtls_ecc_point_validate_public()` first.
- Treat every return value other than `NOXTLS_RETURN_SUCCESS` from a verify function as an invalid signature.
- Do not use the ECDH output directly as a key. Derive keys from it with [HKDF](./kdf.md).
- ECDSA nonces are random, so signing needs a working entropy source. A repeated or biased nonce reveals the private key.
- Fixed-length scalars. Every software scalar multiplication first rewrites the scalar k as k' = 2^T + ((k - 2^T) mod n) for a fixed bit position T (bitlen(n) for the window and ladder paths, d * w - 1 for the P-256 comb). k' is congruent to k, has the same bit length for every scalar, and its top digit is never zero, so the ladder, window and comb loops start from a real point at the same step and run the same number of doublings and additions whatever the scalar's length. Zero digits perform a real addition whose result is discarded with a constant-time select. This removes the nonce-length (Minerva and TPM-FAIL class) and zero-digit timing signals of earlier releases. A caller-supplied scalar k ≥ n is first reduced modulo n (constant-time reduction). Keys, nonces and PAKE scalars generated by the library are always below n.
- Random scalars. EC private keys and ECDSA nonces are drawn with `noxtls_ecc_random_scalar()`: bitlen(n) random bits, accepted only when 0 &lt; k &lt; n (FIPS 186-5 A.2.2 and A.3.2 rejection sampling, decided in constant time). Earlier releases reduced size*8 random bits modulo n, which biased brainpool nonces (orders about 0.66 * 2^bitlen(n)).
- Erasure. Precompute tables, their Z arrays, the Jacobian accumulators of the ladder, window and comb loops, the P-256 field-multiply temporaries and the ECDSA P-256 scalar temporaries are erased before release.
- Not covered. The P-256 field reduction and the generic bignum field arithmetic used by brainpool and the Koblitz curves are not constant time at the level of a single field operation. P-384 and P-521 use fixed-sequence reductions.
- Threading. The PKC DRBG is shared state. See [Threading](../guides/threading.md) and `noxtls_pkc_rng_generate()` on the [Public key crypto](./pkc.md) page.

## See also

- [ECC opaque keys](./ecc_opaque.md) for private keys held in a secure element
- [X25519](./x25519.md), [Ed25519](./ed25519.md)
- [Certificates](./certs.md)
- [Common hash API](./hash.md) for `noxtls_hash_algos_t`
- [Return codes](./return_codes.md)
