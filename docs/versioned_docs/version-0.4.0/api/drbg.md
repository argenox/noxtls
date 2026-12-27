---
sidebar_position: 24
title: DRBG
description: "AES CTR_DRBG (NIST SP 800-90A) C API in NoxTLS: instantiate, generate, reseed, entropy source selection and the custom entropy callback contract."
---

# DRBG

The DRBG module is the random number generator of NoxTLS. It implements CTR_DRBG with AES-128, AES-192 or AES-256 per NIST SP 800-90A Rev.1 section 10.2.1, and the entropy source selection that feeds it. TLS, key generation and signing all draw their random bits through this module.

A DRBG expands entropy input into a stream of pseudorandom output, with controlled reseeding. Its security depends on the entropy source, correct instantiation and the reseed policy. For the task-oriented view (how to connect a hardware TRNG, what to check on a new board), see the [entropy guide](../guides/entropy.md).

## Header and build flags

```c
#include "noxtls_drbg.h"
```

| Item | Value |
|---|---|
| Source | `noxtls-lib/drbg/noxtls_drbg.h`, `noxtls-lib/drbg/noxtls_drbg.c` |
| CMake option | `NOXTLS_CFG_FEATURE_DRBG` (default `ON`) |
| Preprocessor macro | `NOXTLS_FEATURE_DRBG` |
| CMake target | `noxtls_drbg` (links `noxtls_encryption` for AES) |

Compile-time settings:

| Macro | Default | Meaning |
|---|---|---|
| `DRBG_RESEED_INTERVAL` | 2^48 | Generate requests between automatic reseeds. This is the SP 800-90A maximum. Lower it with `-D` |
| `NOXTLS_PKC_RNG_RESEED_INTERVAL` | `1024` | Requests between reseeds of the shared PKC DRBG (0 leaves only `DRBG_RESEED_INTERVAL`) |
| `NOXTLS_DRBG_FORK_DETECT` | 1 on hosted POSIX, else 0 | Reseed in a forked child process before its first output |
| `NOXTLS_CUSTOM_ENTROPY_ONLY` | not defined | When defined, only the custom entropy callback is used. The operating-system sources and the dummy source are disabled |

## Types and constants

### Sizes

| `drbg_aes_type_t` | Security strength | Key length | `seedlen` |
|---|---|---|---|
| `DRBG_AES128` | 128 bits | `DRBG_KEYLEN_AES128`, 16 bytes | `DRBG_SEEDLEN_AES128`, 32 bytes |
| `DRBG_AES192` | 192 bits | `DRBG_KEYLEN_AES192`, 24 bytes | `DRBG_SEEDLEN_AES192`, 40 bytes |
| `DRBG_AES256` | 256 bits | `DRBG_KEYLEN_AES256`, 32 bytes | `DRBG_SEEDLEN_AES256`, 48 bytes |

The security strength equals the AES key length. `seedlen` is the key length plus `DRBG_BLOCKLEN` (16 bytes). A single generate request is limited to `DRBG_MAX_BITS_PER_REQUEST` (2^19 bits, 65,536 bytes).

### Variants and instantiation flags

| Variant | Selected by | Entropy input | Nonce, personalization and additional input |
|---|---|---|---|
| With derivation function (`Block_Cipher_df`, section 10.3.2) | `drbg_instantiate()`, or `drbg_instantiate_ex()` with flags 0 | At least the security strength. Entropy plus nonce at least 1.5 times the security strength | Any length |
| Without derivation function | `drbg_instantiate_ex()` with `DRBG_FLAG_NO_DF` | Exactly `seedlen` bytes of full entropy | No nonce. Personalization string and additional input at most `seedlen` bytes (zero padded) |

Use the derivation-function variant unless the entropy source is a validated full-entropy source.

Flags passed to `drbg_instantiate_ex()` are fixed for the life of the instantiation:

- `DRBG_FLAG_NO_DF`: no derivation function (sections 10.2.1.3.1, 10.2.1.4.1, 10.2.1.5.1).
- `DRBG_FLAG_PREDICTION_RESISTANCE`: every `drbg_generate()` call first reseeds from the entropy source (section 9.3.1).

### `drbg_state_t`

The DRBG working state, 64 bytes. You allocate it (stack, static or heap). The library does not allocate memory. It holds `V`, the key, the 64-bit reseed counter, the AES variant, the instantiated flag, the instantiation flags and the fork id recorded at the last seed. Treat the fields as private.

A `drbg_state_t` is not thread safe. Use one instance per thread, or protect a shared instance with your own lock. The state contains secrets. Call `noxtls_drbg_uninstantiate` when you are done.

### `noxtls_entropy_source_t`

Selects where `noxtls_drbg_get_entropy` reads entropy:

| Value | Behavior |
|---|---|
| `NOXTLS_ENTROPY_SOURCE_AUTO` | Default. Tries the hardware entropy port when one is built in, then the operating-system source: BCryptGenRandom or CryptGenRandom on Windows, `/dev/urandom` on POSIX. On Zephyr and `NOXTLS_CUSTOM_ENTROPY_ONLY` builds it uses the custom callback |
| `NOXTLS_ENTROPY_SOURCE_WINDOWS_CSPRNG` | Windows CSPRNG only. Fails on other platforms |
| `NOXTLS_ENTROPY_SOURCE_UNIX_URANDOM` | `/dev/urandom` only. Fails on Windows |
| `NOXTLS_ENTROPY_SOURCE_CUSTOM` | The callback installed with `noxtls_drbg_set_entropy_callback`. Fails if none is installed |
| `NOXTLS_ENTROPY_SOURCE_DUMMY` | Predictable test pattern. For tests only. Never select it in a product |

A source that cannot deliver returns an error. The library never falls back to predictable bytes.

### `noxtls_entropy_cb_t`

```c
typedef noxtls_return_t (*noxtls_entropy_cb_t)(uint8_t *entropy_cb_out, uint32_t entropy_cb_out_len);
```

Custom entropy callback. It is used for `NOXTLS_ENTROPY_SOURCE_CUSTOM`, and as the AUTO source on Zephyr and in `NOXTLS_CUSTOM_ENTROPY_ONLY` builds.

Contract for ports:

- Exact output. Fill exactly `entropy_cb_out_len` bytes and return `NOXTLS_RETURN_SUCCESS`, or return another code. The DRBG then fails closed. Never report success for fewer, stale or repeated bytes.
- Full entropy per byte. Every byte must carry 8 bits of min-entropy. Suitable sources are an OS CSPRNG, an SP 800-90B validated conditioned source, or a raw TRNG that the port conditions or oversamples.
- Request sizes. Instantiation asks for 1.5 times the security strength (entropy input and nonce in one request, as SP 800-90C allows). A reseed asks for the security strength. The no-df variant asks for `seedlen` bytes.
- Health tests. Noise-source health tests are the port's job: the SP 800-90B section 4.4 repetition count and adaptive proportion tests, and start-up tests. The library only rejects a block whose bytes are all equal (a stuck source).
- Thread safety. The callback may be called from any context that draws random bits, such as TLS handshakes, key generation, signing and reseeds. It must be thread safe if those are.

### `noxtls_drbg_lock_cb_t`

```c
typedef void (*noxtls_drbg_lock_cb_t)(void *lock_user);
```

Lock and unlock callback type for `noxtls_drbg_set_lock_callbacks`. The lock callback must block until the lock is held. The unlock callback releases it. The lock does not need to be recursive.

## Example

The program instantiates an AES-256 DRBG from the platform entropy source, generates a 256-bit key and wipes the state.

```c
#include <stdint.h>
#include <stdio.h>
#include "noxtls_drbg.h"
#include "noxtls_ct.h"

int main(void)
{
    static const uint8_t personalization[] = { 'm', 'y', '-', 'a', 'p', 'p', '-', 'v', '1' };
    drbg_state_t drbg;
    uint8_t key[32];
    uint32_t i;
    noxtls_return_t rc;

    /* NULL entropy and nonce: the library draws both from the configured entropy source.
     * On an embedded target, install a callback first with
     * noxtls_drbg_set_entropy_callback() and noxtls_drbg_set_entropy_source(NOXTLS_ENTROPY_SOURCE_CUSTOM). */
    rc = drbg_instantiate(&drbg, DRBG_AES256, NULL, 0U, NULL, 0U,
                          personalization, (uint32_t)sizeof(personalization));
    if (rc != NOXTLS_RETURN_SUCCESS) {
        printf("instantiate failed: %d\n", (int)rc);
        return 1;
    }

    /* The request size is in bits. */
    rc = drbg_generate(&drbg, key, (uint32_t)sizeof(key) * 8U, NULL, 0U);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_drbg_uninstantiate(&drbg);
        printf("generate failed: %d\n", (int)rc);
        return 1;
    }

    for (i = 0U; i < sizeof(key); i++) {
        printf("%02x", key[i]);
    }
    printf("\n");

    /* Zero the DRBG state and the generated key when done. */
    (void)noxtls_drbg_uninstantiate(&drbg);
    noxtls_secure_zero(key, sizeof(key));
    printf("ok\n");
    return 0;
}
```

On a target without an operating-system entropy source, install a callback before the first call that draws random bits. This fragment assumes `board_trng_read` is your TRNG driver function and returns 0 on success:

```c
static noxtls_return_t board_entropy(uint8_t *out, uint32_t len)
{
    return (board_trng_read(out, len) == 0) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_FAILED;
}

void board_crypto_init(void)
{
    noxtls_drbg_set_entropy_callback(board_entropy);
    noxtls_drbg_set_entropy_source(NOXTLS_ENTROPY_SOURCE_CUSTOM);
}
```

## Behavior

### Reseeding and prediction resistance

`drbg_generate()` reseeds from the entropy source before generating when:

- the reseed counter exceeds `DRBG_RESEED_INTERVAL`;
- the instance was instantiated with `DRBG_FLAG_PREDICTION_RESISTANCE` (every request then reseeds with that request's additional input);
- on hosted POSIX systems with `NOXTLS_DRBG_FORK_DETECT`, the call runs in a forked child process. A child never repeats its parent's output.

Because of this, a custom entropy callback can be called during `drbg_generate()`.

### Error states

- AES failure: the output buffer and the whole state are zeroed, and the instance must be instantiated again.
- Entropy source failure: during a reseed the state is unchanged and the call returns an error. During instantiation the state stays zeroed.
- `noxtls_drbg_uninstantiate()` zeroes the whole state (section 9.4).

### Shared PKC DRBG

Public-key operations that draw randomness from the shared PKC DRBG (`noxtls_pkc_rng.c`), such as ECDSA nonces, EC and EdDSA key generation and RSA blinding, use process-wide state (one instance per slot). Each instance is instantiated with internally drawn entropy and a personalization string, and reseeds every `NOXTLS_PKC_RNG_RESEED_INTERVAL` requests.

That shared state is not locked by default. In a multi-threaded application, either install a lock with `noxtls_drbg_set_lock_callbacks` or serialize all handshakes and public-key operations yourself. See the [threading guide](../guides/threading.md).

Other DRBG users create a fresh instance from platform entropy for each use and need no lock. These include TLS randoms, session IDs and tickets, CBC IVs, DH, ML-KEM, ML-DSA and SLH-DSA.

### Validation

The implementation is validated against all 4,320 AES CTR_DRBG vectors in the NIST CAVP `drbgtestvectors.zip` (CAVS 14.3) files: no reseed, prediction resistance false and prediction resistance true, each with and without the derivation function. The unit test `crypto_sym_drbg_sp800_90a_test` runs a 72-vector subset by default. Pass the CAVP `.rsp` files as arguments to run the full set.

## Entropy functions

### `noxtls_drbg_get_entropy`

```c
noxtls_return_t noxtls_drbg_get_entropy(uint8_t *entropy_out, uint32_t entropy_out_len);
```

Fills a buffer from the configured entropy source. `/dev/urandom` reads loop on short reads and `EINTR`.

**Parameters:**

- `entropy_out` (out): receives `entropy_out_len` bytes. Caller-allocated. Must not be NULL.
- `entropy_out_len` (in): number of bytes to produce.

**Returns:** `NOXTLS_RETURN_SUCCESS`. `NOXTLS_RETURN_NULL` if `entropy_out` is NULL. `NOXTLS_RETURN_FAILED` when the selected source cannot deliver.

### `noxtls_drbg_set_entropy_source`

```c
void noxtls_drbg_set_entropy_source(noxtls_entropy_source_t source);
```

Selects the entropy source. The selection is one process-wide variable with no locking. Set it once at start-up, before any call that draws random bits.

**Parameters:**

- `source` (in): one of the `noxtls_entropy_source_t` values above.

### `noxtls_drbg_get_entropy_source`

```c
noxtls_entropy_source_t noxtls_drbg_get_entropy_source(void);
```

**Returns:** the current entropy source selection.

### `noxtls_drbg_set_entropy_callback`

```c
void noxtls_drbg_set_entropy_callback(noxtls_entropy_cb_t cb);
```

Installs the custom entropy callback. The pointer is stored in one process-wide variable with no locking. Install it once at start-up.

**Parameters:**

- `cb` (in): callback, or NULL to remove it. The function must stay valid for as long as it is installed.

### `noxtls_drbg_get_entropy_callback`

```c
noxtls_entropy_cb_t noxtls_drbg_get_entropy_callback(void);
```

**Returns:** the installed callback, or NULL if none is installed.

### `noxtls_drbg_entropy_accel_port`

```c
noxtls_return_t noxtls_drbg_entropy_accel_port(uint8_t *entropy_buffer, uint32_t entropy_len);
```

Platform hook, called by the library and not by applications. The selected accelerator port implements it when `NOXTLS_PORT_ENTROPY_ACCEL` is set (`noxtls-lib/common/noxtls_accel_port.h`) to fill a buffer from a hardware entropy source. `NOXTLS_ENTROPY_SOURCE_AUTO` tries it before the operating-system sources. The contract is the same as for `noxtls_entropy_cb_t`.

**Parameters:**

- `entropy_buffer` (out): receives `entropy_len` bytes.
- `entropy_len` (in): number of bytes to produce.

**Returns:** `NOXTLS_RETURN_SUCCESS`, or `NOXTLS_RETURN_NOT_SUPPORTED` when the hardware cannot serve the request.

## DRBG functions

### `drbg_instantiate`

```c
noxtls_return_t drbg_instantiate(drbg_state_t *state,
                                    drbg_aes_type_t aes_type,
                                    const uint8_t *entropy_input,
                                    uint32_t entropy_input_len,
                                    const uint8_t *nonce,
                                    uint32_t nonce_len,
                                    const uint8_t *personalization_string,
                                    uint32_t pers_len);
```

Instantiates the derivation-function variant without prediction resistance (section 10.2.1.3.2). Equivalent to `drbg_instantiate_ex(state, aes_type, 0U, ...)`.

**Parameters:**

- `state` (out): caller-allocated state. Must not be NULL. Zeroed on failure.
- `aes_type` (in): `DRBG_AES128`, `DRBG_AES192` or `DRBG_AES256`.
- `entropy_input` (in): entropy bytes, or NULL with length 0 to draw 1.5 times the security strength from `noxtls_drbg_get_entropy()` (recommended). Not retained.
- `entropy_input_len` (in): length in bytes. At least the key length. At least 1.5 times the key length when no nonce of at least half the key length is given.
- `nonce` (in): optional nonce. May be NULL.
- `nonce_len` (in): nonce length in bytes.
- `personalization_string` (in): optional bytes that make this instance distinct, for example a device or application identifier. May be NULL. It does not need to be secret.
- `pers_len` (in): personalization string length in bytes.

**Returns:**

- `NOXTLS_RETURN_SUCCESS` on success.
- `NOXTLS_RETURN_NULL` if `state` is NULL.
- `NOXTLS_RETURN_INVALID_ALGORITHM` for an unknown `aes_type`.
- `NOXTLS_RETURN_NOT_ENOUGH_ENTROPY` if the caller-supplied entropy is too short.
- `NOXTLS_RETURN_INVALID_PARAM` for bad flags or lengths.
- `NOXTLS_RETURN_FAILED` if the entropy source fails.
- The AES error otherwise.

### `drbg_instantiate_ex`

```c
noxtls_return_t drbg_instantiate_ex(drbg_state_t *state,
                                    drbg_aes_type_t aes_type,
                                    uint32_t flags,
                                    const uint8_t *entropy_input,
                                    uint32_t entropy_input_len,
                                    const uint8_t *nonce,
                                    uint32_t nonce_len,
                                    const uint8_t *personalization_string,
                                    uint32_t pers_len);
```

Instantiates with options (section 10.2.1.3).

**Parameters:**

- `flags` (in): 0, `DRBG_FLAG_NO_DF`, `DRBG_FLAG_PREDICTION_RESISTANCE`, or both flags combined with bitwise OR.
- All other parameters: as for `drbg_instantiate`.

With `DRBG_FLAG_NO_DF`:

- the entropy input must be either NULL (`seedlen` bytes are then drawn from the entropy source, which must be a full-entropy source) or exactly `seedlen` bytes;
- the nonce must be NULL;
- the personalization string must be at most `seedlen` bytes.

**Returns:** as for `drbg_instantiate`.

### `drbg_generate`

```c
noxtls_return_t drbg_generate(drbg_state_t *state,
                                 uint8_t *output_buffer,
                                 uint32_t requested_bits,
                                 const uint8_t *additional_input,
                                 uint32_t add_input_len);
```

Generates random bits (section 10.2.1.5 inside the section 9.3.1 Generate function). It may reseed first. See [Reseeding and prediction resistance](#reseeding-and-prediction-resistance).

**Parameters:**

- `state` (in, out): instantiated state. Must not be NULL.
- `output_buffer` (out): receives `(requested_bits + 7) / 8` bytes. Caller-allocated. Must not be NULL. A partial last byte holds the trailing bits in its most significant bits and the rest are zero.
- `requested_bits` (in): number of bits to generate, at most `DRBG_MAX_BITS_PER_REQUEST`. The unit is bits, not bytes.
- `additional_input` (in): optional additional input. May be NULL. For the no-df variant at most `seedlen` bytes.
- `add_input_len` (in): additional input length in bytes.

**Returns:**

- `NOXTLS_RETURN_SUCCESS` on success.
- `NOXTLS_RETURN_NULL` if a required pointer is NULL.
- `NOXTLS_RETURN_FAILED` if the state is not instantiated, or if a required reseed could not get entropy (state unchanged).
- `NOXTLS_RETURN_INVALID_PARAM` if the request is too large, or the additional input is too long for the no-df variant.
- The AES error after an AES failure. Output and state are zeroed and the instance must be instantiated again.

### `drbg_reseed`

```c
noxtls_return_t drbg_reseed(drbg_state_t *state,
                              const uint8_t *entropy_input,
                              uint32_t entropy_input_len,
                              const uint8_t *additional_input,
                              uint32_t add_input_len);
```

Reseeds the instance (section 10.2.1.4).

**Parameters:**

- `state` (in, out): instantiated state. Must not be NULL.
- `entropy_input` (in): entropy bytes, or NULL with length 0 to draw from `noxtls_drbg_get_entropy()`.
- `entropy_input_len` (in): at least the key length (df variant), or exactly `seedlen` bytes (no-df variant).
- `additional_input` (in): optional additional input. May be NULL. For the no-df variant at most `seedlen` bytes.
- `add_input_len` (in): additional input length in bytes.

**Returns:**

- `NOXTLS_RETURN_SUCCESS` on success.
- `NOXTLS_RETURN_NULL` if `state` is NULL.
- `NOXTLS_RETURN_FAILED` if the state is not instantiated or the entropy source fails (state unchanged).
- `NOXTLS_RETURN_NOT_ENOUGH_ENTROPY` or `NOXTLS_RETURN_INVALID_PARAM` for a length error (state unchanged).
- The AES error otherwise (state zeroed).

### `drbg_update`

```c
noxtls_return_t drbg_update(drbg_state_t *state,
                               const uint8_t *provided_data,
                               uint32_t provided_data_len);
```

Low-level `CTR_DRBG_Update` (section 10.2.1.2) on an instantiated state. Applications normally do not call it.

**Parameters:**

- `state` (in, out): instantiated state. Must not be NULL.
- `provided_data` (in): at most `seedlen` bytes. Shorter data is zero padded. NULL means `seedlen` zero bytes.
- `provided_data_len` (in): length of `provided_data` in bytes.

**Returns:** `NOXTLS_RETURN_SUCCESS`. `NOXTLS_RETURN_NULL` if `state` is NULL. `NOXTLS_RETURN_FAILED` if the state is not instantiated. `NOXTLS_RETURN_INVALID_PARAM` if the data is longer than `seedlen`. The AES error otherwise (state zeroed).

### `noxtls_drbg_uninstantiate`

```c
noxtls_return_t noxtls_drbg_uninstantiate(drbg_state_t *state);
```

Zeroes the whole state (section 9.4). Call it when an instance is no longer needed.

**Parameters:**

- `state` (in, out): state to wipe. Must not be NULL.

**Returns:** `NOXTLS_RETURN_SUCCESS`, or `NOXTLS_RETURN_NULL` if `state` is NULL.

## Locking functions

### `noxtls_drbg_set_lock_callbacks`

```c
noxtls_return_t noxtls_drbg_set_lock_callbacks(noxtls_drbg_lock_cb_t lock_cb,
                                               noxtls_drbg_lock_cb_t unlock_cb,
                                               void *lock_user);
```

Installs the lock that serializes the process-wide PKC DRBG. With a lock installed, first-use instantiation, reseeding and every generate request on the shared instance run under it, so concurrent handshakes on several threads or tasks never observe a partially seeded state or receive the same output. Without a lock (the default) the library performs no locking.

Install the lock once, before the first thread that uses the library starts, and do not change it while any library call is in progress. The entropy callback is called while the lock is held and must not call back into the public-key layer. EC-JPAKE and the per-call DRBGs of ML-KEM, ML-DSA, DH and the TLS layer do not use the shared state and need no lock.

**Parameters:**

- `lock_cb` (in): acquire callback, or NULL.
- `unlock_cb` (in): release callback, or NULL. Pass NULL for both to remove the lock.
- `lock_user` (in): opaque pointer passed to both callbacks. The library stores the pointer and does not dereference it. It must stay valid while the lock is installed.

**Returns:** `NOXTLS_RETURN_SUCCESS`. `NOXTLS_RETURN_INVALID_PARAM` when exactly one callback is NULL. The previous lock then stays installed.

This fragment installs a POSIX mutex:

```c
static pthread_mutex_t rng_mutex = PTHREAD_MUTEX_INITIALIZER;

static void rng_lock(void *user)   { (void)pthread_mutex_lock((pthread_mutex_t *)user); }
static void rng_unlock(void *user) { (void)pthread_mutex_unlock((pthread_mutex_t *)user); }

/* once, at start-up */
(void)noxtls_drbg_set_lock_callbacks(rng_lock, rng_unlock, &rng_mutex);
```

### `noxtls_drbg_shared_lock` and `noxtls_drbg_shared_unlock`

```c
void noxtls_drbg_shared_lock(void);
void noxtls_drbg_shared_unlock(void);
```

Acquire and release the lock installed with `noxtls_drbg_set_lock_callbacks`. The library calls these around the shared PKC DRBG. They do nothing when no lock is installed. Applications do not need them. Every lock call must be paired with an unlock call.

## Security notes

- The DRBG is only as good as its entropy. A weak or repeating entropy source breaks every key and nonce generated from it.
- Never ship with `NOXTLS_ENTROPY_SOURCE_DUMMY`. Define `NOXTLS_CUSTOM_ENTROPY_ONLY` on embedded targets so that the dummy source and the operating-system sources cannot be selected by mistake.
- Noise-source health tests (SP 800-90B) are the port's responsibility.
- Do not copy a `drbg_state_t`. Two copies produce the same output.
- Call `noxtls_drbg_uninstantiate` on every instance and erase generated keys with `noxtls_secure_zero` when you no longer need them.
- If a trusted platform CSPRNG is available and no policy requires DRBG control, calling the platform API directly for application randomness is also acceptable. The library itself always uses this module.

## Migrating from 0.3.14 and earlier

- Output bytes change for the same inputs. The update, generate and derivation steps now follow SP 800-90A exactly. Code that seeds the DRBG deterministically, for example in tests, sees different output. Take expected values from NIST CAVP vectors.
- Short entropy is rejected. `drbg_instantiate()` used to replace caller entropy shorter than `seedlen` with platform entropy silently. It now returns `NOXTLS_RETURN_NOT_ENOUGH_ENTROPY` when the input is below the SP 800-90A minimum.
- Additional input is no longer truncated to `seedlen` in the derivation-function variant.
- `drbg_update()` needs an instantiated state and at most `seedlen` bytes.
- Automatic reseeding. `drbg_generate()` may now reseed from the entropy source by itself, so a custom entropy callback can be called during generate.

## See also

- [Entropy guide](../guides/entropy.md)
- [Threading guide](../guides/threading.md)
- [Porting guide](../porting-guide.md)
- [Return codes](./return_codes.md)
