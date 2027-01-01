---
sidebar_position: 11
title: "AES"
description: "AES C API reference for NoxTLS: functions, parameters and return values."
---

# AES

AES (FIPS 197) is a 128-bit block cipher with 128, 192 and 256-bit keys. This page covers the parts shared by all modes: the key-size and mode types, the run-time mode dispatcher, the streaming interface for data that arrives in chunks, and the platform acceleration hooks. Each mode has its own page with sizing rules and a complete example.

## Modes of operation

| Page | Mode | Authenticated | Typical use |
|---|---|---|---|
| [AES GCM](./aes_gcm.md) | Galois/Counter Mode | Yes (AEAD) | Default choice. TLS 1.2 and 1.3 records. |
| [AES CCM](./aes_ccm.md) | Counter with CBC-MAC | Yes (AEAD) | Bluetooth LE, IEEE 802.15.4, Thread, TLS CCM suites. |
| [AES CBC](./aes_cbc.md) | Cipher Block Chaining | No | TLS 1.2 CBC suites, existing file formats. Add a MAC. |
| [AES CTR](./aes_ctr.md) | Counter | No | Stream encryption without padding. Add a MAC. |
| [AES CFB](./aes_cfb.md) | Cipher Feedback (CFB128) | No | Interoperability. |
| [AES OFB](./aes_ofb.md) | Output Feedback | No | Interoperability. |
| [AES ECB](./aes_ecb.md) | Electronic Codebook | No | Single blocks only. |
| [AES XTS](./aes_xts.md) | XEX tweaked codebook with ciphertext stealing | No | Disk sectors and flash pages. |
| [AES-CMAC](./aes_cmac.md) | Cipher-based MAC | MAC only | Message authentication with an AES key. |
| [AES Key Wrap](./aes_keywrap.md) | RFC 3394 key wrap | Integrity check | Protecting keys under a key-encryption key. |

## Header and build flags

```c
#include "noxtls_aes.h"
```

| Item | Value |
|---|---|
| CMake options | `NOXTLS_CFG_FEATURE_AES` (default ON); key sizes `NOXTLS_CFG_FEATURE_AES_128`, `NOXTLS_CFG_FEATURE_AES_192`, `NOXTLS_CFG_FEATURE_AES_256` (default ON); one switch per mode, for example `NOXTLS_CFG_FEATURE_AES_CBC` (all default ON) |
| CMake target | `noxtls_encryption` |
| Return type | `noxtls_return_t`, see [return codes](./return_codes.md) |
| Acceleration | `NOXTLS_CFG_FEATURE_AES_ACCEL_NI` (x86 AES-NI, default OFF), `NOXTLS_CFG_FEATURE_AES_ACCEL_APPLE` (Apple Silicon ARMv8 AES, default OFF), and the platform ports listed on the [Encryption](./encryption.md) page |

A mode or key size that is compiled out returns `NOXTLS_RETURN_NOT_SUPPORTED` at run time.

## Sizes and types

| Type or macro | Meaning |
|---|---|
| `noxtls_aes_type_t` | Key size selector: `NOXTLS_AES_128_BIT` (16-byte key), `NOXTLS_AES_192_BIT` (24 bytes), `NOXTLS_AES_256_BIT` (32 bytes). A `uint32_t` typedef with unsigned constants since 0.3.0. |
| `noxtls_aes_mode_t` | `NOXTLS_AES_ECB`, `NOXTLS_AES_CBC`, `NOXTLS_AES_CTR`, `NOXTLS_AES_CFB`, `NOXTLS_AES_OFB` for the dispatcher and the streaming interface. `NOXTLS_AES_XTS` works with the dispatcher only. `NOXTLS_AES_GCM` is not accepted by either: call `noxtls_aes_gcm_encrypt`. |
| `noxtls_aes_operation_t` | `NOXTLS_AES_OP_ENCRYPT` or `NOXTLS_AES_OP_DECRYPT`, for the streaming interface. |
| `NOXTLS_AES_BLOCK_LENGTH` | 16. Block, IV and counter-block size in bytes. |
| `NOXTLS_AES_MAX_KEY_SCHEDULE_WORDS` | 60. Size of an expanded AES-256 key schedule in 32-bit words. |
| `noxtls_aes_context_t` | Streaming context. Caller-allocated (stack or static), 312 bytes with the default configuration. Treat the fields as private. |

Two configuration macros in `noxtls_config.h` change the context layout, and every translation unit must see the same values:

- `NOXTLS_AES_CTX_RAW_KEY` (default 1) keeps a 32-byte copy of the raw key for hardware backends that take key bytes. Builds that use only the software core can set it to 0.
- `NOXTLS_AES_CTX_SOFTWARE_SCHEDULE` keeps the 240-byte expanded key. It is 0 only in hardware-only AES builds.

### Streaming rules

1. Call `noxtls_aes_init` once with the key, IV, key size, mode and direction. The key and IV are copied into the context.
2. Call `noxtls_aes_update` for each chunk. CTR, CFB and OFB write exactly `input_len` bytes. ECB and CBC buffer up to 15 bytes and write whole blocks only, so give the output buffer `input_len + 15` bytes.
3. Call `noxtls_aes_final` once. ECB and CBC encryption write a last block if a partial block is buffered, padded with zero bytes. ECB and CBC decryption fail with `NOXTLS_RETURN_INVALID_BLOCK_SIZE` if the total length was not a multiple of 16. `noxtls_aes_final` wipes the context.
4. If you stop early, call `noxtls_aes_free` to wipe the key material.

A context serves one operation at a time. Do not share one context between threads. Separate contexts can be used concurrently.

## Example

```c
/* Streaming AES-256-CTR: encrypt a message that arrives in chunks, then decrypt it in one piece. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_aes.h"

int main(void)
{
    static const uint8_t key[32] = {
        0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
        0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4 };
    /* Initial counter block. Never reuse a (key, counter block) pair. */
    static const uint8_t counter[16] = {
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff };
    static const uint8_t msg[] = "chunk one, chunk two, chunk three";
    static const uint32_t chunk_len[3] = { 10U, 11U, (uint32_t)sizeof(msg) - 21U };
    uint8_t cipher[sizeof(msg)];
    uint8_t plain[sizeof(msg)];
    noxtls_aes_context_t ctx;
    uint32_t off = 0;
    uint32_t n = 0;

    if (noxtls_aes_init(&ctx, key, counter, NOXTLS_AES_256_BIT, NOXTLS_AES_CTR, NOXTLS_AES_OP_ENCRYPT) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    for (size_t i = 0; i < 3U; i++) {
        if (noxtls_aes_update(&ctx, &msg[off], chunk_len[i], &cipher[off], &n) != NOXTLS_RETURN_SUCCESS) {
            noxtls_aes_free(&ctx);   /* wipe the key schedule on the error path */
            return 1;
        }
        off += n;                    /* CTR writes exactly chunk_len[i] bytes */
    }
    /* final wipes the context. CTR has no buffered tail, so no output buffer is needed. */
    if (noxtls_aes_final(&ctx, NULL, &n) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }

    /* The one-shot function gives the same result, so it can decrypt the stream. */
    if (noxtls_aes_encrypt_ctr(key, cipher, off, counter, plain, NOXTLS_AES_256_BIT) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    if ((off != sizeof(msg)) || (memcmp(plain, msg, sizeof(msg)) != 0)) {
        return 1;
    }
    printf("streaming AES-256-CTR ok, %u bytes\n", (unsigned)off);
    return 0;
}
```

## Security notes

- Pick an authenticated mode ([AES GCM](./aes_gcm.md) or [AES CCM](./aes_ccm.md)) unless a protocol or file format dictates otherwise. The other modes need a separate MAC.
- The software AES core is constant time by default (`NOXTLS_AES_CONSTANT_TIME` is 1). Building with `NOXTLS_SIDECHANNEL_PROFILE=performance` selects the table-based core, which is faster and can leak key-dependent timing through the data cache.
- One-shot functions wipe their expanded key before return. A streaming context holds key material until `noxtls_aes_final` or `noxtls_aes_free` wipes it.
- The zero padding that CBC and ECB apply to a partial final block cannot be removed unambiguously. Pad the data yourself (for example PKCS#7) when lengths matter.
- The hooks named `*_accel_port` are implemented by platform ports. A port that returns `NOXTLS_RETURN_NOT_SUPPORTED` makes the library use the software path. Any other error is returned to the caller and partial output is erased, so a failed hardware operation is never reported as success.

## See also

- [Encryption](./encryption.md) for the cipher overview and accelerator ports
- [DRBG](./drbg.md) to generate keys, IVs and nonces
- [Key derivation](./kdf.md) to derive AES keys from a shared secret

## API

### `noxtls_aes_eax_encrypt`

```c
noxtls_return_t noxtls_aes_eax_encrypt(const uint8_t *key, uint32_t key_len, const uint8_t *nonce, uint32_t nonce_len, const uint8_t *aad, uint32_t aad_len, const uint8_t *plaintext, uint32_t len, uint8_t *ciphertext, uint8_t *tag, uint32_t tag_len);
```

AES-EAX encryption.

**Parameters:**

- `key`: AES key.
- `key_len`: 16, 24 or 32.
- `nonce`: Nonce of any length &gt;= 1; never repeat it with one key.
- `nonce_len`: Nonce length in bytes.
- `aad`: Associated data (may be NULL when `aad_len` is 0).
- `aad_len`: Associated data length.
- `plaintext`: Plaintext.
- `len`: Plaintext length.
- `ciphertext`: Output of `len` bytes; may equal `plaintext`.
- `tag`: Output tag.
- `tag_len`: Tag length, 8..16 bytes.

### `noxtls_aes_eax_decrypt`

```c
noxtls_return_t noxtls_aes_eax_decrypt(const uint8_t *key, uint32_t key_len, const uint8_t *nonce, uint32_t nonce_len, const uint8_t *aad, uint32_t aad_len, const uint8_t *ciphertext, uint32_t len, const uint8_t *tag, uint32_t tag_len, uint8_t *plaintext);
```

AES-EAX decryption. The tag is verified before any plaintext is written.

**Returns:** NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_BAD_DATA on tag mismatch, or an error.

### `noxtls_aes_ocb_encrypt`

```c
noxtls_return_t noxtls_aes_ocb_encrypt(const uint8_t *key, uint32_t key_len, const uint8_t *nonce, uint32_t nonce_len, const uint8_t *aad, uint32_t aad_len, const uint8_t *plaintext, uint32_t len, uint8_t *ciphertext, uint8_t *tag, uint32_t tag_len);
```

AES-OCB3 encryption.

**Parameters:**

- `key`: AES key.
- `key_len`: 16, 24 or 32.
- `nonce`: Nonce, 1..15 bytes (12 recommended); never repeat it with one key.
- `nonce_len`: Nonce length.
- `aad`: Associated data (may be NULL when `aad_len` is 0).
- `aad_len`: Associated data length.
- `plaintext`: Plaintext.
- `len`: Plaintext length.
- `ciphertext`: Output of `len` bytes; may equal `plaintext`.
- `tag`: Output tag.
- `tag_len`: Tag length, 8..16 bytes. It is part of the nonce input, so different tag lengths give unrelated results.

### `noxtls_aes_ocb_decrypt`

```c
noxtls_return_t noxtls_aes_ocb_decrypt(const uint8_t *key, uint32_t key_len, const uint8_t *nonce, uint32_t nonce_len, const uint8_t *aad, uint32_t aad_len, const uint8_t *ciphertext, uint32_t len, const uint8_t *tag, uint32_t tag_len, uint8_t *plaintext);
```

AES-OCB3 decryption. The plaintext is wiped unless the tag verifies.

**Returns:** NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_BAD_DATA on tag mismatch, or an error.

### `noxtls_aes_siv_encrypt`

```c
noxtls_return_t noxtls_aes_siv_encrypt(const uint8_t *key, uint32_t key_len, const noxtls_aes_siv_ad_t *ad, uint32_t ad_count, const uint8_t *plaintext, uint32_t len, uint8_t *siv, uint8_t *ciphertext);
```

AES-SIV encryption.

**Parameters:**

- `key`: K1 || K2: 32, 48 or 64 bytes (AES-128/192/256).
- `key_len`: Its length.
- `ad`: Associated data strings (may be NULL when `ad_count` is 0). For nonce-based use (RFC 5297 section 3) pass the nonce as the LAST one.
- `ad_count`: Number of strings.
- `plaintext`: Plaintext.
- `len`: Plaintext length.
- `siv`: Receives the 16-byte synthetic IV (the authentication tag).
- `ciphertext`: Receives `len` bytes; may equal `plaintext`.

### `noxtls_aes_siv_decrypt`

```c
noxtls_return_t noxtls_aes_siv_decrypt(const uint8_t *key, uint32_t key_len, const noxtls_aes_siv_ad_t *ad, uint32_t ad_count, const uint8_t *siv, const uint8_t *ciphertext, uint32_t len, uint8_t *plaintext);
```

AES-SIV decryption. The plaintext is wiped unless the synthetic IV verifies.

**Returns:** NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_BAD_DATA on mismatch, or an error.

### `noxtls_aes_encrypt_data`

```c
noxtls_return_t noxtls_aes_encrypt_data(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aes_type_t type, noxtls_aes_mode_t mode);
```

Encrypt data using a selected AES mode.

**Parameters:**

- `key`: AES key bytes for the selected key size.
- `data`: Input plaintext buffer.
- `data_len`: Input length in bytes.
- `iv`: Initialization vector, nonce, or tweak material required by the selected mode.
- `output`: Output ciphertext buffer.
- `type`: AES key size selector.
- `mode`: AES operation mode selector.

**Returns:** NOXTLS_RETURN_SUCCESS on success or a noxtls_return_t error code.

### `noxtls_aes_init`

```c
noxtls_return_t noxtls_aes_init(noxtls_aes_context_t *ctx, const uint8_t *key, const uint8_t *iv, noxtls_aes_type_t type, noxtls_aes_mode_t mode, noxtls_aes_operation_t op);
```

Initialize a streaming AES context.

**Parameters:**

- `ctx`: AES context to initialize.
- `key`: AES key bytes for the selected key size.
- `iv`: Initialization vector, nonce, or feedback block required by the mode.
- `type`: AES key size selector.
- `mode`: AES operation mode selector.
- `op`: AES encrypt/decrypt operation selector.

**Returns:** NOXTLS_RETURN_SUCCESS on success or a noxtls_return_t error code.

### `noxtls_aes_update`

```c
noxtls_return_t noxtls_aes_update(noxtls_aes_context_t *ctx, const uint8_t *input, uint32_t input_len, uint8_t *output, uint32_t *output_len);
```

Process data through a streaming AES context.

**Parameters:**

- `ctx`: Initialized AES context.
- `input`: Input buffer.
- `input_len`: Input length in bytes.
- `output`: Output buffer. CTR/CFB/OFB: may be exactly `input`. ECB/CBC: may be exactly `input` only while no partial block is buffered (feed multiples of 16 bytes), because a buffered block makes the output run ahead of the input.
- `output_len`: Output length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success or a noxtls_return_t error code.

### `noxtls_aes_final`

```c
noxtls_return_t noxtls_aes_final(noxtls_aes_context_t *ctx, uint8_t *output, uint32_t *output_len);
```

Finalize a streaming AES operation. The whole context (key schedule, raw key, feedback) is wiped on success and on every error except a NULL `ctx` or `output_len`; call noxtls_aes_init() again before reuse.

**Parameters:**

- `ctx`: Initialized AES context.
- `output`: Output buffer for any final bytes.
- `output_len`: Output length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success or a noxtls_return_t error code.

### `noxtls_aes_free`

```c
void noxtls_aes_free(noxtls_aes_context_t *ctx);
```

Wipe an AES streaming context without finishing the operation. For callers that abandon a context (for example after an error from noxtls_aes_update()). noxtls_aes_init() failures and noxtls_aes_final() already wipe the context; calling this afterwards is harmless.

**Parameters:**

- `ctx`: AES context to wipe (NULL is ignored).

**Returns:** None.

### `noxtls_print_state_matrix`

```c
void noxtls_print_state_matrix(const uint8_t state[4][4]);
```

Print an AES state matrix for debugging.

**Parameters:**

- `state`: AES state matrix to print.

**Returns:** None.

### `noxtls_aes_accel_ni_encrypt_block`

```c
noxtls_return_t noxtls_aes_accel_ni_encrypt_block(const uint8_t *key, const uint8_t *data, uint8_t *output, noxtls_aes_type_t type);
```

Encrypt one AES block with the AES-NI backend.

**Parameters:**

- `key`: AES key bytes for the selected key size.
- `data`: Input plaintext block of NOXTLS_AES_BLOCK_LENGTH bytes.
- `output`: Output ciphertext block of NOXTLS_AES_BLOCK_LENGTH bytes.
- `type`: AES key size selector.

**Returns:** NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL for null inputs, or NOXTLS_RETURN_NOT_SUPPORTED when AES-NI is unavailable.

### `noxtls_aes_accel_ni_decrypt_block`

```c
noxtls_return_t noxtls_aes_accel_ni_decrypt_block(const uint8_t *key, const uint8_t *data, uint8_t *output, noxtls_aes_type_t type);
```

Decrypt one AES block with the AES-NI backend.

**Parameters:**

- `key`: AES key bytes for the selected key size.
- `data`: Input ciphertext block of NOXTLS_AES_BLOCK_LENGTH bytes.
- `output`: Output plaintext block of NOXTLS_AES_BLOCK_LENGTH bytes.
- `type`: AES key size selector.

**Returns:** NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL for null inputs, or NOXTLS_RETURN_NOT_SUPPORTED when AES-NI is unavailable.

### `noxtls_aes_accel_ni_expand_ctx`

```c
noxtls_return_t noxtls_aes_accel_ni_expand_ctx(const uint8_t *key, noxtls_aes_type_t type, uint64_t *enc_rks, uint64_t *dec_rks, uint8_t *rounds_out);
```

Expand AES-NI encryption and decryption round keys into cached context buffers.

### `noxtls_aes_accel_ni_encrypt_blocks_ctx`

```c
void noxtls_aes_accel_ni_encrypt_blocks_ctx(const uint64_t *enc_rks, uint8_t rounds, const uint8_t *data, uint8_t *output, uint32_t blocks);
```

Encrypt `blocks` consecutive AES blocks with cached AES-NI round keys.

### `noxtls_aes_accel_ni_decrypt_blocks_ctx`

```c
void noxtls_aes_accel_ni_decrypt_blocks_ctx(const uint64_t *dec_rks, uint8_t rounds, const uint8_t *data, uint8_t *output, uint32_t blocks);
```

Decrypt `blocks` consecutive AES blocks with cached AES-NI round keys.

### `noxtls_aes_accel_apple_encrypt_block`

```c
noxtls_return_t noxtls_aes_accel_apple_encrypt_block(const uint8_t *key, const uint8_t *data, uint8_t *output, noxtls_aes_type_t type);
```

Encrypt one AES block with the ARMv8 AES CE backend.

**Parameters:**

- `key`: AES key bytes for the selected key size.
- `data`: Input plaintext block of NOXTLS_AES_BLOCK_LENGTH bytes.
- `output`: Output ciphertext block of NOXTLS_AES_BLOCK_LENGTH bytes.
- `type`: AES key size selector.

**Returns:** NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL for null inputs, or NOXTLS_RETURN_NOT_SUPPORTED when ARMv8 AES is unavailable.

### `noxtls_aes_accel_apple_decrypt_block`

```c
noxtls_return_t noxtls_aes_accel_apple_decrypt_block(const uint8_t *key, const uint8_t *data, uint8_t *output, noxtls_aes_type_t type);
```

Decrypt one AES block with the ARMv8 AES CE backend.

**Parameters:**

- `key`: AES key bytes for the selected key size.
- `data`: Input ciphertext block of NOXTLS_AES_BLOCK_LENGTH bytes.
- `output`: Output plaintext block of NOXTLS_AES_BLOCK_LENGTH bytes.
- `type`: AES key size selector.

**Returns:** NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL for null inputs, or NOXTLS_RETURN_NOT_SUPPORTED when ARMv8 AES is unavailable.

### `noxtls_aes_accel_apple_expand_ctx`

```c
noxtls_return_t noxtls_aes_accel_apple_expand_ctx(const uint8_t *key, noxtls_aes_type_t type, uint64_t *enc_rks, uint64_t *dec_rks, uint8_t *rounds_out);
```

Expand ARMv8 AES CE encryption and decryption round keys into cached context buffers.

### `noxtls_aes_accel_apple_encrypt_blocks_ctx`

```c
void noxtls_aes_accel_apple_encrypt_blocks_ctx(const uint64_t *enc_rks, uint8_t rounds, const uint8_t *data, uint8_t *output, uint32_t blocks);
```

Encrypt `blocks` consecutive AES blocks with cached ARMv8 AES CE round keys.

### `noxtls_aes_accel_apple_decrypt_blocks_ctx`

```c
void noxtls_aes_accel_apple_decrypt_blocks_ctx(const uint64_t *dec_rks, uint8_t rounds, const uint8_t *data, uint8_t *output, uint32_t blocks);
```

Decrypt `blocks` consecutive AES blocks with cached ARMv8 AES CE round keys.

### `noxtls_aes_accel_stm32_encrypt_block`

```c
noxtls_return_t noxtls_aes_accel_stm32_encrypt_block(const uint8_t *key, const uint8_t *data, uint8_t *output, noxtls_aes_type_t type);
```

### `noxtls_aes_accel_stm32_decrypt_block`

```c
noxtls_return_t noxtls_aes_accel_stm32_decrypt_block(const uint8_t *key, const uint8_t *data, uint8_t *output, noxtls_aes_type_t type);
```

### `noxtls_aes_accel_port_encrypt_block`

```c
noxtls_return_t noxtls_aes_accel_port_encrypt_block(const uint8_t *key, const uint8_t *data, uint8_t *output, noxtls_aes_type_t type);
```

Encrypt one AES block with the active platform acceleration hook.

**Parameters:**

- `key`: AES key bytes for the selected key size.
- `data`: Input plaintext block of NOXTLS_AES_BLOCK_LENGTH bytes.
- `output`: Output ciphertext block of NOXTLS_AES_BLOCK_LENGTH bytes.
- `type`: AES key size selector.

**Returns:** NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL for null inputs, or NOXTLS_RETURN_NOT_SUPPORTED when no platform backend is available.

### `noxtls_aes_accel_port_decrypt_block`

```c
noxtls_return_t noxtls_aes_accel_port_decrypt_block(const uint8_t *key, const uint8_t *data, uint8_t *output, noxtls_aes_type_t type);
```

Decrypt one AES block with the active platform acceleration hook.

**Parameters:**

- `key`: AES key bytes for the selected key size.
- `data`: Input ciphertext block of NOXTLS_AES_BLOCK_LENGTH bytes.
- `output`: Output plaintext block of NOXTLS_AES_BLOCK_LENGTH bytes.
- `type`: AES key size selector.

**Returns:** NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL for null inputs, or NOXTLS_RETURN_NOT_SUPPORTED when no platform backend is available.

### `noxtls_aes_accel_port_encrypt_blocks`

```c
noxtls_return_t noxtls_aes_accel_port_encrypt_blocks(const uint8_t *key, const uint8_t *input, uint8_t *output, uint32_t block_count, noxtls_aes_type_t type);
```

Encrypt a sequence of contiguous AES blocks with one platform setup.

**Parameters:**

- `key`: AES key bytes for the selected key size.
- `input`: Contiguous input blocks (`block_count * NOXTLS_AES_BLOCK_LENGTH` bytes).
- `output`: Contiguous output blocks (`block_count * NOXTLS_AES_BLOCK_LENGTH` bytes).
- `block_count`: Number of 16-byte blocks to process.
- `type`: AES key size selector.

**Returns:** NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL for null inputs, NOXTLS_RETURN_NOT_SUPPORTED when no platform backend is available, or NOXTLS_RETURN_INVALID_KEY_SIZE for unknown key sizes.

### `noxtls_aes_gcm_encrypt_accel_port`

```c
noxtls_return_t noxtls_aes_gcm_encrypt_accel_port(const uint8_t *key, noxtls_aes_type_t type, const uint8_t *nonce, const uint8_t *aad, uint32_t aad_len, const uint8_t *plaintext, uint32_t plaintext_len, uint8_t *ciphertext, uint8_t *tag);
```

Platform hook for AES-GCM encryption.

**Returns:** NOXTLS_RETURN_SUCCESS when platform AEAD path succeeded, NOXTLS_RETURN_NOT_SUPPORTED to use software GCM, or other errors.

### `noxtls_aes_gcm_decrypt_accel_port`

```c
noxtls_return_t noxtls_aes_gcm_decrypt_accel_port(const uint8_t *key, noxtls_aes_type_t type, const uint8_t *nonce, const uint8_t *aad, uint32_t aad_len, const uint8_t *ciphertext, uint32_t ciphertext_len, const uint8_t *tag, uint8_t *plaintext);
```

Platform hook for AES-GCM decryption.

**Returns:** NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_BAD_DATA on auth failure, NOXTLS_RETURN_NOT_SUPPORTED to use software GCM, or other errors.

### `noxtls_aes_mode_accel_port`

```c
noxtls_return_t noxtls_aes_mode_accel_port(noxtls_aes_accel_mode_t mode, uint8_t decrypt, const uint8_t *key, noxtls_aes_type_t type, const uint8_t *iv, const uint8_t *input, uint32_t len, uint8_t *output);
```

Optional platform hook: a whole ECB / CBC / CTR request in hardware. Called by noxtls_aes_&#123;en,de&#125;crypt_&#123;ecb,cbc,ctr&#125;() when NOXTLS_PORT_AES_MODE_ACCEL is set (common/noxtls_accel_port.h).

**Parameters:**

- `mode` (in): Cipher mode.
- `decrypt` (in): Non-zero to decrypt (ignored by CTR).
- `key` (in): Key bytes.
- `type` (in): AES key size selector.
- `iv` (in): IV / initial counter block (16 bytes; NULL for ECB, or for a zero CBC IV).
- `input` (in): Input.
- `len` (in): Bytes.
- `output` (out): Output (may equal `input`).

**Returns:** NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NOT_SUPPORTED to run the mode in software, or NOXTLS_RETURN_FAILED (hardware error after output was written).

### `noxtls_aes_ccm_encrypt_accel_port`

```c
noxtls_return_t noxtls_aes_ccm_encrypt_accel_port(const uint8_t *key, noxtls_aes_type_t type, const uint8_t *nonce, uint32_t nonce_len, const uint8_t *aad, uint32_t aad_len, const uint8_t *plaintext, uint32_t plaintext_len, uint8_t *ciphertext, uint8_t *tag, uint32_t tag_len);
```

Optional platform hook: AES-CCM encryption (NIST SP 800-38C). Same parameters as noxtls_aes_ccm_encrypt(); called when NOXTLS_PORT_AES_CCM_ACCEL is set.

**Returns:** NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NOT_SUPPORTED to use software, or another error.

### `noxtls_aes_ccm_decrypt_accel_port`

```c
noxtls_return_t noxtls_aes_ccm_decrypt_accel_port(const uint8_t *key, noxtls_aes_type_t type, const uint8_t *nonce, uint32_t nonce_len, const uint8_t *aad, uint32_t aad_len, const uint8_t *ciphertext, uint32_t ciphertext_len, const uint8_t *tag, uint32_t tag_len, uint8_t *plaintext);
```

Optional platform hook: AES-CCM decryption and verification (NIST SP 800-38C). Same parameters as noxtls_aes_ccm_decrypt(); called when NOXTLS_PORT_AES_CCM_ACCEL is set.

**Returns:** NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_BAD_DATA (tag mismatch, plaintext wiped), NOXTLS_RETURN_NOT_SUPPORTED to use software, or another error.

### `noxtls_aes_cmac_accel_port`

```c
noxtls_return_t noxtls_aes_cmac_accel_port(const uint8_t *key, noxtls_aes_type_t type, const uint8_t *msg, uint32_t msg_len, uint8_t *mac);
```

Optional platform hook: one-shot AES-CMAC (RFC 4493). Called by noxtls_aes_cmac() when NOXTLS_PORT_AES_CMAC_ACCEL is set.

**Returns:** NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NOT_SUPPORTED to use software, or another error.

### `noxtls_aes_cmac_init`

```c
noxtls_return_t noxtls_aes_cmac_init(noxtls_aes_cmac_context_t *ctx, const uint8_t *key, noxtls_aes_type_t type);
```

Initialize a streaming AES-CMAC context.

**Parameters:**

- `ctx`: AES-CMAC context to initialize
- `key`: AES key (16/24/32 bytes based on type)
- `type`: AES key type

**Returns:** NOXTLS_RETURN_SUCCESS on success

### `noxtls_aes_cmac_update`

```c
noxtls_return_t noxtls_aes_cmac_update(noxtls_aes_cmac_context_t *ctx, const uint8_t *msg, uint32_t msg_len);
```

Update a streaming AES-CMAC context.

**Parameters:**

- `ctx`: Initialized AES-CMAC context
- `msg`: Message chunk bytes
- `msg_len`: Message chunk length

**Returns:** NOXTLS_RETURN_SUCCESS on success

### `noxtls_aes_cmac_final`

```c
noxtls_return_t noxtls_aes_cmac_final(noxtls_aes_cmac_context_t *ctx, uint8_t *mac);
```

Finalize a streaming AES-CMAC computation.

**Parameters:**

- `ctx`: Initialized AES-CMAC context
- `mac`: Output 16-byte MAC

**Returns:** NOXTLS_RETURN_SUCCESS on success

### `noxtls_aes_cmac`

```c
noxtls_return_t noxtls_aes_cmac(const uint8_t *key, const uint8_t *msg, uint32_t msg_len, uint8_t *mac, noxtls_aes_type_t type);
```

Compute AES-CMAC over a noxtls_message (RFC 4493). Uses AES-128 only (key_len 16). Output is 16 bytes (full MAC). For BLE Signed Write the caller may use only the first 12 bytes.

**Parameters:**

- `key`: AES key (16 bytes for AES-128)
- `msg`: Message to authenticate
- `msg_len`: Message length in bytes
- `mac`: Output buffer for 16-byte MAC
- `type`: AES key type (NOXTLS_AES_128_BIT recommended)

**Returns:** NOXTLS_RETURN_SUCCESS on success

### `noxtls_aes_key_wrap`

```c
noxtls_return_t noxtls_aes_key_wrap(const uint8_t *kek, noxtls_aes_type_t type, const uint8_t *plain, uint32_t plain_len, uint8_t *wrapped);
```

Wrap key data (RFC 3394 §2.2.1).

**Parameters:**

- `kek` (in): Key-encryption key (16, 24 or 32 octets per `type`).
- `type` (in): AES key size of `kek`.
- `plain` (in): Key data to wrap (multiple of 8 octets, &gt;= 16).
- `plain_len` (in): Length of `plain`.
- `wrapped` (out): Output of plain_len + 8 octets.

**Returns:** NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, or NOXTLS_RETURN_INVALID_PARAM for an invalid length.

### `noxtls_aes_key_unwrap`

```c
noxtls_return_t noxtls_aes_key_unwrap(const uint8_t *kek, noxtls_aes_type_t type, const uint8_t *wrapped, uint32_t wrapped_len, uint8_t *plain);
```

Unwrap key data and verify the integrity check value (RFC 3394 §2.2.2).

**Parameters:**

- `kek` (in): Key-encryption key (16, 24 or 32 octets per `type`).
- `type` (in): AES key size of `kek`.
- `wrapped` (in): Wrapped key data (multiple of 8 octets, &gt;= 24).
- `wrapped_len` (in): Length of `wrapped`.
- `plain` (out): Output of wrapped_len - 8 octets (cleared on failure).

**Returns:** NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, NOXTLS_RETURN_INVALID_PARAM for an invalid length, or NOXTLS_RETURN_FAILED when the integrity check fails.

### `noxtls_aes_keywrap_self_test`

```c
noxtls_return_t noxtls_aes_keywrap_self_test(void);
```

Run RFC 3394 §4.1 known-answer test (128-bit KEK, 128-bit data).

**Returns:** NOXTLS_RETURN_SUCCESS when wrap and unwrap match, else NOXTLS_RETURN_FAILED.

### `noxtls_aes_key_wrap_pad`

```c
noxtls_return_t noxtls_aes_key_wrap_pad(const uint8_t *kek, noxtls_aes_type_t type, const uint8_t *plain, uint32_t plain_len, uint8_t *wrapped, uint32_t wrapped_cap, uint32_t *wrapped_len);
```

AES Key Wrap with Padding (RFC 5649, SP 800-38F KWP).

**Parameters:**

- `kek` (in): Key-encryption key.
- `type` (in): AES key size of `kek`.
- `plain` (in): Key data, 1 or more octets.
- `plain_len` (in): Length of `plain`.
- `wrapped` (out): Output buffer.
- `wrapped_cap` (in): Its capacity: plain_len rounded up to 8, plus 8.
- `wrapped_len` (out): Octets written.

### `noxtls_aes_key_unwrap_pad`

```c
noxtls_return_t noxtls_aes_key_unwrap_pad(const uint8_t *kek, noxtls_aes_type_t type, const uint8_t *wrapped, uint32_t wrapped_len, uint8_t *plain, uint32_t plain_cap, uint32_t *plain_len);
```

AES Key Unwrap with Padding (RFC 5649).

**Parameters:**

- `kek` (in): Key-encryption key.
- `type` (in): AES key size of `kek`.
- `wrapped` (in): Wrapped key data (multiple of 8 octets, &gt;= 16).
- `wrapped_len` (in): Length of `wrapped`.
- `plain` (out): Output buffer (cleared on failure).
- `plain_cap` (in): Its capacity, at least wrapped_len - 8.
- `plain_len` (out): Length of the recovered key data.

**Returns:** NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_FAILED when the integrity check fails, or an error code.

