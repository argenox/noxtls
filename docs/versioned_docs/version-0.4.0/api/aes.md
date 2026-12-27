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

### `noxtls_aes_encrypt_data`

```c
noxtls_return_t noxtls_aes_encrypt_data(const uint8_t* key, const uint8_t* data, uint32_t data_len, const uint8_t * iv, uint8_t* output, noxtls_aes_type_t type, noxtls_aes_mode_t mode);
```

Encrypt a buffer with AES in the mode selected at run time.

Dispatches to the one-shot function for the mode (noxtls_aes_encrypt_ecb, noxtls_aes_encrypt_cbc, noxtls_aes_encrypt_ctr, noxtls_aes_encrypt_cfb, noxtls_aes_encrypt_ofb or noxtls_aes_encrypt_xts). Length, padding, IV and aliasing rules are those of the selected function. There is no matching decrypt dispatcher: call the per-mode decrypt function, or use noxtls_aes_init with NOXTLS_AES_OP_DECRYPT.

**Parameters:**

- `key` (in): AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT. Not retained.
- `data` (in): Plaintext, data_len bytes.
- `data_len` (in): Plaintext length in bytes.
- `iv` (in): 16-byte IV, initial counter block or XTS tweak, as the mode requires. Ignored for ECB.
- `output` (out): Caller-allocated ciphertext buffer. Size as required by the selected mode (data_len bytes, rounded up to a multiple of 16 for CBC).
- `type` (in): Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
- `mode` (in): NOXTLS_AES_ECB, NOXTLS_AES_CBC, NOXTLS_AES_CTR, NOXTLS_AES_CFB, NOXTLS_AES_OFB or NOXTLS_AES_XTS.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NOT_SUPPORTED if the mode is compiled out or is NOXTLS_AES_GCM (use noxtls_aes_gcm_encrypt). NOXTLS_RETURN_INVALID_MODE for an unknown mode. Otherwise the error of the selected mode function.

### `noxtls_aes_init`

```c
noxtls_return_t noxtls_aes_init(noxtls_aes_context_t *ctx, const uint8_t *key, const uint8_t *iv, noxtls_aes_type_t type, noxtls_aes_mode_t mode, noxtls_aes_operation_t op);
```

Initialize a streaming AES context for ECB, CBC, CTR, CFB or OFB.

The context is zeroed, then the key is expanded into it. The key and IV are copied, so the caller's buffers can be released or wiped after the call. On any error the context is wiped and left uninitialized. XTS, GCM and CCM have no streaming interface.

**Parameters:**

- `ctx` (out): Caller-allocated context. Holds key material until noxtls_aes_final or noxtls_aes_free wipes it. One context serves one operation and must not be shared between threads.
- `key` (in): AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT. Copied into ctx.
- `iv` (in): 16-byte IV or initial counter block. Required for CTR, CFB and OFB. For CBC, NULL selects an all-zero IV. Ignored for ECB.
- `type` (in): Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
- `mode` (in): NOXTLS_AES_ECB, NOXTLS_AES_CBC, NOXTLS_AES_CTR, NOXTLS_AES_CFB or NOXTLS_AES_OFB.
- `op` (in): NOXTLS_AES_OP_ENCRYPT or NOXTLS_AES_OP_DECRYPT. For CTR and OFB both values give the same keystream.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or key is NULL. NOXTLS_RETURN_INVALID_PARAM if iv is NULL for CTR, CFB or OFB. NOXTLS_RETURN_INVALID_MODE for any other mode value, including NOXTLS_AES_XTS and NOXTLS_AES_GCM. NOXTLS_RETURN_NOT_SUPPORTED if the mode or key size is compiled out. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.

### `noxtls_aes_update`

```c
noxtls_return_t noxtls_aes_update(noxtls_aes_context_t *ctx, const uint8_t *input, uint32_t input_len, uint8_t *output, uint32_t *output_len);
```

Feed data through a streaming AES context.

CTR, CFB and OFB write exactly input_len bytes. ECB and CBC buffer up to 15 bytes internally and write only complete 16-byte blocks, so a call can write up to 15 bytes more than input_len, or fewer. Size the output buffer as input_len + 15 for ECB and CBC.

**Parameters:**

- `ctx` (in, out): Context initialized with noxtls_aes_init.
- `input` (in): Input bytes. May be NULL only when input_len is 0.
- `input_len` (in): Input length in bytes.
- `output` (out): Caller-allocated output buffer. CTR, CFB, OFB: input_len bytes, may be exactly input. ECB, CBC: input_len + 15 bytes; may be exactly input only while no partial block is buffered (feed multiples of 16 bytes), because a buffered block makes the output run ahead of the input.
- `output_len` (out): Receives the number of bytes written to output. Set to 0 on error.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or output_len is NULL, or input or output is NULL with input_len greater than 0. NOXTLS_RETURN_NOT_INITIALIZED if ctx was not initialized or was already finalized. NOXTLS_RETURN_INVALID_BLOCK_SIZE if the context is corrupted or the total length overflows 32 bits. NOXTLS_RETURN_INVALID_MODE if the context holds an unknown mode. A block cipher error is passed through.

### `noxtls_aes_final`

```c
noxtls_return_t noxtls_aes_final(noxtls_aes_context_t *ctx, uint8_t *output, uint32_t *output_len);
```

Finish a streaming AES operation and wipe the context.

CTR, CFB and OFB write nothing. ECB and CBC encryption write one final block if a partial block is buffered; the partial block is padded with zero bytes (the padding length is not recorded). ECB and CBC decryption fail if the total ciphertext length was not a multiple of 16. The whole context (key schedule, raw key, feedback) is wiped on success and on every error except a NULL ctx or output_len. Call noxtls_aes_init again before reuse.

**Parameters:**

- `ctx` (in, out): Context initialized with noxtls_aes_init.
- `output` (out): Caller-allocated buffer of at least 16 bytes for the final block. May be NULL when no partial block is pending.
- `output_len` (out): Receives 0 or 16: the number of bytes written to output.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or output_len is NULL, or output is NULL while a final block is pending. NOXTLS_RETURN_NOT_INITIALIZED if ctx is not initialized. NOXTLS_RETURN_INVALID_BLOCK_SIZE when decrypting ECB or CBC input that is not a whole number of blocks. NOXTLS_RETURN_INVALID_MODE if the context holds an unknown mode.

### `noxtls_aes_free`

```c
void noxtls_aes_free(noxtls_aes_context_t *ctx);
```

Wipe an AES streaming context without finishing the operation.

Use this when you abandon a context, for example after an error from noxtls_aes_update. A failed noxtls_aes_init and every noxtls_aes_final already wipe the context; calling this afterwards is harmless. The function does not free memory: the caller owns the context storage.

**Parameters:**

- `ctx` (in, out): Context to wipe. NULL is ignored.

### `noxtls_print_state_matrix`

```c
void noxtls_print_state_matrix(const uint8_t state[4][4]);
```

Print an AES state matrix through the debug output (diagnostics only).

**Parameters:**

- `state` (in): 4x4 AES state to print. The state can hold key-dependent data: do not call this in production builds.

### `noxtls_aes_accel_ni_encrypt_block`

```c
noxtls_return_t noxtls_aes_accel_ni_encrypt_block(const uint8_t *key, const uint8_t *data, uint8_t *output, noxtls_aes_type_t type);
```

Encrypt one 16-byte AES block with the x86 AES-NI backend.

Raw single-block primitive used by the mode implementations. Applications should call a mode function instead.

**Parameters:**

- `key` (in): AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT. Not retained.
- `data` (in): Input block, NOXTLS_AES_BLOCK_LENGTH (16) bytes.
- `output` (out): Output block, 16 bytes. Caller-allocated.
- `type` (in): Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL. NOXTLS_RETURN_NOT_SUPPORTED when the CPU has no AES-NI; the caller then uses the software implementation.

### `noxtls_aes_accel_ni_decrypt_block`

```c
noxtls_return_t noxtls_aes_accel_ni_decrypt_block(const uint8_t *key, const uint8_t *data, uint8_t *output, noxtls_aes_type_t type);
```

Decrypt one 16-byte AES block with the x86 AES-NI backend.

Raw single-block primitive used by the mode implementations. Applications should call a mode function instead.

**Parameters:**

- `key` (in): AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT. Not retained.
- `data` (in): Input block, NOXTLS_AES_BLOCK_LENGTH (16) bytes.
- `output` (out): Output block, 16 bytes. Caller-allocated.
- `type` (in): Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL. NOXTLS_RETURN_NOT_SUPPORTED when the CPU has no AES-NI; the caller then uses the software implementation.

### `noxtls_aes_accel_apple_encrypt_block`

```c
noxtls_return_t noxtls_aes_accel_apple_encrypt_block(const uint8_t *key, const uint8_t *data, uint8_t *output, noxtls_aes_type_t type);
```

Encrypt one 16-byte AES block with the Apple Silicon ARMv8 AES backend.

Raw single-block primitive used by the mode implementations. Applications should call a mode function instead.

**Parameters:**

- `key` (in): AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT. Not retained.
- `data` (in): Input block, NOXTLS_AES_BLOCK_LENGTH (16) bytes.
- `output` (out): Output block, 16 bytes. Caller-allocated.
- `type` (in): Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL. NOXTLS_RETURN_NOT_SUPPORTED when ARMv8 AES instructions are unavailable; the caller then uses the software implementation.

### `noxtls_aes_accel_apple_decrypt_block`

```c
noxtls_return_t noxtls_aes_accel_apple_decrypt_block(const uint8_t *key, const uint8_t *data, uint8_t *output, noxtls_aes_type_t type);
```

Decrypt one 16-byte AES block with the Apple Silicon ARMv8 AES backend.

Raw single-block primitive used by the mode implementations. Applications should call a mode function instead.

**Parameters:**

- `key` (in): AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT. Not retained.
- `data` (in): Input block, NOXTLS_AES_BLOCK_LENGTH (16) bytes.
- `output` (out): Output block, 16 bytes. Caller-allocated.
- `type` (in): Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL. NOXTLS_RETURN_NOT_SUPPORTED when ARMv8 AES instructions are unavailable; the caller then uses the software implementation.

### `noxtls_aes_accel_stm32_encrypt_block`

```c
noxtls_return_t noxtls_aes_accel_stm32_encrypt_block(const uint8_t *key, const uint8_t *data, uint8_t *output, noxtls_aes_type_t type);
```

Encrypt one 16-byte AES block with the STM32 CRYP/AES peripheral (builds with NOXTLS_FEATURE_STM32_HW_AES_ONLY).

Raw single-block primitive used by the mode implementations. Applications should call a mode function instead.

**Parameters:**

- `key` (in): AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT. Not retained.
- `data` (in): Input block, NOXTLS_AES_BLOCK_LENGTH (16) bytes.
- `output` (out): Output block, 16 bytes. Caller-allocated.
- `type` (in): Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL. NOXTLS_RETURN_NOT_SUPPORTED when the peripheral cannot serve the request; the caller then uses the software implementation.

### `noxtls_aes_accel_stm32_decrypt_block`

```c
noxtls_return_t noxtls_aes_accel_stm32_decrypt_block(const uint8_t *key, const uint8_t *data, uint8_t *output, noxtls_aes_type_t type);
```

Decrypt one 16-byte AES block with the STM32 CRYP/AES peripheral (builds with NOXTLS_FEATURE_STM32_HW_AES_ONLY).

Raw single-block primitive used by the mode implementations. Applications should call a mode function instead.

**Parameters:**

- `key` (in): AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT. Not retained.
- `data` (in): Input block, NOXTLS_AES_BLOCK_LENGTH (16) bytes.
- `output` (out): Output block, 16 bytes. Caller-allocated.
- `type` (in): Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL. NOXTLS_RETURN_NOT_SUPPORTED when the peripheral cannot serve the request; the caller then uses the software implementation.

### `noxtls_aes_accel_port_encrypt_block`

```c
noxtls_return_t noxtls_aes_accel_port_encrypt_block(const uint8_t *key, const uint8_t *data, uint8_t *output, noxtls_aes_type_t type);
```

Encrypt one 16-byte AES block with the platform acceleration hook.

Raw single-block primitive used by the mode implementations. Applications should call a mode function instead.

**Parameters:**

- `key` (in): AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT. Not retained.
- `data` (in): Input block, NOXTLS_AES_BLOCK_LENGTH (16) bytes.
- `output` (out): Output block, 16 bytes. Caller-allocated.
- `type` (in): Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL. NOXTLS_RETURN_NOT_SUPPORTED when the port has no AES backend; the caller then uses the software implementation.

### `noxtls_aes_accel_port_decrypt_block`

```c
noxtls_return_t noxtls_aes_accel_port_decrypt_block(const uint8_t *key, const uint8_t *data, uint8_t *output, noxtls_aes_type_t type);
```

Decrypt one 16-byte AES block with the platform acceleration hook.

Raw single-block primitive used by the mode implementations. Applications should call a mode function instead.

**Parameters:**

- `key` (in): AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT. Not retained.
- `data` (in): Input block, NOXTLS_AES_BLOCK_LENGTH (16) bytes.
- `output` (out): Output block, 16 bytes. Caller-allocated.
- `type` (in): Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL. NOXTLS_RETURN_NOT_SUPPORTED when the port has no AES backend; the caller then uses the software implementation.

### `noxtls_aes_accel_port_encrypt_blocks`

```c
noxtls_return_t noxtls_aes_accel_port_encrypt_blocks(const uint8_t *key, const uint8_t *input, uint8_t *output, uint32_t block_count, noxtls_aes_type_t type);
```

Encrypt a run of contiguous 16-byte AES blocks (ECB order) with one platform setup.

**Parameters:**

- `key` (in): AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT. Not retained.
- `input` (in): Input blocks, block_count * 16 bytes.
- `output` (out): Output blocks, block_count * 16 bytes. Caller-allocated.
- `block_count` (in): Number of 16-byte blocks.
- `type` (in): Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL. NOXTLS_RETURN_NOT_SUPPORTED when the port has no AES backend. NOXTLS_RETURN_INVALID_KEY_SIZE for an unknown type.

### `noxtls_aes_gcm_encrypt_accel_port`

```c
noxtls_return_t noxtls_aes_gcm_encrypt_accel_port(const uint8_t *key, noxtls_aes_type_t type, const uint8_t *nonce, const uint8_t *aad, uint32_t aad_len, const uint8_t *plaintext, uint32_t plaintext_len, uint8_t *ciphertext, uint8_t *tag);
```

Platform hook: whole AES-GCM encryption in hardware.

Called first by noxtls_aes_gcm_encrypt with the same arguments (12-byte nonce, 16-byte tag). A port implementation must accept ciphertext equal to plaintext (in place).

**Parameters:**

- `key` (in): AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT. Not retained.
- `type` (in): Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
- `nonce` (in): 12-byte nonce.
- `aad` (in): Additional authenticated data, or NULL when aad_len is 0.
- `aad_len` (in): AAD length in bytes.
- `plaintext` (in): Plaintext, plaintext_len bytes.
- `plaintext_len` (in): Plaintext length in bytes.
- `ciphertext` (out): Receives plaintext_len bytes.
- `tag` (out): Receives the 16-byte tag.

**Returns:** NOXTLS_RETURN_SUCCESS when the hardware path produced ciphertext and tag. NOXTLS_RETURN_NOT_SUPPORTED to make the caller run software GCM. Any other code is returned to the application.

### `noxtls_aes_gcm_decrypt_accel_port`

```c
noxtls_return_t noxtls_aes_gcm_decrypt_accel_port(const uint8_t *key, noxtls_aes_type_t type, const uint8_t *nonce, const uint8_t *aad, uint32_t aad_len, const uint8_t *ciphertext, uint32_t ciphertext_len, const uint8_t *tag, uint8_t *plaintext);
```

Platform hook: whole AES-GCM verification and decryption in hardware.

Called first by noxtls_aes_gcm_decrypt with the same arguments. A port implementation must accept plaintext equal to ciphertext (in place) and must not leave unauthenticated plaintext in the output on failure.

**Parameters:**

- `key` (in): AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT. Not retained.
- `type` (in): Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
- `nonce` (in): 12-byte nonce.
- `aad` (in): Additional authenticated data, or NULL when aad_len is 0.
- `aad_len` (in): AAD length in bytes.
- `ciphertext` (in): Ciphertext, ciphertext_len bytes.
- `ciphertext_len` (in): Ciphertext length in bytes.
- `tag` (in): 16-byte tag to verify.
- `plaintext` (out): Receives ciphertext_len bytes.

**Returns:** NOXTLS_RETURN_SUCCESS when the tag is valid. NOXTLS_RETURN_BAD_DATA on tag mismatch. NOXTLS_RETURN_NOT_SUPPORTED to make the caller run software GCM. Any other code is returned to the application.

### `noxtls_aes_mode_accel_port`

```c
noxtls_return_t noxtls_aes_mode_accel_port(noxtls_aes_accel_mode_t mode, uint8_t decrypt, const uint8_t *key, noxtls_aes_type_t type, const uint8_t *iv, const uint8_t *input, uint32_t len, uint8_t *output);
```

Platform hook: a whole ECB, CBC or CTR request in hardware.

Called by the one-shot ECB, CBC and CTR functions when NOXTLS_PORT_AES_MODE_ACCEL is set (see common/noxtls_accel_port.h).

**Parameters:**

- `mode` (in): NOXTLS_AES_ACCEL_MODE_ECB, NOXTLS_AES_ACCEL_MODE_CBC or NOXTLS_AES_ACCEL_MODE_CTR.
- `decrypt` (in): Non-zero to decrypt. Ignored for CTR.
- `key` (in): AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT. Not retained.
- `type` (in): Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
- `iv` (in): 16-byte IV or initial counter block. NULL for ECB, or for an all-zero CBC IV.
- `input` (in): Input, len bytes.
- `len` (in): Length in bytes.
- `output` (out): Receives len bytes. May be exactly input.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NOT_SUPPORTED to run the mode in software. NOXTLS_RETURN_FAILED on a hardware error after output was written.

### `noxtls_aes_ccm_encrypt_accel_port`

```c
noxtls_return_t noxtls_aes_ccm_encrypt_accel_port(const uint8_t *key, noxtls_aes_type_t type, const uint8_t *nonce, uint32_t nonce_len, const uint8_t *aad, uint32_t aad_len, const uint8_t *plaintext, uint32_t plaintext_len, uint8_t *ciphertext, uint8_t *tag, uint32_t tag_len);
```

Platform hook: AES-CCM encryption in hardware (NIST SP 800-38C).

Called by noxtls_aes_ccm_encrypt after argument validation when NOXTLS_PORT_AES_CCM_ACCEL is set. Parameters have the meaning documented for noxtls_aes_ccm_encrypt.

**Parameters:**

- `key` (in): AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT. Not retained.
- `type` (in): Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
- `nonce` (in): Nonce, nonce_len bytes.
- `nonce_len` (in): Nonce length in bytes, 7 to 13.
- `aad` (in): Additional authenticated data, or NULL when aad_len is 0.
- `aad_len` (in): AAD length in bytes.
- `plaintext` (in): Plaintext, plaintext_len bytes.
- `plaintext_len` (in): Plaintext length in bytes.
- `ciphertext` (out): Receives plaintext_len bytes. May be exactly plaintext.
- `tag` (out): Receives tag_len bytes.
- `tag_len` (in): Tag length in bytes (even, 4 to 16).

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NOT_SUPPORTED to use the software implementation. Any other code is returned to the application after ciphertext and tag are wiped.

### `noxtls_aes_ccm_decrypt_accel_port`

```c
noxtls_return_t noxtls_aes_ccm_decrypt_accel_port(const uint8_t *key, noxtls_aes_type_t type, const uint8_t *nonce, uint32_t nonce_len, const uint8_t *aad, uint32_t aad_len, const uint8_t *ciphertext, uint32_t ciphertext_len, const uint8_t *tag, uint32_t tag_len, uint8_t *plaintext);
```

Platform hook: AES-CCM verification and decryption in hardware (NIST SP 800-38C).

Called by noxtls_aes_ccm_decrypt after argument validation when NOXTLS_PORT_AES_CCM_ACCEL is set. Parameters have the meaning documented for noxtls_aes_ccm_decrypt.

**Parameters:**

- `key` (in): AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT. Not retained.
- `type` (in): Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
- `nonce` (in): Nonce, nonce_len bytes.
- `nonce_len` (in): Nonce length in bytes, 7 to 13.
- `aad` (in): Additional authenticated data, or NULL when aad_len is 0.
- `aad_len` (in): AAD length in bytes.
- `ciphertext` (in): Ciphertext, ciphertext_len bytes.
- `ciphertext_len` (in): Ciphertext length in bytes.
- `tag` (in): Tag to verify, tag_len bytes.
- `tag_len` (in): Tag length in bytes (even, 4 to 16).
- `plaintext` (out): Receives ciphertext_len bytes. May be exactly ciphertext.

**Returns:** NOXTLS_RETURN_SUCCESS when the tag is valid. NOXTLS_RETURN_BAD_DATA on tag mismatch, with plaintext wiped. NOXTLS_RETURN_NOT_SUPPORTED to use the software implementation. Any other code is returned to the application.

### `noxtls_aes_cmac_init`

```c
noxtls_return_t noxtls_aes_cmac_init(noxtls_aes_cmac_context_t *ctx, const uint8_t *key, noxtls_aes_type_t type);
```

Start a streaming AES-CMAC computation (NIST SP 800-38B, RFC 4493).

**Parameters:**

- `ctx` (out): Caller-allocated context. The key is copied into it and stays there until noxtls_aes_cmac_final wipes it. If you abandon the computation, wipe ctx with noxtls_secure_zero.
- `key` (in): AES key: 16, 24 or 32 bytes for NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT. Copied into ctx.
- `type` (in): Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or key is NULL. NOXTLS_RETURN_INVALID_PARAM for an unknown type.

### `noxtls_aes_cmac_update`

```c
noxtls_return_t noxtls_aes_cmac_update(noxtls_aes_cmac_context_t *ctx, const uint8_t *msg, uint32_t msg_len);
```

Add message bytes to a streaming AES-CMAC computation.

Can be called any number of times with chunks of any size.

**Parameters:**

- `ctx` (in, out): Context initialized with noxtls_aes_cmac_init.
- `msg` (in): Message chunk, msg_len bytes. May be NULL only when msg_len is 0.
- `msg_len` (in): Chunk length in bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx is NULL, or msg is NULL with msg_len greater than 0. NOXTLS_RETURN_NOT_INITIALIZED if ctx is not initialized. A block cipher error (for example NOXTLS_RETURN_NOT_SUPPORTED for a key size disabled in this build) is passed through.

### `noxtls_aes_cmac_final`

```c
noxtls_return_t noxtls_aes_cmac_final(noxtls_aes_cmac_context_t *ctx, uint8_t *mac);
```

Finish a streaming AES-CMAC computation and write the 16-byte MAC.

The context, including the key copy, is wiped on success and on a cipher failure. Call noxtls_aes_cmac_init again before reuse. On failure mac is zeroed.

**Parameters:**

- `ctx` (in, out): Context initialized with noxtls_aes_cmac_init.
- `mac` (out): Receives the 16-byte MAC. Caller-allocated. Protocols that use a truncated MAC take the leading bytes.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if ctx or mac is NULL. NOXTLS_RETURN_NOT_INITIALIZED if ctx is not initialized. A block cipher error is passed through.

### `noxtls_aes_cmac`

```c
noxtls_return_t noxtls_aes_cmac(const uint8_t *key, const uint8_t *msg, uint32_t msg_len, uint8_t *mac, noxtls_aes_type_t type);
```

Compute AES-CMAC over a complete message in one call (NIST SP 800-38B, RFC 4493).

Works with AES-128, AES-192 and AES-256 keys. The output is always the full 16-byte MAC; for Bluetooth LE signed writes use the first 12 bytes as the specification directs. To verify a MAC, compute it and compare with noxtls_ct_memcmp, not memcmp.

**Parameters:**

- `key` (in): AES key: 16, 24 or 32 bytes as selected by type. Not retained.
- `msg` (in): Message, msg_len bytes. May be NULL only when msg_len is 0.
- `msg_len` (in): Message length in bytes.
- `mac` (out): Receives the 16-byte MAC. Caller-allocated. Must not be NULL. Zeroed on failure.
- `type` (in): Key size selector: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key is NULL, or msg is NULL with msg_len greater than 0. NOXTLS_RETURN_INVALID_PARAM for an unknown type. A block cipher error is passed through.

### `noxtls_aes_key_wrap`

```c
noxtls_return_t noxtls_aes_key_wrap(const uint8_t *kek, noxtls_aes_type_t type, const uint8_t *plain, uint32_t plain_len, uint8_t *wrapped);
```

Wrap key data with AES Key Wrap (RFC 3394 section 2.2.1, NIST SP 800-38F KW).

Uses the default initial value A6A6A6A6A6A6A6A6. The output is 8 bytes longer than the input.

**Parameters:**

- `kek` (in): Key-encryption key: 16, 24 or 32 bytes as selected by type. Not retained.
- `type` (in): AES key size of kek: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
- `plain` (in): Key data to wrap, plain_len bytes.
- `plain_len` (in): Length of plain in bytes: a multiple of 8, at least 16.
- `wrapped` (out): Caller-allocated buffer of plain_len + 8 bytes. Must not overlap plain.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL. NOXTLS_RETURN_INVALID_PARAM for an unknown type or an invalid plain_len. A block cipher error is passed through.

### `noxtls_aes_key_unwrap`

```c
noxtls_return_t noxtls_aes_key_unwrap(const uint8_t *kek, noxtls_aes_type_t type, const uint8_t *wrapped, uint32_t wrapped_len, uint8_t *plain);
```

Unwrap key data and verify its integrity check value (RFC 3394 section 2.2.2).

**Parameters:**

- `kek` (in): Key-encryption key: 16, 24 or 32 bytes as selected by type. Not retained.
- `type` (in): AES key size of kek: NOXTLS_AES_128_BIT, NOXTLS_AES_192_BIT or NOXTLS_AES_256_BIT.
- `wrapped` (in): Wrapped key data, wrapped_len bytes.
- `wrapped_len` (in): Length of wrapped in bytes: a multiple of 8, at least 24.
- `plain` (out): Caller-allocated buffer of wrapped_len - 8 bytes. Cleared on failure. Must not overlap wrapped.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL. NOXTLS_RETURN_INVALID_PARAM for an unknown type or an invalid wrapped_len. NOXTLS_RETURN_FAILED when the integrity check fails (wrong KEK or modified data). A block cipher error is passed through.

### `noxtls_aes_keywrap_self_test`

```c
noxtls_return_t noxtls_aes_keywrap_self_test(void);
```

Run the RFC 3394 section 4.1 known-answer test (128-bit KEK, 128-bit key data).

**Returns:** NOXTLS_RETURN_SUCCESS when wrap and unwrap match the vector. NOXTLS_RETURN_FAILED otherwise.

