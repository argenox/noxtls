---
sidebar_position: 24
title: "DES / 3DES"
description: "DES and Triple DES (3DES) block and CBC functions in NoxTLS for interoperability with legacy systems, with sizes, return codes and a complete example."
---

# DES / 3DES

DES and Triple DES (3DES, TDEA) are legacy block ciphers with an 8-byte block. NoxTLS provides single-block and CBC functions for interoperability with existing protocols and data, including the TLS 1.2 `3DES_EDE_CBC` cipher suites.

:::warning Legacy algorithms

Single DES has a 56-bit key and is broken. 3DES has a 64-bit block, which limits how much data one key can protect (the Sweet32 attack), and NIST disallows it for new encryption. Use [AES](./aes.md) or [ChaCha20-Poly1305](./chacha20_poly1305.md) for new designs.

:::

## Header and build flags

```c
#include "noxtls_des.h"
```

| Item | Value |
|---|---|
| CMake option | `NOXTLS_CFG_FEATURE_DES` (default ON). Turn it off if you do not need legacy interoperability. |
| CMake target | `noxtls_encryption` |
| Return type | `noxtls_return_t`, see [return codes](./return_codes.md) |

## Types and constants

| Item | Size |
|---|---|
| `NOXTLS_DES_BLOCK_LENGTH` | 8. Block and IV size in bytes. |
| `NOXTLS_DES_KEY_LENGTH` | 8. A DES key: 56 effective bits; the low bit of each byte is a parity bit and is ignored. |
| `NOXTLS_DES3_KEY_LENGTH` | 24. A 3-key 3DES key: K1, K2, K3, each 8 bytes. |
| 2-key 3DES | 16 bytes: K1, K2. K1 is reused as K3. |
| CBC input | A multiple of 8 bytes. No padding is added or removed. |
| CBC output | Same length as the input. Caller-allocated. Use a buffer separate from the input. |

The type `noxtls_des_type_t` and its constants `NOXTLS_DES_56_BIT`, `NOXTLS_DES3_2KEY` and `NOXTLS_DES3_3KEY` are defined in the header, but no function on this page takes them. The 3DES functions select 2-key or 3-key operation with `key_len` (16 or 24).

The functions are one-shot and keep no state. The two 3DES CBC functions are named `des3_encrypt_cbc` and `des3_decrypt_cbc`, without the `noxtls_` prefix.

## Example

```c
/* DES known answer (single block) and 3-key 3DES-CBC round trip. Legacy interoperability only. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_des.h"

int main(void)
{
    static const uint8_t des_key[NOXTLS_DES_KEY_LENGTH] = { 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01 };
    static const uint8_t des_plain[NOXTLS_DES_BLOCK_LENGTH] = { 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    static const uint8_t des_expected[NOXTLS_DES_BLOCK_LENGTH] = { 0x95, 0xf8, 0xa5, 0xe5, 0xdd, 0x31, 0xd9, 0x00 };
    static const uint8_t des3_key[NOXTLS_DES3_KEY_LENGTH] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,     /* K1 */
        0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01,     /* K2 */
        0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23 };   /* K3 */
    static const uint8_t iv[NOXTLS_DES_BLOCK_LENGTH] = { 0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17 };
    static const uint8_t msg[24] = "three 8-byte DES blocks";   /* 23 characters plus the terminator */
    uint8_t block[NOXTLS_DES_BLOCK_LENGTH];
    uint8_t cipher[sizeof(msg)];
    uint8_t plain[sizeof(msg)];

    if ((noxtls_des_encrypt_block(des_key, des_plain, block) != NOXTLS_RETURN_SUCCESS) ||
        (memcmp(block, des_expected, sizeof(block)) != 0)) {
        return 1;
    }

    /* data_len must be a multiple of 8. Use separate input and output buffers. */
    if (des3_encrypt_cbc(des3_key, (uint32_t)sizeof(des3_key), msg, (uint32_t)sizeof(msg), iv, cipher) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    if (des3_decrypt_cbc(des3_key, (uint32_t)sizeof(des3_key), cipher, (uint32_t)sizeof(cipher), iv, plain) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    if (memcmp(plain, msg, sizeof(msg)) != 0) {
        return 1;
    }
    printf("DES and 3DES-CBC ok\n");
    return 0;
}
```

## Functions

### `noxtls_des_encrypt_block`

```c
noxtls_return_t noxtls_des_encrypt_block(const uint8_t *key, const uint8_t *data, uint8_t *output);
```

Encrypt one 8-byte block with DES.

**Parameters:**

- `key` (in): 8-byte DES key (56 effective bits; the low bit of each byte is parity and is ignored). Not retained.
- `data` (in): Input block, 8 bytes.
- `output` (out): Output block, 8 bytes. Caller-allocated.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL.

### `noxtls_des_decrypt_block`

```c
noxtls_return_t noxtls_des_decrypt_block(const uint8_t *key, const uint8_t *data, uint8_t *output);
```

Decrypt one 8-byte block with DES.

**Parameters:**

- `key` (in): 8-byte DES key (56 effective bits; the low bit of each byte is parity and is ignored). Not retained.
- `data` (in): Input block, 8 bytes.
- `output` (out): Output block, 8 bytes. Caller-allocated.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if a pointer is NULL.

### `noxtls_des3_encrypt_block`

```c
noxtls_return_t noxtls_des3_encrypt_block(const uint8_t *key,
                                          uint32_t key_len,
                                          const uint8_t *data,
                                          uint8_t *output);
```

Encrypt one 8-byte block with 3DES (EDE: K1, K2, K3).

**Parameters:**

- `key` (in): 3DES key, key_len bytes: K1, K2 (16 bytes, K3 = K1) or K1, K2, K3 (24 bytes). Parity bits are ignored. Not retained.
- `key_len` (in): Key length in bytes: 16 or 24.
- `data` (in): Input block, 8 bytes.
- `output` (out): Output block, 8 bytes. Caller-allocated.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_PARAM if a pointer is NULL or key_len is not 16 or 24.

### `noxtls_des3_decrypt_block`

```c
noxtls_return_t noxtls_des3_decrypt_block(const uint8_t *key,
                                          uint32_t key_len,
                                          const uint8_t *data,
                                          uint8_t *output);
```

Decrypt one 8-byte block with 3DES (EDE: K1, K2, K3).

**Parameters:**

- `key` (in): 3DES key, key_len bytes: K1, K2 (16 bytes, K3 = K1) or K1, K2, K3 (24 bytes). Parity bits are ignored. Not retained.
- `key_len` (in): Key length in bytes: 16 or 24.
- `data` (in): Input block, 8 bytes.
- `output` (out): Output block, 8 bytes. Caller-allocated.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_PARAM if a pointer is NULL or key_len is not 16 or 24.

### `noxtls_des_encrypt_cbc`

```c
noxtls_return_t noxtls_des_encrypt_cbc(const uint8_t *key,
                                       const uint8_t *data,
                                       uint32_t data_len,
                                       const uint8_t *iv,
                                       uint8_t *output);
```

Encrypt with DES-CBC.

No padding is added: the length must be a whole number of 8-byte blocks. Single DES is broken: use it only to interoperate with legacy systems.

**Parameters:**

- `key` (in): 8-byte DES key (56 effective bits; the low bit of each byte is parity and is ignored). Not retained.
- `data` (in): Plaintext, data_len bytes.
- `data_len` (in): Length in bytes, a multiple of NOXTLS_DES_BLOCK_LENGTH (8).
- `iv` (in): 8-byte IV. NULL selects an all-zero IV.
- `output` (out): Caller-allocated buffer of data_len bytes. Use a buffer separate from data: in-place CBC decryption corrupts the chaining.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_PARAM if key, data or output is NULL, data_len is not a multiple of 8.

### `noxtls_des_decrypt_cbc`

```c
noxtls_return_t noxtls_des_decrypt_cbc(const uint8_t *key,
                                       const uint8_t *data,
                                       uint32_t data_len,
                                       const uint8_t *iv,
                                       uint8_t *output);
```

Decrypt with DES-CBC.

No padding is removed: the length must be a whole number of 8-byte blocks. Single DES is broken: use it only to interoperate with legacy systems.

**Parameters:**

- `key` (in): 8-byte DES key (56 effective bits; the low bit of each byte is parity and is ignored). Not retained.
- `data` (in): Ciphertext, data_len bytes.
- `data_len` (in): Length in bytes, a multiple of NOXTLS_DES_BLOCK_LENGTH (8).
- `iv` (in): 8-byte IV. NULL selects an all-zero IV.
- `output` (out): Caller-allocated buffer of data_len bytes. Use a buffer separate from data: in-place CBC decryption corrupts the chaining.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_PARAM if key, data or output is NULL, data_len is not a multiple of 8.

### `des3_encrypt_cbc`

```c
noxtls_return_t des3_encrypt_cbc(const uint8_t *key,
                                 uint32_t key_len,
                                 const uint8_t *data,
                                 uint32_t data_len,
                                 const uint8_t *iv,
                                 uint8_t *output);
```

Encrypt with 3DES-CBC.

No padding is added: the length must be a whole number of 8-byte blocks. 3DES uses encrypt-decrypt-encrypt (EDE) per block.

**Parameters:**

- `key` (in): 3DES key, key_len bytes: K1, K2 (16 bytes, K3 = K1) or K1, K2, K3 (24 bytes). Parity bits are ignored. Not retained.
- `key_len` (in): Key length in bytes: 16 or 24.
- `data` (in): Plaintext, data_len bytes.
- `data_len` (in): Length in bytes, a multiple of NOXTLS_DES_BLOCK_LENGTH (8).
- `iv` (in): 8-byte IV. NULL selects an all-zero IV.
- `output` (out): Caller-allocated buffer of data_len bytes. Use a buffer separate from data: in-place CBC decryption corrupts the chaining.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_PARAM if key, data or output is NULL, data_len is not a multiple of 8, or key_len is not 16 or 24.

### `des3_decrypt_cbc`

```c
noxtls_return_t des3_decrypt_cbc(const uint8_t *key,
                                 uint32_t key_len,
                                 const uint8_t *data,
                                 uint32_t data_len,
                                 const uint8_t *iv,
                                 uint8_t *output);
```

Decrypt with 3DES-CBC.

No padding is removed: the length must be a whole number of 8-byte blocks. 3DES uses encrypt-decrypt-encrypt (EDE) per block.

**Parameters:**

- `key` (in): 3DES key, key_len bytes: K1, K2 (16 bytes, K3 = K1) or K1, K2, K3 (24 bytes). Parity bits are ignored. Not retained.
- `key_len` (in): Key length in bytes: 16 or 24.
- `data` (in): Ciphertext, data_len bytes.
- `data_len` (in): Length in bytes, a multiple of NOXTLS_DES_BLOCK_LENGTH (8).
- `iv` (in): 8-byte IV. NULL selects an all-zero IV.
- `output` (out): Caller-allocated buffer of data_len bytes. Use a buffer separate from data: in-place CBC decryption corrupts the chaining.

**Returns:** NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_PARAM if key, data or output is NULL, data_len is not a multiple of 8, or key_len is not 16 or 24.

### `noxtls_des_self_test`

```c
noxtls_return_t noxtls_des_self_test(void);
```

Run the DES and 3DES known-answer self-test.

**Returns:** NOXTLS_RETURN_SUCCESS if every vector matches. NOXTLS_RETURN_FAILED otherwise.

## Security notes

- Do not use single DES to protect anything.
- With 3DES, limit the data encrypted under one key to well below 2^32 blocks (32 GiB) and rekey often.
- CBC does not detect modification. Authenticate the IV and ciphertext with [HMAC](./hmac.md) and verify before you decrypt.
- Use a new unpredictable 8-byte IV for every message. A `NULL` IV selects all zeros and is only suitable for test vectors.
- The DES implementation is table-scan and branch-free regardless of the side-channel profile.

## See also

- [AES CBC](./aes_cbc.md)
- [Encryption](./encryption.md) for the cipher overview
