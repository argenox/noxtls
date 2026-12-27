Camellia is a 128-bit block cipher with 128, 192 and 256-bit keys (RFC 3713, ISO/IEC 18033-3). TLS defines Camellia cipher suites in RFC 5932 and RFC 6367. This page covers the run-time mode dispatcher, the streaming interface and the self-test. The one-shot functions for each mode are described here and, with a complete example each, on the per-mode pages.

## Modes of operation

| Page | Functions | Padding |
|---|---|---|
| [Camellia ECB](./camellia_ecb.md) | `noxtls_camellia_encrypt_ecb`, `noxtls_camellia_decrypt_ecb` | None. Whole blocks only. |
| [Camellia CBC](./camellia_cbc.md) | `noxtls_camellia_encrypt_cbc`, `noxtls_camellia_decrypt_cbc` | Partial final block is zero-padded on encryption. |
| [Camellia CTR](./camellia_ctr.md) | `noxtls_camellia_encrypt_ctr`, `noxtls_camellia_decrypt_ctr` | None. Any length. |
| [Camellia CFB](./camellia_cfb.md) | `noxtls_camellia_encrypt_cfb`, `noxtls_camellia_decrypt_cfb` | None. Any length. |
| [Camellia OFB](./camellia_ofb.md) | `noxtls_camellia_encrypt_ofb`, `noxtls_camellia_decrypt_ofb` | None. Any length. |

Camellia has no AEAD mode in NoxTLS. Add a MAC ([HMAC](./hmac.md)) to every mode, or use [AES GCM](./aes_gcm.md) or [ChaCha20-Poly1305](./chacha20_poly1305.md) when the protocol allows it.

## Header and build flags

```c
#include "noxtls_camellia.h"
```

| Item | Value |
|---|---|
| CMake option | `NOXTLS_CFG_FEATURE_CAMELLIA` (default ON) |
| CMake target | `noxtls_encryption` |
| Return type | `noxtls_return_t`, see [return codes](./return_codes.md) |

## Sizes and types

| Type or macro | Meaning |
|---|---|
| `noxtls_camellia_type_t` | Key size selector: `NOXTLS_CAMELLIA_128_BIT` (16-byte key), `NOXTLS_CAMELLIA_192_BIT` (24 bytes), `NOXTLS_CAMELLIA_256_BIT` (32 bytes). An unknown value returns `NOXTLS_RETURN_INVALID_KEY_SIZE`. |
| `noxtls_camellia_mode_t` | `NOXTLS_CAMELLIA_ECB`, `NOXTLS_CAMELLIA_CBC`, `NOXTLS_CAMELLIA_CTR`, `NOXTLS_CAMELLIA_CFB`, `NOXTLS_CAMELLIA_OFB` |
| `noxtls_camellia_operation_t` | `NOXTLS_CAMELLIA_OP_ENCRYPT` or `NOXTLS_CAMELLIA_OP_DECRYPT`, for the streaming interface |
| `NOXTLS_CAMELLIA_BLOCK_LENGTH` | 16. Block, IV and counter-block size in bytes. |
| `noxtls_camellia_context_t` | Streaming context. Caller-allocated, 84 bytes. Holds a copy of the raw key. Treat the fields as private. |

IV handling differs between the two interfaces. Every one-shot function accepts `NULL` for an all-zero IV or counter block. The streaming interface requires an IV for CTR, CFB and OFB and returns `NOXTLS_RETURN_INVALID_PARAM` without one; for CBC a `NULL` IV selects an all-zero IV.

### Streaming rules

1. Call `noxtls_camellia_init` once with the key, IV, key size, mode and direction.
2. Call `noxtls_camellia_update` for each chunk. CTR, CFB and OFB write exactly `input_len` bytes. ECB and CBC buffer up to 15 bytes and write whole blocks only, so give the output buffer `input_len + 15` bytes. Use separate input and output buffers.
3. Call `noxtls_camellia_final` once. ECB and CBC encryption write a last block if a partial block is buffered; the partial block is padded with zero bytes. ECB and CBC decryption fail with `NOXTLS_RETURN_INVALID_BLOCK_SIZE` if the total length was not a multiple of 16. On success `noxtls_camellia_final` wipes the context.
4. There is no free function. If you stop early, or `noxtls_camellia_final` returns an error, wipe the context with `noxtls_secure_zero`.

## Example

```c
/* Camellia: built-in self-test, then streaming Camellia-128-CBC over whole blocks fed in two chunks. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_camellia.h"

int main(void)
{
    static const uint8_t key[16] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10 };
    /* Use a fresh random IV per message. Fixed here for the demo. */
    static const uint8_t iv[16] = {
        0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
        0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf };
    uint8_t msg[48];
    uint8_t cipher[48 + 15];          /* ECB and CBC update can write up to input_len + 15 bytes */
    uint8_t plain[48];
    noxtls_camellia_context_t ctx;
    uint32_t n = 0;
    uint32_t total = 0;

    if (noxtls_camellia_self_test() != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    for (size_t i = 0; i < sizeof(msg); i++) {
        msg[i] = (uint8_t)i;
    }

    if (noxtls_camellia_init(&ctx, key, iv, NOXTLS_CAMELLIA_128_BIT, NOXTLS_CAMELLIA_CBC, NOXTLS_CAMELLIA_OP_ENCRYPT) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    /* 20 bytes in: one block out, 4 bytes stay buffered. */
    if (noxtls_camellia_update(&ctx, msg, 20U, cipher, &n) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    total = n;
    /* 28 more bytes complete the last two blocks. */
    if (noxtls_camellia_update(&ctx, &msg[20], 28U, &cipher[total], &n) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    total += n;
    /* Nothing is buffered, so final writes 0 bytes. It wipes the context. */
    if ((noxtls_camellia_final(&ctx, &cipher[total], &n) != NOXTLS_RETURN_SUCCESS) || (n != 0U) || (total != sizeof(msg))) {
        return 1;
    }

    if (noxtls_camellia_decrypt_cbc(key, cipher, total, iv, plain, NOXTLS_CAMELLIA_128_BIT) != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    if (memcmp(plain, msg, sizeof(msg)) != 0) {
        return 1;
    }
    printf("Camellia self-test and streaming CBC ok, %u bytes\n", (unsigned)total);
    return 0;
}
```

## Security notes

- Prefer AES for new designs. Use Camellia when a protocol, customer or regulator requires it.
- No mode on this page detects modification. Authenticate the IV and ciphertext with [HMAC](./hmac.md) and verify before you decrypt.
- Use a new unpredictable IV for every CBC message and a never-repeating counter block or IV for CTR, CFB and OFB. Do not rely on the all-zero default.
- Pass whole blocks to ECB and CBC and pad the data yourself (for example PKCS#7). The padding the library applies to a partial final block cannot be removed unambiguously.
- The software implementation uses S-box tables. With `NOXTLS_LEGACY_CIPHER_CONSTANT_TIME` set to 1 (the default unless you build with `NOXTLS_SIDECHANNEL_PROFILE=performance`) every table access scans the whole table, which removes cache-timing leaks at a large speed cost.

## See also

- [AES](./aes.md) for the equivalent AES interfaces
- [Encryption](./encryption.md) for the cipher overview
