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
