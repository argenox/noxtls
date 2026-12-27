AES-GCM (Galois/Counter Mode, NIST SP 800-38D) is an AEAD mode: one call encrypts the plaintext and authenticates both the ciphertext and optional associated data (AAD). It needs no padding. NoxTLS implements the 96-bit nonce and 128-bit tag variant used by TLS 1.2 and TLS 1.3.

## Header and build flags

```c
#include "noxtls_aes_gcm.h"
```

| Item | Value |
|---|---|
| CMake options | `NOXTLS_CFG_FEATURE_AES` (default ON), `NOXTLS_CFG_FEATURE_AES_GCM` (default ON) |
| CMake target | `noxtls_encryption` |
| Return type | `noxtls_return_t`, see [return codes](./return_codes.md) |

Each key size has its own switch: `NOXTLS_CFG_FEATURE_AES_128`, `NOXTLS_CFG_FEATURE_AES_192`, `NOXTLS_CFG_FEATURE_AES_256` (all default ON). A call with a disabled key size returns `NOXTLS_RETURN_NOT_SUPPORTED`.

Include `noxtls_aes.h` as well for the `noxtls_aes_type_t` constants (`noxtls_aes_gcm.h` already includes it).

## Sizes and types

| Item | Size |
|---|---|
| Key | 16, 24 or 32 bytes, selected with `NOXTLS_AES_128_BIT`, `NOXTLS_AES_192_BIT` or `NOXTLS_AES_256_BIT` |
| Block | `NOXTLS_AES_BLOCK_LENGTH` = 16 bytes |
| Nonce | 12 bytes, fixed. Other nonce lengths are not supported. |
| Tag | 16 bytes, fixed. Truncated tags are not supported. |
| AAD | Any length, may be empty (`NULL` with length 0). Authenticated, not encrypted. |
| Plaintext and ciphertext | Any length, equal to each other. The pointers must not be `NULL` even for length 0. |
| Buffers | Caller-allocated. Output may be exactly the input buffer (in place). Partial overlap is not supported. |

The interface is one-shot: the whole message goes through one call. There is no streaming GCM interface. On any decryption failure the plaintext buffer is wiped, so unauthenticated plaintext never reaches the caller. With in-place decryption, a rejected ciphertext is destroyed.

## Example

```c
/* AES-256-GCM: encrypt, decrypt, and show that a modified ciphertext is rejected. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_aes.h"
#include "noxtls_aes_gcm.h"

int main(void)
{
    /* Demo key. Take real keys from a KDF or key exchange. */
    static const uint8_t key[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f };
    /* 12-byte nonce. It must never repeat for this key: use a message counter or a random value. */
    static const uint8_t nonce[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    static const uint8_t aad[] = "header v1";            /* authenticated, sent in the clear */
    static const uint8_t msg[] = "temperature=21.5C";
    uint8_t cipher[sizeof(msg)];
    uint8_t plain[sizeof(msg)];
    uint8_t tag[16];
    noxtls_return_t rc;

    rc = noxtls_aes_gcm_encrypt(key, NOXTLS_AES_256_BIT, nonce,
                                aad, (uint32_t)sizeof(aad),
                                msg, (uint32_t)sizeof(msg),
                                cipher, tag);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }

    /* Send nonce, aad, cipher and tag. The receiver runs: */
    rc = noxtls_aes_gcm_decrypt(key, NOXTLS_AES_256_BIT, nonce,
                                aad, (uint32_t)sizeof(aad),
                                cipher, (uint32_t)sizeof(cipher),
                                tag, plain);
    if ((rc != NOXTLS_RETURN_SUCCESS) || (memcmp(plain, msg, sizeof(msg)) != 0)) {
        return 1;
    }

    /* A single flipped bit must fail with NOXTLS_RETURN_BAD_DATA, and plain is wiped. */
    cipher[0] ^= 0x01U;
    rc = noxtls_aes_gcm_decrypt(key, NOXTLS_AES_256_BIT, nonce,
                                aad, (uint32_t)sizeof(aad),
                                cipher, (uint32_t)sizeof(cipher),
                                tag, plain);
    if (rc != NOXTLS_RETURN_BAD_DATA) {
        return 1;
    }
    printf("AES-256-GCM ok\n");
    return 0;
}
```

## Security notes

- Never reuse a nonce with the same key. A single repeat lets an attacker recover the authentication key and forge messages. A message counter is the safest nonce source. With random nonces, keep the number of messages per key below 2^32.
- Decryption verifies the tag in constant time before it writes plaintext. Treat `NOXTLS_RETURN_BAD_DATA` as a forgery attempt or corruption and discard the message.
- Put everything that the receiver uses to interpret the message into the AAD: protocol version, message type, sequence number, lengths.
- A single GCM message is limited to 2^36 - 32 bytes by the standard. The `uint32_t` length parameter keeps every call below that limit.
- On targets without AES or carry-less multiply acceleration, [ChaCha20-Poly1305](./chacha20_poly1305.md) is usually faster.

## See also

- [AES CCM](./aes_ccm.md) for the AEAD mode used by constrained wireless protocols
- [ChaCha20-Poly1305](./chacha20_poly1305.md)
- [AES](./aes.md) for the platform acceleration hooks `noxtls_aes_gcm_encrypt_accel_port` and `noxtls_aes_gcm_decrypt_accel_port`
