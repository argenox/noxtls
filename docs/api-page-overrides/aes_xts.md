XTS-AES (IEEE Std 1619-2007, NIST SP 800-38E) encrypts fixed-size data units such as disk sectors or flash pages. Each data unit is encrypted under a tweak, normally its sector number, so equal plaintext in different sectors gives different ciphertext. The ciphertext has the same length as the plaintext.

:::warning Changed in 0.3.0: not compatible with earlier NoxTLS XTS output

Before 0.3.0, the XTS tweak update and ciphertext stealing did not follow IEEE 1619. Every block after the first was encrypted under the wrong tweak, a final partial block could not be decrypted, and inputs shorter than 16 bytes were padded and truncated. There was also no decrypt function. Data encrypted with earlier NoxTLS XTS code cannot be decrypted with 0.3.0 or later and must be re-encrypted from its plaintext. Only data units of exactly 16 bytes produce the same ciphertext as before.

:::

## Header and build flags

```c
#include "noxtls_aes.h"
```

| Item | Value |
|---|---|
| CMake options | `NOXTLS_CFG_FEATURE_AES` (default ON), `NOXTLS_CFG_FEATURE_AES_XTS` (default ON) |
| CMake target | `noxtls_encryption` |
| Return type | `noxtls_return_t`, see [return codes](./return_codes.md) |

Each key size has its own switch: `NOXTLS_CFG_FEATURE_AES_128`, `NOXTLS_CFG_FEATURE_AES_192`, `NOXTLS_CFG_FEATURE_AES_256` (all default ON). A call with a disabled key size returns `NOXTLS_RETURN_NOT_SUPPORTED`.

## Sizes and types

| Item | Size |
|---|---|
| Data key (Key1) | One AES key: 16, 24 or 32 bytes as selected by `type` |
| Tweak key (Key2) | One AES key of the same size, different from Key1 |
| Tweak | 16 bytes: the data unit number, little-endian |
| Data unit | At least 16 bytes. Lengths that are not a multiple of 16 use ciphertext stealing. IEEE 1619 limits a data unit to 2^20 blocks. |
| Output | Same length as the input. May be the input buffer (in place). |

Two interfaces exist:

| Functions | Keys | Use |
|---|---|---|
| `noxtls_aes_xts_encrypt`, `noxtls_aes_xts_decrypt` | Separate `data_key` and `tweak_key`. Equal keys return `NOXTLS_RETURN_INVALID_PARAM`. | New code. Meets SP 800-38E. |
| `noxtls_aes_encrypt_xts`, `noxtls_aes_decrypt_xts` | One key used as both Key1 and Key2. They do not split a double-length key. | Compatibility only. Does not meet SP 800-38E. |

## Example

```c
/* XTS-AES-256: encrypt and decrypt one 520-byte data unit (ciphertext stealing for the 8-byte tail). */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "noxtls_aes.h"

int main(void)
{
    uint8_t data_key[32];
    uint8_t tweak_key[32];
    uint8_t tweak[16] = { 0 };
    uint8_t sector[520];
    uint8_t cipher[sizeof(sector)];
    uint8_t plain[sizeof(sector)];
    uint64_t sector_number = 42U;
    noxtls_return_t rc;

    /* Demo keys. Key1 and Key2 must be independent; identical keys are rejected. */
    for (size_t i = 0; i < 32U; i++) {
        data_key[i] = (uint8_t)i;
        tweak_key[i] = (uint8_t)(0x80U + i);
    }
    for (size_t i = 0; i < sizeof(sector); i++) {
        sector[i] = (uint8_t)(i * 7U);
    }
    /* Tweak = data unit number, little-endian (IEEE 1619). */
    for (size_t i = 0; i < 8U; i++) {
        tweak[i] = (uint8_t)(sector_number >> (8U * i));
    }

    rc = noxtls_aes_xts_encrypt(data_key, tweak_key, sector, (uint32_t)sizeof(sector), tweak, cipher, NOXTLS_AES_256_BIT);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    rc = noxtls_aes_xts_decrypt(data_key, tweak_key, cipher, (uint32_t)sizeof(cipher), tweak, plain, NOXTLS_AES_256_BIT);
    if ((rc != NOXTLS_RETURN_SUCCESS) || (memcmp(plain, sector, sizeof(sector)) != 0)) {
        return 1;
    }

    /* Equal keys are refused. */
    rc = noxtls_aes_xts_encrypt(data_key, data_key, sector, (uint32_t)sizeof(sector), tweak, cipher, NOXTLS_AES_256_BIT);
    if (rc != NOXTLS_RETURN_INVALID_PARAM) {
        return 1;
    }
    printf("XTS-AES-256 ok\n");
    return 0;
}
```

## Security notes

- Use XTS only for sector or block storage. It is not a general message cipher.
- The tweak must be unique per data unit under one key pair. Use the sector index. Do not reuse a tweak for a different logical unit.
- Generate or derive Key1 and Key2 independently. Protect both as you would any storage master key.
- XTS gives no integrity protection. An attacker who can write to the medium can corrupt a 16-byte block or roll a sector back to an older ciphertext. Add an integrity layer when the threat model includes that.

## See also

- [AES](./aes.md) for shared types
- [Key derivation](./kdf.md) to derive the two keys from one master secret
