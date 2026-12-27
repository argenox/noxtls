---
sidebar_position: 2
title: "Encryption"
description: "Encryption API reference index for NoxTLS."
---

# Encryption

Block and stream ciphers by mode: AES (ECB, CBC, CTR, CFB, OFB, GCM, CCM, XTS), ARIA, Camellia, ChaCha20, ChaCha20-Poly1305.

Include the header of the cipher you use and link the `noxtls_encryption` CMake target. All functions return `noxtls_return_t` (see [return codes](./return_codes.md)). All buffers are caller-allocated; the library does not allocate memory in these modules.

## Choosing a cipher

| Need | Use | Page |
|---|---|---|
| Authenticated encryption, AES hardware available or required by the protocol | AES-GCM | [AES GCM](./aes_gcm.md) |
| Authenticated encryption in software on small MCUs | ChaCha20-Poly1305 | [ChaCha20-Poly1305](./chacha20_poly1305.md) |
| Authenticated encryption for Bluetooth LE, IEEE 802.15.4, Thread | AES-CCM | [AES CCM](./aes_ccm.md) |
| Sector or flash page encryption | XTS-AES | [AES XTS](./aes_xts.md) |
| Message authentication with an AES key | AES-CMAC | [AES-CMAC](./aes_cmac.md) |
| Protecting a key under another key | AES Key Wrap | [AES Key Wrap](./aes_keywrap.md) |
| Interoperability with an existing format | CBC, CTR, CFB, OFB, ECB | [AES](./aes.md) |
| A national-standard cipher required by a protocol | ARIA, Camellia | [ARIA](./aria.md), [Camellia](./camellia.md) |
| Legacy data only | 3DES, RC4 | [DES and 3DES](./des.md), [RC4](./rc4.md) |

## Build flags

| CMake option | Default | Enables |
|---|---|---|
| `NOXTLS_CFG_FEATURE_ENCRYPTION` | ON | The encryption module |
| `NOXTLS_CFG_FEATURE_AES` | ON | AES. Key sizes: `NOXTLS_CFG_FEATURE_AES_128`, `NOXTLS_CFG_FEATURE_AES_192`, `NOXTLS_CFG_FEATURE_AES_256` |
| `NOXTLS_CFG_FEATURE_AES_ECB`, `_CBC`, `_CTR`, `_CFB`, `_OFB`, `_XTS`, `_GCM`, `_CCM`, `_CMAC` | ON | One switch per AES mode |
| `NOXTLS_CFG_FEATURE_ARIA` | ON | ARIA |
| `NOXTLS_CFG_FEATURE_CAMELLIA` | ON | Camellia |
| `NOXTLS_CFG_FEATURE_CHACHA20_POLY1305` | ON | ChaCha20, Poly1305 and the AEAD |
| `NOXTLS_CFG_FEATURE_DES` | ON | DES and 3DES |
| `NOXTLS_CFG_FEATURE_RC4` | ON | RC4 |

Turn off what you do not use to save flash. See the [configuration guide](../configuration-guide.md).

## AES hardware acceleration

AES block acceleration is selected at build time and keeps the same API:

- `NOXTLS_CFG_FEATURE_AES_ACCEL_NI=ON` enables the AES-NI backend on x86 and x64 targets.
- `NOXTLS_CFG_FEATURE_AES_ACCEL_APPLE=ON` enables the ARMv8 AES backend on Apple Silicon.
- Platform accelerator ports are off by default: `NOXTLS_CFG_FEATURE_CC13XX_AES_ACCEL` and `NOXTLS_CFG_FEATURE_CC13XX_P256_ACCEL`, or both with `NOXTLS_CFG_FEATURE_CC13XX_HW_ACCEL` (see [CC13xx accelerator callbacks](../cc13xx-accelerator.md)); `NOXTLS_CFG_FEATURE_NRF54_HW_ACCEL` (nRF54L CRACEN); `NOXTLS_CFG_FEATURE_NOXV_HW_ACCEL` (NoxV); `NOXTLS_CFG_FEATURE_EFR32XG2X_HW_ACCEL` (see [EFR32xG2x accelerator](../efr32xg2x-accelerator.md)); `NOXTLS_CFG_FEATURE_STM32WB_HW_ACCEL` (see [STM32WB accelerator](../stm32wb-accelerator.md)).

The software path runs only when a backend reports an operation as not supported. A real accelerator error or timeout is returned to the caller, and partial output is erased first, so a failed hardware operation is never reported as a successful software result.

## Streaming interfaces

Use a context-based interface when data arrives in chunks:

| Cipher | Functions |
|---|---|
| AES (ECB, CBC, CTR, CFB, OFB) | `noxtls_aes_init`, `noxtls_aes_update`, `noxtls_aes_final`, `noxtls_aes_free` |
| ARIA | `noxtls_aria_init`, `noxtls_aria_update`, `noxtls_aria_final` |
| Camellia | `noxtls_camellia_init`, `noxtls_camellia_update`, `noxtls_camellia_final` |
| ChaCha20 | `noxtls_chacha20_init`, `noxtls_chacha20_process` |
| Poly1305 | `noxtls_poly1305_init`, `noxtls_poly1305_update`, `noxtls_poly1305_final` |
| AES-CMAC | `noxtls_aes_cmac_init`, `noxtls_aes_cmac_update`, `noxtls_aes_cmac_final` |
| RC4 | `noxtls_rc4_init`, `noxtls_rc4_process` |

The AEAD functions (AES-GCM, AES-CCM, ChaCha20-Poly1305) and XTS are one-shot only.

## More pages in this section

These pages are written by hand and are not in the generated list below:

- [AES-CMAC](./aes_cmac.md) and [AES Key Wrap](./aes_keywrap.md)
- ARIA per mode: [ECB](./aria_ecb.md), [CBC](./aria_cbc.md), [CTR](./aria_ctr.md), [CFB](./aria_cfb.md), [OFB](./aria_ofb.md)
- Camellia per mode: [ECB](./camellia_ecb.md), [CBC](./camellia_cbc.md), [CTR](./camellia_ctr.md), [CFB](./camellia_cfb.md), [OFB](./camellia_ofb.md)
- [DES and 3DES](./des.md) and [RC4](./rc4.md)

## Pages

- [**AES ECB**](/docs/api/aes_ecb): API for AES ECB
- [**AES CBC**](/docs/api/aes_cbc): API for AES CBC
- [**AES CTR**](/docs/api/aes_ctr): API for AES CTR
- [**AES CFB**](/docs/api/aes_cfb): API for AES CFB
- [**AES OFB**](/docs/api/aes_ofb): API for AES OFB
- [**AES GCM**](/docs/api/aes_gcm): API for AES GCM
- [**AES CCM**](/docs/api/aes_ccm): API for AES CCM
- [**AES XTS**](/docs/api/aes_xts): API for AES XTS
- [**AES**](/docs/api/aes): API for AES
- [**ARIA**](/docs/api/aria): API for ARIA
- [**Camellia**](/docs/api/camellia): API for Camellia
- [**ChaCha20-Poly1305**](/docs/api/chacha20_poly1305): API for ChaCha20-Poly1305
- [**ChaCha20**](/docs/api/chacha20): API for ChaCha20
