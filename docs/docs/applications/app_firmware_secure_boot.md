---
title: Firmware secure boot
description: "NoxTLS firmware_secure_boot sample: verify a signed firmware manifest and image with ML-DSA-87, LMS or XMSS, enforce anti-rollback, then hand off to boot."
---

# Firmware secure boot

`verify_then_boot.c` shows the order of operations a boot manager should follow before it runs an image:

1. Authenticate the signed manifest.
2. Read the staged image in chunks and hash it.
3. Check the security version number (SVN) against a monotonic floor.
4. Advance the floor.
5. Call the platform boot handoff.

The sample is platform neutral. It does not write flash and does not jump to an address. You supply those parts as callbacks.

Source: [`applications/firmware_secure_boot`](https://github.com/argenox/noxtls/tree/master/applications/firmware_secure_boot). The verification functions it calls are in `pkc/firmware/noxtls_firmware.h`, documented in [Firmware verification](../api/firmware.md). For the CNSA 2.0 background, read [CNSA 2.0 firmware integration](../cnsa2-firmware-integration.md).

## Build

The sample builds as a static library, `noxtls_firmware_secure_boot_example`, when `BUILD_APPLICATIONS` is `ON` and both PKC and SHA-384 are enabled. It has no `main()` and produces no executable.

```bash
cmake -S . -B build -DBUILD_TESTS=OFF \
  -DNOXTLS_CFG_FEATURE_ML_DSA=ON -DNOXTLS_CFG_FEATURE_LMS_HSS=ON -DNOXTLS_CFG_FEATURE_XMSS=ON
cmake --build build --target noxtls_firmware_secure_boot_example
```

Enable the signature algorithms that your manifests use. In your own boot manager, copy `verify_then_boot.c` and `verify_then_boot.h` into the project and link `noxtls_pkc`, `noxtls_hash` and `noxtls_common`.

## The entry point

```c
noxtls_return_t noxtls_fw_verify_then_boot(const noxtls_firmware_manifest_t *manifest,
                                           const uint8_t expected_product_id[NOXTLS_FW_ID_LEN],
                                           const uint8_t expected_component_id[NOXTLS_FW_ID_LEN],
                                           const uint8_t *public_key,
                                           uint32_t public_key_len,
                                           const uint8_t *signature,
                                           uint32_t signature_len,
                                           void *mldsa_workspace,
                                           uint32_t mldsa_workspace_len,
                                           noxtls_fw_image_read_fn read_image,
                                           void *image_user,
                                           noxtls_firmware_svn_read_fn read_floor,
                                           noxtls_firmware_svn_compare_advance_fn compare_advance,
                                           void *counter_user,
                                           noxtls_fw_boot_fn boot,
                                           void *boot_user);
```

| Parameter | Description |
| --- | --- |
| `manifest` | Decoded manifest of the staged image. |
| `expected_product_id`, `expected_component_id` | 16-byte identifiers from your trusted platform configuration. The manifest must carry the same values, so a valid image for another product or component is rejected. |
| `public_key`, `public_key_len` | Verification key from your root of trust. |
| `signature`, `signature_len` | Signature over the 112-byte encoded manifest. |
| `mldsa_workspace`, `mldsa_workspace_len` | Caller workspace for ML-DSA verification: `NOXTLS_FW_MLDSA_WORKSPACE_LEN` (11,264) bytes, 4-byte aligned. May be `NULL` for LMS and XMSS. |
| `read_image`, `image_user` | Callback that returns image bytes at an offset. |
| `read_floor`, `compare_advance`, `counter_user` | Callbacks for the monotonic SVN counter. |
| `boot`, `boot_user` | Callback that starts the verified image. |

The function returns `NOXTLS_RETURN_NULL` when the manifest or a callback is `NULL`. Otherwise it returns the first error from verification, from a callback or from the boot handoff. `boot` is called only when every earlier step succeeded.

## Callbacks you implement

### Image reader

```c
typedef noxtls_return_t (*noxtls_fw_image_read_fn)(void *user,
                                                    uint32_t offset,
                                                    uint8_t *out,
                                                    uint32_t capacity,
                                                    uint32_t *read_len);
```

Return `NOXTLS_RETURN_SUCCESS` and between 1 and `capacity` bytes, or an error. A result of zero bytes or more than `capacity` is treated as `NOXTLS_RETURN_BAD_DATA`. The bytes must be the ones the boot callback will execute, so read from the staged image in immutable storage, not from a download buffer that can still change.

### Monotonic counter

`read_floor` returns the stored SVN floor. `compare_advance` checks that the stored value still equals the floor that was read and commits the new floor durably. Equal values are a no-op. It must reject torn writes, races, rollback and storage errors. Back the counter with hardware or other rollback-resistant storage.

An image whose SVN is below the floor is rejected. An image whose SVN equals the floor boots, so an already active image keeps working.

### Boot handoff

```c
typedef noxtls_return_t (*noxtls_fw_boot_fn)(void *user,
                                             const noxtls_firmware_manifest_t *manifest);
```

On a real target this function does not return on success.

## Signed manifest

The manifest has a fixed 112-byte encoding (`NOXTLS_FW_MANIFEST_LEN`). It is not a C structure dump. All integer fields are in network byte order.

| Offset | Bytes | Field |
| ---: | ---: | --- |
| 0 | 8 | Domain tag `NOXFWC2` followed by a zero byte |
| 8 | 1 | Format version, currently 1 |
| 9 | 1 | Signature algorithm code |
| 10 | 2 | Reserved, zero |
| 12 | 4 | Algorithm parameter |
| 16 | 4 | Second parameter: the LM-OTS type for LMS, otherwise zero |
| 20 | 16 | Product identifier |
| 36 | 16 | Component identifier |
| 52 | 8 | Security version number |
| 60 | 4 | Exact image length in bytes |
| 64 | 48 | SHA-384 digest of the image |

Use `noxtls_firmware_manifest_decode()` to turn the 112 bytes into a `noxtls_firmware_manifest_t` and `noxtls_firmware_manifest_encode()` for the reverse.

## Accepted algorithms

| Code | Algorithm | Accepted |
| --- | --- | --- |
| `NOXTLS_FW_ALG_ML_DSA_87` | ML-DSA-87 | yes |
| `NOXTLS_FW_ALG_LMS` | LMS, single tree, SP 800-208 parameters | yes |
| `NOXTLS_FW_ALG_XMSS` | XMSS, single tree, SP 800-208 parameters | yes |
| `NOXTLS_FW_ALG_HSS` | HSS (multi-tree LMS) | no |
| `NOXTLS_FW_ALG_XMSS_MT` | XMSS^MT | no |
| `NOXTLS_FW_ALG_SLH_DSA` | SLH-DSA | no |

ML-DSA-44 and ML-DSA-65 are also rejected.

The signature covers the manifest, and the manifest carries the image digest. The image is hashed with SHA-384 as it is read, in 512-byte chunks (`FW_BOOT_IO_CHUNK` in `verify_then_boot.c`), so the boot manager never needs the whole image in RAM.

## What the code shows

| Step | NoxTLS call |
| --- | --- |
| Check the manifest policy and the signature | `noxtls_firmware_verify_init` |
| Hash the image | `noxtls_firmware_verify_update` |
| Compare the digest and length | `noxtls_firmware_verify_finish` |
| Enforce and advance the SVN floor | `noxtls_firmware_authorize_boot` |
| Wipe the verifier state | `noxtls_firmware_verify_clear` |

## Platform responsibilities

The sample verifies and decides. The rest is yours:

- Keep the verified staged image intact across a power loss between the counter advance and the boot handoff, or use a crash-safe pending-image transaction. Otherwise an advanced floor can leave the device with no bootable image.
- Provide the hardware root of trust for the public key, the recovery path, the update transaction, counter endurance and the device identity.
- Keep production signing keys in an HSM or an approved cryptographic module. LMS and XMSS keys are stateful: one authoritative signer, durable signature-index state, and no cloning or restoring of an older key state. The sample contains no signer and no private key.

This sample is a starting point for integration. It is not a validated secure-boot product and makes no CNSA or FIPS certification claim.
