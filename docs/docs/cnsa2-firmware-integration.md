---
sidebar_position: 18
title: Integrate CNSA 2.0 Firmware Verification
description: NoxTLS firmware manifest verification, anti-rollback policy, platform responsibilities, and validation boundaries.
---

# Integrate CNSA 2.0 Firmware Verification

NoxTLS provides a firmware signature and image-integrity verifier with a boot-authorization step. It does not implement flash update, a hardware root of trust, private-key provisioning, an HSM signer, monotonic counter storage, or the final boot handoff. A product must supply and qualify those platform services.

The code accepts ML-DSA-87, bare single-tree LMS, and single-tree XMSS parameters that NoxTLS identifies as SP 800-208. It rejects HSS, XMSS multi-tree, SLH-DSA, ML-DSA-44/65, and unsupported parameter sets. This is an implementation allow-list; compare it with the current NSA profile and the procurement/product security target before relying on it. The October 2026 NSA FAQ lists ML-DSA-87 for signing firmware and software and allows LMS/XMSS under SP 800-208 for that use case. ([NSA CNSA 2.0 FAQ v2.2](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF), [NIST SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final))

## Signed manifest

The canonical signed manifest is 112 bytes, big-endian, and must be encoded/decoded through the public manifest functions. It is not a serialized C structure:

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 8 | Domain tag `NOXFWC2\0` |
| 8 | 1 | Format version, currently 1 |
| 9 | 1 | Signature algorithm code |
| 10 | 2 | Reserved zero bytes |
| 12 | 4 | Algorithm parameter code |
| 16 | 4 | Second parameter (LM-OTS type for LMS; zero for ML-DSA and XMSS) |
| 20 | 16 | Product identifier |
| 36 | 16 | Component identifier |
| 52 | 8 | Security version number (SVN) |
| 60 | 4 | Exact image length in bytes |
| 64 | 48 | SHA-384 digest of the exact image bytes |

The boot manager provides its expected product and component IDs from trusted platform configuration. Do not accept those expected IDs from the update package itself.

## Verification and boot sequence

The public API in `noxtls_firmware.h` is:

1. `noxtls_firmware_manifest_decode()` to decode exactly one canonical manifest, or `noxtls_firmware_manifest_encode()` when constructing the canonical bytes for signing/verification.
2. `noxtls_firmware_policy_check()` to check the algorithm, parameters, public-key length, and signature length against the local allow-list before expensive verification.
3. `noxtls_firmware_verify_init()` to compare the authenticated manifest identity with trusted expected product/component IDs and verify the manifest signature.
4. `noxtls_firmware_verify_update()` for each ordered chunk read from the immutable staged image. It updates SHA-384 without buffering the whole image.
5. `noxtls_firmware_verify_finish()` to check exact image length and digest. Success means the image is verified; it does not yet authorize boot.
6. `noxtls_firmware_authorize_boot()` to read a secure SVN floor and atomically compare-and-advance the floor only after signature and image verification. Boot only after this succeeds.
7. `noxtls_firmware_verify_clear()` to wipe verifier state after use.

`applications/firmware_secure_boot/verify_then_boot.h` provides the example wrapper `noxtls_fw_verify_then_boot()`. Use it only with immutable staged image bytes. The reader must return exactly the bytes the boot callback will execute; otherwise a time-of-check/time-of-use gap can invalidate the result.

The rollback callback must durably compare the stored floor with the expected value and advance only after successful verification. A below-floor SVN is rejected; an equal SVN is allowed as a no-op for rebooting the active image. Handle interrupted flash updates and the interval between advancing the counter and handing off to the new image so a power failure cannot make the device unbootable. Wipe state and fail closed on callback error, counter mismatch, short/long image, signature failure, digest mismatch, or wrong product/component identity.

## Resource and storage requirements

For ML-DSA-87, allocate a caller-owned workspace of `NOXTLS_FW_MLDSA_WORKSPACE_LEN` (11,264 bytes) aligned to 4 bytes. LMS and XMSS verification use streaming contexts and do not require buffering the full image. The manifest itself is 112 bytes, and image hashing is incremental SHA-384. Measure workspace, verifier context, stack, input chunk, flash read buffer, counter driver, and cryptographic state together on each target. Use [Measure CNSA 2.0 Embedded Resources](./cnsa2-memory-measurement.md) and record the largest image, chosen chunk size, signing parameter set, worst-case verification time, stack watermark, and concurrent work.

## Platform responsibilities

The product/bootloader owner must provide and evaluate:

- A hardware-backed or otherwise rollback-resistant monotonic SVN floor and atomic compare-and-advance implementation.
- Trusted product/component identifiers and the policy selecting acceptable signer public keys and parameter sets.
- Immutable staging, authenticated update transport, flash-write integrity, crash-safe update recovery, and secure final handoff.
- A production signing process with protected, non-exportable keys. LMS/XMSS are stateful: one authoritative signer must durably preserve state and must never restore an older signing state or reuse a signature index. No signing API or private-key lifecycle is implemented by this verifier.
- Recovery and factory-reset behavior that cannot silently reset or roll back the SVN floor.
- A release and incident process for signer key compromise, key rotation, revoked signer keys, and update recovery.

The platform must ensure the verified bytes remain the bytes executed after the boot decision. The NoxTLS API checks a signature, image digest, identity, and SVN callback result; it does not by itself prove a hardware root, immutable boot path, flash atomicity, or whole-product secure boot.

## Validation and product boundary

For SP 800-208 LMS/XMSS firmware signature verification in NSS, NSA’s October 2026 FAQ states that the signature-verification code is expected to be CAVP validated and that CAVP testing alone (not CMVP) is expected for a product that only verifies these signatures. The FAQ separately says NSS signing processes must follow SP 800-208 using CMVP-validated hardware or other NSA guidance. This narrow firmware-verification guidance is not a general exemption for TLS, ML-DSA services, other product crypto functions, or the product authorization process. Check the current FAQ, applicable NIAP Protection Profile, and system-specific NSA/CNSS direction. ([NSA CNSA 2.0 FAQ v2.2, software/firmware signatures](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF))

The verifier source or CAVP test evidence does not make a bootloader, device, or product NIAP-evaluated or authorized. Identify the exact Target of Evaluation boundary, validation certificate and operational environment, product release, platform dependencies, boot services, signing process, and authorizing decision in the [procurement evidence record](./cnsa2-procurement-evidence.md). The component can supply the cryptographic verification step; the device/product assurance case must include the surrounding root-of-trust, update, rollback, recovery, and key-management controls.
