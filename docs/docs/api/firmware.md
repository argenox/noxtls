---
title: Firmware verification
description: "Firmware package verification in NoxTLS: a signed 112-byte manifest, ML-DSA-87, LMS or XMSS signature checking, streaming SHA-384 image hashing and an anti-rollback boot authorization step."
---

# Firmware verification

The firmware module verifies a signed firmware package in a boot manager or updater. A package is an image plus a fixed 112-byte manifest that names the product, the component, a security version number, the image length and the SHA-384 digest of the image. A signature covers the encoded manifest.

Verification runs in four steps:

1. `noxtls_firmware_verify_init()` checks the product and component identities, the algorithm policy and the manifest signature.
2. `noxtls_firmware_verify_update()` hashes the image as you read it from staging storage, in chunks of any size.
3. `noxtls_firmware_verify_finish()` compares the digest with the manifest.
4. `noxtls_firmware_authorize_boot()` enforces the anti-rollback floor and advances it. Boot only after this step succeeds.

The module does not write flash, store the monotonic counter or jump to the image. Your platform supplies those. `applications/firmware_secure_boot/verify_then_boot.c` shows the whole sequence with platform callbacks, and [CNSA 2.0 firmware integration](../cnsa2-firmware-integration.md) describes the platform responsibilities.

## Header and build flags

```c
#include "pkc/firmware/noxtls_firmware.h"
```

| Item | Value |
|---|---|
| Built when | `NOXTLS_CFG_FEATURE_PKC` and `NOXTLS_CFG_FEATURE_SHA384` are on (both default `ON`) |
| Signature algorithms | Each needs its own option, all default `OFF`: `NOXTLS_CFG_FEATURE_ML_DSA`, `NOXTLS_CFG_FEATURE_LMS_HSS`, `NOXTLS_CFG_FEATURE_XMSS`. With none enabled every package is rejected with `NOXTLS_RETURN_NOT_SUPPORTED`. |
| Library target | `noxtls_pkc` |
| Memory | The context is caller-allocated. ML-DSA-87 needs a caller workspace. No image buffer is needed. |

## Types and constants

| Name | Value | Meaning |
|---|---|---|
| `NOXTLS_FW_ID_LEN` | 16 | Length of the product and component identifiers in bytes |
| `NOXTLS_FW_MANIFEST_LEN` | 112 | Length of the encoded manifest in bytes |
| `NOXTLS_FW_IMAGE_DIGEST_LEN` | 48 | SHA-384 digest length in bytes |
| `NOXTLS_FW_MLDSA_WORKSPACE_LEN` | 11264 | Workspace for ML-DSA-87 verification in bytes, 4-byte aligned |

Algorithm codes in `noxtls_firmware_manifest_t.algorithm`:

| Code | Value | Policy |
|---|---|---|
| `NOXTLS_FW_ALG_ML_DSA_87` | 1 | Accepted. `parameter` is `NOXTLS_MLDSA_87`. |
| `NOXTLS_FW_ALG_LMS` | 2 | Accepted for single-tree SP 800-208 parameter sets. `parameter` is the LMS type and `parameter2` the LM-OTS type. |
| `NOXTLS_FW_ALG_XMSS` | 3 | Accepted for single-tree SP 800-208 parameter sets |
| `NOXTLS_FW_ALG_HSS` | 4 | Rejected (multi-tree) |
| `NOXTLS_FW_ALG_XMSS_MT` | 5 | Rejected (multi-tree) |
| `NOXTLS_FW_ALG_SLH_DSA` | 6 | Rejected (not in this firmware policy) |

### `noxtls_firmware_manifest_t`

| Field | Type | Meaning |
|---|---|---|
| `algorithm` | `uint8_t` | Signature algorithm code |
| `parameter`, `parameter2` | `uint32_t` | Algorithm parameter set. `parameter2` is the LM-OTS type for LMS and zero otherwise. |
| `product_id`, `component_id` | 16 bytes each | Must match the identities the platform expects. Must not be all zero. |
| `security_version` | `uint64_t` | Security version number, compared with the rollback floor |
| `image_length` | `uint32_t` | Exact image length in bytes. Must not be zero. |
| `image_sha384` | 48 bytes | SHA-384 digest of the image |

### Manifest wire format

The encoding is fixed and is not a C structure dump. All integers use network byte order.

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 8 | Domain tag `NOXFWC2\0` |
| 8 | 1 | Format version, currently 1 |
| 9 | 1 | Signature algorithm code |
| 10 | 2 | Reserved, zero |
| 12 | 4 | Algorithm parameter |
| 16 | 4 | Second parameter |
| 20 | 16 | Product identifier |
| 36 | 16 | Component identifier |
| 52 | 8 | Security version number |
| 60 | 4 | Image length in bytes |
| 64 | 48 | SHA-384 digest of the image |

### Verification context and states

`noxtls_firmware_verify_ctx_t` holds the SHA-384 state, a copy of the manifest, the byte count and a state:

| State | Meaning |
|---|---|
| `NOXTLS_FW_STATE_EMPTY` | Not initialized or cleared |
| `NOXTLS_FW_STATE_RECEIVING` | Manifest authenticated, image bytes expected |
| `NOXTLS_FW_STATE_IMAGE_VERIFIED` | Image digest matches |
| `NOXTLS_FW_STATE_BOOT_AUTHORIZED` | Rollback floor checked and advanced. The image may boot. |
| `NOXTLS_FW_STATE_FAILED` | A step failed. Start again with `noxtls_firmware_verify_init()`. |

### Rollback counter callbacks

```c
typedef noxtls_return_t (*noxtls_firmware_svn_read_fn)(void *user, uint64_t *floor_out);
typedef noxtls_return_t (*noxtls_firmware_svn_compare_advance_fn)(void *user,
                                                                 uint64_t expected_floor,
                                                                 uint64_t desired_floor);
```

The read callback returns the secure monotonic floor. The compare-and-advance callback must atomically compare the durable value with `expected_floor`, then commit `desired_floor` if it is larger, or succeed without a write if it is equal. A compare mismatch, a torn write, an unavailable counter or a storage error must fail. The callback must return `NOXTLS_RETURN_SUCCESS` only after the commit is durable.

## Example

The program below compiles against the 0.4.0 headers and runs as shown in a default build. A default build has no firmware signature algorithm enabled, so the example exercises the manifest round trip and shows the complete verification sequence being rejected with `NOXTLS_RETURN_NOT_SUPPORTED` (10) for its placeholder key and signature. The accept path was not run for this page. With `NOXTLS_CFG_FEATURE_ML_DSA=ON` and a real key and signature the same `verify_package()` function accepts the package.

```c
/* Firmware package verification flow: decode the signed manifest, verify its signature,
 * hash the image in chunks, then enforce and advance the anti-rollback floor.
 *
 * Signature verification needs ML-DSA-87, LMS or XMSS in the build
 * (NOXTLS_CFG_FEATURE_ML_DSA, NOXTLS_CFG_FEATURE_LMS_HSS, NOXTLS_CFG_FEATURE_XMSS). In a build
 * without them noxtls_firmware_verify_init() returns NOXTLS_RETURN_NOT_SUPPORTED, which this
 * program reports. */
#include <stdio.h>
#include <string.h>
#include "noxtls_common.h"
#include "pkc/firmware/noxtls_firmware.h"
#include "pkc/mldsa/noxtls_mldsa.h" /* NOXTLS_MLDSA_87 and its key and signature sizes */

/* Trusted platform identity: comes from the boot ROM or OTP, never from the package. */
static const uint8_t k_product_id[NOXTLS_FW_ID_LEN]   = { 'N', 'O', 'X', '-', 'G', 'W', '1' };
static const uint8_t k_component_id[NOXTLS_FW_ID_LEN] = { 'a', 'p', 'p' };

/* Stand-in for a hardware monotonic counter. */
static uint64_t g_svn_floor = 6U;

static noxtls_return_t svn_read(void *user, uint64_t *floor_out)
{
    (void)user;
    *floor_out = g_svn_floor;
    return NOXTLS_RETURN_SUCCESS;
}

static noxtls_return_t svn_compare_advance(void *user, uint64_t expected_floor, uint64_t desired_floor)
{
    (void)user;
    if (g_svn_floor != expected_floor) {
        return NOXTLS_RETURN_FAILED; /* someone else moved the counter: fail closed */
    }
    g_svn_floor = desired_floor;     /* real code: commit durably before returning */
    return NOXTLS_RETURN_SUCCESS;
}

/* Returns NOXTLS_RETURN_SUCCESS only when the image may be booted. */
static noxtls_return_t verify_package(const uint8_t *manifest_wire, uint32_t manifest_len,
                                      const uint8_t *public_key, uint32_t public_key_len,
                                      const uint8_t *signature, uint32_t signature_len,
                                      const uint8_t *image, uint32_t image_len,
                                      void *mldsa_workspace, uint32_t mldsa_workspace_len)
{
    noxtls_firmware_manifest_t manifest;
    noxtls_firmware_verify_ctx_t ctx;
    uint32_t offset = 0U;
    noxtls_return_t rc;

    rc = noxtls_firmware_manifest_decode(&manifest, manifest_wire, manifest_len);
    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    if (manifest.image_length != image_len) {
        return NOXTLS_RETURN_BAD_DATA;
    }

    rc = noxtls_firmware_verify_init(&ctx, &manifest, k_product_id, k_component_id,
                                     public_key, public_key_len, signature, signature_len,
                                     mldsa_workspace, mldsa_workspace_len);
    while ((rc == NOXTLS_RETURN_SUCCESS) && (offset < image_len)) {
        uint32_t chunk = image_len - offset;
        if (chunk > 512U) {
            chunk = 512U; /* read from staging flash in bounded pieces */
        }
        rc = noxtls_firmware_verify_update(&ctx, &image[offset], chunk);
        offset += chunk;
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_firmware_verify_finish(&ctx);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_firmware_authorize_boot(&ctx, svn_read, svn_compare_advance, NULL);
    }
    noxtls_firmware_verify_clear(&ctx);
    return rc;
}

int main(void)
{
    static const uint8_t image[1000] = { 0x7F, 'E', 'L', 'F' };
    static const uint8_t public_key[NOXTLS_MLDSA_MAX_PUBLIC_KEY_LEN] = { 0 }; /* ML-DSA-87: 2592 bytes */
    static const uint8_t signature[NOXTLS_MLDSA_MAX_SIGNATURE_LEN] = { 0 };   /* ML-DSA-87: 4627 bytes */
    static uint32_t workspace[NOXTLS_FW_MLDSA_WORKSPACE_LEN / 4U]; /* 4-byte aligned */
    noxtls_firmware_manifest_t manifest;
    noxtls_firmware_manifest_t decoded;
    uint8_t wire[NOXTLS_FW_MANIFEST_LEN];
    noxtls_return_t rc;

    /* The signing tool builds and encodes the manifest, then signs the 112 encoded bytes. */
    memset(&manifest, 0, sizeof(manifest));
    manifest.algorithm = NOXTLS_FW_ALG_ML_DSA_87;
    manifest.parameter = NOXTLS_MLDSA_87;
    memcpy(manifest.product_id, k_product_id, NOXTLS_FW_ID_LEN);
    memcpy(manifest.component_id, k_component_id, NOXTLS_FW_ID_LEN);
    manifest.security_version = 7U;
    manifest.image_length = (uint32_t)sizeof(image);
    /* manifest.image_sha384 would hold SHA-384(image) here. */

    if ((noxtls_firmware_manifest_encode(&manifest, wire, sizeof(wire)) != NOXTLS_RETURN_SUCCESS) ||
        (noxtls_firmware_manifest_decode(&decoded, wire, sizeof(wire)) != NOXTLS_RETURN_SUCCESS) ||
        (decoded.security_version != 7U) || (decoded.image_length != sizeof(image))) {
        return 1;
    }
    printf("manifest round trip ok (%u bytes on the wire)\n", (unsigned)sizeof(wire));

    /* The placeholder key and signature above are not valid, so this must not succeed. */
    rc = verify_package(wire, sizeof(wire), public_key, sizeof(public_key),
                        signature, sizeof(signature), image, sizeof(image),
                        workspace, sizeof(workspace));
    if (rc == NOXTLS_RETURN_SUCCESS) {
        return 1;
    }
    printf("placeholder package rejected (rc=%d), rollback floor still %u\n", (int)rc, (unsigned)g_svn_floor);
    return 0;
}
```

## Functions

### `noxtls_firmware_manifest_encode`

```c
noxtls_return_t noxtls_firmware_manifest_encode(const noxtls_firmware_manifest_t *manifest,
                                                uint8_t *wire,
                                                uint32_t wire_cap);
```

Encode a manifest into its fixed, big-endian 112-byte canonical signed form.

The encoded bytes are what the firmware signature covers. The layout is a wire format, not a C structure dump.

**Parameters:**

- `manifest` (in): Manifest to encode. image_length must be non-zero and product_id and component_id must not be all zero.
- `wire` (out): Receives `NOXTLS_FW_MANIFEST_LEN` (112) bytes. Caller-allocated.
- `wire_cap` (in): Capacity of wire in bytes, at least `NOXTLS_FW_MANIFEST_LEN`.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` for NULL pointers. `NOXTLS_RETURN_INVALID_PARAM` if wire_cap is too small or the manifest has a zero image length or an all-zero identifier.

### `noxtls_firmware_manifest_decode`

```c
noxtls_return_t noxtls_firmware_manifest_decode(noxtls_firmware_manifest_t *manifest,
                                                const uint8_t *wire,
                                                uint32_t wire_len);
```

Decode exactly one canonical signed manifest.

Rejects a wrong domain tag, an unknown format version and non-zero reserved bytes. Decoding does not authenticate anything: pass the result to `noxtls_firmware_verify_init()`.

**Parameters:**

- `manifest` (out): Receives the decoded fields. Caller-allocated.
- `wire` (in): Encoded manifest.
- `wire_len` (in): Length of wire in bytes. Must equal `NOXTLS_FW_MANIFEST_LEN` (112).

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` for NULL pointers. `NOXTLS_RETURN_INVALID_PARAM` for a wrong length. `NOXTLS_RETURN_BAD_DATA` for a malformed manifest.

### `noxtls_firmware_policy_check`

```c
noxtls_return_t noxtls_firmware_policy_check(const noxtls_firmware_manifest_t *manifest,
                                             const uint8_t *public_key,
                                             uint32_t public_key_len,
                                             uint32_t signature_len);
```

Check a manifest against the local CNSA firmware allow-list before expensive verification.

Accepts `NOXTLS_FW_ALG_ML_DSA_87`, and bare (single-tree) `NOXTLS_FW_ALG_LMS` and `NOXTLS_FW_ALG_XMSS` with SP 800-208 parameter sets, each only when the matching algorithm is enabled in the build. Key and signature sizes must match the parameter set exactly. HSS, XMSS-MT and SLH-DSA are rejected.

**Parameters:**

- `manifest` (in): Decoded manifest.
- `public_key` (in): Trusted verification key in the encoding of the algorithm.
- `public_key_len` (in): Length of public_key in bytes.
- `signature_len` (in): Length of the manifest signature in bytes.

**Returns:** `NOXTLS_RETURN_SUCCESS` if the package is acceptable. `NOXTLS_RETURN_NULL` for NULL pointers. `NOXTLS_RETURN_INVALID_PARAM` for a zero image length, signature length or key length. `NOXTLS_RETURN_NOT_SUPPORTED` for an algorithm, parameter set or size outside the policy or not built in.

### `noxtls_firmware_verify_init`

```c
noxtls_return_t noxtls_firmware_verify_init(noxtls_firmware_verify_ctx_t *ctx,
                                            const noxtls_firmware_manifest_t *manifest,
                                            const uint8_t expected_product_id[NOXTLS_FW_ID_LEN],
                                            const uint8_t expected_component_id[NOXTLS_FW_ID_LEN],
                                            const uint8_t *public_key,
                                            uint32_t public_key_len,
                                            const uint8_t *signature,
                                            uint32_t signature_len,
                                            void *mldsa_workspace,
                                            uint32_t mldsa_workspace_len);
```

Verify the manifest signature and start streaming verification of the image.

Compares the manifest identities with the expected ones, runs `noxtls_firmware_policy_check()`, verifies the signature over the canonical manifest encoding, and starts the SHA-384 computation of the image. On success the context state is `NOXTLS_FW_STATE_RECEIVING`. On any failure it is `NOXTLS_FW_STATE_FAILED`.

**Parameters:**

- `ctx` (out): Verification context. Caller-allocated. Any previous content is overwritten.
- `manifest` (in): Decoded manifest. Copied into the context.
- `expected_product_id` (in): Product identity from trusted platform configuration, `NOXTLS_FW_ID_LEN` (16) bytes. Must not come from the package.
- `expected_component_id` (in): Component identity from trusted platform configuration, `NOXTLS_FW_ID_LEN` (16) bytes.
- `public_key` (in): Trusted verification key. Not retained.
- `public_key_len` (in): Length of public_key in bytes.
- `signature` (in): Signature over the 112-byte canonical manifest. Not retained.
- `signature_len` (in): Length of signature in bytes.
- `mldsa_workspace` (in): Scratch memory for ML-DSA-87: `NOXTLS_FW_MLDSA_WORKSPACE_LEN` (11264) bytes, 4-byte aligned, caller-owned. May be NULL for LMS and XMSS.
- `mldsa_workspace_len` (in): Size of mldsa_workspace in bytes.

**Returns:** `NOXTLS_RETURN_SUCCESS` if the manifest is authentic and acceptable. `NOXTLS_RETURN_NULL` for NULL pointers. `NOXTLS_RETURN_FAILED` for an identity mismatch or an invalid signature. Otherwise the encode, policy or signature verification error.

### `noxtls_firmware_verify_update`

```c
noxtls_return_t noxtls_firmware_verify_update(noxtls_firmware_verify_ctx_t *ctx,
                                              const uint8_t *data,
                                              uint32_t data_len);
```

Feed the next image bytes, in order, to the image digest.

The image can be read directly from staging flash in chunks of any size. Feeding more bytes than manifest.image_length fails and moves the context to `NOXTLS_FW_STATE_FAILED`.

**Parameters:**

- `ctx` (in, out): Context in state `NOXTLS_FW_STATE_RECEIVING`.
- `data` (in): Image bytes. May be NULL only if data_len is 0.
- `data_len` (in): Number of bytes. 0 is allowed and does nothing.

**Returns:** `NOXTLS_RETURN_SUCCESS` on success. `NOXTLS_RETURN_NULL` if ctx is NULL or data is NULL with a non-zero length. `NOXTLS_RETURN_FAILED` if the context is not receiving. `NOXTLS_RETURN_INVALID_PARAM` if the image would exceed the manifest length. Otherwise the hash error.

### `noxtls_firmware_verify_finish`

```c
noxtls_return_t noxtls_firmware_verify_finish(noxtls_firmware_verify_ctx_t *ctx);
```

Finish the image digest and compare it with the manifest in constant time.

Success means only that the image is authentic (state `NOXTLS_FW_STATE_IMAGE_VERIFIED`). Call `noxtls_firmware_authorize_boot()` before booting it.

**Parameters:**

- `ctx` (in, out): Context that has received the whole image.

**Returns:** `NOXTLS_RETURN_SUCCESS` if the image matches. `NOXTLS_RETURN_NULL` if ctx is NULL. `NOXTLS_RETURN_BAD_DATA` if fewer bytes than manifest.image_length were fed. `NOXTLS_RETURN_FAILED` if the context is not receiving or the digest does not match.

### `noxtls_firmware_authorize_boot`

```c
noxtls_return_t noxtls_firmware_authorize_boot(noxtls_firmware_verify_ctx_t *ctx,
                                               noxtls_firmware_svn_read_fn read_floor,
                                               noxtls_firmware_svn_compare_advance_fn compare_advance,
                                               void *counter_user);
```

Enforce the anti-rollback floor and atomically advance it to the image security version.

Reads the secure monotonic floor, rejects a manifest whose security_version is below it, then asks the platform to compare-and-advance the floor to security_version. An equal version is allowed so the active image can reboot. Boot only after this function returns `NOXTLS_RETURN_SUCCESS` (state `NOXTLS_FW_STATE_BOOT_AUTHORIZED`).

**Parameters:**

- `ctx` (in, out): Context in state `NOXTLS_FW_STATE_IMAGE_VERIFIED`.
- `read_floor` (in): Callback that returns the durable floor. Must not be NULL.
- `compare_advance` (in): Callback that atomically checks the stored value still equals expected_floor and durably commits desired_floor. It must return success only after the commit is durable. Must not be NULL.
- `counter_user` (in): Opaque pointer passed to both callbacks. May be NULL.

**Returns:** `NOXTLS_RETURN_SUCCESS` if boot is authorized. `NOXTLS_RETURN_NULL` for NULL ctx or callbacks. `NOXTLS_RETURN_FAILED` if the image is not verified or its security version is below the floor. Otherwise the callback error.

### `noxtls_firmware_verify_clear`

```c
void noxtls_firmware_verify_clear(noxtls_firmware_verify_ctx_t *ctx);
```

Wipe a verification context after use.

**Parameters:**

- `ctx` (in, out): Context to wipe. May be NULL.

## Security notes

- Take the expected product and component identities and the verification key from immutable platform storage. Never take them from the package.
- Hash the same bytes you will execute. Verify the staged image in place and do not let it change between verification and boot.
- A successful `noxtls_firmware_verify_finish()` means the image is authentic. It does not mean it may boot. Call `noxtls_firmware_authorize_boot()`.
- The rollback counter must be hardware backed or otherwise rollback resistant. A package whose security version is below the floor is rejected. An equal version is allowed so that the active image can reboot.
- LMS and XMSS are stateful on the signing side. Verification here is stateless. See [LMS](./lms.md) and [XMSS](./xmss.md) for the signer obligations.
- Call `noxtls_firmware_verify_clear()` when you are done with a context.

## See also

- [CNSA 2.0 firmware integration](../cnsa2-firmware-integration.md)
- [Firmware secure boot example application](../applications/app_firmware_secure_boot.md)
- [ML-DSA](./mldsa.md), [LMS](./lms.md), [XMSS](./xmss.md)
- [Return codes](./return_codes.md)
