/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
*
* This file is part of the NoxTLS Library.
*
* Licensed under the GNU General Public License v2.0 or later,
* or alternatively under a commercial license from
* Argenox Technologies LLC.
*
* See the LICENSE file in the project root for full details.
* CONTACT: info@argenox.com
*
*
* File:    noxtls_firmware.h
* Summary: CNSA 2.0 firmware manifest verification and boot authorization.
*
* The API deliberately covers verification only. Firmware key provisioning,
* update staging, monotonic storage and transfer of control are platform
* responsibilities; see applications/firmware_secure_boot/README.md.
*
*****************************************************************************/

#ifndef NOXTLS_FIRMWARE_H_
#define NOXTLS_FIRMWARE_H_

#include <stdint.h>
#include "noxtls_common.h"
#include "mdigest/sha512/noxtls_sha512.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NOXTLS_FW_ID_LEN                 16U
#define NOXTLS_FW_MANIFEST_LEN           112U
#define NOXTLS_FW_IMAGE_DIGEST_LEN       48U
#define NOXTLS_FW_MLDSA_WORKSPACE_LEN    11264U

/* These codes are part of the signed manifest format.  The named unsupported
 * algorithms are reserved so policy failures are explicit and testable. */
#define NOXTLS_FW_ALG_ML_DSA_87          1U
#define NOXTLS_FW_ALG_LMS                2U
#define NOXTLS_FW_ALG_XMSS                3U
#define NOXTLS_FW_ALG_HSS                 4U /* rejected: multi-tree */
#define NOXTLS_FW_ALG_XMSS_MT             5U /* rejected: multi-tree */
#define NOXTLS_FW_ALG_SLH_DSA             6U /* not in this firmware policy */

typedef struct
{
    uint8_t algorithm;
    uint32_t parameter;
    uint32_t parameter2; /* LM-OTS type for LMS; zero for ML-DSA and XMSS. */
    uint8_t product_id[NOXTLS_FW_ID_LEN];
    uint8_t component_id[NOXTLS_FW_ID_LEN];
    uint64_t security_version;
    uint32_t image_length;
    uint8_t image_sha384[NOXTLS_FW_IMAGE_DIGEST_LEN];
} noxtls_firmware_manifest_t;

typedef uint32_t noxtls_firmware_verify_state_t;
#define NOXTLS_FW_STATE_EMPTY             ((noxtls_firmware_verify_state_t)0U)
#define NOXTLS_FW_STATE_RECEIVING         ((noxtls_firmware_verify_state_t)1U)
#define NOXTLS_FW_STATE_IMAGE_VERIFIED    ((noxtls_firmware_verify_state_t)2U)
#define NOXTLS_FW_STATE_BOOT_AUTHORIZED   ((noxtls_firmware_verify_state_t)3U)
#define NOXTLS_FW_STATE_FAILED            ((noxtls_firmware_verify_state_t)4U)

typedef struct
{
    noxtls_sha512_ctx_t image_hash;
    noxtls_firmware_manifest_t manifest;
    uint64_t bytes_received;
    noxtls_firmware_verify_state_t state;
} noxtls_firmware_verify_ctx_t;

/* The first callback returns the secure monotonic floor. The second callback
 * must atomically compare the durable value with expected_floor, then commit
 * desired_floor if it is larger (or succeed without a write if equal). A
 * compare mismatch, torn write, unavailable counter, or storage error fails
 * closed. The callback must return SUCCESS only after durable commitment. */
typedef noxtls_return_t (*noxtls_firmware_svn_read_fn)(void *user,
                                                       uint64_t *floor_out);
typedef noxtls_return_t (*noxtls_firmware_svn_compare_advance_fn)(void *user,
                                                                 uint64_t expected_floor,
                                                                 uint64_t desired_floor);

/**
 * @brief Encode the fixed, big-endian 112-byte canonical signed manifest.
 * @param manifest Manifest input.
 * @param wire Wire parameter.
 * @param wire_cap Wire cap in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_firmware_manifest_encode(const noxtls_firmware_manifest_t *manifest,
                                                uint8_t *wire,
                                                uint32_t wire_cap);

/**
 * @brief Decode exactly one canonical signed manifest; reject tags/reserved bytes.
 * @param manifest Manifest parameter.
 * @param wire Wire input.
 * @param wire_len Wire len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_firmware_manifest_decode(noxtls_firmware_manifest_t *manifest,
                                                const uint8_t *wire,
                                                uint32_t wire_len);

/**
 * @brief Check the local CNSA firmware allow-list and key/signature sizes before
 * doing expensive verification.  Bare LMS and single-tree XMSS only.
 * @param manifest Manifest input.
 * @param public_key Public key buffer.
 * @param public_key_len Public key len in bytes.
 * @param signature_len Signature length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_firmware_policy_check(const noxtls_firmware_manifest_t *manifest,
                                             const uint8_t *public_key,
                                             uint32_t public_key_len,
                                             uint32_t signature_len);

/**
 * @brief Verify the manifest signature and begin streaming the image. `expected_*`
 * are immutable platform identities, not values taken from the package.
 * ML-DSA-87 requires a caller workspace of NOXTLS_FW_MLDSA_WORKSPACE_LEN
 * bytes (4-byte aligned); other supported algorithms need no workspace.
 * @param ctx Operation context.
 * @param manifest Manifest input.
 * @param expected_product_id Expected product id input.
 * @param expected_component_id Expected component id input.
 * @param public_key Public key buffer.
 * @param public_key_len Public key len in bytes.
 * @param signature Signature buffer.
 * @param signature_len Signature length in bytes.
 * @param mldsa_workspace ML-DSA workspace parameter.
 * @param mldsa_workspace_len ML-DSA workspace len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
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

/**
 * @brief Feed image bytes in order. The image may be read directly from staging flash.
 * @param ctx Operation context.
 * @param data Data input.
 * @param data_len Data len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_firmware_verify_update(noxtls_firmware_verify_ctx_t *ctx,
                                              const uint8_t *data,
                                              uint32_t data_len);

/**
 * @brief Finish SHA-384 verification; successful return only means image verified.
 * @param ctx Operation context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_firmware_verify_finish(noxtls_firmware_verify_ctx_t *ctx);

/**
 * @brief Require a secure rollback floor and atomically compare-and-advance it only
 * after manifest signature and image digest verification. Boot only after
 * success. Equal SVN is allowed for rebooting the already-active image.
 * @param ctx Operation context.
 * @param read_floor Read floor parameter.
 * @param compare_advance Compare advance parameter.
 * @param counter_user Counter user parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_firmware_authorize_boot(noxtls_firmware_verify_ctx_t *ctx,
                                               noxtls_firmware_svn_read_fn read_floor,
                                               noxtls_firmware_svn_compare_advance_fn compare_advance,
                                               void *counter_user);

/**
 * @brief Wipe verifier state after use.
 * @param ctx Operation context.
 */
void noxtls_firmware_verify_clear(noxtls_firmware_verify_ctx_t *ctx);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_FIRMWARE_H_ */
