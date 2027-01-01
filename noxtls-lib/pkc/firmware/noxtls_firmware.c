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
* File:    noxtls_firmware.c
* Summary: CNSA 2.0 firmware manifest verification and boot authorization.
*
*
*****************************************************************************/

#include "pkc/firmware/noxtls_firmware.h"

#include "common/noxtls_ct.h"
#if NOXTLS_FEATURE_ML_DSA
#include "pkc/mldsa/noxtls_mldsa.h"
#endif
#if NOXTLS_FEATURE_LMS_HSS
#include "pkc/lms/noxtls_lms.h"
#endif
#if NOXTLS_FEATURE_XMSS
#include "pkc/xmss/noxtls_xmss.h"
#endif

#include <stddef.h>
#include <stdint.h>

/* Domain separator, fixed manifest version and wire offsets. */
/* ASCII "NOXFWC2" plus a NUL octet, written as unsigned octets (MISRA 10.3). */
static const uint8_t s_manifest_tag[8] = { 0x4EU, 0x4FU, 0x58U, 0x46U, 0x57U, 0x43U, 0x32U, 0x00U };
#define FW_OFF_VERSION       8U
#define FW_OFF_ALGORITHM     9U
#define FW_OFF_RESERVED      10U
#define FW_OFF_PARAMETER     12U
#define FW_OFF_PARAMETER2    16U
#define FW_OFF_PRODUCT_ID    20U
#define FW_OFF_COMPONENT_ID  36U
#define FW_OFF_SECURITY_VER  52U
#define FW_OFF_IMAGE_LEN     60U
#define FW_OFF_IMAGE_HASH    64U

/**
 * @internal
 * @brief Firmware put 32-bit unsigned.
 * @param out Output buffer or value.
 * @param value Value parameter.
 */
static void firmware_put_u32(uint8_t *out, uint32_t value)
{
    out[0] = (uint8_t)(value >> 24U);
    out[1] = (uint8_t)(value >> 16U);
    out[2] = (uint8_t)(value >> 8U);
    out[3] = (uint8_t)value;
}

/**
 * @internal
 * @brief Firmware get 32-bit unsigned.
 * @param in Input buffer or value.
 * @return Computed result or status value.
 */
static uint32_t firmware_get_u32(const uint8_t *in)
{
    return ((uint32_t)in[0] << 24U) | ((uint32_t)in[1] << 16U) |
           ((uint32_t)in[2] << 8U) | (uint32_t)in[3];
}

/**
 * @internal
 * @brief Firmware put 64-bit unsigned.
 * @param out Output buffer or value.
 * @param value Value parameter.
 */
static void firmware_put_u64(uint8_t *out, uint64_t value)
{
    firmware_put_u32(out, (uint32_t)(value >> 32U));
    firmware_put_u32(&out[4], (uint32_t)value);
}

/**
 * @internal
 * @brief Firmware get 64-bit unsigned.
 * @param in Input buffer or value.
 * @return Computed result or status value.
 */
static uint64_t firmware_get_u64(const uint8_t *in)
{
    return ((uint64_t)firmware_get_u32(in) << 32U) | (uint64_t)firmware_get_u32(&in[4]);
}

/**
 * @internal
 * @brief Firmware id is zero.
 * @param id Id input.
 * @return Computed result or status value.
 */
static uint32_t firmware_id_is_zero(const uint8_t id[NOXTLS_FW_ID_LEN])
{
    uint32_t i;
    uint8_t acc = 0U;

    for(i = 0U; i < NOXTLS_FW_ID_LEN; i++) {
        acc = (uint8_t)(acc | id[i]);
    }
    return (acc == 0U) ? 1U : 0U;
}

#if NOXTLS_FEATURE_LMS_HSS
/**
 * @internal
 * @brief Firmware LMS type is sp800 208.
 * @param type Type parameter.
 * @return Computed result or status value.
 */
static uint32_t firmware_lms_type_is_sp800_208(uint32_t type)
{
    return ((type >= NOXTLS_LMS_TYPE_SHA256_M32_H5) &&
            (type <= NOXTLS_LMS_TYPE_SHAKE_M24_H25)) ? 1U : 0U;
}

/**
 * @internal
 * @brief Firmware LM-OTS type is sp800 208.
 * @param type Type parameter.
 * @return Computed result or status value.
 */
static uint32_t firmware_lmots_type_is_sp800_208(uint32_t type)
{
    return ((type >= NOXTLS_LMOTS_TYPE_SHA256_N32_W1) &&
            (type <= NOXTLS_LMOTS_TYPE_SHAKE_N24_W8)) ? 1U : 0U;
}
#endif

/**
 * @brief Firmware manifest encode.
 * @param manifest Manifest input.
 * @param wire Wire parameter.
 * @param wire_cap Wire cap in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_firmware_manifest_encode(const noxtls_firmware_manifest_t *manifest,
                                                uint8_t *wire,
                                                uint32_t wire_cap)
{
    if((manifest == NULL) || (wire == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(wire_cap < NOXTLS_FW_MANIFEST_LEN) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((manifest->image_length == 0U) ||
       (firmware_id_is_zero(manifest->product_id) != 0U) ||
       (firmware_id_is_zero(manifest->component_id) != 0U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    noxtls_copy_u8(wire, NOXTLS_FW_MANIFEST_LEN, s_manifest_tag, sizeof(s_manifest_tag));
    wire[FW_OFF_VERSION] = 1U;
    wire[FW_OFF_ALGORITHM] = manifest->algorithm;
    wire[FW_OFF_RESERVED] = 0U;
    wire[FW_OFF_RESERVED + 1U] = 0U;
    firmware_put_u32(&wire[FW_OFF_PARAMETER], manifest->parameter);
    firmware_put_u32(&wire[FW_OFF_PARAMETER2], manifest->parameter2);
    noxtls_copy_u8(&wire[FW_OFF_PRODUCT_ID], NOXTLS_FW_ID_LEN,
                   manifest->product_id, NOXTLS_FW_ID_LEN);
    noxtls_copy_u8(&wire[FW_OFF_COMPONENT_ID], NOXTLS_FW_ID_LEN,
                   manifest->component_id, NOXTLS_FW_ID_LEN);
    firmware_put_u64(&wire[FW_OFF_SECURITY_VER], manifest->security_version);
    firmware_put_u32(&wire[FW_OFF_IMAGE_LEN], manifest->image_length);
    noxtls_copy_u8(&wire[FW_OFF_IMAGE_HASH], NOXTLS_FW_IMAGE_DIGEST_LEN,
                   manifest->image_sha384, NOXTLS_FW_IMAGE_DIGEST_LEN);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Firmware manifest decode.
 * @param manifest Manifest parameter.
 * @param wire Wire input.
 * @param wire_len Wire len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_firmware_manifest_decode(noxtls_firmware_manifest_t *manifest,
                                                const uint8_t *wire,
                                                uint32_t wire_len)
{
    if((manifest == NULL) || (wire == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(wire_len != NOXTLS_FW_MANIFEST_LEN) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((noxtls_ct_memcmp(wire, s_manifest_tag, sizeof(s_manifest_tag)) != 0) ||
       (wire[FW_OFF_VERSION] != 1U) || (wire[FW_OFF_RESERVED] != 0U) ||
       (wire[FW_OFF_RESERVED + 1U] != 0U)) {
        return NOXTLS_RETURN_BAD_DATA;
    }

    noxtls_secure_zero(manifest, sizeof(*manifest));
    manifest->algorithm = wire[FW_OFF_ALGORITHM];
    manifest->parameter = firmware_get_u32(&wire[FW_OFF_PARAMETER]);
    manifest->parameter2 = firmware_get_u32(&wire[FW_OFF_PARAMETER2]);
    noxtls_copy_u8(manifest->product_id, NOXTLS_FW_ID_LEN,
                   &wire[FW_OFF_PRODUCT_ID], NOXTLS_FW_ID_LEN);
    noxtls_copy_u8(manifest->component_id, NOXTLS_FW_ID_LEN,
                   &wire[FW_OFF_COMPONENT_ID], NOXTLS_FW_ID_LEN);
    manifest->security_version = firmware_get_u64(&wire[FW_OFF_SECURITY_VER]);
    manifest->image_length = firmware_get_u32(&wire[FW_OFF_IMAGE_LEN]);
    noxtls_copy_u8(manifest->image_sha384, NOXTLS_FW_IMAGE_DIGEST_LEN,
                   &wire[FW_OFF_IMAGE_HASH], NOXTLS_FW_IMAGE_DIGEST_LEN);
    if((manifest->image_length == 0U) ||
       (firmware_id_is_zero(manifest->product_id) != 0U) ||
       (firmware_id_is_zero(manifest->component_id) != 0U)) {
        noxtls_secure_zero(manifest, sizeof(*manifest));
        return NOXTLS_RETURN_BAD_DATA;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Firmware policy check.
 * @param manifest Manifest input.
 * @param public_key Public key buffer.
 * @param public_key_len Public key len in bytes.
 * @param signature_len Signature length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_firmware_policy_check(const noxtls_firmware_manifest_t *manifest,
                                             const uint8_t *public_key,
                                             uint32_t public_key_len,
                                             uint32_t signature_len)
{
    (void)public_key_len;
    if((manifest == NULL) || (public_key == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((manifest->image_length == 0U) || (signature_len == 0U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(firmware_id_is_zero(manifest->product_id) != 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(firmware_id_is_zero(manifest->component_id) != 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    switch(manifest->algorithm) {
        case NOXTLS_FW_ALG_ML_DSA_87:
#if NOXTLS_FEATURE_ML_DSA
            if((manifest->parameter != NOXTLS_MLDSA_87) || (manifest->parameter2 != 0U)) {
                return NOXTLS_RETURN_NOT_SUPPORTED;
            }
            if(public_key_len != noxtls_mldsa_public_key_len(NOXTLS_MLDSA_87)) {
                return NOXTLS_RETURN_NOT_SUPPORTED;
            }
            if(signature_len != noxtls_mldsa_signature_len(NOXTLS_MLDSA_87)) {
                return NOXTLS_RETURN_NOT_SUPPORTED;
            }
            return NOXTLS_RETURN_SUCCESS;
#else
            return NOXTLS_RETURN_NOT_SUPPORTED;
#endif

        case NOXTLS_FW_ALG_LMS:
#if NOXTLS_FEATURE_LMS_HSS
        {
            noxtls_hss_params_t params;
            uint32_t pk_len;
            uint32_t sig_len;
            if((firmware_lms_type_is_sp800_208(manifest->parameter) == 0U) ||
               (firmware_lmots_type_is_sp800_208(manifest->parameter2) == 0U)) {
                return NOXTLS_RETURN_NOT_SUPPORTED;
            }
            noxtls_secure_zero(&params, sizeof(params));
            params.format = NOXTLS_LMS_FORMAT_LMS;
            params.levels = 1U;
            params.lms_type[0] = manifest->parameter;
            params.ots_type[0] = manifest->parameter2;
            if(noxtls_hss_params_check(&params, 0U) != NOXTLS_RETURN_SUCCESS) {
                return NOXTLS_RETURN_NOT_SUPPORTED;
            }
            pk_len = noxtls_hss_public_key_len(&params);
            sig_len = noxtls_hss_signature_len(&params);
            if((public_key_len != pk_len) || (signature_len != sig_len) ||
               (firmware_get_u32(public_key) != manifest->parameter) ||
               (firmware_get_u32(&public_key[4]) != manifest->parameter2)) {
                return NOXTLS_RETURN_NOT_SUPPORTED;
            }
            return NOXTLS_RETURN_SUCCESS;
        }
#else
            return NOXTLS_RETURN_NOT_SUPPORTED;
#endif

        case NOXTLS_FW_ALG_XMSS:
#if NOXTLS_FEATURE_XMSS
        {
            noxtls_xmss_param_info_t info;
            if(manifest->parameter2 != 0U) {
                return NOXTLS_RETURN_NOT_SUPPORTED;
            }
            if(noxtls_xmss_get_param_info(manifest->parameter, &info) != NOXTLS_RETURN_SUCCESS) {
                return NOXTLS_RETURN_NOT_SUPPORTED;
            }
            if((info.is_mt != 0U) || (info.sp800_208 == 0U) ||
               (public_key_len != info.public_key_len) ||
               (signature_len != info.signature_len) ||
               (firmware_get_u32(public_key) != info.oid)) {
                return NOXTLS_RETURN_NOT_SUPPORTED;
            }
            return NOXTLS_RETURN_SUCCESS;
        }
#else
            return NOXTLS_RETURN_NOT_SUPPORTED;
#endif

        case NOXTLS_FW_ALG_HSS:
        case NOXTLS_FW_ALG_XMSS_MT:
        case NOXTLS_FW_ALG_SLH_DSA:
        default:
            return NOXTLS_RETURN_NOT_SUPPORTED;
    }
}

/**
 * @internal
 * @brief Firmware verify signature.
 * @param manifest Manifest input.
 * @param wire Wire input.
 * @param public_key Public key buffer.
 * @param public_key_len Public key len in bytes.
 * @param signature Signature buffer.
 * @param signature_len Signature length in bytes.
 * @param mldsa_workspace ML-DSA workspace parameter.
 * @param mldsa_workspace_len ML-DSA workspace len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t firmware_verify_signature(const noxtls_firmware_manifest_t *manifest,
                                                 const uint8_t *wire,
                                                 const uint8_t *public_key,
                                                 uint32_t public_key_len,
                                                 const uint8_t *signature,
                                                 uint32_t signature_len,
                                                 void *mldsa_workspace,
                                                 uint32_t mldsa_workspace_len)
{
    (void)wire;
    (void)public_key;
    (void)public_key_len;
    (void)signature;
    (void)signature_len;
    (void)mldsa_workspace;
    (void)mldsa_workspace_len;
#if NOXTLS_FEATURE_LMS_HSS || NOXTLS_FEATURE_XMSS
    noxtls_return_t rc;
#endif

    switch(manifest->algorithm) {
        case NOXTLS_FW_ALG_ML_DSA_87:
#if NOXTLS_FEATURE_ML_DSA
        {
            uint32_t needed = noxtls_mldsa_workspace_len(NOXTLS_MLDSA_87);
            if((mldsa_workspace == NULL) || (mldsa_workspace_len < needed) ||
               ((((uintptr_t)mldsa_workspace) & (uintptr_t)3U) != (uintptr_t)0U)) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            return noxtls_mldsa_verify_ex(NOXTLS_MLDSA_87, public_key, wire,
                                           NOXTLS_FW_MANIFEST_LEN, NULL, 0U,
                                           signature, signature_len, mldsa_workspace,
                                           mldsa_workspace_len);
        }
#else
            return NOXTLS_RETURN_NOT_SUPPORTED;
#endif

        case NOXTLS_FW_ALG_LMS:
#if NOXTLS_FEATURE_LMS_HSS
        {
            noxtls_hss_verify_ctx_t verify_ctx;
            rc = noxtls_hss_verify_init(&verify_ctx, NOXTLS_LMS_FORMAT_LMS,
                                        public_key, public_key_len,
                                        signature, signature_len);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                rc = noxtls_hss_verify_update(&verify_ctx, wire, NOXTLS_FW_MANIFEST_LEN);
                if(rc == NOXTLS_RETURN_SUCCESS) {
                    rc = noxtls_hss_verify_final(&verify_ctx);
                }
            }
            noxtls_secure_zero(&verify_ctx, sizeof(verify_ctx));
            return rc;
        }
#else
            return NOXTLS_RETURN_NOT_SUPPORTED;
#endif

        case NOXTLS_FW_ALG_XMSS:
#if NOXTLS_FEATURE_XMSS
        {
            noxtls_xmss_verify_ctx_t verify_ctx;
            rc = noxtls_xmss_verify_init(&verify_ctx, manifest->parameter,
                                         public_key, public_key_len,
                                         signature, signature_len);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                rc = noxtls_xmss_verify_update(&verify_ctx, wire, NOXTLS_FW_MANIFEST_LEN);
                if(rc == NOXTLS_RETURN_SUCCESS) {
                    rc = noxtls_xmss_verify_final(&verify_ctx, signature, signature_len);
                }
            }
            noxtls_secure_zero(&verify_ctx, sizeof(verify_ctx));
            return rc;
        }
#else
            return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
        default:
            return NOXTLS_RETURN_NOT_SUPPORTED;
    }
}

/**
 * @brief Firmware verify init.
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
                                            uint32_t mldsa_workspace_len)
{
    uint8_t wire[NOXTLS_FW_MANIFEST_LEN];
    noxtls_return_t rc;

    if((ctx == NULL) || (manifest == NULL) || (expected_product_id == NULL) ||
       (expected_component_id == NULL) || (public_key == NULL) || (signature == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_secure_zero(ctx, sizeof(*ctx));
    int id_mismatch = (noxtls_ct_memcmp(manifest->product_id, expected_product_id, NOXTLS_FW_ID_LEN) != 0) ? 1 : 0;
    if(id_mismatch == 0) {
        id_mismatch = (noxtls_ct_memcmp(manifest->component_id, expected_component_id, NOXTLS_FW_ID_LEN) != 0) ? 1 : 0;
    }
    if(id_mismatch != 0) {
        ctx->state = NOXTLS_FW_STATE_FAILED;
        return NOXTLS_RETURN_FAILED;
    }

    rc = noxtls_firmware_manifest_encode(manifest, wire, sizeof(wire));
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_firmware_policy_check(manifest, public_key, public_key_len, signature_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = firmware_verify_signature(manifest, wire, public_key, public_key_len,
                                        signature, signature_len, mldsa_workspace,
                                        mldsa_workspace_len);
    }
    noxtls_secure_zero(wire, sizeof(wire));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        ctx->state = NOXTLS_FW_STATE_FAILED;
        return rc;
    }

    ctx->manifest = *manifest;
    rc = noxtls_sha512_init(&ctx->image_hash, NOXTLS_HASH_SHA_384);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(ctx, sizeof(*ctx));
        ctx->state = NOXTLS_FW_STATE_FAILED;
        return rc;
    }
    ctx->state = NOXTLS_FW_STATE_RECEIVING;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Firmware verify update.
 * @param ctx Operation context.
 * @param data Data input.
 * @param data_len Data len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_firmware_verify_update(noxtls_firmware_verify_ctx_t *ctx,
                                              const uint8_t *data,
                                              uint32_t data_len)
{
    noxtls_return_t rc;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->state != NOXTLS_FW_STATE_RECEIVING) {
        return NOXTLS_RETURN_FAILED;
    }
    if((data_len != 0U) && (data == NULL)) {
        ctx->state = NOXTLS_FW_STATE_FAILED;
        return NOXTLS_RETURN_NULL;
    }
    if(((uint64_t)data_len > (uint64_t)ctx->manifest.image_length) ||
       (ctx->bytes_received > (uint64_t)ctx->manifest.image_length) ||
       ((uint64_t)data_len > ((uint64_t)ctx->manifest.image_length - ctx->bytes_received))) {
        ctx->state = NOXTLS_FW_STATE_FAILED;
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(data_len == 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }
    rc = noxtls_sha512_update(&ctx->image_hash, data, data_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        ctx->state = NOXTLS_FW_STATE_FAILED;
        return rc;
    }
    ctx->bytes_received += (uint64_t)data_len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Firmware verify finish.
 * @param ctx Operation context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_firmware_verify_finish(noxtls_firmware_verify_ctx_t *ctx)
{
    uint8_t digest[NOXTLS_FW_IMAGE_DIGEST_LEN];
    noxtls_return_t rc;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->state != NOXTLS_FW_STATE_RECEIVING) {
        return NOXTLS_RETURN_FAILED;
    }
    if(ctx->bytes_received != (uint64_t)ctx->manifest.image_length) {
        ctx->state = NOXTLS_FW_STATE_FAILED;
        return NOXTLS_RETURN_BAD_DATA;
    }
    noxtls_secure_zero(digest, sizeof(digest));
    rc = noxtls_sha512_finish(&ctx->image_hash, digest);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        if(noxtls_ct_memcmp(digest, ctx->manifest.image_sha384, sizeof(digest)) != 0) {
            rc = NOXTLS_RETURN_FAILED;
        }
    }
    noxtls_secure_zero(digest, sizeof(digest));
    noxtls_secure_zero(&ctx->image_hash, sizeof(ctx->image_hash));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        ctx->state = NOXTLS_FW_STATE_FAILED;
        return rc;
    }
    ctx->state = NOXTLS_FW_STATE_IMAGE_VERIFIED;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Firmware authorize boot.
 * @param ctx Operation context.
 * @param read_floor Read floor parameter.
 * @param compare_advance Compare advance parameter.
 * @param counter_user Counter user parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_firmware_authorize_boot(noxtls_firmware_verify_ctx_t *ctx,
                                               noxtls_firmware_svn_read_fn read_floor,
                                               noxtls_firmware_svn_compare_advance_fn compare_advance,
                                               void *counter_user)
{
    uint64_t floor = 0U;
    noxtls_return_t rc;

    if((ctx == NULL) || (read_floor == NULL) || (compare_advance == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->state != NOXTLS_FW_STATE_IMAGE_VERIFIED) {
        return NOXTLS_RETURN_FAILED;
    }
    rc = read_floor(counter_user, &floor);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        ctx->state = NOXTLS_FW_STATE_FAILED;
        return rc;
    }
    if(ctx->manifest.security_version < floor) {
        ctx->state = NOXTLS_FW_STATE_FAILED;
        return NOXTLS_RETURN_FAILED;
    }
    rc = compare_advance(counter_user, floor, ctx->manifest.security_version);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        ctx->state = NOXTLS_FW_STATE_FAILED;
        return rc;
    }
    ctx->state = NOXTLS_FW_STATE_BOOT_AUTHORIZED;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Firmware verify clear.
 * @param ctx Operation context.
 */
void noxtls_firmware_verify_clear(noxtls_firmware_verify_ctx_t *ctx)
{
    if(ctx != NULL) {
        noxtls_secure_zero(ctx, sizeof(*ctx));
    }
}
