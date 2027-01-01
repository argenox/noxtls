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
* File:    noxtls_kbkdf.c
* Summary: SP 800-108 KBKDF, SP 800-56C KDFs and ANSI X9.63 KDF
*
*****************************************************************************/

/**
 * @file noxtls_kbkdf.c
 * @brief SP 800-108r1, SP 800-56C Rev. 2 and ANSI X9.63 key derivation.
 * @ingroup noxtls_kdf
 */

#include <stddef.h>
#include <stdint.h>

#include "noxtls_kbkdf.h"
#include "common/noxtls_ct.h"

#if NOXTLS_FEATURE_SP800_108 || NOXTLS_FEATURE_SP800_56C
#include "mac/noxtls_hmac.h"
#if NOXTLS_FEATURE_AES_CMAC
#include "encryption/aes/noxtls_aes_cmac.h"
#endif
#endif
#if NOXTLS_FEATURE_SP800_56C || NOXTLS_FEATURE_X963KDF
#include "mdigest/noxtls_sha.h"
#endif

/** @brief Largest PRF or digest output handled (SHA-512). */
#define NOXTLS_KDF_MAX_BLOCK_OUT (64U)

/** @brief One piece of a concatenated PRF or hash input. */
typedef struct
{
    const uint8_t *data;
    uint32_t len;
} noxtls_kdf_part_t;

/* Big-endian 32-bit store. */
static void noxtls_kdf_store_be32(uint8_t out[4], uint32_t v)
{
    out[0] = (uint8_t)((v >> 24U) & 0xFFU);
    out[1] = (uint8_t)((v >> 16U) & 0xFFU);
    out[2] = (uint8_t)((v >> 8U) & 0xFFU);
    out[3] = (uint8_t)(v & 0xFFU);
}

#if NOXTLS_FEATURE_SP800_108 || NOXTLS_FEATURE_SP800_56C

/** @brief Keyed PRF state. */
typedef struct
{
    uint32_t prf;
    uint32_t out_len;
    const uint8_t *key;
    uint32_t key_len;
    union {
        noxtls_hmac_context_t hmac;
#if NOXTLS_FEATURE_AES_CMAC
        noxtls_aes_cmac_context_t cmac;
#endif
    } u;
} noxtls_kdf_prf_ctx_t;

static noxtls_return_t noxtls_kdf_prf_init(noxtls_kdf_prf_ctx_t *ctx, uint32_t prf, noxtls_hash_algos_t hash_algo,
                                           const uint8_t *key, uint32_t key_len)
{
    noxtls_return_t rc = NOXTLS_RETURN_INVALID_ALGORITHM;

    noxtls_secure_zero(ctx, sizeof(*ctx));
    ctx->prf = prf;
    ctx->key = key;
    ctx->key_len = key_len;
    if (prf == NOXTLS_KBKDF_PRF_HMAC) {
        if (hash_algo == NOXTLS_HASH_MD5) {
            rc = NOXTLS_RETURN_INVALID_ALGORITHM;
        } else {
            rc = noxtls_hmac_get_sizes(hash_algo, NULL, &ctx->out_len);
            if (rc == NOXTLS_RETURN_SUCCESS) {
                rc = noxtls_hmac_init(&ctx->u.hmac, hash_algo, key, key_len);
            }
        }
    } else if (prf == NOXTLS_KBKDF_PRF_AES_CMAC) {
#if NOXTLS_FEATURE_AES_CMAC
        ctx->out_len = 16U;
        rc = ((key_len == 16U) || (key_len == 24U) || (key_len == 32U)) ?
             NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_INVALID_KEY_SIZE;
#else
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    } else {
        /* Unknown PRF: rc stays INVALID_ALGORITHM. */
    }
    return rc;
}

/* out = PRF(KI, parts[0] || ... ). out may alias an input part. */
static noxtls_return_t noxtls_kdf_prf_run(noxtls_kdf_prf_ctx_t *ctx, const noxtls_kdf_part_t *parts,
                                          uint32_t count, uint8_t *out)
{
    noxtls_return_t rc;
    uint32_t i;

    if (ctx->prf == NOXTLS_KBKDF_PRF_HMAC) {
        uint32_t mac_len = ctx->out_len;

        rc = noxtls_hmac_reset(&ctx->u.hmac);
        for (i = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (i < count); i += 1U) {
            if (parts[i].len != 0U) {
                rc = noxtls_hmac_update(&ctx->u.hmac, parts[i].data, parts[i].len);
            }
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_hmac_final(&ctx->u.hmac, out, &mac_len);
        }
    } else {
#if NOXTLS_FEATURE_AES_CMAC
        noxtls_aes_type_t type = NOXTLS_AES_128_BIT;

        if (ctx->key_len == 24U) {
            type = NOXTLS_AES_192_BIT;
        } else if (ctx->key_len == 32U) {
            type = NOXTLS_AES_256_BIT;
        } else {
            /* 16 bytes: AES-128. */
        }
        rc = noxtls_aes_cmac_init(&ctx->u.cmac, ctx->key, type);
        for (i = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (i < count); i += 1U) {
            if (parts[i].len != 0U) {
                rc = noxtls_aes_cmac_update(&ctx->u.cmac, parts[i].data, parts[i].len);
            }
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_aes_cmac_final(&ctx->u.cmac, out);
        }
#else
        (void)out;
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    }
    return rc;
}

static int noxtls_kbkdf_params_ok(const noxtls_kbkdf_params_t *params)
{
    uint32_t r = params->counter_bits;
    int ok = ((r == 8U) || (r == 16U) || (r == 24U) || (r == 32U)) ? 1 : 0;

    if (params->mode == NOXTLS_KBKDF_MODE_COUNTER) {
        ok = ((ok != 0) && (params->iv_len == 0U)) ? 1 : 0;
    } else if (params->mode == NOXTLS_KBKDF_MODE_FEEDBACK) {
        ok = (((ok != 0) || (r == 0U)) && ((params->iv != NULL) || (params->iv_len == 0U))) ? 1 : 0;
    } else {
        ok = 0;
    }
    return ok;
}

/*
 * SP 800-108 core: fixed input is the concatenation of up to four parts.
 * A non-zero key_control applies the CMAC key control variant of SP 800-108r1
 * with K(0) = PRF(KI, fixed input): counter mode appends K(0) to the fixed
 * input (section 4.1), feedback mode uses it as the IV (section 4.2).
 */
static noxtls_return_t noxtls_kbkdf_parts(const noxtls_kbkdf_params_t *params,
                                          const uint8_t *key, uint32_t key_len,
                                          const noxtls_kdf_part_t fixed[4],
                                          int key_control,
                                          uint8_t *out, uint32_t out_len)
{
    noxtls_kdf_prf_ctx_t ctx;
    noxtls_kdf_part_t parts[7];
    uint8_t block[NOXTLS_KDF_MAX_BLOCK_OUT];
    uint8_t k0[NOXTLS_KDF_MAX_BLOCK_OUT];
    uint8_t counter[4];
    uint32_t offset = 0U;
    uint32_t i = 1U;
    uint32_t j;
    uint32_t counter_len;
    noxtls_return_t rc;

    if ((params == NULL) || (key == NULL) || (out == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if ((key_len == 0U) || (out_len == 0U) || (out_len > NOXTLS_KBKDF_MAX_OUTPUT) ||
        (noxtls_kbkdf_params_ok(params) == 0)) {
        noxtls_secure_zero(out, (size_t)out_len);
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    counter_len = params->counter_bits / 8U;

    rc = noxtls_kdf_prf_init(&ctx, params->prf, params->hash_algo, key, key_len);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        /* n = ceil(L / h) must fit the r-bit counter. */
        uint32_t blocks = ((out_len - 1U) / ctx.out_len) + 1U;

        if ((counter_len != 0U) && (counter_len < 4U) && (blocks >= (1UL << params->counter_bits))) {
            rc = NOXTLS_RETURN_INVALID_PARAM;
        }
    }
    if ((rc == NOXTLS_RETURN_SUCCESS) && (key_control != 0)) {
        rc = noxtls_kdf_prf_run(&ctx, fixed, 4U, k0);
    }

    while ((rc == NOXTLS_RETURN_SUCCESS) && (offset < out_len)) {
        uint32_t n = 0U;
        uint32_t copy_len;

        if (params->mode == NOXTLS_KBKDF_MODE_FEEDBACK) {
            if (i != 1U) {
                parts[n].data = block;
                parts[n].len = ctx.out_len;
            } else if (key_control != 0) {
                parts[n].data = k0;
                parts[n].len = ctx.out_len;
            } else {
                parts[n].data = params->iv;
                parts[n].len = params->iv_len;
            }
            n += 1U;
        }
        noxtls_kdf_store_be32(counter, i);
        parts[n].data = &counter[4U - counter_len];
        parts[n].len = counter_len;
        n += 1U;
        for (j = 0U; j < 4U; j += 1U) {
            parts[n] = fixed[j];
            n += 1U;
        }
        if ((key_control != 0) && (params->mode == NOXTLS_KBKDF_MODE_COUNTER)) {
            parts[n].data = k0;
            parts[n].len = ctx.out_len;
            n += 1U;
        }
        rc = noxtls_kdf_prf_run(&ctx, parts, n, block);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            copy_len = ((out_len - offset) < ctx.out_len) ? (out_len - offset) : ctx.out_len;
            noxtls_copy_u8(&out[offset], (size_t)copy_len, block, (size_t)copy_len);
            offset += copy_len;
            i += 1U;
        }
    }

    noxtls_secure_zero(&ctx, sizeof(ctx));
    noxtls_secure_zero(block, sizeof(block));
    noxtls_secure_zero(k0, sizeof(k0));
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(out, (size_t)out_len);
    }
    return rc;
}

#endif /* NOXTLS_FEATURE_SP800_108 || NOXTLS_FEATURE_SP800_56C */

#if NOXTLS_FEATURE_SP800_108

/*
 * Parameter rules of the K(0) variant: AES-CMAC only, and in feedback mode the
 * IV is K(0), so the caller gives none and the counter is required.
 */
static noxtls_return_t noxtls_kbkdf_k0_check(const noxtls_kbkdf_params_t *params,
                                             uint8_t *out, uint32_t out_len)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if ((params == NULL) || (out == NULL)) {
        rc = NOXTLS_RETURN_NULL;
    } else if (params->prf != NOXTLS_KBKDF_PRF_AES_CMAC) {
        rc = NOXTLS_RETURN_INVALID_ALGORITHM;
    } else if ((params->mode == NOXTLS_KBKDF_MODE_FEEDBACK) &&
               ((params->iv_len != 0U) || (params->counter_bits == 0U))) {
        rc = NOXTLS_RETURN_INVALID_PARAM;
    } else {
        /* The remaining checks are those of every SP 800-108 call. */
    }
    if ((rc != NOXTLS_RETURN_SUCCESS) && (out != NULL) && (out_len <= NOXTLS_KBKDF_MAX_OUTPUT)) {
        noxtls_secure_zero(out, (size_t)out_len);
    }
    return rc;
}

static noxtls_return_t noxtls_kbkdf_fixed_common(const noxtls_kbkdf_params_t *params,
                                                 const uint8_t *key, uint32_t key_len,
                                                 const uint8_t *fixed, uint32_t fixed_len,
                                                 int key_control,
                                                 uint8_t *out, uint32_t out_len)
{
    noxtls_kdf_part_t parts[4] = { { NULL, 0U }, { NULL, 0U }, { NULL, 0U }, { NULL, 0U } };

    if ((fixed == NULL) && (fixed_len != 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    parts[0].data = fixed;
    parts[0].len = fixed_len;
    return noxtls_kbkdf_parts(params, key, key_len, parts, key_control, out, out_len);
}

noxtls_return_t noxtls_kbkdf_fixed(const noxtls_kbkdf_params_t *params,
                                   const uint8_t *key, uint32_t key_len,
                                   const uint8_t *fixed, uint32_t fixed_len,
                                   uint8_t *out, uint32_t out_len)
{
    return noxtls_kbkdf_fixed_common(params, key, key_len, fixed, fixed_len, 0, out, out_len);
}

noxtls_return_t noxtls_kbkdf_fixed_cmac_k0(const noxtls_kbkdf_params_t *params,
                                           const uint8_t *key, uint32_t key_len,
                                           const uint8_t *fixed, uint32_t fixed_len,
                                           uint8_t *out, uint32_t out_len)
{
    noxtls_return_t rc = noxtls_kbkdf_k0_check(params, out, out_len);

    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_kbkdf_fixed_common(params, key, key_len, fixed, fixed_len, 1, out, out_len);
    }
    return rc;
}

static noxtls_return_t noxtls_kbkdf_labeled(const noxtls_kbkdf_params_t *params,
                                            const uint8_t *key, uint32_t key_len,
                                            const uint8_t *label, uint32_t label_len,
                                            const uint8_t *context, uint32_t context_len,
                                            int key_control,
                                            uint8_t *out, uint32_t out_len)
{
    static const uint8_t separator = 0U;
    uint8_t l_bits[4];
    noxtls_kdf_part_t parts[4];

    if (((label == NULL) && (label_len != 0U)) || ((context == NULL) && (context_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_kdf_store_be32(l_bits, out_len * 8U);
    parts[0].data = label;
    parts[0].len = label_len;
    parts[1].data = &separator;
    parts[1].len = 1U;
    parts[2].data = context;
    parts[2].len = context_len;
    parts[3].data = l_bits;
    parts[3].len = 4U;
    return noxtls_kbkdf_parts(params, key, key_len, parts, key_control, out, out_len);
}

noxtls_return_t noxtls_kbkdf(const noxtls_kbkdf_params_t *params,
                             const uint8_t *key, uint32_t key_len,
                             const uint8_t *label, uint32_t label_len,
                             const uint8_t *context, uint32_t context_len,
                             uint8_t *out, uint32_t out_len)
{
    return noxtls_kbkdf_labeled(params, key, key_len, label, label_len, context, context_len, 0, out, out_len);
}

noxtls_return_t noxtls_kbkdf_cmac_k0(const noxtls_kbkdf_params_t *params,
                                     const uint8_t *key, uint32_t key_len,
                                     const uint8_t *label, uint32_t label_len,
                                     const uint8_t *context, uint32_t context_len,
                                     uint8_t *out, uint32_t out_len)
{
    noxtls_return_t rc = noxtls_kbkdf_k0_check(params, out, out_len);

    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_kbkdf_labeled(params, key, key_len, label, label_len, context, context_len, 1, out, out_len);
    }
    return rc;
}

noxtls_return_t noxtls_kbkdf_self_test(void)
{
    /* HMAC-SHA-256 counter mode, KI = 00..1f, Label "label", Context "context". */
    static const uint8_t label[5] = { 0x6cU, 0x61U, 0x62U, 0x65U, 0x6cU };
    static const uint8_t context[7] = { 0x63U, 0x6fU, 0x6eU, 0x74U, 0x65U, 0x78U, 0x74U };
    static const uint8_t expected[40] = {
        0xc5U, 0x11U, 0x5aU, 0x8eU, 0x2cU, 0x9cU, 0xf6U, 0x55U, 0xfaU, 0xbbU, 0xfeU, 0xcbU, 0xe7U, 0x25U,
        0xe4U, 0x40U, 0xa9U, 0x83U, 0x88U, 0x38U, 0xf5U, 0xb4U, 0x61U, 0x30U, 0xc6U, 0x54U, 0xf3U, 0x68U,
        0xf7U, 0x80U, 0xedU, 0xd6U, 0x50U, 0xd5U, 0x32U, 0xc0U, 0xfdU, 0xebU, 0x6aU, 0x35U
    };
    noxtls_kbkdf_params_t params = { NOXTLS_KBKDF_MODE_COUNTER, NOXTLS_KBKDF_PRF_HMAC,
                                     NOXTLS_HASH_SHA_256, 32U, NULL, 0U };
    uint8_t key[32];
    uint8_t out[40];
    uint32_t i;
    noxtls_return_t rc;

    for (i = 0U; i < 32U; i += 1U) {
        key[i] = (uint8_t)i;
    }
    rc = noxtls_kbkdf(&params, key, 32U, label, 5U, context, 7U, out, 40U);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        if (noxtls_ct_memcmp(out, expected, sizeof(out)) != 0) {
            rc = NOXTLS_RETURN_FAILED;
        }
    }
    return rc;
}

#endif /* NOXTLS_FEATURE_SP800_108 */

#if NOXTLS_FEATURE_SP800_56C || NOXTLS_FEATURE_X963KDF

/* Digest size for the hash-based KDFs; 0 for digests they do not accept. */
static uint32_t noxtls_kdf_digest_size(noxtls_hash_algos_t hash_algo)
{
    uint32_t size;

    switch (hash_algo) {
        case NOXTLS_HASH_SHA1: size = 20U; break;
        case NOXTLS_HASH_SHA_224:
        case NOXTLS_HASH_SHA_512_224:
        case NOXTLS_HASH_SHA3_224: size = 28U; break;
        case NOXTLS_HASH_SHA_256:
        case NOXTLS_HASH_SHA_512_256:
        case NOXTLS_HASH_SHA3_256: size = 32U; break;
        case NOXTLS_HASH_SHA_384:
        case NOXTLS_HASH_SHA3_384: size = 48U; break;
        case NOXTLS_HASH_SHA_512:
        case NOXTLS_HASH_SHA3_512: size = 64U; break;
        default: size = 0U; break;
    }
    return size;
}

/*
 * Concatenation KDF: T(i) = H(first || second || third), i from 1, where one of
 * the parts is the 32-bit counter (index counter_at).
 */
static noxtls_return_t noxtls_kdf_concat(noxtls_hash_algos_t hash_algo, noxtls_kdf_part_t parts[3],
                                         uint32_t counter_at, uint8_t *out, uint32_t out_len)
{
    noxtls_sha_ctx_t ctx;
    uint8_t block[NOXTLS_KDF_MAX_BLOCK_OUT];
    uint8_t counter[4];
    uint32_t h_len = noxtls_kdf_digest_size(hash_algo);
    uint32_t offset = 0U;
    uint32_t i = 1U;
    uint32_t j;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if (h_len == 0U) {
        rc = NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    parts[counter_at].data = counter;
    parts[counter_at].len = 4U;
    while ((rc == NOXTLS_RETURN_SUCCESS) && (offset < out_len)) {
        uint32_t copy_len;

        noxtls_kdf_store_be32(counter, i);
        rc = noxtls_sha_init(&ctx, hash_algo);
        for (j = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (j < 3U); j += 1U) {
            if (parts[j].len != 0U) {
                rc = noxtls_sha_update(&ctx, parts[j].data, parts[j].len);
            }
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_sha_finish(&ctx, block);
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            copy_len = ((out_len - offset) < h_len) ? (out_len - offset) : h_len;
            noxtls_copy_u8(&out[offset], (size_t)copy_len, block, (size_t)copy_len);
            offset += copy_len;
            i += 1U;
        }
    }
    noxtls_secure_zero(&ctx, sizeof(ctx));
    noxtls_secure_zero(block, sizeof(block));
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(out, (size_t)out_len);
    }
    return rc;
}

#endif /* NOXTLS_FEATURE_SP800_56C || NOXTLS_FEATURE_X963KDF */

#if NOXTLS_FEATURE_SP800_56C

noxtls_return_t noxtls_sp800_56c_one_step_hash(noxtls_hash_algos_t hash_algo,
                                               const uint8_t *z, uint32_t z_len,
                                               const uint8_t *info, uint32_t info_len,
                                               uint8_t *out, uint32_t out_len)
{
    noxtls_kdf_part_t parts[3];

    if ((z == NULL) || (out == NULL) || ((info == NULL) && (info_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    if ((z_len == 0U) || (out_len == 0U) || (out_len > NOXTLS_KBKDF_MAX_OUTPUT)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    parts[1].data = z;
    parts[1].len = z_len;
    parts[2].data = info;
    parts[2].len = info_len;
    return noxtls_kdf_concat(hash_algo, parts, 0U, out, out_len);
}

noxtls_return_t noxtls_sp800_56c_one_step_hmac(noxtls_hash_algos_t hash_algo,
                                               const uint8_t *salt, uint32_t salt_len,
                                               const uint8_t *z, uint32_t z_len,
                                               const uint8_t *info, uint32_t info_len,
                                               uint8_t *out, uint32_t out_len)
{
    static const uint8_t zero_salt[1] = { 0U };
    noxtls_kbkdf_params_t params = { NOXTLS_KBKDF_MODE_COUNTER, NOXTLS_KBKDF_PRF_HMAC, 0U, 32U, NULL, 0U };
    noxtls_kdf_prf_ctx_t ctx;
    noxtls_kdf_part_t parts[3];
    uint8_t block[NOXTLS_KDF_MAX_BLOCK_OUT];
    uint8_t counter[4];
    uint32_t offset = 0U;
    uint32_t i = 1U;
    noxtls_return_t rc;

    if ((z == NULL) || (out == NULL) || ((info == NULL) && (info_len != 0U)) ||
        ((salt == NULL) && (salt_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    if ((z_len == 0U) || (out_len == 0U) || (out_len > NOXTLS_KBKDF_MAX_OUTPUT)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    /* HMAC zero-pads short keys, so a one-byte zero key equals the default all-zero salt. */
    rc = noxtls_kdf_prf_init(&ctx, params.prf, hash_algo,
                             (salt_len != 0U) ? salt : zero_salt, (salt_len != 0U) ? salt_len : 1U);
    parts[0].data = counter;
    parts[0].len = 4U;
    parts[1].data = z;
    parts[1].len = z_len;
    parts[2].data = info;
    parts[2].len = info_len;
    while ((rc == NOXTLS_RETURN_SUCCESS) && (offset < out_len)) {
        noxtls_kdf_store_be32(counter, i);
        rc = noxtls_kdf_prf_run(&ctx, parts, 3U, block);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            uint32_t copy_len = ((out_len - offset) < ctx.out_len) ? (out_len - offset) : ctx.out_len;

            noxtls_copy_u8(&out[offset], (size_t)copy_len, block, (size_t)copy_len);
            offset += copy_len;
            i += 1U;
        }
    }
    noxtls_secure_zero(&ctx, sizeof(ctx));
    noxtls_secure_zero(block, sizeof(block));
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(out, (size_t)out_len);
    }
    return rc;
}

noxtls_return_t noxtls_sp800_56c_two_step(const noxtls_kbkdf_params_t *params,
                                          const uint8_t *salt, uint32_t salt_len,
                                          const uint8_t *z, uint32_t z_len,
                                          const uint8_t *info, uint32_t info_len,
                                          uint8_t *out, uint32_t out_len)
{
    static const uint8_t zero_salt[16] = { 0U };
    noxtls_kdf_prf_ctx_t ctx;
    noxtls_kdf_part_t part;
    noxtls_kdf_part_t fixed[4] = { { NULL, 0U }, { NULL, 0U }, { NULL, 0U }, { NULL, 0U } };
    uint8_t prk[NOXTLS_KDF_MAX_BLOCK_OUT];
    uint32_t prk_len = 0U;
    noxtls_return_t rc;

    if ((params == NULL) || (z == NULL) || (out == NULL) || ((info == NULL) && (info_len != 0U)) ||
        ((salt == NULL) && (salt_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    if (z_len == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    rc = noxtls_kdf_prf_init(&ctx, params->prf, params->hash_algo,
                             (salt_len != 0U) ? salt : zero_salt, (salt_len != 0U) ? salt_len : 16U);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        part.data = z;
        part.len = z_len;
        prk_len = ctx.out_len;
        rc = noxtls_kdf_prf_run(&ctx, &part, 1U, prk);
    }
    noxtls_secure_zero(&ctx, sizeof(ctx));
    if (rc == NOXTLS_RETURN_SUCCESS) {
        fixed[0].data = info;
        fixed[0].len = info_len;
        rc = noxtls_kbkdf_parts(params, prk, prk_len, fixed, 0, out, out_len);
    } else {
        noxtls_secure_zero(out, (size_t)out_len);
    }
    noxtls_secure_zero(prk, sizeof(prk));
    return rc;
}

noxtls_return_t noxtls_sp800_56c_self_test(void)
{
    /* One-step SHA-256, Z = 30..4f, FixedInfo "fixed info". */
    static const uint8_t info[10] = { 0x66U, 0x69U, 0x78U, 0x65U, 0x64U, 0x20U, 0x69U, 0x6eU, 0x66U, 0x6fU };
    static const uint8_t expected[48] = {
        0x80U, 0x95U, 0x3fU, 0xdeU, 0x9eU, 0xf0U, 0x25U, 0xe8U, 0x3eU, 0xa7U, 0x85U, 0x96U,
        0xf3U, 0x83U, 0xafU, 0xb2U, 0x20U, 0x2bU, 0xb7U, 0xcfU, 0xa1U, 0xf8U, 0x0cU, 0xe5U,
        0x07U, 0xd3U, 0x5bU, 0x7dU, 0x37U, 0x2eU, 0x90U, 0x99U, 0xd6U, 0x79U, 0xbeU, 0x05U,
        0x15U, 0x42U, 0x9aU, 0xa6U, 0x62U, 0x8dU, 0x23U, 0x2eU, 0xa0U, 0x37U, 0x72U, 0x4bU
    };
    uint8_t z[32];
    uint8_t out[48];
    uint32_t i;
    noxtls_return_t rc;

    for (i = 0U; i < 32U; i += 1U) {
        z[i] = (uint8_t)(0x30U + i);
    }
    rc = noxtls_sp800_56c_one_step_hash(NOXTLS_HASH_SHA_256, z, 32U, info, 10U, out, 48U);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        if (noxtls_ct_memcmp(out, expected, sizeof(out)) != 0) {
            rc = NOXTLS_RETURN_FAILED;
        }
    }
    return rc;
}

#endif /* NOXTLS_FEATURE_SP800_56C */

#if NOXTLS_FEATURE_X963KDF

noxtls_return_t noxtls_x963_kdf(noxtls_hash_algos_t hash_algo,
                                const uint8_t *z, uint32_t z_len,
                                const uint8_t *shared_info, uint32_t shared_info_len,
                                uint8_t *out, uint32_t out_len)
{
    noxtls_kdf_part_t parts[3];

    if ((z == NULL) || (out == NULL) || ((shared_info == NULL) && (shared_info_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    if ((z_len == 0U) || (out_len == 0U) || (out_len > NOXTLS_KBKDF_MAX_OUTPUT)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    parts[0].data = z;
    parts[0].len = z_len;
    parts[2].data = shared_info;
    parts[2].len = shared_info_len;
    return noxtls_kdf_concat(hash_algo, parts, 1U, out, out_len);
}

noxtls_return_t noxtls_x963_kdf_self_test(void)
{
    /* SHA-256, Z = 30..4f, SharedInfo "fixed info". */
    static const uint8_t info[10] = { 0x66U, 0x69U, 0x78U, 0x65U, 0x64U, 0x20U, 0x69U, 0x6eU, 0x66U, 0x6fU };
    static const uint8_t expected[48] = {
        0x66U, 0xc5U, 0xafU, 0x59U, 0xeeU, 0x77U, 0xc8U, 0x36U, 0x79U, 0xc8U, 0x43U, 0x00U,
        0xafU, 0x48U, 0x9aU, 0x3aU, 0xeeU, 0xb1U, 0x8aU, 0x8aU, 0x82U, 0x46U, 0x88U, 0xfeU,
        0xfeU, 0x4cU, 0x7fU, 0xe6U, 0xbaU, 0xbaU, 0x3cU, 0x80U, 0xd0U, 0xacU, 0x20U, 0xa4U,
        0xf5U, 0xeeU, 0x44U, 0x31U, 0x45U, 0x68U, 0x94U, 0x9bU, 0x37U, 0x4eU, 0x6dU, 0x12U
    };
    uint8_t z[32];
    uint8_t out[48];
    uint32_t i;
    noxtls_return_t rc;

    for (i = 0U; i < 32U; i += 1U) {
        z[i] = (uint8_t)(0x30U + i);
    }
    rc = noxtls_x963_kdf(NOXTLS_HASH_SHA_256, z, 32U, info, 10U, out, 48U);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        if (noxtls_ct_memcmp(out, expected, sizeof(out)) != 0) {
            rc = NOXTLS_RETURN_FAILED;
        }
    }
    return rc;
}

#endif /* NOXTLS_FEATURE_X963KDF */
