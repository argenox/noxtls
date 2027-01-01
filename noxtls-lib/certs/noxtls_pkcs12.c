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
* File:    noxtls_pkcs12.c
* Summary: PKCS#12 (RFC 7292) import and export
*
*****************************************************************************/

#include "noxtls_config.h"

#if NOXTLS_FEATURE_PKCS12

#include <stddef.h>
#include <stdint.h>

#include "noxtls_common.h"
#include "common/noxtls_memory.h"
#include "common/noxtls_ct.h"
#include "noxtls_pkcs12.h"
#include "noxtls_cert_kdf.h"
#include "noxtls_der_read.h"
#include "asn1.h"
#include "mac/noxtls_hmac.h"
#include "kdf/noxtls_pbkdf.h"
#include "encryption/aes/noxtls_aes.h"
#include "pkc/noxtls_pkc_rng.h"
#include "mdigest/sha256/noxtls_sha256.h"
#include "mdigest/sha512/noxtls_sha512.h"
#if NOXTLS_FEATURE_SHA1
#include "mdigest/sha1/noxtls_sha1.h"
#endif
#if NOXTLS_FEATURE_DES
#include "encryption/des/noxtls_des.h"
#endif

/** The legacy PKCS #12 3DES scheme is available for import. */
#define P12_HAVE_3DES (NOXTLS_FEATURE_DES && NOXTLS_FEATURE_SHA1)

#define P12_OID(oid) (oid), (uint32_t)sizeof(oid)
#define P12_HDR_MAX    5U
#define P12_BLOCK_MAX  128U
#define P12_BMP_MAX    ((2U * NOXTLS_PKCS12_MAX_PASSWORD) + 2U)
#define P12_SALT_MAX   64U
/* I = S || P, each repeated to a whole number of blocks (1 block S + up to 3 blocks P). */
#define P12_I_MAX      (4U * P12_BLOCK_MAX)
#define P12_ID_KEY     1U
#define P12_ID_IV      2U
#define P12_ID_MAC     3U
#define P12_LOCAL_ID_MAX 32U

static const uint8_t oid_data[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x07U, 0x01U };
static const uint8_t oid_encrypted_data[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x07U, 0x06U };
static const uint8_t oid_key_bag[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x0CU, 0x0AU, 0x01U, 0x01U };
static const uint8_t oid_shrouded_bag[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x0CU, 0x0AU, 0x01U, 0x02U };
static const uint8_t oid_cert_bag[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x0CU, 0x0AU, 0x01U, 0x03U };
static const uint8_t oid_x509_cert[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x09U, 0x16U, 0x01U };
static const uint8_t oid_local_key_id[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x09U, 0x15U };
static const uint8_t oid_pbes2[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x05U, 0x0DU };
static const uint8_t oid_pbkdf2[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x05U, 0x0CU };
static const uint8_t oid_hmac_prefix[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x02U };
static const uint8_t oid_hmac_sha256[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x02U, 0x09U };
static const uint8_t oid_aes_prefix[] = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x01U };
static const uint8_t oid_aes256_cbc[] = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x01U, 0x2AU };
static const uint8_t oid_sha1[] = { 0x2BU, 0x0EU, 0x03U, 0x02U, 0x1AU };
static const uint8_t oid_sha2_prefix[] = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x02U };
static const uint8_t oid_sha256[] = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x02U, 0x01U };
#if P12_HAVE_3DES
static const uint8_t oid_pbe_sha_3des[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x0CU, 0x01U, 0x03U };
#endif

/** Password of one operation in both encodings, and the work budget. */
typedef struct
{
    const uint8_t *utf8;
    uint32_t utf8_len;
    uint8_t bmp[P12_BMP_MAX];       /* UTF-16BE with a two-octet terminator (RFC 7292 B.1) */
    uint32_t bmp_len;
    uint32_t budget;
} p12_password_t;

/* ---- Password and KDF ---------------------------------------------------- */

/**
 * @brief Handle p12 password Initialize.
 * @internal
 *
 * @param[in,out] pw Pw.
 * @param[in] utf8 Utf8.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t p12_password_init(p12_password_t *pw, const uint8_t *utf8, uint32_t len)
{
    uint32_t i = 0U;
    uint32_t n = 0U;

    (void)noxtls_secure_zero(pw, sizeof(*pw));
    if(len > (3U * NOXTLS_PKCS12_MAX_PASSWORD)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    pw->utf8 = utf8;
    pw->utf8_len = len;
    pw->budget = NOXTLS_PKCS12_MAX_ITERATIONS;
    while(i < len) {
        uint32_t c = (uint32_t)utf8[i];
        uint32_t extra = 0U;
        uint32_t k = 0U;
        if((c >= 0x01U) && (c < 0x80U)) {
            extra = 0U;
        } else if((c & 0xE0U) == 0xC0U) {
            c &= 0x1FU;
            extra = 1U;
        } else if((c & 0xF0U) == 0xE0U) {
            c &= 0x0FU;
            extra = 2U;
        } else {
            /* MISRA 15.7: any other value is refused */
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        if(extra >= (len - i)) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        for(k = 1U; k <= extra; k += 1U) {
            uint32_t next = (uint32_t)utf8[i + k];
            if((next & 0xC0U) != 0x80U) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            c = (c << 6U) | (next & 0x3FU);
        }
        if((n + 4U) > P12_BMP_MAX) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        pw->bmp[n] = (uint8_t)(c >> 8U);
        pw->bmp[n + 1U] = (uint8_t)c;
        n += 2U;
        i += extra + 1U;
    }
    pw->bmp[n] = 0U;
    pw->bmp[n + 1U] = 0U;
    pw->bmp_len = n + 2U;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Digest and block length of a hash, or 0 when unavailable.
 * @internal
 *
 * @param[in] hash Hash algorithm identifier.
 * @param[in,out] block Block.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t p12_hash_len(noxtls_hash_algos_t hash, uint32_t *block)
{
    uint32_t len = 0U;

    *block = 64U;
    if(hash == NOXTLS_HASH_SHA_256) {
        len = 32U;
#if NOXTLS_FEATURE_SHA1
    } else if(hash == NOXTLS_HASH_SHA1) {
        len = 20U;
#endif
#if NOXTLS_FEATURE_SHA384
    } else if(hash == NOXTLS_HASH_SHA_384) {
        len = 48U;
        *block = 128U;
#endif
#if NOXTLS_FEATURE_SHA512
    } else if(hash == NOXTLS_HASH_SHA_512) {
        len = 64U;
        *block = 128U;
#endif
    } else {
        /* MISRA 15.7: unavailable */
    }
    return len;
}

/**
 * @brief Handle p12 hash.
 * @internal
 *
 * @param[in] hash Hash algorithm identifier.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @param[out] out Output buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t p12_hash(noxtls_hash_algos_t hash, const uint8_t *data, uint32_t len, uint8_t *out)
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if(hash == NOXTLS_HASH_SHA_256) {
        noxtls_sha_ctx_t ctx;
        rc = noxtls_sha256_init(&ctx, hash);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_sha256_update(&ctx, data, len);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_sha256_finish(&ctx, out);
        }
        (void)noxtls_secure_zero(&ctx, sizeof(ctx));
#if NOXTLS_FEATURE_SHA1
    } else if(hash == NOXTLS_HASH_SHA1) {
        noxtls_sha_ctx_t ctx;
        rc = noxtls_sha1_init(&ctx, hash);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_sha1_update(&ctx, data, len);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_sha1_finish(&ctx, out);
        }
        (void)noxtls_secure_zero(&ctx, sizeof(ctx));
#endif
#if NOXTLS_FEATURE_SHA384 || NOXTLS_FEATURE_SHA512
    } else if((hash == NOXTLS_HASH_SHA_384) || (hash == NOXTLS_HASH_SHA_512)) {
        noxtls_sha512_ctx_t ctx;
        rc = noxtls_sha512_init(&ctx, hash);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_sha512_update(&ctx, data, len);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_sha512_finish(&ctx, out);
        }
        (void)noxtls_secure_zero(&ctx, sizeof(ctx));
#endif
    } else {
        /* MISRA 15.7: unavailable */
    }
    return rc;
}

/**
 * @brief RFC 7292 appendix B.2 key derivation.
 * @internal
 *
 * @param[in] hash Hash algorithm identifier.
 * @param[in] id Id.
 * @param[in] pw Pw.
 * @param[in] salt Salt.
 * @param[in] salt_len Salt length.
 * @param[in] iterations Iterations.
 * @param[out] out Output buffer.
 * @param[in] out_len Length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t p12_kdf(noxtls_hash_algos_t hash, uint8_t id, const p12_password_t *pw,
                               const uint8_t *salt, uint32_t salt_len, uint32_t iterations,
                               uint8_t *out, uint32_t out_len)
{
    uint8_t work[P12_BLOCK_MAX + P12_I_MAX];    /* D || I */
    uint8_t a[64];
    uint8_t b[P12_BLOCK_MAX];
    uint32_t v = 0U;
    uint32_t u = p12_hash_len(hash, &v);
    uint32_t s_len = 0U;
    uint32_t p_len = 0U;
    uint32_t i = 0U;
    uint32_t done = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if(u == 0U) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if((salt_len == 0U) || (salt_len > P12_SALT_MAX)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    s_len = v * ((salt_len + v - 1U) / v);
    p_len = v * ((pw->bmp_len + v - 1U) / v);
    if((s_len + p_len) > P12_I_MAX) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    for(i = 0U; i < v; i += 1U) {
        work[i] = id;
    }
    for(i = 0U; i < s_len; i += 1U) {
        work[v + i] = salt[i % salt_len];
    }
    for(i = 0U; i < p_len; i += 1U) {
        work[v + s_len + i] = pw->bmp[i % pw->bmp_len];
    }
    while((done < out_len) && (rc == NOXTLS_RETURN_SUCCESS)) {
        uint32_t take = ((out_len - done) < u) ? (out_len - done) : u;
        uint32_t block = 0U;
        rc = p12_hash(hash, work, v + s_len + p_len, a);
        for(i = 1U; (i < iterations) && (rc == NOXTLS_RETURN_SUCCESS); i += 1U) {
            rc = p12_hash(hash, a, u, a);
        }
        if(rc != NOXTLS_RETURN_SUCCESS) {
            break;
        }
        noxtls_copy_u8(&out[done], (size_t)(out_len - done), a, (size_t)take);
        done += take;
        for(i = 0U; i < v; i += 1U) {
            b[i] = a[i % u];
        }
        /* I_j = (I_j + B + 1) mod 2^(8v) for every v-octet block of I. */
        for(block = 0U; block < (s_len + p_len); block += v) {
            uint32_t carry = 1U;
            for(i = v; i > 0U; i -= 1U) {
                carry += (uint32_t)work[v + block + i - 1U] + (uint32_t)b[i - 1U];
                work[v + block + i - 1U] = (uint8_t)carry;
                carry >>= 8U;
            }
        }
    }
    (void)noxtls_secure_zero(work, sizeof(work));
    (void)noxtls_secure_zero(a, sizeof(a));
    (void)noxtls_secure_zero(b, sizeof(b));
    return rc;
}

/* ---- Parsing ------------------------------------------------------------- */

/**
 * @brief A DER INTEGER in 0..2^31-1.
 * @internal
 *
 * @param[in,out] p P.
 * @param[in] end Pointer one past the end of the input buffer.
 * @param[in,out] value Value.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int p12_small_uint(const uint8_t **p, const uint8_t *end, uint32_t *value)
{
    const uint8_t *v = NULL;
    uint32_t len = 0U;
    uint32_t i = 0U;
    uint32_t out = 0U;

    if((noxtls_der_expect(p, end, 0x02U, &v, &len) == 0) || (len == 0U) || (len > 4U) ||
       ((v[0] & 0x80U) != 0U)) {
        return 0;
    }
    for(i = 0U; i < len; i += 1U) {
        out = (out << 8U) | (uint32_t)v[i];
    }
    *value = out;
    return 1;
}

/**
 * @brief Hash of a digest AlgorithmIdentifier's contents.
 * @internal
 *
 * @param[in] alg Algorithm.
 * @param[in] alg_len Algorithm length.
 * @param[in,out] hash Hash algorithm identifier.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int p12_digest_alg(const uint8_t *alg, uint32_t alg_len, noxtls_hash_algos_t *hash)
{
    const uint8_t *p = alg;
    const uint8_t *oid = NULL;
    uint32_t oid_len = 0U;

    if(noxtls_der_expect(&p, &alg[alg_len], 0x06U, &oid, &oid_len) == 0) {
        return 0;
    }
    if(noxtls_der_equal(oid, oid_len, P12_OID(oid_sha1)) != 0) {
        *hash = NOXTLS_HASH_SHA1;
        return 1;
    }
    int reject = (oid_len != ((uint32_t)sizeof(oid_sha2_prefix) + 1U)) ? 1 : 0;
    if(reject == 0) {
        reject = (noxtls_der_equal(oid, (uint32_t)sizeof(oid_sha2_prefix), P12_OID(oid_sha2_prefix)) == 0) ? 1 : 0;
    }
    if(reject != 0) {
        return 0;
    }
    if(oid[sizeof(oid_sha2_prefix)] == 0x01U) {
        *hash = NOXTLS_HASH_SHA_256;
    } else if(oid[sizeof(oid_sha2_prefix)] == 0x02U) {
        *hash = NOXTLS_HASH_SHA_384;
    } else if(oid[sizeof(oid_sha2_prefix)] == 0x03U) {
        *hash = NOXTLS_HASH_SHA_512;
    } else {
        /* MISRA 15.7: any other value is refused */
        return 0;
    }
    return 1;
}

/**
 * @brief Strip and check CBC padding of @p block-octet blocks; 0 when invalid.
 * @internal
 *
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @param[in] block Block.
 * @param[in,out] plain_len Plain length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int p12_unpad(const uint8_t *data, uint32_t len, uint32_t block, uint32_t *plain_len)
{
    uint32_t pad = (uint32_t)data[len - 1U];
    uint32_t bad = ((pad == 0U) || (pad > block)) ? 1U : 0U;
    uint32_t i = 0U;

    for(i = 0U; i < block; i += 1U) {
        uint32_t in_pad = (i < pad) ? 1U : 0U;
        bad |= in_pad & (((uint32_t)data[(len - 1U) - i] != pad) ? 1U : 0U);
    }
    *plain_len = (bad == 0U) ? (len - pad) : 0U;
    return (bad == 0U) ? 1 : 0;
}

/**
 * @brief PBES2-params (RFC 8018 A.4) with PBKDF2 and AES-CBC.
 * @internal
 *
 * @param[in] params Params.
 * @param[in] params_len Params length.
 * @param[in,out] pw Pw.
 * @param[in] enc Encode.
 * @param[in] enc_len Encode length.
 * @param[in,out] plain Plain.
 * @param[in,out] plain_len Plain length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t p12_pbes2_decrypt(const uint8_t *params, uint32_t params_len, p12_password_t *pw,
                                         const uint8_t *enc, uint32_t enc_len, uint8_t *plain,
                                         uint32_t *plain_len)
{
    const uint8_t *p = params;
    const uint8_t *end = &params[params_len];
    const uint8_t *kdf = NULL;
    const uint8_t *scheme = NULL;
    const uint8_t *seq = NULL;
    const uint8_t *oid = NULL;
    const uint8_t *salt = NULL;
    const uint8_t *iv = NULL;
    uint8_t key[32];
    uint32_t kdf_len = 0U;
    uint32_t scheme_len = 0U;
    uint32_t seq_len = 0U;
    uint32_t oid_len = 0U;
    uint32_t salt_len = 0U;
    uint32_t iv_len = 0U;
    uint32_t iterations = 0U;
    uint32_t key_len_param = 0U;
    uint32_t key_len = 0U;
    noxtls_hash_algos_t prf = NOXTLS_HASH_SHA1;
    noxtls_aes_type_t type = NOXTLS_AES_256_BIT;
    noxtls_return_t rc;

    int reject = (noxtls_der_expect(&p, end, 0x30U, &kdf, &kdf_len) == 0) ? 1 : 0;
    if(reject == 0) {
        reject = ((noxtls_der_expect(&p, end, 0x30U, &scheme, &scheme_len) == 0) ||
                  (p != end)) ? 1 : 0;
    }
    if(reject != 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    p = kdf;
    end = &kdf[kdf_len];
    int reject2 = (noxtls_der_expect(&p, end, 0x06U, &oid, &oid_len) == 0) ? 1 : 0;
    if(reject2 == 0) {
        reject2 = (noxtls_der_equal(oid, oid_len, P12_OID(oid_pbkdf2)) == 0) ? 1 : 0;
    }
    if(reject2 != 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if((noxtls_der_expect(&p, end, 0x30U, &seq, &seq_len) == 0) || (p != end)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    p = seq;
    end = &seq[seq_len];
    if((noxtls_der_expect(&p, end, 0x04U, &salt, &salt_len) == 0) || (salt_len == 0U)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(p12_small_uint(&p, end, &iterations) == 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if((p < end) && (*p == 0x02U)) {
        if(p12_small_uint(&p, end, &key_len_param) == 0) {
            return NOXTLS_RETURN_BAD_DATA;
        }
    }
    if(p < end) {
        const uint8_t *prf_alg = NULL;
        uint32_t prf_alg_len = 0U;
        const uint8_t *q = NULL;
        uint8_t arc = 0U;
        if((noxtls_der_expect(&p, end, 0x30U, &prf_alg, &prf_alg_len) == 0) || (p != end)) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        q = prf_alg;
        int reject3 = ((noxtls_der_expect(&q, &prf_alg[prf_alg_len], 0x06U, &oid, &oid_len) == 0) ||
                       (oid_len != ((uint32_t)sizeof(oid_hmac_prefix) + 1U))) ? 1 : 0;
        if(reject3 == 0) {
            reject3 = (noxtls_der_equal(oid, (uint32_t)sizeof(oid_hmac_prefix), P12_OID(oid_hmac_prefix)) == 0) ? 1 : 0;
        }
        if(reject3 != 0) {
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
        if((q != &prf_alg[prf_alg_len]) &&
           ((((uintptr_t)(&prf_alg[prf_alg_len]) - (uintptr_t)q) != (uintptr_t)2U) || (q[0] != 0x05U) ||
            (q[1] != 0U))) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        arc = oid[sizeof(oid_hmac_prefix)];
        if(arc == 0x07U) {
            prf = NOXTLS_HASH_SHA1;
        } else if(arc == 0x08U) {
            prf = NOXTLS_HASH_SHA_224;
        } else if(arc == 0x09U) {
            prf = NOXTLS_HASH_SHA_256;
        } else if(arc == 0x0AU) {
            prf = NOXTLS_HASH_SHA_384;
        } else if(arc == 0x0BU) {
            prf = NOXTLS_HASH_SHA_512;
        } else {
            /* MISRA 15.7: any other value is refused */
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
    }
    p = scheme;
    end = &scheme[scheme_len];
    int reject4 = ((noxtls_der_expect(&p, end, 0x06U, &oid, &oid_len) == 0) ||
                   (oid_len != ((uint32_t)sizeof(oid_aes_prefix) + 1U))) ? 1 : 0;
    if(reject4 == 0) {
        reject4 = (noxtls_der_equal(oid, (uint32_t)sizeof(oid_aes_prefix), P12_OID(oid_aes_prefix)) == 0) ? 1 : 0;
    }
    if(reject4 != 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(oid[sizeof(oid_aes_prefix)] == 0x02U) {
        key_len = 16U;
        type = NOXTLS_AES_128_BIT;
    } else if(oid[sizeof(oid_aes_prefix)] == 0x16U) {
        key_len = 24U;
        type = NOXTLS_AES_192_BIT;
    } else if(oid[sizeof(oid_aes_prefix)] == 0x2AU) {
        key_len = 32U;
    } else {
        /* MISRA 15.7: any other value is refused */
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if((noxtls_der_expect(&p, end, 0x04U, &iv, &iv_len) == 0) || (p != end) || (iv_len != 16U) ||
       ((key_len_param != 0U) && (key_len_param != key_len)) || ((enc_len % 16U) != 0U)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(noxtls_cert_kdf_charge(&pw->budget, iterations, key_len, noxtls_cert_kdf_hash_len(prf)) == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    rc = noxtls_pbkdf2_hmac(prf, pw->utf8, pw->utf8_len, salt, salt_len, iterations, key, key_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_aes_decrypt_cbc(key, enc, enc_len, iv, plain, type);
    }
    (void)noxtls_secure_zero(key, sizeof(key));
    if(rc == NOXTLS_RETURN_SUCCESS) {
        if(p12_unpad(plain, enc_len, 16U, plain_len) == 0) {
            rc = NOXTLS_RETURN_AUTH_FAILED;
        }
    }
    return rc;
}

#if P12_HAVE_3DES
/**
 * @brief pbeWithSHAAnd3-KeyTripleDES-CBC (RFC 7292 appendix C), import only.
 * @internal
 *
 * @param[in] params Params.
 * @param[in] params_len Params length.
 * @param[in,out] pw Pw.
 * @param[in] enc Encode.
 * @param[in] enc_len Encode length.
 * @param[in,out] plain Plain.
 * @param[in,out] plain_len Plain length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t p12_3des_decrypt(const uint8_t *params, uint32_t params_len, p12_password_t *pw,
                                        const uint8_t *enc, uint32_t enc_len, uint8_t *plain,
                                        uint32_t *plain_len)
{
    const uint8_t *p = params;
    const uint8_t *end = &params[params_len];
    const uint8_t *salt = NULL;
    uint8_t key[24];
    uint8_t iv[8];
    uint32_t salt_len = 0U;
    uint32_t iterations = 0U;
    noxtls_return_t rc;

    if(noxtls_der_expect(&p, end, 0x04U, &salt, &salt_len) == 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(p12_small_uint(&p, end, &iterations) == 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if((p != end) || ((enc_len % 8U) != 0U)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    /* Both derivations (key and IV) are paid for before the first one. */
    if(noxtls_cert_kdf_charge(&pw->budget, iterations, (uint32_t)sizeof(key), 20U) == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(noxtls_cert_kdf_charge(&pw->budget, iterations, (uint32_t)sizeof(iv), 20U) == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    rc = p12_kdf(NOXTLS_HASH_SHA1, P12_ID_KEY, pw, salt, salt_len, iterations, key, (uint32_t)sizeof(key));
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = p12_kdf(NOXTLS_HASH_SHA1, P12_ID_IV, pw, salt, salt_len, iterations, iv, (uint32_t)sizeof(iv));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = des3_decrypt_cbc(key, (uint32_t)sizeof(key), enc, enc_len, iv, plain);
    }
    (void)noxtls_secure_zero(key, sizeof(key));
    (void)noxtls_secure_zero(iv, sizeof(iv));
    if(rc == NOXTLS_RETURN_SUCCESS) {
        if(p12_unpad(plain, enc_len, 8U, plain_len) == 0) {
            rc = NOXTLS_RETURN_AUTH_FAILED;
        }
    }
    return rc;
}
#endif

/**
 * @brief Decrypt under the password-based AlgorithmIdentifier contents @p alg into @p plain.
 * @internal
 *
 * @param[in] alg Algorithm.
 * @param[in] alg_len Algorithm length.
 * @param[in,out] pw Pw.
 * @param[in] enc Encode.
 * @param[in] enc_len Encode length.
 * @param[in,out] plain Plain.
 * @param[in,out] plain_len Plain length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t p12_decrypt(const uint8_t *alg, uint32_t alg_len, p12_password_t *pw,
                                   const uint8_t *enc, uint32_t enc_len, uint8_t *plain, uint32_t *plain_len)
{
    const uint8_t *p = alg;
    const uint8_t *end = &alg[alg_len];
    const uint8_t *oid = NULL;
    const uint8_t *params = NULL;
    uint32_t oid_len = 0U;
    uint32_t params_len = 0U;

    *plain_len = 0U;
    int reject = (noxtls_der_expect(&p, end, 0x06U, &oid, &oid_len) == 0) ? 1 : 0;
    if(reject == 0) {
        reject = ((noxtls_der_expect(&p, end, 0x30U, &params, &params_len) == 0) ||
                  (p != end) ||
                  (enc_len == 0U)) ? 1 : 0;
    }
    if(reject != 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(noxtls_der_equal(oid, oid_len, P12_OID(oid_pbes2)) != 0) {
        return p12_pbes2_decrypt(params, params_len, pw, enc, enc_len, plain, plain_len);
    }
#if P12_HAVE_3DES
    if(noxtls_der_equal(oid, oid_len, P12_OID(oid_pbe_sha_3des)) != 0) {
        return p12_3des_decrypt(params, params_len, pw, enc, enc_len, plain, plain_len);
    }
#endif
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

/** Output being filled by the import. */
typedef struct
{
    uint8_t *out;
    uint32_t cap;
    uint32_t len;
    noxtls_pkcs12_contents_t *contents;
    uint8_t key_id[P12_LOCAL_ID_MAX];
    uint32_t key_id_len;
    uint8_t cert_id[NOXTLS_PKCS12_MAX_CERTS][P12_LOCAL_ID_MAX];
    uint32_t cert_id_len[NOXTLS_PKCS12_MAX_CERTS];
} p12_out_t;

/**
 * @brief Handle p12 store.
 * @internal
 *
 * @param[in,out] o O.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return Pointer to the result on success, or NULL on failure.
 */
static const uint8_t *p12_store(p12_out_t *o, const uint8_t *data, uint32_t len)
{
    uint8_t *at = NULL;

    if(len <= (o->cap - o->len)) {
        at = &o->out[o->len];
        noxtls_copy_u8(at, (size_t)(o->cap - o->len), data, (size_t)len);
        o->len += len;
    }
    return at;
}

/**
 * @brief localKeyId among a bag's attributes (contents of the SET); 0 length when absent.
 * @internal
 *
 * @param[in] p P.
 * @param[in] end Pointer one past the end of the input buffer.
 * @param[in,out] id Id.
 * @param[in,out] id_len Id length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int p12_local_key_id(const uint8_t *p, const uint8_t *end, uint8_t *id, uint32_t *id_len)
{
    *id_len = 0U;
    while(p < end) {
        const uint8_t *attr = NULL;
        const uint8_t *q = NULL;
        const uint8_t *oid = NULL;
        const uint8_t *set = NULL;
        const uint8_t *val = NULL;
        uint32_t attr_len = 0U;
        uint32_t oid_len = 0U;
        uint32_t set_len = 0U;
        uint32_t val_len = 0U;

        if(noxtls_der_expect(&p, end, 0x30U, &attr, &attr_len) == 0) {
            return 0;
        }
        q = attr;
        int reject = (noxtls_der_expect(&q, &attr[attr_len], 0x06U, &oid, &oid_len) == 0) ? 1 : 0;
        if(reject == 0) {
            reject = (noxtls_der_expect(&q, &attr[attr_len], 0x31U, &set, &set_len) == 0) ? 1 : 0;
        }
        if(reject != 0) {
            return 0;
        }
        if(noxtls_der_equal(oid, oid_len, P12_OID(oid_local_key_id)) != 0) {
            q = set;
            if((noxtls_der_expect(&q, &set[set_len], 0x04U, &val, &val_len) != 0) &&
               (val_len <= P12_LOCAL_ID_MAX)) {
                noxtls_copy_u8(id, P12_LOCAL_ID_MAX, val, (size_t)val_len);
                *id_len = val_len;
            }
        }
    }
    return 1;
}

/**
 * @brief Handle p12 take key.
 * @internal
 *
 * @param[in,out] o O.
 * @param[in] der Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @param[in] id Id.
 * @param[in] id_len Id length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t p12_take_key(p12_out_t *o, const uint8_t *der, uint32_t len,
                                    const uint8_t *id, uint32_t id_len)
{
    if(o->contents->key != NULL) {
        return NOXTLS_RETURN_NOT_SUPPORTED;     /* one private key per file */
    }
    o->contents->key = p12_store(o, der, len);
    if(o->contents->key == NULL) {
        return NOXTLS_RETURN_BUFFER_TOO_SMALL;
    }
    o->contents->key_len = len;
    noxtls_copy_u8(o->key_id, sizeof(o->key_id), id, (size_t)id_len);
    o->key_id_len = id_len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief One SafeBag: bagValue is the contents of the [0] wrapper.
 * @internal
 *
 * @param[in,out] o O.
 * @param[in,out] pw Pw.
 * @param[in] oid OID.
 * @param[in] oid_len OID length.
 * @param[in] value Value.
 * @param[in] value_len Value length.
 * @param[in] id Id.
 * @param[in] id_len Id length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t p12_bag(p12_out_t *o, p12_password_t *pw, const uint8_t *oid, uint32_t oid_len,
                               const uint8_t *value, uint32_t value_len,
                               const uint8_t *id, uint32_t id_len)
{
    const uint8_t *p = value;
    const uint8_t *end = &value[value_len];
    const uint8_t *seq = NULL;
    uint32_t seq_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if((noxtls_der_expect(&p, end, 0x30U, &seq, &seq_len) == 0) || (p != end)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(noxtls_der_equal(oid, oid_len, P12_OID(oid_key_bag)) != 0) {
        rc = p12_take_key(o, value, value_len, id, id_len);
    } else if(noxtls_der_equal(oid, oid_len, P12_OID(oid_shrouded_bag)) != 0) {
        /* EncryptedPrivateKeyInfo ::= SEQUENCE { AlgorithmIdentifier, OCTET STRING } */
        const uint8_t *alg = NULL;
        const uint8_t *enc = NULL;
        uint8_t *plain = NULL;
        uint32_t alg_len = 0U;
        uint32_t enc_len = 0U;
        uint32_t plain_len = 0U;
        p = seq;
        int reject = (noxtls_der_expect(&p, &seq[seq_len], 0x30U, &alg, &alg_len) == 0) ? 1 : 0;
        if(reject == 0) {
            reject = ((noxtls_der_expect(&p, &seq[seq_len], 0x04U, &enc, &enc_len) == 0) ||
                      (p != &seq[seq_len]) ||
                      (enc_len == 0U)) ? 1 : 0;
        }
        if(reject != 0) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        plain = (uint8_t *)NOXTLS_MALLOC(enc_len);
        if(plain == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        rc = p12_decrypt(alg, alg_len, pw, enc, enc_len, plain, &plain_len);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = p12_take_key(o, plain, plain_len, id, id_len);
        }
        (void)noxtls_secure_zero(plain, enc_len);
        (void)noxtls_free(plain);
    } else if(noxtls_der_equal(oid, oid_len, P12_OID(oid_cert_bag)) != 0) {
        const uint8_t *type = NULL;
        const uint8_t *wrap = NULL;
        const uint8_t *cert = NULL;
        uint32_t type_len = 0U;
        uint32_t wrap_len = 0U;
        uint32_t cert_len = 0U;
        uint32_t n = o->contents->cert_count;
        p = seq;
        int reject2 = (noxtls_der_expect(&p, &seq[seq_len], 0x06U, &type, &type_len) == 0) ? 1 : 0;
        if(reject2 == 0) {
            reject2 = ((noxtls_der_expect(&p, &seq[seq_len], 0xA0U, &wrap, &wrap_len) == 0) ||
                       (p != &seq[seq_len])) ? 1 : 0;
        }
        if(reject2 != 0) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        if(noxtls_der_equal(type, type_len, P12_OID(oid_x509_cert)) == 0) {
            return NOXTLS_RETURN_SUCCESS;       /* other certificate formats are skipped */
        }
        p = wrap;
        if((noxtls_der_expect(&p, &wrap[wrap_len], 0x04U, &cert, &cert_len) == 0) || (p != &wrap[wrap_len])) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        if(n >= NOXTLS_PKCS12_MAX_CERTS) {
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
        o->contents->cert[n] = p12_store(o, cert, cert_len);
        if(o->contents->cert[n] == NULL) {
            return NOXTLS_RETURN_BUFFER_TOO_SMALL;
        }
        o->contents->cert_len[n] = cert_len;
        noxtls_copy_u8(o->cert_id[n], P12_LOCAL_ID_MAX, id, (size_t)id_len);
        o->cert_id_len[n] = id_len;
        o->contents->cert_count = n + 1U;
    } else {
        /* CRL, secret and nested bags are ignored */
    }
    return rc;
}

/**
 * @brief SafeContents ::= SEQUENCE OF SafeBag
 * @internal
 *
 * @param[in,out] o O.
 * @param[in,out] pw Pw.
 * @param[in] der Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t p12_safe_contents(p12_out_t *o, p12_password_t *pw, const uint8_t *der, uint32_t len)
{
    const uint8_t *p = der;
    const uint8_t *end = &der[len];
    const uint8_t *seq = NULL;
    uint32_t seq_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if((noxtls_der_expect(&p, end, 0x30U, &seq, &seq_len) == 0) || (p != end)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    p = seq;
    end = &seq[seq_len];
    while((p < end) && (rc == NOXTLS_RETURN_SUCCESS)) {
        const uint8_t *bag = NULL;
        const uint8_t *q = NULL;
        const uint8_t *oid = NULL;
        const uint8_t *value = NULL;
        const uint8_t *attrs = NULL;
        uint8_t id[P12_LOCAL_ID_MAX] = { 0U };
        uint32_t bag_len = 0U;
        uint32_t oid_len = 0U;
        uint32_t value_len = 0U;
        uint32_t attrs_len = 0U;
        uint32_t id_len = 0U;

        if(noxtls_der_expect(&p, end, 0x30U, &bag, &bag_len) == 0) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        q = bag;
        int reject = (noxtls_der_expect(&q, &bag[bag_len], 0x06U, &oid, &oid_len) == 0) ? 1 : 0;
        if(reject == 0) {
            reject = (noxtls_der_expect(&q, &bag[bag_len], 0xA0U, &value, &value_len) == 0) ? 1 : 0;
        }
        if(reject != 0) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        if(q < &bag[bag_len]) {
            if((noxtls_der_expect(&q, &bag[bag_len], 0x31U, &attrs, &attrs_len) == 0) || (q != &bag[bag_len])) {
                return NOXTLS_RETURN_BAD_DATA;
            }
            if(p12_local_key_id(attrs, &attrs[attrs_len], id, &id_len) == 0) {
                return NOXTLS_RETURN_BAD_DATA;
            }
        }
        rc = p12_bag(o, pw, oid, oid_len, value, value_len, id, id_len);
    }
    return rc;
}

/**
 * @brief AuthenticatedSafe ::= SEQUENCE OF ContentInfo (data or encryptedData)
 * @internal
 *
 * @param[in,out] o O.
 * @param[in,out] pw Pw.
 * @param[in] der Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t p12_auth_safe(p12_out_t *o, p12_password_t *pw, const uint8_t *der, uint32_t len)
{
    const uint8_t *p = der;
    const uint8_t *end = &der[len];
    const uint8_t *seq = NULL;
    uint32_t seq_len = 0U;
    uint32_t parts = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if((noxtls_der_expect(&p, end, 0x30U, &seq, &seq_len) == 0) || (p != end)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    p = seq;
    end = &seq[seq_len];
    while((p < end) && (rc == NOXTLS_RETURN_SUCCESS)) {
        const uint8_t *ci = NULL;
        const uint8_t *q = NULL;
        const uint8_t *oid = NULL;
        const uint8_t *content = NULL;
        const uint8_t *val = NULL;
        uint32_t ci_len = 0U;
        uint32_t oid_len = 0U;
        uint32_t content_len = 0U;
        uint32_t val_len = 0U;

        parts += 1U;
        int reject = (parts > NOXTLS_PKCS12_MAX_CERTS) ? 1 : 0;
        if(reject == 0) {
            reject = (noxtls_der_expect(&p, end, 0x30U, &ci, &ci_len) == 0) ? 1 : 0;
        }
        if(reject != 0) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        q = ci;
        int reject2 = (noxtls_der_expect(&q, &ci[ci_len], 0x06U, &oid, &oid_len) == 0) ? 1 : 0;
        if(reject2 == 0) {
            reject2 = ((noxtls_der_expect(&q, &ci[ci_len], 0xA0U, &content, &content_len) == 0) ||
                       (q != &ci[ci_len])) ? 1 : 0;
        }
        if(reject2 != 0) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        q = content;
        if(noxtls_der_equal(oid, oid_len, P12_OID(oid_data)) != 0) {
            if((noxtls_der_expect(&q, &content[content_len], 0x04U, &val, &val_len) == 0) ||
               (q != &content[content_len])) {
                return NOXTLS_RETURN_BAD_DATA;
            }
            rc = p12_safe_contents(o, pw, val, val_len);
        } else if(noxtls_der_equal(oid, oid_len, P12_OID(oid_encrypted_data)) != 0) {
            /* EncryptedData { version, { contentType, AlgorithmIdentifier, [0] IMPLICIT OCTET STRING } } */
            const uint8_t *eci = NULL;
            const uint8_t *alg = NULL;
            const uint8_t *enc = NULL;
            uint8_t *plain = NULL;
            uint32_t eci_len = 0U;
            uint32_t alg_len = 0U;
            uint32_t enc_len = 0U;
            uint32_t plain_len = 0U;
            uint32_t version = 0U;
            if((noxtls_der_expect(&q, &content[content_len], 0x30U, &val, &val_len) == 0) ||
               (q != &content[content_len])) {
                return NOXTLS_RETURN_BAD_DATA;
            }
            q = val;
            int reject3 = (p12_small_uint(&q, &val[val_len], &version) == 0) ? 1 : 0;
            if(reject3 == 0) {
                reject3 = (noxtls_der_expect(&q, &val[val_len], 0x30U, &eci, &eci_len) == 0) ? 1 : 0;
            }
            if(reject3 != 0) {
                return NOXTLS_RETURN_BAD_DATA;
            }
            q = eci;
            int reject4 = (noxtls_der_expect(&q, &eci[eci_len], 0x06U, &oid, &oid_len) == 0) ? 1 : 0;
            if(reject4 == 0) {
                reject4 = (noxtls_der_equal(oid, oid_len, P12_OID(oid_data)) == 0) ? 1 : 0;
            }
            if(reject4 == 0) {
                reject4 = (noxtls_der_expect(&q, &eci[eci_len], 0x30U, &alg, &alg_len) == 0) ? 1 : 0;
            }
            if(reject4 == 0) {
                reject4 = ((noxtls_der_expect(&q, &eci[eci_len], 0x80U, &enc, &enc_len) == 0) ||
                           (q != &eci[eci_len]) ||
                           (enc_len == 0U)) ? 1 : 0;
            }
            if(reject4 != 0) {
                return NOXTLS_RETURN_BAD_DATA;
            }
            plain = (uint8_t *)NOXTLS_MALLOC(enc_len);
            if(plain == NULL) {
                return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            }
            rc = p12_decrypt(alg, alg_len, pw, enc, enc_len, plain, &plain_len);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                rc = p12_safe_contents(o, pw, plain, plain_len);
            }
            (void)noxtls_secure_zero(plain, enc_len);
            (void)noxtls_free(plain);
        } else {
            rc = NOXTLS_RETURN_NOT_SUPPORTED;   /* public-key privacy mode */
        }
    }
    return rc;
}

/**
 * @brief Check MacData over the AuthenticatedSafe octets.
 * @internal
 *
 * @param[in] mac_data Mac data.
 * @param[in] mac_data_len Mac data length.
 * @param[in,out] pw Pw.
 * @param[in] content Content.
 * @param[in] content_len Content length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t p12_check_mac(const uint8_t *mac_data, uint32_t mac_data_len, p12_password_t *pw,
                                     const uint8_t *content, uint32_t content_len)
{
    const uint8_t *p = mac_data;
    const uint8_t *end = &mac_data[mac_data_len];
    const uint8_t *info = NULL;
    const uint8_t *alg = NULL;
    const uint8_t *digest = NULL;
    const uint8_t *salt = NULL;
    const uint8_t *q = NULL;
    uint8_t key[64];
    uint8_t mac[64];
    uint32_t info_len = 0U;
    uint32_t alg_len = 0U;
    uint32_t digest_len = 0U;
    uint32_t salt_len = 0U;
    uint32_t iterations = 1U;
    uint32_t block = 0U;
    uint32_t h_len = 0U;
    uint32_t mac_len = (uint32_t)sizeof(mac);
    noxtls_hash_algos_t hash = NOXTLS_HASH_SHA1;
    noxtls_return_t rc;

    int reject = (noxtls_der_expect(&p, end, 0x30U, &info, &info_len) == 0) ? 1 : 0;
    if(reject == 0) {
        reject = (noxtls_der_expect(&p, end, 0x04U, &salt, &salt_len) == 0) ? 1 : 0;
    }
    if(reject != 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(p < end) {
        if(p12_small_uint(&p, end, &iterations) == 0) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        if(p != end) {
            return NOXTLS_RETURN_BAD_DATA;
        }
    }
    q = info;
    int reject2 = (noxtls_der_expect(&q, &info[info_len], 0x30U, &alg, &alg_len) == 0) ? 1 : 0;
    if(reject2 == 0) {
        reject2 = ((noxtls_der_expect(&q, &info[info_len], 0x04U, &digest, &digest_len) == 0) ||
                   (q != &info[info_len])) ? 1 : 0;
    }
    if(reject2 != 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(p12_digest_alg(alg, alg_len, &hash) == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    h_len = p12_hash_len(hash, &block);
    if((h_len == 0U) || (digest_len != h_len)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(noxtls_cert_kdf_charge(&pw->budget, iterations, h_len, h_len) == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    rc = p12_kdf(hash, P12_ID_MAC, pw, salt, salt_len, iterations, key, h_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hmac_compute(hash, key, h_len, content, content_len, mac, &mac_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        int wrong = (mac_len != h_len) ? 1 : 0;
        if(wrong == 0) {
            wrong = (noxtls_ct_memcmp(mac, digest, h_len) != 0) ? 1 : 0;
        }
        if(wrong != 0) {
            rc = NOXTLS_RETURN_AUTH_FAILED;
        }
    }
    (void)noxtls_secure_zero(key, sizeof(key));
    (void)noxtls_secure_zero(mac, sizeof(mac));
    return rc;
}

/**
 * @brief Import a DER PKCS#12 file in password integrity and privacy mode.
 *
 * The MAC is verified before anything is decrypted; a file without MacData is refused. Accepted
 * protection: PBES2 (PBKDF2-HMAC-SHA1/SHA2 with AES-CBC) and, when NOXTLS_FEATURE_DES and
 * NOXTLS_FEATURE_SHA1 are 1, the legacy pbeWithSHAAnd3-KeyTripleDES-CBC. RC2 is not supported.
 * BER indefinite lengths are not accepted. One private key is allowed.
 *
 * @param[in] pfx Pfx.
 * @param[in] pfx_len Pfx length.
 * @param[in] password UTF-8 (Basic Multilingual Plane).
 * @param[in] password_len Password length.
 * @param[out] out Receives the key and certificates; pfx_len octets are always enough. It holds private key material: wipe it after use.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[in,out] contents Contents.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_AUTH_FAILED (wrong password or modified file), NOXTLS_RETURN_BAD_DATA, NOXTLS_RETURN_NOT_SUPPORTED, NOXTLS_RETURN_BUFFER_TOO_SMALL or another error.
 */
noxtls_return_t noxtls_pkcs12_parse(const uint8_t *pfx, uint32_t pfx_len,
                                    const uint8_t *password, uint32_t password_len,
                                    uint8_t *out, uint32_t out_max, noxtls_pkcs12_contents_t *contents)
{
    const uint8_t *p = pfx;
    const uint8_t *end = NULL;
    const uint8_t *val = NULL;
    const uint8_t *ci = NULL;
    const uint8_t *mac = NULL;
    const uint8_t *oid = NULL;
    const uint8_t *wrap = NULL;
    const uint8_t *safe = NULL;
    const uint8_t *q = NULL;
    p12_password_t pw;
    p12_out_t o;
    uint32_t len = 0U;
    uint32_t ci_len = 0U;
    uint32_t mac_len = 0U;
    uint32_t oid_len = 0U;
    uint32_t wrap_len = 0U;
    uint32_t safe_len = 0U;
    uint32_t version = 0U;
    uint32_t i = 0U;
    noxtls_return_t rc;

    if((pfx == NULL) || (out == NULL) || (contents == NULL) || ((password == NULL) && (password_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    (void)noxtls_secure_zero(contents, sizeof(*contents));
    contents->key_cert = -1;
    if((pfx_len == 0U) || (pfx_len > NOXTLS_PKCS12_MAX_SIZE)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    end = &pfx[pfx_len];
    if((noxtls_der_expect(&p, end, 0x30U, &val, &len) == 0) || (p != end)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    p = val;
    end = &val[len];
    int reject = ((p12_small_uint(&p, end, &version) == 0) ||
                  (version != 3U)) ? 1 : 0;
    if(reject == 0) {
        reject = (noxtls_der_expect(&p, end, 0x30U, &ci, &ci_len) == 0) ? 1 : 0;
    }
    if(reject != 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if((noxtls_der_expect(&p, end, 0x30U, &mac, &mac_len) == 0) || (p != end)) {
        return NOXTLS_RETURN_BAD_DATA;          /* integrity is mandatory */
    }
    q = ci;
    int reject2 = (noxtls_der_expect(&q, &ci[ci_len], 0x06U, &oid, &oid_len) == 0) ? 1 : 0;
    if(reject2 == 0) {
        reject2 = (noxtls_der_equal(oid, oid_len, P12_OID(oid_data)) == 0) ? 1 : 0;
    }
    if(reject2 != 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;     /* public-key integrity mode */
    }
    if((noxtls_der_expect(&q, &ci[ci_len], 0xA0U, &wrap, &wrap_len) == 0) || (q != &ci[ci_len])) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    q = wrap;
    if((noxtls_der_expect(&q, &wrap[wrap_len], 0x04U, &safe, &safe_len) == 0) || (q != &wrap[wrap_len])) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    rc = p12_password_init(&pw, password, password_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = p12_check_mac(mac, mac_len, &pw, safe, safe_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_secure_zero(&o, sizeof(o));
        o.out = out;
        o.cap = out_max;
        o.contents = contents;
        rc = p12_auth_safe(&o, &pw, safe, safe_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        for(i = 0U; (i < contents->cert_count) && (contents->key_cert < 0); i += 1U) {
            int matched = (o.key_id_len != 0U) ? 1 : 0;
            if(matched != 0) {
                matched = (noxtls_der_equal(o.key_id, o.key_id_len, o.cert_id[i], o.cert_id_len[i]) != 0) ? 1 : 0;
            }
            if(matched != 0) {
                contents->key_cert = (int32_t)i;
            }
        }
    } else {
        (void)noxtls_secure_zero(out, out_max);
        (void)noxtls_secure_zero(contents, sizeof(*contents));
        contents->key_cert = -1;
    }
    (void)noxtls_secure_zero(&pw, sizeof(pw));
    return rc;
}

/* ---- Writing ------------------------------------------------------------- */

typedef struct
{
    uint8_t *buf;
    uint32_t cap;
    uint32_t len;
    uint8_t err;
} p12w_t;

/**
 * @brief Handle p12w raw.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] data Input data buffer.
 * @param[in] n N.
 */
static void p12w_raw(p12w_t *w, const uint8_t *data, uint32_t n)
{
    if((w->err != 0U) || (n > (w->cap - w->len))) {
        w->err = 1U;
        return;
    }
    if(n != 0U) {
        noxtls_copy_u8(&w->buf[w->len], (size_t)(w->cap - w->len), data, (size_t)n);
        w->len += n;
    }
}

/**
 * @brief Handle p12w open.
 * @internal
 *
 * @param[in,out] w W.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t p12w_open(p12w_t *w)
{
    uint32_t mark = w->len;

    if((w->err != 0U) || ((w->cap - w->len) < P12_HDR_MAX)) {
        w->err = 1U;
    } else {
        w->len += P12_HDR_MAX;
    }
    return mark;
}

/**
 * @brief Handle p12w close.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] mark Mark.
 * @param[in] tag Tag.
 */
static void p12w_close(p12w_t *w, uint32_t mark, uint8_t tag)
{
    uint8_t hdr[P12_HDR_MAX];
    uint32_t content = 0U;
    uint32_t hl = 0U;

    if(w->err != 0U) {
        return;
    }
    content = w->len - mark - P12_HDR_MAX;
    hdr[0] = tag;
    hl = noxtls_asn1_put_length(&hdr[1], P12_HDR_MAX - 1U, content);
    if(hl == 0U) {
        w->err = 1U;
        return;
    }
    hl += 1U;
    if(hl < P12_HDR_MAX) {
        noxtls_move_u8(&w->buf[mark + hl], (size_t)(w->cap - (mark + hl)), &w->buf[mark + P12_HDR_MAX],
                       (size_t)content);
    }
    noxtls_copy_u8(&w->buf[mark], (size_t)(w->cap - mark), hdr, (size_t)hl);
    w->len = mark + hl + content;
}

/**
 * @brief Handle p12w tlv.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] tag Tag.
 * @param[in] value Value.
 * @param[in] n N.
 */
static void p12w_tlv(p12w_t *w, uint8_t tag, const uint8_t *value, uint32_t n)
{
    uint32_t mark = p12w_open(w);

    p12w_raw(w, value, n);
    p12w_close(w, mark, tag);
}

/**
 * @brief Handle p12w uint.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] value Value.
 */
static void p12w_uint(p12w_t *w, uint32_t value)
{
    uint8_t v[5];
    uint32_t start = 0U;

    v[0] = 0U;
    v[1] = (uint8_t)(value >> 24U);
    v[2] = (uint8_t)(value >> 16U);
    v[3] = (uint8_t)(value >> 8U);
    v[4] = (uint8_t)value;
    while((start < 4U) && (v[start] == 0U) && ((v[start + 1U] & 0x80U) == 0U)) {
        start += 1U;
    }
    p12w_tlv(w, 0x02U, &v[start], 5U - start);
}

/**
 * @brief Write { PBES2 AlgorithmIdentifier, ciphertext under @p tag } for @p plain, with a fresh salt and IV. @p plain is padded in place and needs 16 octets of slack.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] pw Pw.
 * @param[in] iterations Iterations.
 * @param[in] tag Tag.
 * @param[in,out] plain Plain.
 * @param[in] plain_len Plain length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t p12w_encrypted(p12w_t *w, const p12_password_t *pw, uint32_t iterations,
                                      uint8_t tag, uint8_t *plain, uint32_t plain_len)
{
    uint8_t salt[16];
    uint8_t iv[16];
    uint8_t key[32];
    uint32_t alg = 0U;
    uint32_t params = 0U;
    uint32_t kdf = 0U;
    uint32_t seq = 0U;
    uint32_t prf = 0U;
    uint32_t body = 0U;
    uint32_t pad = 16U - (plain_len % 16U);
    uint32_t total = plain_len + pad;
    uint32_t i = 0U;
    noxtls_return_t rc;

    int reject = (noxtls_pkc_rng_generate(NOXTLS_PKC_RNG_SLOT_RSA, salt, (uint32_t)sizeof(salt) * 8U) !=
                  NOXTLS_RETURN_SUCCESS) ? 1 : 0;
    if(reject == 0) {
        reject = (noxtls_pkc_rng_generate(NOXTLS_PKC_RNG_SLOT_RSA, iv, (uint32_t)sizeof(iv) * 8U) !=
                  NOXTLS_RETURN_SUCCESS) ? 1 : 0;
    }
    if(reject != 0) {
        return NOXTLS_RETURN_NOT_ENOUGH_ENTROPY;
    }
    alg = p12w_open(w);
    p12w_tlv(w, 0x06U, P12_OID(oid_pbes2));
    params = p12w_open(w);
    kdf = p12w_open(w);
    p12w_tlv(w, 0x06U, P12_OID(oid_pbkdf2));
    seq = p12w_open(w);
    p12w_tlv(w, 0x04U, salt, (uint32_t)sizeof(salt));
    p12w_uint(w, iterations);
    prf = p12w_open(w);
    p12w_tlv(w, 0x06U, P12_OID(oid_hmac_sha256));
    p12w_tlv(w, 0x05U, NULL, 0U);
    p12w_close(w, prf, 0x30U);
    p12w_close(w, seq, 0x30U);
    p12w_close(w, kdf, 0x30U);
    seq = p12w_open(w);
    p12w_tlv(w, 0x06U, P12_OID(oid_aes256_cbc));
    p12w_tlv(w, 0x04U, iv, (uint32_t)sizeof(iv));
    p12w_close(w, seq, 0x30U);
    p12w_close(w, params, 0x30U);
    p12w_close(w, alg, 0x30U);

    for(i = 0U; i < pad; i += 1U) {
        plain[plain_len + i] = (uint8_t)pad;
    }
    body = p12w_open(w);
    if((w->err != 0U) || (total > (w->cap - w->len))) {
        return NOXTLS_RETURN_BUFFER_TOO_SMALL;
    }
    rc = noxtls_pbkdf2_hmac(NOXTLS_HASH_SHA_256, pw->utf8, pw->utf8_len, salt, (uint32_t)sizeof(salt),
                            iterations, key, (uint32_t)sizeof(key));
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_aes_encrypt_cbc(key, plain, total, iv, &w->buf[w->len], NOXTLS_AES_256_BIT);
    }
    (void)noxtls_secure_zero(key, sizeof(key));
    if(rc == NOXTLS_RETURN_SUCCESS) {
        w->len += total;
        p12w_close(w, body, tag);
    }
    return rc;
}

/**
 * @brief bagAttributes with a localKeyId.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] id Id.
 * @param[in] id_len Id length.
 */
static void p12w_key_id(p12w_t *w, const uint8_t *id, uint32_t id_len)
{
    uint32_t set = p12w_open(w);
    uint32_t attr = p12w_open(w);
    uint32_t values = 0U;

    p12w_tlv(w, 0x06U, P12_OID(oid_local_key_id));
    values = p12w_open(w);
    p12w_tlv(w, 0x04U, id, id_len);
    p12w_close(w, values, 0x31U);
    p12w_close(w, attr, 0x30U);
    p12w_close(w, set, 0x31U);
}

/**
 * @brief SafeContents holding one certBag per certificate.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] params Params.
 * @param[in] id Id.
 * @param[in] id_len Id length.
 */
static void p12w_cert_bags(p12w_t *w, const noxtls_pkcs12_create_params_t *params,
                           const uint8_t *id, uint32_t id_len)
{
    uint32_t contents = p12w_open(w);
    uint32_t i = 0U;

    for(i = 0U; i < params->cert_count; i += 1U) {
        uint32_t bag = p12w_open(w);
        uint32_t value = 0U;
        uint32_t cert_bag = 0U;
        uint32_t wrap = 0U;
        p12w_tlv(w, 0x06U, P12_OID(oid_cert_bag));
        value = p12w_open(w);
        cert_bag = p12w_open(w);
        p12w_tlv(w, 0x06U, P12_OID(oid_x509_cert));
        wrap = p12w_open(w);
        p12w_tlv(w, 0x04U, params->certs[i]->raw_data, params->certs[i]->raw_data_len);
        p12w_close(w, wrap, 0xA0U);
        p12w_close(w, cert_bag, 0x30U);
        p12w_close(w, value, 0xA0U);
        if(i == 0U) {
            p12w_key_id(w, id, id_len);
        }
        p12w_close(w, bag, 0x30U);
    }
    p12w_close(w, contents, 0x30U);
}

/**
 * @brief Export a key and its certificate chain: PBES2 with PBKDF2-HMAC-SHA256 and AES-256-CBC for the key and the certificates, HMAC-SHA256 integrity.
 *
 * @p out needs about the key and certificate sizes plus 600 octets.
 *
 * @param[in] params Params.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_pkcs12_create(const noxtls_pkcs12_create_params_t *params,
                                     uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    static const uint8_t version_3[] = { 0x02U, 0x01U, 0x03U };
    static const uint8_t version_0[] = { 0x02U, 0x01U, 0x00U };
    p12_password_t pw;
    x509_private_key_t pk;
    p12w_t w;
    p12w_t tmp;
    uint8_t id[32];
    uint8_t mac_salt[16];
    uint8_t mac_key[32];
    uint8_t mac[32];
    uint8_t *plain = NULL;
    uint32_t plain_cap = 0U;
    uint32_t mac_len = (uint32_t)sizeof(mac);
    uint32_t iterations = 0U;
    uint32_t pfx = 0U;
    uint32_t ci = 0U;
    uint32_t wrap = 0U;
    uint32_t octets = 0U;
    uint32_t safe = 0U;
    uint32_t i = 0U;
    noxtls_return_t rc;

    if((params == NULL) || (out == NULL) || (out_len == NULL) || (params->key == NULL) ||
       (params->certs == NULL) || ((params->password == NULL) && (params->password_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    *out_len = 0U;
    iterations = (params->iterations != 0U) ? params->iterations : NOXTLS_PKCS12_DEFAULT_ITERATIONS;
    if((params->cert_count == 0U) || (params->cert_count > NOXTLS_PKCS12_MAX_CERTS) || (params->key_len == 0U) ||
       (params->key_len > NOXTLS_PKCS12_MAX_SIZE) || (iterations < NOXTLS_PKCS12_MIN_ITERATIONS) ||
       (iterations > (NOXTLS_PKCS12_MAX_ITERATIONS / 4U))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    plain_cap = params->key_len + 512U;
    for(i = 0U; i < params->cert_count; i += 1U) {
        if((params->certs[i] == NULL) || (params->certs[i]->raw_data == NULL) ||
           (params->certs[i]->raw_data_len > NOXTLS_PKCS12_MAX_SIZE)) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        plain_cap += params->certs[i]->raw_data_len + 128U;
    }
    (void)noxtls_x509_private_key_init(&pk);
    rc = noxtls_x509_private_key_parse_der(&pk, params->key, params->key_len);
    if((rc == NOXTLS_RETURN_SUCCESS) && (pk.format != X509_PRIVATE_KEY_FORMAT_PKCS8)) {
        rc = NOXTLS_RETURN_INVALID_PARAM;
    }
    (void)noxtls_x509_private_key_free(&pk);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    rc = p12_password_init(&pw, params->password, params->password_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = p12_hash(NOXTLS_HASH_SHA_256, params->certs[0]->raw_data, params->certs[0]->raw_data_len, id);
    }
    int matched = (rc == NOXTLS_RETURN_SUCCESS) ? 1 : 0;
    if(matched != 0) {
        matched = (noxtls_pkc_rng_generate(NOXTLS_PKC_RNG_SLOT_RSA, mac_salt, (uint32_t)sizeof(mac_salt) * 8U) !=
                   NOXTLS_RETURN_SUCCESS) ? 1 : 0;
    }
    if(matched != 0) {
        rc = NOXTLS_RETURN_NOT_ENOUGH_ENTROPY;
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        plain = (uint8_t *)NOXTLS_MALLOC(plain_cap);
        if(plain == NULL) {
            rc = NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_secure_zero(&pw, sizeof(pw));
        return rc;
    }

    w.buf = out;
    w.cap = out_max;
    w.len = 0U;
    w.err = 0U;
    pfx = p12w_open(&w);
    p12w_raw(&w, version_3, (uint32_t)sizeof(version_3));
    ci = p12w_open(&w);                         /* authSafe */
    p12w_tlv(&w, 0x06U, P12_OID(oid_data));
    wrap = p12w_open(&w);
    octets = p12w_open(&w);
    safe = p12w_open(&w);                       /* AuthenticatedSafe */
    {
        /* Certificates, in an encryptedData ContentInfo. */
        uint32_t c = p12w_open(&w);
        uint32_t a0 = 0U;
        uint32_t ed = 0U;
        uint32_t eci = 0U;
        p12w_tlv(&w, 0x06U, P12_OID(oid_encrypted_data));
        a0 = p12w_open(&w);
        ed = p12w_open(&w);
        p12w_raw(&w, version_0, (uint32_t)sizeof(version_0));
        eci = p12w_open(&w);
        p12w_tlv(&w, 0x06U, P12_OID(oid_data));
        tmp.buf = plain;
        tmp.cap = plain_cap - 16U;
        tmp.len = 0U;
        tmp.err = 0U;
        p12w_cert_bags(&tmp, params, id, (uint32_t)sizeof(id));
        rc = (tmp.err != 0U) ? NOXTLS_RETURN_FAILED :
             p12w_encrypted(&w, &pw, iterations, 0x80U, plain, tmp.len);
        p12w_close(&w, eci, 0x30U);
        p12w_close(&w, ed, 0x30U);
        p12w_close(&w, a0, 0xA0U);
        p12w_close(&w, c, 0x30U);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        /* The key, in a pkcs8ShroudedKeyBag inside a data ContentInfo. */
        uint32_t c = p12w_open(&w);
        uint32_t a0 = 0U;
        uint32_t os = 0U;
        uint32_t contents = 0U;
        uint32_t bag = 0U;
        uint32_t value = 0U;
        uint32_t epki = 0U;
        p12w_tlv(&w, 0x06U, P12_OID(oid_data));
        a0 = p12w_open(&w);
        os = p12w_open(&w);
        contents = p12w_open(&w);
        bag = p12w_open(&w);
        p12w_tlv(&w, 0x06U, P12_OID(oid_shrouded_bag));
        value = p12w_open(&w);
        epki = p12w_open(&w);
        noxtls_copy_u8(plain, (size_t)plain_cap, params->key, (size_t)params->key_len);
        rc = p12w_encrypted(&w, &pw, iterations, 0x04U, plain, params->key_len);
        p12w_close(&w, epki, 0x30U);
        p12w_close(&w, value, 0xA0U);
        p12w_key_id(&w, id, (uint32_t)sizeof(id));
        p12w_close(&w, bag, 0x30U);
        p12w_close(&w, contents, 0x30U);
        p12w_close(&w, os, 0x04U);
        p12w_close(&w, a0, 0xA0U);
        p12w_close(&w, c, 0x30U);
    }
    p12w_close(&w, safe, 0x30U);
    if((rc == NOXTLS_RETURN_SUCCESS) && (w.err != 0U)) {
        rc = NOXTLS_RETURN_BUFFER_TOO_SMALL;
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        /* The MAC covers the contents of the authSafe OCTET STRING. */
        rc = p12_kdf(NOXTLS_HASH_SHA_256, P12_ID_MAC, &pw, mac_salt, (uint32_t)sizeof(mac_salt), iterations,
                     mac_key, (uint32_t)sizeof(mac_key));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        uint32_t start = octets + P12_HDR_MAX;
        rc = noxtls_hmac_compute(NOXTLS_HASH_SHA_256, mac_key, (uint32_t)sizeof(mac_key), &w.buf[start],
                                 w.len - start, mac, &mac_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        uint32_t md = 0U;
        uint32_t info = 0U;
        uint32_t alg = 0U;
        p12w_close(&w, octets, 0x04U);
        p12w_close(&w, wrap, 0xA0U);
        p12w_close(&w, ci, 0x30U);
        md = p12w_open(&w);
        info = p12w_open(&w);
        alg = p12w_open(&w);
        p12w_tlv(&w, 0x06U, P12_OID(oid_sha256));
        p12w_tlv(&w, 0x05U, NULL, 0U);
        p12w_close(&w, alg, 0x30U);
        p12w_tlv(&w, 0x04U, mac, (uint32_t)sizeof(mac));
        p12w_close(&w, info, 0x30U);
        p12w_tlv(&w, 0x04U, mac_salt, (uint32_t)sizeof(mac_salt));
        p12w_uint(&w, iterations);
        p12w_close(&w, md, 0x30U);
        p12w_close(&w, pfx, 0x30U);
        if(w.err != 0U) {
            rc = NOXTLS_RETURN_BUFFER_TOO_SMALL;
        }
    }
    (void)noxtls_secure_zero(plain, plain_cap);
    (void)noxtls_free(plain);
    (void)noxtls_secure_zero(&pw, sizeof(pw));
    (void)noxtls_secure_zero(mac_key, sizeof(mac_key));
    if(rc == NOXTLS_RETURN_SUCCESS) {
        *out_len = w.len;
    }
    return rc;
}

#else
typedef int noxtls_pkcs12_disabled_t; /* translation unit must not be empty */
#endif /* NOXTLS_FEATURE_PKCS12 */
