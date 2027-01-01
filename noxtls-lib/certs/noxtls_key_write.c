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
* File:    noxtls_key_write.c
* Summary: Private and public key serialization (PKCS#1, SEC1, PKCS#8, SPKI, PEM)
*
*****************************************************************************/

/** @addtogroup noxtls_certs */
/** @{ */

#include <stdint.h>
#include <stddef.h>

#include "noxtls_config.h"
#include "noxtls_common.h"

#if NOXTLS_FEATURE_KEY_WRITE

#include "common/noxtls_ct.h"
#include "common/noxtls_memory.h"
#include "certs/noxtls_keys.h"
#include "certs/noxtls_cert_kdf.h"
#include "certs/certificates.h"
#if NOXTLS_FEATURE_PBKDF2 && NOXTLS_FEATURE_AES_CBC
#include "kdf/noxtls_pbkdf.h"
#include "encryption/aes/noxtls_aes.h"
#include "pkc/noxtls_pkc_rng.h"
#endif

#define KW_TAG_INTEGER   0x02U
#define KW_TAG_BITSTRING 0x03U
#define KW_TAG_OCTETS    0x04U
#define KW_TAG_OID       0x06U
#define KW_TAG_SEQUENCE  0x30U

/** Longest DER structure the PEM writers build. */
#define KW_MAX_DER 8192U

/**
 * DER writer that fills a buffer from its end, so every length is known when the header of a
 * constructed type is written and no intermediate buffers hold key material.
 */
typedef struct
{
    uint8_t *buf;
    uint32_t pos;       /* index of the first octet written so far */
    uint32_t size;
    uint8_t overflow;
} kw_t;

/**
 * @brief Handle kw bytes.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 */
static void kw_bytes(kw_t *w, const uint8_t *data, uint32_t len)
{
    if((w->overflow != 0U) || (len > w->pos)) {
        w->overflow = 1U;
    } else {
        w->pos -= len;
        noxtls_copy_u8(&w->buf[w->pos], (size_t)len, data, (size_t)len);
    }
}

/**
 * @brief Handle kw byte.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] value Value.
 */
static void kw_byte(kw_t *w, uint8_t value)
{
    kw_bytes(w, &value, 1U);
}

/**
 * @brief Prepend tag and length for everything written since @p mark (w->pos at that time).
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] tag Tag.
 * @param[in] mark Mark.
 */
static void kw_wrap(kw_t *w, uint8_t tag, uint32_t mark)
{
    uint32_t len = mark - w->pos;

    if(len < 0x80U) {
        kw_byte(w, (uint8_t)len);
    } else {
        uint8_t octets = 0U;
        while(len != 0U) {
            kw_byte(w, (uint8_t)(len & 0xFFU));
            len >>= 8U;
            octets += 1U;
        }
        kw_byte(w, (uint8_t)(0x80U | octets));
    }
    kw_byte(w, tag);
}

/**
 * @brief INTEGER from an unsigned big-endian value (minimal encoding).
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] value Value.
 * @param[in] len Length of the input data in bytes.
 */
static void kw_uint(kw_t *w, const uint8_t *value, uint32_t len)
{
    const uint32_t mark = w->pos;
    uint32_t skip = 0U;

    while((skip < len) && (value[skip] == 0U)) {
        skip += 1U;
    }
    if(skip == len) {
        kw_byte(w, 0U);
    } else {
        kw_bytes(w, &value[skip], len - skip);
        if((value[skip] & 0x80U) != 0U) {
            kw_byte(w, 0U);
        }
    }
    kw_wrap(w, KW_TAG_INTEGER, mark);
}

/**
 * @brief Handle kw tlv.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] tag Tag.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 */
static void kw_tlv(kw_t *w, uint8_t tag, const uint8_t *data, uint32_t len)
{
    const uint32_t mark = w->pos;

    kw_bytes(w, data, len);
    kw_wrap(w, tag, mark);
}

/**
 * @brief BIT STRING with no unused bits around everything written since @p mark.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] mark Mark.
 */
static void kw_wrap_bits(kw_t *w, uint32_t mark)
{
    kw_byte(w, 0U);
    kw_wrap(w, KW_TAG_BITSTRING, mark);
}

/**
 * @brief Curve OID of @p curve; returns its length (0 when unknown).
 * @internal
 *
 * @param[in] curve Curve.
 * @param[in,out] oid OID.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t kw_curve_oid(uint32_t curve, uint8_t oid[9])
{
    static const uint8_t x962_prefix[] = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x03U, 0x01U };
    static const uint8_t secg_prefix[] = { 0x2BU, 0x81U, 0x04U, 0x00U };
    static const uint8_t bp_prefix[] = { 0x2BU, 0x24U, 0x03U, 0x03U, 0x02U, 0x08U, 0x01U, 0x01U };
    const uint8_t *prefix = secg_prefix;
    uint32_t prefix_len = (uint32_t)sizeof(secg_prefix);
    uint8_t last = 0U;

    switch(curve) {
        case (uint32_t)NOXTLS_ECC_SECP192R1: prefix = x962_prefix; prefix_len = (uint32_t)sizeof(x962_prefix); last = 0x01U; break;
        case (uint32_t)NOXTLS_ECC_SECP256R1: prefix = x962_prefix; prefix_len = (uint32_t)sizeof(x962_prefix); last = 0x07U; break;
        case (uint32_t)NOXTLS_ECC_SECP224R1: last = 0x21U; break;
        case (uint32_t)NOXTLS_ECC_SECP384R1: last = 0x22U; break;
        case (uint32_t)NOXTLS_ECC_SECP521R1: last = 0x23U; break;
        case (uint32_t)NOXTLS_ECC_SECP192K1: last = 0x1FU; break;
        case (uint32_t)NOXTLS_ECC_SECP224K1: last = 0x20U; break;
        case (uint32_t)NOXTLS_ECC_SECP256K1: last = 0x0AU; break;
        case (uint32_t)NOXTLS_ECC_BP256R1: prefix = bp_prefix; prefix_len = (uint32_t)sizeof(bp_prefix); last = 0x07U; break;
        case (uint32_t)NOXTLS_ECC_BP384R1: prefix = bp_prefix; prefix_len = (uint32_t)sizeof(bp_prefix); last = 0x0BU; break;
        case (uint32_t)NOXTLS_ECC_BP512R1: prefix = bp_prefix; prefix_len = (uint32_t)sizeof(bp_prefix); last = 0x0DU; break;
        default: return 0U;
    }
    noxtls_copy_u8(oid, 9U, prefix, (size_t)prefix_len);
    oid[prefix_len] = last;
    return prefix_len + 1U;
}

/**
 * @brief Algorithm OID and raw key lengths (0: not defined) of a non-RSA, non-EC key type.
 * @internal
 *
 * @param[in] type Type.
 * @param[in] param Param.
 * @param[in,out] oid OID.
 * @param[in,out] priv_len Priv length.
 * @param[in,out] pub_len Pub length.
 * @return OID length, 0 for an unsupported type or parameter set.
 */
static uint32_t kw_raw_alg(noxtls_key_type_t type, uint32_t param, uint8_t oid[9],
                           uint32_t *priv_len, uint32_t *pub_len)
{
    static const uint8_t nist[] = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U };
    uint32_t len = 0U;

    *priv_len = 0U;
    *pub_len = 0U;
    if((type >= NOXTLS_KEY_TYPE_ED25519) && (type <= NOXTLS_KEY_TYPE_X448)) {
        oid[0] = 0x2BU;
        oid[1] = 0x65U;
        len = 3U;
        if(type == NOXTLS_KEY_TYPE_ED25519) {
            oid[2] = 0x70U; *priv_len = 32U; *pub_len = 32U;
        } else if(type == NOXTLS_KEY_TYPE_ED448) {
            oid[2] = 0x71U; *priv_len = 57U; *pub_len = 57U;
        } else if(type == NOXTLS_KEY_TYPE_X25519) {
            oid[2] = 0x6EU; *priv_len = 32U; *pub_len = 32U;
        } else {
            oid[2] = 0x6FU; *priv_len = 56U; *pub_len = 56U;
        }
        return len;
    }
    noxtls_copy_u8(oid, 9U, nist, sizeof(nist));
#if NOXTLS_FEATURE_ML_DSA
    if((type == NOXTLS_KEY_TYPE_ML_DSA) &&
       ((param == (uint32_t)NOXTLS_MLDSA_44) || (param == (uint32_t)NOXTLS_MLDSA_65) ||
        (param == (uint32_t)NOXTLS_MLDSA_87))) {
        oid[7] = 0x03U;
        oid[8] = (param == (uint32_t)NOXTLS_MLDSA_44) ? 0x11U :
                 ((param == (uint32_t)NOXTLS_MLDSA_65) ? 0x12U : 0x13U);
        *priv_len = noxtls_mldsa_secret_key_len((noxtls_mldsa_param_t)param);
        *pub_len = noxtls_mldsa_public_key_len((noxtls_mldsa_param_t)param);
        len = 9U;
    }
#endif
#if NOXTLS_FEATURE_ML_KEM
    if((type == NOXTLS_KEY_TYPE_ML_KEM) && (param >= 1U) && (param <= 3U)) {
        oid[7] = 0x04U;
        oid[8] = (uint8_t)param;
        *pub_len = noxtls_mlkem_public_key_len((noxtls_mlkem_param_t)param);
        len = 9U;
    }
#endif
#if NOXTLS_FEATURE_SLH_DSA
    if((type == NOXTLS_KEY_TYPE_SLH_DSA) && (param >= (uint32_t)NOXTLS_SLHDSA_SHA2_128S) &&
       ((param - (uint32_t)NOXTLS_SLHDSA_SHA2_128S) < 12U)) {
        oid[7] = 0x03U;
        oid[8] = (uint8_t)(0x14U + (param - (uint32_t)NOXTLS_SLHDSA_SHA2_128S));
        *priv_len = noxtls_slhdsa_secret_key_len((noxtls_slhdsa_param_t)param);
        *pub_len = noxtls_slhdsa_public_key_len((noxtls_slhdsa_param_t)param);
        len = 9U;
    }
#endif
#if NOXTLS_FEATURE_FALCON
    if((type == NOXTLS_KEY_TYPE_FALCON) &&
       ((param == (uint32_t)NOXTLS_FALCON_512) || (param == (uint32_t)NOXTLS_FALCON_1024))) {
        oid[0] = 0x2BU;
        oid[1] = 0xCEU;
        oid[2] = 0x0FU;
        oid[3] = 0x03U;
        oid[4] = (param == (uint32_t)NOXTLS_FALCON_512) ? 0x06U : 0x07U;
        *priv_len = noxtls_falcon_secret_key_len((noxtls_falcon_param_t)param);
        *pub_len = noxtls_falcon_public_key_len((noxtls_falcon_param_t)param);
        len = 5U;
    }
#endif
    (void)param;
    return len;
}

/**
 * @brief Handle kw is RSA.
 * @internal
 *
 * @param[in] type Type.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int kw_is_rsa(noxtls_key_type_t type)
{
    return ((type == NOXTLS_KEY_TYPE_RSA) || (type == NOXTLS_KEY_TYPE_RSA_PSS)) ? 1 : 0;
}

/**
 * @brief RSAPublicKey ::= SEQUENCE { modulus, publicExponent }
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] rsa RSA.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t kw_rsa_public(kw_t *w, const rsa_key_t *rsa)
{
    const uint32_t mark = w->pos;
    uint32_t e_len = 0U;

    if((rsa == NULL) || (rsa->n == NULL) || (rsa->e == NULL) || (rsa->key_bytes == 0U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    e_len = ((rsa->e_len != 0U) && (rsa->e_len <= rsa->key_bytes)) ? rsa->e_len : rsa->key_bytes;
    kw_uint(w, rsa->e, e_len);
    kw_uint(w, rsa->n, rsa->key_bytes);
    kw_wrap(w, KW_TAG_SEQUENCE, mark);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief PKCS#1 RSAPrivateKey (two-prime, version 0).
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] rsa RSA.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t kw_rsa_private(kw_t *w, const rsa_key_t *rsa)
{
    const uint32_t mark = w->pos;
    uint32_t half = 0U;
    uint32_t e_len = 0U;

    if((rsa == NULL) || (rsa->n == NULL) || (rsa->e == NULL) || (rsa->d == NULL) || (rsa->p == NULL) ||
       (rsa->q == NULL) || (rsa->dp == NULL) || (rsa->dq == NULL) || (rsa->qi == NULL) ||
       (rsa->key_bytes == 0U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    half = rsa->key_bytes / 2U;
    e_len = ((rsa->e_len != 0U) && (rsa->e_len <= rsa->key_bytes)) ? rsa->e_len : rsa->key_bytes;
    kw_uint(w, rsa->qi, half);
    kw_uint(w, rsa->dq, half);
    kw_uint(w, rsa->dp, half);
    kw_uint(w, rsa->q, half);
    kw_uint(w, rsa->p, half);
    kw_uint(w, rsa->d, rsa->key_bytes);
    kw_uint(w, rsa->e, e_len);
    kw_uint(w, rsa->n, rsa->key_bytes);
    kw_uint(w, NULL, 0U);
    kw_wrap(w, KW_TAG_SEQUENCE, mark);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief SEC1 ECPrivateKey (RFC 5915); @p with_params adds [0] namedCurve (omitted inside PKCS#8).
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] m M.
 * @param[in] with_params With params.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t kw_ec_private(kw_t *w, const noxtls_key_material_t *m, int with_params)
{
    static const uint8_t one[1] = { 1U };
    const ecc_curve_params_t *curve = noxtls_ecc_curve_get((ecc_curve_t)m->param);
    const uint8_t *d = m->priv;
    uint32_t d_len = m->priv_len;
    uint32_t order_len = 0U;
    uint32_t mark = w->pos;
    uint32_t inner = 0U;
    uint32_t pad = 0U;
    uint8_t oid[9];
    const uint32_t oid_len = kw_curve_oid(m->param, oid);

    if((curve == NULL) || (oid_len == 0U)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    order_len = (curve->n_size != 0U) ? curve->n_size : curve->size;
    if((d == NULL) || (d_len == 0U) ||
       ((m->pub != NULL) && ((m->pub_len != ((2U * curve->size) + 1U)) || (m->pub[0] != 0x04U)))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    while((d_len > order_len) && (d[0] == 0U)) {
        d = &d[1];
        d_len -= 1U;
    }
    if(d_len > order_len) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(m->pub != NULL) {
        const uint32_t tagged = w->pos;
        kw_bytes(w, m->pub, m->pub_len);
        kw_wrap_bits(w, tagged);
        kw_wrap(w, 0xA1U, tagged);
    }
    if(with_params != 0) {
        const uint32_t tagged = w->pos;
        kw_tlv(w, KW_TAG_OID, oid, oid_len);
        kw_wrap(w, 0xA0U, tagged);
    }
    inner = w->pos;
    kw_bytes(w, d, d_len);
    for(pad = d_len; pad < order_len; pad += 1U) {
        kw_byte(w, 0U);
    }
    kw_wrap(w, KW_TAG_OCTETS, inner);
    kw_uint(w, one, 1U);
    kw_wrap(w, KW_TAG_SEQUENCE, mark);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief AlgorithmIdentifier of the key.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] m M.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t kw_algorithm(kw_t *w, const noxtls_key_material_t *m)
{
    static const uint8_t oid_rsa[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x01U };
    static const uint8_t oid_pss[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x0AU };
    static const uint8_t oid_ec[] = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x02U, 0x01U };
    const uint32_t mark = w->pos;
    uint8_t oid[9];
    uint32_t oid_len = 0U;
    uint32_t priv_len = 0U;
    uint32_t pub_len = 0U;

    if(m->type == NOXTLS_KEY_TYPE_RSA) {
        kw_byte(w, 0x00U);  /* NULL parameters */
        kw_byte(w, 0x05U);
        kw_tlv(w, KW_TAG_OID, oid_rsa, (uint32_t)sizeof(oid_rsa));
    } else if(m->type == NOXTLS_KEY_TYPE_RSA_PSS) {
        kw_tlv(w, KW_TAG_OID, oid_pss, (uint32_t)sizeof(oid_pss));
    } else if(m->type == NOXTLS_KEY_TYPE_EC) {
        oid_len = kw_curve_oid(m->param, oid);
        if(oid_len == 0U) {
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
        kw_tlv(w, KW_TAG_OID, oid, oid_len);
        kw_tlv(w, KW_TAG_OID, oid_ec, (uint32_t)sizeof(oid_ec));
    } else {
        oid_len = kw_raw_alg(m->type, m->param, oid, &priv_len, &pub_len);
        if(oid_len == 0U) {
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
        kw_tlv(w, KW_TAG_OID, oid, oid_len);
    }
    kw_wrap(w, KW_TAG_SEQUENCE, mark);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Handle kw private.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] m M.
 * @param[in] format Format.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t kw_private(kw_t *w, const noxtls_key_material_t *m, noxtls_key_format_t format)
{
    const uint32_t mark = w->pos;
    noxtls_return_t rc = NOXTLS_RETURN_INVALID_PARAM;

    if(format == NOXTLS_KEY_FORMAT_TRADITIONAL) {
        if(kw_is_rsa(m->type) != 0) {
            rc = kw_rsa_private(w, m->rsa);
        } else if(m->type == NOXTLS_KEY_TYPE_EC) {
            rc = kw_ec_private(w, m, 1);
        } else {
            /* MISRA 15.7: no traditional encoding */
        }
        return rc;
    }
    if(format != NOXTLS_KEY_FORMAT_PKCS8) {
        return rc;
    }

    /* PrivateKeyInfo ::= SEQUENCE { version 0, privateKeyAlgorithm, privateKey OCTET STRING } */
    if(kw_is_rsa(m->type) != 0) {
        rc = kw_rsa_private(w, m->rsa);
    } else if(m->type == NOXTLS_KEY_TYPE_EC) {
        rc = kw_ec_private(w, m, 0);
    } else {
        uint8_t oid[9];
        uint32_t priv_len = 0U;
        uint32_t pub_len = 0U;
        if(kw_raw_alg(m->type, m->param, oid, &priv_len, &pub_len) == 0U) {
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
        } else if((priv_len == 0U) || (m->priv == NULL) || (m->priv_len != priv_len)) {
            rc = NOXTLS_RETURN_INVALID_PARAM;
        } else {
            /* RFC 8410 CurvePrivateKey and the RFC 9881 ML-DSA expandedKey choice are OCTET
             * STRINGs inside privateKey; SLH-DSA (RFC 9909) and Falcon keys are its content. */
            if((m->type <= NOXTLS_KEY_TYPE_X448) || (m->type == NOXTLS_KEY_TYPE_ML_DSA)) {
                kw_tlv(w, KW_TAG_OCTETS, m->priv, priv_len);
            } else {
                kw_bytes(w, m->priv, priv_len);
            }
            rc = NOXTLS_RETURN_SUCCESS;
        }
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        kw_wrap(w, KW_TAG_OCTETS, mark);
        rc = kw_algorithm(w, m);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        kw_uint(w, NULL, 0U);
        kw_wrap(w, KW_TAG_SEQUENCE, mark);
    }
    return rc;
}

/**
 * @brief Handle kw public.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] m M.
 * @param[in] format Format.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t kw_public(kw_t *w, const noxtls_key_material_t *m, noxtls_key_format_t format)
{
    const uint32_t mark = w->pos;
    noxtls_return_t rc = NOXTLS_RETURN_INVALID_PARAM;

    if(format == NOXTLS_KEY_FORMAT_PKCS1_PUBLIC) {
        return (kw_is_rsa(m->type) != 0) ? kw_rsa_public(w, m->rsa) : rc;
    }
    if(format != NOXTLS_KEY_FORMAT_SPKI) {
        return rc;
    }
    if(kw_is_rsa(m->type) != 0) {
        rc = kw_rsa_public(w, m->rsa);
    } else if(m->type == NOXTLS_KEY_TYPE_EC) {
        const ecc_curve_params_t *curve = noxtls_ecc_curve_get((ecc_curve_t)m->param);
        if(curve == NULL) {
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
        } else if((m->pub == NULL) || (m->pub_len != ((2U * curve->size) + 1U)) || (m->pub[0] != 0x04U)) {
            rc = NOXTLS_RETURN_INVALID_PARAM;
        } else {
            kw_bytes(w, m->pub, m->pub_len);
            rc = NOXTLS_RETURN_SUCCESS;
        }
    } else {
        uint8_t oid[9];
        uint32_t priv_len = 0U;
        uint32_t pub_len = 0U;
        if(kw_raw_alg(m->type, m->param, oid, &priv_len, &pub_len) == 0U) {
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
        } else if((m->pub == NULL) || (m->pub_len != pub_len)) {
            rc = NOXTLS_RETURN_INVALID_PARAM;
        } else {
            kw_bytes(w, m->pub, pub_len);
            rc = NOXTLS_RETURN_SUCCESS;
        }
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        kw_wrap_bits(w, mark);
        rc = kw_algorithm(w, m);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        kw_wrap(w, KW_TAG_SEQUENCE, mark);
    }
    return rc;
}

/**
 * @brief Handle kw begin.
 * @internal
 *
 * @param[in,out] w W.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 */
static void kw_begin(kw_t *w, uint8_t *out, uint32_t out_max)
{
    w->buf = out;
    w->pos = out_max;
    w->size = out_max;
    w->overflow = 0U;
}

/**
 * @brief Move the finished encoding to the start of the buffer, or wipe the buffer on failure.
 * @internal
 *
 * @param[in,out] w W.
 * @param[in] rc Rc.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t kw_finish(kw_t *w, noxtls_return_t rc, uint32_t *out_len)
{
    noxtls_return_t result = rc;
    uint32_t len = w->size - w->pos;

    if((result == NOXTLS_RETURN_SUCCESS) && (w->overflow != 0U)) {
        result = NOXTLS_RETURN_FAILED;
    }
    if(result != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(w->buf, (size_t)w->size);
        len = 0U;
    } else {
        noxtls_move_u8(w->buf, (size_t)w->size, &w->buf[w->pos], (size_t)len);
        noxtls_secure_zero(&w->buf[len], (size_t)(w->size - len));
    }
    *out_len = len;
    return result;
}

/**
 * @brief Writers. On success *out_len is the encoding length (PEM: without the terminating NUL, which is written). NOXTLS_RETURN_FAILED when @p out_max is too small (@p out is left zeroed), NOXTLS_RETURN_INVALID_PARAM for inconsistent material or a format that does not apply, NOXTLS_RETURN_NOT_SUPPORTED for a compiled-out algorithm.
 *
 * @param[in] material Material.
 * @param[in] format Format.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_key_write_private_der(const noxtls_key_material_t *material, noxtls_key_format_t format,
                                             uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    kw_t w;

    if((material == NULL) || (out == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    kw_begin(&w, out, out_max);
    return kw_finish(&w, kw_private(&w, material, format), out_len);
}

/**
 * @brief Handle key write public DER.
 *
 * @param[in] material Material.
 * @param[in] format Format.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_key_write_public_der(const noxtls_key_material_t *material, noxtls_key_format_t format,
                                            uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    kw_t w;

    if((material == NULL) || (out == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    kw_begin(&w, out, out_max);
    return kw_finish(&w, kw_public(&w, material, format), out_len);
}

/**
 * @brief Wrap @p der (a KW_MAX_DER scratch buffer, wiped and freed here) in PEM.
 * @internal
 *
 * @param[in] der_rc DER rc.
 * @param[in] label Label.
 * @param[out] der Input data buffer.
 * @param[in] der_len Length in bytes.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t kw_to_pem(noxtls_return_t der_rc, const uint8_t *label, uint8_t *der, uint32_t der_len,
                                 uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    noxtls_return_t rc = der_rc;

    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_pem_encode(label, der, der_len, out, out_max, out_len);
    }
    NOXTLS_SECURE_FREE(der, KW_MAX_DER);
    return rc;
}

/**
 * @brief Handle key write private PEM.
 *
 * @param[in] material Material.
 * @param[in] format Format.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_key_write_private_pem(const noxtls_key_material_t *material, noxtls_key_format_t format,
                                             uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    static const uint8_t label_pkcs8[] = "PRIVATE KEY";
    static const uint8_t label_rsa[] = "RSA PRIVATE KEY";
    static const uint8_t label_ec[] = "EC PRIVATE KEY";
    const uint8_t *label = label_pkcs8;
    uint8_t *der = NULL;
    uint32_t der_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((material == NULL) || (out == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *out_len = 0U;
    if(format == NOXTLS_KEY_FORMAT_TRADITIONAL) {
        label = (material->type == NOXTLS_KEY_TYPE_EC) ? label_ec : label_rsa;
    }
    der = (uint8_t*)NOXTLS_MALLOC(KW_MAX_DER);
    if(der == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    rc = noxtls_key_write_private_der(material, format, der, KW_MAX_DER, &der_len);
    return kw_to_pem(rc, label, der, der_len, out, out_max, out_len);
}

/**
 * @brief Handle key write public PEM.
 *
 * @param[in] material Material.
 * @param[in] format Format.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_key_write_public_pem(const noxtls_key_material_t *material, noxtls_key_format_t format,
                                            uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    static const uint8_t label_spki[] = "PUBLIC KEY";
    static const uint8_t label_rsa[] = "RSA PUBLIC KEY";
    uint8_t *der = NULL;
    uint32_t der_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((material == NULL) || (out == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *out_len = 0U;
    der = (uint8_t*)NOXTLS_MALLOC(KW_MAX_DER);
    if(der == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    rc = noxtls_key_write_public_der(material, format, der, KW_MAX_DER, &der_len);
    return kw_to_pem(rc, (format == NOXTLS_KEY_FORMAT_PKCS1_PUBLIC) ? label_rsa : label_spki,
                     der, der_len, out, out_max, out_len);
}

/**
 * @brief EncryptedPrivateKeyInfo: PBES2 with PBKDF2-HMAC-SHA256, AES-256-CBC, random 16-octet salt and IV. @p iterations of 0 selects NOXTLS_KEY_WRITE_PBKDF2_ITERATIONS (or NOXTLS_CERT_KDF_MAX_WORK when that is lower); other values below NOXTLS_KEY_WRITE_PBKDF2_MIN_ITERATIONS or above NOXTLS_CERT_KDF_MAX_WORK (noxtls_cert_kdf.h) are rejected. Needs NOXTLS_FEATURE_PBKDF2 and NOXTLS_FEATURE_AES_CBC (NOXTLS_RETURN_NOT_SUPPORTED otherwise).
 *
 * @param[in] material Material.
 * @param[in] password Password.
 * @param[in] password_len Password length.
 * @param[in] iterations Iterations.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_key_write_encrypted_pkcs8_der(const noxtls_key_material_t *material,
                                                     const uint8_t *password, uint32_t password_len,
                                                     uint32_t iterations,
                                                     uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
#if NOXTLS_FEATURE_PBKDF2 && NOXTLS_FEATURE_AES_CBC
    /* id-PBES2, id-PBKDF2, hmacWithSHA256, aes256-CBC */
    static const uint8_t oid_pbes2[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x05U, 0x0DU };
    static const uint8_t oid_pbkdf2[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x05U, 0x0CU };
    static const uint8_t oid_hmac_sha256[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x02U, 0x09U };
    static const uint8_t oid_aes256_cbc[] = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x01U, 0x2AU };
#if NOXTLS_KEY_WRITE_PBKDF2_ITERATIONS < NOXTLS_CERT_KDF_MAX_WORK
    const uint32_t count = (iterations != 0U) ? iterations : NOXTLS_KEY_WRITE_PBKDF2_ITERATIONS;
#else
    const uint32_t count = (iterations != 0U) ? iterations : NOXTLS_CERT_KDF_MAX_WORK;
#endif
    uint8_t salt[16];
    uint8_t iv[16];
    uint8_t derived[32];
    uint8_t count_be[4];
    uint8_t *plain = NULL;
    uint8_t *cipher = NULL;
    uint32_t plain_len = 0U;
    uint32_t enc_len = 0U;
    uint32_t pad = 0U;
    uint32_t i = 0U;
    kw_t w;
    noxtls_return_t rc = NOXTLS_RETURN_NOT_ENOUGH_MEMORY;

    if((material == NULL) || (password == NULL) || (out == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *out_len = 0U;
    /* One SHA-256 block of key: the parser accepts at most this many iterations. */
    if((password_len == 0U) || (count < NOXTLS_KEY_WRITE_PBKDF2_MIN_ITERATIONS) ||
       (count > NOXTLS_CERT_KDF_MAX_WORK)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    plain = (uint8_t*)NOXTLS_MALLOC(KW_MAX_DER);
    cipher = (uint8_t*)NOXTLS_MALLOC(KW_MAX_DER);
    if((plain != NULL) && (cipher != NULL)) {
        /* Leave room for the padding block. */
        rc = noxtls_key_write_private_der(material, NOXTLS_KEY_FORMAT_PKCS8, plain, KW_MAX_DER - 16U, &plain_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        int failed = (noxtls_pkc_rng_generate(NOXTLS_PKC_RNG_SLOT_RSA, salt, (uint32_t)sizeof(salt) * 8U) !=
                      NOXTLS_RETURN_SUCCESS) ? 1 : 0;
        if(failed == 0) {
            failed = (noxtls_pkc_rng_generate(NOXTLS_PKC_RNG_SLOT_RSA, iv, (uint32_t)sizeof(iv) * 8U) !=
                      NOXTLS_RETURN_SUCCESS) ? 1 : 0;
        }
        if(failed != 0) {
            rc = NOXTLS_RETURN_NOT_ENOUGH_ENTROPY;
        }
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        /* RFC 8018 padding: 1..16 octets, each equal to the padding length. */
        pad = 16U - (plain_len % 16U);
        for(i = 0U; i < pad; i += 1U) {
            plain[plain_len + i] = (uint8_t)pad;
        }
        enc_len = plain_len + pad;
        rc = noxtls_pbkdf2_hmac(NOXTLS_HASH_SHA_256, password, password_len, salt, (uint32_t)sizeof(salt),
                                count, derived, (uint32_t)sizeof(derived));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_aes_encrypt_cbc(derived, plain, enc_len, iv, cipher, NOXTLS_AES_256_BIT);
    }
    noxtls_secure_zero(derived, sizeof(derived));
    if(rc == NOXTLS_RETURN_SUCCESS) {
        uint32_t outer = 0U;    /* EncryptedPrivateKeyInfo */
        uint32_t alg = 0U;      /* encryptionAlgorithm; also PBES2-params */
        uint32_t scheme = 0U;   /* encryptionScheme */
        uint32_t kdf = 0U;      /* keyDerivationFunc; also PBKDF2-params */
        uint32_t prf = 0U;

        count_be[0] = (uint8_t)(count >> 24U);
        count_be[1] = (uint8_t)(count >> 16U);
        count_be[2] = (uint8_t)(count >> 8U);
        count_be[3] = (uint8_t)count;

        kw_begin(&w, out, out_max);
        outer = w.pos;
        kw_tlv(&w, KW_TAG_OCTETS, cipher, enc_len);
        alg = w.pos;
        scheme = w.pos;
        kw_tlv(&w, KW_TAG_OCTETS, iv, (uint32_t)sizeof(iv));
        kw_tlv(&w, KW_TAG_OID, oid_aes256_cbc, (uint32_t)sizeof(oid_aes256_cbc));
        kw_wrap(&w, KW_TAG_SEQUENCE, scheme);
        kdf = w.pos;
        prf = w.pos;
        kw_byte(&w, 0x00U);  /* NULL */
        kw_byte(&w, 0x05U);
        kw_tlv(&w, KW_TAG_OID, oid_hmac_sha256, (uint32_t)sizeof(oid_hmac_sha256));
        kw_wrap(&w, KW_TAG_SEQUENCE, prf);
        kw_uint(&w, count_be, (uint32_t)sizeof(count_be));
        kw_tlv(&w, KW_TAG_OCTETS, salt, (uint32_t)sizeof(salt));
        kw_wrap(&w, KW_TAG_SEQUENCE, kdf);
        kw_tlv(&w, KW_TAG_OID, oid_pbkdf2, (uint32_t)sizeof(oid_pbkdf2));
        kw_wrap(&w, KW_TAG_SEQUENCE, kdf);
        kw_wrap(&w, KW_TAG_SEQUENCE, alg);
        kw_tlv(&w, KW_TAG_OID, oid_pbes2, (uint32_t)sizeof(oid_pbes2));
        kw_wrap(&w, KW_TAG_SEQUENCE, alg);
        kw_wrap(&w, KW_TAG_SEQUENCE, outer);
        rc = kw_finish(&w, NOXTLS_RETURN_SUCCESS, out_len);
    }
    NOXTLS_SECURE_FREE(plain, KW_MAX_DER);
    NOXTLS_SECURE_FREE(cipher, KW_MAX_DER);
    return rc;
#else
    (void)material;
    (void)password;
    (void)password_len;
    (void)iterations;
    (void)out;
    (void)out_max;
    if(out_len != NULL) {
        *out_len = 0U;
    }
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @brief Handle key write encrypted PKCS#8 PEM.
 *
 * @param[in] material Material.
 * @param[in] password Password.
 * @param[in] password_len Password length.
 * @param[in] iterations Iterations.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_key_write_encrypted_pkcs8_pem(const noxtls_key_material_t *material,
                                                     const uint8_t *password, uint32_t password_len,
                                                     uint32_t iterations,
                                                     uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    static const uint8_t label[] = "ENCRYPTED PRIVATE KEY";
    uint8_t *der = NULL;
    uint32_t der_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((material == NULL) || (password == NULL) || (out == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *out_len = 0U;
    der = (uint8_t*)NOXTLS_MALLOC(KW_MAX_DER);
    if(der == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    rc = noxtls_key_write_encrypted_pkcs8_der(material, password, password_len, iterations,
                                              der, KW_MAX_DER, &der_len);
    return kw_to_pem(rc, label, der, der_len, out, out_max, out_len);
}

#endif /* NOXTLS_FEATURE_KEY_WRITE */

/** @} */
