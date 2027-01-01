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
* File:    noxtls_x509_signer.c
* Summary: Signing abstraction: software key, crypto provider, opaque ECC key or callback
*
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>

#include "noxtls_config.h"
#include "noxtls_common.h"
#include "common/noxtls_memory.h"
#include "noxtls_x509.h"
#include "noxtls_x509_signer.h"
#include "noxtls_x509_internal.h"
#include "asn1.h"
#if NOXTLS_FEATURE_ECDSA
#include "pkc/ecdsa/noxtls_ecdsa.h"
#endif

#define X509S_KIND_CALLBACK  1U
#define X509S_KIND_KEY       2U
#define X509S_KIND_PROVIDER  3U
#define X509S_KIND_ECC       4U

#define X509S_ED25519_SIG_LEN 64U
#define X509S_SLHDSA_SETS     12U

/**
 * @brief 1 for NOXTLS_X509_SIG_RSA_PSS_*.
 * @internal
 *
 * @param[in] alg Algorithm.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509s_is_pss(noxtls_x509_sig_alg_t alg)
{
    return (((uint32_t)alg >= (uint32_t)NOXTLS_X509_SIG_RSA_PSS_SHA256) &&
            ((uint32_t)alg <= (uint32_t)NOXTLS_X509_SIG_RSA_PSS_SHA512)) ? 1 : 0;
}

/**
 * @brief Fill alg_id, alg_id_len and hash_algo for @p alg.
 * @internal
 *
 * @param[in,out] signer Cryptographic signer handle.
 * @param[in] alg Algorithm.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509s_set_alg(noxtls_x509_signer_t *signer, noxtls_x509_sig_alg_t alg)
{
    /* sha{256,384,512}WithRSAEncryption with the mandatory NULL parameters (RFC 4055). */
    static const uint8_t alg_rsa[] = { 0x30U, 0x0DU, 0x06U, 0x09U, 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU,
                                       0x01U, 0x01U, 0x0BU, 0x05U, 0x00U };
    static const uint8_t alg_ecdsa[] = { 0x30U, 0x0AU, 0x06U, 0x08U, 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x04U,
                                         0x03U, 0x02U };
    static const uint8_t alg_ed[] = { 0x30U, 0x05U, 0x06U, 0x03U, 0x2BU, 0x65U, 0x70U };
    static const uint8_t alg_nist[] = { 0x30U, 0x0BU, 0x06U, 0x09U, 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U,
                                        0x04U, 0x03U, 0x11U };
    const uint8_t *tmpl = NULL;
    uint32_t len = 0U;
    uint32_t arc_at = 0U;
    uint32_t arc = 0U;
    uint32_t a = (uint32_t)alg;

    signer->hash_algo = NOXTLS_HASH_SHA_256;
    if(x509s_is_pss(alg) != 0) {
#if NOXTLS_FEATURE_RSA && NOXTLS_FEATURE_X509_RSASSA_PSS
        if(alg == NOXTLS_X509_SIG_RSA_PSS_SHA384) {
            signer->hash_algo = NOXTLS_HASH_SHA_384;
        } else if(alg == NOXTLS_X509_SIG_RSA_PSS_SHA512) {
            signer->hash_algo = NOXTLS_HASH_SHA_512;
        } else {
            /* SHA-256 */
        }
        len = noxtls_x509_internal_pss_algorithm(signer->hash_algo, signer->alg_id,
                                                 (uint32_t)sizeof(signer->alg_id));
        if(len != 0U) {
            signer->alg = alg;
            signer->alg_id_len = (uint8_t)len;
            return NOXTLS_RETURN_SUCCESS;
        }
#endif
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if((a >= (uint32_t)NOXTLS_X509_SIG_RSA_PKCS1_SHA256) && (a <= (uint32_t)NOXTLS_X509_SIG_RSA_PKCS1_SHA512)) {
        tmpl = alg_rsa;
        len = (uint32_t)sizeof(alg_rsa);
        arc_at = len - 3U; /* the trailing NULL follows the OID */
        arc = 0x0BU + (a - (uint32_t)NOXTLS_X509_SIG_RSA_PKCS1_SHA256);
    } else if((a >= (uint32_t)NOXTLS_X509_SIG_ECDSA_SHA256) && (a <= (uint32_t)NOXTLS_X509_SIG_ECDSA_SHA512)) {
        tmpl = alg_ecdsa;
        len = (uint32_t)sizeof(alg_ecdsa);
        arc_at = len - 1U;
        arc = 0x02U + (a - (uint32_t)NOXTLS_X509_SIG_ECDSA_SHA256);
    } else if((alg == NOXTLS_X509_SIG_ED25519) || (alg == NOXTLS_X509_SIG_ED448)) {
        tmpl = alg_ed;
        len = (uint32_t)sizeof(alg_ed);
        arc_at = len - 1U;
        arc = (alg == NOXTLS_X509_SIG_ED25519) ? 0x70U : 0x71U;
    } else if((a >= (uint32_t)NOXTLS_X509_SIG_ML_DSA_44) && (a <= (uint32_t)NOXTLS_X509_SIG_ML_DSA_87)) {
        tmpl = alg_nist;
        len = (uint32_t)sizeof(alg_nist);
        arc_at = len - 1U;
        arc = 0x11U + (a - (uint32_t)NOXTLS_X509_SIG_ML_DSA_44);
    } else if((a >= (uint32_t)NOXTLS_X509_SIG_SLH_DSA_BASE) &&
              (a < ((uint32_t)NOXTLS_X509_SIG_SLH_DSA_BASE + X509S_SLHDSA_SETS))) {
        tmpl = alg_nist;
        len = (uint32_t)sizeof(alg_nist);
        arc_at = len - 1U;
        arc = 0x14U + (a - (uint32_t)NOXTLS_X509_SIG_SLH_DSA_BASE);
    } else {
        /* MISRA 15.7: final else path */
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    if((alg == NOXTLS_X509_SIG_RSA_PKCS1_SHA384) || (alg == NOXTLS_X509_SIG_ECDSA_SHA384)) {
        signer->hash_algo = NOXTLS_HASH_SHA_384;
    } else if((alg == NOXTLS_X509_SIG_RSA_PKCS1_SHA512) || (alg == NOXTLS_X509_SIG_ECDSA_SHA512)) {
        signer->hash_algo = NOXTLS_HASH_SHA_512;
    } else {
        /* MISRA 15.7: SHA-256 default */
    }
    signer->alg = alg;
    noxtls_copy_u8(signer->alg_id, sizeof(signer->alg_id), tmpl, (size_t)len);
    signer->alg_id[arc_at] = (uint8_t)arc;
    signer->alg_id_len = (uint8_t)len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Reset @p signer for backend @p kind and algorithm @p alg; a failure leaves it unusable.
 * @internal
 *
 * @param[in,out] signer Cryptographic signer handle.
 * @param[in] alg Algorithm.
 * @param[in] kind Kind.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509s_begin(noxtls_x509_signer_t *signer, noxtls_x509_sig_alg_t alg, uint8_t kind)
{
    noxtls_return_t rc;

    (void)noxtls_secure_zero(signer, sizeof(*signer));
    rc = x509s_set_alg(signer, alg);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        signer->kind = kind;
    }
    return rc;
}

/**
 * @brief Signer backed by an application callback.
 *
 * @param[in,out] signer Cryptographic signer handle.
 * @param[in] alg Algorithm.
 * @param[in] sign_cb Sign callback.
 * @param[in,out] sign_ctx Sign context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_signer_init(noxtls_x509_signer_t *signer, noxtls_x509_sig_alg_t alg,
                                        noxtls_x509_sign_cb_t sign_cb, void *sign_ctx)
{
    noxtls_return_t rc;

    if((signer == NULL) || (sign_cb == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    rc = x509s_begin(signer, alg, X509S_KIND_CALLBACK);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        signer->sign_cb = sign_cb;
        signer->sign_ctx = sign_ctx;
    }
    return rc;
}

/**
 * @brief Pick the RSA / ECDSA variant matching @p hash_algo relative to the SHA-256 one.
 * @internal
 *
 * @param[in] base Base.
 * @param[in] hash_algo Hash algorithm identifier.
 * @param[in,out] alg Algorithm.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509s_hash_variant(noxtls_x509_sig_alg_t base, noxtls_hash_algos_t hash_algo,
                                          noxtls_x509_sig_alg_t *alg)
{
    uint32_t step = 0U;

    if(hash_algo == NOXTLS_HASH_SHA_384) {
        step = 1U;
    } else if(hash_algo == NOXTLS_HASH_SHA_512) {
        step = 2U;
    } else if(hash_algo != NOXTLS_HASH_SHA_256) {
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    } else {
        /* SHA-256 */
    }
    step += (uint32_t)base;
    *alg = (noxtls_x509_sig_alg_t)step;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Signature algorithm of a parsed private key.
 * @internal
 *
 * @param[in] pk Pk.
 * @param[in] hash_algo Hash algorithm identifier.
 * @param[in,out] alg Algorithm.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509s_alg_for_key(const x509_private_key_t *pk, noxtls_hash_algos_t hash_algo,
                                         noxtls_x509_sig_alg_t *alg)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if(pk->key_type == X509_PRIVATE_KEY_RSA) {
        /* An id-RSASSA-PSS key can only sign with RSASSA-PSS. */
        rc = x509s_hash_variant((pk->rsa_pss_restricted != 0U) ? NOXTLS_X509_SIG_RSA_PSS_SHA256
                                                                : NOXTLS_X509_SIG_RSA_PKCS1_SHA256,
                                hash_algo, alg);
        if((rc == NOXTLS_RETURN_SUCCESS) && (pk->rsa_pss_params_present != 0U) &&
           ((pk->rsa_pss_hash != hash_algo) || (pk->rsa_pss_mgf_hash != hash_algo))) {
            rc = NOXTLS_RETURN_INVALID_ALGORITHM;
        }
    } else if(pk->key_type == X509_PRIVATE_KEY_ECC) {
        rc = x509s_hash_variant(NOXTLS_X509_SIG_ECDSA_SHA256, hash_algo, alg);
    } else if(pk->key_type == X509_PRIVATE_KEY_ED25519) {
        *alg = NOXTLS_X509_SIG_ED25519;
    } else if(pk->key_type == X509_PRIVATE_KEY_ED448) {
        *alg = NOXTLS_X509_SIG_ED448;
#if NOXTLS_FEATURE_ML_DSA
    } else if(pk->key_type == X509_PRIVATE_KEY_ML_DSA) {
        if(pk->pqc_param == (uint32_t)NOXTLS_MLDSA_44) {
            *alg = NOXTLS_X509_SIG_ML_DSA_44;
        } else if(pk->pqc_param == (uint32_t)NOXTLS_MLDSA_65) {
            *alg = NOXTLS_X509_SIG_ML_DSA_65;
        } else {
            *alg = NOXTLS_X509_SIG_ML_DSA_87;
        }
#endif
#if NOXTLS_FEATURE_SLH_DSA
    } else if(pk->key_type == X509_PRIVATE_KEY_SLH_DSA) {
        uint32_t id = (uint32_t)NOXTLS_X509_SIG_SLH_DSA_BASE;
        id += pk->pqc_param;
        id -= (uint32_t)NOXTLS_SLHDSA_SHA2_128S;
        *alg = (noxtls_x509_sig_alg_t)id;
#endif
    } else {
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
    }
    return rc;
}

/**
 * @brief Signer backed by a software private key (DER or PEM).
 *
 * The algorithm follows the key type. @p hash_algo selects SHA-256, SHA-384 or SHA-512 for
 * RSA and ECDSA keys and is ignored otherwise.
 *
 * @param[in,out] signer Cryptographic signer handle.
 * @param[in] key Key.
 * @param[in] key_len Key length.
 * @param[in] hash_algo Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_signer_init_key(noxtls_x509_signer_t *signer, const uint8_t *key, uint32_t key_len,
                                            noxtls_hash_algos_t hash_algo)
{
    x509_private_key_t pk;
    noxtls_return_t rc;
    noxtls_x509_sig_alg_t alg = NOXTLS_X509_SIG_ED25519;

    if((signer == NULL) || (key == NULL) || (key_len == 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    (void)noxtls_secure_zero(signer, sizeof(*signer));
    (void)noxtls_x509_private_key_init(&pk);
    rc = noxtls_x509_private_key_parse_der(&pk, key, key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_x509_private_key_free(&pk);
        (void)noxtls_x509_private_key_init(&pk);
        rc = noxtls_x509_private_key_parse_pem(&pk, key, key_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = x509s_alg_for_key(&pk, hash_algo, &alg);
    }
    (void)noxtls_x509_private_key_free(&pk);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = x509s_begin(signer, alg, X509S_KIND_KEY);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        signer->key = key;
        signer->key_len = key_len;
    }
    return rc;
}

/**
 * @brief Signer backed by a software private key with an explicit algorithm, for example RSASSA-PSS with an rsaEncryption key.
 *
 * The algorithm must fit the key type; an id-RSASSA-PSS key accepts only NOXTLS_X509_SIG_RSA_PSS_*
 * within its parameters.
 *
 * @param[in,out] signer Cryptographic signer handle.
 * @param[in] key Key.
 * @param[in] key_len Key length.
 * @param[in] alg Algorithm.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_signer_init_key_alg(noxtls_x509_signer_t *signer, const uint8_t *key,
                                                uint32_t key_len, noxtls_x509_sig_alg_t alg)
{
    x509_private_key_t pk;
    noxtls_return_t rc;

    if((signer == NULL) || (key == NULL) || (key_len == 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    (void)noxtls_secure_zero(signer, sizeof(*signer));
    (void)noxtls_x509_private_key_init(&pk);
    rc = noxtls_x509_private_key_parse_der(&pk, key, key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_x509_private_key_free(&pk);
        (void)noxtls_x509_private_key_init(&pk);
        rc = noxtls_x509_private_key_parse_pem(&pk, key, key_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        uint32_t a = (uint32_t)alg;
        int rsa_alg = ((x509s_is_pss(alg) != 0) ||
                       ((a >= (uint32_t)NOXTLS_X509_SIG_RSA_PKCS1_SHA256) &&
                        (a <= (uint32_t)NOXTLS_X509_SIG_RSA_PKCS1_SHA512))) ? 1 : 0;
        if(pk.key_type == X509_PRIVATE_KEY_RSA) {
            /* A PSS-restricted key refuses PKCS#1 v1.5 here; its parameters are checked when
             * signing. */
            if((rsa_alg == 0) || ((pk.rsa_pss_restricted != 0U) && (x509s_is_pss(alg) == 0))) {
                rc = NOXTLS_RETURN_INVALID_ALGORITHM;
            }
        } else if(rsa_alg != 0) {
            rc = NOXTLS_RETURN_INVALID_ALGORITHM;
        } else if(pk.key_type == X509_PRIVATE_KEY_ECC) {
            if((a < (uint32_t)NOXTLS_X509_SIG_ECDSA_SHA256) || (a > (uint32_t)NOXTLS_X509_SIG_ECDSA_SHA512)) {
                rc = NOXTLS_RETURN_INVALID_ALGORITHM;
            }
        } else {
            /* Every other key type has exactly one algorithm. */
            noxtls_x509_sig_alg_t only = NOXTLS_X509_SIG_ED25519;
            rc = x509s_alg_for_key(&pk, NOXTLS_HASH_SHA_256, &only);
            if((rc == NOXTLS_RETURN_SUCCESS) && (only != alg)) {
                rc = NOXTLS_RETURN_INVALID_ALGORITHM;
            }
        }
    }
    (void)noxtls_x509_private_key_free(&pk);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = x509s_begin(signer, alg, X509S_KIND_KEY);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        signer->key = key;
        signer->key_len = key_len;
    }
    return rc;
}

/**
 * @brief 1 when @p ops implements the signing operation @p alg needs.
 * @internal
 *
 * @param[in] ops Ops.
 * @param[in] alg Algorithm.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int x509s_provider_supports(const noxtls_crypto_provider_ops_t *ops, noxtls_x509_sig_alg_t alg)
{
    uint32_t a = (uint32_t)alg;
    int supported = 0;

    if(a <= (uint32_t)NOXTLS_X509_SIG_RSA_PKCS1_SHA512) {
        supported = (ops->rsa_sign != NULL) ? 1 : 0;
    } else if(a <= (uint32_t)NOXTLS_X509_SIG_ECDSA_SHA512) {
        supported = (ops->ecdsa_sign != NULL) ? 1 : 0;
    } else if(alg == NOXTLS_X509_SIG_ED25519) {
        supported = (ops->ed25519_sign != NULL) ? 1 : 0;
    } else if((a >= (uint32_t)NOXTLS_X509_SIG_ML_DSA_44) && (a <= (uint32_t)NOXTLS_X509_SIG_ML_DSA_87)) {
        supported = (ops->mldsa_sign != NULL) ? 1 : 0;
    } else if(x509s_is_pss(alg) != 0) {
        supported = (ops->rsa_sign_pss != NULL) ? 1 : 0;
    } else {
        /* Ed448 and SLH-DSA have no provider operation. */
    }
    return supported;
}

/**
 * @brief Signer backed by a crypto provider key (secure element, PKCS#11, TPM).
 *
 * Uses the provider's rsa_sign, ecdsa_sign, ed25519_sign or mldsa_sign operation according to
 * @p alg. There is no software fallback.
 *
 * @param[in,out] signer Cryptographic signer handle.
 * @param[in] alg Algorithm.
 * @param[in] provider Provider.
 * @param[in] handle Handle.
 * @return NOXTLS_RETURN_NOT_SUPPORTED when the provider lacks the operation for @p alg.
 */
noxtls_return_t noxtls_x509_signer_init_provider(noxtls_x509_signer_t *signer, noxtls_x509_sig_alg_t alg,
                                                 const noxtls_crypto_provider_t *provider,
                                                 noxtls_crypto_key_handle_t handle)
{
    noxtls_return_t rc;

    if((signer == NULL) || (provider == NULL) || (provider->ops == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    rc = x509s_begin(signer, alg, X509S_KIND_PROVIDER);
    if((rc == NOXTLS_RETURN_SUCCESS) && (x509s_provider_supports(provider->ops, alg) == 0)) {
        signer->kind = 0U;
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        signer->provider = provider;
        signer->handle = handle;
    }
    return rc;
}

/**
 * @brief ECDSA signer backed by an ecc_key_t, including opaque keys bound with noxtls_ecc_opaque_bind().
 *
 * @param[in,out] signer Cryptographic signer handle.
 * @param[in] key Key.
 * @param[in] hash_algo Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_signer_init_ecc(noxtls_x509_signer_t *signer, const ecc_key_t *key,
                                            noxtls_hash_algos_t hash_algo)
{
    noxtls_x509_sig_alg_t alg = NOXTLS_X509_SIG_ECDSA_SHA256;
    noxtls_return_t rc;

    if((signer == NULL) || (key == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    (void)noxtls_secure_zero(signer, sizeof(*signer));
    rc = x509s_hash_variant(NOXTLS_X509_SIG_ECDSA_SHA256, hash_algo, &alg);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = x509s_begin(signer, alg, X509S_KIND_ECC);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        signer->ecc_key = key;
    }
    return rc;
}

#if NOXTLS_FEATURE_ECDSA
/**
 * @brief ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }
 * @internal
 *
 * @param[in] signer Cryptographic signer handle.
 * @param[in] data Input data buffer.
 * @param[in] data_len Length of the input data in bytes.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509s_sign_ecc(const noxtls_x509_signer_t *signer, const uint8_t *data, uint32_t data_len,
                                      uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    ecdsa_signature_t sig;
    uint8_t body[(2U * ECC_MAX_KEY_SIZE) + 12U];
    uint32_t n = 0U;
    uint32_t m = 0U;
    noxtls_return_t rc;

    if((signer->ecc_key->curve == NULL) || (signer->ecc_key->curve->size > ECC_MAX_KEY_SIZE)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    (void)noxtls_secure_zero(&sig, sizeof(sig));
    sig.size = signer->ecc_key->curve->size;
    rc = noxtls_ecdsa_sign(signer->ecc_key, data, data_len, &sig, signer->hash_algo);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    n = noxtls_asn1_put_integer(body, (uint32_t)sizeof(body), sig.r, sig.size);
    if(n != 0U) {
        m = noxtls_asn1_put_integer(&body[n], (uint32_t)sizeof(body) - n, sig.s, sig.size);
    }
    if(m == 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    *out_len = noxtls_asn1_put_sequence(out, out_max, body, n + m);
    return (*out_len != 0U) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_FAILED;
}
#endif

/**
 * @brief Handle x509s sign provider.
 * @internal
 *
 * @param[in] signer Cryptographic signer handle.
 * @param[in] data Input data buffer.
 * @param[in] data_len Length of the input data in bytes.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t x509s_sign_provider(const noxtls_x509_signer_t *signer, const uint8_t *data, uint32_t data_len,
                                           uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    const noxtls_crypto_provider_t *prov = signer->provider;
    uint32_t a = (uint32_t)signer->alg;
    uint32_t n = out_max;
    noxtls_return_t rc;

    if(a <= (uint32_t)NOXTLS_X509_SIG_RSA_PKCS1_SHA512) {
        rc = prov->ops->rsa_sign(prov->ctx, signer->handle, data, data_len, out, &n,
                                 (noxtls_crypto_hash_algo_t)signer->hash_algo);
    } else if(x509s_is_pss(signer->alg) != 0) {
        rc = prov->ops->rsa_sign_pss(prov->ctx, signer->handle, data, data_len, out, &n,
                                     (noxtls_crypto_hash_algo_t)signer->hash_algo);
    } else if(a <= (uint32_t)NOXTLS_X509_SIG_ECDSA_SHA512) {
        rc = prov->ops->ecdsa_sign(prov->ctx, signer->handle, data, data_len, out, &n,
                                   (noxtls_crypto_hash_algo_t)signer->hash_algo);
    } else if(signer->alg == NOXTLS_X509_SIG_ED25519) {
        if(out_max < X509S_ED25519_SIG_LEN) {
            return NOXTLS_RETURN_FAILED;
        }
        n = X509S_ED25519_SIG_LEN;
        rc = prov->ops->ed25519_sign(prov->ctx, signer->handle, data, data_len, out);
    } else {
        uint16_t param = 0U;
#if NOXTLS_FEATURE_ML_DSA
        if(signer->alg == NOXTLS_X509_SIG_ML_DSA_44) {
            param = (uint16_t)NOXTLS_MLDSA_44;
        } else if(signer->alg == NOXTLS_X509_SIG_ML_DSA_65) {
            param = (uint16_t)NOXTLS_MLDSA_65;
        } else {
            param = (uint16_t)NOXTLS_MLDSA_87;
        }
#endif
        rc = prov->ops->mldsa_sign(prov->ctx, signer->handle, param, data, data_len, out, &n);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        *out_len = n;
    }
    return rc;
}

/**
 * @brief Sign @p data with @p signer.
 *
 * @param[in] signer Initialised signer.
 * @param[in] data Message.
 * @param[in] data_len Length of @p data.
 * @param[out] sig Signature (X.509 form).
 * @param[in] sig_max Capacity of @p sig.
 * @param[out] sig_len Length written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_signer_sign(const noxtls_x509_signer_t *signer, const uint8_t *data, uint32_t data_len,
                                        uint8_t *sig, uint32_t sig_max, uint32_t *sig_len)
{
    noxtls_return_t rc = NOXTLS_RETURN_INVALID_PARAM;
    uint32_t n = 0U;

    if((signer == NULL) || (data == NULL) || (sig == NULL) || (sig_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *sig_len = 0U;
    if(signer->kind == X509S_KIND_CALLBACK) {
        rc = signer->sign_cb(signer->sign_ctx, data, data_len, signer->hash_algo, sig, sig_max, &n);
    } else if(signer->kind == X509S_KIND_KEY) {
        if(x509s_is_pss(signer->alg) != 0) {
#if NOXTLS_FEATURE_RSA && NOXTLS_FEATURE_X509_RSASSA_PSS
            rc = noxtls_x509_internal_sign_pss(signer->key, signer->key_len, data, data_len, signer->hash_algo,
                                               sig, sig_max, &n);
#else
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
#endif
        } else {
            rc = noxtls_x509_private_key_sign_data(signer->key, signer->key_len, data, data_len,
                                                   signer->hash_algo, sig, sig_max, &n);
        }
    } else if(signer->kind == X509S_KIND_PROVIDER) {
        rc = x509s_sign_provider(signer, data, data_len, sig, sig_max, &n);
    } else if(signer->kind == X509S_KIND_ECC) {
#if NOXTLS_FEATURE_ECDSA
        rc = x509s_sign_ecc(signer, data, data_len, sig, sig_max, &n);
#else
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    } else {
        /* MISRA 15.7: uninitialised signer */
    }
    /* A backend that reports more than it was given room for must not be trusted. */
    if((rc == NOXTLS_RETURN_SUCCESS) && ((n == 0U) || (n > sig_max))) {
        rc = NOXTLS_RETURN_FAILED;
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        *sig_len = n;
    }
    return rc;
}
