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
* File:    noxtls_x509_signer.h
* Summary: Signing abstraction: software key, crypto provider, opaque ECC key or callback
*
*****************************************************************************/

/** @addtogroup noxtls_certs */
/** @{ */

#ifndef NOXTLS_X509_SIGNER_H_
#define NOXTLS_X509_SIGNER_H_

#include <stdint.h>
#include "noxtls_common.h"
#include "common/noxtls_crypto_provider.h"
#include "mdigest/noxtls_hash.h"
#include "pkc/ecc/noxtls_ecc.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Signature algorithm of a signer. */
typedef uint32_t noxtls_x509_sig_alg_t;
#define NOXTLS_X509_SIG_RSA_PKCS1_SHA256   ((noxtls_x509_sig_alg_t)1U)
#define NOXTLS_X509_SIG_RSA_PKCS1_SHA384   ((noxtls_x509_sig_alg_t)2U)
#define NOXTLS_X509_SIG_RSA_PKCS1_SHA512   ((noxtls_x509_sig_alg_t)3U)
#define NOXTLS_X509_SIG_ECDSA_SHA256       ((noxtls_x509_sig_alg_t)4U)
#define NOXTLS_X509_SIG_ECDSA_SHA384       ((noxtls_x509_sig_alg_t)5U)
#define NOXTLS_X509_SIG_ECDSA_SHA512       ((noxtls_x509_sig_alg_t)6U)
#define NOXTLS_X509_SIG_ED25519            ((noxtls_x509_sig_alg_t)7U)
#define NOXTLS_X509_SIG_ED448              ((noxtls_x509_sig_alg_t)8U)
#define NOXTLS_X509_SIG_ML_DSA_44          ((noxtls_x509_sig_alg_t)9U)
#define NOXTLS_X509_SIG_ML_DSA_65          ((noxtls_x509_sig_alg_t)10U)
#define NOXTLS_X509_SIG_ML_DSA_87          ((noxtls_x509_sig_alg_t)11U)
/** SLH-DSA parameter sets: this value + (noxtls_slhdsa_param_t - NOXTLS_SLHDSA_SHA2_128S). */
#define NOXTLS_X509_SIG_SLH_DSA_BASE       ((noxtls_x509_sig_alg_t)32U)

/** RSASSA-PSS with MGF1 over the same hash and a salt of digest length
 *  (needs NOXTLS_FEATURE_X509_RSASSA_PSS). */
#define NOXTLS_X509_SIG_RSA_PSS_SHA256     ((noxtls_x509_sig_alg_t)12U)
#define NOXTLS_X509_SIG_RSA_PSS_SHA384     ((noxtls_x509_sig_alg_t)13U)
#define NOXTLS_X509_SIG_RSA_PSS_SHA512     ((noxtls_x509_sig_alg_t)14U)

/** Longest DER AlgorithmIdentifier a signer emits. */
#define NOXTLS_X509_ALG_ID_MAX 72U

/**
 * @brief Custom signing callback.
 *
 * @param[in] sign_ctx Caller context.
 * @param[in] data Message to sign (the callback hashes it when the algorithm needs a digest).
 * @param[in] data_len Length of @p data.
 * @param[in] hash_algo Hash of the signature algorithm (unused for EdDSA and PQ algorithms).
 * @param[out] sig Signature in X.509 form: DER for ECDSA, raw for RSA, EdDSA and PQ.
 * @param[in] sig_max Capacity of @p sig.
 * @param[out] sig_len Length written.
 */
typedef noxtls_return_t (*noxtls_x509_sign_cb_t)(void *sign_ctx, const uint8_t *data, uint32_t data_len,
                                                 noxtls_hash_algos_t hash_algo, uint8_t *sig,
                                                 uint32_t sig_max, uint32_t *sig_len);

/**
 * A signing key, used by the certificate, CSR, CRL, CMS and COSE writers. Fill it with one of
 * the noxtls_x509_signer_init*() functions. It holds references only: the key material,
 * provider and callback context must outlive it.
 */
typedef struct
{
    noxtls_x509_sig_alg_t alg;
    noxtls_hash_algos_t hash_algo;
    uint8_t alg_id[NOXTLS_X509_ALG_ID_MAX]; /**< DER AlgorithmIdentifier. */
    uint8_t alg_id_len;
    uint8_t kind;                           /**< Internal: which backend signs. */
    noxtls_x509_sign_cb_t sign_cb;
    void *sign_ctx;
    const uint8_t *key;
    uint32_t key_len;
    const ecc_key_t *ecc_key;
    const noxtls_crypto_provider_t *provider;
    noxtls_crypto_key_handle_t handle;
} noxtls_x509_signer_t;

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
                                        noxtls_x509_sign_cb_t sign_cb, void *sign_ctx);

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
                                                uint32_t key_len, noxtls_x509_sig_alg_t alg);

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
                                            noxtls_hash_algos_t hash_algo);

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
                                                 noxtls_crypto_key_handle_t handle);

/**
 * @brief ECDSA signer backed by an ecc_key_t, including opaque keys bound with noxtls_ecc_opaque_bind().
 *
 * @param[in,out] signer Cryptographic signer handle.
 * @param[in] key Key.
 * @param[in] hash_algo Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_signer_init_ecc(noxtls_x509_signer_t *signer, const ecc_key_t *key,
                                            noxtls_hash_algos_t hash_algo);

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
                                        uint8_t *sig, uint32_t sig_max, uint32_t *sig_len);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_X509_SIGNER_H_ */

/** @} */
