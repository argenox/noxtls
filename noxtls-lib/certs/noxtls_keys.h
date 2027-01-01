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
* File:    noxtls_keys.h
* Summary: Standalone public key parsing and key serialization (SPKI, PKCS#1,
*          SEC1, PKCS#8, PEM)
*
*****************************************************************************/

/** @addtogroup noxtls_certs */
/** @{ */

#ifndef NOXTLS_KEYS_H_
#define NOXTLS_KEYS_H_

#include <stdint.h>
#include "noxtls_config.h"
#include "noxtls_common.h"
#include "pkc/ecc/noxtls_ecc.h"
#include "pkc/rsa/noxtls_rsa.h"
#include "certs/noxtls_x509.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Key algorithm of a standalone public key or of a key to be written. */
typedef uint32_t noxtls_key_type_t;
#define NOXTLS_KEY_TYPE_NONE     ((noxtls_key_type_t)0U)
#define NOXTLS_KEY_TYPE_RSA      ((noxtls_key_type_t)1U)   /* rsaEncryption */
#define NOXTLS_KEY_TYPE_RSA_PSS  ((noxtls_key_type_t)2U)   /* id-RSASSA-PSS */
#define NOXTLS_KEY_TYPE_EC       ((noxtls_key_type_t)3U)   /* param: ecc_curve_t */
#define NOXTLS_KEY_TYPE_ED25519  ((noxtls_key_type_t)4U)
#define NOXTLS_KEY_TYPE_ED448    ((noxtls_key_type_t)5U)
#define NOXTLS_KEY_TYPE_X25519   ((noxtls_key_type_t)6U)
#define NOXTLS_KEY_TYPE_X448     ((noxtls_key_type_t)7U)
#define NOXTLS_KEY_TYPE_ML_DSA   ((noxtls_key_type_t)8U)   /* param: noxtls_mldsa_param_t */
#define NOXTLS_KEY_TYPE_ML_KEM   ((noxtls_key_type_t)9U)   /* param: noxtls_mlkem_param_t (public only) */
#define NOXTLS_KEY_TYPE_SLH_DSA  ((noxtls_key_type_t)10U)  /* param: noxtls_slhdsa_param_t */
#define NOXTLS_KEY_TYPE_FALCON   ((noxtls_key_type_t)11U)  /* param: noxtls_falcon_param_t */

/** A parsed standalone public key. Release with noxtls_public_key_free(). */
typedef struct
{
    noxtls_key_type_t type;
    uint32_t param;          /* curve or parameter set, 0 otherwise */
    const uint8_t *key;      /* subjectPublicKey octets (EC: 04 || X || Y; RSA: RSAPublicKey) */
    uint32_t key_len;
    const uint8_t *rsa_n;    /* RSA only: DER INTEGER contents (may carry a 0x00 sign octet) */
    uint32_t rsa_n_len;
    const uint8_t *rsa_e;
    uint32_t rsa_e_len;
    uint8_t *der;            /* owned copy of the input DER; the pointers above point into it */
    uint32_t der_len;
} noxtls_public_key_t;

/**
 * @brief Parse a SubjectPublicKeyInfo or a PKCS#1 RSAPublicKey (detected from the encoding). @p key is overwritten; it must be zeroed or already freed.
 *
 * @param[in,out] key Key.
 * @param[in] der Input data buffer.
 * @param[in] der_len Length in bytes.
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_NOT_SUPPORTED for an unknown or compiled-out algorithm or curve; NOXTLS_RETURN_BAD_DATA / NOXTLS_RETURN_CERT_PARSE_FAILED for malformed input (including an EC point that is not on its curve).
 */
noxtls_return_t noxtls_public_key_parse_der(noxtls_public_key_t *key, const uint8_t *der, uint32_t der_len);
/**
 * @brief As noxtls_public_key_parse_der() on the first "PUBLIC KEY", "RSA PUBLIC KEY" or "EC PUBLIC KEY" PEM block.
 *
 * @param[in,out] key Key.
 * @param[in] pem Input data buffer.
 * @param[in] pem_len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_public_key_parse_pem(noxtls_public_key_t *key, const uint8_t *pem, uint32_t pem_len);
/**
 * @brief Handle public key Release.
 *
 * @param[in,out] key Key.
 */
void noxtls_public_key_free(noxtls_public_key_t *key);
/**
 * @brief Build a public-only rsa_key_t (NOXTLS_KEY_TYPE_RSA or _RSA_PSS); free with noxtls_rsa_key_free().
 *
 * @param[in] key Key.
 * @param[in,out] rsa RSA.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_public_key_to_rsa_key(const noxtls_public_key_t *key, rsa_key_t *rsa);
/**
 * @brief Build an ecc_key_t holding the public point; free with noxtls_ecc_key_free().
 *
 * @param[in] key Key.
 * @param[in,out] ecc ECC.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_public_key_to_ecc_key(const noxtls_public_key_t *key, ecc_key_t *ecc);

/**
 * @brief Append every certificate of a PEM bundle ("CERTIFICATE" and "X509 CERTIFICATE" blocks; other blocks and surrounding text are skipped) to @p chain.
 *
 * @param[in,out] chain Initialized chain.
 * @param[in] pem Input data buffer.
 * @param[in] pem_len Length of the input data in bytes.
 * @param[out] added Certificates appended (may be NULL).
 * @param[out] failed Certificate blocks that could not be decoded or parsed (may be NULL).
 * @return NOXTLS_RETURN_SUCCESS when at least one certificate was added and none failed; NOXTLS_RETURN_CERT_PARSE_FAILED when any failed (the others stay in @p chain) or the bundle holds no certificate; NOXTLS_RETURN_BAD_DATA for a block without END line; NOXTLS_RETURN_NOT_ENOUGH_MEMORY.
 */
noxtls_return_t noxtls_x509_certificate_chain_add_pem(x509_certificate_chain_t *chain, const uint8_t *pem,
                                                      uint32_t pem_len, uint32_t *added, uint32_t *failed);
/**
 * @brief Replace the global trust store with the certificates of a PEM CA bundle. Unparsable certificates are counted in @p failed and left out; the store is changed only when at least one certificate was loaded. Return values as noxtls_x509_certificate_chain_add_pem().
 *
 * @param[in] pem Input data buffer.
 * @param[in] pem_len Length of the input data in bytes.
 * @param[out] added Added.
 * @param[out] failed Failed.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_trust_store_set_pem(const uint8_t *pem, uint32_t pem_len,
                                                uint32_t *added, uint32_t *failed);

#if NOXTLS_FEATURE_KEY_WRITE
/** Key encodings. */
typedef uint32_t noxtls_key_format_t;
#define NOXTLS_KEY_FORMAT_PKCS8        ((noxtls_key_format_t)0U)  /* private keys, all types */
#define NOXTLS_KEY_FORMAT_TRADITIONAL  ((noxtls_key_format_t)1U)  /* private: PKCS#1 (RSA) or SEC1 (EC) */
#define NOXTLS_KEY_FORMAT_SPKI         ((noxtls_key_format_t)2U)  /* public keys, all types */
#define NOXTLS_KEY_FORMAT_PKCS1_PUBLIC ((noxtls_key_format_t)3U)  /* public: RSAPublicKey */

#define NOXTLS_KEY_WRITE_PBKDF2_ITERATIONS      600000U
#define NOXTLS_KEY_WRITE_PBKDF2_MIN_ITERATIONS  1000U

/**
 * Key material to serialize. Set type, then:
 * - RSA / RSA_PSS: rsa (private output needs d and the CRT values).
 * - EC: param = curve; priv = scalar (at most the order size, left-padded on output);
 *   pub = 04 || X || Y (required for public output, optional for private output).
 * - all others: param = parameter set where one exists; priv = raw private key (Ed/X: seed or
 *   scalar; ML-DSA: expanded secret key; SLH-DSA/Falcon: secret key); pub = raw public key.
 */
typedef struct
{
    noxtls_key_type_t type;
    uint32_t param;
    const rsa_key_t *rsa;
    const uint8_t *priv;
    uint32_t priv_len;
    const uint8_t *pub;
    uint32_t pub_len;
} noxtls_key_material_t;

/**
 * @brief Describe a parsed private key for writing. RSA components are converted into @p rsa, which the caller releases with noxtls_rsa_key_free() when material->rsa is non-NULL; the other pointers reference @p key, which must outlive @p material.
 *
 * @param[in] key Key.
 * @param[in,out] rsa RSA.
 * @param[in,out] material Material.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_key_material_from_private_key(const x509_private_key_t *key, rsa_key_t *rsa,
                                                     noxtls_key_material_t *material);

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
                                             uint8_t *out, uint32_t out_max, uint32_t *out_len);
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
                                             uint8_t *out, uint32_t out_max, uint32_t *out_len);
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
                                            uint8_t *out, uint32_t out_max, uint32_t *out_len);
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
                                            uint8_t *out, uint32_t out_max, uint32_t *out_len);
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
                                                     uint8_t *out, uint32_t out_max, uint32_t *out_len);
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
                                                     uint8_t *out, uint32_t out_max, uint32_t *out_len);
#endif /* NOXTLS_FEATURE_KEY_WRITE */

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_KEYS_H_ */

/** @} */
