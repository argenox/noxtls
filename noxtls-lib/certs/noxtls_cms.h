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
* File:    noxtls_cms.h
* Summary: Cryptographic Message Syntax SignedData (RFC 5652)
*
*****************************************************************************/

/** @addtogroup noxtls_certs */
/** @{ */

#ifndef NOXTLS_CMS_H_
#define NOXTLS_CMS_H_

#include <stdint.h>
#include "noxtls_config.h"
#include "noxtls_common.h"
#include "noxtls_x509.h"
#include "noxtls_x509_signer.h"

#ifdef __cplusplus
extern "C" {
#endif

#if NOXTLS_FEATURE_CMS

/** Most certificates besides the signer's that one SignedData may embed. */
#define NOXTLS_CMS_MAX_CERTS 8U

/** Inputs of noxtls_cms_sign(). */
typedef struct
{
    const uint8_t *content;
    uint32_t content_len;
    uint8_t detached;                               /**< 1: the content is not embedded. */
    const x509_certificate_t *signer_cert;          /**< Certificate of the signing key. */
    const x509_certificate_t *const *extra_certs;   /**< Intermediates to embed, or NULL. */
    uint32_t extra_cert_count;
    uint8_t omit_certificates;                      /**< 1: embed no certificates. */
    const uint8_t *signing_time;                    /**< Optional "YYMMDDHHMMSSZ" (13 bytes). */
} noxtls_cms_sign_params_t;

/**
 * @brief Write a DER ContentInfo holding a SignedData with one signer (RFC 5652).
 *
 * The signer info identifies the certificate by issuer and serial number and carries the
 * content-type and message-digest signed attributes. The digest is the signature hash for RSA
 * and ECDSA and SHA-512 for Ed25519 (RFC 8419) and ML-DSA (RFC 9882). Ed448 and SLH-DSA are
 * not supported. The signature is checked against @p params->signer_cert before returning.
 *
 * @param[in] params Params.
 * @param[in] signer Cryptographic signer handle.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_cms_sign(const noxtls_cms_sign_params_t *params, const noxtls_x509_signer_t *signer,
                                uint8_t *out, uint32_t out_max, uint32_t *out_len);

/**
 * Trust inputs of noxtls_cms_verify(). One of signer_cert or policy is required: a signature
 * made with a certificate taken from the message alone proves nothing.
 */
typedef struct
{
    /** Content of a detached signature; NULL when the message carries the content. */
    const uint8_t *detached_content;
    uint32_t detached_content_len;
    /** Pinned signer: only a signature by this certificate's key is accepted. The caller trusts
     *  it as given: no validity period or path checks are applied. */
    const x509_certificate_t *signer_cert;
    /** Used when signer_cert is NULL: the signer certificate from the message must validate
     *  under this policy, with the other embedded certificates as intermediates. */
    const noxtls_x509_verify_policy_t *policy;
    /** 0 (default): a SignerInfo without signedAttrs is refused. 1: also accept a signature made
     *  directly over the content (for example "openssl cms -sign -noattr"). Set it only when the
     *  signing key never signs with signed attributes: otherwise such a message can be re-framed
     *  with its attribute set as the content and still verify. */
    uint8_t allow_missing_signed_attrs;
    /** OID contents of the eContentType the caller expects; NULL means id-data. Any other type is
     *  refused. */
    const uint8_t *expected_content_type;
    uint32_t expected_content_type_len;
} noxtls_cms_verify_params_t;

/** Outputs of noxtls_cms_verify(); pointers refer into the message or the detached content. */
typedef struct
{
    const uint8_t *content;
    uint32_t content_len;
    const uint8_t *signer_der;          /**< Embedded signer certificate, or NULL when pinned. */
    uint32_t signer_der_len;
    const uint8_t *signing_time;        /**< signingTime contents, or NULL. Not authenticated time. */
    uint32_t signing_time_len;
    const uint8_t *content_type;        /**< eContentType OID contents, as verified. */
    uint32_t content_type_len;
} noxtls_cms_result_t;

/**
 * @brief Verify a DER SignedData. Succeeds when one SignerInfo verifies and is trusted.
 *
 * SHA-256, SHA-384 and SHA-512 digests with RSA PKCS#1 v1.5, ECDSA, Ed25519 and ML-DSA
 * signatures are accepted. BER indefinite lengths are not. Signed attributes are required unless
 * @p params->allow_missing_signed_attrs is set.
 *
 * NOXTLS_RETURN_BAD_DATA is returned for inconsistent fields: SignedData or SignerInfo version,
 * a signer digest missing from digestAlgorithms, Ed25519 without SHA-512 (RFC 8419), or data other
 * than unsignedAttrs after a signature. NOXTLS_RETURN_CERT_VERIFY_FAILED when the content type is
 * not the expected one. A signer certificate with a key
 * usage extension must allow digitalSignature or nonRepudiation. On failure @p result is zero.
 *
 * @param[in] cms CMS.
 * @param[in] cms_len CMS length.
 * @param[in] params Params.
 * @param[out] result Result.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_cms_verify(const uint8_t *cms, uint32_t cms_len,
                                  const noxtls_cms_verify_params_t *params, noxtls_cms_result_t *result);

/** Most recipients one message built by noxtls_cms_encrypt() may address. */
#define NOXTLS_CMS_MAX_RECIPIENTS 8U

/** Inputs of noxtls_cms_encrypt(). */
typedef struct
{
    const uint8_t *content;
    uint32_t content_len;
    /** Recipient certificates. An RSA key gets a KeyTransRecipientInfo with RSAES-OAEP SHA-256
     *  (needs NOXTLS_FEATURE_RSA_OAEP), an EC key a KeyAgreeRecipientInfo with ephemeral-static
     *  ECDH and AES key wrap (RFC 5753). The caller validates the certificates. */
    const x509_certificate_t *const *recipients;
    uint32_t recipient_count;
    uint32_t content_key_bits;          /**< AES key size: 128, 192 or 256; 0 selects 256. */
} noxtls_cms_encrypt_params_t;

/**
 * @brief Build a DER CMS AuthEnvelopedData (RFC 5083) with AES-GCM content encryption (RFC 5084, 96-bit nonce, 128-bit tag).
 *
 * The receiver detects changes of the content, but not who sent it: anyone can encrypt to a
 * certificate. Sign the content (noxtls_cms_sign()) when the origin matters. Needs
 * NOXTLS_FEATURE_AES_GCM. @p out needs about content_len plus 700 octets per recipient.
 *
 * @param[in] params Params.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_CERT_VERIFY_FAILED when a certificate's Key Usage does not allow the operation, NOXTLS_RETURN_BUFFER_TOO_SMALL or another error.
 */
noxtls_return_t noxtls_cms_encrypt(const noxtls_cms_encrypt_params_t *params,
                                   uint8_t *out, uint32_t out_max, uint32_t *out_len);

/**
 * @brief Build a DER CMS EnvelopedData (RFC 5652 section 6) with AES-CBC content encryption.
 *
 * The content is not authenticated: use it only for receivers that cannot read AuthEnvelopedData.
 * Needs NOXTLS_FEATURE_AES_CBC. Parameters and return values as noxtls_cms_encrypt().
 *
 * @param[in] params Params.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_cms_encrypt_cbc(const noxtls_cms_encrypt_params_t *params,
                                       uint8_t *out, uint32_t out_max, uint32_t *out_len);

/**
 * @brief Decrypt a DER CMS AuthEnvelopedData (AES-GCM) addressed to @p recipient.
 *
 * Accepts RSAES-OAEP key transport (PKCS#1 v1.5 is refused) and ECDH key agreement with the
 * X9.63 KDF. GCM needs a 96-bit nonce and a 128-bit tag; authAttrs are authenticated with the
 * content. A successful return does not authenticate the sender. EnvelopedData is refused. The
 * inner content type must be id-data. unauthAttrs (unprotectedAttrs for CBC) must be a well-formed
 * SET OF Attribute; it is not authenticated or interpreted, and nothing may follow it.
 *
 * @param[in] cms CMS.
 * @param[in] cms_len CMS length.
 * @param[in] recipient Recipient.
 * @param[in] key DER or PEM private key of @p recipient.
 * @param[in] key_len Key length.
 * @param[out] out Content; needs room for the whole ciphertext. Must not overlap @p cms.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_FAILED for every failure to recover the content key or to decrypt or authenticate the content; NOXTLS_RETURN_NOT_SUPPORTED for EnvelopedData or an unsupported algorithm; NOXTLS_RETURN_CERT_VERIFY_FAILED when no RecipientInfo names @p recipient; NOXTLS_RETURN_BAD_DATA or another error.
 */
noxtls_return_t noxtls_cms_decrypt(const uint8_t *cms, uint32_t cms_len, const x509_certificate_t *recipient,
                                   const uint8_t *key, uint32_t key_len,
                                   uint8_t *out, uint32_t out_max, uint32_t *out_len);

/**
 * @brief Decrypt a DER CMS EnvelopedData with AES-CBC content encryption.
 *
 * The content is not authenticated and this is unsafe against an active attacker, who can change
 * the plaintext and, from any observable difference in how the application treats the result,
 * recover it (padding oracle). Use it only for stored data or messages from a trusted channel.
 * Every padding, content key or decryption failure returns NOXTLS_RETURN_FAILED after the same
 * work; callers must not reveal to a peer why, or whether, decryption failed. Otherwise as
 * noxtls_cms_decrypt(), which this function does not replace: AuthEnvelopedData is refused.
 *
 * @param[in] cms CMS.
 * @param[in] cms_len CMS length.
 * @param[in] recipient Recipient.
 * @param[in] key Key.
 * @param[in] key_len Key length.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_cms_decrypt_unauthenticated_cbc(const uint8_t *cms, uint32_t cms_len,
                                                       const x509_certificate_t *recipient,
                                                       const uint8_t *key, uint32_t key_len,
                                                       uint8_t *out, uint32_t out_max, uint32_t *out_len);

#endif /* NOXTLS_FEATURE_CMS */

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_CMS_H_ */

/** @} */
