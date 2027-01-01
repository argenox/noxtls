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
* File:    noxtls_cose.h
* Summary: COSE_Sign1 (RFC 9052)
*
*****************************************************************************/

/** @addtogroup noxtls_certs */
/** @{ */

#ifndef NOXTLS_COSE_H_
#define NOXTLS_COSE_H_

#include <stdint.h>
#include "noxtls_config.h"
#include "noxtls_common.h"
#include "noxtls_x509.h"
#include "noxtls_x509_signer.h"

#ifdef __cplusplus
extern "C" {
#endif

#if NOXTLS_FEATURE_COSE

/* COSE algorithm identifiers (IANA COSE Algorithms registry; the ML-DSA values are from RFC 9964). */
#define NOXTLS_COSE_ALG_ES256      (-7)
#define NOXTLS_COSE_ALG_EDDSA      (-8)
#define NOXTLS_COSE_ALG_ES384      (-35)
#define NOXTLS_COSE_ALG_ES512      (-36)
#define NOXTLS_COSE_ALG_ML_DSA_44  (-48)
#define NOXTLS_COSE_ALG_ML_DSA_65  (-49)
#define NOXTLS_COSE_ALG_ML_DSA_87  (-50)

/** Inputs of noxtls_cose_sign1_sign(). */
typedef struct
{
    int32_t alg;                    /**< NOXTLS_COSE_ALG_*; must match the signer. */
    const uint8_t *payload;
    uint32_t payload_len;
    uint8_t detached;               /**< 1: encode a nil payload. */
    uint8_t untagged;               /**< 1: omit CBOR tag 18. */
    const uint8_t *external_aad;    /**< Or NULL. */
    uint32_t external_aad_len;
    const uint8_t *kid;             /**< Key identifier for the unprotected header, or NULL. */
    uint32_t kid_len;
} noxtls_cose_sign1_params_t;

/**
 * @brief Write a COSE_Sign1 message (RFC 9052). The algorithm is in the protected header.
 *
 * ES256, ES384 and ES512 expect a P-256, P-384 or P-521 sized key.
 *
 * @param[in] params Params.
 * @param[in] signer Cryptographic signer handle.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_cose_sign1_sign(const noxtls_cose_sign1_params_t *params,
                                       const noxtls_x509_signer_t *signer,
                                       uint8_t *out, uint32_t out_max, uint32_t *out_len);

/** Inputs of noxtls_cose_sign1_verify(). */
typedef struct
{
    /** Trusted public key: a certificate, or a view from noxtls_x509_public_key_view(). */
    const x509_certificate_t *key;
    int32_t require_alg;            /**< 0: any algorithm that fits the key. */
    const uint8_t *detached_payload;/**< Required when the message payload is nil. */
    uint32_t detached_payload_len;
    const uint8_t *external_aad;
    uint32_t external_aad_len;
} noxtls_cose_verify_params_t;

/** Outputs of noxtls_cose_sign1_verify(). */
typedef struct
{
    const uint8_t *payload;
    uint32_t payload_len;
    int32_t alg;
    const uint8_t *kid;             /**< Unprotected, so only a lookup hint. */
    uint32_t kid_len;
} noxtls_cose_result_t;

/**
 * @brief Verify a COSE_Sign1 message.
 *
 * Messages with critical headers, indefinite-length items or trailing bytes are refused.
 * On failure @p result is zero.
 *
 * @param[in] msg Input data buffer.
 * @param[in] msg_len Length of the input data in bytes.
 * @param[in] params Params.
 * @param[out] result Result.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_cose_sign1_verify(const uint8_t *msg, uint32_t msg_len,
                                         const noxtls_cose_verify_params_t *params,
                                         noxtls_cose_result_t *result);

/**
 * @brief Read the unprotected kid so the caller can select a key before verifying.
 *
 * @param[in] msg Input data buffer.
 * @param[in] msg_len Length of the input data in bytes.
 * @param[out] kid Kid.
 * @param[in,out] kid_len Kid length.
 * @return NOXTLS_RETURN_FAILED when the message has no kid.
 */
noxtls_return_t noxtls_cose_sign1_get_kid(const uint8_t *msg, uint32_t msg_len,
                                          const uint8_t **kid, uint32_t *kid_len);

#endif /* NOXTLS_FEATURE_COSE */

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_COSE_H_ */

/** @} */
