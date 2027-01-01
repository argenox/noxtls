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
* File:    noxtls_x509_verify_data.h
* Summary: Signature verification over arbitrary data with X.509 public keys
*
*****************************************************************************/

/** @addtogroup noxtls_certs */
/** @{ */

#ifndef NOXTLS_X509_VERIFY_DATA_H_
#define NOXTLS_X509_VERIFY_DATA_H_

#include <stdint.h>
#include "noxtls_common.h"
#include "noxtls_x509.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Fill a verification-only key view from a DER SubjectPublicKeyInfo.
 *
 * Supports RSA, EC, Ed25519, Ed448, ML-DSA and SLH-DSA (as enabled). The view borrows
 * @p spki, owns no memory and must not be passed to noxtls_x509_certificate_free().
 *
 * @param[in] spki DER SubjectPublicKeyInfo SEQUENCE.
 * @param[in] spki_len Length of @p spki.
 * @param[out] view Zeroed and filled with the public key fields.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_BAD_DATA or NOXTLS_RETURN_NOT_SUPPORTED.
 */
noxtls_return_t noxtls_x509_public_key_view(const uint8_t *spki, uint32_t spki_len, x509_certificate_t *view);

/**
 * @brief Verify a signature over @p data with the public key of @p signer.
 *
 * The signature algorithm is given by its OID and is interpreted as in certificate
 * verification: ECDSA signatures are DER, RSA PKCS#1 v1.5 and EdDSA/PQ signatures are raw.
 * This checks the signature only. The caller decides whether @p signer is trusted.
 *
 * @param[in] signer Parsed certificate or a view from noxtls_x509_public_key_view().
 * @param[in] alg_oid Signature algorithm OID contents.
 * @param[in] alg_oid_len Length of @p alg_oid (at most 255).
 * @param[in] data Signed bytes.
 * @param[in] data_len Length of @p data.
 * @param[in] sig Signature value.
 * @param[in] sig_len Length of @p sig.
 * @return NOXTLS_RETURN_SUCCESS only when the signature is valid.
 */
noxtls_return_t noxtls_x509_verify_data(const x509_certificate_t *signer,
                                        const uint8_t *alg_oid, uint32_t alg_oid_len,
                                        const uint8_t *data, uint32_t data_len,
                                        const uint8_t *sig, uint32_t sig_len);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_X509_VERIFY_DATA_H_ */

/** @} */
