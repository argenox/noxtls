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
* File:    noxtls_x509_internal.h
* Summary: Entry points of noxtls_x509.c shared with the other certs/ modules
*
*****************************************************************************/

/** @file noxtls_x509_internal.h
 * @brief Not part of the public API.
 */

#ifndef NOXTLS_X509_INTERNAL_H_
#define NOXTLS_X509_INTERNAL_H_

#include <stdint.h>
#include "noxtls_config.h"
#include "noxtls_common.h"
#include "noxtls_x509.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Apply the nameConstraints of @p ca (when present) to @p cert.
 *
 * @param[in] ca Ca.
 * @param[in] cert X.509 certificate structure.
 * @param[in] is_leaf Is leaf.
 * @return NOXTLS_RETURN_SUCCESS or NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED.
 */
noxtls_return_t noxtls_x509_internal_check_name_constraints(const x509_certificate_t *ca,
                                                            const x509_certificate_t *cert, int is_leaf);

#if NOXTLS_FEATURE_RSA && NOXTLS_FEATURE_X509_RSASSA_PSS
/** Longest DER AlgorithmIdentifier noxtls_x509_internal_pss_algorithm() writes. */
#define NOXTLS_X509_PSS_ALG_ID_LEN 67U

/**
 * @brief Verify an RSASSA-PSS signature of a signed structure shaped SEQUENCE { toBeSigned, signatureAlgorithm, ... } (Certificate, CertificateList, CertificationRequest, BasicOCSPResponse). The parameters are read from @p der.
 *
 * @param[in] der Input data buffer.
 * @param[in] der_len Length in bytes.
 * @param[in] issuer Issuer X.509 certificate.
 * @param[in] tbs To-be-signed.
 * @param[in] tbs_len To-be-signed length.
 * @param[in] signature Signature.
 * @param[in] signature_len Signature length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_internal_verify_pss(const uint8_t *der, uint32_t der_len,
                                                const x509_certificate_t *issuer,
                                                const uint8_t *tbs, uint32_t tbs_len,
                                                const uint8_t *signature, uint32_t signature_len);

/**
 * @brief Write the id-RSASSA-PSS AlgorithmIdentifier for @p hash_algo (SHA-256/384/512, MGF1 with the same hash, salt length = digest length).
 *
 * @param[in] hash_algo Hash algorithm identifier.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @return The number of octets written, or 0.
 */
uint32_t noxtls_x509_internal_pss_algorithm(noxtls_hash_algos_t hash_algo, uint8_t *out, uint32_t out_max);

/**
 * @brief RSASSA-PSS sign with a DER or PEM RSA private key (salt length = digest length). A key restricted by id-RSASSA-PSS parameters refuses parameters it does not permit.
 *
 * @param[in] key Key.
 * @param[in] key_len Key length.
 * @param[in] data Input data buffer.
 * @param[in] data_len Length of the input data in bytes.
 * @param[in] hash_algo Hash algorithm identifier.
 * @param[in,out] signature Signature.
 * @param[in] signature_max Signature max.
 * @param[in,out] signature_len Signature length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_x509_internal_sign_pss(const uint8_t *key, uint32_t key_len,
                                              const uint8_t *data, uint32_t data_len,
                                              noxtls_hash_algos_t hash_algo,
                                              uint8_t *signature, uint32_t signature_max,
                                              uint32_t *signature_len);
#endif

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_X509_INTERNAL_H_ */
