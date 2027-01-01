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
* File:    noxtls_tls13_sigverify.h
* Summary: TLS 1.3 CertificateVerify shared signature verification helpers
*
*****************************************************************************/
/**
 * @file noxtls_tls13_sigverify.h
 * @brief TLS 1.3 CertificateVerify helpers shared by client and server. Internal.
 */
#ifndef NOXTLS_TLS13_SIGVERIFY_H_
#define NOXTLS_TLS13_SIGVERIFY_H_

#include "noxtls_common.h"
#include "certs/noxtls_x509.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief 1 when @p scheme is one of the rsa_pss_rsae_* or rsa_pss_pss_* schemes.
 *
 * @param[in] scheme TLS signature scheme identifier.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int tls13_sig_scheme_is_rsa_pss(uint16_t scheme);

/**
 * @brief 1 when the certificate key is id-RSASSA-PSS.
 *
 * @param[in] cert X.509 certificate structure.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int tls13_cert_key_is_rsassa_pss(const x509_certificate_t *cert);

/**
 * @brief 1 when the DER certificate (or its parsed form) holds an id-RSASSA-PSS key.
 *
 * @param[in] der Input data buffer.
 * @param[in] der_len Length in bytes.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int tls13_der_key_is_rsassa_pss(const uint8_t *der, uint32_t der_len);

/**
 * @brief Verify an RSA-PSS CertificateVerify signature with the certificate's key.
 *
 * RFC 8446 Section 4.2.3: rsa_pss_rsae_* schemes are only for rsaEncryption keys and
 * rsa_pss_pss_* schemes only for id-RSASSA-PSS keys.
 *
 * @param[in] cert X.509 certificate structure.
 * @param[in] scheme TLS signature scheme identifier.
 * @param[in] data Input data buffer.
 * @param[in] data_len Length of the input data in bytes.
 * @param[in] signature Signature.
 * @param[in] signature_len Signature length.
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER when the scheme does not match the key type; NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED for a bad signature; NOXTLS_RETURN_FAILED when the certificate holds no usable RSA key.
 */
noxtls_return_t tls13_verify_rsa_pss_signature(const x509_certificate_t *cert, uint16_t scheme,
                                               const uint8_t *data, uint32_t data_len,
                                               const uint8_t *signature, uint32_t signature_len);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_TLS13_SIGVERIFY_H_ */
