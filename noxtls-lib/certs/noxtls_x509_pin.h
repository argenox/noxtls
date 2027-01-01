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
* File:    noxtls_x509_pin.h
* Summary: SubjectPublicKeyInfo (SPKI) SHA-256 pinning
*
*****************************************************************************/

#ifndef NOXTLS_X509_PIN_H_
#define NOXTLS_X509_PIN_H_

#include <stdint.h>

#include "noxtls_common.h"
#include "noxtls_x509.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Bytes of one pin: SHA-256 over the DER SubjectPublicKeyInfo (as in RFC 7469 2.4). */
#define NOXTLS_X509_SPKI_PIN_LEN 32U

/** A set of pins; a certificate matches when its SPKI digest equals any of them. */
typedef struct
{
    /** @ref count pins (non-owning). */
    const uint8_t (*pins)[NOXTLS_X509_SPKI_PIN_LEN];
    uint32_t count;
    /** 1: only the leaf may satisfy the pin. 0: any certificate of the validated path. */
    uint8_t leaf_only;
} noxtls_x509_spki_pin_set_t;

/**
 * @brief Locate the SubjectPublicKeyInfo TLV inside certificate DER, without parsing the certificate.
 *
 * @param[in] cert_der Certificate DER.
 * @param[in] cert_der_len Length of @p cert_der.
 * @param[out] spki First octet of the SubjectPublicKeyInfo SEQUENCE (points into @p cert_der).
 * @param[out] spki_len Length of the whole TLV.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL or NOXTLS_RETURN_CERT_PARSE_FAILED.
 */
noxtls_return_t noxtls_x509_der_get_spki(const uint8_t *cert_der, uint32_t cert_der_len,
                                         const uint8_t **spki, uint32_t *spki_len);

/**
 * @brief SHA-256 of the SubjectPublicKeyInfo of a DER certificate.
 *
 * @param[in] cert_der Certificate DER.
 * @param[in] cert_der_len Length of @p cert_der.
 * @param[out] digest NOXTLS_X509_SPKI_PIN_LEN bytes.
 * @return NOXTLS_RETURN_SUCCESS or an error.
 */
noxtls_return_t noxtls_x509_spki_sha256(const uint8_t *cert_der, uint32_t cert_der_len, uint8_t *digest);

/**
 * @brief Check one certificate against a pin set.
 *
 * @param[in] cert_der Certificate DER.
 * @param[in] cert_der_len Length of @p cert_der.
 * @param[in] set Pins; an empty set matches nothing.
 * @return NOXTLS_RETURN_SUCCESS on a match, NOXTLS_RETURN_CERT_VERIFY_FAILED on a mismatch, or NULL / parse errors.
 */
noxtls_return_t noxtls_x509_spki_pin_check(const uint8_t *cert_der, uint32_t cert_der_len,
                                           const noxtls_x509_spki_pin_set_t *set);

/**
 * @brief Check a certification path against a pin set. Pass only certificates that were validated (for example noxtls_x509_path_t::certs): matching a certificate the peer merely sent along proves nothing.
 *
 * @param[in] certs certs[0] is the leaf.
 * @param[in] count Number of certificates.
 * @param[in] set Pins; with leaf_only set only certs[0] is considered.
 * @return NOXTLS_RETURN_SUCCESS on a match, NOXTLS_RETURN_CERT_VERIFY_FAILED otherwise.
 */
noxtls_return_t noxtls_x509_spki_pin_check_path(const x509_certificate_t *const *certs, uint32_t count,
                                                const noxtls_x509_spki_pin_set_t *set);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_X509_PIN_H_ */
