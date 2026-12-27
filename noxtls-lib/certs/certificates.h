/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
*
* This file is part of the NoxTLS Library.
*
* Alternatively, this file may be used under the terms of a
* commercial license from Argenox Technologies LLC.
*
* See the LICENSE file in the project root for full details.
* CONTACT: info@argenox.com
*
*
* File:    noxtls_certificates.h
* Summary: NoxTLS Certificate Definitions
*
*/

/** @addtogroup noxtls_certs */
/** @{ */

#ifndef NOXTLS_CERTIFICATES_H_
#define NOXTLS_CERTIFICATES_H_

#include <stdint.h>
#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif



/* Private-key PEM banners used by certgen / tooling. */

/* CSR PEM banners used by certgen / tooling. */


#define PEM_MAX_LINE_LEN_B64    48U

/**
 * @brief Encode a DER certificate as PEM text with CERTIFICATE banners.
 *
 * @details The Base64 body is wrapped at 64 characters per line. The DER is not parsed, so any byte
 *          string is accepted.
 *
 * @param[in] data DER bytes to encode. Not retained.
 * @param[in] length Length of data in bytes. Must be 1 or more.
 * @param[out] output Receives the PEM text followed by a NUL terminator. Caller-allocated.
 *         Must not overlap data.
 * @param[in] out_max Capacity of output in bytes, including the NUL terminator. Use
 *         noxtls_certificate_pem_buffer_size(length).
 * @param[out] out_len Receives the PEM text length in bytes, not counting the NUL
 *         terminator.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_PARAM when a pointer is
 *         NULL or length is 0. NOXTLS_RETURN_FAILED when the PEM text plus NUL does not fit
 *         in out_max or the Base64 encoder fails; output is then not written.
 */
noxtls_return_t noxtls_certificate_der_to_pem_ex(const uint8_t *data, uint32_t length, uint8_t *output,
                                                 uint32_t out_max, uint32_t *out_len);
/**
 * @brief Encode a DER PKCS#10 request as PEM text with CERTIFICATE REQUEST banners.
 *
 * @details Same contract as noxtls_certificate_der_to_pem_ex(). The request banners are longer than
 *          the certificate banners, so allow noxtls_certificate_pem_buffer_size(length) + 16 bytes.
 *
 * @param[in] data DER bytes to encode. Not retained.
 * @param[in] length Length of data in bytes. Must be 1 or more.
 * @param[out] output Receives the PEM text followed by a NUL terminator. Caller-allocated.
 *         Must not overlap data.
 * @param[in] out_max Capacity of output in bytes, including the NUL terminator.
 * @param[out] out_len Receives the PEM text length in bytes, not counting the NUL
 *         terminator.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_PARAM when a pointer is
 *         NULL or length is 0. NOXTLS_RETURN_FAILED when the PEM text plus NUL does not fit
 *         in out_max; output is then not written.
 */
noxtls_return_t noxtls_csr_der_to_pem_ex(const uint8_t *data, uint32_t length, uint8_t *output,
                                         uint32_t out_max, uint32_t *out_len);
/**
 * @brief Compute the buffer size that noxtls_certificate_der_to_pem_ex() needs.
 *
 * @details PEM is not a fixed multiple of the DER size: short inputs need more than twice their
 *          length because of the banner lines.
 *
 * @param[in] length DER length in bytes.
 * @return Required capacity in bytes (PEM text plus NUL terminator), or 0 when length is 0
 *         or the size does not fit in 32 bits.
 */
uint32_t noxtls_certificate_pem_buffer_size(uint32_t length);
/**
 * @brief Encode a DER certificate as PEM without a capacity check (deprecated).
 *
 * @param[in] data DER bytes to encode. Not retained.
 * @param[in] length Length of data in bytes. Must be 1 or more.
 * @param[out] output Receives the PEM text followed by a NUL terminator. Caller-allocated.
 *         Must not overlap data.
 * @param[out] out_len Receives the PEM text length in bytes, not counting the NUL
 *         terminator.
 * @return Same codes as noxtls_certificate_der_to_pem_ex().
 * @warning The function cannot check the size of output. The buffer must hold
 *         noxtls_certificate_pem_buffer_size(length) bytes or the call writes past its end.
 *         Use noxtls_certificate_der_to_pem_ex() in new code.
 */
noxtls_return_t noxtls_certificate_der_to_pem(const uint8_t * data, uint32_t length, uint8_t * output, uint32_t * out_len);
/**
 * @brief Encode a DER PKCS#10 request as PEM without a capacity check (deprecated).
 *
 * @param[in] data DER bytes to encode. Not retained.
 * @param[in] length Length of data in bytes. Must be 1 or more.
 * @param[out] output Receives the PEM text followed by a NUL terminator. Caller-allocated.
 *         Must not overlap data.
 * @param[out] out_len Receives the PEM text length in bytes, not counting the NUL
 *         terminator.
 * @return Same codes as noxtls_csr_der_to_pem_ex().
 * @warning The function cannot check the size of output. Use noxtls_csr_der_to_pem_ex() in
 *         new code.
 */
noxtls_return_t noxtls_csr_der_to_pem(const uint8_t *data, uint32_t length, uint8_t *output, uint32_t *out_len);
/**
 * @brief Decode one PEM certificate to DER.
 *
 * @details Only the first certificate is decoded: a bundle with several certificates is rejected
 *          because the text must end with a single end banner. The decoded bytes are not parsed as
 *          a certificate.
 *
 * @param[in] data PEM text. Must start with the line -----BEGIN CERTIFICATE----- (no
 *         leading white space or other text) and end with -----END CERTIFICATE-----;
 *         trailing white space after the end banner is ignored. A NUL terminator is not
 *         required.
 * @param[in] length Length of data in bytes.
 * @param[out] output Receives the DER bytes. Caller-allocated; must hold at least length
 *         bytes (the decoded DER is always shorter than the PEM text). Must not overlap
 *         data.
 * @param[out] out_len Receives the DER length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_INVALID_PARAM when a pointer is
 *         NULL or length is 0. NOXTLS_RETURN_BAD_DATA when a banner is missing or the
 *         Base64 body does not decode.
 */
noxtls_return_t noxtls_certificate_pem_to_der(const uint8_t * data, uint32_t length, uint8_t * output, uint32_t * out_len);

#ifdef __cplusplus
}
#endif

#endif
