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
* File:    certificates.h
* Summary: NoxTLS Certificate Definitions
*
*****************************************************************************/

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
 * @brief DER -> PEM ("CERTIFICATE" banners). @p out_max is the capacity of @p output including the NUL terminator; when the PEM text plus NUL does not fit, NOXTLS_RETURN_FAILED is returned and @p output is not written. *out_len receives the PEM length without the NUL.
 *
 * @param[in] data Input data buffer.
 * @param[in] length Length of the input data in bytes.
 * @param[out] output Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_certificate_der_to_pem_ex(const uint8_t *data, uint32_t length, uint8_t *output,
                                                 uint32_t out_max, uint32_t *out_len);
/**
 * @brief DER -> PEM ("CERTIFICATE REQUEST" banners); same contract as noxtls_certificate_der_to_pem_ex().
 *
 * @param[in] data Input data buffer.
 * @param[in] length Length of the input data in bytes.
 * @param[out] output Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_csr_der_to_pem_ex(const uint8_t *data, uint32_t length, uint8_t *output,
                                         uint32_t out_max, uint32_t *out_len);
/**
 * @brief Capacity (PEM text plus NUL) that noxtls_certificate_der_to_pem_ex() needs for @p length DER bytes; 0 when @p length is 0 or too large. PEM is not a fixed multiple of the DER size: short inputs need more than twice their length because of the banners.
 *
 * @param[in] length Length of the input data in bytes.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_certificate_pem_buffer_size(uint32_t length);
/**
 * @brief Legacy unbounded forms (deprecated): @p output must hold the complete PEM text plus NUL (noxtls_certificate_pem_buffer_size(length) bytes for certificates). Prefer the _ex variants, which enforce the capacity.
 *
 * @param[in] data Input data buffer.
 * @param[in] length Length of the input data in bytes.
 * @param[out] output Output buffer.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_certificate_der_to_pem(const uint8_t * data, uint32_t length, uint8_t * output, uint32_t * out_len);
/**
 * @brief Handle CSR DER to PEM.
 *
 * @param[in] data Input data buffer.
 * @param[in] length Length of the input data in bytes.
 * @param[out] output Output buffer.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_csr_der_to_pem(const uint8_t *data, uint32_t length, uint8_t *output, uint32_t *out_len);
/**
 * @brief PEM -> DER. @p output must hold at least @p length bytes (decoded DER is always shorter).
 *
 * @param[in] data Input data buffer.
 * @param[in] length Length of the input data in bytes.
 * @param[out] output Output buffer.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_certificate_pem_to_der(const uint8_t * data, uint32_t length, uint8_t * output, uint32_t * out_len);

/** One PEM block located by noxtls_pem_next(); all pointers reference the scanned buffer. */
typedef struct
{
    const uint8_t *label;   /* text between "-----BEGIN " and "-----" (not NUL-terminated) */
    uint32_t label_len;
    const uint8_t *body;    /* octets between the BEGIN line and the END line, headers included */
    uint32_t body_len;
} noxtls_pem_block_t;

/**
 * @brief Find the next PEM block at or after *offset (text around blocks is ignored) and move *offset past it.
 *
 * @param[in] data Input data buffer.
 * @param[in] length Length of the input data in bytes.
 * @param[in,out] offset Offset.
 * @param[in,out] block Block.
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_FAILED when no further block exists; NOXTLS_RETURN_BAD_DATA for a BEGIN line without a matching END line (*offset then moves past that BEGIN line); NOXTLS_RETURN_NULL.
 */
noxtls_return_t noxtls_pem_next(const uint8_t *data, uint32_t length, uint32_t *offset, noxtls_pem_block_t *block);
/**
 * @brief 1 when the label of @p block equals the NUL-terminated @p label.
 *
 * @param[in] block Block.
 * @param[in] label Label.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_pem_label_is(const noxtls_pem_block_t *block, const uint8_t *label);
/**
 * @brief Base64-decode the body of @p block. Blocks with RFC 1421 headers (legacy encrypted PEM) are rejected with NOXTLS_RETURN_NOT_SUPPORTED. @p out_max of block->body_len always suffices.
 *
 * @param[in] block Block.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_pem_decode(const noxtls_pem_block_t *block, uint8_t *out, uint32_t out_max, uint32_t *out_len);
/**
 * @brief DER -> PEM with the NUL-terminated @p label (at most 40 characters), 64 characters per line, ending with a newline and a NUL. *out_len excludes the NUL. NOXTLS_RETURN_FAILED when @p out_max is too small (nothing is written).
 *
 * @param[in] label Label.
 * @param[in] der Input data buffer.
 * @param[in] der_len Length in bytes.
 * @param[out] out Output buffer.
 * @param[in] out_max Maximum capacity of the output buffer in bytes.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_pem_encode(const uint8_t *label, const uint8_t *der, uint32_t der_len,
                                  uint8_t *out, uint32_t out_max, uint32_t *out_len);
/**
 * @brief Capacity (including NUL) that noxtls_pem_encode() needs; 0 on invalid sizes.
 *
 * @param[in] label_len Label length.
 * @param[in] der_len Length in bytes.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_pem_buffer_size(uint32_t label_len, uint32_t der_len);

#ifdef __cplusplus
}
#endif

#endif

/** @} */
