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
* File:    noxtls_der_read.h
* Summary: Strict DER TLV reader shared by the certificate modules
*
*****************************************************************************/

/** @addtogroup noxtls_certs */
/** @{ */

#ifndef NOXTLS_DER_READ_H_
#define NOXTLS_DER_READ_H_

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Read one strict DER TLV (single-octet tag, minimal definite length).
 *
 * @param[in,out] ptr Cursor; advanced past the element on success.
 * @param[in] end One past the last readable octet.
 * @param[out] tag_out Tag octet (may be NULL).
 * @param[out] val_out Contents (may be NULL).
 * @param[out] val_len_out Contents length (may be NULL).
 * @param[out] tlv_start_out Start of the element (may be NULL).
 * @param[out] tlv_len_out Length of the whole element (may be NULL).
 * @return 1 on success, 0 on a truncated or non-DER element.
 */
int noxtls_der_next(const uint8_t **ptr, const uint8_t *end, uint8_t *tag_out,
                    const uint8_t **val_out, uint32_t *val_len_out,
                    const uint8_t **tlv_start_out, uint32_t *tlv_len_out);

/**
 * @brief Read one element that must carry @p tag.
 *
 * @param[in,out] ptr Ptr.
 * @param[in] end Pointer one past the end of the input buffer.
 * @param[in] tag Tag.
 * @param[out] val_out Val out.
 * @param[out] val_len_out Val length out.
 * @return 1 on success, 0 otherwise (the cursor may have advanced).
 */
int noxtls_der_expect(const uint8_t **ptr, const uint8_t *end, uint8_t tag,
                      const uint8_t **val_out, uint32_t *val_len_out);

/**
 * @brief 1 when the two octet strings have the same length and contents.
 *
 * @param[in] a A.
 * @param[in] a_len A length.
 * @param[in] b B.
 * @param[in] b_len B length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_der_equal(const uint8_t *a, uint32_t a_len, const uint8_t *b, uint32_t b_len);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_DER_READ_H_ */

/** @} */
