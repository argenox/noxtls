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
* File:    noxtls_der_read.c
* Summary: Strict DER TLV reader shared by the certificate modules
*
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>

#include "noxtls_common.h"
#include "noxtls_der_read.h"
#include "noxtls_ct.h"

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
                    const uint8_t **tlv_start_out, uint32_t *tlv_len_out)
{
    const uint8_t *p = NULL;
    const uint8_t *start = NULL;
    uint8_t tag = 0U;
    uint8_t len_b = 0U;
    uint32_t vlen = 0U;
    ptrdiff_t left = 0;

    if((ptr == NULL) || (*ptr == NULL) || (end == NULL) || (*ptr >= end)) {
        return 0;
    }
    p = *ptr;
    start = p;
    tag = *p;
    p = &p[1];
    if(p >= end) {
        return 0;
    }
    len_b = *p;
    p = &p[1];
    if((len_b & 0x80U) == 0U) {
        vlen = (uint32_t)len_b;
    } else {
        uint8_t nbytes = (uint8_t)(len_b & 0x7FU);
        uint8_t i = 0U;
        left = end - p;
        if((nbytes == 0U) || (nbytes > 4U) || ((size_t)left < (size_t)nbytes)) {
            return 0;
        }
        /* Reject non-minimal DER leading 0x00 in long-form length. */
        if(p[0] == 0x00U) {
            return 0;
        }
        for(i = 0U; i < nbytes; i += 1U) {
            vlen = (vlen << 8U) | (uint32_t)p[i];
        }
        p = &p[nbytes];
        if(vlen < 128U) {
            return 0;
        }
    }
    left = end - p;
    if((size_t)left < (size_t)vlen) {
        return 0;
    }
    if(tag_out != NULL) {
        *tag_out = tag;
    }
    if(val_out != NULL) {
        *val_out = p;
    }
    if(val_len_out != NULL) {
        *val_len_out = vlen;
    }
    p = &p[vlen];
    if(tlv_start_out != NULL) {
        *tlv_start_out = start;
    }
    if(tlv_len_out != NULL) {
        left = p - start;
        *tlv_len_out = (uint32_t)left;
    }
    *ptr = p;
    return 1;
}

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
                      const uint8_t **val_out, uint32_t *val_len_out)
{
    uint8_t got = 0U;

    if(noxtls_der_next(ptr, end, &got, val_out, val_len_out, NULL, NULL) == 0) {
        return 0;
    }
    return (got == tag) ? 1 : 0;
}

/**
 * @brief 1 when the two octet strings have the same length and contents.
 *
 * @param[in] a A.
 * @param[in] a_len A length.
 * @param[in] b B.
 * @param[in] b_len B length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_der_equal(const uint8_t *a, uint32_t a_len, const uint8_t *b, uint32_t b_len)
{
    int matched = ((a != NULL) &&
                   (b != NULL) &&
                   (a_len == b_len)) ? 1 : 0;
    if(matched != 0) {
        matched = (noxtls_ct_memcmp(a, b, (size_t)a_len) == 0) ? 1 : 0;
    }
    return matched;
}
