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
* File:    noxtls_siphash.h
* Summary: SipHash-2-4
*
*****************************************************************************/

/**
 * @file noxtls_siphash.h
 * @brief SipHash-2-4 with a 64-bit tag (Aumasson and Bernstein, 2012).
 *
 * A short-input keyed PRF for hash tables and lightweight message
 * authentication. A 64-bit tag is not a substitute for HMAC or CMAC.
 */

#ifndef NOXTLS_SIPHASH_H_
#define NOXTLS_SIPHASH_H_

#include <stdint.h>

#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NOXTLS_SIPHASH_KEY_SIZE (16U)
#define NOXTLS_SIPHASH_TAG_SIZE (8U)

/**
 * @brief SipHash-2-4 of @p data.
 *
 * @param[in]  key      16-byte key.
 * @param[in]  data     Message (may be NULL when data_len is 0).
 * @param[in]  data_len Message length.
 * @param[out] tag      8 bytes, the 64-bit result in little-endian order.
 */
noxtls_return_t noxtls_siphash24(const uint8_t key[NOXTLS_SIPHASH_KEY_SIZE],
                                 const uint8_t *data, uint32_t data_len,
                                 uint8_t tag[NOXTLS_SIPHASH_TAG_SIZE]);

/** @brief Known-answer test (15-byte vector from appendix A of the SipHash paper). */
noxtls_return_t noxtls_siphash_self_test(void);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_SIPHASH_H_ */
