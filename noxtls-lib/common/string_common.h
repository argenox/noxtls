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
* File:    string_common.c
* Summary: Common String helper functions
*
*****************************************************************************/

/** @addtogroup noxtls_common */
/** @{ */

#ifndef STRING_COMMON_H_
#define STRING_COMMON_H_

#include <stdint.h>
#include <stddef.h>
#include "noxtls_config.h"

#ifdef __cplusplus
extern "C" {
#endif

#define HEX_PAIR_CHARS (2U)
#define HEX_PAIR_BUFFER_LEN (3U)
#define HEX_STRING_STRIDE (2U)
#define HEX_RADIX (16U)
#define HEX_OUTLEN_SHIFT (2U)

/**
 * @brief Parse a NUL-terminated hex string into binary bytes.
 *
 * @details The whole string is validated before anything is written, so on any
 * error the output buffer is untouched. Upper and lower case digits are accepted.
 * @param[in] string NUL-terminated string of hex digit pairs with no separators and no 0x prefix. The length must be even.
 * @param[out] out_buf Caller-allocated buffer that receives the decoded bytes.
 * @param[in] out_length Capacity of out_buf in bytes. Must be at least half the string length.
 * @return Number of bytes written on success. -1 when string or out_buf is NULL, -2 when out_buf is too small, -3 for an odd-length string, -4 when the byte count does not fit in int, -5 when a character is not a hex digit.
 */
extern int noxtls_hex_string_to_bytes(const uint8_t * string, uint8_t * out_buf, size_t out_length);

/**
 * @brief Parse a hex string into bytes without passing an output capacity.
 *
 * @details Calls noxtls_hex_string_to_bytes() with a capacity of half the string
 * length. The function cannot check the real size of output: the caller must
 * guarantee it.
 * @param[in] string NUL-terminated hex string, same format as for noxtls_hex_string_to_bytes().
 * @param[out] output Caller-allocated buffer of at least half the string length in bytes.
 * @return Number of bytes written on success, or the negative error values of noxtls_hex_string_to_bytes(). -1 when string or output is NULL.
 */
extern int noxtls_process_string_to_bytes(const uint8_t *string, uint8_t *output);

/**
 * @brief Print a byte buffer as uppercase hex through noxtls_debug_printf(), followed by a newline.
 *
 * @details Each byte is printed with the X conversion and no zero padding, so a byte
 * below 0x10 prints as one digit. Output appears only when debug printing is
 * compiled in and the debug level is 2: level 1 drops bare hex dumps.
 * @param[in] data Bytes to print. NULL prints nothing.
 * @param[in] len Number of bytes to print. Zero prints nothing.
 */
void noxtls_print_data(const uint8_t * data, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* STRING_COMMON_H_ */
