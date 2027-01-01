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
* File:    noxtls_utility.h
* Summary: NoxTLS Utility Definitions
*
*****************************************************************************/

/**
 * @defgroup noxtls_utility Utility
 * @brief File I/O and Base64 encoding/decoding.
 * @addtogroup noxtls
 */
/** @{ */

#ifndef NOXTLS_UTILITY_H
#define NOXTLS_UTILITY_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @note On success, *buffer is allocated with noxtls_malloc; free with noxtls_free. */
extern int noxtls_load_file(const uint8_t * filename, uint8_t ** buffer);
/** @note On success, *buffer is allocated with noxtls_malloc; free with noxtls_free. */
extern int noxtls_load_text_file(const uint8_t * filename, uint8_t ** buffer);
/** @note The write functions return the number of bytes written, or -1 when the file
 *  cannot be opened or a write, flush or close fails; the file may then be incomplete. */
extern int noxtls_write_text_file(const uint8_t * filename, const uint8_t * buffer, uint32_t len);
extern int noxtls_write_file(const uint8_t * filename, const uint8_t * buffer, uint32_t len);

#ifdef __cplusplus
}
#endif

/** @} */

#endif
