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
* File:    noxtls_chacha20_internal.h
* Summary: Internal ChaCha20 helpers for ChaCha20-Poly1305 AEAD
*
*****************************************************************************/

#ifndef NOXTLS_CHACHA20_INTERNAL_H_
#define NOXTLS_CHACHA20_INTERNAL_H_

#include <stdint.h>
#include "noxtls_chacha20.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Generate block 0 into @p poly_key (first 32 bytes) and advance the
 *        ChaCha20 context to block counter 1 without burning the dead stack.
 *        Caller must follow with noxtls_chacha20_process() or
 *        noxtls_chacha20_wipe_stack_internal().
 */
noxtls_return_t noxtls_chacha20_poly1305_key_noburn_internal(noxtls_chacha20_context_t *ctx,
                                                             uint8_t poly_key[32]);

/**
 * @brief Wipe the dead stack of the ChaCha20 block functions.
 */
void noxtls_chacha20_wipe_stack_internal(void);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_CHACHA20_INTERNAL_H_ */
