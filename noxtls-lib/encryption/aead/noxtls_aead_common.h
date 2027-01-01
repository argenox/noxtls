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
* File:    noxtls_aead_common.h
* Summary: Definitions shared by the AEAD modes and the 128-bit block cipher
*          abstraction they run on
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */
/** @{ */

#ifndef NOXTLS_AEAD_COMMON_H_
#define NOXTLS_AEAD_COMMON_H_

#include <stdint.h>
#include "noxtls_common.h"
#include "noxtls_config.h"

/* Which modules this configuration needs (derived, not user settings). */
#define NOXTLS_AEAD_HAVE_AES_GCM_CORE (NOXTLS_FEATURE_AEAD_STREAMING && NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_GCM)
#define NOXTLS_AEAD_HAVE_AES_CCM_CORE (NOXTLS_FEATURE_AEAD_STREAMING && NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_CCM)
#define NOXTLS_AEAD_HAVE_ARIA (NOXTLS_FEATURE_ARIA_CAMELLIA_AEAD && NOXTLS_FEATURE_ARIA)
#define NOXTLS_AEAD_HAVE_CAMELLIA (NOXTLS_FEATURE_ARIA_CAMELLIA_AEAD && NOXTLS_FEATURE_CAMELLIA)
#define NOXTLS_AEAD_HAVE_GCM (NOXTLS_AEAD_HAVE_AES_GCM_CORE || NOXTLS_AEAD_HAVE_ARIA || \
                              NOXTLS_AEAD_HAVE_CAMELLIA || NOXTLS_FEATURE_SM4)
#define NOXTLS_AEAD_HAVE_CCM (NOXTLS_AEAD_HAVE_AES_CCM_CORE || NOXTLS_AEAD_HAVE_ARIA || \
                              NOXTLS_AEAD_HAVE_CAMELLIA || NOXTLS_FEATURE_SM4)
#define NOXTLS_AEAD_HAVE_BLOCK128 (NOXTLS_AEAD_HAVE_GCM || NOXTLS_AEAD_HAVE_CCM || \
                                   (NOXTLS_FEATURE_AES && (NOXTLS_FEATURE_AES_SIV || NOXTLS_FEATURE_AES_EAX || \
                                    NOXTLS_FEATURE_AES_GCM_SIV || NOXTLS_FEATURE_AES_OCB)))

#ifdef __cplusplus
extern "C" {
#endif

/** Direction of an incremental AEAD operation. */
typedef uint32_t noxtls_aead_dir_t;
/** Encrypt and produce a tag. */
#define NOXTLS_AEAD_ENCRYPT             ((noxtls_aead_dir_t)0U)
/**
 * Verified decryption. Every output pointer passed to update() must continue
 * where the previous one ended (one contiguous buffer, which may be the input
 * buffer). The bytes in it are not authentic until verify_finish() returns
 * NOXTLS_RETURN_SUCCESS: do not read or act on them before that. On a tag
 * mismatch, on any error and on abort the whole region is wiped.
 */
#define NOXTLS_AEAD_DECRYPT             ((noxtls_aead_dir_t)1U)
/**
 * UNVERIFIED STREAMING decryption. Output may go to any buffers and the
 * library cannot take it back: the caller receives plaintext before it has
 * been authenticated and must itself discard everything derived from it when
 * verify_finish() fails. Use only when the data does not fit in one buffer and
 * the consumer can be rolled back (for example a staged firmware image that is
 * not activated before the tag is checked).
 */
#define NOXTLS_AEAD_DECRYPT_UNVERIFIED  ((noxtls_aead_dir_t)2U)

/** Block cipher selector for the 128-bit block modes (GCM, CCM, GMAC). */
typedef uint32_t noxtls_cipher_id_t;
#define NOXTLS_CIPHER_AES       ((noxtls_cipher_id_t)1U)  /**< AES, key 16/24/32 bytes. */
#define NOXTLS_CIPHER_ARIA      ((noxtls_cipher_id_t)2U)  /**< ARIA, key 16/24/32 bytes. */
#define NOXTLS_CIPHER_CAMELLIA  ((noxtls_cipher_id_t)3U)  /**< Camellia, key 16/24/32 bytes. */
#define NOXTLS_CIPHER_SM4       ((noxtls_cipher_id_t)4U)  /**< SM4, key 16 bytes. */

/** Caller-owned output region of a verified decryption (internal state). */
typedef struct
{
    uint8_t *base;  /**< First output byte, NULL until the first data update. */
    uint32_t len;   /**< Bytes written so far. */
} noxtls_aead_sink_t;

/**
 * @brief Account for @p len output bytes at @p out (internal helper).
 *
 * @return NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_INVALID_PARAM when a
 *         verified decryption is given a non-contiguous output pointer or the
 *         total would not fit in 32 bits.
 */
noxtls_return_t noxtls_aead_sink_add(noxtls_aead_sink_t *sink, noxtls_aead_dir_t dir,
                                     uint8_t *out, uint32_t len);

/** @brief Wipe the region collected by noxtls_aead_sink_add() (internal helper). */
void noxtls_aead_sink_wipe(noxtls_aead_sink_t *sink);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_AEAD_COMMON_H_ */

/** @} */
