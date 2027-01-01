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
* File:    noxtls_block128.c
* Summary: Prepared key of a 128-bit block cipher, and CMAC/OMAC over it
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */

#include <stddef.h>
#include "noxtls_block128.h"
#include "common/noxtls_ct.h"

#if NOXTLS_AEAD_HAVE_BLOCK128

#if NOXTLS_FEATURE_AES
#include "noxtls_aes_internal.h"
#endif
#if NOXTLS_AEAD_HAVE_CAMELLIA
#include "noxtls_camellia_internal.h"
#endif

#if NOXTLS_FEATURE_AES
/**
 * @brief Expand an AES key of 16, 24 or 32 bytes.
 */
static noxtls_return_t block_key_init_aes(noxtls_block_key_t *bk, const uint8_t *key, uint32_t key_len)
{
    if ((key_len != 16U) && (key_len != 24U) && (key_len != 32U)) {
        return NOXTLS_RETURN_INVALID_KEY_SIZE;
    }
    return noxtls_aes_prepare_context(&bk->u.aes, key, (noxtls_aes_type_t)((key_len - 16U) / 8U));
}
#endif

noxtls_return_t noxtls_block_key_init(noxtls_block_key_t *bk, noxtls_cipher_id_t cipher,
                                      const uint8_t *key, uint32_t key_len)
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if ((bk == NULL) || (key == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_secure_zero(bk, sizeof(*bk));

    switch (cipher) {
#if NOXTLS_FEATURE_AES
    case NOXTLS_CIPHER_AES:
        rc = block_key_init_aes(bk, key, key_len);
        break;
#endif
#if NOXTLS_AEAD_HAVE_ARIA
    case NOXTLS_CIPHER_ARIA:
        if ((key_len != 16U) && (key_len != 24U) && (key_len != 32U)) {
            rc = NOXTLS_RETURN_INVALID_KEY_SIZE;
        } else {
            rc = noxtls_aria_set_encrypt_key(key, (noxtls_aria_type_t)((key_len - 16U) / 8U), &bk->u.aria);
        }
        break;
#endif
#if NOXTLS_AEAD_HAVE_CAMELLIA
    case NOXTLS_CIPHER_CAMELLIA:
        if ((key_len != 16U) && (key_len != 24U) && (key_len != 32U)) {
            rc = NOXTLS_RETURN_INVALID_KEY_SIZE;
        } else {
            bk->u.camellia.type = (noxtls_camellia_type_t)((key_len - 16U) / 8U);
            rc = noxtls_camellia_key_schedule(key, bk->u.camellia.kw, bk->u.camellia.ke,
                                              bk->u.camellia.k, bk->u.camellia.type);
        }
        break;
#endif
#if NOXTLS_FEATURE_SM4
    case NOXTLS_CIPHER_SM4:
        rc = (key_len == NOXTLS_SM4_KEY_BYTES) ? noxtls_sm4_set_key(&bk->u.sm4, key)
                                              : NOXTLS_RETURN_INVALID_KEY_SIZE;
        break;
#endif
    default:
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
        break;
    }

    if (rc == NOXTLS_RETURN_SUCCESS) {
        bk->cipher = cipher;
    } else {
        noxtls_secure_zero(bk, sizeof(*bk));
    }
    return rc;
}

noxtls_return_t noxtls_block_encrypt(const noxtls_block_key_t *bk, const uint8_t *in, uint8_t *out)
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_INITIALIZED;

    if ((bk == NULL) || (in == NULL) || (out == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    switch (bk->cipher) {
#if NOXTLS_FEATURE_AES
    case NOXTLS_CIPHER_AES:
        rc = noxtls_aes_encrypt_block_ctx_internal(&bk->u.aes, in, out);
        break;
#endif
#if NOXTLS_AEAD_HAVE_ARIA
    case NOXTLS_CIPHER_ARIA:
        noxtls_aria_encrypt_block(&bk->u.aria, in, out);
        rc = NOXTLS_RETURN_SUCCESS;
        break;
#endif
#if NOXTLS_AEAD_HAVE_CAMELLIA
    case NOXTLS_CIPHER_CAMELLIA:
        rc = noxtls_camellia_encrypt_block_scheduled(bk->u.camellia.kw, bk->u.camellia.ke,
                                                     bk->u.camellia.k, bk->u.camellia.type, in, out);
        break;
#endif
#if NOXTLS_FEATURE_SM4
    case NOXTLS_CIPHER_SM4:
        rc = noxtls_sm4_encrypt_block(&bk->u.sm4, in, out);
        break;
#endif
    default:
        rc = NOXTLS_RETURN_NOT_INITIALIZED;
        break;
    }
    return rc;
}

void noxtls_block_xor(uint8_t *out, const uint8_t *a, const uint8_t *b, uint32_t len)
{
    uint32_t i;

    for (i = 0U; i < len; i += 1U) {
        out[i] = (uint8_t)(a[i] ^ b[i]);
    }
}

void noxtls_block_dbl(uint8_t *block)
{
    uint32_t i;
    uint8_t carry = (uint8_t)(block[0] >> 7U);

    for (i = 0U; i < (NOXTLS_BLOCK128_BYTES - 1U); i += 1U) {
        block[i] = (uint8_t)(((uint32_t)block[i] << 1U) | ((uint32_t)block[i + 1U] >> 7U));
    }
    block[15] = (uint8_t)(((uint32_t)block[15] << 1U) ^ ((0U - (uint32_t)carry) & 0x87U));
}

#if NOXTLS_FEATURE_AES_SIV || NOXTLS_FEATURE_AES_EAX
void noxtls_omac_init(noxtls_omac_t *omac, const noxtls_block_key_t *bk)
{
    noxtls_secure_zero(omac, sizeof(*omac));
    omac->bk = bk;
}

noxtls_return_t noxtls_omac_update(noxtls_omac_t *omac, const uint8_t *data, uint32_t len)
{
    uint32_t i;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if ((omac == NULL) || ((data == NULL) && (len > 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    for (i = 0U; (i < len) && (rc == NOXTLS_RETURN_SUCCESS); i += 1U) {
        /* A full buffer is only chained once more data follows: the last
         * block gets a subkey in final(). */
        if (omac->fill == NOXTLS_BLOCK128_BYTES) {
            noxtls_block_xor(omac->state, omac->state, omac->last, NOXTLS_BLOCK128_BYTES);
            rc = noxtls_block_encrypt(omac->bk, omac->state, omac->state);
            omac->fill = 0U;
        }
        omac->last[omac->fill] = data[i];
        omac->fill += 1U;
    }
    return rc;
}

noxtls_return_t noxtls_omac_final(noxtls_omac_t *omac, uint8_t *mac)
{
    uint8_t subkey[NOXTLS_BLOCK128_BYTES];
    noxtls_return_t rc;

    if ((omac == NULL) || (mac == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_secure_zero(subkey, sizeof(subkey));
    rc = noxtls_block_encrypt(omac->bk, subkey, subkey);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_block_dbl(subkey);
        if (omac->fill < NOXTLS_BLOCK128_BYTES) {
            uint32_t i;
            noxtls_block_dbl(subkey);
            omac->last[omac->fill] = 0x80U;
            for (i = omac->fill + 1U; i < NOXTLS_BLOCK128_BYTES; i += 1U) {
                omac->last[i] = 0U;
            }
        }
        noxtls_block_xor(omac->state, omac->state, omac->last, NOXTLS_BLOCK128_BYTES);
        noxtls_block_xor(omac->state, omac->state, subkey, NOXTLS_BLOCK128_BYTES);
        rc = noxtls_block_encrypt(omac->bk, omac->state, mac);
    }
    noxtls_secure_zero(subkey, sizeof(subkey));
    noxtls_secure_zero(omac, sizeof(*omac));
    return rc;
}
#endif

#endif /* NOXTLS_AEAD_HAVE_BLOCK128 */
