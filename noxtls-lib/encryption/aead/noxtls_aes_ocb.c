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
* File:    noxtls_aes_ocb.c
* Summary: AES-OCB3 (RFC 7253)
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */

#include <stddef.h>
#include "noxtls_aes_ocb.h"

#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_OCB

#include "noxtls_block128.h"
#include "noxtls_aes_internal.h"
#include "common/noxtls_ct.h"

/** Per-call working state, so one wipe clears it. */
typedef struct
{
    noxtls_block_key_t bk;
    uint8_t l_star[NOXTLS_BLOCK128_BYTES];
    uint8_t l_dollar[NOXTLS_BLOCK128_BYTES];
    uint8_t offset[NOXTLS_BLOCK128_BYTES];
    uint8_t checksum[NOXTLS_BLOCK128_BYTES];
    uint8_t sum[NOXTLS_BLOCK128_BYTES];     /* HASH(K, A) */
    uint8_t tmp[NOXTLS_BLOCK128_BYTES];
} ocb_work_t;

/** @brief offset ^= L_{ntz(i)}, computing L on the fly (no table). */
static void ocb_offset_step(ocb_work_t *w, uint32_t i)
{
    uint8_t l[NOXTLS_BLOCK128_BYTES];
    uint32_t n = i;

    noxtls_copy_u8(l, sizeof(l), w->l_dollar, sizeof(l));
    noxtls_block_dbl(l); /* L_0 */
    while ((n & 1U) == 0U) {
        noxtls_block_dbl(l);
        n >>= 1U;
    }
    noxtls_block_xor(w->offset, w->offset, l, NOXTLS_BLOCK128_BYTES);
    noxtls_secure_zero(l, sizeof(l));
}

/** @brief HASH(K, A) of section 4.1 into w->sum. */
static noxtls_return_t ocb_hash(ocb_work_t *w, const uint8_t *aad, uint32_t aad_len)
{
    const uint32_t full = aad_len / NOXTLS_BLOCK128_BYTES;
    const uint32_t rest = aad_len % NOXTLS_BLOCK128_BYTES;
    uint32_t i;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    noxtls_secure_zero(w->offset, sizeof(w->offset));
    noxtls_secure_zero(w->sum, sizeof(w->sum));
    for (i = 1U; (i <= full) && (rc == NOXTLS_RETURN_SUCCESS); i += 1U) {
        ocb_offset_step(w, i);
        noxtls_block_xor(w->tmp, &aad[(i - 1U) * NOXTLS_BLOCK128_BYTES], w->offset, NOXTLS_BLOCK128_BYTES);
        rc = noxtls_block_encrypt(&w->bk, w->tmp, w->tmp);
        noxtls_block_xor(w->sum, w->sum, w->tmp, NOXTLS_BLOCK128_BYTES);
    }
    if ((rc == NOXTLS_RETURN_SUCCESS) && (rest > 0U)) {
        noxtls_block_xor(w->offset, w->offset, w->l_star, NOXTLS_BLOCK128_BYTES);
        noxtls_secure_zero(w->tmp, sizeof(w->tmp));
        noxtls_copy_u8(w->tmp, sizeof(w->tmp), &aad[full * NOXTLS_BLOCK128_BYTES], rest);
        w->tmp[rest] = 0x80U;
        noxtls_block_xor(w->tmp, w->tmp, w->offset, NOXTLS_BLOCK128_BYTES);
        rc = noxtls_block_encrypt(&w->bk, w->tmp, w->tmp);
        noxtls_block_xor(w->sum, w->sum, w->tmp, NOXTLS_BLOCK128_BYTES);
    }
    return rc;
}

/** @brief Offset_0 from the nonce (section 4.2). */
static noxtls_return_t ocb_initial_offset(ocb_work_t *w, const uint8_t *nonce, uint32_t nonce_len,
                                          uint32_t tag_len)
{
    uint8_t n[NOXTLS_BLOCK128_BYTES];
    uint8_t stretch[NOXTLS_BLOCK128_BYTES + 8U];
    uint32_t bottom;
    uint32_t i;
    noxtls_return_t rc;

    noxtls_secure_zero(n, sizeof(n));
    n[0] = (uint8_t)(((tag_len * 8U) % 128U) << 1U);
    n[15U - nonce_len] |= 1U;
    noxtls_copy_u8(&n[NOXTLS_BLOCK128_BYTES - nonce_len], nonce_len, nonce, nonce_len);
    bottom = (uint32_t)n[15] & 0x3FU;
    n[15] &= 0xC0U;

    rc = noxtls_block_encrypt(&w->bk, n, stretch);
    for (i = 0U; i < 8U; i += 1U) {
        stretch[NOXTLS_BLOCK128_BYTES + i] = (uint8_t)(stretch[i] ^ stretch[i + 1U]);
    }
    for (i = 0U; i < NOXTLS_BLOCK128_BYTES; i += 1U) {
        const uint32_t byte = i + (bottom / 8U);
        const uint32_t bit = bottom % 8U;
        uint32_t v = (uint32_t)stretch[byte] << bit;

        if (bit != 0U) {
            v |= (uint32_t)stretch[byte + 1U] >> (8U - bit);
        }
        w->offset[i] = (uint8_t)v;
    }
    noxtls_secure_zero(stretch, sizeof(stretch));
    return rc;
}

/** @brief Process the message, leaving the full tag in w->tmp. */
static noxtls_return_t ocb_message(ocb_work_t *w, const uint8_t *in, uint8_t *out, uint32_t len,
                                   uint32_t decrypt)
{
    const uint32_t full = len / NOXTLS_BLOCK128_BYTES;
    const uint32_t rest = len % NOXTLS_BLOCK128_BYTES;
    uint32_t i;
    uint32_t j;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    noxtls_secure_zero(w->checksum, sizeof(w->checksum));
    for (i = 1U; (i <= full) && (rc == NOXTLS_RETURN_SUCCESS); i += 1U) {
        const uint32_t pos = (i - 1U) * NOXTLS_BLOCK128_BYTES;

        ocb_offset_step(w, i);
        if (decrypt == 0U) {
            noxtls_block_xor(w->checksum, w->checksum, &in[pos], NOXTLS_BLOCK128_BYTES);
        }
        noxtls_block_xor(w->tmp, &in[pos], w->offset, NOXTLS_BLOCK128_BYTES);
        rc = (decrypt == 0U) ? noxtls_block_encrypt(&w->bk, w->tmp, w->tmp)
                             : noxtls_aes_decrypt_block_ctx_internal(&w->bk.u.aes, w->tmp, w->tmp);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            noxtls_block_xor(&out[pos], w->tmp, w->offset, NOXTLS_BLOCK128_BYTES);
            if (decrypt != 0U) {
                noxtls_block_xor(w->checksum, w->checksum, &out[pos], NOXTLS_BLOCK128_BYTES);
            }
        }
    }
    if ((rc == NOXTLS_RETURN_SUCCESS) && (rest > 0U)) {
        const uint32_t pos = full * NOXTLS_BLOCK128_BYTES;

        noxtls_block_xor(w->offset, w->offset, w->l_star, NOXTLS_BLOCK128_BYTES);
        rc = noxtls_block_encrypt(&w->bk, w->offset, w->tmp);
        for (j = 0U; (j < rest) && (rc == NOXTLS_RETURN_SUCCESS); j += 1U) {
            const uint8_t src = in[pos + j];
            const uint8_t dst = (uint8_t)(src ^ w->tmp[j]);

            w->checksum[j] ^= (decrypt == 0U) ? src : dst;
            out[pos + j] = dst;
        }
        w->checksum[rest] ^= 0x80U;
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_block_xor(w->tmp, w->checksum, w->offset, NOXTLS_BLOCK128_BYTES);
        noxtls_block_xor(w->tmp, w->tmp, w->l_dollar, NOXTLS_BLOCK128_BYTES);
        rc = noxtls_block_encrypt(&w->bk, w->tmp, w->tmp);
        noxtls_block_xor(w->tmp, w->tmp, w->sum, NOXTLS_BLOCK128_BYTES);
    }
    return rc;
}

/** @brief Shared body of both directions; the tag is left in w->tmp. */
static noxtls_return_t ocb_run(ocb_work_t *w, const uint8_t *key, uint32_t key_len,
                               const uint8_t *nonce, uint32_t nonce_len,
                               const uint8_t *aad, uint32_t aad_len,
                               const uint8_t *in, uint8_t *out, uint32_t len,
                               const uint8_t *tag, uint32_t tag_len, uint32_t decrypt)
{
    noxtls_return_t rc;

    if ((key == NULL) || (nonce == NULL) || (tag == NULL) || ((aad == NULL) && (aad_len > 0U)) ||
        (((in == NULL) || (out == NULL)) && (len > 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    if ((nonce_len == 0U) || (nonce_len > 15U) || (tag_len < 8U) || (tag_len > NOXTLS_BLOCK128_BYTES)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    rc = noxtls_block_key_init(&w->bk, NOXTLS_CIPHER_AES, key, key_len);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_block_encrypt(&w->bk, w->l_star, w->l_star); /* E(0^128) */
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_copy_u8(w->l_dollar, sizeof(w->l_dollar), w->l_star, sizeof(w->l_dollar));
        noxtls_block_dbl(w->l_dollar);
        rc = ocb_hash(w, aad, aad_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = ocb_initial_offset(w, nonce, nonce_len, tag_len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = ocb_message(w, in, out, len, decrypt);
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(out, (size_t)len);
    }
    return rc;
}

noxtls_return_t noxtls_aes_ocb_encrypt(const uint8_t *key, uint32_t key_len,
                                       const uint8_t *nonce, uint32_t nonce_len,
                                       const uint8_t *aad, uint32_t aad_len,
                                       const uint8_t *plaintext, uint32_t len,
                                       uint8_t *ciphertext, uint8_t *tag, uint32_t tag_len)
{
    ocb_work_t w;
    noxtls_return_t rc;

    noxtls_secure_zero(&w, sizeof(w));
    rc = ocb_run(&w, key, key_len, nonce, nonce_len, aad, aad_len, plaintext, ciphertext, len,
                 tag, tag_len, 0U);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_copy_u8(tag, tag_len, w.tmp, tag_len);
    }
    noxtls_secure_zero(&w, sizeof(w));
    return rc;
}

noxtls_return_t noxtls_aes_ocb_decrypt(const uint8_t *key, uint32_t key_len,
                                       const uint8_t *nonce, uint32_t nonce_len,
                                       const uint8_t *aad, uint32_t aad_len,
                                       const uint8_t *ciphertext, uint32_t len,
                                       const uint8_t *tag, uint32_t tag_len,
                                       uint8_t *plaintext)
{
    ocb_work_t w;
    noxtls_return_t rc;

    noxtls_secure_zero(&w, sizeof(w));
    rc = ocb_run(&w, key, key_len, nonce, nonce_len, aad, aad_len, ciphertext, plaintext, len,
                 tag, tag_len, 1U);
    int matched = (rc == NOXTLS_RETURN_SUCCESS) ? 1 : 0;
    if(matched != 0) {
        matched = (noxtls_secret_memcmp(w.tmp, tag, (size_t)tag_len) != 0) ? 1 : 0;
    }
    if(matched != 0) {
        noxtls_secure_zero(plaintext, (size_t)len);
        rc = NOXTLS_RETURN_BAD_DATA;
    }
    noxtls_secure_zero(&w, sizeof(w));
    return rc;
}

#endif /* NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_OCB */
