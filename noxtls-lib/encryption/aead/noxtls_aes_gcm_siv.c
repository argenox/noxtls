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
* File:    noxtls_aes_gcm_siv.c
* Summary: AES-GCM-SIV (RFC 8452)
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */

#include <stddef.h>
#include "noxtls_aes_gcm_siv.h"

#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_GCM_SIV

#include "noxtls_block128.h"
#include "noxtls_ghash.h"
#include "common/noxtls_ct.h"

/** Per-call working state, so one wipe clears it. */
typedef struct
{
    noxtls_block_key_t enc;
    noxtls_ghash_key_t hash;
    uint8_t s[NOXTLS_BLOCK128_BYTES];   /* POLYVAL state, byte reversed */
} gcm_siv_work_t;

static void gcm_siv_reverse(uint8_t *out, const uint8_t *in)
{
    uint32_t i;

    for (i = 0U; i < NOXTLS_BLOCK128_BYTES; i += 1U) {
        out[i] = in[NOXTLS_BLOCK128_BYTES - 1U - i];
    }
}

/**
 * @brief Derive the message authentication and encryption keys (section 4)
 *        and set up POLYVAL through GHASH (appendix A).
 */
static noxtls_return_t gcm_siv_setup(gcm_siv_work_t *w, const uint8_t *key, uint32_t key_len,
                                     const uint8_t *nonce)
{
    noxtls_block_key_t kdk;
    uint8_t block[NOXTLS_BLOCK128_BYTES];
    uint8_t out[NOXTLS_BLOCK128_BYTES];
    uint8_t derived[48];
    uint8_t h[NOXTLS_BLOCK128_BYTES];
    uint32_t count;
    uint32_t i;
    noxtls_return_t rc;

    if ((key_len != 16U) && (key_len != 32U)) {
        return NOXTLS_RETURN_INVALID_KEY_SIZE;
    }
    count = 2U + (key_len / 8U);
    noxtls_secure_zero(derived, sizeof(derived));
    rc = noxtls_block_key_init(&kdk, NOXTLS_CIPHER_AES, key, key_len);
    for (i = 0U; (i < count) && (rc == NOXTLS_RETURN_SUCCESS); i += 1U) {
        noxtls_secure_zero(block, sizeof(block));
        block[0] = (uint8_t)i;
        noxtls_copy_u8(&block[4], 12U, nonce, 12U);
        rc = noxtls_block_encrypt(&kdk, block, out);
        noxtls_copy_u8(&derived[8U * i], 8U, out, 8U);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        uint8_t lsb;

        /* H_ghash = mulX_GHASH(ByteReverse(auth key)) */
        gcm_siv_reverse(h, derived);
        lsb = (uint8_t)(h[15] & 1U);
        for (i = NOXTLS_BLOCK128_BYTES - 1U; i > 0U; i -= 1U) {
            h[i] = (uint8_t)(((uint32_t)h[i] >> 1U) | ((uint32_t)h[i - 1U] << 7U));
        }
        h[0] = (uint8_t)(((uint32_t)h[0] >> 1U) ^ ((0U - (uint32_t)lsb) & 0xE1U));
        noxtls_ghash_key_init(&w->hash, h);
        rc = noxtls_block_key_init(&w->enc, NOXTLS_CIPHER_AES, &derived[16], key_len);
    }
    noxtls_secure_zero(&kdk, sizeof(kdk));
    noxtls_secure_zero(out, sizeof(out));
    noxtls_secure_zero(derived, sizeof(derived));
    noxtls_secure_zero(h, sizeof(h));
    return rc;
}

/** @brief POLYVAL over @p data, zero padded to whole blocks. */
static void gcm_siv_polyval(gcm_siv_work_t *w, const uint8_t *data, uint32_t len)
{
    uint8_t block[NOXTLS_BLOCK128_BYTES];
    uint8_t rev[NOXTLS_BLOCK128_BYTES];
    uint32_t off = 0U;

    while (off < len) {
        const uint32_t take = ((len - off) < NOXTLS_BLOCK128_BYTES) ? (len - off) : NOXTLS_BLOCK128_BYTES;

        noxtls_secure_zero(block, sizeof(block));
        noxtls_copy_u8(block, sizeof(block), &data[off], take);
        gcm_siv_reverse(rev, block);
        noxtls_block_xor(w->s, w->s, rev, NOXTLS_BLOCK128_BYTES);
        noxtls_ghash_mul(w->s, &w->hash);
        off += take;
    }
    noxtls_secure_zero(block, sizeof(block));
    noxtls_secure_zero(rev, sizeof(rev));
}

/** @brief Tag over AAD and plaintext (section 4). */
static noxtls_return_t gcm_siv_tag(gcm_siv_work_t *w, const uint8_t *nonce,
                                   const uint8_t *aad, uint32_t aad_len,
                                   const uint8_t *plaintext, uint32_t len, uint8_t *tag)
{
    uint8_t lengths[NOXTLS_BLOCK128_BYTES];
    uint8_t s[NOXTLS_BLOCK128_BYTES];
    uint32_t i;
    noxtls_return_t rc;

    noxtls_secure_zero(w->s, sizeof(w->s));
    gcm_siv_polyval(w, aad, aad_len);
    gcm_siv_polyval(w, plaintext, len);
    for (i = 0U; i < 8U; i += 1U) {
        lengths[i] = (uint8_t)(((uint64_t)aad_len * 8U) >> (8U * i));
        lengths[8U + i] = (uint8_t)(((uint64_t)len * 8U) >> (8U * i));
    }
    gcm_siv_polyval(w, lengths, NOXTLS_BLOCK128_BYTES);
    gcm_siv_reverse(s, w->s);
    noxtls_block_xor(s, s, nonce, NOXTLS_AES_GCM_SIV_NONCE_BYTES);
    s[15] &= 0x7FU;
    rc = noxtls_block_encrypt(&w->enc, s, tag);
    noxtls_secure_zero(s, sizeof(s));
    return rc;
}

/** @brief CTR with a 32-bit little-endian counter in the first four bytes. */
static noxtls_return_t gcm_siv_ctr(const gcm_siv_work_t *w, const uint8_t *tag,
                                   const uint8_t *in, uint8_t *out, uint32_t len)
{
    uint8_t ctr[NOXTLS_BLOCK128_BYTES];
    uint8_t ks[NOXTLS_BLOCK128_BYTES];
    uint32_t off = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    noxtls_copy_u8(ctr, sizeof(ctr), tag, sizeof(ctr));
    ctr[15] |= 0x80U;
    while ((off < len) && (rc == NOXTLS_RETURN_SUCCESS)) {
        const uint32_t take = ((len - off) < NOXTLS_BLOCK128_BYTES) ? (len - off) : NOXTLS_BLOCK128_BYTES;

        rc = noxtls_block_encrypt(&w->enc, ctr, ks);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            uint32_t i;
            uint32_t carry = 1U;

            noxtls_block_xor(&out[off], &in[off], ks, take);
            off += take;
            for (i = 0U; i < 4U; i += 1U) {
                const uint32_t sum = (uint32_t)ctr[i] + carry;

                ctr[i] = (uint8_t)sum;
                carry = sum >> 8U;
            }
        }
    }
    noxtls_secure_zero(ks, sizeof(ks));
    return rc;
}

static noxtls_return_t gcm_siv_args(const uint8_t *key, const uint8_t *nonce,
                                    const uint8_t *aad, uint32_t aad_len,
                                    const uint8_t *in, const uint8_t *out, uint32_t len,
                                    const uint8_t *tag)
{
    if ((key == NULL) || (nonce == NULL) || (tag == NULL) || ((aad == NULL) && (aad_len > 0U)) ||
        (((in == NULL) || (out == NULL)) && (len > 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_aes_gcm_siv_encrypt(const uint8_t *key, uint32_t key_len, const uint8_t *nonce,
                                           const uint8_t *aad, uint32_t aad_len,
                                           const uint8_t *plaintext, uint32_t len,
                                           uint8_t *ciphertext, uint8_t *tag)
{
    gcm_siv_work_t w;
    uint8_t t[NOXTLS_BLOCK128_BYTES];
    noxtls_return_t rc = gcm_siv_args(key, nonce, aad, aad_len, plaintext, ciphertext, len, tag);

    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    noxtls_secure_zero(&w, sizeof(w));
    rc = gcm_siv_setup(&w, key, key_len, nonce);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = gcm_siv_tag(&w, nonce, aad, aad_len, plaintext, len, t);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = gcm_siv_ctr(&w, t, plaintext, ciphertext, len);
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            noxtls_copy_u8(tag, NOXTLS_AES_GCM_SIV_TAG_BYTES, t, sizeof(t));
        } else {
            noxtls_secure_zero(ciphertext, (size_t)len);
            noxtls_secure_zero(tag, NOXTLS_AES_GCM_SIV_TAG_BYTES);
        }
    }
    noxtls_secure_zero(&w, sizeof(w));
    noxtls_secure_zero(t, sizeof(t));
    return rc;
}

noxtls_return_t noxtls_aes_gcm_siv_decrypt(const uint8_t *key, uint32_t key_len, const uint8_t *nonce,
                                           const uint8_t *aad, uint32_t aad_len,
                                           const uint8_t *ciphertext, uint32_t len,
                                           const uint8_t *tag, uint8_t *plaintext)
{
    gcm_siv_work_t w;
    uint8_t expected[NOXTLS_BLOCK128_BYTES];
    noxtls_return_t rc = gcm_siv_args(key, nonce, aad, aad_len, ciphertext, plaintext, len, tag);

    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    noxtls_secure_zero(&w, sizeof(w));
    rc = gcm_siv_setup(&w, key, key_len, nonce);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = gcm_siv_ctr(&w, tag, ciphertext, plaintext, len);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = gcm_siv_tag(&w, nonce, aad, aad_len, plaintext, len, expected);
        }
        int matched = (rc == NOXTLS_RETURN_SUCCESS) ? 1 : 0;
        if(matched != 0) {
            matched = (noxtls_secret_memcmp(expected, tag, sizeof(expected)) != 0) ? 1 : 0;
        }
        if(matched != 0) {
            rc = NOXTLS_RETURN_BAD_DATA;
        }
        if (rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(plaintext, (size_t)len);
        }
    }
    noxtls_secure_zero(&w, sizeof(w));
    noxtls_secure_zero(expected, sizeof(expected));
    return rc;
}

#endif /* NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_GCM_SIV */
