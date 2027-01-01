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
* File:    noxtls_aes_eax.c
* Summary: AES-EAX authenticated encryption
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */

#include <stddef.h>
#include "noxtls_aes_eax.h"

#if NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_EAX

#include "noxtls_block128.h"
#include "common/noxtls_ct.h"

/** @brief OMAC^t(data): CMAC over the block [t] followed by the data. */
static noxtls_return_t eax_omac(const noxtls_block_key_t *bk, uint8_t t,
                                const uint8_t *data, uint32_t len, uint8_t *mac)
{
    noxtls_omac_t omac;
    uint8_t prefix[NOXTLS_BLOCK128_BYTES];
    noxtls_return_t rc;

    noxtls_secure_zero(prefix, sizeof(prefix));
    prefix[NOXTLS_BLOCK128_BYTES - 1U] = t;
    noxtls_omac_init(&omac, bk);
    rc = noxtls_omac_update(&omac, prefix, NOXTLS_BLOCK128_BYTES);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_omac_update(&omac, data, len);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_omac_final(&omac, mac);
    }
    noxtls_secure_zero(&omac, sizeof(omac));
    return rc;
}

/** @brief CTR with a full 128-bit big-endian counter. */
static noxtls_return_t eax_ctr(const noxtls_block_key_t *bk, const uint8_t *iv,
                               const uint8_t *in, uint8_t *out, uint32_t len)
{
    uint8_t ctr[NOXTLS_BLOCK128_BYTES];
    uint8_t ks[NOXTLS_BLOCK128_BYTES];
    uint32_t off = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    noxtls_copy_u8(ctr, sizeof(ctr), iv, sizeof(ctr));
    while ((off < len) && (rc == NOXTLS_RETURN_SUCCESS)) {
        const uint32_t take = ((len - off) < NOXTLS_BLOCK128_BYTES) ? (len - off) : NOXTLS_BLOCK128_BYTES;

        rc = noxtls_block_encrypt(bk, ctr, ks);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            uint32_t i = NOXTLS_BLOCK128_BYTES;
            uint32_t carry = 1U;

            noxtls_block_xor(&out[off], &in[off], ks, take);
            off += take;
            while (i > 0U) {
                uint32_t sum;
                i -= 1U;
                sum = (uint32_t)ctr[i] + carry;
                ctr[i] = (uint8_t)sum;
                carry = sum >> 8U;
            }
        }
    }
    noxtls_secure_zero(ks, sizeof(ks));
    return rc;
}

/** @brief Both directions; on decryption @p tag_in is checked before the CTR pass. */
static noxtls_return_t eax_crypt(const uint8_t *key, uint32_t key_len,
                                 const uint8_t *nonce, uint32_t nonce_len,
                                 const uint8_t *aad, uint32_t aad_len,
                                 const uint8_t *in, uint32_t len, uint8_t *out,
                                 uint8_t *tag_out, const uint8_t *tag_in, uint32_t tag_len)
{
    noxtls_block_key_t bk;
    uint8_t n_mac[NOXTLS_BLOCK128_BYTES];
    uint8_t h_mac[NOXTLS_BLOCK128_BYTES];
    uint8_t c_mac[NOXTLS_BLOCK128_BYTES];
    noxtls_return_t rc;

    if ((key == NULL) || (nonce == NULL) || ((aad == NULL) && (aad_len > 0U)) ||
        (((in == NULL) || (out == NULL)) && (len > 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    if ((nonce_len == 0U) || (tag_len < 8U) || (tag_len > NOXTLS_BLOCK128_BYTES)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    rc = noxtls_block_key_init(&bk, NOXTLS_CIPHER_AES, key, key_len);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = eax_omac(&bk, 0U, nonce, nonce_len, n_mac);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = eax_omac(&bk, 1U, aad, aad_len, h_mac);
    }
    if ((rc == NOXTLS_RETURN_SUCCESS) && (tag_out != NULL)) {
        rc = eax_ctr(&bk, n_mac, in, out, len);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = eax_omac(&bk, 2U, out, len, c_mac);
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            noxtls_block_xor(c_mac, c_mac, n_mac, NOXTLS_BLOCK128_BYTES);
            noxtls_block_xor(c_mac, c_mac, h_mac, NOXTLS_BLOCK128_BYTES);
            noxtls_copy_u8(tag_out, tag_len, c_mac, tag_len);
        }
    } else if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = eax_omac(&bk, 2U, in, len, c_mac);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            noxtls_block_xor(c_mac, c_mac, n_mac, NOXTLS_BLOCK128_BYTES);
            noxtls_block_xor(c_mac, c_mac, h_mac, NOXTLS_BLOCK128_BYTES);
            if (noxtls_secret_memcmp(c_mac, tag_in, (size_t)tag_len) != 0) {
                rc = NOXTLS_RETURN_BAD_DATA;
            } else {
                rc = eax_ctr(&bk, n_mac, in, out, len);
            }
        }
    } else {
        /* Error already recorded. */
    }

    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(out, (size_t)len);
        if (tag_out != NULL) {
            noxtls_secure_zero(tag_out, (size_t)tag_len);
        }
    }
    noxtls_secure_zero(&bk, sizeof(bk));
    noxtls_secure_zero(n_mac, sizeof(n_mac));
    noxtls_secure_zero(h_mac, sizeof(h_mac));
    noxtls_secure_zero(c_mac, sizeof(c_mac));
    return rc;
}

noxtls_return_t noxtls_aes_eax_encrypt(const uint8_t *key, uint32_t key_len,
                                       const uint8_t *nonce, uint32_t nonce_len,
                                       const uint8_t *aad, uint32_t aad_len,
                                       const uint8_t *plaintext, uint32_t len,
                                       uint8_t *ciphertext, uint8_t *tag, uint32_t tag_len)
{
    if (tag == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    return eax_crypt(key, key_len, nonce, nonce_len, aad, aad_len, plaintext, len, ciphertext,
                     tag, NULL, tag_len);
}

noxtls_return_t noxtls_aes_eax_decrypt(const uint8_t *key, uint32_t key_len,
                                       const uint8_t *nonce, uint32_t nonce_len,
                                       const uint8_t *aad, uint32_t aad_len,
                                       const uint8_t *ciphertext, uint32_t len,
                                       const uint8_t *tag, uint32_t tag_len,
                                       uint8_t *plaintext)
{
    if (tag == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    return eax_crypt(key, key_len, nonce, nonce_len, aad, aad_len, ciphertext, len, plaintext,
                     NULL, tag, tag_len);
}

#endif /* NOXTLS_FEATURE_AES && NOXTLS_FEATURE_AES_EAX */
