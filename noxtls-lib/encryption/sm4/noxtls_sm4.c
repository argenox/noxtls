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
* File:    noxtls_sm4.c
* Summary: SM4 block cipher (GB/T 32907-2016) with ECB, CBC and CTR
*
*****************************************************************************/

/** @addtogroup noxtls_encryption */

#include <stddef.h>
#include "noxtls_sm4.h"
#include "common/noxtls_ct.h"

#if NOXTLS_FEATURE_SM4

/** S-box of GB/T 32907. */
static const uint8_t sm4_sbox[256] = {
    0xd6U, 0x90U, 0xe9U, 0xfeU, 0xccU, 0xe1U, 0x3dU, 0xb7U, 0x16U, 0xb6U, 0x14U, 0xc2U, 0x28U, 0xfbU, 0x2cU, 0x05U,
    0x2bU, 0x67U, 0x9aU, 0x76U, 0x2aU, 0xbeU, 0x04U, 0xc3U, 0xaaU, 0x44U, 0x13U, 0x26U, 0x49U, 0x86U, 0x06U, 0x99U,
    0x9cU, 0x42U, 0x50U, 0xf4U, 0x91U, 0xefU, 0x98U, 0x7aU, 0x33U, 0x54U, 0x0bU, 0x43U, 0xedU, 0xcfU, 0xacU, 0x62U,
    0xe4U, 0xb3U, 0x1cU, 0xa9U, 0xc9U, 0x08U, 0xe8U, 0x95U, 0x80U, 0xdfU, 0x94U, 0xfaU, 0x75U, 0x8fU, 0x3fU, 0xa6U,
    0x47U, 0x07U, 0xa7U, 0xfcU, 0xf3U, 0x73U, 0x17U, 0xbaU, 0x83U, 0x59U, 0x3cU, 0x19U, 0xe6U, 0x85U, 0x4fU, 0xa8U,
    0x68U, 0x6bU, 0x81U, 0xb2U, 0x71U, 0x64U, 0xdaU, 0x8bU, 0xf8U, 0xebU, 0x0fU, 0x4bU, 0x70U, 0x56U, 0x9dU, 0x35U,
    0x1eU, 0x24U, 0x0eU, 0x5eU, 0x63U, 0x58U, 0xd1U, 0xa2U, 0x25U, 0x22U, 0x7cU, 0x3bU, 0x01U, 0x21U, 0x78U, 0x87U,
    0xd4U, 0x00U, 0x46U, 0x57U, 0x9fU, 0xd3U, 0x27U, 0x52U, 0x4cU, 0x36U, 0x02U, 0xe7U, 0xa0U, 0xc4U, 0xc8U, 0x9eU,
    0xeaU, 0xbfU, 0x8aU, 0xd2U, 0x40U, 0xc7U, 0x38U, 0xb5U, 0xa3U, 0xf7U, 0xf2U, 0xceU, 0xf9U, 0x61U, 0x15U, 0xa1U,
    0xe0U, 0xaeU, 0x5dU, 0xa4U, 0x9bU, 0x34U, 0x1aU, 0x55U, 0xadU, 0x93U, 0x32U, 0x30U, 0xf5U, 0x8cU, 0xb1U, 0xe3U,
    0x1dU, 0xf6U, 0xe2U, 0x2eU, 0x82U, 0x66U, 0xcaU, 0x60U, 0xc0U, 0x29U, 0x23U, 0xabU, 0x0dU, 0x53U, 0x4eU, 0x6fU,
    0xd5U, 0xdbU, 0x37U, 0x45U, 0xdeU, 0xfdU, 0x8eU, 0x2fU, 0x03U, 0xffU, 0x6aU, 0x72U, 0x6dU, 0x6cU, 0x5bU, 0x51U,
    0x8dU, 0x1bU, 0xafU, 0x92U, 0xbbU, 0xddU, 0xbcU, 0x7fU, 0x11U, 0xd9U, 0x5cU, 0x41U, 0x1fU, 0x10U, 0x5aU, 0xd8U,
    0x0aU, 0xc1U, 0x31U, 0x88U, 0xa5U, 0xcdU, 0x7bU, 0xbdU, 0x2dU, 0x74U, 0xd0U, 0x12U, 0xb8U, 0xe5U, 0xb4U, 0xb0U,
    0x89U, 0x69U, 0x97U, 0x4aU, 0x0cU, 0x96U, 0x77U, 0x7eU, 0x65U, 0xb9U, 0xf1U, 0x09U, 0xc5U, 0x6eU, 0xc6U, 0x84U,
    0x18U, 0xf0U, 0x7dU, 0xecU, 0x3aU, 0xdcU, 0x4dU, 0x20U, 0x79U, 0xeeU, 0x5fU, 0x3eU, 0xd7U, 0xcbU, 0x39U, 0x48U,
};

/** @brief S-box lookup, scanning the whole table when configured. */
static uint8_t sm4_s(uint8_t x)
{
#if NOXTLS_LEGACY_CIPHER_CONSTANT_TIME
    uint32_t r = 0U;
    uint32_t i;

    for (i = 0U; i < 256U; i += 1U) {
        uint32_t d = i ^ (uint32_t)x;
        uint32_t m = ((d | (0U - d)) >> 31U) - 1U; /* all-ones when i == x */
        r |= (uint32_t)sm4_sbox[i] & m;
    }
    return (uint8_t)r;
#else
    return sm4_sbox[x];
#endif
}

static uint32_t sm4_rotl(uint32_t x, uint32_t n)
{
    return (x << n) | (x >> (32U - n));
}

/** @brief The non-linear layer tau: four parallel S-boxes. */
static uint32_t sm4_tau(uint32_t a)
{
    return ((uint32_t)sm4_s((uint8_t)(a >> 24U)) << 24U) |
           ((uint32_t)sm4_s((uint8_t)(a >> 16U)) << 16U) |
           ((uint32_t)sm4_s((uint8_t)(a >> 8U)) << 8U) |
           (uint32_t)sm4_s((uint8_t)a);
}

static uint32_t sm4_load_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24U) | ((uint32_t)p[1] << 16U) | ((uint32_t)p[2] << 8U) | (uint32_t)p[3];
}

static void sm4_store_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24U);
    p[1] = (uint8_t)(v >> 16U);
    p[2] = (uint8_t)(v >> 8U);
    p[3] = (uint8_t)v;
}

noxtls_return_t noxtls_sm4_set_key(noxtls_sm4_key_t *key, const uint8_t *user_key)
{
    static const uint32_t fk[4] = { 0xa3b1bac6U, 0x56aa3350U, 0x677d9197U, 0xb27022dcU };
    uint32_t k[4];
    uint32_t i;

    if ((key == NULL) || (user_key == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    for (i = 0U; i < 4U; i += 1U) {
        k[i] = sm4_load_be32(&user_key[4U * i]) ^ fk[i];
    }
    for (i = 0U; i < NOXTLS_SM4_ROUNDS; i += 1U) {
        /* CK[i]: byte j of word i is (4i + j) * 7 mod 256. */
        const uint32_t base = 4U * i;
        const uint32_t ck = (((base * 7U) & 0xFFU) << 24U) | ((((base + 1U) * 7U) & 0xFFU) << 16U) |
                            ((((base + 2U) * 7U) & 0xFFU) << 8U) | (((base + 3U) * 7U) & 0xFFU);
        const uint32_t b = sm4_tau(k[(i + 1U) & 3U] ^ k[(i + 2U) & 3U] ^ k[(i + 3U) & 3U] ^ ck);

        k[i & 3U] ^= b ^ sm4_rotl(b, 13U) ^ sm4_rotl(b, 23U);
        key->rk[i] = k[i & 3U];
    }
    noxtls_secure_zero(k, sizeof(k));
    return NOXTLS_RETURN_SUCCESS;
}

/** @brief 32 rounds; decryption takes the round keys in reverse order. */
static noxtls_return_t sm4_block(const noxtls_sm4_key_t *key, const uint8_t *in, uint8_t *out, uint32_t decrypt)
{
    uint32_t x[4];
    uint32_t i;

    if ((key == NULL) || (in == NULL) || (out == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    for (i = 0U; i < 4U; i += 1U) {
        x[i] = sm4_load_be32(&in[4U * i]);
    }
    for (i = 0U; i < NOXTLS_SM4_ROUNDS; i += 1U) {
        const uint32_t rk = key->rk[(decrypt != 0U) ? (NOXTLS_SM4_ROUNDS - 1U - i) : i];
        const uint32_t b = sm4_tau(x[(i + 1U) & 3U] ^ x[(i + 2U) & 3U] ^ x[(i + 3U) & 3U] ^ rk);

        x[i & 3U] ^= b ^ sm4_rotl(b, 2U) ^ sm4_rotl(b, 10U) ^ sm4_rotl(b, 18U) ^ sm4_rotl(b, 24U);
    }
    for (i = 0U; i < 4U; i += 1U) {
        sm4_store_be32(&out[4U * i], x[3U - i]);
    }
    noxtls_secure_zero(x, sizeof(x));
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_sm4_encrypt_block(const noxtls_sm4_key_t *key, const uint8_t *in, uint8_t *out)
{
    return sm4_block(key, in, out, 0U);
}

noxtls_return_t noxtls_sm4_decrypt_block(const noxtls_sm4_key_t *key, const uint8_t *in, uint8_t *out)
{
    return sm4_block(key, in, out, 1U);
}

/** @brief Common argument checks of the block-aligned modes. */
static noxtls_return_t sm4_mode_args(const uint8_t *user_key, const uint8_t *in, const uint8_t *out, uint32_t len)
{
    if ((user_key == NULL) || (((in == NULL) || (out == NULL)) && (len > 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    return ((len % NOXTLS_SM4_BLOCK_BYTES) == 0U) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_INVALID_BLOCK_SIZE;
}

/** @brief ECB and CBC in both directions; iv == NULL selects ECB. */
static noxtls_return_t sm4_blocks(const uint8_t *user_key, const uint8_t *iv,
                                  const uint8_t *in, uint32_t len, uint8_t *out, uint32_t decrypt)
{
    noxtls_sm4_key_t key;
    uint8_t chain[NOXTLS_SM4_BLOCK_BYTES];
    uint8_t block[NOXTLS_SM4_BLOCK_BYTES];
    uint32_t off;
    uint32_t i;
    noxtls_return_t rc = sm4_mode_args(user_key, in, out, len);

    if (rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    noxtls_secure_zero(chain, sizeof(chain));
    if (iv != NULL) {
        noxtls_copy_u8(chain, sizeof(chain), iv, sizeof(chain));
    }
    rc = noxtls_sm4_set_key(&key, user_key);
    for (off = 0U; (off < len) && (rc == NOXTLS_RETURN_SUCCESS); off += NOXTLS_SM4_BLOCK_BYTES) {
        noxtls_copy_u8(block, sizeof(block), &in[off], sizeof(block));
        if ((iv != NULL) && (decrypt == 0U)) {
            for (i = 0U; i < NOXTLS_SM4_BLOCK_BYTES; i += 1U) {
                block[i] ^= chain[i];
            }
        }
        rc = sm4_block(&key, block, block, decrypt);
        if ((iv != NULL) && (decrypt != 0U)) {
            /* Save the ciphertext block before an in-place write. */
            for (i = 0U; i < NOXTLS_SM4_BLOCK_BYTES; i += 1U) {
                block[i] ^= chain[i];
                chain[i] = in[off + i];
            }
        }
        noxtls_copy_u8(&out[off], NOXTLS_SM4_BLOCK_BYTES, block, sizeof(block));
        if ((iv != NULL) && (decrypt == 0U)) {
            noxtls_copy_u8(chain, sizeof(chain), block, sizeof(chain));
        }
    }
    noxtls_secure_zero(&key, sizeof(key));
    noxtls_secure_zero(block, sizeof(block));
    return rc;
}

noxtls_return_t noxtls_sm4_encrypt_ecb(const uint8_t *user_key, const uint8_t *in, uint32_t len, uint8_t *out)
{
    return sm4_blocks(user_key, NULL, in, len, out, 0U);
}

noxtls_return_t noxtls_sm4_decrypt_ecb(const uint8_t *user_key, const uint8_t *in, uint32_t len, uint8_t *out)
{
    return sm4_blocks(user_key, NULL, in, len, out, 1U);
}

noxtls_return_t noxtls_sm4_encrypt_cbc(const uint8_t *user_key, const uint8_t *iv,
                                       const uint8_t *in, uint32_t len, uint8_t *out)
{
    return (iv == NULL) ? NOXTLS_RETURN_NULL : sm4_blocks(user_key, iv, in, len, out, 0U);
}

noxtls_return_t noxtls_sm4_decrypt_cbc(const uint8_t *user_key, const uint8_t *iv,
                                       const uint8_t *in, uint32_t len, uint8_t *out)
{
    return (iv == NULL) ? NOXTLS_RETURN_NULL : sm4_blocks(user_key, iv, in, len, out, 1U);
}

noxtls_return_t noxtls_sm4_crypt_ctr(const uint8_t *user_key, const uint8_t *counter,
                                     const uint8_t *in, uint32_t len, uint8_t *out)
{
    noxtls_sm4_key_t key;
    uint8_t ctr[NOXTLS_SM4_BLOCK_BYTES];
    uint8_t ks[NOXTLS_SM4_BLOCK_BYTES];
    uint32_t off;
    noxtls_return_t rc;

    if ((user_key == NULL) || (counter == NULL) || (((in == NULL) || (out == NULL)) && (len > 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_copy_u8(ctr, sizeof(ctr), counter, sizeof(ctr));
    rc = noxtls_sm4_set_key(&key, user_key);
    for (off = 0U; (off < len) && (rc == NOXTLS_RETURN_SUCCESS); off++) {
        const uint32_t pos = off % NOXTLS_SM4_BLOCK_BYTES;

        if (pos == 0U) {
            uint32_t i = NOXTLS_SM4_BLOCK_BYTES;
            uint32_t carry = 1U;

            rc = sm4_block(&key, ctr, ks, 0U);
            while (i > 0U) {
                uint32_t sum;
                i -= 1U;
                sum = (uint32_t)ctr[i] + carry;
                ctr[i] = (uint8_t)sum;
                carry = sum >> 8U;
            }
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            out[off] = (uint8_t)(in[off] ^ ks[pos]);
        }
    }
    noxtls_secure_zero(&key, sizeof(key));
    noxtls_secure_zero(ks, sizeof(ks));
    return rc;
}

#endif /* NOXTLS_FEATURE_SM4 */
