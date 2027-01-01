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
* File:    noxtls_scrypt.c
* Summary: scrypt password-based key derivation (RFC 7914)
*
*****************************************************************************/

/**
 * @file noxtls_scrypt.c
 * @brief scrypt (RFC 7914).
 * @ingroup noxtls_kdf
 */

#include <stddef.h>
#include <stdint.h>

#include "noxtls_scrypt.h"

#if NOXTLS_FEATURE_SCRYPT

#include "noxtls_pbkdf.h"
#include "common/noxtls_ct.h"
#include "common/noxtls_memory.h"

#define NOXTLS_SCRYPT_ROTL(v, n) (((v) << (n)) | ((v) >> (32U - (n))))

/* Salsa20/8 core on a 64-byte block held as 16 little-endian words. */
static void noxtls_scrypt_salsa8(uint32_t b[16])
{
    /* Quarter-round word indexes: four column rounds, then four row rounds. */
    static const uint8_t idx[8][4] = {
        { 0U, 4U, 8U, 12U }, { 5U, 9U, 13U, 1U }, { 10U, 14U, 2U, 6U }, { 15U, 3U, 7U, 11U },
        { 0U, 1U, 2U, 3U }, { 5U, 6U, 7U, 4U }, { 10U, 11U, 8U, 9U }, { 15U, 12U, 13U, 14U }
    };
    uint32_t x[16];
    uint32_t i;
    uint32_t q;

    for (i = 0U; i < 16U; i += 1U) {
        x[i] = b[i];
    }
    for (i = 0U; i < 4U; i += 1U) {
        for (q = 0U; q < 8U; q += 1U) {
            uint32_t a = idx[q][0];
            uint32_t c = idx[q][1];
            uint32_t d = idx[q][2];
            uint32_t e = idx[q][3];

            x[c] ^= NOXTLS_SCRYPT_ROTL(x[a] + x[e], 7U);
            x[d] ^= NOXTLS_SCRYPT_ROTL(x[c] + x[a], 9U);
            x[e] ^= NOXTLS_SCRYPT_ROTL(x[d] + x[c], 13U);
            x[a] ^= NOXTLS_SCRYPT_ROTL(x[e] + x[d], 18U);
        }
    }
    for (i = 0U; i < 16U; i += 1U) {
        b[i] += x[i];
    }
    noxtls_secure_zero(x, sizeof(x));
}

/* scryptBlockMix: out = BlockMix(in), both 32 * r words. */
static void noxtls_scrypt_block_mix(const uint32_t *in, uint32_t *out, uint32_t r)
{
    uint32_t x[16];
    uint32_t i;
    uint32_t k;

    for (k = 0U; k < 16U; k += 1U) {
        x[k] = in[(((2U * r) - 1U) * 16U) + k];
    }
    for (i = 0U; i < (2U * r); i += 1U) {
        uint32_t dst = ((i >> 1U) + (((i & 1U) != 0U) ? r : 0U)) * 16U;

        for (k = 0U; k < 16U; k += 1U) {
            x[k] ^= in[(i * 16U) + k];
        }
        noxtls_scrypt_salsa8(x);
        for (k = 0U; k < 16U; k += 1U) {
            out[dst + k] = x[k];
        }
    }
    noxtls_secure_zero(x, sizeof(x));
}

/* scryptROMix over one 128 * r byte lane b, using x, y (32 * r words) and v (N blocks). */
static void noxtls_scrypt_romix(uint8_t *b, uint32_t n, uint32_t r, uint32_t *v, uint32_t *x, uint32_t *y)
{
    uint32_t words = 32U * r;
    uint32_t i;
    uint32_t k;

    for (k = 0U; k < words; k += 1U) {
        x[k] = (uint32_t)b[4U * k] | ((uint32_t)b[(4U * k) + 1U] << 8U) |
               ((uint32_t)b[(4U * k) + 2U] << 16U) | ((uint32_t)b[(4U * k) + 3U] << 24U);
    }
    for (i = 0U; i < n; i += 1U) {
        for (k = 0U; k < words; k += 1U) {
            v[((size_t)i * words) + k] = x[k];
        }
        noxtls_scrypt_block_mix(x, y, r);
        for (k = 0U; k < words; k += 1U) {
            x[k] = y[k];
        }
    }
    for (i = 0U; i < n; i += 1U) {
        /* Integerify(X) mod N; N is a power of two and fits 32 bits. */
        uint32_t j = x[((2U * r) - 1U) * 16U] & (n - 1U);

        for (k = 0U; k < words; k += 1U) {
            y[k] = x[k] ^ v[((size_t)j * words) + k];
        }
        noxtls_scrypt_block_mix(y, x, r);
    }
    for (k = 0U; k < words; k += 1U) {
        b[4U * k] = (uint8_t)(x[k] & 0xFFU);
        b[(4U * k) + 1U] = (uint8_t)((x[k] >> 8U) & 0xFFU);
        b[(4U * k) + 2U] = (uint8_t)((x[k] >> 16U) & 0xFFU);
        b[(4U * k) + 3U] = (uint8_t)((x[k] >> 24U) & 0xFFU);
    }
}

size_t noxtls_scrypt_work_size(uint32_t n, uint32_t r, uint32_t p)
{
    uint64_t blocks;
    uint64_t total;

    /* RFC 7914 section 2: p <= (2^32 - 1) * 32 / (128 * r); the PBKDF2 output must also fit 32 bits. */
    if ((n < 2U) || ((n & (n - 1U)) != 0U) || (r == 0U) || (p == 0U) ||
        (((uint64_t)r * (uint64_t)p) > 0x1FFFFFFULL)) {
        return 0U;
    }
    /* RFC 7914 section 2: N < 2^(128 * r / 8). A 32-bit N can only reach that bound when r is 1. */
    if ((r == 1U) && (n >= 0x10000U)) {
        return 0U;
    }
    blocks = (uint64_t)n + (uint64_t)p + 2U;
    if ((uint64_t)r > (0xFFFFFFFFFFFFULL / blocks)) {
        return 0U;
    }
    total = 128U * (uint64_t)r * blocks;
    return (total > (uint64_t)SIZE_MAX) ? 0U : (size_t)total;
}

noxtls_return_t noxtls_scrypt_with_limit(const uint8_t *password, uint32_t password_len,
                                         const uint8_t *salt, uint32_t salt_len,
                                         uint32_t n, uint32_t r, uint32_t p,
                                         size_t max_memory, uint64_t max_work,
                                         uint64_t *work, size_t work_len,
                                         uint8_t *out, uint32_t out_len)
{
    size_t need;
    uint64_t cost;
    uint64_t kdf_bytes;
    uint32_t lane_len;
    uint32_t b_len;
    uint64_t *mem = work;
    uint8_t *b;
    uint32_t *x;
    uint32_t *y;
    uint32_t *v;
    uint32_t i;
    noxtls_return_t rc;

    if ((out == NULL) || ((password == NULL) && (password_len != 0U)) || ((salt == NULL) && (salt_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    need = noxtls_scrypt_work_size(n, r, p);
    if ((need == 0U) || (out_len == 0U)) {
        noxtls_secure_zero(out, (size_t)out_len);
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    /*
     * Both ceilings are checked before any allocation or work. The work is the
     * mixing (128 * r * N * p bytes) plus the two PBKDF2 calls, with about 128
     * bytes of HMAC overhead per 32-byte output block:
     * - the first fills the 128 * r * p byte buffer (4 * r * p blocks), each
     *   over the salt; the password length is counted with it as an upper bound;
     * - the final one hashes that buffer once for every 32 output bytes.
     * Neither sum reaches 2^63.
     */
    cost = (((uint64_t)n * ((uint64_t)r * (uint64_t)p)) + 7U) / 8U;
    kdf_bytes = (4U * (uint64_t)r * (uint64_t)p) * ((uint64_t)password_len + (uint64_t)salt_len + 128U);
    kdf_bytes += ((((uint64_t)out_len - 1U) / 32U) + 1U) * ((128U * (uint64_t)r * (uint64_t)p) + 128U);
    cost += (kdf_bytes + 1023U) / 1024U;
    if ((need > max_memory) || (cost > max_work)) {
        noxtls_secure_zero(out, (size_t)out_len);
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if (mem == NULL) {
        mem = (uint64_t *)noxtls_malloc(need);
        if (mem == NULL) {
            noxtls_secure_zero(out, (size_t)out_len);
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
    } else if (work_len < need) {
        noxtls_secure_zero(out, (size_t)out_len);
        return NOXTLS_RETURN_BUFFER_TOO_SMALL;
    } else {
        /* Caller buffer is large enough. */
    }

    lane_len = 128U * r;
    b_len = lane_len * p;
    x = (uint32_t *)(void *)mem;
    y = &x[32U * r];
    b = (uint8_t *)(void *)&y[32U * r];
    v = (uint32_t *)(void *)&b[b_len];

    rc = noxtls_pbkdf2_hmac(NOXTLS_HASH_SHA_256, password, password_len, salt, salt_len, 1U, b, b_len);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        for (i = 0U; i < p; i += 1U) {
            noxtls_scrypt_romix(&b[(size_t)i * lane_len], n, r, v, x, y);
        }
        rc = noxtls_pbkdf2_hmac(NOXTLS_HASH_SHA_256, password, password_len, b, b_len, 1U, out, out_len);
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(out, (size_t)out_len);
    }
    noxtls_secure_zero(mem, need);
    if (work == NULL) {
        noxtls_free(mem);
    }
    return rc;
}

noxtls_return_t noxtls_scrypt(const uint8_t *password, uint32_t password_len,
                              const uint8_t *salt, uint32_t salt_len,
                              uint32_t n, uint32_t r, uint32_t p,
                              uint64_t *work, size_t work_len,
                              uint8_t *out, uint32_t out_len)
{
    return noxtls_scrypt_with_limit(password, password_len, salt, salt_len, n, r, p,
                                    (size_t)NOXTLS_KDF_MAX_MEMORY_BYTES, (uint64_t)NOXTLS_KDF_MAX_WORK_BLOCKS,
                                    work, work_len, out, out_len);
}

noxtls_return_t noxtls_scrypt_self_test(void)
{
    static const uint8_t expected[16] = {
        0x77U, 0xd6U, 0x57U, 0x62U, 0x38U, 0x65U, 0x7bU, 0x20U, 0x3bU, 0x19U, 0xcaU, 0x42U, 0xc1U, 0x8aU, 0x04U, 0x97U
    };
    /* 128 * r * (N + p + 2) = 2432 bytes for N=16, r=1, p=1. */
    uint64_t work[2432U / 8U];
    uint8_t out[64];
    noxtls_return_t rc;

    /* Explicit limits: the known answer must not depend on the configured ceilings. */
    rc = noxtls_scrypt_with_limit(NULL, 0U, NULL, 0U, 16U, 1U, 1U, sizeof(work), 3U,
                                  work, sizeof(work), out, (uint32_t)sizeof(out));
    if (rc == NOXTLS_RETURN_SUCCESS) {
        if (noxtls_ct_memcmp(out, expected, sizeof(expected)) != 0) {
            rc = NOXTLS_RETURN_FAILED;
        }
    }
    noxtls_secure_zero(out, sizeof(out));
    return rc;
}

#endif /* NOXTLS_FEATURE_SCRYPT */
