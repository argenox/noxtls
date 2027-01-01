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
* File:    noxtls_mldsa_sampling.c
* Summary: ML-DSA samplers: RejNTTPoly (ExpandA entry), RejBoundedPoly
*          (ExpandS entry) and ExpandMask entry (FIPS 204 Alg. 30-34).
*
*
*****************************************************************************/

#include <stdint.h>
#include <stddef.h>

#include "noxtls_mldsa_internal.h"

#if NOXTLS_FEATURE_ML_DSA

#include "noxtls_ct.h"

/** SHAKE128 rate in bytes. */
#define MLDSA_SHAKE128_RATE 168U
/** SHAKE256 rate in bytes. */
#define MLDSA_SHAKE256_RATE 136U
/** Chunk used when streaming ExpandMask output. */
#define MLDSA_MASK_CHUNK 64U

/**
 * @brief Sample A[row][col] = RejNTTPoly(rho || col || row) (already NTT domain).
 *
 * @param[out] a Output polynomial, coefficients in [0, q).
 * @param[in] rho Public seed.
 * @param[in] row Row index r.
 * @param[in] col Column index s.
 * @return NOXTLS_RETURN_SUCCESS or a SHAKE error.
 */
noxtls_return_t noxtls_mldsa_poly_uniform(noxtls_mldsa_poly_t *a,
                                          const uint8_t rho[NOXTLS_MLDSA_SEEDBYTES],
                                          uint32_t row, uint32_t col)
{
    noxtls_sha3_ctx_t ctx;
    uint32_t buf_w[MLDSA_SHAKE128_RATE / 4U];
    uint8_t *buf = (uint8_t *)(void *)buf_w;
    uint8_t seed[NOXTLS_MLDSA_SEEDBYTES + 2U];
    uint32_t ctr = 0U;
    noxtls_return_t rc = noxtls_shake128_init(&ctx);

    buf_w[0] = 0U;

    noxtls_copy_u8(seed, sizeof(seed), rho, NOXTLS_MLDSA_SEEDBYTES);
    seed[NOXTLS_MLDSA_SEEDBYTES] = (uint8_t)col;
    seed[NOXTLS_MLDSA_SEEDBYTES + 1U] = (uint8_t)row;
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_shake128_update(&ctx, seed, (uint32_t)sizeof(seed));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_shake128_final(&ctx);
    }
    while((rc == NOXTLS_RETURN_SUCCESS) && (ctr < NOXTLS_MLDSA_N)) {
        uint32_t pos = 0U;

        rc = noxtls_shake128_squeeze(&ctx, buf, MLDSA_SHAKE128_RATE);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            break;
        }
        /* Each 168-byte block holds 56 3-byte candidates; skip ctr bound check when >= 56 slots remain. */
        if(ctr <= (NOXTLS_MLDSA_N - (MLDSA_SHAKE128_RATE / 3U))) {
            int32_t *dst = &a->coeff[ctr];
#if defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
            /* 168 bytes = 42 aligned uint32_t words = 14 groups of 3 words (4 candidates each). */
            for(pos = 0U; pos < (MLDSA_SHAKE128_RATE / 4U); pos += 3U) {
                uint32_t w0 = buf_w[pos];
                uint32_t w1 = buf_w[pos + 1U];
                uint32_t w2 = buf_w[pos + 2U];
                uint32_t t0 = w0 & 0x007FFFFFU;
                uint32_t t1 = ((w0 >> 24U) | (w1 << 8U)) & 0x007FFFFFU;
                uint32_t t2 = ((w1 >> 16U) | (w2 << 16U)) & 0x007FFFFFU;
                uint32_t t3 = (w2 >> 8U) & 0x007FFFFFU;

                if(t0 < (uint32_t)NOXTLS_MLDSA_Q) {
                    *dst = (int32_t)t0;
                    dst = &dst[1];
                }
                if(t1 < (uint32_t)NOXTLS_MLDSA_Q) {
                    *dst = (int32_t)t1;
                    dst = &dst[1];
                }
                if(t2 < (uint32_t)NOXTLS_MLDSA_Q) {
                    *dst = (int32_t)t2;
                    dst = &dst[1];
                }
                if(t3 < (uint32_t)NOXTLS_MLDSA_Q) {
                    *dst = (int32_t)t3;
                    dst = &dst[1];
                }
            }
#else
            for(pos = 0U; pos < MLDSA_SHAKE128_RATE; pos += 3U) {
                uint32_t t = (uint32_t)buf[pos] |
                             ((uint32_t)buf[pos + 1U] << 8U) |
                             (((uint32_t)buf[pos + 2U] & 0x7FU) << 16U);

                if(t < (uint32_t)NOXTLS_MLDSA_Q) {
                    *dst = (int32_t)t;
                    dst = &dst[1];
                }
            }
#endif
            {
                ptrdiff_t produced = dst - a->coeff;
                ctr = (uint32_t)produced;
            }
        } else {
            for(pos = 0U; (pos < MLDSA_SHAKE128_RATE) && (ctr < NOXTLS_MLDSA_N); pos += 3U) {
                uint32_t t = (uint32_t)buf[pos] |
                             ((uint32_t)buf[pos + 1U] << 8U) |
                             (((uint32_t)buf[pos + 2U] & 0x7FU) << 16U);

                if(t < (uint32_t)NOXTLS_MLDSA_Q) {
                    a->coeff[ctr] = (int32_t)t;
                    ctr += 1U;
                }
            }
        }
    }
    noxtls_secure_zero(&ctx, sizeof(ctx));
    return rc;
}

/**
 * @brief Sample a polynomial with coefficients in [-eta, eta]:
 *        RejBoundedPoly(rho' || IntegerToBytes(nonce, 2)).
 *
 * @param[in] spec Parameter set (selects eta).
 * @param[out] a Output polynomial.
 * @param[in] rhoprime 64-byte private seed.
 * @param[in] nonce Polynomial index (r for s1, l + r for s2).
 * @return NOXTLS_RETURN_SUCCESS or a SHAKE error.
 */
noxtls_return_t noxtls_mldsa_poly_uniform_eta(const noxtls_mldsa_param_spec_t *spec,
                                              noxtls_mldsa_poly_t *a,
                                              const uint8_t rhoprime[NOXTLS_MLDSA_CRHBYTES],
                                              uint32_t nonce)
{
    noxtls_sha3_ctx_t ctx;
    uint8_t buf[MLDSA_SHAKE256_RATE];
    uint8_t idx[2];
    uint32_t ctr = 0U;
    noxtls_return_t rc = noxtls_shake256_init(&ctx);

    idx[0] = (uint8_t)(nonce & 0xFFU);
    idx[1] = (uint8_t)((nonce >> 8U) & 0xFFU);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_shake256_update(&ctx, rhoprime, NOXTLS_MLDSA_CRHBYTES);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_shake256_update(&ctx, idx, 2U);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_shake256_final(&ctx);
    }
    while((rc == NOXTLS_RETURN_SUCCESS) && (ctr < NOXTLS_MLDSA_N)) {
        uint32_t pos = 0U;

        rc = noxtls_shake256_squeeze(&ctx, buf, MLDSA_SHAKE256_RATE);
        while((rc == NOXTLS_RETURN_SUCCESS) && (ctr < NOXTLS_MLDSA_N) && (pos < MLDSA_SHAKE256_RATE)) {
            uint32_t half[2];
            uint32_t h = 0U;

            half[0] = (uint32_t)buf[pos] & 0x0FU;
            half[1] = (uint32_t)buf[pos] >> 4U;
            pos += 1U;
            for(h = 0U; (h < 2U) && (ctr < NOXTLS_MLDSA_N); h += 1U) {
                uint32_t t = half[h];

                if(spec->eta == 2U) {
                    if(t < 15U) {
                        t = t - (((205U * t) >> 10U) * 5U); /* t mod 5 */
                        a->coeff[ctr] = 2 - (int32_t)t;
                        ctr += 1U;
                    }
                } else {
                    if(t < 9U) {
                        a->coeff[ctr] = 4 - (int32_t)t;
                        ctr += 1U;
                    }
                }
            }
        }
    }
    noxtls_secure_zero(buf, sizeof(buf));
    noxtls_secure_zero(&ctx, sizeof(ctx));
    return rc;
}

/**
 * @brief ExpandMask entry: y = BitUnpack(H(rho'' || IntegerToBytes(nonce, 2)), gamma1 - 1, gamma1).
 *
 * @param[in] spec Parameter set (selects gamma1).
 * @param[out] a Output polynomial with coefficients in [-gamma1 + 1, gamma1].
 * @param[in] rhoprime 64-byte seed rho''.
 * @param[in] nonce kappa + r.
 * @return NOXTLS_RETURN_SUCCESS or a SHAKE error.
 */
noxtls_return_t noxtls_mldsa_poly_uniform_gamma1(const noxtls_mldsa_param_spec_t *spec,
                                                 noxtls_mldsa_poly_t *a,
                                                 const uint8_t rhoprime[NOXTLS_MLDSA_CRHBYTES],
                                                 uint32_t nonce)
{
    noxtls_sha3_ctx_t ctx;
    uint32_t buf_w[40];
    uint8_t *buf = (uint8_t *)(void *)buf_w;
    uint8_t seed[NOXTLS_MLDSA_CRHBYTES + 2U];
    const int32_t gamma1 = spec->gamma1;
    uint32_t blk = 0U;
    uint32_t i = 0U;
    noxtls_return_t rc = noxtls_shake256_init(&ctx);

    noxtls_copy_u8(seed, sizeof(seed), rhoprime, NOXTLS_MLDSA_CRHBYTES);
    seed[NOXTLS_MLDSA_CRHBYTES] = (uint8_t)(nonce & 0xFFU);
    seed[NOXTLS_MLDSA_CRHBYTES + 1U] = (uint8_t)((nonce >> 8U) & 0xFFU);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_shake256_update(&ctx, seed, (uint32_t)sizeof(seed));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_shake256_final(&ctx);
    }
    if((rc == NOXTLS_RETURN_SUCCESS) && (spec->gamma1_bits == 20U)) {
        /* 640 bytes = 4 x 160 bytes; 5 aligned uint32_t words (20 bytes) -> 8 20-bit coefficients. */
        for(blk = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (blk < 4U); blk += 1U) {
            rc = noxtls_shake256_squeeze(&ctx, buf, 160U);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                uint32_t base = blk * 64U;
#if defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
                uint32_t g = 0U;
                for(g = 0U; g < 8U; g += 1U) {
                    const uint32_t *w = &buf_w[5U * g];
                    uint32_t w0 = w[0];
                    uint32_t w1 = w[1];
                    uint32_t w2 = w[2];
                    uint32_t w3 = w[3];
                    uint32_t w4 = w[4];
                    uint32_t v0 = w0 & 0xFFFFFU;
                    uint32_t v1 = (w0 >> 20U) | ((w1 & 0xFFU) << 12U);
                    uint32_t v2 = (w1 >> 8U) & 0xFFFFFU;
                    uint32_t v3 = (w1 >> 28U) | ((w2 & 0xFFFFU) << 4U);
                    uint32_t v4 = (w2 >> 16U) | ((w3 & 0x0FU) << 16U);
                    uint32_t v5 = (w3 >> 4U) & 0xFFFFFU;
                    uint32_t v6 = (w3 >> 24U) | ((w4 & 0xFFFU) << 8U);
                    uint32_t v7 = w4 >> 12U;
                    int32_t *dst = &a->coeff[base + (8U * g)];

                    dst[0] = gamma1 - (int32_t)v0;
                    dst[1] = gamma1 - (int32_t)v1;
                    dst[2] = gamma1 - (int32_t)v2;
                    dst[3] = gamma1 - (int32_t)v3;
                    dst[4] = gamma1 - (int32_t)v4;
                    dst[5] = gamma1 - (int32_t)v5;
                    dst[6] = gamma1 - (int32_t)v6;
                    dst[7] = gamma1 - (int32_t)v7;
                }
#else
                uint32_t b = 0U;
                for(b = 0U; b < 32U; b += 1U) {
                    const uint8_t *p = &buf[5U * b];
                    uint32_t v0 = (uint32_t)p[0] | ((uint32_t)p[1] << 8U) | (((uint32_t)p[2] & 0x0FU) << 16U);
                    uint32_t v1 = ((uint32_t)p[2] >> 4U) | ((uint32_t)p[3] << 4U) | ((uint32_t)p[4] << 12U);
                    a->coeff[base + (2U * b)] = gamma1 - (int32_t)v0;
                    a->coeff[base + (2U * b) + 1U] = gamma1 - (int32_t)v1;
                }
#endif
            }
        }
    } else if((rc == NOXTLS_RETURN_SUCCESS) && (spec->gamma1_bits == 18U)) {
        /* 576 bytes = 4 x 144 bytes; 9 aligned uint32_t words (36 bytes) -> 16 18-bit coefficients. */
        for(blk = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (blk < 4U); blk += 1U) {
            rc = noxtls_shake256_squeeze(&ctx, buf, 144U);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                uint32_t base = blk * 64U;
#if defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
                uint32_t g = 0U;
                for(g = 0U; g < 4U; g += 1U) {
                    const uint32_t *w = &buf_w[9U * g];
                    uint32_t w0 = w[0];
                    uint32_t w1 = w[1];
                    uint32_t w2 = w[2];
                    uint32_t w3 = w[3];
                    uint32_t w4 = w[4];
                    uint32_t w5 = w[5];
                    uint32_t w6 = w[6];
                    uint32_t w7 = w[7];
                    uint32_t w8 = w[8];
                    uint32_t v0 = w0 & 0x3FFFFU;
                    uint32_t v1 = (w0 >> 18U) | ((w1 & 0x0FU) << 14U);
                    uint32_t v2 = (w1 >> 4U) & 0x3FFFFU;
                    uint32_t v3 = (w1 >> 22U) | ((w2 & 0xFFU) << 10U);
                    uint32_t v4 = (w2 >> 8U) & 0x3FFFFU;
                    uint32_t v5 = (w2 >> 26U) | ((w3 & 0xFFFU) << 6U);
                    uint32_t v6 = (w3 >> 12U) & 0x3FFFFU;
                    uint32_t v7 = (w3 >> 30U) | ((w4 & 0xFFFFU) << 2U);
                    uint32_t v8 = (w4 >> 16U) | ((w5 & 0x03U) << 16U);
                    uint32_t v9 = (w5 >> 2U) & 0x3FFFFU;
                    uint32_t v10 = (w5 >> 20U) | ((w6 & 0x3FU) << 12U);
                    uint32_t v11 = (w6 >> 6U) & 0x3FFFFU;
                    uint32_t v12 = (w6 >> 24U) | ((w7 & 0x3FFU) << 8U);
                    uint32_t v13 = (w7 >> 10U) & 0x3FFFFU;
                    uint32_t v14 = (w7 >> 28U) | ((w8 & 0x3FFFU) << 4U);
                    uint32_t v15 = w8 >> 14U;
                    int32_t *dst = &a->coeff[base + (16U * g)];

                    dst[0]  = gamma1 - (int32_t)v0;
                    dst[1]  = gamma1 - (int32_t)v1;
                    dst[2]  = gamma1 - (int32_t)v2;
                    dst[3]  = gamma1 - (int32_t)v3;
                    dst[4]  = gamma1 - (int32_t)v4;
                    dst[5]  = gamma1 - (int32_t)v5;
                    dst[6]  = gamma1 - (int32_t)v6;
                    dst[7]  = gamma1 - (int32_t)v7;
                    dst[8]  = gamma1 - (int32_t)v8;
                    dst[9]  = gamma1 - (int32_t)v9;
                    dst[10] = gamma1 - (int32_t)v10;
                    dst[11] = gamma1 - (int32_t)v11;
                    dst[12] = gamma1 - (int32_t)v12;
                    dst[13] = gamma1 - (int32_t)v13;
                    dst[14] = gamma1 - (int32_t)v14;
                    dst[15] = gamma1 - (int32_t)v15;
                }
#else
                uint32_t b = 0U;
                for(b = 0U; b < 16U; b += 1U) {
                    const uint8_t *p = &buf[9U * b];
                    uint32_t v0 = (uint32_t)p[0] | ((uint32_t)p[1] << 8U) | (((uint32_t)p[2] & 0x03U) << 16U);
                    uint32_t v1 = ((uint32_t)p[2] >> 2U) | ((uint32_t)p[3] << 6U) | (((uint32_t)p[4] & 0x0FU) << 14U);
                    uint32_t v2 = ((uint32_t)p[4] >> 4U) | ((uint32_t)p[5] << 4U) | (((uint32_t)p[6] & 0x3FU) << 12U);
                    uint32_t v3 = ((uint32_t)p[6] >> 6U) | ((uint32_t)p[7] << 2U) | ((uint32_t)p[8] << 10U);
                    a->coeff[base + (4U * b)] = gamma1 - (int32_t)v0;
                    a->coeff[base + (4U * b) + 1U] = gamma1 - (int32_t)v1;
                    a->coeff[base + (4U * b) + 2U] = gamma1 - (int32_t)v2;
                    a->coeff[base + (4U * b) + 3U] = gamma1 - (int32_t)v3;
                }
#endif
            }
        }
    } else if(rc == NOXTLS_RETURN_SUCCESS) {
        uint32_t remaining = spec->poly_z_bytes;
        uint32_t avail = 0U;
        uint32_t pos = 0U;
        uint32_t acc = 0U;
        uint32_t nbits = 0U;
        uint32_t bits = spec->gamma1_bits;
        uint32_t mask = ((uint32_t)1U << bits) - 1U;

        for(i = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (i < NOXTLS_MLDSA_N); i += 1U) {
            while((rc == NOXTLS_RETURN_SUCCESS) && (nbits < bits)) {
                if(pos == avail) {
                    avail = (remaining < MLDSA_MASK_CHUNK) ? remaining : MLDSA_MASK_CHUNK;
                    remaining -= avail;
                    pos = 0U;
                    rc = noxtls_shake256_squeeze(&ctx, buf, avail);
                }
                if(rc == NOXTLS_RETURN_SUCCESS) {
                    acc |= (uint32_t)buf[pos] << nbits;
                    pos += 1U;
                    nbits += 8U;
                }
            }
            {
                uint32_t val = acc & mask;
                a->coeff[i] = gamma1 - (int32_t)val;
            }
            acc >>= bits;
            nbits -= bits;
        }
    } else {
        /* MISRA 15.7: propagate earlier SHAKE256 error. */
    }
    noxtls_secure_zero(seed, sizeof(seed));
    noxtls_secure_zero(buf_w, sizeof(buf_w));
    noxtls_secure_zero(&ctx, sizeof(ctx));
    return rc;
}

#endif /* NOXTLS_FEATURE_ML_DSA */
