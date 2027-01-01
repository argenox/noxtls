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
* File:    noxtls_mldsa_packing.c
* Summary: ML-DSA SimpleBitPack / BitPack and their inverses (FIPS 204
*          Alg. 16-19), LSB-first, branch-free on coefficient values.
*
*
*****************************************************************************/

#include <stdint.h>
#include <stddef.h>

#include "noxtls_mldsa_internal.h"

#if NOXTLS_FEATURE_ML_DSA

/**
 * @brief Pack 256 coefficients as `bits`-bit little-endian fields.
 *
 * Each field holds (base - coeff) when subtract != 0 (BitPack with b = base),
 * otherwise coeff (SimpleBitPack).
 *
 * @param[out] out Output, 32 * bits bytes.
 * @param[in] p Polynomial.
 * @param[in] bits Field width (<= 24).
 * @param[in] base Offset b used in subtract mode.
 * @param[in] subtract Selects BitPack (non-zero) or SimpleBitPack (zero).
 */
void noxtls_mldsa_bitpack(uint8_t *out, const noxtls_mldsa_poly_t *p,
                          uint32_t bits, int32_t base, uint32_t subtract)
{
    uint32_t i = 0U;

    if((bits == 20U) && (subtract != 0U)) {
        for(i = 0U; i < (NOXTLS_MLDSA_N / 2U); i += 1U) {
            int32_t d0 = base - p->coeff[2U * i];
            int32_t d1 = base - p->coeff[(2U * i) + 1U];
            uint32_t t0 = (uint32_t)d0;
            uint32_t t1 = (uint32_t)d1;
            uint8_t *o = &out[5U * i];
            o[0] = (uint8_t)(t0 & 0xFFU);
            o[1] = (uint8_t)((t0 >> 8U) & 0xFFU);
            o[2] = (uint8_t)(((t0 >> 16U) & 0x0FU) | ((t1 & 0x0FU) << 4U));
            o[3] = (uint8_t)((t1 >> 4U) & 0xFFU);
            o[4] = (uint8_t)((t1 >> 12U) & 0xFFU);
        }
        return;
    }
    if((bits == 18U) && (subtract != 0U)) {
        for(i = 0U; i < (NOXTLS_MLDSA_N / 4U); i += 1U) {
            int32_t d0 = base - p->coeff[4U * i];
            int32_t d1 = base - p->coeff[(4U * i) + 1U];
            int32_t d2 = base - p->coeff[(4U * i) + 2U];
            int32_t d3 = base - p->coeff[(4U * i) + 3U];
            uint32_t t0 = (uint32_t)d0;
            uint32_t t1 = (uint32_t)d1;
            uint32_t t2 = (uint32_t)d2;
            uint32_t t3 = (uint32_t)d3;
            uint8_t *o = &out[9U * i];
            o[0] = (uint8_t)(t0 & 0xFFU);
            o[1] = (uint8_t)((t0 >> 8U) & 0xFFU);
            o[2] = (uint8_t)(((t0 >> 16U) & 0x03U) | ((t1 & 0x3FU) << 2U));
            o[3] = (uint8_t)((t1 >> 6U) & 0xFFU);
            o[4] = (uint8_t)(((t1 >> 14U) & 0x0FU) | ((t2 & 0x0FU) << 4U));
            o[5] = (uint8_t)((t2 >> 4U) & 0xFFU);
            o[6] = (uint8_t)(((t2 >> 12U) & 0x3FU) | ((t3 & 0x03U) << 6U));
            o[7] = (uint8_t)((t3 >> 2U) & 0xFFU);
            o[8] = (uint8_t)((t3 >> 10U) & 0xFFU);
        }
        return;
    }
    if((bits == 4U) && (subtract != 0U)) {
        for(i = 0U; i < (NOXTLS_MLDSA_N / 2U); i += 1U) {
            int32_t d0 = base - p->coeff[2U * i];
            int32_t d1 = base - p->coeff[(2U * i) + 1U];
            uint32_t t0 = (uint32_t)d0 & 0x0FU;
            uint32_t t1 = (uint32_t)d1 & 0x0FU;
            out[i] = (uint8_t)(t0 | (t1 << 4U));
        }
        return;
    }
    if((bits == 3U) && (subtract != 0U)) {
        for(i = 0U; i < (NOXTLS_MLDSA_N / 8U); i += 1U) {
            int32_t d0 = base - p->coeff[8U * i];
            int32_t d1 = base - p->coeff[(8U * i) + 1U];
            int32_t d2 = base - p->coeff[(8U * i) + 2U];
            int32_t d3 = base - p->coeff[(8U * i) + 3U];
            int32_t d4 = base - p->coeff[(8U * i) + 4U];
            int32_t d5 = base - p->coeff[(8U * i) + 5U];
            int32_t d6 = base - p->coeff[(8U * i) + 6U];
            int32_t d7 = base - p->coeff[(8U * i) + 7U];
            uint32_t t0 = (uint32_t)d0 & 0x07U;
            uint32_t t1 = (uint32_t)d1 & 0x07U;
            uint32_t t2 = (uint32_t)d2 & 0x07U;
            uint32_t t3 = (uint32_t)d3 & 0x07U;
            uint32_t t4 = (uint32_t)d4 & 0x07U;
            uint32_t t5 = (uint32_t)d5 & 0x07U;
            uint32_t t6 = (uint32_t)d6 & 0x07U;
            uint32_t t7 = (uint32_t)d7 & 0x07U;
            out[3U * i] = (uint8_t)(t0 | (t1 << 3U) | ((t2 & 0x03U) << 6U));
            out[(3U * i) + 1U] = (uint8_t)((t2 >> 2U) | (t3 << 1U) | (t4 << 4U) | ((t5 & 0x01U) << 7U));
            out[(3U * i) + 2U] = (uint8_t)((t5 >> 1U) | (t6 << 2U) | (t7 << 5U));
        }
        return;
    }

    {
        uint32_t acc = 0U;
        uint32_t nbits = 0U;
        uint32_t o = 0U;
        uint32_t mask = ((uint32_t)1U << bits) - 1U;

        for(i = 0U; i < NOXTLS_MLDSA_N; i += 1U) {
            int32_t v = (subtract != 0U) ? (base - p->coeff[i]) : p->coeff[i];

            acc |= ((uint32_t)v & mask) << nbits;
            nbits += bits;
            while(nbits >= 8U) {
                out[o] = (uint8_t)(acc & 0xFFU);
                o += 1U;
                acc >>= 8U;
                nbits -= 8U;
            }
        }
    }
}

/**
 * @brief Inverse of noxtls_mldsa_bitpack.
 *
 * @param[out] p Output polynomial; coeff = base - field (subtract) or field.
 * @param[in] in Input, 32 * bits bytes.
 * @param[in] bits Field width (<= 24).
 * @param[in] base Offset b used in subtract mode.
 * @param[in] subtract Selects BitUnpack (non-zero) or SimpleBitUnpack (zero).
 */
void noxtls_mldsa_bitunpack(noxtls_mldsa_poly_t *p, const uint8_t *in,
                            uint32_t bits, int32_t base, uint32_t subtract)
{
    uint32_t i = 0U;

    if((bits == 20U) && (subtract != 0U)) {
        for(i = 0U; i < (NOXTLS_MLDSA_N / 2U); i += 1U) {
            const uint8_t *s = &in[5U * i];
            uint32_t v0 = (uint32_t)s[0] | ((uint32_t)s[1] << 8U) | (((uint32_t)s[2] & 0x0FU) << 16U);
            uint32_t v1 = ((uint32_t)s[2] >> 4U) | ((uint32_t)s[3] << 4U) | ((uint32_t)s[4] << 12U);
            p->coeff[2U * i] = base - (int32_t)v0;
            p->coeff[(2U * i) + 1U] = base - (int32_t)v1;
        }
        return;
    }
    if((bits == 18U) && (subtract != 0U)) {
        for(i = 0U; i < (NOXTLS_MLDSA_N / 4U); i += 1U) {
            const uint8_t *s = &in[9U * i];
            uint32_t v0 = (uint32_t)s[0] | ((uint32_t)s[1] << 8U) | (((uint32_t)s[2] & 0x03U) << 16U);
            uint32_t v1 = ((uint32_t)s[2] >> 2U) | ((uint32_t)s[3] << 6U) | (((uint32_t)s[4] & 0x0FU) << 14U);
            uint32_t v2 = ((uint32_t)s[4] >> 4U) | ((uint32_t)s[5] << 4U) | (((uint32_t)s[6] & 0x3FU) << 12U);
            uint32_t v3 = ((uint32_t)s[6] >> 6U) | ((uint32_t)s[7] << 2U) | ((uint32_t)s[8] << 10U);
            p->coeff[4U * i] = base - (int32_t)v0;
            p->coeff[(4U * i) + 1U] = base - (int32_t)v1;
            p->coeff[(4U * i) + 2U] = base - (int32_t)v2;
            p->coeff[(4U * i) + 3U] = base - (int32_t)v3;
        }
        return;
    }
    if((bits == 4U) && (subtract != 0U)) {
        for(i = 0U; i < (NOXTLS_MLDSA_N / 2U); i += 1U) {
            uint32_t b = (uint32_t)in[i];
            uint32_t v0 = b & 0x0FU;
            uint32_t v1 = b >> 4U;
            p->coeff[2U * i] = base - (int32_t)v0;
            p->coeff[(2U * i) + 1U] = base - (int32_t)v1;
        }
        return;
    }
    if((bits == 3U) && (subtract != 0U)) {
        for(i = 0U; i < (NOXTLS_MLDSA_N / 8U); i += 1U) {
            uint32_t b0 = (uint32_t)in[3U * i];
            uint32_t b1 = (uint32_t)in[(3U * i) + 1U];
            uint32_t b2 = (uint32_t)in[(3U * i) + 2U];
            uint32_t v0 = b0 & 0x07U;
            uint32_t v1 = (b0 >> 3U) & 0x07U;
            uint32_t v2 = ((b0 >> 6U) | (b1 << 2U)) & 0x07U;
            uint32_t v3 = (b1 >> 1U) & 0x07U;
            uint32_t v4 = (b1 >> 4U) & 0x07U;
            uint32_t v5 = ((b1 >> 7U) | (b2 << 1U)) & 0x07U;
            uint32_t v6 = (b2 >> 2U) & 0x07U;
            uint32_t v7 = (b2 >> 5U) & 0x07U;
            p->coeff[8U * i] = base - (int32_t)v0;
            p->coeff[(8U * i) + 1U] = base - (int32_t)v1;
            p->coeff[(8U * i) + 2U] = base - (int32_t)v2;
            p->coeff[(8U * i) + 3U] = base - (int32_t)v3;
            p->coeff[(8U * i) + 4U] = base - (int32_t)v4;
            p->coeff[(8U * i) + 5U] = base - (int32_t)v5;
            p->coeff[(8U * i) + 6U] = base - (int32_t)v6;
            p->coeff[(8U * i) + 7U] = base - (int32_t)v7;
        }
        return;
    }
    if((bits == 13U) && (subtract != 0U)) {
        for(i = 0U; i < (NOXTLS_MLDSA_N / 8U); i += 1U) {
            const uint8_t *s = &in[13U * i];
            uint32_t v0 = (uint32_t)s[0] | (((uint32_t)s[1] & 0x1FU) << 8U);
            uint32_t v1 = ((uint32_t)s[1] >> 5U) | ((uint32_t)s[2] << 3U) | (((uint32_t)s[3] & 0x03U) << 11U);
            uint32_t v2 = ((uint32_t)s[3] >> 2U) | (((uint32_t)s[4] & 0x7FU) << 6U);
            uint32_t v3 = ((uint32_t)s[4] >> 7U) | ((uint32_t)s[5] << 1U) | (((uint32_t)s[6] & 0x0FU) << 9U);
            uint32_t v4 = ((uint32_t)s[6] >> 4U) | ((uint32_t)s[7] << 4U) | (((uint32_t)s[8] & 0x01U) << 12U);
            uint32_t v5 = ((uint32_t)s[8] >> 1U) | (((uint32_t)s[9] & 0x3FU) << 7U);
            uint32_t v6 = ((uint32_t)s[9] >> 6U) | ((uint32_t)s[10] << 2U) | (((uint32_t)s[11] & 0x07U) << 10U);
            uint32_t v7 = ((uint32_t)s[11] >> 3U) | ((uint32_t)s[12] << 5U);
            p->coeff[8U * i]        = base - (int32_t)v0;
            p->coeff[(8U * i) + 1U] = base - (int32_t)v1;
            p->coeff[(8U * i) + 2U] = base - (int32_t)v2;
            p->coeff[(8U * i) + 3U] = base - (int32_t)v3;
            p->coeff[(8U * i) + 4U] = base - (int32_t)v4;
            p->coeff[(8U * i) + 5U] = base - (int32_t)v5;
            p->coeff[(8U * i) + 6U] = base - (int32_t)v6;
            p->coeff[(8U * i) + 7U] = base - (int32_t)v7;
        }
        return;
    }
    if((bits == 10U) && (subtract == 0U)) {
        for(i = 0U; i < (NOXTLS_MLDSA_N / 4U); i += 1U) {
            const uint8_t *s = &in[5U * i];
            uint32_t v0 = (uint32_t)s[0] | (((uint32_t)s[1] & 0x03U) << 8U);
            uint32_t v1 = ((uint32_t)s[1] >> 2U) | (((uint32_t)s[2] & 0x0FU) << 6U);
            uint32_t v2 = ((uint32_t)s[2] >> 4U) | (((uint32_t)s[3] & 0x3FU) << 4U);
            uint32_t v3 = ((uint32_t)s[3] >> 6U) | ((uint32_t)s[4] << 2U);
            p->coeff[4U * i]        = (int32_t)v0;
            p->coeff[(4U * i) + 1U] = (int32_t)v1;
            p->coeff[(4U * i) + 2U] = (int32_t)v2;
            p->coeff[(4U * i) + 3U] = (int32_t)v3;
        }
        return;
    }

    {
        uint32_t acc = 0U;
        uint32_t nbits = 0U;
        uint32_t o = 0U;
        uint32_t mask = ((uint32_t)1U << bits) - 1U;

        for(i = 0U; i < NOXTLS_MLDSA_N; i += 1U) {
            uint32_t v = 0U;

            while(nbits < bits) {
                acc |= (uint32_t)in[o] << nbits;
                o += 1U;
                nbits += 8U;
            }
            v = acc & mask;
            acc >>= bits;
            nbits -= bits;
            p->coeff[i] = (subtract != 0U) ? (base - (int32_t)v) : (int32_t)v;
        }
    }
}

/**
 * @brief Decode an s1/s2 polynomial (BitUnpack with a = b = eta).
 * @param[in] spec Parameter set.
 * @param[out] p Output polynomial.
 * @param[in] in Encoded polynomial (spec->poly_eta_bytes).
 */
void noxtls_mldsa_polyeta_unpack(const noxtls_mldsa_param_spec_t *spec,
                                 noxtls_mldsa_poly_t *p, const uint8_t *in)
{
    noxtls_mldsa_bitunpack(p, in, spec->eta_bits, (int32_t)spec->eta, 1U);
}

/**
 * @brief Encode an s1/s2 polynomial (BitPack with a = b = eta).
 * @param[in] spec Parameter set.
 * @param[out] out Output (spec->poly_eta_bytes).
 * @param[in] p Polynomial with coefficients in [-eta, eta].
 */
void noxtls_mldsa_polyeta_pack(const noxtls_mldsa_param_spec_t *spec,
                               uint8_t *out, const noxtls_mldsa_poly_t *p)
{
    noxtls_mldsa_bitpack(out, p, spec->eta_bits, (int32_t)spec->eta, 1U);
}

#endif /* NOXTLS_FEATURE_ML_DSA */
