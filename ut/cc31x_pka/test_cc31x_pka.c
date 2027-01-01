/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    test_cc31x_pka.c
* Summary: Host-mockable unit tests for Nordic CC310/CC312 clean-room PKA
*          backend (4-bit signed Booth windowed P-256 ECC + RSA/DH MOD_EXP).
*
* Build & run (CC310 2 KiB SRAM / 2048-bit mode):
*   gcc -Wall -Wextra -Werror -O2 -DNOXTLS_NRF52840_CC310_ECC=1 \
*       -DNOXTLS_CC31X_HOST_MOCK=1 -I. -Inoxtls-lib -Inoxtls-lib/common \
*       -Inoxtls-lib/pkc -Inoxtls-lib/pkc/ecc -Inoxtls-lib/pkc/rsa \
*       ut/cc31x_pka/test_cc31x_pka.c \
*       noxtls-lib/pkc/ecc/noxtls_ecc_accel_nordic_cc31x.c \
*       noxtls-lib/pkc/rsa/noxtls_bn_platform.c \
*       noxtls-lib/common/noxtls_ct.c \
*       -o test_cc31x_pka && ./test_cc31x_pka
*
* Build & run (CC312 4 KiB SRAM / 3072-bit mode):
*   Same command with -DNOXTLS_NRF52840_CC310_ECC=0
*****************************************************************************/

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "noxtls_common.h"
#include "noxtls_ct.h"
#include "noxtls_ecc.h"
#include "noxtls_bn_platform.h"

/* Declarations from noxtls_ecc_accel_nordic_cc31x.c */
extern noxtls_return_t noxtls_ecc_point_multiply_accel_port(ecc_point_t *result,
                                                            const uint8_t *scalar,
                                                            const ecc_point_t *point,
                                                            const ecc_curve_params_t *curve);
extern noxtls_return_t noxtls_ecc_point_muladd_accel_port(ecc_point_t *result,
                                                          const uint8_t *scalar1,
                                                          const ecc_point_t *point1,
                                                          const uint8_t *scalar2,
                                                          const ecc_point_t *point2,
                                                          const ecc_curve_params_t *curve);
extern noxtls_return_t noxtls_cc31x_pka_mod_exp(uint8_t *out,
                                                const uint8_t *base,
                                                const uint8_t *exponent,
                                                uint32_t exp_len,
                                                const uint8_t *modulus,
                                                uint32_t mod_len);
extern noxtls_return_t noxtls_cc31x_pka_mod_mul(uint8_t *out,
                                                const uint8_t *a,
                                                uint32_t a_len,
                                                const uint8_t *b,
                                                uint32_t b_len,
                                                const uint8_t *modulus,
                                                uint32_t mod_len);
extern noxtls_return_t noxtls_cc31x_pka_mod_inv(uint8_t *out,
                                                const uint8_t *a,
                                                uint32_t a_len,
                                                const uint8_t *modulus,
                                                uint32_t mod_len);
extern noxtls_return_t noxtls_cc31x_pka_rsa_crt_private_op(uint8_t *output,
                                                           const uint8_t *input,
                                                           uint32_t len,
                                                           const uint8_t *n,
                                                           const uint8_t *e,
                                                           uint32_t e_len,
                                                           const uint8_t *p,
                                                           const uint8_t *q,
                                                           const uint8_t *dp,
                                                           const uint8_t *dq,
                                                           const uint8_t *qi,
                                                           const uint8_t *rand_r,
                                                           const uint8_t *rand_s,
                                                           uint32_t *fault);
extern void noxtls_cc31x_bn_register(void);
extern uint32_t noxtls_cc31x_mod_exp_operation_count(void);

/* =========================================================================
 * Minimal stubs for DRBG entropy and P-256 curve lookup
 * ========================================================================= */

static uint8_t s_mock_entropy[4] = { 0x12u, 0x34u, 0x56u, 0x78u };

noxtls_return_t noxtls_drbg_get_entropy(uint8_t *out, uint32_t len)
{
    uint32_t i;
    for(i = 0u; i < len; ++i) {
        out[i] = s_mock_entropy[i & 3u];
    }
    s_mock_entropy[0] ^= 0x5au;
    s_mock_entropy[1] += 0x1du;
    return NOXTLS_RETURN_SUCCESS;
}

static const uint8_t k_p256_p[32] = {
    0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff
};
static const uint8_t k_p256_a[32] = {
    0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xfc
};
static const uint8_t k_p256_b[32] = {
    0x5a,0xc6,0x35,0xd8,0xaa,0x3a,0x93,0xe7,0xb3,0xeb,0xbd,0x55,0x76,0x98,0x86,0xbc,
    0x65,0x1d,0x06,0xb0,0xcc,0x53,0xb0,0xf6,0x3b,0xce,0x3c,0x3e,0x27,0xd2,0x60,0x4b
};
static const uint8_t k_p256_n[32] = {
    0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x00,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xbc,0xe6,0xfa,0xad,0xa7,0x17,0x9e,0x84,0xf3,0xb9,0xca,0xc2,0xfc,0x63,0x25,0x51
};
static const uint8_t k_p256_gx[32] = {
    0x6b,0x17,0xd1,0xf2,0xe1,0x2c,0x42,0x47,0xf8,0xbc,0xe6,0xe5,0x63,0xa4,0x40,0xf2,
    0x77,0x03,0x7d,0x81,0x2d,0xeb,0x33,0xa0,0xf4,0xa1,0x39,0x45,0xd8,0x98,0xc2,0x96
};
static const uint8_t k_p256_gy[32] = {
    0x4f,0xe3,0x42,0xe2,0xfe,0x1a,0x7f,0x9b,0x8e,0xe7,0xeb,0x4a,0x7c,0x0f,0x9e,0x16,
    0x2b,0xce,0x33,0x57,0x6b,0x31,0x5e,0xce,0xcb,0xb6,0x40,0x68,0x37,0xbf,0x51,0xf5
};

static const uint8_t k_p384_p[48] = {
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xfe,
    0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xff,0xff,0xff,0xff
};
static const uint8_t k_p384_a[48] = {
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xfe,
    0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xff,0xff,0xff,0xfc
};
static const uint8_t k_p384_b[48] = {
    0xb3,0x31,0x2f,0xa7,0xe2,0x3e,0xe7,0xe4,0x98,0x8e,0x05,0x6b,0xe3,0xf8,0x2d,0x19,
    0x18,0x1d,0x9c,0x6e,0xfe,0x81,0x41,0x12,0x03,0x14,0x08,0x8f,0x50,0x13,0x87,0x5a,
    0xc6,0x56,0x39,0x8d,0x8a,0x2e,0xd1,0x9d,0x2a,0x85,0xc8,0xed,0xd3,0xec,0x2a,0xef
};
static const uint8_t k_p384_n[48] = {
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xc7,0x63,0x4d,0x81,0xf4,0x37,0x2d,0xdf,
    0x58,0x1a,0x0d,0xb2,0x48,0xb0,0xa7,0x7a,0xec,0xec,0x19,0x6a,0xcc,0xc5,0x29,0x73
};
static const uint8_t k_p384_gx[48] = {
    0xaa,0x87,0xca,0x22,0xbe,0x8b,0x05,0x37,0x8e,0xb1,0xc7,0x1e,0xf3,0x20,0xad,0x74,
    0x6e,0x1d,0x3b,0x62,0x8b,0xa7,0x9b,0x98,0x59,0xf7,0x41,0xe0,0x82,0x54,0x2a,0x38,
    0x55,0x02,0xf2,0x5d,0xbf,0x55,0x29,0x6c,0x3a,0x54,0x5e,0x38,0x72,0x76,0x0a,0xb7
};
static const uint8_t k_p384_gy[48] = {
    0x36,0x17,0xde,0x4a,0x96,0x26,0x2c,0x6f,0x5d,0x9e,0x98,0xbf,0x92,0x92,0xdc,0x29,
    0xf8,0xf4,0x1d,0xbd,0x28,0x9a,0x14,0x7c,0xe9,0xda,0x31,0x13,0xb5,0xf0,0xb8,0xc0,
    0x0a,0x60,0xb1,0xce,0x1d,0x7e,0x81,0x9d,0x7a,0x43,0x1d,0x7c,0x90,0xea,0x0e,0x5f
};

static ecc_curve_params_t s_p256_curve;
static ecc_curve_params_t s_p384_curve;

const ecc_curve_params_t *noxtls_ecc_curve_get(ecc_curve_t curve_type)
{
    if(curve_type == NOXTLS_ECC_SECP256R1) {
        s_p256_curve.p = k_p256_p;
        s_p256_curve.a = k_p256_a;
        s_p256_curve.b = k_p256_b;
        s_p256_curve.n = k_p256_n;
        s_p256_curve.size = 32u;
        s_p256_curve.n_size = 32u;
        s_p256_curve.curve_tag = NOXTLS_ECC_CURVE_TAG(NOXTLS_ECC_SECP256R1);
        memcpy(s_p256_curve.G.x, k_p256_gx, 32u);
        memcpy(s_p256_curve.G.y, k_p256_gy, 32u);
        s_p256_curve.G.size = 32u;
        return &s_p256_curve;
    }
    if(curve_type == NOXTLS_ECC_SECP384R1) {
        s_p384_curve.p = k_p384_p;
        s_p384_curve.a = k_p384_a;
        s_p384_curve.b = k_p384_b;
        s_p384_curve.n = k_p384_n;
        s_p384_curve.size = 48u;
        s_p384_curve.n_size = 48u;
        s_p384_curve.curve_tag = NOXTLS_ECC_CURVE_TAG(NOXTLS_ECC_SECP384R1);
        memcpy(s_p384_curve.G.x, k_p384_gx, 48u);
        memcpy(s_p384_curve.G.y, k_p384_gy, 48u);
        s_p384_curve.G.size = 48u;
        return &s_p384_curve;
    }
    return NULL;
}

/* =========================================================================
 * Functional CC310 / CC312 PKA MMIO hardware emulator
 * ========================================================================= */

#if defined(NOXTLS_NRF52840_CC310_ECC) && NOXTLS_NRF52840_CC310_ECC
#define MOCK_SRAM_WORDS 512u
#define MOCK_MAX_BITS   2048u
#else
#define MOCK_SRAM_WORDS 1024u
#define MOCK_MAX_BITS   3072u
#endif

#define MOCK_MAX_WORDS  (MOCK_MAX_BITS / 32u + 8u)

typedef struct {
    uint32_t sram[MOCK_SRAM_WORDS];
    uint32_t map[32];
    uint32_t special_map;
    uint32_t l0;
    uint32_t l1;
    uint32_t status;
    uint32_t sram_waddr;
    uint32_t sram_raddr;
    uint32_t clock_en;
    uint32_t wrapper_en;
    uint32_t sram_oob_errors;
    uint32_t np_mismatch_errors;
    uint32_t op_mod_add_count;
    uint32_t op_mod_sub_count;
    uint32_t op_mod_mul_count;
    uint32_t op_mod_exp_count;
    uint32_t op_mod_inv_count;
    uint32_t op_and_count;
    uint32_t op_xor_cmp_count;
    uint32_t inject_timeout_after;
    uint32_t poll_count;
} mock_pka_t;

static mock_pka_t g_pka;

static void mock_reset_stats(void)
{
    g_pka.sram_oob_errors = 0u;
    g_pka.np_mismatch_errors = 0u;
    g_pka.op_mod_add_count = 0u;
    g_pka.op_mod_sub_count = 0u;
    g_pka.op_mod_mul_count = 0u;
    g_pka.op_mod_exp_count = 0u;
    g_pka.op_mod_inv_count = 0u;
    g_pka.op_and_count = 0u;
    g_pka.op_xor_cmp_count = 0u;
    g_pka.inject_timeout_after = 0u;
    g_pka.poll_count = 0u;
}

/* Big-integer helpers (little-endian 32-bit limbs) for PKA model */
static int bn_cmp(const uint32_t *a, const uint32_t *b, uint32_t nw)
{
    uint32_t i;
    for(i = nw; i > 0u; --i) {
        if(a[i - 1u] != b[i - 1u]) return (a[i - 1u] < b[i - 1u]) ? -1 : 1;
    }
    return 0;
}

static uint32_t bn_add(uint32_t *r, const uint32_t *a, const uint32_t *b, uint32_t nw)
{
    uint64_t carry = 0u;
    uint32_t i;
    for(i = 0u; i < nw; ++i) {
        uint64_t s = (uint64_t)a[i] + b[i] + carry;
        r[i] = (uint32_t)s;
        carry = s >> 32;
    }
    return (uint32_t)carry;
}

static uint32_t bn_sub(uint32_t *r, const uint32_t *a, const uint32_t *b, uint32_t nw)
{
    uint64_t borrow = 0u;
    uint32_t i;
    for(i = 0u; i < nw; ++i) {
        uint64_t d = (uint64_t)a[i] - b[i] - borrow;
        r[i] = (uint32_t)d;
        borrow = (d >> 63) & 1u;
    }
    return (uint32_t)borrow;
}

static void bn_mod_add(uint32_t *r, const uint32_t *a, const uint32_t *b,
                       const uint32_t *m, uint32_t nw)
{
    uint32_t carry = bn_add(r, a, b, nw);
    if(carry != 0u || bn_cmp(r, m, nw) >= 0) {
        (void)bn_sub(r, r, m, nw);
    }
}

static void bn_mod_sub(uint32_t *r, const uint32_t *a, const uint32_t *b,
                       const uint32_t *m, uint32_t nw)
{
    uint32_t borrow = bn_sub(r, a, b, nw);
    if(borrow != 0u) {
        (void)bn_add(r, r, m, nw);
    }
}

/* r = (a * b) mod m (binary shift-add-reduce, exact for any nw <= MOCK_MAX_WORDS). */
static void bn_mod_mul(uint32_t *r, const uint32_t *a, const uint32_t *b,
                       const uint32_t *m, uint32_t nw)
{
    uint32_t prod[2u * MOCK_MAX_WORDS];
    uint32_t rem[MOCK_MAX_WORDS + 1u];
    uint32_t i, j;
    int32_t bit;

    memset(prod, 0, sizeof(prod));
    for(i = 0u; i < nw; ++i) {
        uint64_t carry = 0u;
        for(j = 0u; j < nw; ++j) {
            uint64_t cur = (uint64_t)prod[i + j] + ((uint64_t)a[i] * (uint64_t)b[j]) + carry;
            prod[i + j] = (uint32_t)cur;
            carry = cur >> 32;
        }
        prod[i + nw] += (uint32_t)carry;
    }

    memset(rem, 0, sizeof(rem));
    for(bit = (int32_t)(2u * nw * 32u) - 1; bit >= 0; --bit) {
        uint32_t carry = (prod[(uint32_t)bit >> 5] >> ((uint32_t)bit & 31u)) & 1u;
        for(i = 0u; i <= nw; ++i) {
            uint32_t nc = rem[i] >> 31;
            rem[i] = (rem[i] << 1) | carry;
            carry = nc;
        }
        if(rem[nw] != 0u || bn_cmp(rem, m, nw) >= 0) {
            uint32_t borrow = bn_sub(rem, rem, m, nw);
            rem[nw] -= borrow;
        }
    }
    memcpy(r, rem, (size_t)nw * sizeof(uint32_t));
}

static void bn_mod_exp(uint32_t *r, const uint32_t *base, const uint32_t *exp,
                       const uint32_t *m, uint32_t nw, uint32_t n_bits)
{
    uint32_t acc[MOCK_MAX_WORDS];
    uint32_t bcur[MOCK_MAX_WORDS];
    int32_t bit;

    memset(acc, 0, sizeof(acc));
    acc[0] = 1u;
    memset(bcur, 0, sizeof(bcur));
    memcpy(bcur, base, (size_t)nw * sizeof(uint32_t));
    while(bn_cmp(bcur, m, nw) >= 0) {
        (void)bn_sub(bcur, bcur, m, nw);
    }

    for(bit = (int32_t)n_bits - 1; bit >= 0; --bit) {
        bn_mod_mul(acc, acc, acc, m, nw);
        if(((exp[(uint32_t)bit >> 5] >> ((uint32_t)bit & 31u)) & 1u) != 0u) {
            bn_mod_mul(acc, acc, bcur, m, nw);
        }
    }
    memcpy(r, acc, (size_t)nw * sizeof(uint32_t));
}

static int bn_is_zero(const uint32_t *a, uint32_t nw)
{
    uint32_t i;
    for(i = 0u; i < nw; ++i) {
        if(a[i] != 0u) return 0;
    }
    return 1;
}

static void bn_rshift1(uint32_t *a, uint32_t nw, uint32_t top_carry)
{
    uint32_t i;
    for(i = 0u; i + 1u < nw; ++i) {
        a[i] = (a[i] >> 1) | (a[i + 1u] << 31);
    }
    a[nw - 1u] = (a[nw - 1u] >> 1) | (top_carry << 31);
}

/* Binary extended GCD modular inverse: r = a^-1 mod m for odd m and odd a in [1, m-1]. */
static void bn_mod_inv_odd(uint32_t *r, const uint32_t *a, const uint32_t *m, uint32_t nw)
{
    uint32_t u[MOCK_MAX_WORDS];
    uint32_t v[MOCK_MAX_WORDS];
    uint32_t x1[MOCK_MAX_WORDS];
    uint32_t x2[MOCK_MAX_WORDS];

    memset(u, 0, sizeof(u));
    memset(v, 0, sizeof(v));
    memset(x1, 0, sizeof(x1));
    memset(x2, 0, sizeof(x2));
    memcpy(u, a, (size_t)nw * sizeof(uint32_t));
    memcpy(v, m, (size_t)nw * sizeof(uint32_t));
    x1[0] = 1u;

    while(!bn_is_zero(u, nw) && !bn_is_zero(v, nw)) {
        while((u[0] & 1u) == 0u) {
            bn_rshift1(u, nw, 0u);
            if((x1[0] & 1u) == 0u) {
                bn_rshift1(x1, nw, 0u);
            } else {
                uint32_t c = bn_add(x1, x1, m, nw);
                bn_rshift1(x1, nw, c);
            }
        }
        while((v[0] & 1u) == 0u) {
            bn_rshift1(v, nw, 0u);
            if((x2[0] & 1u) == 0u) {
                bn_rshift1(x2, nw, 0u);
            } else {
                uint32_t c = bn_add(x2, x2, m, nw);
                bn_rshift1(x2, nw, c);
            }
        }
        if(bn_cmp(u, v, nw) >= 0) {
            (void)bn_sub(u, u, v, nw);
            bn_mod_sub(x1, x1, x2, m, nw);
        } else {
            (void)bn_sub(v, v, u, nw);
            bn_mod_sub(x2, x2, x1, m, nw);
        }
    }

    /* Check gcd == 1 (either u == 1 or v == 1). */
    if(bn_is_zero(u, nw)) {
        uint32_t i;
        int gcd1 = (v[0] == 1u);
        for(i = 1u; i < nw; ++i) {
            if(v[i] != 0u) gcd1 = 0;
        }
        if(gcd1) {
            memcpy(r, x2, (size_t)nw * sizeof(uint32_t));
        } else {
            memset(r, 0, (size_t)nw * sizeof(uint32_t));
        }
    } else {
        uint32_t i;
        int gcd1 = (u[0] == 1u);
        for(i = 1u; i < nw; ++i) {
            if(u[i] != 0u) gcd1 = 0;
        }
        if(gcd1) {
            memcpy(r, x1, (size_t)nw * sizeof(uint32_t));
        } else {
            memset(r, 0, (size_t)nw * sizeof(uint32_t));
        }
    }
}

/* Verify that Np stored in REG_NP matches floor(2^(l0 + 71) / N):
 * Np * N <= 2^(l0 + 71) < (Np + 1) * N. */
static void mock_verify_barrett_np(const uint32_t *n, const uint32_t *np,
                                   uint32_t nw, uint32_t l0)
{
    uint32_t prod[MOCK_MAX_WORDS + 4u];
    uint32_t prod_plus[MOCK_MAX_WORDS + 4u];
    uint32_t target[MOCK_MAX_WORDS + 4u];
    uint32_t pw = nw + 3u;
    uint32_t i, j;

    memset(prod, 0, sizeof(prod));
    for(i = 0u; i < 3u; ++i) {
        uint64_t carry = 0u;
        for(j = 0u; j < nw; ++j) {
            uint64_t cur = (uint64_t)prod[i + j] + ((uint64_t)np[i] * (uint64_t)n[j]) + carry;
            prod[i + j] = (uint32_t)cur;
            carry = cur >> 32;
        }
        prod[i + nw] += (uint32_t)carry;
    }

    memcpy(prod_plus, prod, (size_t)pw * sizeof(uint32_t));
    {
        uint64_t carry = 0u;
        for(i = 0u; i < pw; ++i) {
            uint64_t s = (uint64_t)prod_plus[i] + ((i < nw) ? n[i] : 0u) + carry;
            prod_plus[i] = (uint32_t)s;
            carry = s >> 32;
        }
    }

    memset(target, 0, sizeof(target));
    target[(l0 + 71u) >> 5] = 1u << ((l0 + 71u) & 31u);

    if(bn_cmp(prod, target, pw) > 0 || bn_cmp(target, prod_plus, pw) >= 0) {
        ++g_pka.np_mismatch_errors;
    }
}

static void mock_exec_opcode(uint32_t opcode)
{
    uint32_t op = (opcode >> 27) & 0x1fu;
    uint32_t len_id = (opcode >> 24) & 7u;
    uint32_t reg_a = (opcode >> 18) & 0x1fu;
    uint32_t imm_b = (opcode >> 17) & 1u;
    uint32_t reg_b = (opcode >> 12) & 0x1fu;
    uint32_t discard = (opcode >> 11) & 1u;
    uint32_t reg_r = (opcode >> 6) & 0x1fu;

    uint32_t reg_n = g_pka.special_map & 0x1fu;
    uint32_t reg_np = (g_pka.special_map >> 5) & 0x1fu;
    uint32_t nw = (g_pka.l0 + 31u) / 32u;
    uint32_t rw = (len_id == 0u) ? nw : ((g_pka.l1 + 31u) / 32u);

    uint32_t a[MOCK_MAX_WORDS];
    uint32_t b[MOCK_MAX_WORDS];
    uint32_t m[MOCK_MAX_WORDS];
    uint32_t res[MOCK_MAX_WORDS];
    uint32_t i;

    if(g_pka.map[reg_a] + rw > MOCK_SRAM_WORDS ||
       (!imm_b && g_pka.map[reg_b] + rw > MOCK_SRAM_WORDS) ||
       (!discard && g_pka.map[reg_r] + rw > MOCK_SRAM_WORDS) ||
       g_pka.map[reg_n] + nw > MOCK_SRAM_WORDS ||
       g_pka.map[reg_np] + 3u > MOCK_SRAM_WORDS) {
        ++g_pka.sram_oob_errors;
        return;
    }

    memset(a, 0, sizeof(a));
    memset(b, 0, sizeof(b));
    memset(m, 0, sizeof(m));
    memset(res, 0, sizeof(res));

    memcpy(a, &g_pka.sram[g_pka.map[reg_a]], (size_t)rw * sizeof(uint32_t));
    if(imm_b) {
        b[0] = reg_b;
    } else {
        memcpy(b, &g_pka.sram[g_pka.map[reg_b]], (size_t)rw * sizeof(uint32_t));
    }
    memcpy(m, &g_pka.sram[g_pka.map[reg_n]], (size_t)nw * sizeof(uint32_t));

    switch(op) {
        case 0x06u: /* MOD_ADD */
            ++g_pka.op_mod_add_count;
            bn_mod_add(res, a, b, m, nw);
            break;
        case 0x07u: /* MOD_SUB */
            ++g_pka.op_mod_sub_count;
            bn_mod_sub(res, a, b, m, nw);
            break;
        case 0x08u: /* AND */
            ++g_pka.op_and_count;
            for(i = 0u; i < rw; ++i) res[i] = a[i] & b[i];
            break;
        case 0x0au: /* XOR_COMPARE */
            ++g_pka.op_xor_cmp_count;
            for(i = 0u; i < rw; ++i) res[i] = a[i] ^ b[i];
            break;
        case 0x11u: /* MOD_MUL */
            ++g_pka.op_mod_mul_count;
            mock_verify_barrett_np(m, &g_pka.sram[g_pka.map[reg_np]], nw, g_pka.l0);
            bn_mod_mul(res, a, b, m, nw);
            /* Simulate undefined hardware overflow bits above L0 (cleared by AND N_MASK). */
            if(nw < MOCK_MAX_WORDS && g_pka.map[reg_r] + nw < MOCK_SRAM_WORDS) {
                g_pka.sram[g_pka.map[reg_r] + nw] = 0xdeadbeefu;
            }
            break;
        case 0x13u: /* MOD_EXP */
            ++g_pka.op_mod_exp_count;
            mock_verify_barrett_np(m, &g_pka.sram[g_pka.map[reg_np]], nw, g_pka.l0);
            bn_mod_exp(res, a, b, m, nw, g_pka.l0);
            break;
        case 0x15u: /* MOD_INV: r = b^-1 mod m; CC310 hardware requires odd b & clobbers reg_b */
            ++g_pka.op_mod_inv_count;
            if((b[0] & 1u) == 0u || (m[0] & 1u) == 0u) {
                fprintf(stderr, "FAIL: MOD_INV called with even operand or modulus!\n");
                exit(1);
            }
            bn_mod_inv_odd(res, b, m, nw);
            /* Real CC310 hardware destructively overwrites reg_b during binary GCD. */
            if(!imm_b && g_pka.map[reg_b] + nw <= MOCK_SRAM_WORDS) {
                g_pka.sram[g_pka.map[reg_b]] = 0x12345678u;
            }
            break;
        default:
            fprintf(stderr, "FAIL: unknown PKA opcode 0x%02x\n", op);
            exit(1);
    }

    {
        uint32_t any = 0u;
        for(i = 0u; i < rw; ++i) any |= res[i];
        g_pka.status = (any == 0u) ? (1u << 12) : 0u;
    }

    if(!discard) {
        memcpy(&g_pka.sram[g_pka.map[reg_r]], res, (size_t)rw * sizeof(uint32_t));
    }
}

void noxtls_cc31x_mock_wrapper_enable(uint32_t val)
{
    g_pka.wrapper_en = val;
}

uint32_t noxtls_cc31x_mock_read(uint32_t offset)
{
    if(offset < 0x080u && (offset & 3u) == 0u) {
        return g_pka.map[offset >> 2];
    }
    switch(offset) {
        case 0x088u: /* STATUS */
            return g_pka.status;
        case 0x0b0u: /* PIPE_READY */
        case 0x0b4u: /* DONE */
            if(g_pka.inject_timeout_after != 0u) {
                ++g_pka.poll_count;
                if(g_pka.poll_count >= g_pka.inject_timeout_after) {
                    return 0u;
                }
            }
            return 1u;
        case 0x0dcu: /* SRAM_RDATA */
            if(g_pka.sram_raddr >= MOCK_SRAM_WORDS) {
                ++g_pka.sram_oob_errors;
                return 0u;
            }
            return g_pka.sram[g_pka.sram_raddr++];
        default:
            return 0u;
    }
}

void noxtls_cc31x_mock_write(uint32_t offset, uint32_t val)
{
    if(offset < 0x080u && (offset & 3u) == 0u) {
        g_pka.map[offset >> 2] = val;
        return;
    }
    switch(offset) {
        case 0x080u: /* OPCODE */
            mock_exec_opcode(val);
            break;
        case 0x084u: /* SPECIAL_MAP */
            g_pka.special_map = val;
            break;
        case 0x08cu: /* RESET */
            g_pka.status = 0u;
            if(g_pka.inject_timeout_after != 0u && g_pka.poll_count >= g_pka.inject_timeout_after) {
                g_pka.inject_timeout_after = 0u;
            }
            break;
        case 0x090u: /* L0 */
            g_pka.l0 = val;
            break;
        case 0x094u: /* L1 */
            g_pka.l1 = val;
            break;
        case 0x0d4u: /* SRAM_ADDR */
            g_pka.sram_waddr = val;
            break;
        case 0x0d8u: /* SRAM_WDATA */
            if(g_pka.sram_waddr >= MOCK_SRAM_WORDS) {
                ++g_pka.sram_oob_errors;
                return;
            }
            g_pka.sram[g_pka.sram_waddr++] = val;
            break;
        case 0x0e4u: /* SRAM_RADDR */
            g_pka.sram_raddr = val;
            break;
        case 0x81cu: /* CLOCK */
            g_pka.clock_en = val;
            break;
        default:
            break;
    }
}

static int assert_sram_zero(const char *ctx)
{
    uint32_t i;
    for(i = 0u; i < MOCK_SRAM_WORDS; ++i) {
        if(g_pka.sram[i] != 0u) {
            fprintf(stderr, "FAIL [%s]: PKA SRAM word %u not wiped (0x%08x)\n",
                    ctx, i, g_pka.sram[i]);
            return 0;
        }
    }
    if(g_pka.sram_oob_errors != 0u) {
        fprintf(stderr, "FAIL [%s]: %u PKA SRAM out-of-bounds accesses\n",
                ctx, g_pka.sram_oob_errors);
        return 0;
    }
    if(g_pka.np_mismatch_errors != 0u) {
        fprintf(stderr, "FAIL [%s]: %u Barrett Np verification failures\n",
                ctx, g_pka.np_mismatch_errors);
        return 0;
    }
    if(g_pka.clock_en != 0u) {
        fprintf(stderr, "FAIL [%s]: PKA clock left enabled\n", ctx);
        return 0;
    }
    return 1;
}

/* =========================================================================
 * Reference big-endian modular exponentiation for test verification
 * ========================================================================= */
static void ref_mod_exp_be(uint8_t *out, const uint8_t *base,
                           const uint8_t *exp, uint32_t exp_len,
                           const uint8_t *mod, uint32_t mod_len)
{
    uint32_t nw = (mod_len + 3u) / 4u;
    uint32_t m[MOCK_MAX_WORDS];
    uint32_t b[MOCK_MAX_WORDS];
    uint32_t acc[MOCK_MAX_WORDS];
    uint32_t i;
    int32_t bit;

    if(mod_len == 0u || mod_len > (MOCK_MAX_WORDS * 4u)) {
        return;
    }

    memset(m, 0, sizeof(m));
    memset(b, 0, sizeof(b));
    memset(acc, 0, sizeof(acc));
    acc[0] = 1u;

    for(i = 0u; i < mod_len; ++i) {
        uint32_t pos = (mod_len - i) - 1u;
        uint32_t widx = pos >> 2;
        if(widx < MOCK_MAX_WORDS) {
            m[widx] |= ((uint32_t)mod[i]) << ((pos & 3u) << 3);
            b[widx] |= ((uint32_t)base[i]) << ((pos & 3u) << 3);
        }
    }
    while(bn_cmp(b, m, nw) >= 0) {
        (void)bn_sub(b, b, m, nw);
    }
    for(bit = (int32_t)(exp_len * 8u) - 1; bit >= 0; --bit) {
        bn_mod_mul(acc, acc, acc, m, nw);
        if(((exp[exp_len - 1u - ((uint32_t)bit >> 3)] >> ((uint32_t)bit & 7u)) & 1u) != 0u) {
            bn_mod_mul(acc, acc, b, m, nw);
        }
    }
    memset(out, 0, mod_len);
    for(i = 0u; i < mod_len; ++i) {
        uint32_t pos = (mod_len - i) - 1u;
        uint32_t widx = pos >> 2;
        out[i] = (widx < MOCK_MAX_WORDS) ? (uint8_t)((acc[widx] >> ((pos & 3u) << 3)) & 0xffu) : 0u;
    }
}

/* =========================================================================
 * P-256 4-bit Signed Booth Windowed ECC Tests
 * ========================================================================= */

static int test_p256_booth_vectors(void)
{
    const ecc_curve_params_t *curve = noxtls_ecc_curve_get(NOXTLS_ECC_SECP256R1);
    ecc_point_t res;
    uint32_t ref_mul_ops = 0u;
    uint32_t ref_add_ops = 0u;

    /* NIST / RFC 5903 P-256 scalar multiply vectors:
     * 1) k = 1 -> G
     * 2) k = 2 -> 2G
     * 3) k = n - 1 -> -G = (Gx, p - Gy)
     * 4) RFC 5903 / NIST test scalar k = 0xC88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433
     */
    static const struct {
        const char *name;
        uint8_t k[32];
        uint8_t exp_x[32];
        uint8_t exp_y[32];
    } vectors[] = {
        {
            "1*G",
            { 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1 },
            { 0x6b,0x17,0xd1,0xf2,0xe1,0x2c,0x42,0x47,0xf8,0xbc,0xe6,0xe5,0x63,0xa4,0x40,0xf2,
              0x77,0x03,0x7d,0x81,0x2d,0xeb,0x33,0xa0,0xf4,0xa1,0x39,0x45,0xd8,0x98,0xc2,0x96 },
            { 0x4f,0xe3,0x42,0xe2,0xfe,0x1a,0x7f,0x9b,0x8e,0xe7,0xeb,0x4a,0x7c,0x0f,0x9e,0x16,
              0x2b,0xce,0x33,0x57,0x6b,0x31,0x5e,0xce,0xcb,0xb6,0x40,0x68,0x37,0xbf,0x51,0xf5 }
        },
        {
            "2*G",
            { 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,2 },
            { 0x7c,0xf2,0x7b,0x18,0x8d,0x03,0x4f,0x7e,0x8a,0x52,0x38,0x03,0x04,0xb5,0x1a,0xc3,
              0xc0,0x89,0x69,0xe2,0x77,0xf2,0x1b,0x35,0xa6,0x0b,0x48,0xfc,0x47,0x66,0x99,0x78 },
            { 0x07,0x77,0x55,0x10,0xdb,0x8e,0xd0,0x40,0x29,0x3d,0x9a,0xc6,0x9f,0x74,0x30,0xdb,
              0xba,0x7d,0xad,0xe6,0x3c,0xe9,0x82,0x29,0x9e,0x04,0xb7,0x9d,0x22,0x78,0x73,0xd1 }
        },
        {
            "(n-1)*G = -G",
            { 0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x00,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
              0xbc,0xe6,0xfa,0xad,0xa7,0x17,0x9e,0x84,0xf3,0xb9,0xca,0xc2,0xfc,0x63,0x25,0x50 },
            { 0x6b,0x17,0xd1,0xf2,0xe1,0x2c,0x42,0x47,0xf8,0xbc,0xe6,0xe5,0x63,0xa4,0x40,0xf2,
              0x77,0x03,0x7d,0x81,0x2d,0xeb,0x33,0xa0,0xf4,0xa1,0x39,0x45,0xd8,0x98,0xc2,0x96 },
            { 0xb0,0x1c,0xbd,0x1c,0x01,0xe5,0x80,0x65,0x71,0x18,0x14,0xb5,0x83,0xf0,0x61,0xe9,
              0xd4,0x31,0xcc,0xa9,0x94,0xce,0xa1,0x31,0x34,0x49,0xbf,0x97,0xc8,0x40,0xae,0x0a }
        },
        {
            "NIST_CAVP_KEYPAIR_1",
            { 0xc9,0x80,0x68,0x98,0xa0,0x33,0x49,0x16,0xc8,0x60,0x74,0x88,0x80,0xa5,0x41,0xf0,
              0x93,0xb5,0x79,0xa9,0xb1,0xf3,0x29,0x34,0xd8,0x6c,0x36,0x3c,0x39,0x80,0x03,0x57 },
            { 0xd0,0x72,0x0d,0xc6,0x91,0xaa,0x80,0x09,0x6b,0xa3,0x2f,0xed,0x1c,0xb9,0x7c,0x2b,
              0x62,0x06,0x90,0xd0,0x6d,0xe0,0x31,0x7b,0x86,0x18,0xd5,0xce,0x65,0xeb,0x72,0x8f },
            { 0x96,0x81,0xb5,0x17,0xb1,0xcd,0xa1,0x7d,0x0d,0x83,0xd3,0x35,0xd9,0xc4,0xa8,0xa9,
              0xa9,0xb0,0xb1,0xb3,0xc7,0x10,0x6d,0x8f,0x3c,0x72,0xbc,0x50,0x93,0xdc,0x27,0x5f }
        },
        {
            "NIST_CAVP_KEYPAIR_2",
            { 0x71,0x07,0x35,0xc8,0x38,0x8f,0x48,0xc6,0x84,0xa9,0x7b,0xd6,0x67,0x51,0xcc,0x5f,
              0x5a,0x12,0x2d,0x6b,0x9a,0x96,0xa2,0xdb,0xe7,0x36,0x62,0xf7,0x82,0x17,0x44,0x6d },
            { 0xf6,0x83,0x6a,0x8a,0xdd,0x91,0xcb,0x18,0x2d,0x8d,0x25,0x8d,0xda,0x66,0x80,0x69,
              0x0e,0xb7,0x24,0xa6,0x6d,0xc3,0xbb,0x60,0xd2,0x32,0x25,0x65,0xc3,0x9e,0x4a,0xb9 },
            { 0x1f,0x83,0x7a,0xa3,0x28,0x64,0x87,0x0c,0xb8,0xe8,0xd0,0xac,0x2f,0xf3,0x1f,0x82,
              0x4e,0x7b,0xed,0xdc,0x4b,0xb7,0xad,0x72,0xc1,0x73,0xad,0x97,0x4b,0x28,0x9d,0xc2 }
        }
    };

    size_t i;
    for(i = 0u; i < sizeof(vectors) / sizeof(vectors[0]); ++i) {
        noxtls_return_t rc;
        mock_reset_stats();
        memset(&res, 0, sizeof(res));
        rc = noxtls_ecc_point_multiply_accel_port(&res, vectors[i].k, &curve->G, curve);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            fprintf(stderr, "FAIL [%s]: rc=%d stage=%u\n",
                    vectors[i].name, (int)rc, noxtls_ecc_accel_last_stage());
            return 0;
        }
        if(res.size != 32u ||
           memcmp(res.x, vectors[i].exp_x, 32u) != 0 ||
           memcmp(res.y, vectors[i].exp_y, 32u) != 0) {
            fprintf(stderr, "FAIL [%s]: point mismatch!\n", vectors[i].name);
            return 0;
        }
        if(noxtls_ecc_accel_last_stage() != 8u ||
           !noxtls_ecc_accel_is_ready() ||
           !noxtls_ecc_accel_input_echo_ok()) {
            fprintf(stderr, "FAIL [%s]: unexpected telemetry state\n", vectors[i].name);
            return 0;
        }
        if(!assert_sram_zero(vectors[i].name)) return 0;

        if(i == 0u) {
            ref_mul_ops = g_pka.op_mod_mul_count;
            ref_add_ops = g_pka.op_mod_add_count;
            /* Old 288-bit double-and-add-always did 7497 MOD_MULs (288*26 + 9);
             * 4-bit signed Booth cuts this to 4761 MOD_MULs (-36.5% total, -74% adds). */
            if(ref_mul_ops >= 4900u) {
                fprintf(stderr, "FAIL: expected windowed MOD_MUL reduction, got %u\n", ref_mul_ops);
                return 0;
            }
            printf("  [PASS] %s (MOD_MUL=%u vs 7497 baseline, %.1f%% reduction)\n",
                   vectors[i].name, ref_mul_ops,
                   (1.0 - ((double)ref_mul_ops / 7497.0)) * 100.0);
        } else {
            /* Constant-time check: identical PKA op counts across all scalars. */
            if(g_pka.op_mod_mul_count != ref_mul_ops ||
               g_pka.op_mod_add_count != ref_add_ops) {
                fprintf(stderr, "FAIL [%s]: non-constant op counts! mul=%u/%u add=%u/%u\n",
                        vectors[i].name, g_pka.op_mod_mul_count, ref_mul_ops,
                        g_pka.op_mod_add_count, ref_add_ops);
                return 0;
            }
            printf("  [PASS] %s (constant-time verified: MOD_MUL=%u)\n",
                   vectors[i].name, g_pka.op_mod_mul_count);
        }
    }

    /* RFC 5903 ECDH shared secret: k_r * (k_i * G) == k_i * (k_r * G) */
    {
        static const uint8_t k_r[32] = {
            0xc6,0xef,0x9c,0x5d,0x78,0xae,0x01,0x2a,0x01,0x11,0xa4,0xae,0xb3,0xbb,0x66,0x60,
            0x26,0x51,0xd0,0x49,0x5d,0x03,0x85,0x22,0x80,0x00,0x53,0x81,0xbe,0x73,0xc0,0x6c
        };
        ecc_point_t q_i, q_r, ss1, ss2;
        mock_reset_stats();
        if(noxtls_ecc_point_multiply_accel_port(&q_i, vectors[3].k, &curve->G, curve) != NOXTLS_RETURN_SUCCESS ||
           noxtls_ecc_point_multiply_accel_port(&q_r, k_r, &curve->G, curve) != NOXTLS_RETURN_SUCCESS ||
           noxtls_ecc_point_multiply_accel_port(&ss1, k_r, &q_i, curve) != NOXTLS_RETURN_SUCCESS ||
           noxtls_ecc_point_multiply_accel_port(&ss2, vectors[3].k, &q_r, curve) != NOXTLS_RETURN_SUCCESS ||
           memcmp(ss1.x, ss2.x, 32u) != 0 || memcmp(ss1.y, ss2.y, 32u) != 0) {
            fprintf(stderr, "FAIL [ECDH commutativity]: shared secrets differ!\n");
            return 0;
        }
        if(!assert_sram_zero("ECDH commutativity")) return 0;
        printf("  [PASS] P-256 ECDH commutativity (k_r * Q_i == k_i * Q_r)\n");
    }

    return 1;
}

/* =========================================================================
 * CC310 / CC312 PKA MOD_EXP (RSA / DH / CRT) Tests
 * ========================================================================= */

static void fill_deterministic_odd(uint8_t *buf, uint32_t len, uint32_t seed)
{
    uint32_t i;
    uint32_t s = seed;
    for(i = 0u; i < len; ++i) {
        s = s * 1664525u + 1013904223u;
        buf[i] = (uint8_t)(s >> 24);
    }
    buf[0] |= 0x80u;            /* Exact bitlen = len * 8 */
    buf[len - 1u] |= 0x01u;     /* Odd modulus */
}

static int test_mod_exp_size(const char *label, uint32_t mod_bytes,
                             const uint8_t *exp, uint32_t exp_len,
                             int unreduced_base, int inplace)
{
    uint8_t mod[384];
    uint8_t base[384];
    uint8_t hw_out[384];
    uint8_t ref_out[384];
    noxtls_return_t rc;
    uint32_t i;

    fill_deterministic_odd(mod, mod_bytes, 0x1000u + mod_bytes);
    fill_deterministic_odd(base, mod_bytes, 0x9000u + mod_bytes);
    if(unreduced_base) {
        /* Force N <= base < 2*N (both have MSB=1, so base >= N if base[0] == 0xff). */
        base[0] = 0xffu;
        mod[0] = 0x80u;
    } else {
        base[0] &= 0x7fu; /* Strictly < mod since mod[0] >= 0x80 */
    }

    ref_mod_exp_be(ref_out, base, exp, exp_len, mod, mod_bytes);

    mock_reset_stats();
    if(inplace) {
        memcpy(hw_out, base, mod_bytes);
        rc = noxtls_bn_platform_try_mod_exp(hw_out, hw_out, exp, exp_len, mod, mod_bytes);
    } else {
        memset(hw_out, 0xa5, mod_bytes);
        rc = noxtls_bn_platform_try_mod_exp(hw_out, base, exp, exp_len, mod, mod_bytes);
    }

    if(rc != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "FAIL [%s]: rc=%d\n", label, (int)rc);
        return 0;
    }
    if(memcmp(hw_out, ref_out, mod_bytes) != 0) {
        fprintf(stderr, "FAIL [%s]: result mismatch!\n", label);
        for(i = 0u; i < 16u && i < mod_bytes; ++i) {
            fprintf(stderr, "  [%u] hw=%02x ref=%02x\n", i, hw_out[i], ref_out[i]);
        }
        return 0;
    }
    if(g_pka.op_mod_exp_count != 1u) {
        fprintf(stderr, "FAIL [%s]: expected 1 MOD_EXP op, got %u\n", label, g_pka.op_mod_exp_count);
        return 0;
    }
    if(!assert_sram_zero(label)) return 0;

    printf("  [PASS] %s (%u-bit modulus, %u-byte exp, Barrett Np & SRAM wipe verified)\n",
           label, mod_bytes * 8u, exp_len);
    return 1;
}

static int test_mod_exp_suite(void)
{
    static const uint8_t e_65537[3] = { 0x01u, 0x00u, 0x01u };
    uint8_t d_1024[128];
    uint8_t d_2048[256];
    uint8_t even_mod[256];
    uint8_t small_mod[8];
    uint8_t base[384];
    uint8_t out[384];
    noxtls_return_t rc;

    noxtls_cc31x_bn_register();

    fill_deterministic_odd(d_1024, sizeof(d_1024), 0x4242u);
    d_1024[0] &= 0x7fu;
    fill_deterministic_odd(d_2048, sizeof(d_2048), 0x7777u);
    d_2048[0] &= 0x7fu;

    if(!test_mod_exp_size("MOD_EXP 128-bit e=65537", 16u, e_65537, 3u, 0, 0)) return 0;
    if(!test_mod_exp_size("MOD_EXP 256-bit e=65537", 32u, e_65537, 3u, 0, 0)) return 0;
    if(!test_mod_exp_size("RSA-1024 / RSA-2048-CRT e=65537", 128u, e_65537, 3u, 0, 0)) return 0;
    if(!test_mod_exp_size("RSA-1024 / RSA-2048-CRT full-d", 128u, d_1024, 128u, 0, 1)) return 0;
    if(!test_mod_exp_size("RSA-3072-CRT (1536-bit) e=65537", 192u, e_65537, 3u, 0, 0)) return 0;
    if(!test_mod_exp_size("RSA-2048 / RSA-4096-CRT e=65537", 256u, e_65537, 3u, 0, 0)) return 0;
    if(!test_mod_exp_size("RSA-2048 / RSA-4096-CRT unreduced base", 256u, e_65537, 3u, 1, 1)) return 0;
    if(!test_mod_exp_size("RSA-2048 / RSA-4096-CRT full-d", 256u, d_2048, 256u, 0, 0)) return 0;

#if defined(NOXTLS_NRF52840_CC310_ECC) && NOXTLS_NRF52840_CC310_ECC
    /* On CC310 (2 KiB SRAM, 2048-bit max), 3072-bit must cleanly decline without touching SRAM. */
    {
        uint8_t big_mod[384];
        fill_deterministic_odd(big_mod, 384u, 0x3072u);
        fill_deterministic_odd(base, 384u, 0x1111u);
        base[0] &= 0x7fu;
        memset(out, 0x5au, 384u);
        mock_reset_stats();
        rc = noxtls_bn_platform_try_mod_exp(out, base, e_65537, 3u, big_mod, 384u);
        if(rc != NOXTLS_RETURN_NOT_SUPPORTED || out[0] != 0x5au || !assert_sram_zero("CC310 3072 decline")) {
            fprintf(stderr, "FAIL [CC310 3072-bit decline]: rc=%d\n", (int)rc);
            return 0;
        }
        printf("  [PASS] CC310 3072-bit cleanly declines (2 KiB SRAM protected)\n");
    }
#else
    /* On CC312 (4 KiB SRAM, 3072-bit max), 3072-bit runs in hardware! */
    if(!test_mod_exp_size("CC312 RSA-3072 e=65537", 384u, e_65537, 3u, 0, 0)) return 0;
#endif

    /* Even modulus declines cleanly. */
    fill_deterministic_odd(even_mod, 256u, 0x2222u);
    even_mod[255] &= 0xfeu;
    fill_deterministic_odd(base, 256u, 0x3333u);
    base[0] &= 0x7fu;
    memset(out, 0x3cu, 256u);
    rc = noxtls_bn_platform_try_mod_exp(out, base, e_65537, 3u, even_mod, 256u);
    if(rc != NOXTLS_RETURN_NOT_SUPPORTED || out[0] != 0x3cu) {
        fprintf(stderr, "FAIL [even modulus decline]: rc=%d\n", (int)rc);
        return 0;
    }

    /* Undersized modulus (<128 bits) declines cleanly. */
    fill_deterministic_odd(small_mod, 8u, 0x4444u);
    rc = noxtls_bn_platform_try_mod_exp(out, base, e_65537, 3u, small_mod, 8u);
    if(rc != NOXTLS_RETURN_NOT_SUPPORTED) {
        fprintf(stderr, "FAIL [small modulus decline]: rc=%d\n", (int)rc);
        return 0;
    }

    /* Zero base -> zero output. */
    fill_deterministic_odd(even_mod, 128u, 0x5555u);
    memset(base, 0, 128u);
    memset(out, 0xff, 128u);
    rc = noxtls_bn_platform_try_mod_exp(out, base, e_65537, 3u, even_mod, 128u);
    if(rc != NOXTLS_RETURN_SUCCESS || out[0] != 0u || out[127] != 0u) {
        fprintf(stderr, "FAIL [zero base]: rc=%d\n", (int)rc);
        return 0;
    }

    /* Fault / timeout injection during MOD_EXP: must not clobber out & must wipe SRAM. */
    fill_deterministic_odd(even_mod, 128u, 0x6666u);
    fill_deterministic_odd(base, 128u, 0x7777u);
    base[0] &= 0x7fu;
    memset(out, 0x7eu, 128u);
    mock_reset_stats();
    g_pka.inject_timeout_after = 10u;
    rc = noxtls_bn_platform_try_mod_exp(out, base, e_65537, 3u, even_mod, 128u);
    if(rc != NOXTLS_RETURN_NOT_SUPPORTED || out[0] != 0x7eu || !assert_sram_zero("MOD_EXP timeout")) {
        fprintf(stderr, "FAIL [MOD_EXP timeout]: rc=%d\n", (int)rc);
        return 0;
    }

    if(noxtls_cc31x_mod_exp_operation_count() < 8u) {
        fprintf(stderr, "FAIL: unexpected mod_exp op count %u\n",
                noxtls_cc31x_mod_exp_operation_count());
        return 0;
    }

    noxtls_bn_platform_register(NULL);
    printf("  [PASS] MOD_EXP edge cases, timeout recovery, and SRAM wipe verified\n");
    return 1;
}

/* =========================================================================
 * CC310 / CC312 PKA MOD_MUL, MOD_INV, and Fused RSA CRT Tests
 * ========================================================================= */

static int test_mod_mul_and_inv_suite(void)
{
    uint8_t mod[256];
    uint8_t a[256];
    uint8_t b[256];
    uint8_t inv[256];
    uint8_t prod[256];
    static const uint32_t sizes[] = { 32u, 48u, 128u, 256u };
    size_t si;
    noxtls_return_t rc;

    noxtls_cc31x_bn_register();

    for(si = 0u; si < sizeof(sizes) / sizeof(sizes[0]); ++si) {
        uint32_t nb = sizes[si];
        int parity;

        fill_deterministic_odd(mod, nb, 0xa000u + nb);
        /* Use prime-like modulus with low bits set; test both odd and even inputs,
         * and force bit 31 set in word 0 to guard against sign-bit zero-check bugs! */
        for(parity = 0; parity < 2; ++parity) {
            uint32_t tries;
            int found = 0;
            for(tries = 0u; tries < 32u; ++tries) {
                fill_deterministic_odd(a, nb, 0xb000u + nb + (tries * 17u) + (uint32_t)parity);
                a[0] &= 0x7fu;
                a[nb - 4u] |= 0x80u; /* Force bit 31 of LE word 0 to 1 */
                if(parity == 0) {
                    a[nb - 1u] &= 0xfeu; /* Even input */
                } else {
                    a[nb - 1u] |= 0x01u; /* Odd input */
                }
                mock_reset_stats();
                rc = noxtls_bn_platform_try_mod_inv(inv, a, nb, mod, nb);
                if(rc == NOXTLS_RETURN_SUCCESS) {
                    found = 1;
                    break;
                }
            }
            if(!found) {
                fprintf(stderr, "FAIL [MOD_INV %u-bit parity=%d]: could not find invertible input\n",
                        nb * 8u, parity);
                return 0;
            }
            if(g_pka.op_mod_inv_count != 1u || !assert_sram_zero("MOD_INV")) {
                return 0;
            }
            /* Verify a * inv == 1 (mod m) via hardware MOD_MUL! */
            mock_reset_stats();
            rc = noxtls_bn_platform_try_mod_mul(prod, a, nb, inv, nb, mod, nb);
            if(rc != NOXTLS_RETURN_SUCCESS || !assert_sram_zero("MOD_MUL verify")) {
                fprintf(stderr, "FAIL [MOD_MUL %u-bit]: rc=%d\n", nb * 8u, (int)rc);
                return 0;
            }
            {
                uint32_t i;
                for(i = 0u; i + 1u < nb; ++i) {
                    if(prod[i] != 0u) {
                        fprintf(stderr, "FAIL [MOD_INV*a != 1 at %u-bit]\n", nb * 8u);
                        return 0;
                    }
                }
                if(prod[nb - 1u] != 1u) {
                    fprintf(stderr, "FAIL [MOD_INV*a lsb != 1 at %u-bit]\n", nb * 8u);
                    return 0;
                }
            }
        }
        printf("  [PASS] MOD_INV (odd & even, bit-31 set) + MOD_MUL (%u-bit)\n", nb * 8u);
    }

    /* Non-invertible input (gcd(a, mod) > 1): mod = 3 * k -> a = 3 must fail cleanly! */
    memset(mod, 0, 32u);
    mod[0] = 0x90u;
    mod[31] = 0x03u; /* Divisible by 3 (0x90 % 3 == 0, 0x03 % 3 == 0, odd) */
    memset(a, 0, 32u);
    a[31] = 0x03u;
    mock_reset_stats();
    rc = noxtls_bn_platform_try_mod_inv(inv, a, 32u, mod, 32u);
    if(rc != NOXTLS_RETURN_FAILED || !assert_sram_zero("MOD_INV non-invertible")) {
        fprintf(stderr, "FAIL [MOD_INV non-invertible]: expected FAILED, got %d\n", (int)rc);
        return 0;
    }

    /* Direct MOD_MUL check: a * b == b * a mod m. */
    fill_deterministic_odd(mod, 128u, 0xc111u);
    fill_deterministic_odd(a, 128u, 0xc222u);
    fill_deterministic_odd(b, 128u, 0xc333u);
    a[0] &= 0x7fu;
    b[0] &= 0x7fu;
    if(noxtls_cc31x_pka_mod_mul(prod, a, 128u, b, 128u, mod, 128u) != NOXTLS_RETURN_SUCCESS ||
       noxtls_cc31x_pka_mod_mul(inv, b, 128u, a, 128u, mod, 128u) != NOXTLS_RETURN_SUCCESS ||
       memcmp(prod, inv, 128u) != 0 || !assert_sram_zero("MOD_MUL commute")) {
        fprintf(stderr, "FAIL [MOD_MUL commutativity]\n");
        return 0;
    }

    noxtls_bn_platform_register(NULL);
    noxtls_bn_platform_register_ext(NULL);
    printf("  [PASS] MOD_INV non-invertible rejection & MOD_MUL commutativity verified\n");
    return 1;
}

static int test_rsa_crt_suite(void)
{
    static const uint8_t e_65537[3] = { 0x01u, 0x00u, 0x01u };
    static const uint8_t k_rsa_n[64] = {
        0xa8,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x6c,
        0xa0,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x52,0x1d
    };
    static const uint8_t k_rsa_p[32] = {
        0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x31
    };
    static const uint8_t k_rsa_q[32] = {
        0xe0,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0xad
    };
    static const uint8_t k_rsa_dp[32] = {
        0x5a,0x95,0xa5,0x6a,0x5a,0x95,0xa5,0x6a,0x5a,0x95,0xa5,0x6a,0x5a,0x95,0xa5,0x6a,
        0x5a,0x95,0xa5,0x6a,0x5a,0x95,0xa5,0x6a,0x5a,0x95,0xa5,0x6a,0x5a,0x95,0xa5,0x81
    };
    static const uint8_t k_rsa_dq[32] = {
        0x52,0x64,0x6d,0x9b,0x92,0x64,0x6d,0x9b,0x92,0x64,0x6d,0x9b,0x92,0x64,0x6d,0x9b,
        0x92,0x64,0x6d,0x9b,0x92,0x64,0x6d,0x9b,0x92,0x64,0x6d,0x9b,0x92,0x64,0x6e,0x39
    };
    static const uint8_t k_rsa_qi[32] = {
        0xba,0xaa,0x0d,0xff,0xc5,0x3f,0xe9,0xf7,0xf7,0xbc,0xfc,0xe6,0xde,0xd6,0x93,0x90,
        0x77,0x56,0x2c,0xc0,0x50,0xc8,0x1e,0x4b,0x0b,0x5c,0x24,0x42,0x8d,0x98,0xf5,0x49
    };
    static const uint8_t k_rsa_d[64] = {
        0x9a,0x9f,0x15,0x60,0xea,0x9f,0x15,0x60,0xea,0x9f,0x15,0x60,0xea,0x9f,0x15,0x60,
        0xea,0x9f,0x15,0x60,0xea,0x9f,0x15,0x60,0xea,0x9f,0x15,0x60,0xea,0x9f,0x16,0xaf,
        0x02,0x5a,0xfd,0xa5,0x02,0x5a,0xfd,0xa5,0x02,0x5a,0xfd,0xa5,0x02,0x5a,0xfd,0xa5,
        0x02,0x5a,0xfd,0xa5,0x02,0x5a,0xfd,0xa5,0x02,0x5a,0xfd,0xa5,0x02,0x5b,0x47,0x81
    };
    uint8_t msg[64];
    uint8_t rand_r[64];
    uint8_t rand_s[64];
    uint8_t ref_sig[64];
    uint8_t hw_sig[64];
    uint8_t bad_dp[32];
    uint32_t fault = 0u;
    noxtls_return_t rc;

    fill_deterministic_odd(msg, 64u, 0x1357u);
    msg[0] &= 0x3fu;
    fill_deterministic_odd(rand_r, 64u, 0x2468u);
    fill_deterministic_odd(rand_s, 64u, 0x3579u);

    ref_mod_exp_be(ref_sig, msg, k_rsa_d, 64u, k_rsa_n, 64u);

    noxtls_cc31x_bn_register();
    mock_reset_stats();
    memset(hw_sig, 0, sizeof(hw_sig));
    fault = 0u;
    rc = noxtls_bn_platform_try_rsa_crt(hw_sig, msg, 64u, k_rsa_n, e_65537, 3u,
                                        k_rsa_p, k_rsa_q, k_rsa_dp, k_rsa_dq, k_rsa_qi,
                                        rand_r, rand_s, &fault);
    if(rc != NOXTLS_RETURN_SUCCESS || fault != 0u ||
       memcmp(hw_sig, ref_sig, 64u) != 0 || !assert_sram_zero("RSA CRT valid")) {
        fprintf(stderr, "FAIL [RSA CRT valid]: rc=%d fault=%u\n", (int)rc, fault);
        return 0;
    }

    /* Inject CRT fault in dp: Bellcore fault check MUST catch it and set *fault = 1! */
    memcpy(bad_dp, k_rsa_dp, sizeof(bad_dp));
    bad_dp[31] ^= 0x02u;
    mock_reset_stats();
    fault = 0u;
    rc = noxtls_bn_platform_try_rsa_crt(hw_sig, msg, 64u, k_rsa_n, e_65537, 3u,
                                        k_rsa_p, k_rsa_q, bad_dp, k_rsa_dq, k_rsa_qi,
                                        rand_r, rand_s, &fault);
    if(rc != NOXTLS_RETURN_FAILED || fault != 1u || !assert_sram_zero("RSA CRT fault")) {
        fprintf(stderr, "FAIL [RSA CRT fault check]: rc=%d fault=%u\n", (int)rc, fault);
        return 0;
    }

    noxtls_bn_platform_register(NULL);
    noxtls_bn_platform_register_ext(NULL);
    printf("  [PASS] Fused 3-session RSA CRT private op + Bellcore fault detection verified\n");
    return 1;
}

/* =========================================================================
 * CC310 / CC312 PKA Jacobian ECC Tests (P-256 & P-384 muladd + P-384 mul)
 * ========================================================================= */

static int test_ecc_muladd_and_p384_suite(void)
{
    const ecc_curve_params_t *p256 = noxtls_ecc_curve_get(NOXTLS_ECC_SECP256R1);
    const ecc_curve_params_t *p384 = noxtls_ecc_curve_get(NOXTLS_ECC_SECP384R1);
    static const uint8_t k_p384_2gx[48] = {
        0x08,0xd9,0x99,0x05,0x7b,0xa3,0xd2,0xd9,0x69,0x26,0x00,0x45,0xc5,0x5b,0x97,0xf0,
        0x89,0x02,0x59,0x59,0xa6,0xf4,0x34,0xd6,0x51,0xd2,0x07,0xd1,0x9f,0xb9,0x6e,0x9e,
        0x4f,0xe0,0xe8,0x6e,0xbe,0x0e,0x64,0xf8,0x5b,0x96,0xa9,0xc7,0x52,0x95,0xdf,0x61
    };
    static const uint8_t k_p384_2gy[48] = {
        0x8e,0x80,0xf1,0xfa,0x5b,0x1b,0x3c,0xed,0xb7,0xbf,0xe8,0xdf,0xfd,0x6d,0xba,0x74,
        0xb2,0x75,0xd8,0x75,0xbc,0x6c,0xc4,0x3e,0x90,0x4e,0x50,0x5f,0x25,0x6a,0xb4,0x25,
        0x5f,0xfd,0x43,0xe9,0x4d,0x39,0xe2,0x2d,0x61,0x50,0x1e,0x70,0x0a,0x94,0x0e,0x80
    };
    ecc_point_t res, q, exp_pt;
    uint8_t s1[48], s2[48], s_comb[48];
    noxtls_return_t rc;

    /* 1. P-256 muladd: 1*G + 1*G == 2*G, 1*G + (n-1)*G == O, and 3*G + 5*(2*G) == 13*G */
    memset(s1, 0, sizeof(s1));
    memset(s2, 0, sizeof(s2));
    s1[31] = 1u;
    s2[31] = 1u;
    mock_reset_stats();
    rc = noxtls_ecc_point_muladd_accel_port(&res, s1, &p256->G, s2, &p256->G, p256);
    if(rc != NOXTLS_RETURN_SUCCESS || !assert_sram_zero("P-256 muladd G+G")) return 0;
    s1[31] = 2u;
    if(noxtls_ecc_point_multiply_accel_port(&exp_pt, s1, &p256->G, p256) != NOXTLS_RETURN_SUCCESS ||
       memcmp(res.x, exp_pt.x, 32u) != 0 || memcmp(res.y, exp_pt.y, 32u) != 0) {
        fprintf(stderr, "FAIL [P-256 muladd 1*G + 1*G != 2*G]\n");
        return 0;
    }

    /* 1*G + (n-1)*G == O (zero coordinates) */
    memset(s1, 0, 32u);
    s1[31] = 1u;
    memcpy(s2, k_p256_n, 32u);
    s2[31] -= 1u;
    mock_reset_stats();
    rc = noxtls_ecc_point_muladd_accel_port(&res, s1, &p256->G, s2, &p256->G, p256);
    if(rc != NOXTLS_RETURN_SUCCESS || !assert_sram_zero("P-256 muladd G+(-G)")) return 0;
    {
        uint32_t i, any = 0u;
        for(i = 0u; i < 32u; ++i) any |= res.x[i] | res.y[i];
        if(any != 0u) {
            fprintf(stderr, "FAIL [P-256 muladd G + (-G) != O]\n");
            return 0;
        }
    }

    /* General P-256 muladd: u1*G + u2*(7*G) == (u1 + 7*u2)*G */
    memset(s1, 0, 32u);
    s1[31] = 7u;
    if(noxtls_ecc_point_multiply_accel_port(&q, s1, &p256->G, p256) != NOXTLS_RETURN_SUCCESS) return 0;
    memset(s1, 0, 32u);
    memset(s2, 0, 32u);
    memset(s_comb, 0, 32u);
    s1[28] = 0x12u; s1[29] = 0x34u; s1[30] = 0x56u; s1[31] = 0x78u; /* u1 = 0x12345678 */
    s2[29] = 0x0au; s2[30] = 0xbcu; s2[31] = 0xdeu;                 /* u2 = 0x000abcde */
    {
        uint64_t total = 0x12345678ull + (7ull * 0x000abcdeull);
        s_comb[28] = (uint8_t)(total >> 24);
        s_comb[29] = (uint8_t)(total >> 16);
        s_comb[30] = (uint8_t)(total >> 8);
        s_comb[31] = (uint8_t)total;
    }
    mock_reset_stats();
    rc = noxtls_ecc_point_muladd_accel_port(&res, s1, &p256->G, s2, &q, p256);
    if(rc != NOXTLS_RETURN_SUCCESS || !assert_sram_zero("P-256 muladd general")) return 0;
    if(noxtls_ecc_point_multiply_accel_port(&exp_pt, s_comb, &p256->G, p256) != NOXTLS_RETURN_SUCCESS ||
       memcmp(res.x, exp_pt.x, 32u) != 0 || memcmp(res.y, exp_pt.y, 32u) != 0) {
        fprintf(stderr, "FAIL [P-256 muladd general mismatch]\n");
        return 0;
    }
    printf("  [PASS] P-256 muladd (G+G, G-G=O, general u1*G+u2*Q)\n");

    /* 2. P-384 point multiply: 1*G, 2*G, ECDH commutativity, and muladd */
    memset(s1, 0, 48u);
    s1[47] = 1u;
    mock_reset_stats();
    rc = noxtls_ecc_point_multiply_accel_port(&res, s1, &p384->G, p384);
    if(rc != NOXTLS_RETURN_SUCCESS || res.size != 48u ||
       memcmp(res.x, k_p384_gx, 48u) != 0 || memcmp(res.y, k_p384_gy, 48u) != 0 ||
       !assert_sram_zero("P-384 1*G")) {
        fprintf(stderr, "FAIL [P-384 1*G]: rc=%d\n", (int)rc);
        return 0;
    }

    s1[47] = 2u;
    mock_reset_stats();
    rc = noxtls_ecc_point_multiply_accel_port(&res, s1, &p384->G, p384);
    if(rc != NOXTLS_RETURN_SUCCESS || res.size != 48u ||
       memcmp(res.x, k_p384_2gx, 48u) != 0 || memcmp(res.y, k_p384_2gy, 48u) != 0 ||
       !assert_sram_zero("P-384 2*G")) {
        fprintf(stderr, "FAIL [P-384 2*G]: rc=%d\n", (int)rc);
        return 0;
    }

    /* P-384 ECDH commutativity: k1*(k2*G) == k2*(k1*G) */
    {
        ecc_point_t q1, q2, ss1, ss2;
        fill_deterministic_odd(s1, 48u, 0x3841u);
        fill_deterministic_odd(s2, 48u, 0x3842u);
        s1[0] &= 0x7fu;
        s2[0] &= 0x7fu;
        if(noxtls_ecc_point_multiply_accel_port(&q1, s1, &p384->G, p384) != NOXTLS_RETURN_SUCCESS ||
           noxtls_ecc_point_multiply_accel_port(&q2, s2, &p384->G, p384) != NOXTLS_RETURN_SUCCESS ||
           noxtls_ecc_point_multiply_accel_port(&ss1, s1, &q2, p384) != NOXTLS_RETURN_SUCCESS ||
           noxtls_ecc_point_multiply_accel_port(&ss2, s2, &q1, p384) != NOXTLS_RETURN_SUCCESS ||
           memcmp(ss1.x, ss2.x, 48u) != 0 || memcmp(ss1.y, ss2.y, 48u) != 0 ||
           !assert_sram_zero("P-384 ECDH")) {
            fprintf(stderr, "FAIL [P-384 ECDH commutativity]\n");
            return 0;
        }
    }

    /* P-384 muladd: u1*G + u2*(2*G) == (u1 + 2*u2)*G */
    memcpy(q.x, k_p384_2gx, 48u);
    memcpy(q.y, k_p384_2gy, 48u);
    q.size = 48u;
    memset(s1, 0, 48u);
    memset(s2, 0, 48u);
    memset(s_comb, 0, 48u);
    s1[44] = 0x11u; s1[45] = 0x22u; s1[46] = 0x33u; s1[47] = 0x44u;
    s2[45] = 0x05u; s2[46] = 0x67u; s2[47] = 0x89u;
    {
        uint64_t total = 0x11223344ull + (2ull * 0x00056789ull);
        s_comb[44] = (uint8_t)(total >> 24);
        s_comb[45] = (uint8_t)(total >> 16);
        s_comb[46] = (uint8_t)(total >> 8);
        s_comb[47] = (uint8_t)total;
    }
    mock_reset_stats();
    rc = noxtls_ecc_point_muladd_accel_port(&res, s1, &p384->G, s2, &q, p384);
    if(rc != NOXTLS_RETURN_SUCCESS || !assert_sram_zero("P-384 muladd")) {
        fprintf(stderr, "FAIL [P-384 muladd]: rc=%d\n", (int)rc);
        return 0;
    }
    if(noxtls_ecc_point_multiply_accel_port(&exp_pt, s_comb, &p384->G, p384) != NOXTLS_RETURN_SUCCESS ||
       memcmp(res.x, exp_pt.x, 48u) != 0 || memcmp(res.y, exp_pt.y, 48u) != 0) {
        fprintf(stderr, "FAIL [P-384 muladd mismatch]\n");
        return 0;
    }
    printf("  [PASS] P-384 scalar multiply (1G, 2G, ECDH) & P-384 muladd verified\n");
    return 1;
}

int main(void)
{
    printf("=== CC31x PKA Unit Tests (%s mode, %u-word SRAM, max %u-bit MOD_EXP) ===\n",
#if defined(NOXTLS_NRF52840_CC310_ECC) && NOXTLS_NRF52840_CC310_ECC
           "CC310/nRF52840",
#else
           "CC312/nRF5340",
#endif
           (unsigned)MOCK_SRAM_WORDS, (unsigned)MOCK_MAX_BITS);

    if(!test_p256_booth_vectors()) {
        return 1;
    }
    if(!test_mod_exp_suite()) {
        return 1;
    }
    if(!test_mod_mul_and_inv_suite()) {
        return 1;
    }
    if(!test_rsa_crt_suite()) {
        return 1;
    }
    if(!test_ecc_muladd_and_p384_suite()) {
        return 1;
    }

    printf("=== ALL CC31x PKA TESTS PASSED ===\n");
    return 0;
}
