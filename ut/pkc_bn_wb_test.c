/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    pkc_bn_wb_test.c
* Summary: White-box unit test for noxtls_bignum.c: bn_div_remainder edge
*          quotients (add-back/borrow), bn_add_at, bn_shift_l_one,
*          noxtls_bn_mod_exp_service, and constant-time / error branches.
*****************************************************************************/

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "noxtls_bignum.c"

static int g_fails = 0;
static uint32_t g_svc_calls = 0U;

#define CHK(cond, msg) do { \
    if (!(cond)) { \
        (void)fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__); \
        g_fails += 1; \
    } \
} while (0)

static void my_service_cb(void)
{
    g_svc_calls += 1U;
}

static void test_shift_and_add_at(void)
{
    uint8_t buf[8] = { 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 };
    uint8_t exp1[8] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03 };
    uint8_t exp2[8] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06 };

    bn_shift_l_one(buf, sizeof(buf), 1U);
    CHK(memcmp(buf, exp1, sizeof(buf)) == 0, "bn_shift_l_one bit=1");
    bn_shift_l_one(buf, sizeof(buf), 0U);
    CHK(memcmp(buf, exp2, sizeof(buf)) == 0, "bn_shift_l_one bit=0");

    /* bn_add_at: carry propagation across multiple bytes + lsb_offset > 0. */
    {
        uint8_t a[8] = { 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0x00, 0x00 };
        uint8_t b[3] = { 0x00, 0x00, 0x01 };
        uint8_t want[8] = { 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00 };
        bn_add_at(a, 8U, 2U, b, 3U);
        CHK(memcmp(a, want, 8U) == 0, "bn_add_at carry propagation");

        /* Overflow carry past MSB exercises top-carry branch safely. */
        (void)memset(a, 0xFF, sizeof(a));
        bn_add_at(a, 8U, 0U, b, 3U);
        CHK(a[7] == 0x00U && a[0] == 0x00U, "bn_add_at top wrap");

        /* Out-of-range offset / zero lengths no-op cleanly. */
        bn_add_at(a, 8U, 10U, b, 3U);
        bn_add_at(a, 0U, 0U, b, 3U);
    }
}

static void test_div_remainder_edges(void)
{
    uint8_t rem[32], zero[32];
    (void)memset(zero, 0, sizeof(zero));

    /* Classic Knuth Algorithm D quotient-overshoot (add-back) vector:
     * dividend = 0x80000000_00000000_00000000 (9 bytes: 0x80, 0, ...),
     * divisor  = 0x80000001_00000000 (8 bytes) -> q_hat overshoots by 1, triggering add-back! */
    {
        static const uint8_t a[9] = { 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
        static const uint8_t b[8] = { 0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00 };
        /* a = 2^71, b = 2^63 + 2^32.
         * q = floor(2^71 / (2^63 + 2^32)) = 255.
         * 255 * (2^63 + 2^32) = 2^71 - 2^63 + 255*2^32 -> rem = 2^63 - 255*2^32 = 0x7FFFFF01_00000000. */
        static const uint8_t want[8] = { 0x7F, 0xFF, 0xFF, 0x01, 0x00, 0x00, 0x00, 0x00 };
        CHK(bn_div_remainder(rem, 8U, a, 9U, b, 8U) == NOXTLS_RETURN_SUCCESS, "div add-back");
        CHK(memcmp(rem, want, 8U) == 0, "div add-back value");
    }
    /* Double-overshoot case: dividend = 0x80_FF_FF_00_00_00_00_00_00 / 0x80_FF_FF_FF_FF_FF_FF_FF */
    {
        static const uint8_t a[9] = { 0x80, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
        static const uint8_t b[8] = { 0x80, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
        CHK(bn_div_remainder(rem, 8U, a, 9U, b, 8U) == NOXTLS_RETURN_SUCCESS, "div edge 2");
        CHK(noxtls_bn_cmp(rem, b, 8U) < 0, "div edge 2 rem < b");
    }
    /* Single-byte divisor (fast 1-byte path). */
    {
        static const uint8_t a[4] = { 0x01, 0x02, 0x03, 0x04 };
        static const uint8_t b[1] = { 0x13 }; /* 0x01020304 = 16909060; 16909060 % 19 = 10 = 0x0A */
        CHK(bn_div_remainder(rem, 1U, a, 4U, b, 1U) == NOXTLS_RETURN_SUCCESS, "div 1-byte");
        CHK(rem[0] == 0x0AU, "div 1-byte value");
    }
    /* Leading zeros, a < b, a == b, a == 0, b == 0 error, NULL errors. */
    {
        static const uint8_t a[6] = { 0x00, 0x00, 0x00, 0x05, 0x00, 0x07 };
        static const uint8_t b[6] = { 0x00, 0x00, 0x01, 0x00, 0x00, 0x01 };
        CHK(bn_div_remainder(rem, 6U, a, 6U, b, 6U) == NOXTLS_RETURN_SUCCESS, "div leading zeros a<b");
        CHK(memcmp(rem, a, 6U) == 0, "div a<b unchanged");
        CHK(bn_div_remainder(rem, 6U, b, 6U, b, 6U) == NOXTLS_RETURN_SUCCESS, "div a==b");
        CHK(memcmp(rem, zero, 6U) == 0, "div a==b zero");
        CHK(bn_div_remainder(rem, 6U, zero, 6U, b, 6U) == NOXTLS_RETURN_SUCCESS, "div a==0");
        CHK(memcmp(rem, zero, 6U) == 0, "div a==0 zero");
        CHK(bn_div_remainder(rem, 6U, a, 6U, zero, 6U) != NOXTLS_RETURN_SUCCESS, "div b==0 rejected");
        CHK(bn_div_remainder(NULL, 6U, a, 6U, b, 6U) != NOXTLS_RETURN_SUCCESS, "div NULL out");
    }
}

static void test_mod_exp_service_and_ct(void)
{
    /* 16-byte odd modulus and 16-byte even modulus. */
    static const uint8_t odd_mod[16] = {
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xC5
    };
    static const uint8_t even_mod[16] = {
        0x80,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    };
    static const uint8_t base[16] = {
        0x12,0x34,0x56,0x78,0x9A,0xBC,0xDE,0xF0,0x01,0x23,0x45,0x67,0x89,0xAB,0xCD,0xEF
    };
    static const uint8_t exp[16] = {
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x01
    };
    static const uint8_t exp_zero[1] = { 0x00 };
    static const uint8_t exp_one[1] = { 0x01 };
    uint8_t r1[16], r2[16], inv[16], prod[32], chk_one[16];

    g_svc_calls = 0U;
    CHK(noxtls_bn_mod_exp_service(r1, base, exp, sizeof(exp), odd_mod, sizeof(odd_mod), my_service_cb) ==
        NOXTLS_RETURN_SUCCESS, "mod_exp_service odd");
    CHK(g_svc_calls > 0U, "service callback invoked");
    CHK(noxtls_bn_mod_exp_public(r2, base, exp, sizeof(exp), odd_mod, sizeof(odd_mod)) ==
        NOXTLS_RETURN_SUCCESS, "mod_exp_public matches");
    CHK(memcmp(r1, r2, sizeof(r1)) == 0, "mod_exp_service == mod_exp_public");

    /* Even modulus path + exp=0 + exp=1 + error args. */
    CHK(noxtls_bn_mod_exp_service(r1, base, exp, sizeof(exp), even_mod, sizeof(even_mod), my_service_cb) ==
        NOXTLS_RETURN_SUCCESS, "mod_exp_service even");
    CHK(noxtls_bn_mod_exp_public(r2, base, exp, sizeof(exp), even_mod, sizeof(even_mod)) ==
        NOXTLS_RETURN_SUCCESS, "mod_exp_public even");
    CHK(memcmp(r1, r2, sizeof(r1)) == 0, "even mod matches");
    CHK(noxtls_bn_mod_exp_service(r1, base, exp_zero, 1U, odd_mod, sizeof(odd_mod), NULL) == NOXTLS_RETURN_SUCCESS, "exp=0");
    CHK(r1[15] == 1U, "base^0 == 1");
    CHK(noxtls_bn_mod_exp_service(r1, base, exp_one, 1U, odd_mod, sizeof(odd_mod), NULL) == NOXTLS_RETURN_SUCCESS, "exp=1");
    CHK(memcmp(r1, base, 16U) == 0, "base^1 == base");
    CHK(noxtls_bn_mod_exp_service(NULL, base, exp, sizeof(exp), odd_mod, sizeof(odd_mod), NULL) == NOXTLS_RETURN_NULL, "exp NULL");

    /* Constant-time mod_ct (odd + even) and mod_inv_prime_ct (prime + composite failure). */
    CHK(noxtls_bn_mod_ct(r1, base, sizeof(base), odd_mod, sizeof(odd_mod)) == NOXTLS_RETURN_SUCCESS, "mod_ct odd");
    CHK(noxtls_bn_mod_ct(r2, base, sizeof(base), even_mod, sizeof(even_mod)) == NOXTLS_RETURN_SUCCESS, "mod_ct even");
    CHK(noxtls_bn_mod_ct(r1, base, 0U, odd_mod, sizeof(odd_mod)) == NOXTLS_RETURN_SUCCESS, "mod_ct a_len=0");
    CHK(noxtls_bn_mod_ct(NULL, base, sizeof(base), odd_mod, sizeof(odd_mod)) == NOXTLS_RETURN_NULL, "mod_ct NULL");

    /* odd_mod = 2^128 - 59 (prime? check mod_inv + mod_inv_prime_ct with known prime p = 2^127 - 1). */
    {
        static const uint8_t m127[16] = {
            0x7F,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF
        };
        static const uint8_t zero16[16] = { 0 };
        CHK(noxtls_bn_mod_inv_prime_ct(inv, base, sizeof(base), m127, sizeof(m127)) == NOXTLS_RETURN_SUCCESS, "inv_prime_ct");
        CHK(noxtls_bn_mul(prod, base, 16U, inv, 16U) == NOXTLS_RETURN_SUCCESS, "mul verify");
        CHK(noxtls_bn_mod(chk_one, prod, 32U, m127, 16U) == NOXTLS_RETURN_SUCCESS, "mod verify");
        CHK(chk_one[15] == 1U, "a * a^-1 == 1 mod p");
        CHK(noxtls_bn_mod_inv_prime_ct(inv, zero16, 16U, m127, 16U) != NOXTLS_RETURN_SUCCESS, "inv_prime_ct zero fails");
        CHK(noxtls_bn_mod_inv_prime_ct(inv, base, 16U, even_mod, 16U) != NOXTLS_RETURN_SUCCESS, "inv_prime_ct even fails");
    }

    /* Basic arithmetic error checks. */
    CHK(noxtls_bn_add(NULL, base, exp, 16U) == NOXTLS_RETURN_NULL, "bn_add NULL");
    CHK(noxtls_bn_sub(NULL, base, exp, 16U) == NOXTLS_RETURN_NULL, "bn_sub NULL");
    CHK(noxtls_bn_mul(NULL, base, 16U, exp, 16U) == NOXTLS_RETURN_NULL, "bn_mul NULL");
    CHK(noxtls_bn_rshift1(NULL, 16U) == NOXTLS_RETURN_NULL, "bn_rshift1 NULL");
    CHK(noxtls_bn_mod_inv(NULL, base, 16U, odd_mod, 16U) == NOXTLS_RETURN_NULL, "bn_mod_inv NULL");
}

int main(void)
{
    test_shift_and_add_at();
    test_div_remainder_edges();
    test_mod_exp_service_and_ct();
    if (g_fails != 0) {
        (void)printf("pkc_bn_wb_test: %d FAILED\n", g_fails);
        return 1;
    }
    (void)printf("pkc_bn_wb_test: PASS\n");
    return 0;
}
