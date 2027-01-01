/*****************************************************************************
 * Copyright (c) [2019] - [2026], Argenox Technologies LLC
 * All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
 *
 * File:    test_esp32s31_ecc_port.c
 * Summary: Host mock regression tests for noxtls_esp32s31_port_ecc.c
 *          (ECC/ECDSA error wiping + RSA/MPI MOD_EXP routing, aliasing,
 *           error wiping, auto-registration, and fallback invariants).
 *****************************************************************************/

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "noxtls_ecc.h"
#include "noxtls_ecdsa.h"
#include "pkc/rsa/noxtls_bn_platform.h"
#include "vendor/espressif/esp32s31/noxtls_esp32s31_accel.h"
#include "esp32s31_pka.h"

/* Accelerator port entrypoints implemented by noxtls_esp32s31_port_ecc.c. */
noxtls_return_t noxtls_ecc_point_multiply_accel_port(ecc_point_t *result, const uint8_t *scalar,
                                                     const ecc_point_t *point, const ecc_curve_params_t *curve);
noxtls_return_t noxtls_ecdsa_sign_accel_port(const ecc_key_t *key, const uint8_t *hash, uint32_t hash_len,
                                             ecdsa_signature_t *signature);
noxtls_return_t noxtls_ecdsa_verify_accel_port(const ecc_key_t *key, const uint8_t *hash, uint32_t hash_len,
                                               const ecdsa_signature_t *signature);

static noxdrv_ret_t g_mock_mul_rc = NOXDRV_SUCCESS;
static noxdrv_ret_t g_mock_sign_rc = NOXDRV_SUCCESS;
static noxdrv_ret_t g_mock_verify_rc = NOXDRV_SUCCESS;
static noxdrv_ret_t g_mock_rsa_rc = NOXDRV_SUCCESS;
static uint8_t g_mock_dirty_on_err = 0U;
static uint32_t g_mock_rsa_calls = 0U;
static uint32_t g_mock_mul_calls = 0U;
static uint32_t g_mock_sign_calls = 0U;
static uint32_t g_mock_verify_calls = 0U;
static size_t g_mock_last_n_len = 0U;
static size_t g_mock_last_e_len = 0U;

noxdrv_ret_t esp32s31_pka_init(void)
{
    return NOXDRV_SUCCESS;
}

uint32_t esp32s31_ecc_curve_bytes(esp32s31_ecc_curve_t curve)
{
    if (curve == ESP32S31_ECC_P192) {
        return 24U;
    }
    if (curve == ESP32S31_ECC_P384) {
        return 48U;
    }
    return 32U;
}

noxdrv_ret_t esp32s31_rsa_mod_exp(const uint8_t *x, const uint8_t *e, size_t e_len,
                                  const uint8_t *n, size_t n_len, uint8_t *out)
{
    size_t i;

    g_mock_rsa_calls++;
    g_mock_last_n_len = n_len;
    g_mock_last_e_len = e_len;

    if (g_mock_rsa_rc != NOXDRV_SUCCESS) {
        if (g_mock_dirty_on_err != 0U) {
            memset(out, 0x5A, n_len);
        }
        return g_mock_rsa_rc;
    }
    /* Deterministic reversible mix of x, e, n so aliasing & size tests verify exact output. */
    for (i = 0U; i < n_len; i++) {
        uint8_t eb = e[i % e_len];
        out[i] = (uint8_t)(x[i] ^ eb ^ n[i] ^ 0xA5U);
    }
    return NOXDRV_SUCCESS;
}

noxdrv_ret_t esp32s31_ecc_point_mul(esp32s31_ecc_curve_t curve, const uint8_t *scalar,
                                    const uint8_t *px, const uint8_t *py,
                                    uint8_t *rx, uint8_t *ry, bool verify)
{
    uint32_t sz = esp32s31_ecc_curve_bytes(curve);
    (void)scalar;
    (void)px;
    (void)py;
    (void)verify;
    g_mock_mul_calls++;

    if (g_mock_mul_rc != NOXDRV_SUCCESS) {
        if (g_mock_dirty_on_err != 0U) {
            memset(rx, 0x5A, sz);
            memset(ry, 0x5A, sz);
        }
        return g_mock_mul_rc;
    }
    memset(rx, 0x11, sz);
    memset(ry, 0x22, sz);
    return NOXDRV_SUCCESS;
}

noxdrv_ret_t esp32s31_ecdsa_sign(esp32s31_ecc_curve_t curve, const uint8_t *priv,
                                 const uint8_t *z, uint8_t *r, uint8_t *s, bool deterministic)
{
    uint32_t sz = esp32s31_ecc_curve_bytes(curve);
    (void)priv;
    (void)deterministic;
    g_mock_sign_calls++;

    if (g_mock_sign_rc != NOXDRV_SUCCESS) {
        if (g_mock_dirty_on_err != 0U) {
            /* Simulate partial hardware output written before timeout/fault. */
            memset(r, 0x5A, sz);
            memset(s, 0xA5, sz);
        }
        return g_mock_sign_rc;
    }
    memcpy(r, z, sz);
    memset(s, 0x33, sz);
    return NOXDRV_SUCCESS;
}

noxdrv_ret_t esp32s31_ecdsa_verify(esp32s31_ecc_curve_t curve, const uint8_t *z,
                                   const uint8_t *r, const uint8_t *s,
                                   const uint8_t *qx, const uint8_t *qy)
{
    (void)curve;
    (void)z;
    (void)r;
    (void)s;
    (void)qx;
    (void)qy;
    g_mock_verify_calls++;
    return g_mock_verify_rc;
}

static int is_all_zero(const uint8_t *buf, size_t len)
{
    size_t i;
    for (i = 0U; i < len; i++) {
        if (buf[i] != 0U) {
            return 0;
        }
    }
    return 1;
}

static int test_ecdsa_sign_wipes_signature_on_driver_error(void)
{
    ecc_curve_params_t curve;
    ecc_key_t key;
    ecdsa_signature_t sig;
    uint8_t priv[24];
    uint8_t hash[24];
    noxtls_return_t rc;

    /* Use P-192 (no SW comb table) to exercise the HW ECDSA sign driver path & error wipe. */
    memset(&curve, 0, sizeof(curve));
    curve.curve_tag = (uint8_t)((uint32_t)NOXTLS_ECC_SECP192R1 + 1U);
    curve.size = 24U;

    memset(priv, 0x42, sizeof(priv));
    memset(hash, 0x7E, sizeof(hash));

    memset(&key, 0, sizeof(key));
    key.curve = &curve;
    key.d = priv;

    /* Pre-fill signature with non-zero sentinel and inject driver fault that writes partial output. */
    memset(sig.r, 0xCC, sizeof(sig.r));
    memset(sig.s, 0xDD, sizeof(sig.s));
    sig.size = 24U;

    g_mock_sign_rc = NOXDRV_ERROR_TIMEOUT;
    g_mock_dirty_on_err = 1U;
    rc = noxtls_ecdsa_sign_accel_port(&key, hash, (uint32_t)sizeof(hash), &sig);
    if (rc != NOXTLS_RETURN_NOT_SUPPORTED) {
        fprintf(stderr, "FAIL: expected NOT_SUPPORTED on sign error, got %d\n", (int)rc);
        return 1;
    }
    if (!is_all_zero(sig.r, sizeof(sig.r)) || !is_all_zero(sig.s, sizeof(sig.s)) || sig.size != 0U) {
        fprintf(stderr, "FAIL: signature->r/s/size not wiped on esp32s31_ecdsa_sign error (size=%u)\n",
                (unsigned)sig.size);
        return 1;
    }

    /* Verify normal signing still succeeds after error recovery. */
    g_mock_sign_rc = NOXDRV_SUCCESS;
    g_mock_dirty_on_err = 0U;
    rc = noxtls_ecdsa_sign_accel_port(&key, hash, (uint32_t)sizeof(hash), &sig);
    if (rc != NOXTLS_RETURN_SUCCESS || sig.size != 24U || memcmp(sig.r, hash, 24U) != 0) {
        fprintf(stderr, "FAIL: expected SUCCESS on recovered sign, got %d (size=%u)\n",
                (int)rc, (unsigned)sig.size);
        return 1;
    }

    return 0;
}

static int test_ecc_and_ecdsa_smart_dispatch(void)
{
    ecc_curve_params_t curve;
    ecc_key_t key;
    ecc_point_t pt;
    ecc_point_t res;
    ecdsa_signature_t sig;
    uint8_t scalar[48];
    uint8_t hash[48];
    uint32_t mul_before;
    uint32_t sign_before;
    uint32_t verify_before;
    uint32_t ops_before;
    noxtls_return_t rc;

    memset(&curve, 0, sizeof(curve));
    curve.curve_tag = (uint8_t)((uint32_t)NOXTLS_ECC_SECP256R1 + 1U);
    curve.size = 32U;
    memset(curve.G.x, 0x6BU, 32U);
    memset(curve.G.y, 0x4FU, 32U);
    curve.G.size = 32U;

    memset(scalar, 0x07, sizeof(scalar));
    memset(hash, 0x55, sizeof(hash));
    memset(&res, 0, sizeof(res));

    /* 1. Fixed-base k*G on P-256 (by pointer & by value) smart-dispatches to SW comb table. */
    mul_before = g_mock_mul_calls;
    rc = noxtls_ecc_point_multiply_accel_port(&res, scalar, &curve.G, &curve);
    if ((rc != NOXTLS_RETURN_NOT_SUPPORTED) || (g_mock_mul_calls != mul_before)) {
        fprintf(stderr, "FAIL: P-256 generator pointer should smart-dispatch to SW\n");
        return 1;
    }
    memcpy(&pt, &curve.G, sizeof(pt));
    rc = noxtls_ecc_point_multiply_accel_port(&res, scalar, &pt, &curve);
    if ((rc != NOXTLS_RETURN_NOT_SUPPORTED) || (g_mock_mul_calls != mul_before)) {
        fprintf(stderr, "FAIL: P-256 generator copy should smart-dispatch to SW\n");
        return 1;
    }

    /* 2. Variable-base k*Q (ECDH peer key) MUST execute on HW ECC. */
    pt.x[0] ^= 0xFFU;
    g_mock_mul_rc = NOXDRV_SUCCESS;
    g_mock_dirty_on_err = 0U;
    rc = noxtls_ecc_point_multiply_accel_port(&res, scalar, &pt, &curve);
    if ((rc != NOXTLS_RETURN_SUCCESS) || (g_mock_mul_calls != (mul_before + 1U))) {
        fprintf(stderr, "FAIL: P-256 variable-base ECDH must run on HW ECC\n");
        return 1;
    }

    /* 3. P-256 ECDSA sign smart-dispatches to SW comb table; verify stays on HW ECDSA. */
    memset(&key, 0, sizeof(key));
    key.curve = &curve;
    key.d = scalar;
    key.Q = pt;
    memset(&sig, 0x11, sizeof(sig));
    sig.size = 32U;

    sign_before = g_mock_sign_calls;
    rc = noxtls_ecdsa_sign_accel_port(&key, hash, 32U, &sig);
    if ((rc != NOXTLS_RETURN_NOT_SUPPORTED) || (g_mock_sign_calls != sign_before)) {
        fprintf(stderr, "FAIL: P-256 ECDSA sign should smart-dispatch to SW\n");
        return 1;
    }

    verify_before = g_mock_verify_calls;
    ops_before = noxtls_ecc_accel_operation_count();
    g_mock_verify_rc = NOXDRV_SUCCESS;
    rc = noxtls_ecdsa_verify_accel_port(&key, hash, 32U, &sig);
    if ((rc != NOXTLS_RETURN_SUCCESS) || (g_mock_verify_calls != (verify_before + 1U)) ||
        (noxtls_ecc_accel_operation_count() != (ops_before + 1U))) {
        fprintf(stderr, "FAIL: P-256 ECDSA verify must execute on HW and increment ecc ops\n");
        return 1;
    }

    return 0;
}

static int test_point_mul_wipes_result_and_size_on_driver_error(void)
{
    ecc_curve_params_t curve;
    ecc_point_t pt;
    ecc_point_t res;
    uint8_t scalar[32];
    noxtls_return_t rc;

    memset(&curve, 0, sizeof(curve));
    curve.curve_tag = (uint8_t)((uint32_t)NOXTLS_ECC_SECP256R1 + 1U);
    curve.size = 32U;

    memset(&pt, 0, sizeof(pt));
    memset(pt.x, 0x01, 32U);
    memset(pt.y, 0x02, 32U);
    pt.size = 32U;

    memset(scalar, 0x05, sizeof(scalar));
    memset(res.x, 0xEE, sizeof(res.x));
    memset(res.y, 0xFF, sizeof(res.y));
    res.size = 32U;

    g_mock_mul_rc = NOXDRV_ERROR_FAILURE;
    g_mock_dirty_on_err = 1U;
    rc = noxtls_ecc_point_multiply_accel_port(&res, scalar, &pt, &curve);
    if (rc != NOXTLS_RETURN_NOT_SUPPORTED) {
        fprintf(stderr, "FAIL: expected NOT_SUPPORTED on point_mul error, got %d\n", (int)rc);
        return 1;
    }
    if (!is_all_zero(res.x, sizeof(res.x)) || !is_all_zero(res.y, sizeof(res.y)) || res.size != 0U) {
        fprintf(stderr, "FAIL: result->x/y/size not wiped on esp32s31_ecc_point_mul error (size=%u)\n",
                (unsigned)res.size);
        return 1;
    }

    return 0;
}

static void fill_rsa_inputs(uint8_t *base, uint8_t *mod, uint32_t mod_len)
{
    uint32_t i;
    for (i = 0U; i < mod_len; i++) {
        mod[i] = (uint8_t)(0x80U + (i & 0x3FU));
        base[i] = (uint8_t)(0x10U + (i & 0x3FU));
    }
    mod[0] = 0xC1U;
    mod[mod_len - 1U] |= 1U; /* odd modulus */
    base[0] = 0x20U;         /* strictly < mod */
}

static int test_rsa_auto_registration_and_sizes(void)
{
    static const uint32_t sizes[] = { 128U, 256U, 512U }; /* RSA-1024, RSA-2048, RSA-4096 */
    uint8_t base[512];
    uint8_t mod[512];
    uint8_t exp_pub[3] = { 0x01U, 0x00U, 0x01U };
    uint8_t exp_pub4[4] = { 0x00U, 0x01U, 0x00U, 0x01U };
    uint8_t exp_priv[256];
    uint8_t out[512];
    uint8_t expected[512];
    size_t idx;
    uint32_t i;
    uint32_t ops_before = noxtls_esp32s31_rsa_op_count();
    uint32_t calls_before;
    uint32_t fb_before;

    g_mock_rsa_rc = NOXDRV_SUCCESS;
    g_mock_dirty_on_err = 0U;
    for (i = 0U; i < sizeof(exp_priv); i++) {
        exp_priv[i] = (uint8_t)(0x11U + (i & 0x3FU));
    }

    /* Small public exponents (<= 4 bytes, e.g. e = 65537) smart-dispatch to faster RV32 SW. */
    fill_rsa_inputs(base, mod, 256U);
    calls_before = g_mock_rsa_calls;
    fb_before = noxtls_esp32s31_rsa_fallback_count();
    if (noxtls_bn_platform_try_mod_exp(out, base, exp_pub, (uint32_t)sizeof(exp_pub), mod, 256U) !=
        NOXTLS_RETURN_NOT_SUPPORTED) {
        fprintf(stderr, "FAIL: expected small 3-byte RSA public exponent to smart-dispatch to SW\n");
        return 1;
    }
    if (noxtls_bn_platform_try_mod_exp(out, base, exp_pub4, (uint32_t)sizeof(exp_pub4), mod, 256U) !=
        NOXTLS_RETURN_NOT_SUPPORTED) {
        fprintf(stderr, "FAIL: expected small 4-byte RSA public exponent to smart-dispatch to SW\n");
        return 1;
    }
    if ((g_mock_rsa_calls != calls_before) || (noxtls_esp32s31_rsa_fallback_count() != (fb_before + 2U))) {
        fprintf(stderr, "FAIL: small RSA exponent invoked HW or missed fallback counter\n");
        return 1;
    }

    /* Full exponents (> 4 bytes, e.g. CRT private exponents) must execute on HW via startup constructor. */
    for (idx = 0U; idx < (sizeof(sizes) / sizeof(sizes[0])); idx++) {
        uint32_t n_len = sizes[idx];
        uint32_t e_len = n_len / 2U;
        noxtls_return_t rc;
        calls_before = g_mock_rsa_calls;

        fill_rsa_inputs(base, mod, n_len);
        memset(out, 0, sizeof(out));
        rc = noxtls_bn_platform_try_mod_exp(out, base, exp_priv, e_len, mod, n_len);
        if (rc != NOXTLS_RETURN_SUCCESS) {
            fprintf(stderr, "FAIL: RSA-%u auto-registered mod_exp returned %d\n",
                    (unsigned)(n_len * 8U), (int)rc);
            return 1;
        }
        if ((g_mock_rsa_calls != (calls_before + 1U)) || (g_mock_last_n_len != n_len) ||
            (g_mock_last_e_len != e_len)) {
            fprintf(stderr, "FAIL: RSA-%u driver dispatch mismatch\n", (unsigned)(n_len * 8U));
            return 1;
        }
        for (i = 0U; i < n_len; i++) {
            expected[i] = (uint8_t)(base[i] ^ exp_priv[i % e_len] ^ mod[i] ^ 0xA5U);
        }
        if (memcmp(out, expected, n_len) != 0) {
            fprintf(stderr, "FAIL: RSA-%u output mismatch\n", (unsigned)(n_len * 8U));
            return 1;
        }
    }

    if (noxtls_esp32s31_rsa_op_count() != (ops_before + 3U)) {
        fprintf(stderr, "FAIL: expected rsa_op_count=%u, got %u\n",
                (unsigned)(ops_before + 3U), (unsigned)noxtls_esp32s31_rsa_op_count());
        return 1;
    }

    /* Verify unregister / re-register lifecycle. */
    noxtls_bn_platform_register(NULL);
    if (noxtls_bn_platform_try_mod_exp(out, base, exp_priv, 128U, mod, 256U) != NOXTLS_RETURN_NOT_SUPPORTED) {
        fprintf(stderr, "FAIL: expected NOT_SUPPORTED after platform unregister\n");
        return 1;
    }
    noxtls_esp32s31_bn_register();
    if (noxtls_bn_platform_try_mod_exp(out, base, exp_priv, 128U, mod, 256U) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "FAIL: expected SUCCESS after explicit noxtls_esp32s31_bn_register\n");
        return 1;
    }
    return 0;
}

static int test_rsa_fallbacks_and_edge_cases(void)
{
    uint8_t base[520];
    uint8_t mod[520];
    uint8_t exp[520];
    uint8_t out[520];
    uint32_t calls_before = g_mock_rsa_calls;
    uint32_t fb_before = noxtls_esp32s31_rsa_fallback_count();

    fill_rsa_inputs(base, mod, 256U);
    memset(exp, 0x01, sizeof(exp));

    /* 1. x == n (unreduced base) */
    memcpy(base, mod, 256U);
    if (noxtls_esp32s31_bn_mod_exp(out, base, exp, 16U, mod, 256U) != NOXTLS_RETURN_NOT_SUPPORTED) {
        fprintf(stderr, "FAIL: expected NOT_SUPPORTED for base == mod\n");
        return 1;
    }
    /* 2. x > n */
    base[0] = (uint8_t)(mod[0] + 1U);
    if (noxtls_esp32s31_bn_mod_exp(out, base, exp, 16U, mod, 256U) != NOXTLS_RETURN_NOT_SUPPORTED) {
        fprintf(stderr, "FAIL: expected NOT_SUPPORTED for base > mod\n");
        return 1;
    }
    /* 3. even modulus */
    fill_rsa_inputs(base, mod, 256U);
    mod[255] &= 0xFEU;
    if (noxtls_esp32s31_bn_mod_exp(out, base, exp, 16U, mod, 256U) != NOXTLS_RETURN_NOT_SUPPORTED) {
        fprintf(stderr, "FAIL: expected NOT_SUPPORTED for even mod\n");
        return 1;
    }
    /* 4. modulus == 1 */
    memset(base, 0, 16U);
    memset(mod, 0, 16U);
    mod[15] = 1U;
    if (noxtls_esp32s31_bn_mod_exp(out, base, exp, 16U, mod, 16U) != NOXTLS_RETURN_NOT_SUPPORTED) {
        fprintf(stderr, "FAIL: expected NOT_SUPPORTED for mod == 1\n");
        return 1;
    }
    /* 5. zero exponent */
    fill_rsa_inputs(base, mod, 256U);
    memset(exp, 0, 16U);
    if (noxtls_esp32s31_bn_mod_exp(out, base, exp, 16U, mod, 256U) != NOXTLS_RETURN_NOT_SUPPORTED) {
        fprintf(stderr, "FAIL: expected NOT_SUPPORTED for exp == 0\n");
        return 1;
    }
    /* 6. e_len > n_len */
    memset(exp, 0x05, sizeof(exp));
    if (noxtls_esp32s31_bn_mod_exp(out, base, exp, 260U, mod, 256U) != NOXTLS_RETURN_NOT_SUPPORTED) {
        fprintf(stderr, "FAIL: expected NOT_SUPPORTED for e_len > n_len\n");
        return 1;
    }
    /* 7. non-multiple-of-4 n_len */
    fill_rsa_inputs(base, mod, 255U);
    if (noxtls_esp32s31_bn_mod_exp(out, base, exp, 16U, mod, 255U) != NOXTLS_RETURN_NOT_SUPPORTED) {
        fprintf(stderr, "FAIL: expected NOT_SUPPORTED for non-multiple-of-4 n_len\n");
        return 1;
    }
    /* 8. n_len > 512 */
    fill_rsa_inputs(base, mod, 516U);
    if (noxtls_esp32s31_bn_mod_exp(out, base, exp, 16U, mod, 516U) != NOXTLS_RETURN_NOT_SUPPORTED) {
        fprintf(stderr, "FAIL: expected NOT_SUPPORTED for n_len > 512\n");
        return 1;
    }
    /* 9. NULL pointer */
    if (noxtls_esp32s31_bn_mod_exp(NULL, base, exp, 16U, mod, 256U) != NOXTLS_RETURN_NOT_SUPPORTED) {
        fprintf(stderr, "FAIL: expected NOT_SUPPORTED for NULL out\n");
        return 1;
    }

    /* None of the declined shapes should invoke the hardware driver. */
    if (g_mock_rsa_calls != calls_before) {
        fprintf(stderr, "FAIL: driver called on declined RSA shapes (%u != %u)\n",
                (unsigned)g_mock_rsa_calls, (unsigned)calls_before);
        return 1;
    }
    if (noxtls_esp32s31_rsa_fallback_count() != (fb_before + 9U)) {
        fprintf(stderr, "FAIL: fallback count mismatch\n");
        return 1;
    }
    return 0;
}

static int test_rsa_aliasing_and_error_wipe(void)
{
    uint8_t base[256];
    uint8_t base_orig[256];
    uint8_t mod[256];
    uint8_t exp[256];
    uint8_t out[256];
    uint8_t expected[256];
    uint32_t i;
    noxtls_return_t rc;

    fill_rsa_inputs(base, mod, 256U);
    memcpy(base_orig, base, 256U);
    for (i = 0U; i < 256U; i++) {
        exp[i] = (uint8_t)(0x03U + (i & 0x1FU));
        expected[i] = (uint8_t)(base[i] ^ exp[i] ^ mod[i] ^ 0xA5U);
    }

    /* 1. In-place aliasing (out == base) on success (RSA CRT pattern). */
    g_mock_rsa_rc = NOXDRV_SUCCESS;
    g_mock_dirty_on_err = 0U;
    rc = noxtls_esp32s31_bn_mod_exp(base, base, exp, 256U, mod, 256U);
    if ((rc != NOXTLS_RETURN_SUCCESS) || (memcmp(base, expected, 256U) != 0)) {
        fprintf(stderr, "FAIL: in-place out == base failed on success\n");
        return 1;
    }

    /* 2. In-place aliasing (out == base) on driver error: base MUST be preserved for SW fallback! */
    memcpy(base, base_orig, 256U);
    g_mock_rsa_rc = NOXDRV_ERROR_TIMEOUT;
    g_mock_dirty_on_err = 1U;
    rc = noxtls_esp32s31_bn_mod_exp(base, base, exp, 256U, mod, 256U);
    if ((rc != NOXTLS_RETURN_NOT_SUPPORTED) || (memcmp(base, base_orig, 256U) != 0)) {
        fprintf(stderr, "FAIL: in-place out == base corrupted input on driver error\n");
        return 1;
    }

    /* 3. Non-aliased output on driver error: out MUST be securely zeroed. */
    memset(out, 0xCC, sizeof(out));
    rc = noxtls_esp32s31_bn_mod_exp(out, base_orig, exp, 256U, mod, 256U);
    if ((rc != NOXTLS_RETURN_NOT_SUPPORTED) || !is_all_zero(out, sizeof(out))) {
        fprintf(stderr, "FAIL: non-aliased out not wiped on driver error\n");
        return 1;
    }

    g_mock_rsa_rc = NOXDRV_SUCCESS;
    g_mock_dirty_on_err = 0U;
    return 0;
}

int main(void)
{
    if (test_rsa_auto_registration_and_sizes() != 0) {
        return 1;
    }
    if (test_rsa_fallbacks_and_edge_cases() != 0) {
        return 1;
    }
    if (test_rsa_aliasing_and_error_wipe() != 0) {
        return 1;
    }
    if (test_ecdsa_sign_wipes_signature_on_driver_error() != 0) {
        return 1;
    }
    if (test_point_mul_wipes_result_and_size_on_driver_error() != 0) {
        return 1;
    }
    if (test_ecc_and_ecdsa_smart_dispatch() != 0) {
        return 1;
    }
    printf("PASS: esp32s31 PKA (ECC/ECDSA/RSA-MPI) port regression tests\n");
    return 0;
}
