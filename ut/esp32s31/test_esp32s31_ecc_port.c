/*****************************************************************************
 * Copyright (c) [2019] - [2026], Argenox Technologies LLC
 * All rights reserved.
 * SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
 *
 * File:    test_esp32s31_ecc_port.c
 * Summary: Regression tests for noxtls_esp32s31_port_ecc.c error wiping
 *          and defense-in-depth invariants.
 *****************************************************************************/

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "noxtls_ecc.h"
#include "noxtls_ecdsa.h"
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
static uint8_t g_mock_dirty_on_err = 0U;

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

noxdrv_ret_t esp32s31_ecc_point_mul(esp32s31_ecc_curve_t curve, const uint8_t *scalar,
                                    const uint8_t *px, const uint8_t *py,
                                    uint8_t *rx, uint8_t *ry, bool verify)
{
    uint32_t sz = esp32s31_ecc_curve_bytes(curve);
    (void)scalar;
    (void)px;
    (void)py;
    (void)verify;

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
    uint8_t priv[32];
    uint8_t hash[32];
    noxtls_return_t rc;

    memset(&curve, 0, sizeof(curve));
    curve.curve_tag = (uint8_t)((uint32_t)NOXTLS_ECC_SECP256R1 + 1U);
    curve.size = 32U;

    memset(priv, 0x42, sizeof(priv));
    memset(hash, 0x7E, sizeof(hash));

    memset(&key, 0, sizeof(key));
    key.curve = &curve;
    key.d = priv;

    /* Pre-fill signature with non-zero sentinel and inject driver fault that writes partial output. */
    memset(sig.r, 0xCC, sizeof(sig.r));
    memset(sig.s, 0xDD, sizeof(sig.s));
    sig.size = 32U;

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
    if (rc != NOXTLS_RETURN_SUCCESS || sig.size != 32U || memcmp(sig.r, hash, 32U) != 0) {
        fprintf(stderr, "FAIL: expected SUCCESS on recovered sign, got %d (size=%u)\n",
                (int)rc, (unsigned)sig.size);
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

int main(void)
{
    if (test_ecdsa_sign_wipes_signature_on_driver_error() != 0) {
        return 1;
    }
    if (test_point_mul_wipes_result_and_size_on_driver_error() != 0) {
        return 1;
    }
    printf("PASS: esp32s31 ECC/ECDSA port error-wipe regression tests\n");
    return 0;
}
