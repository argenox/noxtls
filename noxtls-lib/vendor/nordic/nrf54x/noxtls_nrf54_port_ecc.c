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
* File:    noxtls_nrf54_port_ecc.c
* Summary: NoxTLS ECC / ECDSA accelerator ports on the nRF54L CRACEN BA414EP
*
*****************************************************************************/

/**
 * @file noxtls_nrf54_port_ecc.c
 * @brief ECC point multiplication and ECDSA verification ports served by the CRACEN BA414EP.
 * @ingroup noxtls_nrf54
 *
 * P-256 point multiplication (key generation, ECDH): the engine runs with
 * scalar blinding and randomised projective coordinates; with
 * NOXTLS_NRF54_CONFIG_PTMUL_DOUBLE_CHECK the multiplication is repeated under
 * an independent blinding factor and accepted only when both results agree
 * (a successful status does not authenticate the arithmetic; a transient
 * fault could otherwise publish a valid-looking wrong point). Disagreement
 * returns NOT_SUPPORTED and the portable NoxTLS path recomputes.
 *
 * ECDSA P-256 verification: a hardware rejection is final (FAILED); any
 * other hardware error falls back to software. Ed25519 verification is in
 * noxtls_nrf54_port_ed25519.c.
 */

#include <stddef.h>
#include <string.h>

#include "noxtls_ecc.h"
#include "noxtls_ecdsa_accel_port.h"
#include "drbg/noxtls_drbg.h"
#include "noxtls_nrf54_pke.h"
#include "noxtls_nrf54_regs.h"
#include "common/noxtls_ct.h"

/** @brief Bytes of a P-256 coordinate. */
#define NOXTLS_NRF54_PORT_P256_BYTES    32U
/** @brief Bytes of a P-384 coordinate. */
#define NOXTLS_NRF54_PORT_P384_BYTES    48U
/** @brief Maximum nonce retries for ECDSA signing. */
#define NOXTLS_NRF54_PORT_SIGN_RETRIES  16U

/** Point-multiply port telemetry (NoxTLS noxtls_ecc_accel_* interface). */
typedef struct {
    uint32_t operations;   /**< Accelerated multiplications. */
    uint32_t fallbacks;    /**< Requests continued in software. */
    uint32_t mismatches;   /**< Double-check disagreements. */
    int32_t last_rc;       /**< Result of the last attempt. */
    uint32_t last_stage;   /**< Last stage reached (1 entropy, 2 first run, 3 second run, 4 done). */
    uint8_t ready;         /**< Non-zero after a successful multiplication. */
} noxtls_nrf54_port_ecc_t;

/** Telemetry. */
static noxtls_nrf54_port_ecc_t s_noxtls_nrf54_port_ecc = { 0U, 0U, 0U, (int32_t)NOXTLS_RETURN_NOT_SUPPORTED, 0U, 0U };

/** @brief Stage: blinding entropy. */
#define NOXTLS_NRF54_PORT_STAGE_ENTROPY 1U
/** @brief Stage: first multiplication. */
#define NOXTLS_NRF54_PORT_STAGE_FIRST   2U
/** @brief Stage: check multiplication. */
#define NOXTLS_NRF54_PORT_STAGE_CHECK   3U
/** @brief Stage: accepted. */
#define NOXTLS_NRF54_PORT_STAGE_DONE    4U

/**
 * @brief Match curve parameters against a reference curve id.
 * @internal
 *
 * @param[in] curve   Curve.
 * @param[in] id      Reference curve id.
 * @param[in] exp_sz  Expected coordinate bytes.
 *
 * @return 1 when matching.
 */
static uint8_t noxtls_nrf54_port_match_curve(const ecc_curve_params_t *curve, ecc_curve_t id, uint32_t exp_sz)
{
    const ecc_curve_params_t *ref = noxtls_ecc_curve_get(id);
    uint8_t ok = 0U;

    if ((curve != NULL) && (ref != NULL) && (curve->size == exp_sz) &&
        ((curve->n_size == 0U) || (curve->n_size == exp_sz)) &&
        (curve->p != NULL) && (curve->a != NULL) && (curve->b != NULL) && (curve->n != NULL) &&
        (curve->G.size == exp_sz)) {
        if ((memcmp(curve->p, ref->p, exp_sz) == 0) &&
            (memcmp(curve->a, ref->a, exp_sz) == 0) &&
            (memcmp(curve->b, ref->b, exp_sz) == 0) &&
            (memcmp(curve->n, ref->n, exp_sz) == 0) &&
            (memcmp(curve->G.x, ref->G.x, exp_sz) == 0) &&
            (memcmp(curve->G.y, ref->G.y, exp_sz) == 0)) {
            ok = 1U;
        }
    }
    return ok;
}

/**
 * @brief Identify built-in BA414EP prime curve (NIST P-256 or P-384).
 * @internal
 *
 * @param[in]  curve     Curve.
 * @param[out] curve_sel BA414EP curve selector.
 * @param[out] opsz      Coordinate bytes.
 *
 * @return 1 when supported.
 */
static uint8_t noxtls_nrf54_port_curve(const ecc_curve_params_t *curve, uint32_t *curve_sel, uint32_t *opsz)
{
    uint8_t ok = 0U;

    if (noxtls_nrf54_port_match_curve(curve, NOXTLS_ECC_SECP256R1, NOXTLS_NRF54_PORT_P256_BYTES) != 0U) {
        *curve_sel = NOXTLS_NRF54_PK_CURVE_P256;
        *opsz = NOXTLS_NRF54_PORT_P256_BYTES;
        ok = 1U;
    } else if (noxtls_nrf54_port_match_curve(curve, NOXTLS_ECC_SECP384R1, NOXTLS_NRF54_PORT_P384_BYTES) != 0U) {
        *curve_sel = NOXTLS_NRF54_PK_CURVE_P384;
        *opsz = NOXTLS_NRF54_PORT_P384_BYTES;
        ok = 1U;
    } else {
        /* Not a built-in prime curve. */
    }
    return ok;
}

/**
 * @brief Constant-time check that big-endian @p a satisfies 1 <= a < b.
 * @internal
 *
 * @param[in] a   Candidate scalar.
 * @param[in] b   Upper bound (curve order).
 * @param[in] len Bytes.
 *
 * @return 1 when 1 <= a < b.
 */
static uint8_t noxtls_nrf54_port_scalar_valid(const uint8_t *a, const uint8_t *b, uint32_t len)
{
    uint32_t nonzero = 0U;
    uint32_t borrow = 0U;
    uint32_t i;

    for (i = len; i > 0U; i--) {
        uint32_t av = (uint32_t)a[i - 1U];
        uint32_t bv = (uint32_t)b[i - 1U];
        uint32_t diff = av - bv - borrow;

        nonzero |= av;
        borrow = (diff >> 31U) & 1U;
    }
    return ((nonzero != 0U) && (borrow != 0U)) ? 1U : 0U;
}

/**
 * @brief Ecc accel is ready.
 * @return Operation result or status value.
 */
int noxtls_ecc_accel_is_ready(void)
{
    return (s_noxtls_nrf54_port_ecc.ready != 0U) ? 1 : 0;
}

/**
 * @brief Ecc accel operation count.
 * @return Operation result or status value.
 */
uint32_t noxtls_ecc_accel_operation_count(void)
{
    return s_noxtls_nrf54_port_ecc.operations;
}

/**
 * @brief Ecc accel fallback count.
 * @return Operation result or status value.
 */
uint32_t noxtls_ecc_accel_fallback_count(void)
{
    return s_noxtls_nrf54_port_ecc.fallbacks;
}

/**
 * @brief Ecc accel note fallback.
 */
void noxtls_ecc_accel_note_fallback(void)
{
    s_noxtls_nrf54_port_ecc.fallbacks++;
}

/**
 * @brief Ecc accel last rc.
 * @return Operation result or status value.
 */
int32_t noxtls_ecc_accel_last_rc(void)
{
    return s_noxtls_nrf54_port_ecc.last_rc;
}

/**
 * @brief Ecc accel last status.
 * @return Operation result or status value.
 */
uint32_t noxtls_ecc_accel_last_status(void)
{
    return noxtls_nrf54_pke_stats()->last_status;
}

/**
 * @brief Ecc accel last stage.
 * @return Operation result or status value.
 */
uint32_t noxtls_ecc_accel_last_stage(void)
{
    return s_noxtls_nrf54_port_ecc.last_stage;
}

/**
 * @brief Ecc accel input echo ok.
 * @return Operation result or status value.
 */
int noxtls_ecc_accel_input_echo_ok(void)
{
    /* Operands are written with aligned word stores only; no echo check is needed. */
    return 1;
}

/**
 * @brief Ecc point multiply accel port.
 * @param result Parameter result.
 * @param scalar Parameter scalar.
 * @param point Parameter point.
 * @param curve Parameter curve.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_ecc_point_multiply_accel_port(ecc_point_t *result,
                                                      const uint8_t *scalar,
                                                      const ecc_point_t *point,
                                                      const ecc_curve_params_t *curve)
{
    noxtls_nrf54_port_ecc_t *st = &s_noxtls_nrf54_port_ecc;
    uint8_t blind[2U * NOXTLS_NRF54_PK_BLIND_BYTES];
    uint8_t check_x[NOXTLS_NRF54_PORT_P384_BYTES];
    uint8_t check_y[NOXTLS_NRF54_PORT_P384_BYTES];
    uint32_t curve_sel = 0U;
    uint32_t opsz = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if ((result == NULL) || (scalar == NULL) || (point == NULL) ||
        (noxtls_nrf54_port_curve(curve, &curve_sel, &opsz) == 0U) ||
        (point->size != opsz) || (noxtls_nrf54_cracen_is_enabled() == 0U)) {
        /* Not for this engine. */
    } else {
        st->last_stage = NOXTLS_NRF54_PORT_STAGE_ENTROPY;
        if (noxtls_drbg_get_entropy(blind, (uint32_t)sizeof(blind)) == NOXTLS_RETURN_SUCCESS) {
            st->last_stage = NOXTLS_NRF54_PORT_STAGE_FIRST;
            rc = noxtls_nrf54_pke_ecc_mul(curve_sel, opsz, scalar, point->x, point->y, blind, result->x, result->y);
        }
#if (NOXTLS_NRF54_CONFIG_PTMUL_DOUBLE_CHECK != 0)
        if (rc == NOXTLS_RETURN_SUCCESS) {
            st->last_stage = NOXTLS_NRF54_PORT_STAGE_CHECK;
            rc = noxtls_nrf54_pke_ecc_mul(curve_sel, opsz, scalar, point->x, point->y,
                                          &blind[NOXTLS_NRF54_PK_BLIND_BYTES], check_x, check_y);
            if ((rc == NOXTLS_RETURN_SUCCESS) &&
                ((noxtls_ct_memcmp(check_x, result->x, opsz) != 0) ||
                 (noxtls_ct_memcmp(check_y, result->y, opsz) != 0))) {
                st->mismatches++;
                rc = NOXTLS_RETURN_NOT_SUPPORTED;
            }
        }
#endif
        if (rc == NOXTLS_RETURN_SUCCESS) {
            static const uint8_t s_zero_coord[NOXTLS_NRF54_PORT_P384_BYTES] = { 0U };

            if ((noxtls_ct_memcmp(result->x, s_zero_coord, opsz) == 0) &&
                (noxtls_ct_memcmp(result->y, s_zero_coord, opsz) == 0)) {
                /* Reject the point at infinity (0, 0): fall back to software. */
                rc = NOXTLS_RETURN_FAILED;
            }
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            result->size = opsz;
            st->operations++;
            st->ready = 1U;
            st->last_stage = NOXTLS_NRF54_PORT_STAGE_DONE;
        } else {
            noxtls_nrf54_wipe(result->x, opsz);
            noxtls_nrf54_wipe(result->y, opsz);
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
        }
        st->last_rc = (int32_t)rc;
    }
    noxtls_nrf54_wipe(blind, (uint32_t)sizeof(blind));
    noxtls_nrf54_wipe(check_x, (uint32_t)sizeof(check_x));
    noxtls_nrf54_wipe(check_y, (uint32_t)sizeof(check_y));
    return rc;
}

/**
 * @brief Ecdsa sign accel port.
 * @param key Parameter key.
 * @param hash Parameter hash.
 * @param hash_len Parameter hash_len.
 * @param signature Parameter signature.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_ecdsa_sign_accel_port(const ecc_key_t *key,
                                             const uint8_t *hash,
                                             uint32_t hash_len,
                                             ecdsa_signature_t *signature)
{
    uint32_t curve_sel = 0U;
    uint32_t opsz = 0U;
    uint8_t rnd[NOXTLS_NRF54_PORT_P384_BYTES + NOXTLS_NRF54_PK_BLIND_BYTES];
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;
    uint32_t attempt;

    if ((key == NULL) || (key->d == NULL) || (hash == NULL) || (signature == NULL) ||
        (noxtls_nrf54_port_curve(key->curve, &curve_sel, &opsz) == 0U) ||
        (hash_len != opsz) || (noxtls_nrf54_cracen_is_enabled() == 0U) ||
        (noxtls_nrf54_port_scalar_valid(key->d, key->curve->n, opsz) == 0U)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    for (attempt = 0U; attempt < NOXTLS_NRF54_PORT_SIGN_RETRIES; attempt++) {
        if (noxtls_drbg_get_entropy(rnd, opsz + NOXTLS_NRF54_PK_BLIND_BYTES) != NOXTLS_RETURN_SUCCESS) {
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
            break;
        }
        if (noxtls_nrf54_port_scalar_valid(rnd, key->curve->n, opsz) == 0U) {
            continue;
        }
        rc = noxtls_nrf54_pke_ecdsa_sign(curve_sel, opsz, key->d, rnd, hash, &rnd[opsz],
                                         signature->r, signature->s);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            signature->size = opsz;
            break;
        }
        if (rc != NOXTLS_RETURN_BAD_DATA) {
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
            break;
        }
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_nrf54_wipe(signature->r, opsz);
        noxtls_nrf54_wipe(signature->s, opsz);
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
    }
    noxtls_nrf54_wipe(rnd, (uint32_t)sizeof(rnd));
    return rc;
}

/**
 * @brief Ecdsa verify accel port.
 * @param key Parameter key.
 * @param hash Parameter hash.
 * @param hash_len Parameter hash_len.
 * @param signature Parameter signature.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_ecdsa_verify_accel_port(const ecc_key_t *key,
                                               const uint8_t *hash,
                                               uint32_t hash_len,
                                               const ecdsa_signature_t *signature)
{
    uint32_t curve_sel = 0U;
    uint32_t opsz = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if ((key != NULL) && (hash != NULL) && (signature != NULL) &&
        (noxtls_nrf54_port_curve(key->curve, &curve_sel, &opsz) != 0U) &&
        (hash_len == opsz)) {
        if (key->Q.size != opsz) {
            return NOXTLS_RETURN_FAILED;
        }
        rc = noxtls_nrf54_pke_ecdsa_verify(curve_sel, opsz, key->Q.x, key->Q.y, hash, signature->r, signature->s);
        if ((rc != NOXTLS_RETURN_SUCCESS) && (rc != NOXTLS_RETURN_FAILED)) {
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
        }
    }
    return rc;
}
