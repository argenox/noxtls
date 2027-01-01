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
* File:    noxtls_esp32s31_port_ecc.c
* Summary: NoxTLS ECC / ECDSA / RSA-MPI accelerator ports on the ESP32-S31 PKA engines
*
*****************************************************************************/

/**
 * @file noxtls_esp32s31_port_ecc.c
 * @brief P-192 / P-256 / P-384 point multiplication, ECDSA sign/verify, and RSA/MPI MOD_EXP.
 *
 * Point multiplication, ECDSA sign/verify, and big-number modular exponentiation
 * (4..512 byte odd moduli, up to 4096-bit RSA) run on the ESP32-S31 ECC, ECDSA
 * and RSA/MPI engines through nox-driver-lib (esp32s31_pka.h). Signing uses the
 * ECDSA engine with the caller's private key and a hardware-derived deterministic
 * nonce (RFC 6979 style), or the on-chip TRNG nonce when
 * NOXTLS_ESP32S31_ECDSA_RANDOMIZED is non-zero (that needs the entropy source of
 * the RNG driver to be running). Unsupported curves, operand shapes, and busy
 * states return NOXTLS_RETURN_NOT_SUPPORTED so software computes them.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "noxtls_ct.h"
#include "noxtls_ecc.h"
#include "noxtls_ecdsa.h"
#include "pkc/rsa/noxtls_bignum.h"
#include "pkc/rsa/noxtls_bn_platform.h"
#include "noxtls_esp32s31_accel.h"
#include "esp32s31_pka.h"

#ifndef NOXTLS_ESP32S31_ECDSA_RANDOMIZED
/** @brief Non-zero selects TRNG nonces for signing instead of the engine's deterministic nonce. */
#define NOXTLS_ESP32S31_ECDSA_RANDOMIZED 0
#endif

#ifndef NOXTLS_ESP32S31_ECC_PREFER_SW_FIXED_BASE
/**
 * @brief Non-zero smart-dispatches fixed-base k*G on curves with flash comb tables
 *        (P-256 / P-384) to faster constant-time RV32 SW while keeping variable-base
 *        point multiplication (ECDH) on the ESP32-S31 HW ECC engine.
 */
#define NOXTLS_ESP32S31_ECC_PREFER_SW_FIXED_BASE 1
#endif

#ifndef NOXTLS_ESP32S31_ECDSA_PREFER_SW_SIGN
/**
 * @brief Non-zero smart-dispatches P-256 / P-384 ECDSA signing to faster RV32 comb-table
 *        SW when hardware TRNG nonce generation is not requested. ECDSA verification
 *        always runs on the ESP32-S31 HW ECDSA engine.
 */
#if (NOXTLS_ESP32S31_ECDSA_RANDOMIZED == 0)
#define NOXTLS_ESP32S31_ECDSA_PREFER_SW_SIGN 1
#else
#define NOXTLS_ESP32S31_ECDSA_PREFER_SW_SIGN 0
#endif
#endif

#ifndef NOXTLS_ESP32S31_RSA_MIN_HW_EXP_BYTES
/**
 * @brief Minimum exponent length (bytes) routed to the ESP32-S31 HW RSA/MPI engine.
 *        Small public exponents (<= 4 bytes, e.g. e = 65537 in RSA verify) are faster
 *        in RV32 SW than HW Montgomery setup; full private/CRT exponents run on HW PKA.
 */
#define NOXTLS_ESP32S31_RSA_MIN_HW_EXP_BYTES 4U
#endif

/** @brief Largest coordinate size handled. */
#define NOXTLS_ESP32S31_ECC_MAX         48U
/** @brief Largest RSA/MPI modulus size handled by esp32s31_rsa_mod_exp (4096-bit). */
#define NOXTLS_ESP32S31_RSA_MAX_BYTES   512U
/** @brief Minimum RSA/MPI modulus size and word alignment in bytes. */
#define NOXTLS_ESP32S31_RSA_WORD_BYTES  4U

/** @brief Telemetry (control flow only, no secret material). */
typedef struct
{
    uint32_t operations;
    uint32_t fallbacks;
    int32_t last_rc;
    uint8_t ready;
} noxtls_esp32s31_ecc_stats_t;

static noxtls_esp32s31_ecc_stats_t s_noxtls_esp32s31_ecc;
static uint32_t s_noxtls_esp32s31_rsa_ops;
static uint32_t s_noxtls_esp32s31_rsa_fallbacks;
static uint8_t s_noxtls_esp32s31_pka_ready;
static volatile uint8_t s_noxtls_esp32s31_pka_busy;
#if NOXTLS_BIGNUM_ENABLED
static uint8_t s_noxtls_esp32s31_bn_auto_done;
#endif

/**
 * @brief Non-blocking peripheral lock so concurrent tasks/ISRs fall back to software.
 * @internal
 *
 * @return 1 when acquired, 0 when busy.
 */
static uint8_t noxtls_esp32s31_pka_try_lock(void)
{
    uint8_t acquired = 0U;

#if defined(__GNUC__) || defined(__clang__)
    if (!__atomic_test_and_set(&s_noxtls_esp32s31_pka_busy, __ATOMIC_ACQUIRE)) {
        acquired = 1U;
    }
#else
    if (s_noxtls_esp32s31_pka_busy == 0U) {
        s_noxtls_esp32s31_pka_busy = 1U;
        acquired = 1U;
    }
#endif
    return acquired;
}

/**
 * @brief Esp32s31 pka unlock.
 * @internal
 */
static void noxtls_esp32s31_pka_unlock(void)
{
#if defined(__GNUC__) || defined(__clang__)
    __atomic_clear(&s_noxtls_esp32s31_pka_busy, __ATOMIC_RELEASE);
#else
    s_noxtls_esp32s31_pka_busy = 0U;
#endif
}

/**
 * @brief Ecc accel is ready.
 * @return Operation result or status value.
 */
int noxtls_ecc_accel_is_ready(void)
{
    return (s_noxtls_esp32s31_ecc.ready != 0U) ? 1 : 0;
}

/**
 * @brief Ecc accel operation count.
 * @return Operation result or status value.
 */
uint32_t noxtls_ecc_accel_operation_count(void)
{
    return s_noxtls_esp32s31_ecc.operations;
}

/**
 * @brief Ecc accel fallback count.
 * @return Operation result or status value.
 */
uint32_t noxtls_ecc_accel_fallback_count(void)
{
    return s_noxtls_esp32s31_ecc.fallbacks;
}

/**
 * @brief Ecc accel note fallback.
 */
void noxtls_ecc_accel_note_fallback(void)
{
    s_noxtls_esp32s31_ecc.fallbacks++;
}

/**
 * @brief Ecc accel last rc.
 * @return Operation result or status value.
 */
int32_t noxtls_ecc_accel_last_rc(void)
{
    return s_noxtls_esp32s31_ecc.last_rc;
}

/**
 * @brief Ecc accel last status.
 * @return Operation result or status value.
 */
uint32_t noxtls_ecc_accel_last_status(void)
{
    return 0U;
}

/**
 * @brief Ecc accel last stage.
 * @return Operation result or status value.
 */
uint32_t noxtls_ecc_accel_last_stage(void)
{
    return 0U;
}

/**
 * @brief Ecc accel input echo ok.
 * @return Operation result or status value.
 */
int noxtls_ecc_accel_input_echo_ok(void)
{
    return 1;
}

/**
 * @brief Esp32s31 rsa op count.
 * @return Operation result or status value.
 */
uint32_t noxtls_esp32s31_rsa_op_count(void)
{
    return s_noxtls_esp32s31_rsa_ops;
}

/**
 * @brief Esp32s31 rsa fallback count.
 * @return Operation result or status value.
 */
uint32_t noxtls_esp32s31_rsa_fallback_count(void)
{
    return s_noxtls_esp32s31_rsa_fallbacks;
}

/**
 * @brief Enable the engines on first use.
 * @internal
 *
 * @return Non-zero when the engines are usable.
 */
static uint8_t noxtls_esp32s31_pka_prepare(void)
{
    if (s_noxtls_esp32s31_pka_ready == 0U) {
        if (esp32s31_pka_init() == NOXDRV_SUCCESS) {
            s_noxtls_esp32s31_pka_ready = 1U;
        }
    }
#if NOXTLS_BIGNUM_ENABLED
    if (s_noxtls_esp32s31_bn_auto_done == 0U) {
        noxtls_esp32s31_bn_register();
    }
#endif
    return s_noxtls_esp32s31_pka_ready;
}

/**
 * @brief Engine curve of NoxTLS curve parameters.
 * @internal
 *
 * @param[in]  curve Library curve parameters (curve_tag is the library curve id + 1).
 * @param[out] out   Engine curve.
 *
 * @return 1 when the engine supports the curve.
 */
static uint8_t noxtls_esp32s31_curve(const ecc_curve_params_t *curve, esp32s31_ecc_curve_t *out)
{
    uint8_t ok = 0U;

    if ((curve != NULL) && (curve->curve_tag != 0U)) {
        ecc_curve_t id = (ecc_curve_t)(curve->curve_tag - 1U);

        if (id == NOXTLS_ECC_SECP192R1) {
            *out = ESP32S31_ECC_P192;
            ok = 1U;
        } else if (id == NOXTLS_ECC_SECP256R1) {
            *out = ESP32S31_ECC_P256;
            ok = 1U;
        } else if (id == NOXTLS_ECC_SECP384R1) {
            *out = ESP32S31_ECC_P384;
            ok = 1U;
        } else {
            /* Not served. */
        }
        if ((ok != 0U) && (curve->size != esp32s31_ecc_curve_bytes(*out))) {
            ok = 0U;
        }
    }
    return ok;
}

/**
 * @brief Digest as an ECDSA z value of the curve size (left-pad or leftmost-bits truncate).
 * @internal
 *
 * @param[in]  hash     Digest.
 * @param[in]  hash_len Digest bytes.
 * @param[in]  size     Curve bytes.
 * @param[out] z        size bytes.
 */
static void noxtls_esp32s31_fit_digest(const uint8_t *hash, uint32_t hash_len, uint32_t size, uint8_t *z)
{
    (void)memset(z, 0, size);
    if (hash_len >= size) {
        (void)memcpy(z, hash, size);
    } else {
        (void)memcpy(&z[size - hash_len], hash, hash_len);
    }
}

#if (NOXTLS_ESP32S31_ECC_PREFER_SW_FIXED_BASE != 0) || (NOXTLS_ESP32S31_ECDSA_PREFER_SW_SIGN != 0)
/**
 * @brief Returns 1U when NoxTLS has compiled-in flash comb tables for @p ec that
 *        outperform ESP32-S31 HW fixed-base scalar multiplication on RV32.
 * @internal
 */
static uint8_t noxtls_esp32s31_has_sw_comb(esp32s31_ecc_curve_t ec)
{
    uint8_t has_comb = 0U;

#if (NOXTLS_ECC_P256_FLASH_PRECOMPUTE != 0)
    if (ec == ESP32S31_ECC_P256) {
        has_comb = 1U;
    }
#endif
#if (NOXTLS_ECC_P384_FAST != 0) && (NOXTLS_ECC_P384_FLASH_PRECOMPUTE != 0)
    if (ec == ESP32S31_ECC_P384) {
        has_comb = 1U;
    }
#endif
    (void)ec;
    return has_comb;
}
#endif

#if (NOXTLS_ESP32S31_ECC_PREFER_SW_FIXED_BASE != 0)
/**
 * @brief Returns 1U when @p point equals the public generator G of @p curve.
 * @internal
 */
static uint8_t noxtls_esp32s31_point_is_generator(const ecc_point_t *point, const ecc_curve_params_t *curve)
{
    uint8_t is_gen = 0U;

    if ((point == &curve->G) ||
        ((curve->G.size == curve->size) &&
         (memcmp(point->x, curve->G.x, (size_t)curve->size) == 0) &&
         (memcmp(point->y, curve->G.y, (size_t)curve->size) == 0))) {
        is_gen = 1U;
    }
    return is_gen;
}
#endif

/**
 * @brief Ecc point multiply accel port.
 * @param result Parameter result.
 * @param scalar Parameter scalar.
 * @param point Parameter point.
 * @param curve Parameter curve.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_ecc_point_multiply_accel_port(ecc_point_t *result, const uint8_t *scalar,
                                                      const ecc_point_t *point, const ecc_curve_params_t *curve)
{
    noxtls_esp32s31_ecc_stats_t *st = &s_noxtls_esp32s31_ecc;
    esp32s31_ecc_curve_t ec = ESP32S31_ECC_P256;
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;
    uint8_t use_hw = 0U;

    if ((result != NULL) && (scalar != NULL) && (point != NULL) && (noxtls_esp32s31_curve(curve, &ec) != 0U) &&
        (point->size == esp32s31_ecc_curve_bytes(ec))) {
        use_hw = 1U;
#if (NOXTLS_ESP32S31_ECC_PREFER_SW_FIXED_BASE != 0)
        if ((noxtls_esp32s31_has_sw_comb(ec) != 0U) &&
            (noxtls_esp32s31_point_is_generator(point, curve) != 0U)) {
            use_hw = 0U;
        }
#endif
    }

    if (use_hw != 0U) {
        uint8_t locked = noxtls_esp32s31_pka_try_lock();

        if (locked != 0U) {
            if (noxtls_esp32s31_pka_prepare() != 0U) {
                if (esp32s31_ecc_point_mul(ec, scalar, point->x, point->y, result->x, result->y, true) ==
                    NOXDRV_SUCCESS) {
                    result->size = point->size;
                    st->operations++;
                    st->ready = 1U;
                    rc = NOXTLS_RETURN_SUCCESS;
                } else {
                    noxtls_secure_zero(result->x, sizeof(result->x));
                    noxtls_secure_zero(result->y, sizeof(result->y));
                    result->size = 0U;
                }
                st->last_rc = (int32_t)rc;
            }
            noxtls_esp32s31_pka_unlock();
        }
    }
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
noxtls_return_t noxtls_ecdsa_sign_accel_port(const ecc_key_t *key, const uint8_t *hash, uint32_t hash_len,
                                             ecdsa_signature_t *signature)
{
    noxtls_esp32s31_ecc_stats_t *st = &s_noxtls_esp32s31_ecc;
    esp32s31_ecc_curve_t ec = ESP32S31_ECC_P256;
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;
    uint8_t use_hw = 0U;

    if ((key != NULL) && (key->d != NULL) && (hash != NULL) && (hash_len != 0U) && (signature != NULL) &&
        (noxtls_esp32s31_curve(key->curve, &ec) != 0U)) {
        use_hw = 1U;
#if (NOXTLS_ESP32S31_ECDSA_PREFER_SW_SIGN != 0)
        if (noxtls_esp32s31_has_sw_comb(ec) != 0U) {
            use_hw = 0U;
        }
#endif
    }

    if (use_hw != 0U) {
        uint8_t locked = noxtls_esp32s31_pka_try_lock();

        if (locked != 0U) {
            if (noxtls_esp32s31_pka_prepare() != 0U) {
                uint8_t z[NOXTLS_ESP32S31_ECC_MAX];
                uint32_t size = esp32s31_ecc_curve_bytes(ec);

                noxtls_esp32s31_fit_digest(hash, hash_len, size, z);
                if (esp32s31_ecdsa_sign(ec, key->d, z, signature->r, signature->s,
                                        (NOXTLS_ESP32S31_ECDSA_RANDOMIZED == 0) ? true : false) == NOXDRV_SUCCESS) {
                    signature->size = size;
                    st->operations++;
                    st->ready = 1U;
                    rc = NOXTLS_RETURN_SUCCESS;
                } else {
                    noxtls_secure_zero(signature->r, sizeof(signature->r));
                    noxtls_secure_zero(signature->s, sizeof(signature->s));
                    signature->size = 0U;
                }
                st->last_rc = (int32_t)rc;
                noxtls_secure_zero(z, sizeof(z));
            }
            noxtls_esp32s31_pka_unlock();
        }
    }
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
noxtls_return_t noxtls_ecdsa_verify_accel_port(const ecc_key_t *key, const uint8_t *hash, uint32_t hash_len,
                                               const ecdsa_signature_t *signature)
{
    noxtls_esp32s31_ecc_stats_t *st = &s_noxtls_esp32s31_ecc;
    esp32s31_ecc_curve_t ec = ESP32S31_ECC_P256;
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if ((key != NULL) && (hash != NULL) && (hash_len != 0U) && (signature != NULL) &&
        (noxtls_esp32s31_curve(key->curve, &ec) != 0U)) {
        uint8_t locked = noxtls_esp32s31_pka_try_lock();

        if (locked != 0U) {
            if (noxtls_esp32s31_pka_prepare() != 0U) {
                uint8_t z[NOXTLS_ESP32S31_ECC_MAX];
                noxdrv_ret_t r;

                noxtls_esp32s31_fit_digest(hash, hash_len, esp32s31_ecc_curve_bytes(ec), z);
                r = esp32s31_ecdsa_verify(ec, z, signature->r, signature->s, key->Q.x, key->Q.y);
                if (r == NOXDRV_SUCCESS) {
                    st->operations++;
                    st->ready = 1U;
                    rc = NOXTLS_RETURN_SUCCESS;
                } else if (r == NOXDRV_ERROR_FAILURE) {
                    st->operations++;
                    st->ready = 1U;
                    rc = NOXTLS_RETURN_FAILED;
                } else {
                    /* Engine problem: let software verify. */
                }
                st->last_rc = (int32_t)rc;
                noxtls_secure_zero(z, sizeof(z));
            }
            noxtls_esp32s31_pka_unlock();
        }
    }
    return rc;
}

/**
 * @brief Constant-time zero check over a big-endian byte string.
 * @internal
 *
 * @param[in] data Bytes.
 * @param[in] len  Length in bytes.
 *
 * @return 1U when all bytes are zero, 0U otherwise.
 */
static uint8_t noxtls_esp32s31_be_is_zero(const uint8_t *data, uint32_t len)
{
    uint32_t i;
    uint8_t acc = 0U;

    for (i = 0U; i < len; i++) {
        acc |= data[i];
    }
    return (acc == 0U) ? 1U : 0U;
}

/**
 * @brief Constant-time check for a big-endian integer equal to 1.
 * @internal
 *
 * @param[in] data Bytes (len >= 1).
 * @param[in] len  Length in bytes.
 *
 * @return 1U when the value equals 1, 0U otherwise.
 */
static uint8_t noxtls_esp32s31_be_is_one(const uint8_t *data, uint32_t len)
{
    uint32_t i;
    uint32_t diff = (uint32_t)data[len - 1U] ^ 1U;

    for (i = 0U; (i + 1U) < len; i++) {
        diff |= (uint32_t)data[i];
    }
    return (diff == 0U) ? 1U : 0U;
}

/**
 * @brief Constant-time big-endian unsigned comparison: returns 1U when a < b.
 * @internal
 *
 * @param[in] a   First value.
 * @param[in] b   Second value.
 * @param[in] len Length in bytes.
 *
 * @return 1U when a < b, 0U when a >= b.
 */
static uint8_t noxtls_esp32s31_be_less(const uint8_t *a, const uint8_t *b, uint32_t len)
{
    uint32_t i;
    uint32_t lt = 0U;
    uint32_t gt = 0U;

    for (i = 0U; i < len; i++) {
        uint32_t av = (uint32_t)a[i];
        uint32_t bv = (uint32_t)b[i];
        uint32_t undecided = (lt | gt) ^ 1U;

        lt |= undecided & (((av - bv) >> 31U) & 1U);
        gt |= undecided & (((bv - av) >> 31U) & 1U);
    }
    return (uint8_t)lt;
}

/**
 * @brief Checks whether two byte ranges overlap in memory.
 * @internal
 *
 * @return 1U when the ranges overlap, 0U otherwise.
 */
static uint8_t noxtls_esp32s31_ranges_overlap(const void *a, size_t a_len,
                                              const void *b, size_t b_len)
{
    uintptr_t a_start = (uintptr_t)a;
    uintptr_t b_start = (uintptr_t)b;
    uintptr_t a_end = a_start + a_len;
    uintptr_t b_end = b_start + b_len;

    return ((a_start < b_end) && (b_start < a_end)) ? 1U : 0U;
}

/**
 * @brief Esp32s31 bn mod exp.
 * @param out Parameter out.
 * @param base Parameter base.
 * @param exponent Parameter exponent.
 * @param exp_len Parameter exp_len.
 * @param modulus Parameter modulus.
 * @param mod_len Parameter mod_len.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_esp32s31_bn_mod_exp(uint8_t *out, const uint8_t *base,
                                           const uint8_t *exponent, uint32_t exp_len,
                                           const uint8_t *modulus, uint32_t mod_len)
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;
    uint8_t valid = 0U;

    if ((out != NULL) && (base != NULL) && (exponent != NULL) && (modulus != NULL) &&
        (mod_len >= NOXTLS_ESP32S31_RSA_WORD_BYTES) &&
        (mod_len <= NOXTLS_ESP32S31_RSA_MAX_BYTES) &&
        ((mod_len % NOXTLS_ESP32S31_RSA_WORD_BYTES) == 0U) &&
        (exp_len != 0U) && (exp_len <= mod_len) &&
#if (NOXTLS_ESP32S31_RSA_MIN_HW_EXP_BYTES > 0U)
        (exp_len > (uint32_t)NOXTLS_ESP32S31_RSA_MIN_HW_EXP_BYTES) &&
#endif
        ((modulus[mod_len - 1U] & 1U) != 0U)) {
        uint8_t mod_is_one = noxtls_esp32s31_be_is_one(modulus, mod_len);
        uint8_t exp_is_zero = noxtls_esp32s31_be_is_zero(exponent, exp_len);
        uint8_t base_lt_mod = noxtls_esp32s31_be_less(base, modulus, mod_len);

        if ((mod_is_one == 0U) && (exp_is_zero == 0U) && (base_lt_mod != 0U)) {
            valid = 1U;
        }
    }

    if (valid != 0U) {
        uint8_t locked = noxtls_esp32s31_pka_try_lock();

        if (locked != 0U) {
            uint8_t ready = noxtls_esp32s31_pka_prepare();

            if (ready != 0U) {
                uint8_t tmp_out[NOXTLS_ESP32S31_RSA_MAX_BYTES];
                noxdrv_ret_t drv_rc;

                drv_rc = esp32s31_rsa_mod_exp(base, exponent, (size_t)exp_len,
                                              modulus, (size_t)mod_len, tmp_out);
                if (drv_rc == NOXDRV_SUCCESS) {
                    (void)memcpy(out, tmp_out, (size_t)mod_len);
                    s_noxtls_esp32s31_rsa_ops++;
                    rc = NOXTLS_RETURN_SUCCESS;
                } else {
                    uint8_t aliases = 0U;

                    if (noxtls_esp32s31_ranges_overlap(out, (size_t)mod_len, base, (size_t)mod_len) != 0U) {
                        aliases = 1U;
                    }
                    if (noxtls_esp32s31_ranges_overlap(out, (size_t)mod_len, exponent, (size_t)exp_len) != 0U) {
                        aliases = 1U;
                    }
                    if (noxtls_esp32s31_ranges_overlap(out, (size_t)mod_len, modulus, (size_t)mod_len) != 0U) {
                        aliases = 1U;
                    }
                    if (aliases == 0U) {
                        noxtls_secure_zero(out, (size_t)mod_len);
                    }
                }
                noxtls_secure_zero(tmp_out, sizeof(tmp_out));
            }
            noxtls_esp32s31_pka_unlock();
        }
    }

    if (rc != NOXTLS_RETURN_SUCCESS) {
        s_noxtls_esp32s31_rsa_fallbacks++;
    }
    return rc;
}

#if NOXTLS_BIGNUM_ENABLED
static const noxtls_bn_platform_ops_t s_noxtls_esp32s31_bn_ops = {
    NULL,
    &noxtls_esp32s31_bn_mod_exp
};

/**
 * @brief Esp32s31 bn register.
 */
void noxtls_esp32s31_bn_register(void)
{
    s_noxtls_esp32s31_bn_auto_done = 1U;
    noxtls_bn_platform_register(&s_noxtls_esp32s31_bn_ops);
}

#if (defined(__GNUC__) || defined(__clang__)) && !defined(NOXTLS_ESP32S31_NO_AUTO_BN_REGISTER)
/**
 * @brief Esp32s31 bn auto register.
 * @internal
 * @param constructor Parameter constructor.
 */
static void __attribute__((constructor)) noxtls_esp32s31_bn_auto_register(void)
{
    if (s_noxtls_esp32s31_bn_auto_done == 0U) {
        noxtls_esp32s31_bn_register();
    }
}
#endif
#else
/**
 * @brief Esp32s31 bn register.
 */
void noxtls_esp32s31_bn_register(void)
{
    /* Bignum module disabled in this build. */
}
#endif /* NOXTLS_BIGNUM_ENABLED */
