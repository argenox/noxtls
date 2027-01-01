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
* File:    noxtls_bn_platform.h
* Summary: Optional platform hooks for big-integer modular arithmetic.
*
*
*****************************************************************************/

#ifndef NOXTLS_BN_PLATFORM_H
#define NOXTLS_BN_PLATFORM_H

#include <stdint.h>
#include "noxtls_common.h"
#include "common/noxtls_accel_port.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Platform-provided modular reduction: out = dividend mod modulus (big-endian byte arrays).
 * Return NOXTLS_RETURN_NOT_SUPPORTED to use the portable C implementation.
 */
typedef noxtls_return_t (*noxtls_bn_platform_mod_fn)(
    uint8_t *bn_mod_out,
    const uint8_t *bn_mod_dividend,
    uint32_t bn_mod_dividend_len,
    const uint8_t *bn_mod_modulus,
    uint32_t bn_mod_modulus_len);

/**
 * Platform-provided modular exponentiation: out = base^exponent mod modulus.
 */
typedef noxtls_return_t (*noxtls_bn_platform_mod_exp_fn)(
    uint8_t *bn_mod_exp_out,
    const uint8_t *bn_mod_exp_base,
    const uint8_t *bn_mod_exp_exponent,
    uint32_t bn_mod_exp_exponent_len,
    const uint8_t *bn_mod_exp_modulus,
    uint32_t bn_mod_exp_modulus_len);

typedef struct {
    noxtls_bn_platform_mod_fn     mod;
    noxtls_bn_platform_mod_exp_fn  mod_exp;
} noxtls_bn_platform_ops_t;

/**
 * Platform-provided modular multiplication: out = (a * b) mod modulus.
 * Return NOXTLS_RETURN_NOT_SUPPORTED to use the portable C implementation.
 */
typedef noxtls_return_t (*noxtls_bn_platform_mod_mul_fn)(
    uint8_t *bn_mod_mul_out,
    const uint8_t *bn_mod_mul_a,
    uint32_t bn_mod_mul_a_len,
    const uint8_t *bn_mod_mul_b,
    uint32_t bn_mod_mul_b_len,
    const uint8_t *bn_mod_mul_modulus,
    uint32_t bn_mod_mul_modulus_len);

/**
 * Platform-provided modular inverse: out = a^-1 mod modulus (for public/blinded inputs).
 * Return NOXTLS_RETURN_NOT_SUPPORTED to use the portable C implementation.
 */
typedef noxtls_return_t (*noxtls_bn_platform_mod_inv_fn)(
    uint8_t *bn_mod_inv_out,
    const uint8_t *bn_mod_inv_a,
    uint32_t bn_mod_inv_a_len,
    const uint8_t *bn_mod_inv_modulus,
    uint32_t bn_mod_inv_modulus_len);

/**
 * Platform-provided blinded, fault-checked RSA CRT private-key operation:
 * output = input^d mod n using CRT parameters (p, q, dp, dq, qi) and public (n, e).
 * Return NOXTLS_RETURN_NOT_SUPPORTED to use the portable C implementation.
 */
typedef noxtls_return_t (*noxtls_bn_platform_rsa_crt_fn)(
    uint8_t *rsa_out,
    const uint8_t *rsa_in,
    uint32_t rsa_len,
    const uint8_t *rsa_n,
    const uint8_t *rsa_e,
    uint32_t rsa_exp_len,
    const uint8_t *rsa_p,
    const uint8_t *rsa_q,
    const uint8_t *rsa_dp,
    const uint8_t *rsa_dq,
    const uint8_t *rsa_qi,
    const uint8_t *rsa_rand_r,
    const uint8_t *rsa_rand_s,
    uint32_t *rsa_fault);

typedef struct {
    noxtls_bn_platform_mod_mul_fn  mod_mul;
    noxtls_bn_platform_mod_inv_fn  mod_inv;
    noxtls_bn_platform_rsa_crt_fn  rsa_crt_private_op;
} noxtls_bn_platform_ext_ops_t;

/**
 * @brief Register hooks (NULL clears). Only one provider at a time.
 * @param ops Ops input.
 */
void noxtls_bn_platform_register(const noxtls_bn_platform_ops_t *ops);

/**
 * @brief Register optional extended hooks (NULL clears).
 * @param ops Ops input.
 */
void noxtls_bn_platform_register_ext(const noxtls_bn_platform_ext_ops_t *ops);

/**
 * @brief Dispatch helpers used from noxtls_bignum.c, noxtls_rsa.c, noxtls_ecdsa.c
 * @param out Output buffer or value.
 * @param dividend Dividend input.
 * @param dividend_len Dividend len in bytes.
 * @param modulus Modulus input.
 * @param modulus_len Modulus len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_platform_try_mod(uint8_t *out,
                                           const uint8_t *dividend,
                                           uint32_t dividend_len,
                                           const uint8_t *modulus,
                                           uint32_t modulus_len);

/**
 * @brief Bignum platform try mod exp.
 * @param out Output buffer or value.
 * @param base Base input.
 * @param exponent Exponent input.
 * @param exponent_len Exponent len in bytes.
 * @param modulus Modulus input.
 * @param modulus_len Modulus len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_platform_try_mod_exp(uint8_t *out,
                                               const uint8_t *base,
                                               const uint8_t *exponent,
                                               uint32_t exponent_len,
                                               const uint8_t *modulus,
                                               uint32_t modulus_len);

#if NOXTLS_PORT_BN_MOD_EXP_ACCEL
/**
 * @brief Optional compile-time platform hooks for modular arithmetic.
 *
 * Implemented by the selected accelerator port when NOXTLS_PORT_BN_MOD_EXP_ACCEL is set.
 * @param out Output buffer or value.
 * @param base Base input.
 * @param exponent Exponent input.
 * @param exponent_len Exponent len in bytes.
 * @param modulus Modulus input.
 * @param modulus_len Modulus len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_mod_exp_accel_port(uint8_t *out,
                                             const uint8_t *base,
                                             const uint8_t *exponent,
                                             uint32_t exponent_len,
                                             const uint8_t *modulus,
                                             uint32_t modulus_len);

/**
 * @brief Bignum mod mul accel port.
 * @param out Output buffer or value.
 * @param a A input.
 * @param b B input.
 * @param modulus Modulus input.
 * @param modulus_len Modulus len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_mod_mul_accel_port(uint8_t *out,
                                             const uint8_t *a,
                                             const uint8_t *b,
                                             const uint8_t *modulus,
                                             uint32_t modulus_len);

/**
 * @brief Bignum mod inv accel port.
 * @param out Output buffer or value.
 * @param a A input.
 * @param modulus Modulus input.
 * @param modulus_len Modulus len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_mod_inv_accel_port(uint8_t *out,
                                             const uint8_t *a,
                                             const uint8_t *modulus,
                                             uint32_t modulus_len);
#endif

/**
 * @brief Bignum platform try mod mul.
 * @param out Output buffer or value.
 * @param a A input.
 * @param a_len A len in bytes.
 * @param b B input.
 * @param b_len B len in bytes.
 * @param modulus Modulus input.
 * @param modulus_len Modulus len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_platform_try_mod_mul(uint8_t *out,
                                               const uint8_t *a,
                                               uint32_t a_len,
                                               const uint8_t *b,
                                               uint32_t b_len,
                                               const uint8_t *modulus,
                                               uint32_t modulus_len);

/**
 * @brief Bignum platform try mod inv.
 * @param out Output buffer or value.
 * @param a A input.
 * @param a_len A len in bytes.
 * @param modulus Modulus input.
 * @param modulus_len Modulus len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_platform_try_mod_inv(uint8_t *out,
                                               const uint8_t *a,
                                               uint32_t a_len,
                                               const uint8_t *modulus,
                                               uint32_t modulus_len);

/**
 * @brief Bignum platform has RSA CRT.
 * @return Computed result or status value.
 */
int noxtls_bn_platform_has_rsa_crt(void);

/**
 * @brief Bignum platform try RSA CRT.
 * @param output Output output buffer.
 * @param input Input input.
 * @param len Length in bytes or elements.
 * @param n N input.
 * @param e E input.
 * @param e_len E len in bytes.
 * @param p P input.
 * @param q Q input.
 * @param dp Dp input.
 * @param dq Dq input.
 * @param qi Qi input.
 * @param blind_r Blind r input.
 * @param blind_s Blind s input.
 * @param fault Optional fault-detection flag output.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_platform_try_rsa_crt(uint8_t *output,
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
                                               const uint8_t *blind_r,
                                               const uint8_t *blind_s,
                                               uint32_t *fault);
#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_BN_PLATFORM_H */
