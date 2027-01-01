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
* File:    noxtls_bn_platform.c
* Summary: Platform bignum hook registration and dispatch.
*
*
*****************************************************************************/

#include <stddef.h>

#include "common/noxtls_accel_port.h"
#include "noxtls_bn_platform.h"
#include "noxtls_bignum.h"

#if NOXTLS_BIGNUM_ENABLED

static const noxtls_bn_platform_ops_t *s_bn_platform_ops;
static const noxtls_bn_platform_ext_ops_t *s_bn_platform_ext_ops;

/**
 * @brief Register the BN platform operations
 *
 * @param ops The BN platform operations
 */
void noxtls_bn_platform_register(const noxtls_bn_platform_ops_t *ops)
{
    s_bn_platform_ops = ops;
    if (ops == NULL) {
        s_bn_platform_ext_ops = NULL;
    }
}

/**
 * @brief Register optional extended BN platform operations
 *
 * @param ops The extended BN platform operations (NULL clears)
 */
void noxtls_bn_platform_register_ext(const noxtls_bn_platform_ext_ops_t *ops)
{
    s_bn_platform_ext_ops = ops;
}

/**
 * @brief Try the BN platform modular reduction hook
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
                                           uint32_t modulus_len)
{
    if ((s_bn_platform_ops == NULL) || (s_bn_platform_ops->mod == NULL)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    return s_bn_platform_ops->mod(out, dividend, dividend_len, modulus, modulus_len);
}

/**
 * @brief Try the BN platform modular exponentiation hook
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
                                               uint32_t modulus_len)
{
    if ((s_bn_platform_ops != NULL) && (s_bn_platform_ops->mod_exp != NULL)) {
        return s_bn_platform_ops->mod_exp(out, base, exponent, exponent_len, modulus, modulus_len);
    }
#if NOXTLS_PORT_BN_MOD_EXP_ACCEL
    return noxtls_bn_mod_exp_accel_port(out, base, exponent, exponent_len, modulus, modulus_len);
#else
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @brief Try the BN platform modular multiplication hook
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
                                               uint32_t modulus_len)
{
    if ((s_bn_platform_ext_ops != NULL) && (s_bn_platform_ext_ops->mod_mul != NULL)) {
        return s_bn_platform_ext_ops->mod_mul(out, a, a_len, b, b_len, modulus, modulus_len);
    }
#if NOXTLS_PORT_BN_MOD_EXP_ACCEL
    if ((a_len == modulus_len) && (b_len == modulus_len)) {
        return noxtls_bn_mod_mul_accel_port(out, a, b, modulus, modulus_len);
    }
#else
    (void)out;
    (void)a;
    (void)a_len;
    (void)b;
    (void)b_len;
    (void)modulus;
    (void)modulus_len;
#endif
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

/**
 * @brief Try the BN platform modular inverse hook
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
                                               uint32_t modulus_len)
{
    if ((s_bn_platform_ext_ops != NULL) && (s_bn_platform_ext_ops->mod_inv != NULL)) {
        return s_bn_platform_ext_ops->mod_inv(out, a, a_len, modulus, modulus_len);
    }
#if NOXTLS_PORT_BN_MOD_EXP_ACCEL
    if ((modulus != NULL) && (modulus_len > 0U) && (a_len == modulus_len) &&
        ((modulus[modulus_len - 1U] & 1U) != 0U) && (noxtls_bn_is_one(modulus, modulus_len) == 0)) {
        return noxtls_bn_mod_inv_accel_port(out, a, modulus, modulus_len);
    }
#else
    (void)out;
    (void)a;
    (void)a_len;
    (void)modulus;
    (void)modulus_len;
#endif
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

/**
 * @brief Return 1 when a platform RSA CRT private-key accelerator hook is registered.
 * @return Computed result or status value.
 */
int noxtls_bn_platform_has_rsa_crt(void)
{
    return ((s_bn_platform_ext_ops != NULL) && (s_bn_platform_ext_ops->rsa_crt_private_op != NULL)) ? 1 : 0;
}

/**
 * @brief Try the BN platform blinded RSA CRT private-key operation hook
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
                                               uint32_t *fault)
{
    if ((s_bn_platform_ext_ops == NULL) || (s_bn_platform_ext_ops->rsa_crt_private_op == NULL)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    return s_bn_platform_ext_ops->rsa_crt_private_op(output, input, len, n, e, e_len,
                                                     p, q, dp, dq, qi, blind_r, blind_s, fault);
}

#endif /* NOXTLS_BIGNUM_ENABLED */
