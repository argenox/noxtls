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
 * @brief Register platform big-integer hooks for modular reduction and modular exponentiation.
 *
 * @details Only one provider is active at a time. The big-integer code in noxtls_bignum.c tries the
 * registered hook first and falls back to the portable C implementation when the hook is absent
 * or returns NOXTLS_RETURN_NOT_SUPPORTED. Not thread safe: register once at startup before any
 * PKC call.
 * @param[in] ops Hook table, or NULL to clear the registration. Either member may be NULL. The
 *            pointer is stored, not copied: the table must stay valid until it is cleared.
 */
void noxtls_bn_platform_register(const noxtls_bn_platform_ops_t *ops);

/**
 * @brief Dispatch a modular reduction to the registered platform hook (used by noxtls_bignum.c).
 *
 * @param[out] out Receives dividend mod modulus, modulus_len bytes, big-endian.
 * @param[in] dividend Dividend, big-endian.
 * @param[in] dividend_len Length of dividend in bytes.
 * @param[in] modulus Modulus, big-endian.
 * @param[in] modulus_len Length of modulus in bytes.
 * @return The hook result, or NOXTLS_RETURN_NOT_SUPPORTED when no mod hook is registered. On
 *         NOXTLS_RETURN_NOT_SUPPORTED the caller uses the portable implementation.
 */
noxtls_return_t noxtls_bn_platform_try_mod(uint8_t *out,
                                           const uint8_t *dividend,
                                           uint32_t dividend_len,
                                           const uint8_t *modulus,
                                           uint32_t modulus_len);

/**
 * @brief Dispatch a modular exponentiation to the registered platform hook (used by noxtls_bignum.c).
 *
 * @param[out] out Receives base^exponent mod modulus, modulus_len bytes, big-endian.
 * @param[in] base Base, modulus_len bytes, big-endian.
 * @param[in] exponent Exponent, big-endian. May be secret: a hook used for private-key operations
 *            must be constant time.
 * @param[in] exponent_len Length of exponent in bytes.
 * @param[in] modulus Modulus, big-endian.
 * @param[in] modulus_len Length of modulus in bytes.
 * @return The hook result, or NOXTLS_RETURN_NOT_SUPPORTED when no mod_exp hook is registered. On
 *         NOXTLS_RETURN_NOT_SUPPORTED the caller uses the portable implementation.
 */
noxtls_return_t noxtls_bn_platform_try_mod_exp(uint8_t *out,
                                               const uint8_t *base,
                                               const uint8_t *exponent,
                                               uint32_t exponent_len,
                                               const uint8_t *modulus,
                                               uint32_t modulus_len);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_BN_PLATFORM_H */
