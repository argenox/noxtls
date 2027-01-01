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
* File:    noxtls_nrf54_port_bn.c
* Summary: NoxTLS bignum modular exponentiation port on the nRF54L CRACEN BA414EP
*
*****************************************************************************/

/**
 * @file noxtls_nrf54_port_bn.c
 * @brief noxtls_bn_mod_exp_accel_port() served by the CRACEN BA414EP modular exponentiation.
 * @ingroup noxtls_nrf54
 */

#include <stddef.h>

#include "noxtls_bn_platform.h"
#include "noxtls_nrf54_pke.h"

/**
 * @brief Minimum modulus size (bytes) routed to CRACEN BA414EP bignum ops.
 *
 * RSA/DH moduli (and RSA-1024+ CRT primes) are >= 64 bytes; smaller 32/48-byte
 * ECC scalar inverses/products are faster in software and must not re-enter PKE
 * during ECDSA software fallback.
 */
#define NOXTLS_NRF54_PORT_BN_MIN_BYTES 64U

/**
 * @brief Bn mod exp accel port.
 * @param out Parameter out.
 * @param base Parameter base.
 * @param exponent Parameter exponent.
 * @param exponent_len Parameter exponent_len.
 * @param modulus Parameter modulus.
 * @param modulus_len Parameter modulus_len.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_bn_mod_exp_accel_port(uint8_t *out,
                                             const uint8_t *base,
                                             const uint8_t *exponent,
                                             uint32_t exponent_len,
                                             const uint8_t *modulus,
                                             uint32_t modulus_len)
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if ((out != NULL) && (base != NULL) && (exponent != NULL) && (modulus != NULL) &&
        (modulus_len >= NOXTLS_NRF54_PORT_BN_MIN_BYTES) &&
        (noxtls_nrf54_cracen_is_enabled() != 0U)) {
        rc = noxtls_nrf54_pke_mod_exp(out, base, exponent, exponent_len, modulus, modulus_len);
        if (rc != NOXTLS_RETURN_SUCCESS) {
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
        }
    }
    return rc;
}

/**
 * @brief Bn mod mul accel port.
 * @param out Parameter out.
 * @param a Parameter a.
 * @param b Parameter b.
 * @param modulus Parameter modulus.
 * @param modulus_len Parameter modulus_len.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_bn_mod_mul_accel_port(uint8_t *out,
                                             const uint8_t *a,
                                             const uint8_t *b,
                                             const uint8_t *modulus,
                                             uint32_t modulus_len)
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if ((out != NULL) && (a != NULL) && (b != NULL) && (modulus != NULL) &&
        (modulus_len >= NOXTLS_NRF54_PORT_BN_MIN_BYTES) &&
        (noxtls_nrf54_cracen_is_enabled() != 0U)) {
        rc = noxtls_nrf54_pke_mod_mult(out, a, b, modulus, modulus_len);
        if (rc != NOXTLS_RETURN_SUCCESS) {
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
        }
    }
    return rc;
}

/**
 * @brief Bn mod inv accel port.
 * @param out Parameter out.
 * @param a Parameter a.
 * @param modulus Parameter modulus.
 * @param modulus_len Parameter modulus_len.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_bn_mod_inv_accel_port(uint8_t *out,
                                             const uint8_t *a,
                                             const uint8_t *modulus,
                                             uint32_t modulus_len)
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if ((out != NULL) && (a != NULL) && (modulus != NULL) &&
        (modulus_len >= NOXTLS_NRF54_PORT_BN_MIN_BYTES) &&
        (noxtls_nrf54_cracen_is_enabled() != 0U)) {
        rc = noxtls_nrf54_pke_mod_inv(out, a, modulus, modulus_len);
        if (rc != NOXTLS_RETURN_SUCCESS) {
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
        }
    }
    return rc;
}
