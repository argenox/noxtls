/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    noxtls_ecc_accel_port.h
* Summary: Platform ECC acceleration hook interface
*****************************************************************************/

#ifndef NOXTLS_ECC_ACCEL_PORT_H_
#define NOXTLS_ECC_ACCEL_PORT_H_

#include <stdint.h>
#include "noxtls_common.h"
#include "noxtls_ecc.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief ECC point multiply accel port.
 * @param result Output result.
 * @param scalar Scalar value buffer.
 * @param point Elliptic curve point.
 * @param curve Elliptic curve parameters.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecc_point_multiply_accel_port(ecc_point_t *result,
                                                      const uint8_t *scalar,
                                                      const ecc_point_t *point,
                                                      const ecc_curve_params_t *curve);

#if (defined(NOXTLS_NRF52840_CC310_ECC) && NOXTLS_NRF52840_CC310_ECC) || \
    (defined(NOXTLS_NRF53_CC312_P256_ACCEL) && NOXTLS_NRF53_CC312_P256_ACCEL)
/**
 * @brief ECC point muladd accel port.
 * @param result Output result.
 * @param scalar1 First scalar value buffer.
 * @param point1 First elliptic curve point.
 * @param scalar2 Second scalar value buffer.
 * @param point2 Second elliptic curve point.
 * @param curve Elliptic curve parameters.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecc_point_muladd_accel_port(ecc_point_t *result,
                                                   const uint8_t *scalar1,
                                                   const ecc_point_t *point1,
                                                   const uint8_t *scalar2,
                                                   const ecc_point_t *point2,
                                                   const ecc_curve_params_t *curve);
#endif

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_ECC_ACCEL_PORT_H_ */
