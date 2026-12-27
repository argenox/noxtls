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
 * @brief Platform hook: compute result = scalar * point with a hardware accelerator.
 *
 * @details Implemented by the selected accelerator port. The portable build provides a version
 * that returns NOXTLS_RETURN_NOT_SUPPORTED. Applications call noxtls_ecc_point_multiply().
 * @param[out] result Receives the product as an affine point.
 * @param[in] scalar Scalar, big-endian, curve->size bytes. Secret.
 * @param[in] point Point to multiply.
 * @param[in] curve Curve parameters.
 * @return NOXTLS_RETURN_SUCCESS if the accelerator produced the result. Any other value, normally
 *         NOXTLS_RETURN_NOT_SUPPORTED, makes the caller use the software implementation.
 */
noxtls_return_t noxtls_ecc_point_multiply_accel_port(ecc_point_t *result,
                                                      const uint8_t *scalar,
                                                      const ecc_point_t *point,
                                                      const ecc_curve_params_t *curve);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_ECC_ACCEL_PORT_H_ */
