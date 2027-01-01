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
* File:    noxtls_ecc_accel_port.c
* Summary: Platform ECC acceleration hook (default software fallback)
*
*
*****************************************************************************/

#include <stdint.h>
#include <stddef.h>

#include "noxtls_ecc.h"
#include "noxtls_ecc_accel_port.h"
#include "noxtls_common.h"

#if NOXTLS_FEATURE_ECC

static uint32_t s_noxtls_ecc_accel_fallback_count;

/**
 * @brief ECC accel is ready.
 * @return Computed result or status value.
 */
int noxtls_ecc_accel_is_ready(void)
{
    return 0;
}

/**
 * @brief ECC accel operation count.
 * @return Computed result or status value.
 */
uint32_t noxtls_ecc_accel_operation_count(void)
{
    return 0u;
}

/**
 * @brief ECC accel fallback count.
 * @return Computed result or status value.
 */
uint32_t noxtls_ecc_accel_fallback_count(void)
{
    return s_noxtls_ecc_accel_fallback_count;
}

/**
 * @brief ECC accel note fallback.
 */
void noxtls_ecc_accel_note_fallback(void)
{
    ++s_noxtls_ecc_accel_fallback_count;
}

/**
 * @brief ECC accel last rc.
 * @return Computed result or status value.
 */
int32_t noxtls_ecc_accel_last_rc(void)
{
    return (int32_t)NOXTLS_RETURN_NOT_SUPPORTED;
}

/**
 * @brief ECC accel last status.
 * @return Computed result or status value.
 */
uint32_t noxtls_ecc_accel_last_status(void)
{
    return 0u;
}

/**
 * @brief ECC accel last stage.
 * @return Computed result or status value.
 */
uint32_t noxtls_ecc_accel_last_stage(void)
{
    return 0u;
}

/**
 * @brief ECC accel input echo ok.
 * @return Computed result or status value.
 */
int noxtls_ecc_accel_input_echo_ok(void)
{
    return 0;
}

/**
 * @brief Multiply the point by the scalar using the acceleration port
 *
 * @param[out] result The result of the point multiplication
 * @param[in] scalar The scalar to multiply the point by
 * @param[in] point The point to multiply
 * @param[in] curve The curve to multiply the point by
 * @return The return code
 */
noxtls_return_t noxtls_ecc_point_multiply_accel_port(ecc_point_t *result,
                                                      const uint8_t *scalar,
                                                      const ecc_point_t *point,
                                                      const ecc_curve_params_t *curve)
{
    if(result != NULL) {
        /* cppcheck-suppress selfAssignment ; MISRA 8.13: marks the non-const parameter as used */
        result->size = result->size;
    }
    (void)scalar;
    (void)point;
    (void)curve;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

#endif /* NOXTLS_FEATURE_ECC */
