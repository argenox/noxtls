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
* File:    noxtls_stm32wb_port_drbg.c
* Summary: NoxTLS hardware entropy port on the STM32WB5x RNG
*
*****************************************************************************/

/**
 * @file noxtls_stm32wb_port_drbg.c
 * @brief noxtls_drbg_entropy_accel_port(): entropy input of the NoxTLS CTR-DRBG
 *        (NIST SP 800-90A 8.6.3) from the STM32WB5x RNG.
 * @ingroup noxtls_stm32wb
 */

#include "drbg/noxtls_drbg.h"
#include "noxtls_stm32wb_rng.h"

/**
 * @brief Drbg entropy accel port.
 * @param entropy_buffer Parameter entropy_buffer.
 * @param entropy_len Parameter entropy_len.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_drbg_entropy_accel_port(uint8_t *entropy_buffer, uint32_t entropy_len)
{
    return (noxtls_stm32wb_rng_fill(entropy_buffer, entropy_len) == NOXTLS_RETURN_SUCCESS) ?
           NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_NOT_SUPPORTED;
}
