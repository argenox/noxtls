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
* File:    noxtls_nrf54_port_x25519.c
* Summary: NoxTLS X25519 accelerator port on the nRF54L CRACEN BA414EP
*
*****************************************************************************/

/**
 * @file noxtls_nrf54_port_x25519.c
 * @brief noxtls_x25519_accel_port() served by the CRACEN BA414EP Montgomery ladder.
 * @ingroup noxtls_nrf54
 */

#include <stddef.h>

#include "noxtls_x25519.h"
#include "noxtls_nrf54_pke.h"

/**
 * @brief X25519 accel port.
 * @param scalar Parameter scalar.
 * @param u_coord Parameter u_coord.
 * @param out Parameter out.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_x25519_accel_port(const uint8_t scalar[NOXTLS_X25519_KEY_SIZE],
                                         const uint8_t u_coord[NOXTLS_X25519_KEY_SIZE],
                                         uint8_t out[NOXTLS_X25519_KEY_SIZE])
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if ((scalar != NULL) && (u_coord != NULL) && (out != NULL) && (noxtls_nrf54_cracen_is_enabled() != 0U)) {
        rc = noxtls_nrf54_pke_x25519(scalar, u_coord, out);
        if (rc != NOXTLS_RETURN_SUCCESS) {
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
        }
    }
    return rc;
}
