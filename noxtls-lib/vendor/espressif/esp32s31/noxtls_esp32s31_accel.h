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
* File:    noxtls_esp32s31_accel.h
* Summary: Public control and telemetry API for the ESP32-S31 hardware ports
*
*****************************************************************************/

/**
 * @file noxtls_esp32s31_accel.h
 * @brief Control and telemetry entrypoints of the ESP32-S31 accelerator ports.
 *
 * Build with NOXTLS_CFG_FEATURE_ESP32S31_HW_ACCEL=ON (CMake) or define
 * NOXTLS_FEATURE_ESP32S31_HW_ACCEL=1 and compile the files in
 * noxtls-lib/vendor/espressif/esp32s31.
 *
 * RSA/MPI modular exponentiation (up to 4096-bit) registers automatically with
 * noxtls_bn_platform via a startup constructor (when supported by the CRT) and
 * on first PKA preparation; applications may also call noxtls_esp32s31_bn_register()
 * explicitly.
 */

#ifndef NOXTLS_ESP32S31_ACCEL_H
#define NOXTLS_ESP32S31_ACCEL_H

#include <stdint.h>

#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Hardware-accelerated modular exponentiation: out = base^exponent mod modulus.
 *
 * Serves odd moduli > 1 of 4..512 bytes (multiple of 4), non-zero exponents of
 * (NOXTLS_ESP32S31_RSA_MIN_HW_EXP_BYTES + 1)..mod_len bytes (default > 4 bytes,
 * smart-dispatching small public exponents such as e = 65537 to faster RV32 SW),
 * and reduced bases (base < modulus). Other shapes and hardware contention/errors
 * return NOXTLS_RETURN_NOT_SUPPORTED so NoxTLS runs software.
 *
 * @param[out] out      Result buffer (mod_len bytes, big-endian; may alias inputs).
 * @param[in]  base     Base (mod_len bytes, big-endian).
 * @param[in]  exponent Exponent (exp_len bytes, big-endian).
 * @param[in]  exp_len  Exponent length in bytes.
 * @param[in]  modulus  Modulus (mod_len bytes, big-endian).
 * @param[in]  mod_len  Modulus length in bytes.
 *
 * @return NOXTLS_RETURN_SUCCESS on hardware completion, or NOXTLS_RETURN_NOT_SUPPORTED.
 */
noxtls_return_t noxtls_esp32s31_bn_mod_exp(uint8_t *out, const uint8_t *base,
                                           const uint8_t *exponent, uint32_t exp_len,
                                           const uint8_t *modulus, uint32_t mod_len);

/**
 * @brief Register ESP32-S31 HW RSA/MPI modular exponentiation with noxtls_bn_platform.
 */
void noxtls_esp32s31_bn_register(void);

/**
 * @brief Number of RSA/MPI modular exponentiations completed in hardware.
 */
uint32_t noxtls_esp32s31_rsa_op_count(void);

/**
 * @brief Number of RSA/MPI modular exponentiations declined to software.
 */
uint32_t noxtls_esp32s31_rsa_fallback_count(void);

/**
 * @brief Number of AES requests completed by the ESP32-S31 AES hardware engine.
 */
uint32_t noxtls_esp32s31_aes_op_count(void);

/**
 * @brief Number of SHA-2 blocks compressed by the ESP32-S31 SHA hardware engine.
 */
uint32_t noxtls_esp32s31_hash_block_count(void);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_ESP32S31_ACCEL_H */
