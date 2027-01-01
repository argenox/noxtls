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
* File:    noxtls_fe25519_asm.h
* Summary: Shared declaration of Cortex-M4/M7/M33 packed fe25519 mul/sqr asm
*
*****************************************************************************/

/**
 * @file noxtls_fe25519_asm.h
 * @brief Shared ARMv7E-M / ARMv8-M Mainline packed fe25519 multiply and square.
 * @ingroup noxtls_ed25519
 */

#ifndef NOXTLS_FE25519_ASM_H_
#define NOXTLS_FE25519_ASM_H_

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Multiply two packed 8xuint32 field elements mod 2^255-19 (weakly reduced < 2^256).
 *
 * Implemented in Thumb-2 UMAAL assembly for ARMv7E-M / ARMv8-M Mainline with DSP
 * (GCC, noxtls_fe25519_armv7em.c). Shared by Ed25519 and X25519.
 *
 * @param[out] out Product (8 little-endian 32-bit limbs).
 * @param[in]  a   First factor (8 little-endian 32-bit limbs).
 * @param[in]  b   Second factor (8 little-endian 32-bit limbs).
 */
void fe25519_mul_asm(uint32_t *out, const uint32_t *a, const uint32_t *b);

/**
 * @brief Square a packed 8xuint32 field element mod 2^255-19 (weakly reduced < 2^256).
 *
 * Implemented in Thumb-2 UMAAL assembly for ARMv7E-M / ARMv8-M Mainline with DSP
 * (GCC, noxtls_fe25519_armv7em.c). Shared by Ed25519 and X25519.
 *
 * @param[out] out Square (8 little-endian 32-bit limbs).
 * @param[in]  a   Input (8 little-endian 32-bit limbs).
 */
void fe25519_square_asm(uint32_t *out, const uint32_t *a);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_FE25519_ASM_H_ */
