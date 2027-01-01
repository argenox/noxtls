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
* File:    noxtls_nrf54_pke.h
* Summary: CRACEN BA414EP: ECDSA P-256 verify, Ed25519 verify, P-256 point multiply
*
*****************************************************************************/

/**
 * @file noxtls_nrf54_pke.h
 * @brief Public-key operations on the CRACEN BA414EP engine.
 * @ingroup noxtls_nrf54
 *
 * - ECDSA verification on NIST P-256 (FIPS 186-5 §6.4.2; curve SP 800-186 §3.2.1.3),
 *   operands big-endian;
 * - Ed25519 verification (RFC 8032 §5.1.7), operands little-endian: the caller
 *   supplies k = SHA-512(R || A || M); the engine decodes A and R from their
 *   y-coordinates and x-parity and checks [S]B = R + [k]A;
 * - P-256 point multiplication with scalar blinding and randomised projective
 *   coordinates (key generation and ECDH).
 * The engine uses its built-in P-256 and Edwards25519 parameters. On the
 * nRF54L15 the microcode is loaded into the PKE code RAM before the first
 * command (and again if the engine reports a microcode error); the nRF54LM20
 * runs it from ROM. Operand memory is wiped after every command: by the
 * clear-memory command on CRACEN Lite, by word writes on the nRF54L15.
 */

#ifndef NOXTLS_NRF54_PKE_H
#define NOXTLS_NRF54_PKE_H

#include <stdint.h>

#include "noxtls_nrf54_cracen.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Bytes of a P-256 / Ed25519 / X25519 field element or scalar. */
#define NOXTLS_NRF54_PKE_OPERAND_BYTES   32U
/** Bytes of a P-384 field element or scalar. */
#define NOXTLS_NRF54_PKE_P384_BYTES      48U
/** Bytes of the Ed25519 verification digest k (SHA-512 output). */
#define NOXTLS_NRF54_PKE_ED25519_K_BYTES 64U

/** PKE counters (diagnostics). */
typedef struct {
    uint32_t commands;      /**< Commands completed (any status). */
    uint32_t rejects;       /**< Verifications rejected by the engine. */
    uint32_t errors;        /**< Commands that failed for another reason (fallback to software). */
    uint32_t ucode_loads;   /**< Microcode loads (nRF54L15). */
    uint32_t last_status;   /**< STATUS of the last command. */
} noxtls_nrf54_pke_stats_t;

/**
 * @brief ECDSA signature verification on a built-in prime curve (P-256 or P-384).
 *
 * @param[in] curve_sel NOXTLS_NRF54_PK_CURVE_P256 or NOXTLS_NRF54_PK_CURVE_P384.
 * @param[in] opsz      Coordinate bytes (32 for P-256, 48 for P-384).
 * @param[in] qx        Public key x (big-endian).
 * @param[in] qy        Public key y (big-endian).
 * @param[in] h         Truncated / reduced hash (big-endian).
 * @param[in] r         Signature r (big-endian).
 * @param[in] s         Signature s (big-endian).
 *
 * @return NOXTLS_RETURN_SUCCESS (valid), NOXTLS_RETURN_FAILED (rejected),
 *         NOXTLS_RETURN_NULL or NOXTLS_RETURN_NOT_SUPPORTED.
 */
noxtls_return_t noxtls_nrf54_pke_ecdsa_verify(uint32_t curve_sel, uint32_t opsz, const uint8_t *qx, const uint8_t *qy,
                                              const uint8_t *h, const uint8_t *r, const uint8_t *s);

/**
 * @brief ECDSA P-256 signature verification.
 */
noxtls_return_t noxtls_nrf54_pke_ecdsa_p256_verify(const uint8_t *qx, const uint8_t *qy, const uint8_t *h,
                                                   const uint8_t *r, const uint8_t *s);

/**
 * @brief ECDSA signature generation on a built-in prime curve (P-256 or P-384) with blinding.
 *
 * @param[in]  curve_sel NOXTLS_NRF54_PK_CURVE_P256 or NOXTLS_NRF54_PK_CURVE_P384.
 * @param[in]  opsz      Coordinate bytes (32 for P-256, 48 for P-384).
 * @param[in]  d         Private scalar (big-endian).
 * @param[in]  k         Ephemeral nonce (big-endian, 1 <= k < n).
 * @param[in]  h         Truncated / reduced hash (big-endian).
 * @param[in]  blind     8 random bytes (blinding factor).
 * @param[out] r         Signature r (big-endian).
 * @param[out] s         Signature s (big-endian).
 *
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_BAD_DATA (nonce not invertible: retry),
 *         NOXTLS_RETURN_NULL or NOXTLS_RETURN_NOT_SUPPORTED.
 */
noxtls_return_t noxtls_nrf54_pke_ecdsa_sign(uint32_t curve_sel, uint32_t opsz, const uint8_t *d, const uint8_t *k,
                                            const uint8_t *h, const uint8_t *blind, uint8_t *r, uint8_t *s);

/**
 * @brief Ed25519 signature verification from the digest k.
 */
noxtls_return_t noxtls_nrf54_pke_ed25519_verify(const uint8_t *pub, const uint8_t *sig, const uint8_t *k);

/**
 * @brief Ed25519 base-point scalar multiplication R = [r]B with RFC 8032 encoding.
 *
 * @param[in]  r_le    Little-endian scalar (32 or 64 bytes).
 * @param[in]  r_len   Bytes of @p r_le (32 or 64).
 * @param[out] out_enc 32-byte RFC 8032 encoded point.
 *
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL or NOXTLS_RETURN_NOT_SUPPORTED.
 */
noxtls_return_t noxtls_nrf54_pke_ed25519_ptmul(const uint8_t *r_le, uint32_t r_len, uint8_t *out_enc);

/**
 * @brief X25519 Montgomery ladder scalar multiplication out = k * u (RFC 7748).
 *
 * @param[in]  k   32-byte little-endian scalar (clamped locally).
 * @param[in]  u   32-byte little-endian u-coordinate (top bit cleared locally).
 * @param[out] out 32-byte little-endian result u-coordinate.
 *
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL or NOXTLS_RETURN_NOT_SUPPORTED.
 */
noxtls_return_t noxtls_nrf54_pke_x25519(const uint8_t *k, const uint8_t *u, uint8_t *out);

/**
 * @brief Built-in prime-curve point multiplication R = k * P with blinding (P-256 or P-384).
 */
noxtls_return_t noxtls_nrf54_pke_ecc_mul(uint32_t curve_sel, uint32_t opsz, const uint8_t *k, const uint8_t *px,
                                         const uint8_t *py, const uint8_t *blind, uint8_t *rx, uint8_t *ry);

/**
 * @brief P-256 point multiplication R = k * P with blinding.
 */
noxtls_return_t noxtls_nrf54_pke_p256_mul(const uint8_t *k, const uint8_t *px, const uint8_t *py,
                                          const uint8_t *blind, uint8_t *rx, uint8_t *ry);

/**
 * @brief Big-endian modular exponentiation out = base^exp mod mod on BA414EP.
 *
 * @param[out] out     Result (@p mod_len bytes, big-endian).
 * @param[in]  base    Base (@p mod_len bytes, big-endian, base < mod).
 * @param[in]  exp     Exponent (@p exp_len bytes, big-endian, 1 <= exp_len <= mod_len).
 * @param[in]  exp_len Exponent bytes.
 * @param[in]  mod     Odd modulus (@p mod_len bytes, big-endian, multiple of 4 in 16..512).
 * @param[in]  mod_len Modulus bytes.
 *
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL or NOXTLS_RETURN_NOT_SUPPORTED.
 */
noxtls_return_t noxtls_nrf54_pke_mod_exp(uint8_t *out, const uint8_t *base, const uint8_t *exp, uint32_t exp_len,
                                         const uint8_t *mod, uint32_t mod_len);

/**
 * @brief Big-endian modular multiplication out = (a * b) mod mod on BA414EP (odd modulus).
 */
noxtls_return_t noxtls_nrf54_pke_mod_mult(uint8_t *out, const uint8_t *a, const uint8_t *b,
                                          const uint8_t *mod, uint32_t mod_len);

/**
 * @brief Big-endian modular inversion out = a^-1 mod mod on BA414EP (odd modulus).
 */
noxtls_return_t noxtls_nrf54_pke_mod_inv(uint8_t *out, const uint8_t *a,
                                         const uint8_t *mod, uint32_t mod_len);

/**
 * @brief PKE counters.
 *
 * @return Counters (never NULL).
 */
const noxtls_nrf54_pke_stats_t *noxtls_nrf54_pke_stats(void);

/**
 * @brief Forget that the microcode is loaded (next command reloads it; tests and power loss).
 */
void noxtls_nrf54_pke_invalidate_ucode(void);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_NRF54_PKE_H */
