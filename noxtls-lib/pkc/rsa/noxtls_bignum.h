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
* File:    noxtls_bignum.h
* Summary: Big Number Arithmetic Operations
*
*
*****************************************************************************/

/** @addtogroup noxtls_pkc */
/** @{ */

#ifndef NOXTLS_BIGNUM_H_
#define NOXTLS_BIGNUM_H_

#include <stdint.h>
#include "noxtls_common.h"

/* NOXTLS_BIGNUM_ENABLED: 1 when the bignum module is compiled in (its sources are wrapped in
 * #if NOXTLS_BIGNUM_ENABLED). It is needed by RSA, DSA, DH, ECC/ECDSA/ECDH (incl. the PAKEs
 * built on ECC), X448, Ed448 and Falcon; NOXTLS_FEATURE_BIGNUM=1 (CMake
 * NOXTLS_CFG_FEATURE_BIGNUM, passed as a -D) forces it on for other users. A build without
 * CMake, where NOXTLS_FEATURE_BIGNUM is not defined, gets it whenever a consumer is enabled. */
#ifndef NOXTLS_BIGNUM_ENABLED
#if (defined(NOXTLS_FEATURE_BIGNUM) && (NOXTLS_FEATURE_BIGNUM != 0)) || \
    NOXTLS_FEATURE_RSA || NOXTLS_FEATURE_DSA || NOXTLS_FEATURE_DH || \
    NOXTLS_FEATURE_ECC || NOXTLS_FEATURE_ECDSA || NOXTLS_FEATURE_ECDH || \
    NOXTLS_FEATURE_X448 || NOXTLS_FEATURE_ED448 || NOXTLS_FEATURE_FALCON
#define NOXTLS_BIGNUM_ENABLED 1
#else
#define NOXTLS_BIGNUM_ENABLED 0
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/** @internal
 *  Big Number Operations (byte arrays, big-endian). Used internally by ECC/RSA; not part of the public API.
 */
/* Comparison and utility functions */
/**
 * @brief Bignum cmp.
 * @param a A input.
 * @param b B input.
 * @param len Length in bytes or elements.
 * @return Computed result or status value.
 */
int32_t noxtls_bn_cmp(const uint8_t *a, const uint8_t *b, uint32_t len);
/**
 * @brief Bignum is zero.
 * @param a A input.
 * @param len Length in bytes or elements.
 * @return Computed result or status value.
 */
int32_t noxtls_bn_is_zero(const uint8_t *a, uint32_t len);
/**
 * @brief Bignum is one.
 * @param a A input.
 * @param len Length in bytes or elements.
 * @return Computed result or status value.
 */
int32_t noxtls_bn_is_one(const uint8_t *a, uint32_t len);
/**
 * @brief Bignum zero.
 * @param a A parameter.
 * @param len Length in bytes or elements.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_zero(uint8_t *a, uint32_t len);
/**
 * @brief Bignum one.
 * @param a A parameter.
 * @param len Length in bytes or elements.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_one(uint8_t *a, uint32_t len);
/**
 * @brief Bignum copy.
 * @param dst Dst output buffer.
 * @param src Src input.
 * @param len Length in bytes or elements.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_copy(uint8_t *dst, const uint8_t *src, uint32_t len);

/* Basic arithmetic operations */
/**
 * @brief Bignum add.
 * @param result Output result.
 * @param a A input.
 * @param b B input.
 * @param len Length in bytes or elements.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_add(uint8_t *result, const uint8_t *a, const uint8_t *b, uint32_t len);
/**
 * @brief Bignum sub.
 * @param result Output result.
 * @param a A input.
 * @param b B input.
 * @param len Length in bytes or elements.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_sub(uint8_t *result, const uint8_t *a, const uint8_t *b, uint32_t len);
/**
 * @brief Bignum mul.
 * @param result Output result.
 * @param a A input.
 * @param a_len A len in bytes.
 * @param b B input.
 * @param b_len B len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_mul(uint8_t *result, const uint8_t *a, uint32_t a_len, const uint8_t *b, uint32_t b_len);

/* Bit operations */
/**
 * @brief Bignum rshift1.
 * @param a A parameter.
 * @param len Length in bytes or elements.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_rshift1(uint8_t *a, uint32_t len);

/* Modular arithmetic operations */
/**
 * @brief Bignum mod.
 * @param result Output result.
 * @param a A input.
 * @param a_len A len in bytes.
 * @param mod Mod input.
 * @param mod_len Mod len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_mod(uint8_t *result, const uint8_t *a, uint32_t a_len, const uint8_t *mod, uint32_t mod_len);
/* Optional per-call software service callback. Preserve all operand buffers;
 * callback lifetime ends before return. Hardware port calls are not sliced. */
typedef void (*noxtls_bn_service_fn)(void);
/**
 * @brief Bignum mod exp service.
 * @param result Output result.
 * @param base Base input.
 * @param exp Exp input.
 * @param exp_len Exp len in bytes.
 * @param mod Mod input.
 * @param mod_len Mod len in bytes.
 * @param service Service parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_mod_exp_service(uint8_t *result, const uint8_t *base,
    const uint8_t *exp, uint32_t exp_len, const uint8_t *mod, uint32_t mod_len,
    noxtls_bn_service_fn service);
/**
 * @brief Bignum mod exp.
 * @param result Output result.
 * @param base Base input.
 * @param exp Exp input.
 * @param exp_len Exp len in bytes.
 * @param mod Mod input.
 * @param mod_len Mod len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_mod_exp(uint8_t *result, const uint8_t *base, const uint8_t *exp, uint32_t exp_len, const uint8_t *mod, uint32_t mod_len);
/* result = base ^ exp mod mod for a PUBLIC exponent (RSA e, verification exponents):
 * table-free Montgomery square-and-multiply, (6n + 2) limbs of scratch for an odd modulus.
 * Variable time in the exponent bits only; never use it with a secret exponent. */
/**
 * @brief Bignum mod exp public.
 * @param result Output result.
 * @param base Base input.
 * @param exp Exp input.
 * @param exp_len Exp len in bytes.
 * @param mod Mod input.
 * @param mod_len Mod len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_mod_exp_public(uint8_t *result, const uint8_t *base, const uint8_t *exp, uint32_t exp_len, const uint8_t *mod, uint32_t mod_len);
/**
 * @brief Bignum mod inv.
 * @param result Output result.
 * @param a A input.
 * @param a_len A len in bytes.
 * @param m M input.
 * @param m_len M len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_mod_inv(uint8_t *result, const uint8_t *a, uint32_t a_len, const uint8_t *m, uint32_t m_len);

/**
 * @brief Constant-time modular reduction: result = a mod mod.
 *
 * For values derived from private keys or nonces and for a secret modulus (RSA p, q).
 * Control flow and memory access depend only on @p a_len and @p mod_len and on the parity
 * of @p mod (odd: Montgomery Horner evaluation, even: bit-serial masked subtraction); leading
 * zero bytes of @p a are not stripped and no platform accelerator hook is used.
 * noxtls_bn_mod() stays the faster variable-time reducer for public operands.
 *
 * @param[out] result  mod_len bytes, big-endian; may alias @p a (a is read completely first).
 * @param[in]  a       Dividend, a_len bytes big-endian (a_len may be 0: result is 0).
 * @param[in]  a_len   Dividend length in bytes.
 * @param[in]  mod     Modulus, mod_len bytes big-endian, non-zero.
 * @param[in]  mod_len Modulus length in bytes (> 0).
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, NOXTLS_RETURN_INVALID_PARAM (zero modulus or
 *         length), NOXTLS_RETURN_FAILED (implausible length) or NOXTLS_RETURN_NOT_ENOUGH_MEMORY.
 *         @p result is zeroed on failure.
 */
noxtls_return_t noxtls_bn_mod_ct(uint8_t *result, const uint8_t *a, uint32_t a_len, const uint8_t *mod, uint32_t mod_len);

/**
 * @brief Constant-time inverse modulo an odd prime p: result = a^(p-2) mod p (Fermat).
 *
 * a is reduced with noxtls_bn_mod_ct() and raised to p - 2 with the fixed-window Montgomery
 * exponentiation; the result is verified (a * result == 1 mod p) before it is returned, so a
 * zero a or a composite p fails rather than producing a wrong value. Use it for secret
 * values such as signature nonces; noxtls_bn_mod_inv() is variable time.
 *
 * @param[out] result p_len bytes, big-endian; may alias @p a.
 * @param[in]  a      Value to invert, a_len bytes big-endian.
 * @param[in]  a_len  Length of @p a in bytes.
 * @param[in]  p      Odd prime modulus (> 2), p_len bytes big-endian.
 * @param[in]  p_len  Modulus length in bytes.
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_FAILED when a is 0 mod p or p is not prime;
 *         NOXTLS_RETURN_INVALID_PARAM for an even or too small p; NOXTLS_RETURN_NULL or
 *         NOXTLS_RETURN_NOT_ENOUGH_MEMORY. @p result is zeroed on failure.
 */
noxtls_return_t noxtls_bn_mod_inv_prime_ct(uint8_t *result, const uint8_t *a, uint32_t a_len, const uint8_t *p, uint32_t p_len);

#if NOXTLS_FEATURE_RSA
/**
 * @brief Probabilistic primality test (small-prime trial division + Miller-Rabin).
 *
 * Tests big-endian unsigned integer @p n of length @p len bytes. Leading zero
 * bytes are ignored. Small integers (0..2000) are tested deterministically; larger
 * odd integers pass small-prime trial division followed by @p rounds randomized
 * Miller-Rabin iterations using the library CSPRNG.
 *
 * @param[in] n      Big-endian unsigned integer.
 * @param[in] len    Length of @p n in bytes (> 0).
 * @param[in] rounds Miller-Rabin iterations (<= 0 uses default 40 rounds).
 * @return 1 if @p n is (probably) prime, 0 if composite (or <= 1), -1 on error.
 */
int32_t noxtls_bn_is_prime(const uint8_t *n, uint32_t len, int32_t rounds);

/**
 * @brief Generate a random prime (or safe prime p = 2q + 1) of exact bit length @p bits.
 *
 * Uses the library CSPRNG DRBG, small-prime sieving, and Miller-Rabin primality
 * testing. The resulting big-endian integer is right-aligned in @p out (leading
 * bytes zeroed when @p out_len exceeds (@p bits + 7U) / 8U).
 *
 * @param[out] out     Output buffer of at least (@p bits + 7U) / 8U bytes.
 * @param[in]  out_len Capacity of @p out in bytes.
 * @param[in]  bits    Exact bit length of the prime (2..4096; safe primes: 3..4096).
 * @param[in]  safe    Non-zero to generate a safe prime p = 2q + 1 where q is prime.
 * @return NOXTLS_RETURN_SUCCESS on success, or a noxtls_return_t error code.
 */
noxtls_return_t noxtls_bn_generate_prime(uint8_t *out, uint32_t out_len, uint32_t bits, int32_t safe);
#endif /* NOXTLS_FEATURE_RSA */

/* Test-only functions: expose internal shift and 2n-by-n limb functions for unit testing */
#ifdef NOXTLS_BIGNUM_TEST_INTERNAL
/* Shift buf (big-endian, length len) right by k bits (0 <= k <= 8). Test wrapper for static bn_shift_r_bits. */
/**
 * @brief Bignum test shift r bits.
 * @param buf Buf parameter.
 * @param len Length in bytes or elements.
 * @param k K parameter.
 */
void noxtls_bn_test_shift_r_bits(uint8_t *buf, uint32_t len, uint32_t k);
/* Shift buf (big-endian, length *len) left by k bits (0 <= k <= 8). Test wrapper for static bn_shift_l_bits. */
/**
 * @brief Bignum test shift l bits.
 * @param buf Buf parameter.
 * @param len Length in bytes or elements.
 * @param k K parameter.
 */
void noxtls_bn_test_shift_l_bits(uint8_t *buf, uint32_t *len, uint32_t k);
/* 2n-by-n limb path Layer 0: byte/limb conversion and limb arithmetic */
/**
 * @brief Bignum test bytes to limbs little-endian.
 * @param limbs Limbs parameter.
 * @param limb_len Limb len in bytes.
 * @param bytes Bytes input.
 * @param byte_len Byte len in bytes.
 */
void noxtls_bn_test_bytes_to_limbs_le(uint32_t *limbs, uint32_t limb_len, const uint8_t *bytes, uint32_t byte_len);
/**
 * @brief Bignum test limbs to bytes big-endian.
 * @param out Output buffer or value.
 * @param out_len Output length in bytes.
 * @param limbs Limbs input.
 * @param limb_len Limb len in bytes.
 */
void noxtls_bn_test_limbs_to_bytes_be(uint8_t *out, uint32_t out_len, const uint32_t *limbs, uint32_t limb_len);
/**
 * @brief Bignum test ge limbs.
 * @param a A input.
 * @param b B input.
 * @param limb_len Limb len in bytes.
 * @return Computed result or status value.
 */
int noxtls_bn_test_ge_limbs(const uint32_t *a, const uint32_t *b, uint32_t limb_len);
/**
 * @brief Bignum test sub limbs.
 * @param a A parameter.
 * @param b B input.
 * @param limb_len Limb len in bytes.
 */
void noxtls_bn_test_sub_limbs(uint32_t *a, const uint32_t *b, uint32_t limb_len);
/**
 * @brief Bignum test sub limbs borrow.
 * @param a A parameter.
 * @param b B input.
 * @param n N parameter.
 * @return Computed result or status value.
 */
int noxtls_bn_test_sub_limbs_borrow(uint32_t *a, const uint32_t *b, uint32_t n);
/**
 * @brief Bignum test limb mul sub.
 * @param rem Rem parameter.
 * @param start Start parameter.
 * @param q Q parameter.
 * @param mod Mod input.
 * @param n N parameter.
 * @return Computed result or status value.
 */
int noxtls_bn_test_limb_mul_sub(uint32_t *rem, uint32_t start, uint32_t q, const uint32_t *mod, uint32_t n);
/**
 * @brief Bignum test limb add at.
 * @param rem Rem parameter.
 * @param start Start parameter.
 * @param mod Mod input.
 * @param n N parameter.
 * @return Computed result or status value.
 */
uint32_t noxtls_bn_test_limb_add_at(uint32_t *rem, uint32_t start, const uint32_t *mod, uint32_t n);
/* Normalization for 2n-by-n: count leading zeros in high limb; shift limbs (0<=k<=31). Match bn_mod_2n_by_n_limb. */
/**
 * @brief Bignum test clz.
 * @param x X parameter.
 * @return Computed result or status value.
 */
uint32_t noxtls_bn_test_clz(uint32_t x);
/**
 * @brief Bignum test limbs shl.
 * @param a A parameter.
 * @param len Length in bytes or elements.
 * @param k K parameter.
 */
void noxtls_bn_test_limbs_shl(uint32_t *a, uint32_t len, uint32_t k);
/**
 * @brief Bignum test limbs shr.
 * @param a A parameter.
 * @param len Length in bytes or elements.
 * @param k K parameter.
 */
void noxtls_bn_test_limbs_shr(uint32_t *a, uint32_t len, uint32_t k);
/* Layer 2: run only the quotient-digit loop (no normalize, no byte I/O). rem_limbs has 2*n or 2*n+1 limbs, mod_limbs n limbs. rem_limb_count=0 means 2*n. */
/**
 * @brief Bignum test division loop only.
 * @param rem_limbs Rem limbs.
 * @param mod_limbs Mod limbs input.
 * @param n N parameter.
 * @param rem_limb_count Rem limb count.
 */
void noxtls_bn_test_division_loop_only(uint32_t *rem_limbs, const uint32_t *mod_limbs, uint32_t n, uint32_t rem_limb_count);
/* Layer 3: run only the normalize loop (high limbs zero, low n limbs in [0, mod)). rem_limb_count = total rem limbs (2n or 2n+1); 0 means 2n. */
/**
 * @brief Bignum test normalize only.
 * @param rem_limbs Rem limbs.
 * @param mod_limbs Mod limbs input.
 * @param n N parameter.
 * @param rem_limb_count Rem limb count.
 */
void noxtls_bn_test_normalize_only(uint32_t *rem_limbs, const uint32_t *mod_limbs, uint32_t n, uint32_t rem_limb_count);
/* Direct wrappers to internal reduction paths for diagnostics. */
/**
 * @brief Bignum test mod 2n by n limb.
 * @param rem_out Rem out output buffer.
 * @param mod_len Mod len in bytes.
 * @param a A input.
 * @param a_len A len in bytes.
 * @param mod Mod input.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_test_mod_2n_by_n_limb(uint8_t *rem_out, uint32_t mod_len,
                                                const uint8_t *a, uint32_t a_len, const uint8_t *mod);
/**
 * @brief Bignum test div remainder limb.
 * @param rem_out Rem out output buffer.
 * @param mod_len Mod len in bytes.
 * @param a A input.
 * @param a_len A len in bytes.
 * @param b B input.
 * @param b_len B len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_bn_test_div_remainder_limb(uint8_t *rem_out, uint32_t mod_len,
                                                  const uint8_t *a, uint32_t a_len,
                                                  const uint8_t *b, uint32_t b_len);
#endif

#ifdef __cplusplus
}
#endif

/** @} */

#endif /* NOXTLS_BIGNUM_H_ */

