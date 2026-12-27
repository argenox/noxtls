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
* File:    noxtls_ecc.h
* Summary: Elliptic Curve Cryptography (ECC) Base Implementation
*
*
*****************************************************************************/

/** @addtogroup noxtls_pkc */
/** @{ */

#ifndef NOXTLS_ECC_H_
#define NOXTLS_ECC_H_

#include <stdint.h>
/* The configuration must be seen before ECC_MAX_KEY_SIZE is derived below: every
 * translation unit (whether it includes this header as "noxtls_ecc.h" or as
 * "pkc/ecc/noxtls_ecc.h") must see the same curve set, or struct layouts differ. */
#include "noxtls_config.h"
#include "noxtls_common.h"
#ifndef NOXTLS_ECC_POINT_MUL_WINDOW_SIZE
#define NOXTLS_ECC_POINT_MUL_WINDOW_SIZE 4
#endif
#ifndef NOXTLS_ECC_FIXED_POINT_OPTIM
#define NOXTLS_ECC_FIXED_POINT_OPTIM 1
#endif
/* Defaults favour RAM: P-256 uses the read-only generator table and the low-RAM
 * verify path, and no process-global precompute tables are retained (see
 * noxtls_config.h; the cache is shared mutable state that multi-threaded users
 * must serialize externally when enabled). */
#ifndef NOXTLS_ECC_GLOBAL_PRECOMPUTE_CACHE
#define NOXTLS_ECC_GLOBAL_PRECOMPUTE_CACHE 0
#endif
#ifndef NOXTLS_ECC_P256_FLASH_PRECOMPUTE
#define NOXTLS_ECC_P256_FLASH_PRECOMPUTE 1
#endif
#ifndef NOXTLS_ECC_P256_LOW_RAM_VERIFY
#define NOXTLS_ECC_P256_LOW_RAM_VERIFY NOXTLS_ECC_P256_FLASH_PRECOMPUTE
#endif
#if NOXTLS_ECC_P256_LOW_RAM_VERIFY && !NOXTLS_ECC_P256_FLASH_PRECOMPUTE
#error "NOXTLS_ECC_P256_LOW_RAM_VERIFY requires NOXTLS_ECC_P256_FLASH_PRECOMPUTE"
#endif
/* Timing and accelerator counters are intended for targeted investigations.
 * Keep them out of normal products unless explicitly requested at build time. */
#ifndef NOXTLS_ECC_PERFORMANCE_DIAGNOSTICS
#define NOXTLS_ECC_PERFORMANCE_DIAGNOSTICS 0
#endif

/* On-target operation diagnostics (PTS status ABI: control flow only, never key
 * material). NOXTLS_ECC_STATUS_WORDS=0 drops these words (and the ECDSA signer's
 * noxtls_ecdsa_sign_last_rc/_stage), 36 bytes of RAM. */
#ifndef NOXTLS_ECC_STATUS_WORDS
#define NOXTLS_ECC_STATUS_WORDS 1
#endif
#if NOXTLS_ECC_STATUS_WORDS
extern volatile int32_t noxtls_ecc_keygen_last_rc;
extern volatile uint32_t noxtls_ecc_keygen_last_stage;
extern volatile int32_t noxtls_ecc_keygen_last_entropy_rc;
extern volatile int32_t noxtls_ecc_keygen_last_multiply_rc;
extern volatile uint32_t noxtls_ecc_keygen_last_drbg_type;
extern volatile int32_t noxtls_ecc_keyinit_last_rc;
extern volatile uint32_t noxtls_ecc_keyinit_last_stage;
#define NOXTLS_ECC_STATUS_SET(word, value) ((word) = (value))
#else
#define NOXTLS_ECC_STATUS_SET(word, value) ((void)(value))
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Per-curve enable knobs (see noxtls_config.h). A disabled curve is rejected by
 * noxtls_ecc_curve_init()/noxtls_ecc_key_init() and its constants are not linked. */
#ifndef NOXTLS_ECC_ENABLE_SECP192R1
#define NOXTLS_ECC_ENABLE_SECP192R1 1
#endif
#ifndef NOXTLS_ECC_ENABLE_SECP224R1
#define NOXTLS_ECC_ENABLE_SECP224R1 1
#endif
#ifndef NOXTLS_ECC_ENABLE_SECP256R1
#define NOXTLS_ECC_ENABLE_SECP256R1 1
#endif
#ifndef NOXTLS_ECC_ENABLE_SECP384R1
#define NOXTLS_ECC_ENABLE_SECP384R1 1
#endif
#ifndef NOXTLS_ECC_ENABLE_SECP521R1
#define NOXTLS_ECC_ENABLE_SECP521R1 1
#endif
#ifndef NOXTLS_ECC_ENABLE_BP256R1
#define NOXTLS_ECC_ENABLE_BP256R1 1
#endif
#ifndef NOXTLS_ECC_ENABLE_BP384R1
#define NOXTLS_ECC_ENABLE_BP384R1 1
#endif
#ifndef NOXTLS_ECC_ENABLE_BP512R1
#define NOXTLS_ECC_ENABLE_BP512R1 1
#endif
#ifndef NOXTLS_ECC_ENABLE_SECP192K1
#define NOXTLS_ECC_ENABLE_SECP192K1 1
#endif
#ifndef NOXTLS_ECC_ENABLE_SECP224K1
#define NOXTLS_ECC_ENABLE_SECP224K1 1
#endif
#ifndef NOXTLS_ECC_ENABLE_SECP256K1
#define NOXTLS_ECC_ENABLE_SECP256K1 1
#endif

/* Largest coordinate / order length (bytes) over the enabled curves. secp224k1
 * needs 29: its 225-bit group order is one byte longer than its field. */
#if NOXTLS_ECC_ENABLE_SECP521R1
#define NOXTLS_ECC_MAX_CURVE_BYTES 66U
#elif NOXTLS_ECC_ENABLE_BP512R1
#define NOXTLS_ECC_MAX_CURVE_BYTES 64U
#elif NOXTLS_ECC_ENABLE_SECP384R1 || NOXTLS_ECC_ENABLE_BP384R1
#define NOXTLS_ECC_MAX_CURVE_BYTES 48U
#elif NOXTLS_ECC_ENABLE_SECP256R1 || NOXTLS_ECC_ENABLE_BP256R1 || NOXTLS_ECC_ENABLE_SECP256K1
#define NOXTLS_ECC_MAX_CURVE_BYTES 32U
#elif NOXTLS_ECC_ENABLE_SECP224K1
#define NOXTLS_ECC_MAX_CURVE_BYTES 29U
#elif NOXTLS_ECC_ENABLE_SECP224R1
#define NOXTLS_ECC_MAX_CURVE_BYTES 28U
#elif NOXTLS_ECC_ENABLE_SECP192R1 || NOXTLS_ECC_ENABLE_SECP192K1
#define NOXTLS_ECC_MAX_CURVE_BYTES 24U
#else
/* No curve enabled: keep the types usable (every curve init fails). */
#define NOXTLS_ECC_MAX_CURVE_BYTES 32U
#endif

/* Size of the coordinate arrays in ecc_point_t / ecc_jpoint_t / ecdsa_signature_t.
 * Derived from the enabled curves (66 with every curve, 32 for a P-256-only build).
 * It may be overridden only with a value that is at least the derived size. */
#ifndef ECC_MAX_KEY_SIZE
#define ECC_MAX_KEY_SIZE NOXTLS_ECC_MAX_CURVE_BYTES
#endif
#if ECC_MAX_KEY_SIZE < NOXTLS_ECC_MAX_CURVE_BYTES
#error "ECC_MAX_KEY_SIZE is smaller than the largest enabled ECC curve"
#endif

/* Unsigned curve ids (MISRA C:2025 Rule 10.3); values match historical enum order. */
typedef uint32_t ecc_curve_t;
#define NOXTLS_ECC_SECP192R1 ((ecc_curve_t)0U)  /* NIST P-192 */
#define NOXTLS_ECC_SECP224R1 ((ecc_curve_t)1U)  /* NIST P-224 */
#define NOXTLS_ECC_SECP256R1 ((ecc_curve_t)2U)  /* NIST P-256 */
#define NOXTLS_ECC_SECP384R1 ((ecc_curve_t)3U)  /* NIST P-384 */
#define NOXTLS_ECC_SECP521R1 ((ecc_curve_t)4U)  /* NIST P-521 */
#define NOXTLS_ECC_BP256R1   ((ecc_curve_t)5U)  /* Brainpool P-256r1 */
#define NOXTLS_ECC_BP384R1   ((ecc_curve_t)6U)  /* Brainpool P-384r1 */
#define NOXTLS_ECC_BP512R1   ((ecc_curve_t)7U)  /* Brainpool P-512r1 */
#define NOXTLS_ECC_SECP192K1 ((ecc_curve_t)8U)  /* secp192k1 */
#define NOXTLS_ECC_SECP224K1 ((ecc_curve_t)9U)  /* secp224k1 */
#define NOXTLS_ECC_SECP256K1 ((ecc_curve_t)10U) /* secp256k1 */
/** ecc_curve_params_t.curve_tag value of library-initialized parameters (0 = caller-built). */
#define NOXTLS_ECC_CURVE_TAG(curve_type) ((uint32_t)(curve_type) + 1U)

NOXTLS_MSVC_WARNING_PUSH
NOXTLS_MSVC_DISABLE_PADDING
typedef struct
{
    uint8_t x[ECC_MAX_KEY_SIZE];
    uint8_t y[ECC_MAX_KEY_SIZE];
    uint32_t size;  /* Size in bytes */
} ecc_point_t;

/* Curve parameters. Library-initialized parameters point at shared read-only
 * constants (no allocation): never write through p, a, b or n. A caller that
 * builds parameters itself owns the buffers it points at. */
typedef struct
{
    const uint8_t *p;     /* Prime modulus */
    const uint8_t *a;     /* Curve parameter a */
    const uint8_t *b;     /* Curve parameter b */
    ecc_point_t G;        /* Generator point */
    const uint8_t *n;     /* Order of generator (n_size bytes, big-endian) */
    uint32_t size;        /* Coordinate (field element) size in bytes */
    /** Length of n in bytes. Equals size for every curve except secp224k1, whose
     *  225-bit order is one byte longer than its 224-bit field. 0 is treated as size
     *  (structures not created by noxtls_ecc_curve_init). */
    uint32_t n_size;
    /** Internal: curve id + 1 for parameters created by the library, 0 for
     *  caller-built parameters (used to key precompute caches by curve, not by pointer). */
    uint32_t curve_tag;
} ecc_curve_params_t;

typedef struct
{
    uint8_t *d;              /* Private key (scalar) */
    ecc_point_t Q;           /* Public key (point) */
    /** Curve parameters: the library's shared read-only descriptor for the curve
     *  (set by noxtls_ecc_key_init; not owned by the key, nothing to free). */
    const ecc_curve_params_t *curve;
    /** Populated by ECC key initialization, generation, or private-scalar import; used for TLS 1.3 signature scheme selection. */
    ecc_curve_t curve_kind;
    /** Allocated length of @c d in bytes (set by noxtls_ecc_key_init). noxtls_ecc_key_free
     *  wipes exactly this many bytes, independent of @c curve; 0 means unknown (no wipe). */
    uint32_t d_size;
} ecc_key_t;

/* Jacobian point (X, Y, Z) with x = X/Z^2, y = Y/Z^3. Identity is Z=0. */
typedef struct {
    uint32_t size;  /* placed first to avoid padding before aligned member (C4820) */
    uint8_t X[ECC_MAX_KEY_SIZE];
    uint8_t Y[ECC_MAX_KEY_SIZE];
    uint8_t Z[ECC_MAX_KEY_SIZE];
    uint16_t padding; /* explicit padding to avoid C4820 after Z */
} ecc_jpoint_t;
NOXTLS_MSVC_WARNING_POP


/* Curve Operations */
/**
 * @brief Return the shared read-only parameters of a built-in curve.
 *
 * @param[in] curve_type Curve id (NOXTLS_ECC_SECP256R1, NOXTLS_ECC_SECP384R1 and so on).
 * @return Pointer to library-owned constant parameters, or NULL when the curve is unknown or
 *         disabled at build time (its NOXTLS_ECC_ENABLE_ macro is 0). Never free or modify the
 *         result. Valid for the lifetime of the program.
 */
const ecc_curve_params_t *noxtls_ecc_curve_get(ecc_curve_t curve_type);
/**
 * @brief Fill a caller-owned parameter structure with the parameters of a built-in curve.
 *
 * @details p, a, b and n in the result point at shared read-only constants. Nothing is allocated.
 * Most code can use noxtls_ecc_curve_get() instead and avoid the copy.
 * @param[out] curve Structure to fill. Caller-allocated.
 * @param[in] curve_type Curve id (NOXTLS_ECC_SECP256R1 and so on).
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if curve is NULL.
 *         NOXTLS_RETURN_FAILED for an unknown or disabled curve.
 */
noxtls_return_t noxtls_ecc_curve_init(ecc_curve_params_t *curve, ecc_curve_t curve_type);
/**
 * @brief Clear a curve parameter structure.
 *
 * @details Parameter buffers are not freed: library parameters are read-only constants and
 * caller-built buffers stay owned by the caller.
 * @param[in,out] curve Structure to clear.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if curve is NULL.
 */
noxtls_return_t noxtls_ecc_curve_free(ecc_curve_params_t *curve);
/**
 * @brief Return the length in bytes of the group order n of a curve.
 *
 * @param[in] curve Curve parameters. May be NULL.
 * @return curve->n_size when set, otherwise curve->size. Equal to the coordinate size for every
 *         curve except secp224k1 (29 instead of 28). 0 if curve is NULL.
 */
uint32_t noxtls_ecc_curve_order_size(const ecc_curve_params_t *curve);
/**
 * @brief Draw a uniformly random scalar in [1, n-1] by rejection sampling.
 *
 * FIPS 186-5 A.2.2 / A.3.2: draws bitlen(n) bits from the PKC DRBG and accepts
 * the draw when 0 < k < n (decided in constant time), so the result carries no
 * modulo bias on any order (brainpool orders are about 0.66 * 2^bitlen(n)). For
 * secp224k1, whose 225-bit order exceeds the 28-octet coordinate, the scalar is
 * drawn from [1, 2^224 - 1]. Used for EC private keys and ECDSA nonces.
 *
 * @param[out] out Scalar, noxtls_ecc_curve_order_size(curve) octets big-endian
 *                 (wiped on failure)
 * @param[in] curve Curve parameters (n required)
 * @param[in] rng_slot PKC DRBG slot (NOXTLS_PKC_RNG_SLOT_*, see noxtls_pkc_rng.h)
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_NULL; NOXTLS_RETURN_INVALID_PARAM;
 *         the DRBG error; or NOXTLS_RETURN_FAILED after
 *         NOXTLS_ECC_KEYGEN_MAX_ATTEMPTS rejected draws
 */
noxtls_return_t noxtls_ecc_random_scalar(uint8_t *out, const ecc_curve_params_t *curve, uint32_t rng_slot);

/* Point Operations */
/**
 * @brief Zero a point and set its coordinate size.
 *
 * @details An all-zero point represents the point at infinity.
 * @param[out] point Point to initialize. Caller-allocated. Holds no heap memory.
 * @param[in] size Coordinate size in bytes (curve->size, at most ECC_MAX_KEY_SIZE). Stored without
 *            a range check.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if point is NULL.
 */
noxtls_return_t noxtls_ecc_point_init(ecc_point_t *point, uint32_t size);
/**
 * @brief Add two affine points: result = p1 + p2.
 *
 * @details Handles the point at infinity, doubling (p1 equal to p2) and inverse points. Inputs are
 * not checked to be on the curve. Not constant time with respect to the points: use it for public
 * data.
 * @param[out] result Receives the sum. May alias p1 or p2.
 * @param[in] p1 First point, coordinates big-endian, curve->size bytes each.
 * @param[in] p2 Second point.
 * @param[in] curve Curve parameters.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers.
 *         NOXTLS_RETURN_FAILED for an invalid curve size or an arithmetic failure.
 */
noxtls_return_t noxtls_ecc_point_add(ecc_point_t *result, const ecc_point_t *p1, const ecc_point_t *p2, const ecc_curve_params_t *curve);
/**
 * @brief Double an affine point: result = 2 * p.
 *
 * @param[out] result Receives the doubled point. May alias p.
 * @param[in] p Point to double.
 * @param[in] curve Curve parameters.
 * @return Same as noxtls_ecc_point_add(result, p, p, curve).
 */
noxtls_return_t noxtls_ecc_point_double(ecc_point_t *result, const ecc_point_t *p, const ecc_curve_params_t *curve);
/** Optional cooperative service hook; the portable implementation is a no-op.
 * Called at software arithmetic boundaries, never with scalar bits as arguments.
 * Overrides must preserve inputs, run in task context, and either serialize
 * other ECC callers or disable global precompute caches and shared scratch.
 * Hardware accelerator calls and individual field multiplies are not sliced.
 */
#define NOXTLS_ECC_COOPERATIVE_SERVICE_VERSION 3
/**
 * @brief Cooperative service hook called at software ECC arithmetic boundaries.
 *
 * @details The portable implementation is a weak no-op. An integrator may override it, for example
 * to feed a watchdog or yield to a scheduler during long operations. It is never called with
 * scalar bits as arguments. An override must preserve all inputs, run in task context, and either
 * serialize other ECC callers or disable global precompute caches and shared scratch. Hardware
 * accelerator calls and individual field multiplications are not sliced.
 * NOXTLS_ECC_COOPERATIVE_SERVICE_VERSION identifies the hook contract.
 */
void noxtls_ecc_yield(void);

/**
 * @brief Scalar multiplication: result = scalar * point.
 *
 * @details This is the secret-scalar primitive behind key generation, ECDH and ECDSA signing. A
 * registered accelerator port is tried first. On any failure the result is wiped, so a caller
 * never sees a partially computed point together with an error. The point is not validated here:
 * validate untrusted points with noxtls_ecc_point_validate_public() first.
 * @param[out] result Receives the product as an affine point.
 * @param[in] scalar Scalar, big-endian, curve->size bytes. Treated as secret.
 * @param[in] point Point to multiply (for example &curve->G).
 * @param[in] curve Curve parameters.
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL for NULL pointers, or another error
 *         code if the inputs are rejected or the arithmetic fails.
 */
noxtls_return_t noxtls_ecc_point_multiply(ecc_point_t *result, const uint8_t *scalar, const ecc_point_t *point, const ecc_curve_params_t *curve);
/**
 * @brief Joint scalar multiplication: result = scalar1 * point1 + scalar2 * point2.
 *
 * @details Used by ECDSA verification (u1 * G + u2 * Q). Intended for public scalars: do not pass
 * secret scalars. On any failure the result is wiped.
 * @param[out] result Receives the sum as an affine point.
 * @param[in] scalar1 First scalar, big-endian, curve->size bytes.
 * @param[in] point1 First point.
 * @param[in] scalar2 Second scalar, big-endian, curve->size bytes.
 * @param[in] point2 Second point.
 * @param[in] curve Curve parameters.
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL for NULL pointers, or another error
 *         code if the inputs are rejected or the arithmetic fails.
 */
noxtls_return_t noxtls_ecc_point_muladd(ecc_point_t *result,
                                        const uint8_t *scalar1, const ecc_point_t *point1,
                                        const uint8_t *scalar2, const ecc_point_t *point2,
                                        const ecc_curve_params_t *curve);
/**
 * @brief Report whether point multiplication was built to use the reference implementation.
 *
 * @return 1 if the library was built with NOXTLS_ECC_USE_REF_POINT_MUL, otherwise 0 (the default
 *         in-house implementation).
 */
int noxtls_ecc_point_multiply_uses_ref(void);
/**
 * @brief Return the configured window size for point multiplication.
 *
 * @return NOXTLS_ECC_POINT_MUL_WINDOW_SIZE when it is 2 or more (windowed), otherwise 0 (ladder
 *         only).
 */
int noxtls_ecc_point_mul_window_size(void);
/**
 * @brief Check that a point satisfies the curve equation y^2 = x^3 + a*x + b (mod p).
 *
 * @details The point at infinity (all zero) is accepted. For untrusted peer keys use
 * noxtls_ecc_point_validate_public(), which also rejects infinity and out-of-range coordinates.
 * @param[in] point Point to check.
 * @param[in] curve Curve parameters.
 * @return NOXTLS_RETURN_SUCCESS if the point is on the curve or is the point at infinity.
 *         NOXTLS_RETURN_NULL for NULL pointers. NOXTLS_RETURN_FAILED if it is not on the curve or
 *         the curve parameters are incomplete.
 */
noxtls_return_t noxtls_ecc_point_is_on_curve(const ecc_point_t *point, const ecc_curve_params_t *curve);
/**
 * @brief Full public-key validation of a point before it is used with a secret scalar.
 *
 * @details Checks that point->size matches the curve, that the point is not the point at
 * infinity, that both coordinates are below p, and that the point is on the curve. All built-in
 * curves have cofactor 1, so no further subgroup check is needed.
 * @param[in] point Point to validate.
 * @param[in] curve Curve parameters.
 * @return NOXTLS_RETURN_SUCCESS if the point is a valid public key. NOXTLS_RETURN_NULL for NULL
 *         pointers. NOXTLS_RETURN_INVALID_PARAM for a size mismatch. NOXTLS_RETURN_FAILED for
 *         infinity, out-of-range coordinates or a point off the curve.
 *         NOXTLS_RETURN_NOT_ENOUGH_MEMORY if working memory cannot be allocated.
 */
noxtls_return_t noxtls_ecc_point_validate_public(const ecc_point_t *point, const ecc_curve_params_t *curve);

/* Optional platform point-multiplication accelerator telemetry.  These
 * values expose control flow only: no key, scalar, or point material is
 * retained or reported.  A successful operation count is the authoritative
 * indication that the selected accelerator completed a request. */
/**
 * @brief Report whether a point-multiplication accelerator is present and initialized.
 *
 * @details This and the other noxtls_ecc_accel_ functions are telemetry for the optional platform
 * accelerator. They expose control flow only: no key, scalar or point material is retained or
 * reported. The portable port reports no accelerator.
 * @return Non-zero when the accelerator is ready, 0 otherwise.
 */
int noxtls_ecc_accel_is_ready(void);
/**
 * @brief Return the number of point multiplications completed by the accelerator.
 *
 * @return Operation count since start. A growing count is the authoritative indication that the
 *         accelerator is being used. 0 with the portable port.
 */
uint32_t noxtls_ecc_accel_operation_count(void);
/**
 * @brief Return the number of operations that fell back from the accelerator to software.
 *
 * @return Fallback count since start.
 */
uint32_t noxtls_ecc_accel_fallback_count(void);
/**
 * @brief Record one accelerator fallback (called by the library when it uses the software path).
 */
void noxtls_ecc_accel_note_fallback(void);
/**
 * @brief Return the result code of the most recent accelerator request.
 *
 * @return A noxtls_return_t value as int32_t. NOXTLS_RETURN_NOT_SUPPORTED with the portable port.
 */
int32_t noxtls_ecc_accel_last_rc(void);
/**
 * @brief Return the raw status word of the most recent accelerator request.
 *
 * @return Port-specific status. 0 with the portable port.
 */
uint32_t noxtls_ecc_accel_last_status(void);
/**
 * @brief Return the stage reached by the most recent accelerator request.
 *
 * @return Port-specific stage number. 0 with the portable port.
 */
uint32_t noxtls_ecc_accel_last_stage(void);
/**
 * @brief Report whether the accelerator input read-back self check passed.
 *
 * @return Non-zero when the check passed, 0 otherwise or with the portable port.
 */
int noxtls_ecc_accel_input_echo_ok(void);

/* Key Management */
/**
 * @brief Initialize an ECC key for a curve: zero the structure and allocate the private scalar.
 *
 * @details Sets key->curve to the library's shared descriptor for the curve and allocates key->d
 * (curve->size bytes, zeroed). The public point Q is set to the point at infinity. To load a
 * public key, copy the coordinates into key->Q.x and key->Q.y (big-endian, curve->size bytes).
 * Any previous content of key is overwritten without being freed.
 * @param[out] key Key structure. Caller-allocated. Release with noxtls_ecc_key_free(). The key must
 *            stay at the same address while it is bound with noxtls_ecc_opaque_bind().
 * @param[in] curve_type Curve id (NOXTLS_ECC_SECP256R1 and so on).
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key is NULL.
 *         NOXTLS_RETURN_FAILED for an unknown or disabled curve. NOXTLS_RETURN_NOT_ENOUGH_MEMORY
 *         if the scalar cannot be allocated.
 */
noxtls_return_t noxtls_ecc_key_init(ecc_key_t *key, ecc_curve_t curve_type);
/**
 * @brief Generate an ECC key pair on a curve.
 *
 * @details Calls noxtls_ecc_key_init() itself, so key must be uninitialized. The private scalar is
 * drawn uniformly from [1, n-1] by rejection sampling from the PKC DRBG, so an entropy source
 * must be available, and Q = d * G. On failure the scalar is wiped: call noxtls_ecc_key_free().
 * @param[out] key Key structure. Caller-allocated. Release with noxtls_ecc_key_free().
 * @param[in] curve_type Curve id (NOXTLS_ECC_SECP256R1 and so on).
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key is NULL. Otherwise the
 *         noxtls_ecc_key_init() error, or NOXTLS_RETURN_FAILED or another error code for a DRBG or
 *         arithmetic failure.
 */
noxtls_return_t noxtls_ecc_key_generate(ecc_key_t *key, ecc_curve_t curve_type);
/**
 * @brief Import a big-endian private scalar and derive its public point.
 *
 * @details Like noxtls_ecc_key_generate(), this initializes key, which must be uninitialized. The
 * scalar must be in [1, n-1]. Shorter values are left-padded with zeros. If the import fails after
 * initialization, the key material is wiped: call noxtls_ecc_key_free().
 * @param[out] key Key structure. Caller-allocated. Release with noxtls_ecc_key_free().
 * @param[in] curve_type Curve id (NOXTLS_ECC_SECP256R1 and so on).
 * @param[in] private_scalar Private scalar, big-endian. Copied.
 * @param[in] private_scalar_len Length in bytes, 1 to the curve coordinate size.
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL for NULL pointers.
 *         NOXTLS_RETURN_INVALID_KEY_SIZE for a zero or oversized length.
 *         NOXTLS_RETURN_INVALID_PARAM for a scalar of zero or not below n. Otherwise the
 *         noxtls_ecc_key_init() or point multiplication error.
 */
noxtls_return_t noxtls_ecc_key_import_private(ecc_key_t *key, ecc_curve_t curve_type,
                                               const uint8_t *private_scalar, uint32_t private_scalar_len);
/**
 * @brief Wipe and free the private scalar of an ECC key and remove any opaque binding.
 *
 * @details Wipes key->d_size bytes of the scalar before freeing it. The curve descriptor is shared
 * library data and is not freed. The structure itself is not freed or fully zeroed.
 * @param[in,out] key Key initialized by noxtls_ecc_key_init(), noxtls_ecc_key_generate() or
 *            noxtls_ecc_key_import_private().
 * @return NOXTLS_RETURN_SUCCESS on success. NOXTLS_RETURN_NULL if key is NULL.
 */
noxtls_return_t noxtls_ecc_key_free(ecc_key_t *key);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_ECC_H_ */

