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
/* secp384r1 on dedicated limb arithmetic, with a read-only generator table. */
#ifndef NOXTLS_ECC_P384_FAST
#define NOXTLS_ECC_P384_FAST 1
#endif
#ifndef NOXTLS_ECC_P384_FLASH_PRECOMPUTE
#define NOXTLS_ECC_P384_FLASH_PRECOMPUTE 1
#endif
#ifndef NOXTLS_ECC_P384_COMB_WIDTH
#define NOXTLS_ECC_P384_COMB_WIDTH 6
#endif
#ifndef NOXTLS_ECC_P384_ASM
#define NOXTLS_ECC_P384_ASM 1
#endif
#if (NOXTLS_ECC_P384_COMB_WIDTH != 4) && (NOXTLS_ECC_P384_COMB_WIDTH != 6)
#error "NOXTLS_ECC_P384_COMB_WIDTH must be 4 or 6"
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
/**
 * @brief ECC curve get.
 * @param curve_type Elliptic curve identifier.
 * @return Pointer to the resulting object, or NULL on failure.
 */
NOXTLS_MSVC_WARNING_POP


/* Curve Operations */
/** Shared read-only parameters of @p curve_type, or NULL when the curve is unknown
 *  or disabled at build time (NOXTLS_ECC_ENABLE_<curve>=0). Never freed. */
const ecc_curve_params_t *noxtls_ecc_curve_get(ecc_curve_t curve_type);
/**
 * @brief Fill @p curve with the parameters of @p curve_type. p, a, b and n point at
 *  shared read-only constants (no allocation); NOXTLS_RETURN_FAILED for an
 * unknown or disabled curve.
 * @param curve Elliptic curve parameters.
 * @param curve_type Elliptic curve identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecc_curve_init(ecc_curve_params_t *curve, ecc_curve_t curve_type);
/**
 * @brief Clear @p curve. Parameter buffers are not freed (library parameters are
 * read-only constants; caller-built buffers stay owned by the caller).
 * @param curve Elliptic curve parameters.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecc_curve_free(ecc_curve_params_t *curve);
/**
 * @brief Length in bytes of the group order n (curve->n_size, or curve->size when unset).
 * @param curve Elliptic curve parameters.
 * @return Computed result or status value.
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
 * @brief ECC point init.
 * @param point Elliptic curve point.
 * @param size Size in bytes or limbs.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecc_point_init(ecc_point_t *point, uint32_t size);
/**
 * @brief ECC point add.
 * @param result Output result.
 * @param p1 P1 input.
 * @param p2 P2 input.
 * @param curve Elliptic curve parameters.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecc_point_add(ecc_point_t *result, const ecc_point_t *p1, const ecc_point_t *p2, const ecc_curve_params_t *curve);
/**
 * @brief ECC point double.
 * @param result Output result.
 * @param p P input.
 * @param curve Elliptic curve parameters.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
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
 * @brief ECC yield.
 */
void noxtls_ecc_yield(void);

/**
 * @brief k * P for a secret @p scalar (constant sequence; randomized coordinates with
 * NOXTLS_ECC_RANDOMIZE_COORDINATES, which needs a working DRBG).
 * @param result Output result.
 * @param scalar Scalar value buffer.
 * @param point Elliptic curve point.
 * @param curve Elliptic curve parameters.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecc_point_multiply(ecc_point_t *result, const uint8_t *scalar, const ecc_point_t *point, const ecc_curve_params_t *curve);
/**
 * @brief k * P for a public @p scalar (signature verification): no randomization, no DRBG use.
 * @param result Output result.
 * @param scalar Scalar value buffer.
 * @param point Elliptic curve point.
 * @param curve Elliptic curve parameters.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecc_point_multiply_public(ecc_point_t *result, const uint8_t *scalar, const ecc_point_t *point, const ecc_curve_params_t *curve);
/* Joint scalar multiplication: result = scalar1*point1 + scalar2*point2. */
/**
 * @brief ECC point muladd.
 * @param result Output result.
 * @param scalar1 First scalar value buffer.
 * @param point1 First elliptic curve point.
 * @param scalar2 Second scalar value buffer.
 * @param point2 Second elliptic curve point.
 * @param curve Elliptic curve parameters.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecc_point_muladd(ecc_point_t *result,
                                        const uint8_t *scalar1, const ecc_point_t *point1,
                                        const uint8_t *scalar2, const ecc_point_t *point2,
                                        const ecc_curve_params_t *curve);
/* Point multiply uses in-house implementation. */
/**
 * @brief ECC point multiply uses ref.
 * @return Computed result or status value.
 */
int noxtls_ecc_point_multiply_uses_ref(void);
/**
 * @brief Return configured window size for point mul (0 = ladder only, 2+ = windowed).
 * @return Computed result or status value.
 */
int noxtls_ecc_point_mul_window_size(void);
/**
 * @brief ECC point is on curve.
 * @param point Elliptic curve point.
 * @param curve Elliptic curve parameters.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecc_point_is_on_curve(const ecc_point_t *point, const ecc_curve_params_t *curve);
/**
 * @brief ECC point validate public.
 * @param point Elliptic curve point.
 * @param curve Elliptic curve parameters.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecc_point_validate_public(const ecc_point_t *point, const ecc_curve_params_t *curve);

/* Optional platform point-multiplication accelerator telemetry.  These
 * values expose control flow only: no key, scalar, or point material is
 * retained or reported.  A successful operation count is the authoritative
 * indication that the selected accelerator completed a request. */
/**
 * @brief ECC accel is ready.
 * @return Computed result or status value.
 */
int noxtls_ecc_accel_is_ready(void);
/**
 * @brief ECC accel operation count.
 * @return Computed result or status value.
 */
uint32_t noxtls_ecc_accel_operation_count(void);
/**
 * @brief ECC accel fallback count.
 * @return Computed result or status value.
 */
uint32_t noxtls_ecc_accel_fallback_count(void);
/**
 * @brief ECC accel note fallback.
 */
void noxtls_ecc_accel_note_fallback(void);
/**
 * @brief ECC accel last rc.
 * @return Computed result or status value.
 */
int32_t noxtls_ecc_accel_last_rc(void);
/**
 * @brief ECC accel last status.
 * @return Computed result or status value.
 */
uint32_t noxtls_ecc_accel_last_status(void);
/**
 * @brief ECC accel last stage.
 * @return Computed result or status value.
 */
uint32_t noxtls_ecc_accel_last_stage(void);
/**
 * @brief ECC accel input echo ok.
 * @return Computed result or status value.
 */
int noxtls_ecc_accel_input_echo_ok(void);

/* Key Management */
/**
 * @brief ECC key init.
 * @param key Cryptographic key structure.
 * @param curve_type Elliptic curve identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecc_key_init(ecc_key_t *key, ecc_curve_t curve_type);
/**
 * @brief ECC key generate.
 * @param key Cryptographic key structure.
 * @param curve_type Elliptic curve identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecc_key_generate(ecc_key_t *key, ecc_curve_t curve_type);
/**
 * @brief Import a big-endian private scalar and derive its public point. The scalar
 *  must be 1..n-1 and at most the coordinate size in bytes; shorter values are
 *  left-padded with zeroes. Like key_generate, this initializes @p key, which
 * must be uninitialized. If import fails after initialization, free @p key.
 * @param key Cryptographic key structure.
 * @param curve_type Elliptic curve identifier.
 * @param private_scalar Private scalar input.
 * @param private_scalar_len Private scalar len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecc_key_import_private(ecc_key_t *key, ecc_curve_t curve_type,
                                               const uint8_t *private_scalar, uint32_t private_scalar_len);
/**
 * @brief ECC key free.
 * @param key Cryptographic key structure.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecc_key_free(ecc_key_t *key);

#if NOXTLS_FEATURE_ECC_RESTARTABLE
/*
 * Restartable ECC. A *_restartable() function performs at most max_ops units of work and
 * returns NOXTLS_RETURN_IN_PROGRESS until the result is ready; call it again with the same
 * arguments and context. One unit is one Montgomery ladder step (a point addition and a
 * doubling) or the final conversion to affine coordinates; a scalar multiplication is
 * bitlen(n) + 1 units (257 for P-256). Argument checks, nonce derivation and modular
 * arithmetic run inside the first or last call on top of the budget. Always software
 * (no accelerator, no secure element).
 */

/** State of one resumable scalar multiplication. Treat the members as private. */
typedef struct
{
    ecc_jpoint_t R0;
    ecc_jpoint_t R1;
    uint8_t ks[ECC_MAX_KEY_SIZE + 2U];
    const ecc_curve_params_t *curve;
    uint32_t bits_left;
    uint32_t active;
} noxtls_ecc_restart_mul_t;

/** Context of one restartable operation. Holds secrets while an operation is pending. */
typedef struct
{
    noxtls_ecc_restart_mul_t mul;
    ecc_point_t point;                 /* intermediate result */
    uint8_t k[ECC_MAX_KEY_SIZE];       /* nonce, or u2 during verification */
    uint32_t max_ops;                  /* units per call, 0 = no limit */
    uint32_t op;                       /* operation in progress, 0 = none */
    uint32_t stage;
} noxtls_ecc_restart_t;

/** Operation ids kept in noxtls_ecc_restart_t.op. */
#define NOXTLS_ECC_RESTART_IDLE    0U
#define NOXTLS_ECC_RESTART_ECDH    1U
#define NOXTLS_ECC_RESTART_SIGN    2U
#define NOXTLS_ECC_RESTART_VERIFY  3U

/**
 * @brief Prepare @p ctx with a budget of @p max_ops units per call (0 = no limit).
 * @param ctx Operation context.
 * @param max_ops Max ops parameter.
 */
void noxtls_ecc_restart_init(noxtls_ecc_restart_t *ctx, uint32_t max_ops);
/**
 * @brief Abort any pending operation and wipe the context. The budget is kept.
 * @param ctx Operation context.
 */
void noxtls_ecc_restart_free(noxtls_ecc_restart_t *ctx);
/**
 * @brief Internal building block: start k * P (@p secret selects coordinate randomization).
 * @param mul Mul parameter.
 * @param scalar Scalar value buffer.
 * @param point Elliptic curve point.
 * @param curve Elliptic curve parameters.
 * @param secret Secret parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecc_restart_mul_start(noxtls_ecc_restart_mul_t *mul, const uint8_t *scalar,
                                             const ecc_point_t *point, const ecc_curve_params_t *curve,
                                             uint32_t secret);
/**
 * @brief Internal building block: run up to *budget units (decremented).
 * @param mul Mul parameter.
 * @param result Output result.
 * @param budget Budget parameter.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecc_restart_mul_step(noxtls_ecc_restart_mul_t *mul, ecc_point_t *result, uint32_t *budget);
#endif /* NOXTLS_FEATURE_ECC_RESTARTABLE */

/* SEC1 2.3 point encodings. */
#define NOXTLS_ECC_POINT_COMPRESSED_EVEN  0x02U
#define NOXTLS_ECC_POINT_COMPRESSED_ODD   0x03U
#define NOXTLS_ECC_POINT_UNCOMPRESSED     0x04U

/**
 * @brief Decode a SEC1 point and validate it as a public key (on curve, not the identity).
 *
 * Accepts 0x04 || X || Y, and with NOXTLS_FEATURE_ECC_POINT_COMPRESSION 0x02 / 0x03 || X.
 * Coordinates are exactly curve->size bytes. For X.509 and protocol parsers.
 *
 * @param[out] point Decoded point (zeroed on failure)
 * @param curve Elliptic curve parameters.
 * @param data Data input.
 * @param data_len Data len in bytes.
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_NULL; NOXTLS_RETURN_INVALID_PARAM (format or
 *         length); NOXTLS_RETURN_NOT_SUPPORTED (compressed input with compression disabled);
 *         NOXTLS_RETURN_FAILED (not a point of the curve)
 */
noxtls_return_t noxtls_ecc_point_decode(ecc_point_t *point, const ecc_curve_params_t *curve,
                                        const uint8_t *data, uint32_t data_len);
/**
 * @brief Encode a valid public point.
 *
 * @param[in] compressed Non-zero for the 0x02 / 0x03 form (needs NOXTLS_FEATURE_ECC_POINT_COMPRESSION)
 * @param[out] out Output buffer
 * @param[in,out] out_len Capacity on input, bytes written on success
 * @param point Elliptic curve point.
 * @param curve Elliptic curve parameters.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecc_point_encode(const ecc_point_t *point, const ecc_curve_params_t *curve,
                                        uint32_t compressed, uint8_t *out, uint32_t *out_len);
/**
 * @brief Initialize @p key (must be uninitialized) with the public point in @p data, in any format
 *  of noxtls_ecc_point_decode(). The private scalar stays zero. On failure nothing is left
 * allocated.
 * @param key Cryptographic key structure.
 * @param curve_type Elliptic curve identifier.
 * @param data Data input.
 * @param data_len Data len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecc_key_import_public(ecc_key_t *key, ecc_curve_t curve_type,
                                             const uint8_t *data, uint32_t data_len);

#ifdef __cplusplus
}
#endif

/** @} */

#endif /* NOXTLS_ECC_H_ */

