/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    noxtls_ecc_accel_noxv_port.c
* Summary: NoxV secp256r1 point-multiplication accelerator hook.
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "noxtls_ecc.h"
#include "noxtls_common.h"
#include "noxtls_ct.h"

#ifndef NOXTLS_NOXV_ECC_P256_BASE_ADDR
#define NOXTLS_NOXV_ECC_P256_BASE_ADDR ((uintptr_t)0x20007000u)
#endif

#ifndef NOXTLS_NOXV_ECC_P256_TIMEOUT_SPINS
#define NOXTLS_NOXV_ECC_P256_TIMEOUT_SPINS (2000000u)
#endif

#define NOXTLS_NOXV_ECC_CTRL_OFF       (0x000u)
#define NOXTLS_NOXV_ECC_STATUS_OFF     (0x004u)
#define NOXTLS_NOXV_ECC_PRIV_OFF       (0x010u)
#define NOXTLS_NOXV_ECC_PUB_X_OFF      (0x070u)
#define NOXTLS_NOXV_ECC_PUB_Y_OFF      (0x090u)
#define NOXTLS_NOXV_ECC_RES_X_OFF      (0x0f0u)
#define NOXTLS_NOXV_ECC_RES_Y_OFF      (0x110u)
#define NOXTLS_NOXV_ECC_CTRL_START     (1u << 1)
#define NOXTLS_NOXV_ECC_CTRL_CLEAR     (1u << 2)
#define NOXTLS_NOXV_ECC_CTRL_ZEROIZE   (1u << 3)
#define NOXTLS_NOXV_ECC_OP_ECDH        (1u << 4)
#define NOXTLS_NOXV_ECC_STATUS_BUSY    (1u << 0)
#define NOXTLS_NOXV_ECC_STATUS_DONE    (1u << 1)
#define NOXTLS_NOXV_ECC_STATUS_VALID   (1u << 2)
#define NOXTLS_NOXV_ECC_STATUS_ERRORS  (0x3f30u)

#if defined(__GNUC__) || defined(__clang__)
#define NOXTLS_NOXV_WEAK __attribute__((weak))
#else
#define NOXTLS_NOXV_WEAK
#endif

/* Match the platform telemetry contract without retaining key material. */
static uint32_t s_noxv_ecc_operations;
static uint32_t s_noxv_ecc_fallbacks;
static uint32_t s_noxv_ecc_ready;
static int32_t s_noxv_ecc_last_rc = NOXTLS_RETURN_NOT_SUPPORTED;
static uint32_t s_noxv_ecc_last_status;
static uint32_t s_noxv_ecc_last_stage;
static volatile uint32_t s_noxv_ecc_busy;

/**
 * @internal
 * @brief NoxV ECC accelerator ECC try lock.
 * @return Computed result or status value.
 */
static int noxv_ecc_try_lock(void)
{
#if defined(__GNUC__) || defined(__clang__)
    return (__atomic_exchange_n(&s_noxv_ecc_busy, 1u, __ATOMIC_ACQUIRE) == 0u) ? 1 : 0;
#else
    if(s_noxv_ecc_busy != 0u) {
        return 0;
    }
    s_noxv_ecc_busy = 1u;
    return 1;
#endif
}

/**
 * @internal
 * @brief NoxV ECC accelerator ECC unlock.
 */
static void noxv_ecc_unlock(void)
{
#if defined(__GNUC__) || defined(__clang__)
    __atomic_store_n(&s_noxv_ecc_busy, 0u, __ATOMIC_RELEASE);
#else
    s_noxv_ecc_busy = 0u;
#endif
}

/**
 * @brief ECC accel is ready.
 * @return Computed result or status value.
 */
int noxtls_ecc_accel_is_ready(void)
{
    return s_noxv_ecc_ready != 0u;
}
/**
 * @brief ECC accel operation count.
 * @return Computed result or status value.
 */
uint32_t noxtls_ecc_accel_operation_count(void)
{
    return s_noxv_ecc_operations;
}
/**
 * @brief ECC accel fallback count.
 * @return Computed result or status value.
 */
uint32_t noxtls_ecc_accel_fallback_count(void)
{
    return s_noxv_ecc_fallbacks;
}
/**
 * @brief ECC accel note fallback.
 */
void noxtls_ecc_accel_note_fallback(void)
{
    ++s_noxv_ecc_fallbacks;
}
/**
 * @brief ECC accel last rc.
 * @return Computed result or status value.
 */
int32_t noxtls_ecc_accel_last_rc(void)
{
    return s_noxv_ecc_last_rc;
}
/**
 * @brief ECC accel last status.
 * @return Computed result or status value.
 */
uint32_t noxtls_ecc_accel_last_status(void)
{
    return s_noxv_ecc_last_status;
}
/**
 * @brief ECC accel last stage.
 * @return Computed result or status value.
 */
uint32_t noxtls_ecc_accel_last_stage(void)
{
    return s_noxv_ecc_last_stage;
}
/**
 * @brief ECC accel input echo ok.
 * @return Computed result or status value.
 */
int noxtls_ecc_accel_input_echo_ok(void)
{
    return 0;
}

uint32_t noxtls_noxv_ecc_p256_mmio_read(uint32_t offset);
void noxtls_noxv_ecc_p256_mmio_write(uint32_t offset, uint32_t value);

/* Availability gate of the block.  A platform whose bitstream may be built without the P-256 block (ENABLE_ECC_P256 = 0) overrides this hook (strong definition) and returns 0 until
 * it has proven the block (SYSINFO capability bit and a known-answer test).  While it returns 0 the port answers NOXTLS_RETURN_NOT_SUPPORTED without touching the block, which is the
 * one answer that makes NoxTLS compute the point multiplication in software (noxtls_ecc.c: an accelerator failure or timeout is never recomputed in software).  The default is 1:
 * existing platforms behave exactly as before. */
int noxtls_noxv_ecc_p256_available(void);
#if !defined(NOXTLS_NOXV_ECC_EXTERNAL_IO) || !NOXTLS_NOXV_ECC_EXTERNAL_IO
/**
 * @brief NoxV ECC accelerator ECC P-256 available.
 * @return Computed result or status value.
 */
NOXTLS_NOXV_WEAK int noxtls_noxv_ecc_p256_available(void)
{
    return 1;
}
#endif

/* Explicit injection also supports toolchains without weak interposition. */
#if !defined(NOXTLS_NOXV_ECC_EXTERNAL_IO) || !NOXTLS_NOXV_ECC_EXTERNAL_IO
/**
 * @brief NoxV ECC accelerator ECC P-256 MMIO read.
 * @param offset Offset parameter.
 * @return Computed result or status value.
 */
NOXTLS_NOXV_WEAK uint32_t noxtls_noxv_ecc_p256_mmio_read(uint32_t offset)
{
    volatile uint32_t *reg =
        (volatile uint32_t *)(NOXTLS_NOXV_ECC_P256_BASE_ADDR + (uintptr_t)offset);
    return *reg;
}

/**
 * @brief NoxV ECC accelerator ECC P-256 MMIO write.
 * @param offset Offset parameter.
 * @param value Value parameter.
 */
NOXTLS_NOXV_WEAK void noxtls_noxv_ecc_p256_mmio_write(uint32_t offset,
                                                       uint32_t value)
{
    volatile uint32_t *reg =
        (volatile uint32_t *)(NOXTLS_NOXV_ECC_P256_BASE_ADDR + (uintptr_t)offset);
    *reg = value;
}
#endif

/**
 * @internal
 * @brief Load 32-bit big-endian.
 * @param bytes Bytes input.
 * @return Computed result or status value.
 */
static uint32_t load_be32(const uint8_t *bytes)
{
    return ((uint32_t)bytes[0] << 24) |
           ((uint32_t)bytes[1] << 16) |
           ((uint32_t)bytes[2] << 8) |
           (uint32_t)bytes[3];
}

/**
 * @internal
 * @brief Store 32-bit big-endian.
 * @param word Word parameter.
 * @param bytes Bytes parameter.
 */
static void store_be32(uint32_t word, uint8_t *bytes)
{
    bytes[0] = (uint8_t)(word >> 24);
    bytes[1] = (uint8_t)(word >> 16);
    bytes[2] = (uint8_t)(word >> 8);
    bytes[3] = (uint8_t)word;
}

/**
 * @internal
 * @brief Curve is P-256.
 * @param curve Elliptic curve parameters.
 * @return Computed result or status value.
 */
static int curve_is_p256(const ecc_curve_params_t *curve)
{
    const ecc_curve_params_t *ref = noxtls_ecc_curve_get(NOXTLS_ECC_SECP256R1);
    return curve != NULL && ref != NULL && curve->size == 32u &&
           (curve->n_size == 0u || curve->n_size == 32u) &&
           curve->p != NULL && curve->a != NULL && curve->b != NULL && curve->n != NULL &&
           curve->G.size == 32u &&
           memcmp(curve->p, ref->p, 32u) == 0 &&
           memcmp(curve->a, ref->a, 32u) == 0 &&
           memcmp(curve->b, ref->b, 32u) == 0 &&
           memcmp(curve->n, ref->n, 32u) == 0 &&
           memcmp(curve->G.x, ref->G.x, 32u) == 0 &&
           memcmp(curve->G.y, ref->G.y, 32u) == 0;
}

/**
 * @brief ECC point multiply accel port.
 * @param result Output result.
 * @param scalar Scalar value buffer.
 * @param point Elliptic curve point.
 * @param curve Elliptic curve parameters.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecc_point_multiply_accel_port(
    ecc_point_t *result,
    const uint8_t *scalar,
    const ecc_point_t *point,
    const ecc_curve_params_t *curve)
{
    static const uint8_t s_zero_coord[32] = { 0u };
    uint32_t status = 0u;
    uint32_t i;
    uint32_t spins;
    noxtls_return_t rc;

    if(noxtls_noxv_ecc_p256_available() == 0) {
        s_noxv_ecc_last_stage = 0u;
        s_noxv_ecc_last_rc = NOXTLS_RETURN_NOT_SUPPORTED;
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    if(result == NULL || scalar == NULL || point == NULL || curve == NULL) {
        s_noxv_ecc_last_rc = NOXTLS_RETURN_NULL;
        return NOXTLS_RETURN_NULL;
    }
    if(!curve_is_p256(curve) || point->size != 32u) {
        s_noxv_ecc_last_rc = NOXTLS_RETURN_NOT_SUPPORTED;
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    if(!noxv_ecc_try_lock()) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    s_noxv_ecc_last_stage = 1u;
    s_noxv_ecc_last_status = 0u;

    /* Reject entry if hardware is still busy so an in-flight operation is never clobbered. */
    status = noxtls_noxv_ecc_p256_mmio_read(NOXTLS_NOXV_ECC_STATUS_OFF);
    if((status & NOXTLS_NOXV_ECC_STATUS_BUSY) != 0u) {
        s_noxv_ecc_last_status = status;
        s_noxv_ecc_last_rc = NOXTLS_RETURN_NOT_SUPPORTED;
        noxv_ecc_unlock();
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    /* NoxOS is cooperative and no interrupt handler uses ECC. Keep radio
     * interrupts enabled while the comparatively long scalar operation is
     * in progress; the calling task cannot be switched without yielding. */
    s_noxv_ecc_last_stage = 2u;
    noxtls_noxv_ecc_p256_mmio_write(NOXTLS_NOXV_ECC_CTRL_OFF,
                                    NOXTLS_NOXV_ECC_CTRL_CLEAR);
    for(i = 0u; i < 8u; ++i) {
        noxtls_noxv_ecc_p256_mmio_write(NOXTLS_NOXV_ECC_PRIV_OFF + (i * 4u),
                                        load_be32(scalar + (i * 4u)));
        noxtls_noxv_ecc_p256_mmio_write(NOXTLS_NOXV_ECC_PUB_X_OFF + (i * 4u),
                                        load_be32(point->x + (i * 4u)));
        noxtls_noxv_ecc_p256_mmio_write(NOXTLS_NOXV_ECC_PUB_Y_OFF + (i * 4u),
                                        load_be32(point->y + (i * 4u)));
    }
    noxtls_noxv_ecc_p256_mmio_write(NOXTLS_NOXV_ECC_CTRL_OFF,
                                    NOXTLS_NOXV_ECC_OP_ECDH |
                                    NOXTLS_NOXV_ECC_CTRL_START);

    status = 0u;
    for(spins = 0u; spins < NOXTLS_NOXV_ECC_P256_TIMEOUT_SPINS; ++spins) {
        status = noxtls_noxv_ecc_p256_mmio_read(NOXTLS_NOXV_ECC_STATUS_OFF);
        if((status & NOXTLS_NOXV_ECC_STATUS_DONE) != 0u) {
            break;
        }
    }
    s_noxv_ecc_last_status = status;
    s_noxv_ecc_last_stage = 3u;

    if((status & (NOXTLS_NOXV_ECC_STATUS_DONE |
                  NOXTLS_NOXV_ECC_STATUS_VALID)) ==
       (NOXTLS_NOXV_ECC_STATUS_DONE | NOXTLS_NOXV_ECC_STATUS_VALID) &&
       (status & NOXTLS_NOXV_ECC_STATUS_ERRORS) == 0u) {
        for(i = 0u; i < 8u; ++i) {
            store_be32(noxtls_noxv_ecc_p256_mmio_read(
                           NOXTLS_NOXV_ECC_RES_X_OFF + (i * 4u)),
                       result->x + (i * 4u));
            store_be32(noxtls_noxv_ecc_p256_mmio_read(
                           NOXTLS_NOXV_ECC_RES_Y_OFF + (i * 4u)),
                       result->y + (i * 4u));
        }
        result->size = 32u;
        noxtls_noxv_ecc_p256_mmio_write(NOXTLS_NOXV_ECC_CTRL_OFF,
                                        NOXTLS_NOXV_ECC_CTRL_ZEROIZE);

        if((noxtls_ct_memcmp(result->x, s_zero_coord, 32u) == 0 &&
            noxtls_ct_memcmp(result->y, s_zero_coord, 32u) == 0) ||
           noxtls_ecc_point_is_on_curve(result, curve) != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(result->x, 32u);
            noxtls_secure_zero(result->y, 32u);
            result->size = 0u;
            s_noxv_ecc_last_rc = NOXTLS_RETURN_FAILED;
            noxv_ecc_unlock();
            return NOXTLS_RETURN_FAILED;
        }

        s_noxv_ecc_ready = 1u;
        ++s_noxv_ecc_operations;
        s_noxv_ecc_last_rc = NOXTLS_RETURN_SUCCESS;
        s_noxv_ecc_last_stage = 4u;
        noxv_ecc_unlock();
        return NOXTLS_RETURN_SUCCESS;
    }

    noxtls_noxv_ecc_p256_mmio_write(NOXTLS_NOXV_ECC_CTRL_OFF,
                                    NOXTLS_NOXV_ECC_CTRL_ZEROIZE);
    noxtls_secure_zero(result->x, 32u);
    noxtls_secure_zero(result->y, 32u);
    result->size = 0u;
    rc = (spins == NOXTLS_NOXV_ECC_P256_TIMEOUT_SPINS) ?
        NOXTLS_RETURN_TIMEOUT : NOXTLS_RETURN_FAILED;
    s_noxv_ecc_last_rc = rc;
    noxv_ecc_unlock();
    return rc;
}
