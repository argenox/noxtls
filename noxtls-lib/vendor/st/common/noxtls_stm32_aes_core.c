/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    noxtls_stm32_aes_core.c
* Summary: In-house STM32 AES register-level backend helpers (ECB/CBC/CTR/CCM/CMAC).
*****************************************************************************/

#include "noxtls_stm32_aes_core.h"

#include <stdint.h>
#include <string.h>

#include "vendor/st/noxtls_target_detect.h"
#include "noxtls_ct.h"

#if defined(__GNUC__) || defined(__clang__)
#define NOXTLS_STM32_AES_NOINLINE __attribute__((noinline))
#else
#define NOXTLS_STM32_AES_NOINLINE
#endif

/* Classic CRYP (RM0090 §23.3.10): DATATYPE=10 (8-bit) swaps DIN/DOUT bytes in HW
 * while leaving KEY and IV registers unswapped (big-endian). */
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
#define NOXTLS_STM32_CRYP_USE_HW_BSWAP 1
#define NOXTLS_STM32_CRYP_CR_DATA_SWAP NOXTLS_STM32_CRYP_CR_DATATYPE_8B
#else
#define NOXTLS_STM32_CRYP_USE_HW_BSWAP 0
#define NOXTLS_STM32_CRYP_CR_DATA_SWAP 0u
#endif

typedef struct
{
    uintptr_t aes_base;
} noxtls_stm32_aes_family_cfg_t;

static volatile uint32_t s_stm32_cryp_busy;
/* 0=unknown, 1=clock enabled & CRYP IP live, -1=absent. */
static int8_t s_stm32_classic_cryp_state;
static int8_t s_stm32_h7_cryp_state;

/**
 * @brief Stm32 cryp try lock.
 * @return Operation result or status value.
 */
int noxtls_stm32_cryp_try_lock(void)
{
#if defined(__GNUC__) || defined(__clang__)
    return (__atomic_exchange_n(&s_stm32_cryp_busy, 1u, __ATOMIC_ACQUIRE) == 0u) ? 1 : 0;
#else
    if(s_stm32_cryp_busy != 0u) {
        return 0;
    }
    s_stm32_cryp_busy = 1u;
    return 1;
#endif
}

/**
 * @brief Stm32 cryp unlock.
 */
void noxtls_stm32_cryp_unlock(void)
{
#if defined(__GNUC__) || defined(__clang__)
    __atomic_store_n(&s_stm32_cryp_busy, 0u, __ATOMIC_RELEASE);
#else
    s_stm32_cryp_busy = 0u;
#endif
}

#define NOXTLS_STM32_H7_RCC_AHB2ENR          0x580244DCu
#define NOXTLS_STM32_H7_RCC_AHB2RSTR         0x5802447Cu
#define NOXTLS_STM32_H7_RCC_AHB2ENR_CRYPEN   (1u << 4)
#define NOXTLS_STM32_H7_RCC_AHB2RSTR_CRYPRST (1u << 4)

/* STM32F2/F4/F7 CRYP on AHB2 (RM0090 / RM0385). */
#define NOXTLS_STM32_F4_RCC_BASE             0x40023800u
#define NOXTLS_STM32_F4_RCC_AHB2RSTR         (NOXTLS_STM32_F4_RCC_BASE + 0x14u)
#define NOXTLS_STM32_F4_RCC_AHB2ENR          (NOXTLS_STM32_F4_RCC_BASE + 0x34u)
#define NOXTLS_STM32_F4_RCC_AHB2ENR_CRYPEN   (1u << 4)
#define NOXTLS_STM32_F4_RCC_AHB2RSTR_CRYPRST (1u << 4)

#define NOXTLS_STM32_CMAC_RB                 0x87u

/**
 * @brief Stm32 is classic cryp.
 * @internal
 * @param family Parameter family.
 * @return Operation result or status value.
 */
static int noxtls_stm32_is_classic_cryp(noxtls_stm32_accel_family_t family)
{
    return ((family == NOXTLS_STM32_ACCEL_F2) ||
            (family == NOXTLS_STM32_ACCEL_F4) ||
            (family == NOXTLS_STM32_ACCEL_F7) ||
            (family == NOXTLS_STM32_ACCEL_H7)) ? 1 : 0;
}

/**
 * @brief Stm32 aes enable clock.
 * @internal
 * @param family Parameter family.
 */
static void noxtls_stm32_aes_enable_clock(noxtls_stm32_accel_family_t family)
{
    static uint8_t h7_cryp_ready;
    volatile uint32_t readback;

    if((family == NOXTLS_STM32_ACCEL_F2) ||
       (family == NOXTLS_STM32_ACCEL_F4) ||
       (family == NOXTLS_STM32_ACCEL_F7)) {
        static uint8_t f4_cryp_ready;
        if(f4_cryp_ready != 0u) {
            return;
        }
        NOXTLS_STM32_REG32(NOXTLS_STM32_F4_RCC_AHB2ENR) |= NOXTLS_STM32_F4_RCC_AHB2ENR_CRYPEN;
        readback = NOXTLS_STM32_REG32(NOXTLS_STM32_F4_RCC_AHB2ENR);
        (void)readback;
        NOXTLS_STM32_REG32(NOXTLS_STM32_F4_RCC_AHB2RSTR) |= NOXTLS_STM32_F4_RCC_AHB2RSTR_CRYPRST;
        readback = NOXTLS_STM32_REG32(NOXTLS_STM32_F4_RCC_AHB2RSTR);
        (void)readback;
        NOXTLS_STM32_REG32(NOXTLS_STM32_F4_RCC_AHB2RSTR) &= ~NOXTLS_STM32_F4_RCC_AHB2RSTR_CRYPRST;
        readback = NOXTLS_STM32_REG32(NOXTLS_STM32_F4_RCC_AHB2RSTR);
        (void)readback;
        f4_cryp_ready = 1u;
        return;
    }

    if(family != NOXTLS_STM32_ACCEL_H7) {
        return;
    }
    if(h7_cryp_ready != 0u) {
        return;
    }

    NOXTLS_STM32_REG32(NOXTLS_STM32_H7_RCC_AHB2ENR) |= NOXTLS_STM32_H7_RCC_AHB2ENR_CRYPEN;
    readback = NOXTLS_STM32_REG32(NOXTLS_STM32_H7_RCC_AHB2ENR);
    (void)readback;

    NOXTLS_STM32_REG32(NOXTLS_STM32_H7_RCC_AHB2RSTR) |= NOXTLS_STM32_H7_RCC_AHB2RSTR_CRYPRST;
    readback = NOXTLS_STM32_REG32(NOXTLS_STM32_H7_RCC_AHB2RSTR);
    (void)readback;
    NOXTLS_STM32_REG32(NOXTLS_STM32_H7_RCC_AHB2RSTR) &= ~NOXTLS_STM32_H7_RCC_AHB2RSTR_CRYPRST;
    readback = NOXTLS_STM32_REG32(NOXTLS_STM32_H7_RCC_AHB2RSTR);
    (void)readback;
    h7_cryp_ready = 1u;
}

/**
 * @brief Stm32 cryp ip present locked.
 * @internal
 * @param family Parameter family.
 * @return Operation result or status value.
 */
static NOXTLS_STM32_AES_NOINLINE int noxtls_stm32_cryp_ip_present_locked(noxtls_stm32_accel_family_t family)
{
    uintptr_t base;
    const uint32_t iv_marker = 0xA5A55A5Au;
    const uint32_t cr_marker = NOXTLS_STM32_CRYP_CR_ALGOMODE_AES_ECB |
                               (2u << NOXTLS_STM32_AES_CR_KEYSIZE_SHIFT);
    uint32_t iv_rb;
    uint32_t cr_rb;
    int8_t *state;

    if((family == NOXTLS_STM32_ACCEL_F2) ||
       (family == NOXTLS_STM32_ACCEL_F4) ||
       (family == NOXTLS_STM32_ACCEL_F7)) {
        state = &s_stm32_classic_cryp_state;
        base = (uintptr_t)NOXTLS_STM32_F4_AES_BASE;
    } else if(family == NOXTLS_STM32_ACCEL_H7) {
        state = &s_stm32_h7_cryp_state;
        base = (uintptr_t)NOXTLS_STM32_H7_AES_BASE;
    } else {
        return 0;
    }

    if(*state != 0) {
        return (*state > 0) ? 1 : 0;
    }

    /* Probe RW registers CRYP_CR and CRYP_IV0LR (K0LR..K3RR are write-only per RM0090 §23.6.7). */
    noxtls_stm32_aes_enable_clock(family);
    NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_CR_OFF) = cr_marker;
    cr_rb = NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_CR_OFF);
    NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_IV0LR_OFF) = iv_marker;
    iv_rb = NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_IV0LR_OFF);
    NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_IV0LR_OFF) = 0u;
    NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_CR_OFF) = 0u;
    *state = (((cr_rb & cr_marker) == cr_marker) && (iv_rb == iv_marker)) ? (int8_t)1 : (int8_t)-1;
    return (*state > 0) ? 1 : 0;
}

/**
 * @brief Stm32 classic ready locked.
 * @internal
 * @param family Parameter family.
 * @return Operation result or status value.
 */
static inline int noxtls_stm32_classic_ready_locked(noxtls_stm32_accel_family_t family)
{
    if((family == NOXTLS_STM32_ACCEL_F2) ||
       (family == NOXTLS_STM32_ACCEL_F4) ||
       (family == NOXTLS_STM32_ACCEL_F7)) {
        if(s_stm32_classic_cryp_state > 0) {
            return 1;
        }
    } else if(family == NOXTLS_STM32_ACCEL_H7) {
        if(s_stm32_h7_cryp_state > 0) {
            return 1;
        }
    } else {
        return 0;
    }
    return noxtls_stm32_cryp_ip_present_locked(family);
}

/**
 * @brief Stm32 cryp ip present.
 * @param family Parameter family.
 * @return Operation result or status value.
 */
int noxtls_stm32_cryp_ip_present(noxtls_stm32_accel_family_t family)
{
    int present;

    if(noxtls_stm32_cryp_try_lock() == 0) {
        return 0;
    }
    present = noxtls_stm32_cryp_ip_present_locked(family);
    noxtls_stm32_cryp_unlock();
    return present;
}

/**
 * @brief Stm32 aes wait flag slow.
 * @internal
 * @param aes_base Parameter aes_base.
 * @param mask Parameter mask.
 * @param value Parameter value.
 * @return Operation result or status value.
 */
static NOXTLS_STM32_AES_NOINLINE int noxtls_stm32_aes_wait_flag_slow(uintptr_t aes_base, uint32_t mask, uint32_t value)
{
    uint32_t i;
    for(i = 0u; i < NOXTLS_STM32_AES_POLL_LIMIT; i += 1U) {
        if((NOXTLS_STM32_REG32(aes_base + NOXTLS_STM32_AES_SR_OFF) & mask) == value) {
            return 1;
        }
    }
    return 0;
}

/**
 * @brief Stm32 aes wait flag fast.
 * @internal
 * @param aes_base Parameter aes_base.
 * @param mask Parameter mask.
 * @param value Parameter value.
 * @return Operation result or status value.
 */
static inline int noxtls_stm32_aes_wait_flag_fast(uintptr_t aes_base, uint32_t mask, uint32_t value)
{
    if((NOXTLS_STM32_REG32(aes_base + NOXTLS_STM32_AES_SR_OFF) & mask) == value) {
        return 1;
    }
    return noxtls_stm32_aes_wait_flag_slow(aes_base, mask, value);
}

/**
 * @brief Stm32 aes wait flag.
 * @internal
 * @param aes_base Parameter aes_base.
 * @param mask Parameter mask.
 * @param value Parameter value.
 * @return Operation result or status value.
 */
static inline int noxtls_stm32_aes_wait_flag(uintptr_t aes_base, uint32_t mask, uint32_t value)
{
    uint32_t i;
    for(i = 0u; i < NOXTLS_STM32_AES_POLL_LIMIT; i += 1U) {
        if((NOXTLS_STM32_REG32(aes_base + NOXTLS_STM32_AES_SR_OFF) & mask) == value) {
            return 1;
        }
    }
    return 0;
}

/**
 * @brief Stm32 aes get cfg.
 * @internal
 * @param family Parameter family.
 * @param cfg Parameter cfg.
 * @return Operation result or status value.
 */
static inline noxtls_return_t noxtls_stm32_aes_get_cfg(noxtls_stm32_accel_family_t family,
                                                        noxtls_stm32_aes_family_cfg_t *cfg)
{
    if(cfg == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    cfg->aes_base = (uintptr_t)0u;
    switch(family) {
        case NOXTLS_STM32_ACCEL_F2:
            cfg->aes_base = (uintptr_t)NOXTLS_STM32_F2_AES_BASE;
            break;
        case NOXTLS_STM32_ACCEL_F4:
            cfg->aes_base = (uintptr_t)NOXTLS_STM32_F4_AES_BASE;
            break;
        case NOXTLS_STM32_ACCEL_F7:
            cfg->aes_base = (uintptr_t)NOXTLS_STM32_F7_AES_BASE;
            break;
        case NOXTLS_STM32_ACCEL_H7:
#if defined(NOXTLS_STM32_H7_HAS_CRYP_HASH) || defined(NOXTLS_STM32H7_FORCE_CRYP_HASH)
            cfg->aes_base = (uintptr_t)NOXTLS_STM32_H7_AES_BASE;
#else
            return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
            break;
        case NOXTLS_STM32_ACCEL_L4:
            cfg->aes_base = (uintptr_t)NOXTLS_STM32_L4_AES_BASE;
            break;
        case NOXTLS_STM32_ACCEL_U3:
            cfg->aes_base = (uintptr_t)NOXTLS_STM32_U3_AES_BASE;
            break;
        case NOXTLS_STM32_ACCEL_U5:
            cfg->aes_base = (uintptr_t)NOXTLS_STM32_U5_AES_BASE;
            break;
        case NOXTLS_STM32_ACCEL_WB:
            cfg->aes_base = (uintptr_t)NOXTLS_STM32_WB_AES_BASE;
            break;
        default:
            return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    if(cfg->aes_base == (uintptr_t)0u) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Stm32 aes key size bits.
 * @internal
 * @param type Parameter type.
 * @param key_bytes Parameter key_bytes.
 * @param bits Parameter bits.
 * @return Operation result or status value.
 */
static inline noxtls_return_t noxtls_stm32_aes_key_size_bits(noxtls_aes_type_t type, uint32_t *key_bytes, uint32_t *bits)
{
    if((key_bytes == NULL) || (bits == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    switch(type) {
        case NOXTLS_AES_128_BIT:
            *key_bytes = 16u;
            *bits = 0u;
            return NOXTLS_RETURN_SUCCESS;
        case NOXTLS_AES_192_BIT:
            *key_bytes = 24u;
            *bits = 1u;
            return NOXTLS_RETURN_SUCCESS;
        case NOXTLS_AES_256_BIT:
            *key_bytes = 32u;
            *bits = 2u;
            return NOXTLS_RETURN_SUCCESS;
        default:
            return NOXTLS_RETURN_INVALID_KEY_SIZE;
    }
}

/**
 * @brief Load be32.
 * @internal
 * @param src Parameter src.
 * @return Operation result or status value.
 */
static inline uint32_t noxtls_load_be32(const uint8_t *src)
{
#if (defined(__GNUC__) || defined(__clang__)) && defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
    uint32_t val;
    (void)memcpy(&val, src, sizeof(val));
    return __builtin_bswap32(val);
#else
    return ((uint32_t)src[0] << 24) |
           ((uint32_t)src[1] << 16) |
           ((uint32_t)src[2] << 8U) |
           ((uint32_t)src[3]);
#endif
}

/**
 * @brief Store be32.
 * @internal
 * @param dst Parameter dst.
 * @param val Parameter val.
 */
static inline void noxtls_store_be32(uint8_t *dst, uint32_t val)
{
#if (defined(__GNUC__) || defined(__clang__)) && defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
    uint32_t swapped = __builtin_bswap32(val);
    (void)memcpy(dst, &swapped, sizeof(swapped));
#else
    dst[0] = (uint8_t)(val >> 24);
    dst[1] = (uint8_t)(val >> 16);
    dst[2] = (uint8_t)(val >> 8U);
    dst[3] = (uint8_t)(val);
#endif
}

/**
 * @brief Load cryp32.
 * @internal
 * @param src Parameter src.
 * @return Operation result or status value.
 */
static inline uint32_t noxtls_load_cryp32(const uint8_t *src)
{
#if NOXTLS_STM32_CRYP_USE_HW_BSWAP
    uint32_t val;
    (void)memcpy(&val, src, sizeof(val));
    return val;
#else
    return noxtls_load_be32(src);
#endif
}

/**
 * @brief Store cryp32.
 * @internal
 * @param dst Parameter dst.
 * @param val Parameter val.
 */
static inline void noxtls_store_cryp32(uint8_t *dst, uint32_t val)
{
#if NOXTLS_STM32_CRYP_USE_HW_BSWAP
    (void)memcpy(dst, &val, sizeof(val));
#else
    noxtls_store_be32(dst, val);
#endif
}

/**
 * @brief Stm32 aes clear key regs.
 * @internal
 * @param aes_base Parameter aes_base.
 */
static inline void noxtls_stm32_aes_clear_key_regs(uintptr_t aes_base)
{
    uint32_t i;

    NOXTLS_STM32_REG32(aes_base + NOXTLS_STM32_AES_CR_OFF) = 0u;
    for(i = 0u; i < 8u; i += 1U) {
        NOXTLS_STM32_REG32(aes_base + NOXTLS_STM32_AES_K0LR_OFF + (i * 4u)) = 0u;
    }
    for(i = 0u; i < 4u; i += 1U) {
        NOXTLS_STM32_REG32(aes_base + NOXTLS_STM32_AES_IV0LR_OFF + (i * 4u)) = 0u;
    }
}

/**
 * @brief Stm32 classic clear key.
 * @internal
 * @param aes_base Parameter aes_base.
 * @param key_size_bits Parameter key_size_bits.
 * @param clear_iv Parameter clear_iv.
 */
static inline void noxtls_stm32_classic_clear_key(uintptr_t aes_base, uint32_t key_size_bits, int clear_iv)
{
    NOXTLS_STM32_REG32(aes_base + NOXTLS_STM32_AES_CR_OFF) = 0u;
    if(key_size_bits == 0u) {
        /* AES-128 writes only K2LR..K3RR (+0x30..+0x3C). */
        NOXTLS_STM32_REG32(aes_base + NOXTLS_STM32_AES_K0LR_OFF + 16u) = 0u;
        NOXTLS_STM32_REG32(aes_base + NOXTLS_STM32_AES_K0LR_OFF + 20u) = 0u;
        NOXTLS_STM32_REG32(aes_base + NOXTLS_STM32_AES_K0LR_OFF + 24u) = 0u;
        NOXTLS_STM32_REG32(aes_base + NOXTLS_STM32_AES_K0LR_OFF + 28u) = 0u;
    } else if(key_size_bits == 1u) {
        /* AES-192 writes K1LR..K3RR (+0x28..+0x3C). */
        NOXTLS_STM32_REG32(aes_base + NOXTLS_STM32_AES_K0LR_OFF + 8u)  = 0u;
        NOXTLS_STM32_REG32(aes_base + NOXTLS_STM32_AES_K0LR_OFF + 12u) = 0u;
        NOXTLS_STM32_REG32(aes_base + NOXTLS_STM32_AES_K0LR_OFF + 16u) = 0u;
        NOXTLS_STM32_REG32(aes_base + NOXTLS_STM32_AES_K0LR_OFF + 20u) = 0u;
        NOXTLS_STM32_REG32(aes_base + NOXTLS_STM32_AES_K0LR_OFF + 24u) = 0u;
        NOXTLS_STM32_REG32(aes_base + NOXTLS_STM32_AES_K0LR_OFF + 28u) = 0u;
    } else {
        /* AES-256 writes K0LR..K3RR (+0x20..+0x3C). */
        NOXTLS_STM32_REG32(aes_base + NOXTLS_STM32_AES_K0LR_OFF + 0u)  = 0u;
        NOXTLS_STM32_REG32(aes_base + NOXTLS_STM32_AES_K0LR_OFF + 4u)  = 0u;
        NOXTLS_STM32_REG32(aes_base + NOXTLS_STM32_AES_K0LR_OFF + 8u)  = 0u;
        NOXTLS_STM32_REG32(aes_base + NOXTLS_STM32_AES_K0LR_OFF + 12u) = 0u;
        NOXTLS_STM32_REG32(aes_base + NOXTLS_STM32_AES_K0LR_OFF + 16u) = 0u;
        NOXTLS_STM32_REG32(aes_base + NOXTLS_STM32_AES_K0LR_OFF + 20u) = 0u;
        NOXTLS_STM32_REG32(aes_base + NOXTLS_STM32_AES_K0LR_OFF + 24u) = 0u;
        NOXTLS_STM32_REG32(aes_base + NOXTLS_STM32_AES_K0LR_OFF + 28u) = 0u;
    }
    if(clear_iv != 0) {
        NOXTLS_STM32_REG32(aes_base + NOXTLS_STM32_AES_IV0LR_OFF + 0u)  = 0u;
        NOXTLS_STM32_REG32(aes_base + NOXTLS_STM32_AES_IV0LR_OFF + 4u)  = 0u;
        NOXTLS_STM32_REG32(aes_base + NOXTLS_STM32_AES_IV0LR_OFF + 8u)  = 0u;
        NOXTLS_STM32_REG32(aes_base + NOXTLS_STM32_AES_IV0LR_OFF + 12u) = 0u;
    }
}

/**
 * @brief Stm32 classic load key.
 * @internal
 * @param base Parameter base.
 * @param key Parameter key.
 * @param key_size_bits Parameter key_size_bits.
 */
static inline void noxtls_stm32_classic_load_key(uintptr_t base, const uint8_t *key, uint32_t key_size_bits)
{
    if(key_size_bits == 0u) {
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_K0LR_OFF + 16u) = noxtls_load_be32(&key[0]);
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_K0LR_OFF + 20u) = noxtls_load_be32(&key[4]);
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_K0LR_OFF + 24u) = noxtls_load_be32(&key[8]);
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_K0LR_OFF + 28u) = noxtls_load_be32(&key[12]);
    } else if(key_size_bits == 1u) {
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_K0LR_OFF + 8u)  = noxtls_load_be32(&key[0]);
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_K0LR_OFF + 12u) = noxtls_load_be32(&key[4]);
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_K0LR_OFF + 16u) = noxtls_load_be32(&key[8]);
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_K0LR_OFF + 20u) = noxtls_load_be32(&key[12]);
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_K0LR_OFF + 24u) = noxtls_load_be32(&key[16]);
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_K0LR_OFF + 28u) = noxtls_load_be32(&key[20]);
    } else {
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_K0LR_OFF + 0u)  = noxtls_load_be32(&key[0]);
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_K0LR_OFF + 4u)  = noxtls_load_be32(&key[4]);
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_K0LR_OFF + 8u)  = noxtls_load_be32(&key[8]);
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_K0LR_OFF + 12u) = noxtls_load_be32(&key[12]);
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_K0LR_OFF + 16u) = noxtls_load_be32(&key[16]);
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_K0LR_OFF + 20u) = noxtls_load_be32(&key[20]);
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_K0LR_OFF + 24u) = noxtls_load_be32(&key[24]);
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_K0LR_OFF + 28u) = noxtls_load_be32(&key[28]);
    }
}

/**
 * @brief Stm32 cryp load key.
 * @internal
 * @param base Parameter base.
 * @param key Parameter key.
 * @param key_bytes Parameter key_bytes.
 * @param classic Parameter classic.
 */
static inline void noxtls_stm32_cryp_load_key(uintptr_t base, const uint8_t *key, uint32_t key_bytes, int classic)
{
    if(classic != 0) {
        uint32_t ks = (key_bytes == 16u) ? 0u : ((key_bytes == 24u) ? 1u : 2u);
        noxtls_stm32_classic_load_key(base, key, ks);
    } else {
        uint32_t i;
        uint32_t nwords = key_bytes / NOXTLS_STM32_AES_WORD_BYTES;
        for(i = 0u; i < nwords; i += 1U) {
            NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_K0LR_OFF + (i * 4u)) =
                noxtls_load_be32(&key[i * 4u]);
        }
        for(i = nwords; i < 8u; i += 1U) {
            NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_K0LR_OFF + (i * 4u)) = 0u;
        }
    }
}

/**
 * @brief Stm32 cryp load iv.
 * @internal
 * @param base Parameter base.
 * @param iv Parameter iv.
 */
static inline void noxtls_stm32_cryp_load_iv(uintptr_t base, const uint8_t *iv)
{
    if(iv != NULL) {
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_IV0LR_OFF + 0u)  = noxtls_load_be32(&iv[0]);
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_IV0LR_OFF + 4u)  = noxtls_load_be32(&iv[4]);
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_IV0LR_OFF + 8u)  = noxtls_load_be32(&iv[8]);
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_IV0LR_OFF + 12u) = noxtls_load_be32(&iv[12]);
    } else {
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_IV0LR_OFF + 0u)  = 0u;
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_IV0LR_OFF + 4u)  = 0u;
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_IV0LR_OFF + 8u)  = 0u;
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_IV0LR_OFF + 12u) = 0u;
    }
}

/* Classic CRYP requires key preparation (ALGOMODE=7) before AES-ECB/CBC decryption (RM0090 §23.3.6). */
/**
 * @brief Stm32 cryp prepare decrypt key.
 * @internal
 * @param base Parameter base.
 * @param key_size_bits Parameter key_size_bits.
 * @return Operation result or status value.
 */
static inline noxtls_return_t noxtls_stm32_cryp_prepare_decrypt_key(uintptr_t base, uint32_t key_size_bits)
{
    NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_CR_OFF) =
        NOXTLS_STM32_CRYP_CR_ALGOMODE_KEYPREP |
        (key_size_bits << NOXTLS_STM32_AES_CR_KEYSIZE_SHIFT) |
        NOXTLS_STM32_AES_CR_EN;
    if(noxtls_stm32_aes_wait_flag(base, NOXTLS_STM32_AES_SR_BUSY, 0u) == 0) {
        return NOXTLS_RETURN_TIMEOUT;
    }
    NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_CR_OFF) = 0u;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Stm32 cryp xfer block.
 * @internal
 * @param base Parameter base.
 * @param in Parameter in.
 * @param out Parameter out.
 * @return Operation result or status value.
 */
static inline noxtls_return_t noxtls_stm32_cryp_xfer_block(uintptr_t base, const uint8_t in[16], uint8_t out[16])
{
    uint32_t w0;
    uint32_t w1;
    uint32_t w2;
    uint32_t w3;

    if(noxtls_stm32_aes_wait_flag(base, NOXTLS_STM32_AES_SR_IFNF, NOXTLS_STM32_AES_SR_IFNF) == 0) {
        return NOXTLS_RETURN_TIMEOUT;
    }
    NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DIN_OFF) = noxtls_load_be32(&in[0]);
    NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DIN_OFF) = noxtls_load_be32(&in[4]);
    NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DIN_OFF) = noxtls_load_be32(&in[8]);
    NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DIN_OFF) = noxtls_load_be32(&in[12]);

    if(noxtls_stm32_aes_wait_flag(base, NOXTLS_STM32_AES_SR_OFNE, NOXTLS_STM32_AES_SR_OFNE) == 0) {
        return NOXTLS_RETURN_TIMEOUT;
    }
    w0 = NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DOUT_OFF);
    w1 = NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DOUT_OFF);
    w2 = NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DOUT_OFF);
    w3 = NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DOUT_OFF);
    noxtls_store_be32(&out[0],  w0);
    noxtls_store_be32(&out[4],  w1);
    noxtls_store_be32(&out[8],  w2);
    noxtls_store_be32(&out[12], w3);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Stm32 classic xfer 1block.
 * @internal
 * @param base Parameter base.
 * @param in Parameter in.
 * @param out Parameter out.
 * @return Operation result or status value.
 */
static inline noxtls_return_t noxtls_stm32_classic_xfer_1block(uintptr_t base, const uint8_t in[16], uint8_t out[16])
{
    uint32_t w0;
    uint32_t w1;
    uint32_t w2;
    uint32_t w3;

    if(noxtls_stm32_aes_wait_flag_fast(base, NOXTLS_STM32_AES_SR_IFNF, NOXTLS_STM32_AES_SR_IFNF) == 0) {
        return NOXTLS_RETURN_TIMEOUT;
    }
    NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DIN_OFF) = noxtls_load_cryp32(&in[0]);
    NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DIN_OFF) = noxtls_load_cryp32(&in[4]);
    NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DIN_OFF) = noxtls_load_cryp32(&in[8]);
    NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DIN_OFF) = noxtls_load_cryp32(&in[12]);

    if(noxtls_stm32_aes_wait_flag(base, NOXTLS_STM32_AES_SR_OFNE, NOXTLS_STM32_AES_SR_OFNE) == 0) {
        return NOXTLS_RETURN_TIMEOUT;
    }
    w0 = NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DOUT_OFF);
    w1 = NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DOUT_OFF);
    w2 = NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DOUT_OFF);
    w3 = NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DOUT_OFF);
    noxtls_store_cryp32(&out[0],  w0);
    noxtls_store_cryp32(&out[4],  w1);
    noxtls_store_cryp32(&out[8],  w2);
    noxtls_store_cryp32(&out[12], w3);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Stm32 buffers safe pipeline.
 * @internal
 * @param in Parameter in.
 * @param out Parameter out.
 * @param blocks Parameter blocks.
 * @return Operation result or status value.
 */
static inline int noxtls_stm32_buffers_safe_pipeline(const uint8_t *in, const uint8_t *out, uint32_t blocks)
{
    uintptr_t a = (uintptr_t)in;
    uintptr_t b = (uintptr_t)out;
    uintptr_t n = (uintptr_t)blocks * 16u;

    if(a == b) {
        return 1;
    }
    if(((b > a) && ((b - a) >= n)) || ((a > b) && ((a - b) >= n))) {
        return 1;
    }
    return 0;
}

/* 2-block FIFO-pipelined bulk transfer for classic CRYP (8-word IN/OUT FIFOs, DATATYPE_8B).
 * Overlaps CPU SRAM load/store with CRYP AES core execution (zero pipeline bubbles). */
/**
 * @brief Stm32 classic xfer blocks.
 * @internal
 * @param base Parameter base.
 * @param in Parameter in.
 * @param out Parameter out.
 * @param blocks Parameter blocks.
 * @return Operation result or status value.
 */
static inline noxtls_return_t noxtls_stm32_classic_xfer_blocks(uintptr_t base,
                                                                const uint8_t *in,
                                                                uint8_t *out,
                                                                uint32_t blocks)
{
    uint32_t b;

    if(blocks == 0u) {
        return NOXTLS_RETURN_SUCCESS;
    }

    if((blocks >= 2u) && (noxtls_stm32_buffers_safe_pipeline(in, out, blocks) != 0)) {
        const uint8_t *in_p = in + 16u;
        uint8_t *out_p = out;
        uint32_t w0;
        uint32_t w1;
        uint32_t w2;
        uint32_t w3;

        /* Prime Block 0 into DIN so CRYP begins encrypting immediately. */
        if(noxtls_stm32_aes_wait_flag_fast(base, NOXTLS_STM32_AES_SR_IFNF, NOXTLS_STM32_AES_SR_IFNF) == 0) {
            return NOXTLS_RETURN_TIMEOUT;
        }
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DIN_OFF) = noxtls_load_cryp32(&in[0]);
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DIN_OFF) = noxtls_load_cryp32(&in[4]);
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DIN_OFF) = noxtls_load_cryp32(&in[8]);
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DIN_OFF) = noxtls_load_cryp32(&in[12]);

        /* Push Block b while Block b-1 is finishing, then drain Block b-1 while CRYP runs Block b. */
        for(b = 1u; b < blocks; b += 1U) {
            w0 = noxtls_load_cryp32(&in_p[0]);
            w1 = noxtls_load_cryp32(&in_p[4]);
            w2 = noxtls_load_cryp32(&in_p[8]);
            w3 = noxtls_load_cryp32(&in_p[12]);
            in_p += 16u;

            if(noxtls_stm32_aes_wait_flag_fast(base, NOXTLS_STM32_AES_SR_IFNF, NOXTLS_STM32_AES_SR_IFNF) == 0) {
                return NOXTLS_RETURN_TIMEOUT;
            }
            NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DIN_OFF) = w0;
            NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DIN_OFF) = w1;
            NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DIN_OFF) = w2;
            NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DIN_OFF) = w3;

            if(noxtls_stm32_aes_wait_flag_fast(base, NOXTLS_STM32_AES_SR_OFNE, NOXTLS_STM32_AES_SR_OFNE) == 0) {
                return NOXTLS_RETURN_TIMEOUT;
            }
            w0 = NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DOUT_OFF);
            w1 = NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DOUT_OFF);
            w2 = NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DOUT_OFF);
            w3 = NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DOUT_OFF);
            noxtls_store_cryp32(&out_p[0],  w0);
            noxtls_store_cryp32(&out_p[4],  w1);
            noxtls_store_cryp32(&out_p[8],  w2);
            noxtls_store_cryp32(&out_p[12], w3);
            out_p += 16u;
        }

        /* Drain final block. */
        if(noxtls_stm32_aes_wait_flag_fast(base, NOXTLS_STM32_AES_SR_OFNE, NOXTLS_STM32_AES_SR_OFNE) == 0) {
            return NOXTLS_RETURN_TIMEOUT;
        }
        w0 = NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DOUT_OFF);
        w1 = NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DOUT_OFF);
        w2 = NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DOUT_OFF);
        w3 = NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DOUT_OFF);
        noxtls_store_cryp32(&out_p[0],  w0);
        noxtls_store_cryp32(&out_p[4],  w1);
        noxtls_store_cryp32(&out_p[8],  w2);
        noxtls_store_cryp32(&out_p[12], w3);
        return NOXTLS_RETURN_SUCCESS;
    }

    for(b = 0u; b < blocks; b += 1U) {
        noxtls_return_t rc = noxtls_stm32_classic_xfer_1block(base, &in[(size_t)b * 16u], &out[(size_t)b * 16u]);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Stm32 cryp feed sink block.
 * @internal
 * @param base Parameter base.
 * @param in Parameter in.
 * @param last_out Parameter last_out.
 * @return Operation result or status value.
 */
static inline noxtls_return_t noxtls_stm32_cryp_feed_sink_block(uintptr_t base, const uint8_t in[16], uint8_t last_out[16])
{
    uint32_t w0;
    uint32_t w1;
    uint32_t w2;
    uint32_t w3;

    if(noxtls_stm32_aes_wait_flag_fast(base, NOXTLS_STM32_AES_SR_IFNF, NOXTLS_STM32_AES_SR_IFNF) == 0) {
        return NOXTLS_RETURN_TIMEOUT;
    }
    NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DIN_OFF) = noxtls_load_cryp32(&in[0]);
    NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DIN_OFF) = noxtls_load_cryp32(&in[4]);
    NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DIN_OFF) = noxtls_load_cryp32(&in[8]);
    NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DIN_OFF) = noxtls_load_cryp32(&in[12]);

    if(noxtls_stm32_aes_wait_flag(base, NOXTLS_STM32_AES_SR_OFNE, NOXTLS_STM32_AES_SR_OFNE) == 0) {
        return NOXTLS_RETURN_TIMEOUT;
    }
    w0 = NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DOUT_OFF);
    w1 = NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DOUT_OFF);
    w2 = NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DOUT_OFF);
    w3 = NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_DOUT_OFF);
    if(last_out != NULL) {
        noxtls_store_cryp32(&last_out[0], w0);
        noxtls_store_cryp32(&last_out[4], w1);
        noxtls_store_cryp32(&last_out[8], w2);
        noxtls_store_cryp32(&last_out[12], w3);
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Stm32 classic ecb 1block.
 * @internal
 * @param family Parameter family.
 * @param key Parameter key.
 * @param data Parameter data.
 * @param output Parameter output.
 * @param type Parameter type.
 * @param decrypt Parameter decrypt.
 * @return Operation result or status value.
 */
static noxtls_return_t noxtls_stm32_classic_ecb_1block(noxtls_stm32_accel_family_t family,
                                                        const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type,
                                                        int decrypt)
{
    noxtls_stm32_aes_family_cfg_t cfg;
    uint32_t key_bytes = 0u;
    uint32_t key_size_bits = 0u;
    uint32_t cr;
    noxtls_return_t rc;

    if((key == NULL) || (data == NULL) || (output == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    rc = noxtls_stm32_aes_get_cfg(family, &cfg);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = noxtls_stm32_aes_key_size_bits(type, &key_bytes, &key_size_bits);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    (void)key_bytes;

    if(noxtls_stm32_cryp_try_lock() == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(noxtls_stm32_classic_ready_locked(family) == 0) {
        noxtls_stm32_cryp_unlock();
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    NOXTLS_STM32_REG32(cfg.aes_base + NOXTLS_STM32_AES_CR_OFF) = 0u;
    NOXTLS_STM32_REG32(cfg.aes_base + NOXTLS_STM32_AES_CR_OFF) = NOXTLS_STM32_AES_CR_FFLUSH;
    noxtls_stm32_classic_load_key(cfg.aes_base, key, key_size_bits);

    if(decrypt != 0) {
        rc = noxtls_stm32_cryp_prepare_decrypt_key(cfg.aes_base, key_size_bits);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_stm32_classic_clear_key(cfg.aes_base, key_size_bits, 0);
            noxtls_secure_zero(output, 16u);
            noxtls_stm32_cryp_unlock();
            return rc;
        }
    }

    cr = NOXTLS_STM32_CRYP_CR_ALGOMODE_AES_ECB |
         NOXTLS_STM32_CRYP_CR_DATA_SWAP |
         (key_size_bits << NOXTLS_STM32_AES_CR_KEYSIZE_SHIFT) |
         NOXTLS_STM32_AES_CR_EN;
    if(decrypt != 0) {
        cr |= NOXTLS_STM32_AES_CR_ALGODIR;
    }
    NOXTLS_STM32_REG32(cfg.aes_base + NOXTLS_STM32_AES_CR_OFF) = cr;

    rc = noxtls_stm32_classic_xfer_1block(cfg.aes_base, data, output);
    if((rc == NOXTLS_RETURN_SUCCESS) &&
       (noxtls_stm32_aes_wait_flag_fast(cfg.aes_base, NOXTLS_STM32_AES_SR_BUSY, 0u) == 0)) {
        rc = NOXTLS_RETURN_TIMEOUT;
    }

    noxtls_stm32_classic_clear_key(cfg.aes_base, key_size_bits, 0);
    noxtls_stm32_cryp_unlock();
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(output, 16u);
    }
    return rc;
}

/**
 * @brief Stm32 aes process blocks.
 * @internal
 * @param family Parameter family.
 * @param key Parameter key.
 * @param data Parameter data.
 * @param output Parameter output.
 * @param block_count Parameter block_count.
 * @param type Parameter type.
 * @param decrypt Parameter decrypt.
 * @return Operation result or status value.
 */
static noxtls_return_t noxtls_stm32_aes_process_blocks(noxtls_stm32_accel_family_t family,
                                                        const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        uint32_t block_count,
                                                        noxtls_aes_type_t type,
                                                        int decrypt)
{
    noxtls_stm32_aes_family_cfg_t cfg;
    uint32_t key_bytes = 0u;
    uint32_t key_size_bits = 0u;
    uint32_t b;
    uint32_t cr;
    int classic;
    noxtls_return_t rc;

    if((key == NULL) || (data == NULL) || (output == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(block_count == 0u) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(block_count > (UINT32_MAX / 16u)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    rc = noxtls_stm32_aes_get_cfg(family, &cfg);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = noxtls_stm32_aes_key_size_bits(type, &key_bytes, &key_size_bits);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    classic = noxtls_stm32_is_classic_cryp(family);

    if(noxtls_stm32_cryp_try_lock() == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(classic != 0) {
        if(noxtls_stm32_classic_ready_locked(family) == 0) {
            noxtls_stm32_cryp_unlock();
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
        NOXTLS_STM32_REG32(cfg.aes_base + NOXTLS_STM32_AES_CR_OFF) = 0u;
        NOXTLS_STM32_REG32(cfg.aes_base + NOXTLS_STM32_AES_CR_OFF) = NOXTLS_STM32_AES_CR_FFLUSH;
        noxtls_stm32_classic_load_key(cfg.aes_base, key, key_size_bits);

        if(decrypt != 0) {
            rc = noxtls_stm32_cryp_prepare_decrypt_key(cfg.aes_base, key_size_bits);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                noxtls_stm32_classic_clear_key(cfg.aes_base, key_size_bits, 0);
                noxtls_secure_zero(output, (size_t)block_count * 16u);
                noxtls_stm32_cryp_unlock();
                return rc;
            }
        }

        cr = NOXTLS_STM32_CRYP_CR_ALGOMODE_AES_ECB |
             NOXTLS_STM32_CRYP_CR_DATA_SWAP |
             (key_size_bits << NOXTLS_STM32_AES_CR_KEYSIZE_SHIFT) |
             NOXTLS_STM32_AES_CR_EN;
        if(decrypt != 0) {
            cr |= NOXTLS_STM32_AES_CR_ALGODIR;
        }
        NOXTLS_STM32_REG32(cfg.aes_base + NOXTLS_STM32_AES_CR_OFF) = cr;

        rc = noxtls_stm32_classic_xfer_blocks(cfg.aes_base, data, output, block_count);
        if((rc == NOXTLS_RETURN_SUCCESS) &&
           (noxtls_stm32_aes_wait_flag_fast(cfg.aes_base, NOXTLS_STM32_AES_SR_BUSY, 0u) == 0)) {
            rc = NOXTLS_RETURN_TIMEOUT;
        }

        noxtls_stm32_classic_clear_key(cfg.aes_base, key_size_bits, 0);
        noxtls_stm32_cryp_unlock();
        if(rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(output, (size_t)block_count * 16u);
        }
        return rc;
    }

    noxtls_stm32_aes_enable_clock(family);

    NOXTLS_STM32_REG32(cfg.aes_base + NOXTLS_STM32_AES_CR_OFF) = 0u;
    NOXTLS_STM32_REG32(cfg.aes_base + NOXTLS_STM32_AES_CR_OFF) = NOXTLS_STM32_AES_CR_FFLUSH;
    noxtls_stm32_cryp_load_key(cfg.aes_base, key, key_bytes, 0);

    cr = NOXTLS_STM32_AES_CR_DATATYPE_8B |
         (key_size_bits << NOXTLS_STM32_AES_CR_KEYSIZE_SHIFT) |
         NOXTLS_STM32_AES_CR_EN;
    if(decrypt != 0) {
        cr |= NOXTLS_STM32_AES_CR_ALGODIR;
    }
    NOXTLS_STM32_REG32(cfg.aes_base + NOXTLS_STM32_AES_CR_OFF) = cr;

    for(b = 0u; b < block_count; b += 1U) {
        rc = noxtls_stm32_cryp_xfer_block(cfg.aes_base, &data[(size_t)b * 16u], &output[(size_t)b * 16u]);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_stm32_aes_clear_key_regs(cfg.aes_base);
            noxtls_secure_zero(output, (size_t)block_count * 16u);
            noxtls_stm32_cryp_unlock();
            return rc;
        }
    }

    if(noxtls_stm32_aes_wait_flag(cfg.aes_base, NOXTLS_STM32_AES_SR_BUSY, 0u) == 0) {
        noxtls_stm32_aes_clear_key_regs(cfg.aes_base);
        noxtls_secure_zero(output, (size_t)block_count * 16u);
        noxtls_stm32_cryp_unlock();
        return NOXTLS_RETURN_TIMEOUT;
    }

    noxtls_stm32_aes_clear_key_regs(cfg.aes_base);
    noxtls_stm32_cryp_unlock();
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Stm32 classic ecb 1block timeout.
 * @internal
 * @param ks Parameter ks.
 * @param output Parameter output.
 * @return Operation result or status value.
 */
static NOXTLS_STM32_AES_NOINLINE noxtls_return_t noxtls_stm32_classic_ecb_1block_timeout(uint32_t ks, uint8_t *output)
{
    noxtls_stm32_classic_clear_key((uintptr_t)NOXTLS_STM32_F4_AES_BASE, ks, 0);
    noxtls_stm32_cryp_unlock();
    noxtls_secure_zero(output, 16u);
    return NOXTLS_RETURN_TIMEOUT;
}

/**
 * @brief Stm32 classic aes encrypt block.
 * @param key Parameter key.
 * @param data Parameter data.
 * @param output Parameter output.
 * @param type Parameter type.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_stm32_classic_aes_encrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type)
{
    if((key == NULL) || (data == NULL) || (output == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    /* Ultra-fast leaf path for AES-128 once CRYP clock/probe is initialized. */
    if((type == NOXTLS_AES_128_BIT) && (s_stm32_classic_cryp_state > 0)) {
        volatile uint32_t *const cryp = (volatile uint32_t *)(uintptr_t)NOXTLS_STM32_F4_AES_BASE;
        uint32_t spins = NOXTLS_STM32_AES_POLL_LIMIT;
        uint32_t w0;
        uint32_t w1;
        uint32_t w2;
        uint32_t w3;

        if(noxtls_stm32_cryp_try_lock() == 0) {
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }

        cryp[0]  = NOXTLS_STM32_AES_CR_FFLUSH;
        cryp[12] = noxtls_load_be32(&key[0]);
        cryp[13] = noxtls_load_be32(&key[4]);
        cryp[14] = noxtls_load_be32(&key[8]);
        cryp[15] = noxtls_load_be32(&key[12]);
        cryp[0]  = NOXTLS_STM32_CRYP_CR_ALGOMODE_AES_ECB |
                   NOXTLS_STM32_CRYP_CR_DATA_SWAP |
                   NOXTLS_STM32_AES_CR_EN;

        cryp[2] = noxtls_load_cryp32(&data[0]);
        cryp[2] = noxtls_load_cryp32(&data[4]);
        cryp[2] = noxtls_load_cryp32(&data[8]);
        cryp[2] = noxtls_load_cryp32(&data[12]);

        while((cryp[1] & NOXTLS_STM32_AES_SR_OFNE) == 0u) {
            spins -= 1U;
            if(spins == 0u) {
                return noxtls_stm32_classic_ecb_1block_timeout(0u, output);
            }
        }

        w0 = cryp[3];
        w1 = cryp[3];
        w2 = cryp[3];
        w3 = cryp[3];
        noxtls_store_cryp32(&output[0],  w0);
        noxtls_store_cryp32(&output[4],  w1);
        noxtls_store_cryp32(&output[8],  w2);
        noxtls_store_cryp32(&output[12], w3);

        while((cryp[1] & NOXTLS_STM32_AES_SR_BUSY) != 0u) {
            spins -= 1U;
            if(spins == 0u) {
                return noxtls_stm32_classic_ecb_1block_timeout(0u, output);
            }
        }

        cryp[0]  = 0u;
        cryp[12] = 0u;
        cryp[13] = 0u;
        cryp[14] = 0u;
        cryp[15] = 0u;
        noxtls_stm32_cryp_unlock();
        return NOXTLS_RETURN_SUCCESS;
    }

    return noxtls_stm32_classic_ecb_1block(NOXTLS_STM32_ACCEL_F4, key, data, output, type, 0);
}

/**
 * @brief Stm32 classic aes decrypt block.
 * @param key Parameter key.
 * @param data Parameter data.
 * @param output Parameter output.
 * @param type Parameter type.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_stm32_classic_aes_decrypt_block(const uint8_t *key,
                                                        const uint8_t *data,
                                                        uint8_t *output,
                                                        noxtls_aes_type_t type)
{
    return noxtls_stm32_classic_ecb_1block(NOXTLS_STM32_ACCEL_F4, key, data, output, type, 1);
}

/**
 * @brief Stm32 aes core encrypt block.
 * @param family Parameter family.
 * @param key Parameter key.
 * @param data Parameter data.
 * @param output Parameter output.
 * @param type Parameter type.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_stm32_aes_core_encrypt_block(noxtls_stm32_accel_family_t family,
                                                     const uint8_t *key,
                                                     const uint8_t *data,
                                                     uint8_t *output,
                                                     noxtls_aes_type_t type)
{
    if((family == NOXTLS_STM32_ACCEL_F2) ||
       (family == NOXTLS_STM32_ACCEL_F4) ||
       (family == NOXTLS_STM32_ACCEL_F7)) {
        return noxtls_stm32_classic_aes_encrypt_block(key, data, output, type);
    }
    if(family == NOXTLS_STM32_ACCEL_H7) {
        return noxtls_stm32_classic_ecb_1block(family, key, data, output, type, 0);
    }
    return noxtls_stm32_aes_process_blocks(family, key, data, output, 1u, type, 0);
}

/**
 * @brief Stm32 aes core decrypt block.
 * @param family Parameter family.
 * @param key Parameter key.
 * @param data Parameter data.
 * @param output Parameter output.
 * @param type Parameter type.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_stm32_aes_core_decrypt_block(noxtls_stm32_accel_family_t family,
                                                     const uint8_t *key,
                                                     const uint8_t *data,
                                                     uint8_t *output,
                                                     noxtls_aes_type_t type)
{
    if(noxtls_stm32_is_classic_cryp(family) != 0) {
        return noxtls_stm32_classic_ecb_1block(family, key, data, output, type, 1);
    }
    return noxtls_stm32_aes_process_blocks(family, key, data, output, 1u, type, 1);
}

/**
 * @brief Stm32 aes core encrypt blocks.
 * @param family Parameter family.
 * @param key Parameter key.
 * @param input Parameter input.
 * @param output Parameter output.
 * @param block_count Parameter block_count.
 * @param type Parameter type.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_stm32_aes_core_encrypt_blocks(noxtls_stm32_accel_family_t family,
                                                      const uint8_t *key,
                                                      const uint8_t *input,
                                                      uint8_t *output,
                                                      uint32_t block_count,
                                                      noxtls_aes_type_t type)
{
    return noxtls_stm32_aes_process_blocks(family, key, input, output, block_count, type, 0);
}

/**
 * @brief Ctr inc128.
 * @internal
 * @param ctr Parameter ctr.
 * @param blocks Parameter blocks.
 */
static void noxtls_ctr_inc128(uint8_t ctr[16], uint32_t blocks)
{
    uint64_t lo = ((uint64_t)noxtls_load_be32(&ctr[8]) << 32) | (uint64_t)noxtls_load_be32(&ctr[12]);
    uint64_t nlo = lo + (uint64_t)blocks;

    if(nlo < lo) {
        uint64_t hi = ((uint64_t)noxtls_load_be32(&ctr[0]) << 32) | (uint64_t)noxtls_load_be32(&ctr[4]);
        hi += 1ULL;
        noxtls_store_be32(&ctr[0], (uint32_t)(hi >> 32));
        noxtls_store_be32(&ctr[4], (uint32_t)hi);
    }
    noxtls_store_be32(&ctr[8], (uint32_t)(nlo >> 32));
    noxtls_store_be32(&ctr[12], (uint32_t)nlo);
}

/**
 * @brief Stm32 cryp ctr locked.
 * @internal
 * @param base Parameter base.
 * @param key Parameter key.
 * @param key_size_bits Parameter key_size_bits.
 * @param iv Parameter iv.
 * @param input Parameter input.
 * @param len Parameter len.
 * @param output Parameter output.
 * @return Operation result or status value.
 */
static noxtls_return_t noxtls_stm32_cryp_ctr_locked(uintptr_t base,
                                                     const uint8_t *key,
                                                     uint32_t key_size_bits,
                                                     const uint8_t iv[16],
                                                     const uint8_t *input,
                                                     uint32_t len,
                                                     uint8_t *output)
{
    uint32_t full_blocks = len / 16u;
    uint32_t tail = len & 0x0Fu;
    uint32_t w3 = noxtls_load_be32(&iv[12]);
    uint32_t max_no_wrap = (w3 == 0u) ? full_blocks : ((0xFFFFFFFFu - w3) + 1u);
    uint32_t cr_ctr = NOXTLS_STM32_CRYP_CR_ALGOMODE_AES_CTR |
                      NOXTLS_STM32_CRYP_CR_DATA_SWAP |
                      (key_size_bits << NOXTLS_STM32_AES_CR_KEYSIZE_SHIFT) |
                      NOXTLS_STM32_AES_CR_EN;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    /* Fast path: full blocks with no 32-bit IV1RR wrap and no partial tail block. */
    if((full_blocks > 0u) && (tail == 0u) && (full_blocks <= max_no_wrap)) {
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_CR_OFF) = 0u;
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_CR_OFF) = NOXTLS_STM32_AES_CR_FFLUSH;
        noxtls_stm32_classic_load_key(base, key, key_size_bits);
        noxtls_stm32_cryp_load_iv(base, iv);
        NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_CR_OFF) = cr_ctr;

        rc = noxtls_stm32_classic_xfer_blocks(base, input, output, full_blocks);
        if((rc == NOXTLS_RETURN_SUCCESS) &&
           (noxtls_stm32_aes_wait_flag_fast(base, NOXTLS_STM32_AES_SR_BUSY, 0u) == 0)) {
            rc = NOXTLS_RETURN_TIMEOUT;
        }
        return rc;
    }

    {
        uint8_t ctr[16];
        uint32_t offset = 0u;

        (void)memcpy(ctr, iv, 16u);

        while(full_blocks > 0u) {
            uint32_t cur_w3 = noxtls_load_be32(&ctr[12]);
            uint32_t cur_max = (cur_w3 == 0u) ? full_blocks : ((0xFFFFFFFFu - cur_w3) + 1u);
            uint32_t chunk = (full_blocks <= cur_max) ? full_blocks : cur_max;

            NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_CR_OFF) = 0u;
            NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_CR_OFF) = NOXTLS_STM32_AES_CR_FFLUSH;
            noxtls_stm32_classic_load_key(base, key, key_size_bits);
            noxtls_stm32_cryp_load_iv(base, ctr);
            NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_CR_OFF) = cr_ctr;

            rc = noxtls_stm32_classic_xfer_blocks(base, &input[offset], &output[offset], chunk);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                noxtls_secure_zero(ctr, sizeof(ctr));
                return rc;
            }
            offset += chunk * 16u;
            if(noxtls_stm32_aes_wait_flag_fast(base, NOXTLS_STM32_AES_SR_BUSY, 0u) == 0) {
                noxtls_secure_zero(ctr, sizeof(ctr));
                return NOXTLS_RETURN_TIMEOUT;
            }
            full_blocks -= chunk;
            if((full_blocks > 0u) || (tail > 0u)) {
                noxtls_ctr_inc128(ctr, chunk);
            }
        }

        if(tail > 0u) {
            uint8_t in_blk[16];
            uint8_t out_blk[16];

            noxtls_secure_zero(in_blk, sizeof(in_blk));
            (void)memcpy(in_blk, &input[offset], (size_t)tail);

            NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_CR_OFF) = 0u;
            NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_CR_OFF) = NOXTLS_STM32_AES_CR_FFLUSH;
            noxtls_stm32_classic_load_key(base, key, key_size_bits);
            noxtls_stm32_cryp_load_iv(base, ctr);
            NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_CR_OFF) = cr_ctr;

            rc = noxtls_stm32_classic_xfer_1block(base, in_blk, out_blk);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                if(noxtls_stm32_aes_wait_flag_fast(base, NOXTLS_STM32_AES_SR_BUSY, 0u) == 0) {
                    rc = NOXTLS_RETURN_TIMEOUT;
                } else {
                    uint32_t k;
                    for(k = 0u; k < tail; k += 1U) {
                        output[offset + k] = out_blk[k];
                    }
                }
            }
            noxtls_secure_zero(in_blk, sizeof(in_blk));
            noxtls_secure_zero(out_blk, sizeof(out_blk));
        }

        noxtls_secure_zero(ctr, sizeof(ctr));
    }
    return rc;
}

/**
 * @brief Stm32 aes core crypt mode.
 * @param family Parameter family.
 * @param mode Parameter mode.
 * @param decrypt Parameter decrypt.
 * @param key Parameter key.
 * @param type Parameter type.
 * @param iv Parameter iv.
 * @param input Parameter input.
 * @param len Parameter len.
 * @param output Parameter output.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_stm32_aes_core_crypt_mode(noxtls_stm32_accel_family_t family,
                                                  noxtls_aes_accel_mode_t mode,
                                                  uint8_t decrypt,
                                                  const uint8_t *key,
                                                  noxtls_aes_type_t type,
                                                  const uint8_t *iv,
                                                  const uint8_t *input,
                                                  uint32_t len,
                                                  uint8_t *output)
{
    noxtls_stm32_aes_family_cfg_t cfg;
    uint32_t key_bytes = 0u;
    uint32_t key_size_bits = 0u;
    noxtls_return_t rc;

    if(noxtls_stm32_is_classic_cryp(family) == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if((key == NULL) || (input == NULL) || (output == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(len == 0u) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(mode == NOXTLS_AES_ACCEL_MODE_ECB) {
        if((len & 0x0Fu) != 0u) {
            return NOXTLS_RETURN_INVALID_BLOCK_SIZE;
        }
        if(len == 16u) {
            return noxtls_stm32_classic_ecb_1block(family, key, input, output, type, (int)decrypt);
        }
        return noxtls_stm32_aes_process_blocks(family, key, input, output, len / 16u, type, (int)decrypt);
    }
    if((mode == NOXTLS_AES_ACCEL_MODE_CBC) && (decrypt != 0u) && ((len & 0x0Fu) != 0u)) {
        return NOXTLS_RETURN_INVALID_BLOCK_SIZE;
    }
    if((mode != NOXTLS_AES_ACCEL_MODE_CBC) && (mode != NOXTLS_AES_ACCEL_MODE_CTR)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if((mode == NOXTLS_AES_ACCEL_MODE_CTR) && (iv == NULL)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    rc = noxtls_stm32_aes_get_cfg(family, &cfg);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = noxtls_stm32_aes_key_size_bits(type, &key_bytes, &key_size_bits);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    (void)key_bytes;

    if(noxtls_stm32_cryp_try_lock() == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(noxtls_stm32_classic_ready_locked(family) == 0) {
        noxtls_stm32_cryp_unlock();
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    if(mode == NOXTLS_AES_ACCEL_MODE_CTR) {
        rc = noxtls_stm32_cryp_ctr_locked(cfg.aes_base, key, key_size_bits, iv, input, len, output);
    } else {
        /* CBC mode */
        NOXTLS_STM32_REG32(cfg.aes_base + NOXTLS_STM32_AES_CR_OFF) = 0u;
        NOXTLS_STM32_REG32(cfg.aes_base + NOXTLS_STM32_AES_CR_OFF) = NOXTLS_STM32_AES_CR_FFLUSH;
        noxtls_stm32_classic_load_key(cfg.aes_base, key, key_size_bits);

        if(decrypt != 0u) {
            rc = noxtls_stm32_cryp_prepare_decrypt_key(cfg.aes_base, key_size_bits);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            uint32_t full_blocks = len / 16u;
            uint32_t tail = len & 0x0Fu;
            uint32_t cr;

            noxtls_stm32_cryp_load_iv(cfg.aes_base, iv);
            cr = NOXTLS_STM32_CRYP_CR_ALGOMODE_AES_CBC |
                 NOXTLS_STM32_CRYP_CR_DATA_SWAP |
                 (key_size_bits << NOXTLS_STM32_AES_CR_KEYSIZE_SHIFT) |
                 NOXTLS_STM32_AES_CR_EN;
            if(decrypt != 0u) {
                cr |= NOXTLS_STM32_AES_CR_ALGODIR;
            }
            NOXTLS_STM32_REG32(cfg.aes_base + NOXTLS_STM32_AES_CR_OFF) = cr;

            if(full_blocks > 0u) {
                rc = noxtls_stm32_classic_xfer_blocks(cfg.aes_base, input, output, full_blocks);
            }
            if((rc == NOXTLS_RETURN_SUCCESS) && (tail > 0u)) {
                /* Preserve NoxTLS CBC encrypt zero-padding contract for partial final block. */
                uint8_t pad_blk[16];
                noxtls_secure_zero(pad_blk, sizeof(pad_blk));
                (void)memcpy(pad_blk, &input[(size_t)full_blocks * 16u], (size_t)tail);
                rc = noxtls_stm32_classic_xfer_1block(cfg.aes_base, pad_blk, &output[(size_t)full_blocks * 16u]);
                noxtls_secure_zero(pad_blk, sizeof(pad_blk));
            }
            if((rc == NOXTLS_RETURN_SUCCESS) &&
               (noxtls_stm32_aes_wait_flag_fast(cfg.aes_base, NOXTLS_STM32_AES_SR_BUSY, 0u) == 0)) {
                rc = NOXTLS_RETURN_TIMEOUT;
            }
        }
    }

    noxtls_stm32_classic_clear_key(cfg.aes_base, key_size_bits, 1);
    noxtls_stm32_cryp_unlock();
    if(rc != NOXTLS_RETURN_SUCCESS) {
        uint32_t wipe_len = (mode == NOXTLS_AES_ACCEL_MODE_CBC && decrypt == 0u)
                            ? (((len + 15u) / 16u) * 16u)
                            : len;
        noxtls_secure_zero(output, (size_t)wipe_len);
    }
    return rc;
}

/**
 * @brief Cmac dbl.
 * @internal
 * @param subkey Parameter subkey.
 */
static void noxtls_cmac_dbl(uint8_t subkey[16])
{
    uint32_t i;
    uint8_t msb = (uint8_t)(subkey[0] >> 7U);

    for(i = 0u; i < 15u; i += 1U) {
        subkey[i] = (uint8_t)(((uint32_t)subkey[i] << 1U) | ((uint32_t)subkey[i + 1u] >> 7U));
    }
    subkey[15] = (uint8_t)((uint32_t)subkey[15] << 1U);
    subkey[15] ^= (uint8_t)((uint8_t)(0u - msb) & (uint8_t)NOXTLS_STM32_CMAC_RB);
}

/**
 * @brief Stm32 aes core cmac.
 * @param family Parameter family.
 * @param key Parameter key.
 * @param type Parameter type.
 * @param msg Parameter msg.
 * @param msg_len Parameter msg_len.
 * @param mac Parameter mac.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_stm32_aes_core_cmac(noxtls_stm32_accel_family_t family,
                                            const uint8_t *key,
                                            noxtls_aes_type_t type,
                                            const uint8_t *msg,
                                            uint32_t msg_len,
                                            uint8_t *mac)
{
    noxtls_stm32_aes_family_cfg_t cfg;
    uint32_t key_bytes = 0u;
    uint32_t key_size_bits = 0u;
    uint8_t subkey[16];
    uint8_t last_blk[16];
    uint8_t zero_blk[16];
    noxtls_return_t rc;

    if(noxtls_stm32_is_classic_cryp(family) == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if((key == NULL) || (mac == NULL) || ((msg_len > 0u) && (msg == NULL))) {
        return NOXTLS_RETURN_NULL;
    }

    rc = noxtls_stm32_aes_get_cfg(family, &cfg);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = noxtls_stm32_aes_key_size_bits(type, &key_bytes, &key_size_bits);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    if(noxtls_stm32_cryp_try_lock() == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(noxtls_stm32_classic_ready_locked(family) == 0) {
        noxtls_stm32_cryp_unlock();
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    (void)key_bytes;
    noxtls_secure_zero(zero_blk, sizeof(zero_blk));

    /* Step 1: L = AES_ECB_K(0^128), then derive K1 (and K2 if incomplete). */
    NOXTLS_STM32_REG32(cfg.aes_base + NOXTLS_STM32_AES_CR_OFF) = 0u;
    NOXTLS_STM32_REG32(cfg.aes_base + NOXTLS_STM32_AES_CR_OFF) = NOXTLS_STM32_AES_CR_FFLUSH;
    noxtls_stm32_classic_load_key(cfg.aes_base, key, key_size_bits);
    NOXTLS_STM32_REG32(cfg.aes_base + NOXTLS_STM32_AES_CR_OFF) =
        NOXTLS_STM32_CRYP_CR_ALGOMODE_AES_ECB |
        NOXTLS_STM32_CRYP_CR_DATA_SWAP |
        (key_size_bits << NOXTLS_STM32_AES_CR_KEYSIZE_SHIFT) |
        NOXTLS_STM32_AES_CR_EN;

    rc = noxtls_stm32_classic_xfer_1block(cfg.aes_base, zero_blk, subkey);
    if((rc == NOXTLS_RETURN_SUCCESS) &&
       (noxtls_stm32_aes_wait_flag_fast(cfg.aes_base, NOXTLS_STM32_AES_SR_BUSY, 0u) == 0)) {
        rc = NOXTLS_RETURN_TIMEOUT;
    }

    if(rc == NOXTLS_RETURN_SUCCESS) {
        uint32_t n_blocks;
        uint32_t complete;
        uint32_t b;

        if(msg_len == 0u) {
            n_blocks = 1u;
            complete = 0u;
        } else {
            n_blocks = (msg_len + 15u) / 16u;
            complete = ((msg_len & 0x0Fu) == 0u) ? 1u : 0u;
        }

        noxtls_cmac_dbl(subkey); /* K1 */
        if(complete != 0u) {
            (void)memcpy(last_blk, &msg[(size_t)(n_blocks - 1u) * 16u], 16u);
        } else {
            uint32_t rem = msg_len - ((n_blocks - 1u) * 16u);
            noxtls_cmac_dbl(subkey); /* K2 */
            noxtls_secure_zero(last_blk, sizeof(last_blk));
            if(rem > 0u) {
                (void)memcpy(last_blk, &msg[(size_t)(n_blocks - 1u) * 16u], (size_t)rem);
            }
            last_blk[rem] = 0x80u;
        }
        for(b = 0u; b < 16u; b += 1U) {
            last_blk[b] ^= subkey[b];
        }

        /* Step 2: CBC-MAC with IV=0 over blocks 0..n_blocks-2, then last_blk. Key stays loaded. */
        NOXTLS_STM32_REG32(cfg.aes_base + NOXTLS_STM32_AES_CR_OFF) = 0u;
        NOXTLS_STM32_REG32(cfg.aes_base + NOXTLS_STM32_AES_CR_OFF) = NOXTLS_STM32_AES_CR_FFLUSH;
        noxtls_stm32_cryp_load_iv(cfg.aes_base, NULL);
        NOXTLS_STM32_REG32(cfg.aes_base + NOXTLS_STM32_AES_CR_OFF) =
            NOXTLS_STM32_CRYP_CR_ALGOMODE_AES_CBC |
            NOXTLS_STM32_CRYP_CR_DATA_SWAP |
            (key_size_bits << NOXTLS_STM32_AES_CR_KEYSIZE_SHIFT) |
            NOXTLS_STM32_AES_CR_EN;

        for(b = 0u; b + 1u < n_blocks; b += 1U) {
            rc = noxtls_stm32_cryp_feed_sink_block(cfg.aes_base, &msg[(size_t)b * 16u], NULL);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                break;
            }
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_stm32_cryp_feed_sink_block(cfg.aes_base, last_blk, mac);
        }
        if((rc == NOXTLS_RETURN_SUCCESS) &&
           (noxtls_stm32_aes_wait_flag_fast(cfg.aes_base, NOXTLS_STM32_AES_SR_BUSY, 0u) == 0)) {
            rc = NOXTLS_RETURN_TIMEOUT;
        }
    }

    noxtls_stm32_classic_clear_key(cfg.aes_base, key_size_bits, 1);
    noxtls_stm32_cryp_unlock();
    noxtls_secure_zero(subkey, sizeof(subkey));
    noxtls_secure_zero(last_blk, sizeof(last_blk));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(mac, 16u);
    }
    return rc;
}

/* Bulk CRYP CBC-MAC helper for AES-CCM (caller holds CRYP lock & key loaded). */
/**
 * @brief Stm32 ccm cbcmac locked.
 * @internal
 * @param base Parameter base.
 * @param key_size_bits Parameter key_size_bits.
 * @param b0 Parameter b0.
 * @param aad Parameter aad.
 * @param aad_len Parameter aad_len.
 * @param pt Parameter pt.
 * @param pt_len Parameter pt_len.
 * @param mac_out Parameter mac_out.
 * @return Operation result or status value.
 */
static noxtls_return_t noxtls_stm32_ccm_cbcmac_locked(uintptr_t base,
                                                       uint32_t key_size_bits,
                                                       const uint8_t b0[16],
                                                       const uint8_t *aad,
                                                       uint32_t aad_len,
                                                       const uint8_t *pt,
                                                       uint32_t pt_len,
                                                       uint8_t mac_out[16])
{
    uint8_t blk[16];
    uint32_t off;
    noxtls_return_t rc;

    NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_CR_OFF) = 0u;
    NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_CR_OFF) = NOXTLS_STM32_AES_CR_FFLUSH;
    noxtls_stm32_cryp_load_iv(base, NULL);
    NOXTLS_STM32_REG32(base + NOXTLS_STM32_AES_CR_OFF) =
        NOXTLS_STM32_CRYP_CR_ALGOMODE_AES_CBC |
        NOXTLS_STM32_CRYP_CR_DATA_SWAP |
        (key_size_bits << NOXTLS_STM32_AES_CR_KEYSIZE_SHIFT) |
        NOXTLS_STM32_AES_CR_EN;

    rc = noxtls_stm32_cryp_feed_sink_block(base, b0, mac_out);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    if(aad_len > 0u) {
        uint32_t hdr_len;
        uint32_t pos = 0u;
        uint32_t take;

        noxtls_secure_zero(blk, sizeof(blk));
        if(aad_len < 0xFF00u) {
            blk[0] = (uint8_t)(aad_len >> 8);
            blk[1] = (uint8_t)(aad_len & 0xFFu);
            hdr_len = 2u;
        } else {
            blk[0] = 0xFFu;
            blk[1] = 0xFEu;
            noxtls_store_be32(&blk[2], aad_len);
            hdr_len = 6u;
        }
        take = 16u - hdr_len;
        if(take > aad_len) {
            take = aad_len;
        }
        (void)memcpy(&blk[hdr_len], aad, (size_t)take);
        pos = take;
        rc = noxtls_stm32_cryp_feed_sink_block(base, blk, mac_out);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(blk, sizeof(blk));
            return rc;
        }
        while((pos + 16u) <= aad_len) {
            rc = noxtls_stm32_cryp_feed_sink_block(base, &aad[pos], mac_out);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                noxtls_secure_zero(blk, sizeof(blk));
                return rc;
            }
            pos += 16u;
        }
        if(pos < aad_len) {
            noxtls_secure_zero(blk, sizeof(blk));
            (void)memcpy(blk, &aad[pos], (size_t)(aad_len - pos));
            rc = noxtls_stm32_cryp_feed_sink_block(base, blk, mac_out);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                noxtls_secure_zero(blk, sizeof(blk));
                return rc;
            }
        }
    }

    off = 0u;
    while((off + 16u) <= pt_len) {
        rc = noxtls_stm32_cryp_feed_sink_block(base, &pt[off], mac_out);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(blk, sizeof(blk));
            return rc;
        }
        off += 16u;
    }
    if(off < pt_len) {
        noxtls_secure_zero(blk, sizeof(blk));
        (void)memcpy(blk, &pt[off], (size_t)(pt_len - off));
        rc = noxtls_stm32_cryp_feed_sink_block(base, blk, mac_out);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(blk, sizeof(blk));
            return rc;
        }
    }

    noxtls_secure_zero(blk, sizeof(blk));
    if(noxtls_stm32_aes_wait_flag(base, NOXTLS_STM32_AES_SR_BUSY, 0u) == 0) {
        return NOXTLS_RETURN_TIMEOUT;
    }
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_stm32_aes_core_ccm(noxtls_stm32_accel_family_t family,
                                           uint8_t decrypt,
                                           const uint8_t *key,
                                           noxtls_aes_type_t type,
                                           const uint8_t *nonce,
                                           uint32_t nonce_len,
                                           const uint8_t *aad,
                                           uint32_t aad_len,
                                           const uint8_t *input,
                                           uint32_t len,
                                           uint8_t *output,
                                           uint8_t *tag,
                                           uint32_t tag_len)
{
    noxtls_stm32_aes_family_cfg_t cfg;
    uint32_t key_bytes = 0u;
    uint32_t key_size_bits = 0u;
    uint32_t l_val;
    uint8_t b0[16];
    uint8_t ctr0[16];
    uint8_t ctr1[16];
    uint8_t s0[16];
    uint8_t mac_state[16] = {0u};
    uint8_t calc_tag[16] = {0u};
    uint32_t i;
    noxtls_return_t rc;

    if(noxtls_stm32_is_classic_cryp(family) == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if((key == NULL) || (nonce == NULL) || (tag == NULL) ||
       ((len > 0u) && ((input == NULL) || (output == NULL))) ||
       ((aad_len > 0u) && (aad == NULL))) {
        return NOXTLS_RETURN_NULL;
    }
    if((nonce_len < 7u) || (nonce_len > 13u) ||
       (tag_len < 4u) || (tag_len > 16u) || ((tag_len & 1u) != 0u)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    l_val = 15u - nonce_len;
    if((l_val < 4u) && (len >= (1u << (l_val * 8u)))) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    rc = noxtls_stm32_aes_get_cfg(family, &cfg);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = noxtls_stm32_aes_key_size_bits(type, &key_bytes, &key_size_bits);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    /* Format B0, CTR0 (counter=0 for tag mask S0), and CTR1 (counter=1 for payload). */
    noxtls_secure_zero(b0, sizeof(b0));
    noxtls_secure_zero(ctr0, sizeof(ctr0));
    b0[0] = (uint8_t)(((aad_len > 0u) ? 0x40u : 0x00u) |
                      (((tag_len - 2u) / 2u) << 3) |
                      (l_val - 1u));
    (void)memcpy(&b0[1], nonce, (size_t)nonce_len);
    {
        uint32_t q = len;
        for(i = 0u; i < l_val; i += 1U) {
            b0[15u - i] = (uint8_t)(q & 0xFFu);
            q >>= 8U;
        }
    }
    ctr0[0] = (uint8_t)(l_val - 1u);
    (void)memcpy(&ctr0[1], nonce, (size_t)nonce_len);
    (void)memcpy(ctr1, ctr0, 16u);
    ctr1[15] = 1u;

    if(noxtls_stm32_cryp_try_lock() == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(noxtls_stm32_classic_ready_locked(family) == 0) {
        noxtls_stm32_cryp_unlock();
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    (void)key_bytes;

    /* Load key once for S0 = E_K(CTR0) and CBC-MAC. */
    NOXTLS_STM32_REG32(cfg.aes_base + NOXTLS_STM32_AES_CR_OFF) = 0u;
    NOXTLS_STM32_REG32(cfg.aes_base + NOXTLS_STM32_AES_CR_OFF) = NOXTLS_STM32_AES_CR_FFLUSH;
    noxtls_stm32_classic_load_key(cfg.aes_base, key, key_size_bits);
    NOXTLS_STM32_REG32(cfg.aes_base + NOXTLS_STM32_AES_CR_OFF) =
        NOXTLS_STM32_CRYP_CR_ALGOMODE_AES_ECB |
        NOXTLS_STM32_CRYP_CR_DATA_SWAP |
        (key_size_bits << NOXTLS_STM32_AES_CR_KEYSIZE_SHIFT) |
        NOXTLS_STM32_AES_CR_EN;
    rc = noxtls_stm32_classic_xfer_1block(cfg.aes_base, ctr0, s0);
    if((rc == NOXTLS_RETURN_SUCCESS) &&
       (noxtls_stm32_aes_wait_flag_fast(cfg.aes_base, NOXTLS_STM32_AES_SR_BUSY, 0u) == 0)) {
        rc = NOXTLS_RETURN_TIMEOUT;
    }

    if(rc == NOXTLS_RETURN_SUCCESS) {
        if(decrypt == 0u) {
            /* Encrypt: CBC-MAC over plaintext, then CTR encrypt payload. */
            rc = noxtls_stm32_ccm_cbcmac_locked(cfg.aes_base, key_size_bits, b0, aad, aad_len, input, len, mac_state);
            if((rc == NOXTLS_RETURN_SUCCESS) && (len > 0u)) {
                rc = noxtls_stm32_cryp_ctr_locked(cfg.aes_base, key, key_size_bits, ctr1, input, len, output);
            }
            if(rc == NOXTLS_RETURN_SUCCESS) {
                for(i = 0u; i < tag_len; i += 1U) {
                    tag[i] = (uint8_t)(mac_state[i] ^ s0[i]);
                }
            }
        } else {
            /* Decrypt: CTR decrypt payload first, then CBC-MAC over recovered plaintext. */
            if(len > 0u) {
                rc = noxtls_stm32_cryp_ctr_locked(cfg.aes_base, key, key_size_bits, ctr1, input, len, output);
            }
            if(rc == NOXTLS_RETURN_SUCCESS) {
                noxtls_stm32_classic_load_key(cfg.aes_base, key, key_size_bits);
                rc = noxtls_stm32_ccm_cbcmac_locked(cfg.aes_base, key_size_bits, b0, aad, aad_len, output, len, mac_state);
            }
            if(rc == NOXTLS_RETURN_SUCCESS) {
                for(i = 0u; i < tag_len; i += 1U) {
                    calc_tag[i] = (uint8_t)(mac_state[i] ^ s0[i]);
                }
                if(noxtls_ct_memcmp(tag, calc_tag, (size_t)tag_len) != 0) {
                    if(len > 0u) {
                        noxtls_secure_zero(output, (size_t)len);
                    }
                    rc = NOXTLS_RETURN_BAD_DATA;
                }
            }
        }
    }

    noxtls_stm32_classic_clear_key(cfg.aes_base, key_size_bits, 1);
    noxtls_stm32_cryp_unlock();
    noxtls_secure_zero(b0, sizeof(b0));
    noxtls_secure_zero(ctr0, sizeof(ctr0));
    noxtls_secure_zero(ctr1, sizeof(ctr1));
    noxtls_secure_zero(s0, sizeof(s0));
    noxtls_secure_zero(mac_state, sizeof(mac_state));
    noxtls_secure_zero(calc_tag, sizeof(calc_tag));

    if((rc != NOXTLS_RETURN_SUCCESS) && (rc != NOXTLS_RETURN_BAD_DATA) && (len > 0u)) {
        noxtls_secure_zero(output, (size_t)len);
    }
    return rc;
}
