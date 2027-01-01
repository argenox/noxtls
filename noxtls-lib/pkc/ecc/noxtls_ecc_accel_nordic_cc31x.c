/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File: noxtls_ecc_accel_nordic_cc31x.c
* Summary: Clean-room Nordic CryptoCell 31x PKA backend (P-256 4-bit signed
*          Booth windowed scalar multiply + RSA/DH MOD_EXP).
*
* This driver uses only the published CC310/CC312 register contract. It does
* not link, embed, or derive code from Nordic's binary CryptoCell distribution.
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "drbg/noxtls_drbg.h"
#include "noxtls_bn_platform.h"
#include "noxtls_common.h"
#include "noxtls_ct.h"
#include "noxtls_ecc.h"

#if defined(NOXTLS_NRF52840_CC310_ECC) && NOXTLS_NRF52840_CC310_ECC
#define CC312_WRAPPER_BASE             ((uintptr_t)0x5002a000u)
#define CC312_ENGINE_BASE              ((uintptr_t)0x5002b000u)
#define CC312_PKA_SRAM_WORDS           512u   /* 2 KiB PKA SRAM on CC310 */
#define CC312_MODEXP_MAX_BITS          2048u  /* RSA-2048 / RSA-4096 CRT factors */
#else
#define CC312_WRAPPER_BASE             ((uintptr_t)0x50844000u)
#define CC312_ENGINE_BASE              ((uintptr_t)0x50845000u)
#define CC312_PKA_SRAM_WORDS           1024u  /* 4 KiB PKA SRAM on CC312 */
#define CC312_MODEXP_MAX_BITS          3072u  /* RSA-3072 / RSA-4096 CRT factors */
#endif
#define CC312_WRAPPER_ENABLE_OFF       0x500u

#define CC312_PKA_MAP_OFF              0x000u
#define CC312_PKA_OPCODE_OFF           0x080u
#define CC312_PKA_SPECIAL_MAP_OFF      0x084u
#define CC312_PKA_STATUS_OFF           0x088u
#define CC312_PKA_RESET_OFF            0x08cu
#define CC312_PKA_L0_OFF               0x090u
#define CC312_PKA_L1_OFF               0x094u
#define CC312_PKA_PIPE_READY_OFF       0x0b0u
#define CC312_PKA_DONE_OFF             0x0b4u
#define CC312_PKA_SRAM_ADDR_OFF        0x0d4u
#define CC312_PKA_SRAM_WDATA_OFF       0x0d8u
#define CC312_PKA_SRAM_RDATA_OFF       0x0dcu
#define CC312_PKA_SRAM_RADDR_OFF       0x0e4u
#define CC312_PKA_CLOCK_OFF            0x81cu

#define CC312_PKA_REGISTER_BYTES       48u
#define CC312_PKA_REGISTER_WORDS       (CC312_PKA_REGISTER_BYTES / 4u)
#define CC312_PKA_REGISTER_COUNT       32u
#define CC312_PKA_TIMEOUT_SPINS        3000000u
#define CC312_PKA_STATUS_ZERO          (1u << 12)

#define CC312_OP_MOD_ADD               0x06u
#define CC312_OP_MOD_SUB               0x07u
#define CC312_OP_AND                   0x08u
#define CC312_OP_XOR_COMPARE           0x0au
#define CC312_OP_MOD_MUL               0x11u
#define CC312_OP_MOD_EXP               0x13u
#define CC312_OP_MOD_INV               0x15u

#define CC312_REG_N                    0u
#define CC312_REG_NP                   1u
#define CC312_REG_N_MASK               2u
#define CC312_REG_PX                   3u
#define CC312_REG_PY                   4u
#define CC312_REG_RX                   5u
#define CC312_REG_RY                   6u
#define CC312_REG_RZ                   7u
#define CC312_REG_DX                   8u
#define CC312_REG_DY                   9u
#define CC312_REG_DZ                   10u
#define CC312_REG_AX                   11u
#define CC312_REG_AY                   12u
#define CC312_REG_AZ                   13u
#define CC312_REG_B                    14u
#define CC312_REG_B3                   15u
#define CC312_REG_T0                   16u
#define CC312_REG_T1                   17u
#define CC312_REG_T2                   18u
#define CC312_REG_T3                   19u
#define CC312_REG_T4                   20u
#define CC312_REG_T5                   21u
#define CC312_REG_T6                   22u
#define CC312_REG_T7                   23u
#define CC312_REG_T8                   24u
#define CC312_REG_ZINV                 25u
#define CC312_REG_P_MINUS_2            26u
#define CC312_REG_ZERO                 27u
#define CC312_REG_A_SCRATCH            29u
#define CC312_REG_TEMP0                30u
#define CC312_REG_TEMP1                31u

/* Dedicated register slots for standalone MOD_EXP / MOD_MUL / MOD_INV / RSA CRT. */
#define CC312_ME_REG_N                 0u
#define CC312_ME_REG_NP                1u
#define CC312_ME_REG_BASE              2u
#define CC312_ME_REG_EXP               3u
#define CC312_ME_REG_RES               4u
#define CC312_ME_REG_AUX               5u

#define CC312_P256_BYTES               32u
#define CC312_P256_WORDS               8u
#define CC312_BLINDED_SCALAR_WORDS     9u
#define CC312_BOOTH_TABLE_SIZE         8u     /* Affine multiples 1P..8P */
#define CC312_BOOTH_WINDOWS            72u    /* 72 * 4 = 288 bits (bit 287 == 0) */

#define CC312_MODEXP_MIN_BITS          128u
#define CC312_MODEXP_NP_WORDS          4u     /* 72-bit Barrett tag, 64-bit aligned */
#define CC312_MODEXP_EXTRA_WORDS       4u     /* 128-bit PKA overflow headroom */
#define CC312_MODEXP_MAX_OP_WORDS      (CC312_MODEXP_MAX_BITS / 32u)
#define CC312_MODEXP_MAX_REG_WORDS     (CC312_MODEXP_MAX_OP_WORDS + CC312_MODEXP_EXTRA_WORDS)

/* On Cortex-M4/M33 with Thumb-2 UMAAL Montgomery P-256 (13.8 ms k*G, 23.5 ms
 * k*Q, ~24 ms verify), software P-256 outperforms CC310/CC312 PKA (38.7 ms)
 * while CC31x PKA still accelerates RSA-2048 MOD_EXP (258 ms / 4.56 ms).
 * Keep the full PKA ECC path active under NOXTLS_CC31X_HOST_MOCK for unit tests. */
#if (!defined(NOXTLS_CC31X_HOST_MOCK) || !NOXTLS_CC31X_HOST_MOCK) && \
    defined(NOXTLS_ECC_P256_FAST) && NOXTLS_ECC_P256_FAST && \
    defined(NOXTLS_ECC_P256_ASM) && NOXTLS_ECC_P256_ASM && \
    defined(__ARM_FEATURE_DSP)
#define CC31X_DELEGATE_P256_TO_SW      1
#else
#define CC31X_DELEGATE_P256_TO_SW      0
#endif

#if defined(NOXTLS_CC31X_HOST_MOCK) && NOXTLS_CC31X_HOST_MOCK
extern uint32_t noxtls_cc31x_mock_read(uint32_t offset);
extern void noxtls_cc31x_mock_write(uint32_t offset, uint32_t val);
extern void noxtls_cc31x_mock_wrapper_enable(uint32_t val);

/**
 * @internal
 * @brief CC312 PKA MMIO read.
 * @param offset Offset parameter.
 * @return Computed result or status value.
 */
static uint32_t cc312_mmio_read(uint32_t offset)
{
    return noxtls_cc31x_mock_read(offset);
}

/**
 * @internal
 * @brief CC312 PKA MMIO write.
 * @param offset Offset parameter.
 * @param val Val parameter.
 */
static void cc312_mmio_write(uint32_t offset, uint32_t val)
{
    noxtls_cc31x_mock_write(offset, val);
}

/**
 * @internal
 * @brief CC312 PKA wrapper enable.
 * @param val Val parameter.
 */
static void cc312_wrapper_enable(uint32_t val)
{
    noxtls_cc31x_mock_wrapper_enable(val);
}
#else
/**
 * @internal
 * @brief CC312 PKA MMIO read.
 * @param offset Offset parameter.
 * @return Computed result or status value.
 */
static inline uint32_t cc312_mmio_read(uint32_t offset)
{
    return *(volatile uint32_t *)(CC312_ENGINE_BASE + (uintptr_t)offset);
}

/**
 * @internal
 * @brief CC312 PKA MMIO write.
 * @param offset Offset parameter.
 * @param val Val parameter.
 */
static inline void cc312_mmio_write(uint32_t offset, uint32_t val)
{
    *(volatile uint32_t *)(CC312_ENGINE_BASE + (uintptr_t)offset) = val;
}

/**
 * @internal
 * @brief CC312 PKA wrapper enable.
 * @param val Val parameter.
 */
static inline void cc312_wrapper_enable(uint32_t val)
{
    *(volatile uint32_t *)(CC312_WRAPPER_BASE + CC312_WRAPPER_ENABLE_OFF) = val;
}
#endif

#if !CC31X_DELEGATE_P256_TO_SW
static const uint8_t s_p256_prime[CC312_P256_BYTES] = {
    0xffu,0xffu,0xffu,0xffu,0x00u,0x00u,0x00u,0x01u,
    0x00u,0x00u,0x00u,0x00u,0x00u,0x00u,0x00u,0x00u,
    0x00u,0x00u,0x00u,0x00u,0xffu,0xffu,0xffu,0xffu,
    0xffu,0xffu,0xffu,0xffu,0xffu,0xffu,0xffu,0xffu
};

/* secp256r1 prime modulus, least-significant 32-bit word first. */
static const uint32_t s_p256_prime_le[CC312_P256_WORDS] = {
    0xffffffffu, 0xffffffffu, 0xffffffffu, 0x00000000u,
    0x00000000u, 0x00000000u, 0x00000001u, 0xffffffffu
};

static const uint8_t s_p256_b[CC312_P256_BYTES] = {
    0x5au,0xc6u,0x35u,0xd8u,0xaau,0x3au,0x93u,0xe7u,
    0xb3u,0xebu,0xbdu,0x55u,0x76u,0x98u,0x86u,0xbcu,
    0x65u,0x1du,0x06u,0xb0u,0xccu,0x53u,0xb0u,0xf6u,
    0x3bu,0xceu,0x3cu,0x3eu,0x27u,0xd2u,0x60u,0x4bu
};

static const uint8_t s_p256_p_minus_2[CC312_P256_BYTES] = {
    0xffu,0xffu,0xffu,0xffu,0x00u,0x00u,0x00u,0x01u,
    0x00u,0x00u,0x00u,0x00u,0x00u,0x00u,0x00u,0x00u,
    0x00u,0x00u,0x00u,0x00u,0xffu,0xffu,0xffu,0xffu,
    0xffu,0xffu,0xffu,0xffu,0xffu,0xffu,0xffu,0xfdu
};

/* secp256r1 group order, least-significant word first. */
static const uint32_t s_p256_order_le[CC312_P256_WORDS] = {
    0xfc632551u,0xf3b9cac2u,0xa7179e84u,0xbce6faadu,
    0xffffffffu,0xffffffffu,0x00000000u,0xffffffffu
};

/* floor(2^327 / p), least-significant word first. */
static const uint32_t s_p256_barrett_np[3] = {
    0xffffffffu, 0x0000007fu, 0x00000080u
};
#endif /* !CC31X_DELEGATE_P256_TO_SW */

#if defined(NOXTLS_FEATURE_CC31X_DMA_ACCEL) && NOXTLS_FEATURE_CC31X_DMA_ACCEL
/* Shared ownership lock provided by noxtls_cc31x_dma.c when DMA accel is enabled. */
extern int noxtls_nordic_crypto_try_acquire(void);
extern void noxtls_nordic_crypto_release(void);
#else
static volatile uint32_t s_cc312_lock;
#endif
static uint32_t s_cc312_ready;
static uint32_t s_cc312_operations;
static uint32_t s_cc312_modexp_operations;
static uint32_t s_cc312_fallbacks;
static int32_t s_cc312_last_rc = NOXTLS_RETURN_NOT_SUPPORTED;
static uint32_t s_cc312_last_status;
static uint32_t s_cc312_last_stage;
static uint32_t s_cc312_input_echo_ok;
static uint32_t s_cc312_fault;

#if !defined(NOXTLS_FEATURE_CC31X_DMA_ACCEL) || !NOXTLS_FEATURE_CC31X_DMA_ACCEL
/* Shared with the BlueNox CC312 entropy path through weak platform hooks. */
/**
 * @brief Nordic crypto try acquire.
 * @return Computed result or status value.
 */
int noxtls_nordic_crypto_try_acquire(void)
{
#if defined(__GNUC__) || defined(__clang__)
    return __atomic_exchange_n(&s_cc312_lock, 1u, __ATOMIC_ACQUIRE) == 0u;
#else
    if(s_cc312_lock != 0u) {
        return 0;
    }
    s_cc312_lock = 1u;
    return 1;
#endif
}

/**
 * @brief Nordic crypto release.
 */
void noxtls_nordic_crypto_release(void)
{
#if defined(__GNUC__) || defined(__clang__)
    __atomic_store_n(&s_cc312_lock, 0u, __ATOMIC_RELEASE);
#else
    s_cc312_lock = 0u;
#endif
}
#endif

/**
 * @internal
 * @brief CC312 PKA wait.
 * @param offset Offset parameter.
 * @return Computed result or status value.
 */
static int cc312_wait(uint32_t offset)
{
    uint32_t spin;
    for(spin = 0u; spin < CC312_PKA_TIMEOUT_SPINS; ++spin) {
        if(cc312_mmio_read(offset) != 0u) {
            return 1;
        }
    }
    s_cc312_fault = 1u;
    return 0;
}

/**
 * @internal
 * @brief CC312 PKA opcode.
 * @param op Op parameter.
 * @param a A parameter.
 * @param b B parameter.
 * @param result Output result.
 * @param length_id Length id parameter.
 * @param discard Discard parameter.
 * @return Computed result or status value.
 */
static uint32_t cc312_opcode(uint32_t op, uint32_t a, uint32_t b,
                             uint32_t result, uint32_t length_id,
                             uint32_t discard)
{
    return ((op & 0x1fu) << 27) | ((length_id & 7u) << 24) |
           ((a & 0x1fu) << 18) | ((b & 0x1fu) << 12) |
           ((discard & 1u) << 11) | ((result & 0x1fu) << 6);
}

/**
 * @internal
 * @brief CC312 PKA submit.
 * @param op Op parameter.
 * @param a A parameter.
 * @param b B parameter.
 * @param result Output result.
 * @param length_id Length id parameter.
 */
static void cc312_submit(uint32_t op, uint32_t a, uint32_t b,
                         uint32_t result, uint32_t length_id)
{
    if(s_cc312_fault != 0u || !cc312_wait(CC312_PKA_PIPE_READY_OFF)) {
        return;
    }
    cc312_mmio_write(CC312_PKA_OPCODE_OFF, cc312_opcode(op, a, b, result, length_id, 0u));
}

#if !CC31X_DELEGATE_P256_TO_SW
/**
 * @internal
 * @brief CC312 PKA mod add.
 * @param a A parameter.
 * @param b B parameter.
 * @param result Output result.
 */
static void cc312_mod_add(uint32_t a, uint32_t b, uint32_t result)
{
    cc312_submit(CC312_OP_MOD_ADD, a, b, result, 1u);
}

/**
 * @internal
 * @brief CC312 PKA mod sub.
 * @param a A parameter.
 * @param b B parameter.
 * @param result Output result.
 */
static void cc312_mod_sub(uint32_t a, uint32_t b, uint32_t result)
{
    cc312_submit(CC312_OP_MOD_SUB, a, b, result, 1u);
}

/**
 * @internal
 * @brief CC312 PKA mod mul.
 * @param a A parameter.
 * @param b B parameter.
 * @param result Output result.
 */
static void cc312_mod_mul(uint32_t a, uint32_t b, uint32_t result)
{
    cc312_submit(CC312_OP_MOD_MUL, a, b, result, 0u);
    /* Exact-modulus operations may leave undefined overflow-area bits in the
     * wider physical register.  Clear them before the value is reused by an
     * extended-length ALU operation or comparison. */
    cc312_submit(CC312_OP_AND, result, CC312_REG_N_MASK, result, 1u);
}

/**
 * @internal
 * @brief CC312 PKA mod exp.
 * @param base Base parameter.
 * @param exponent Exponent parameter.
 * @param result Output result.
 */
static void cc312_mod_exp(uint32_t base, uint32_t exponent, uint32_t result)
{
    cc312_submit(CC312_OP_MOD_EXP, base, exponent, result, 0u);
    cc312_submit(CC312_OP_AND, result, CC312_REG_N_MASK, result, 1u);
}

/**
 * @internal
 * @brief CC312 PKA mul a.
 * @param input Input parameter.
 * @param result Output result.
 */
static void cc312_mul_a(uint32_t input, uint32_t result)
{
    uint32_t doubled = result;

    /* P-256 has a = -3. */
    if(input == result) {
        doubled = CC312_REG_A_SCRATCH;
    }
    cc312_mod_add(input, input, doubled);
    cc312_mod_add(doubled, input, result);
    cc312_mod_sub(CC312_REG_ZERO, result, result);
}
#endif /* !CC31X_DELEGATE_P256_TO_SW */

/**
 * @internal
 * @brief CC312 PKA map.
 * @param reg Reg parameter.
 * @return Computed result or status value.
 */
static uint32_t cc312_map(uint32_t reg)
{
    return cc312_mmio_read(CC312_PKA_MAP_OFF + reg * 4u);
}

#if !CC31X_DELEGATE_P256_TO_SW
/**
 * @internal
 * @brief CC312 PKA SRAM write words.
 * @param address Address parameter.
 * @param words Words input.
 * @param count Count parameter.
 */
static void cc312_sram_write_words(uint32_t address,
                                   const uint32_t *words, uint32_t count)
{
    uint32_t i;
    if(!cc312_wait(CC312_PKA_DONE_OFF)) {
        return;
    }
    cc312_mmio_write(CC312_PKA_SRAM_ADDR_OFF, address);
    if(!cc312_wait(CC312_PKA_DONE_OFF)) {
        return;
    }
    for(i = 0u; i < count; ++i) {
        cc312_mmio_write(CC312_PKA_SRAM_WDATA_OFF, (words != NULL) ? words[i] : 0u);
        if(!cc312_wait(CC312_PKA_DONE_OFF)) {
            return;
        }
    }
}
#endif /* !CC31X_DELEGATE_P256_TO_SW */

/**
 * @internal
 * @brief CC312 PKA SRAM write padded.
 * @param address Address parameter.
 * @param words Words input.
 * @param count Count parameter.
 * @param total_words Total words.
 */
static void cc312_sram_write_padded(uint32_t address,
                                    const uint32_t *words,
                                    uint32_t count,
                                    uint32_t total_words)
{
    uint32_t i;
    if(!cc312_wait(CC312_PKA_DONE_OFF)) {
        return;
    }
    cc312_mmio_write(CC312_PKA_SRAM_ADDR_OFF, address);
    for(i = 0u; i < total_words; ++i) {
        uint32_t w = (words != NULL && i < count) ? words[i] : 0u;
        cc312_mmio_write(CC312_PKA_SRAM_WDATA_OFF, w);
    }
    (void)cc312_wait(CC312_PKA_DONE_OFF);
}

#if !CC31X_DELEGATE_P256_TO_SW
/**
 * @internal
 * @brief CC312 PKA write little-endian.
 * @param reg Reg parameter.
 * @param words Words input.
 * @param count Count parameter.
 */
static void cc312_write_le(uint32_t reg, const uint32_t *words, uint32_t count)
{
    uint32_t padded[CC312_PKA_REGISTER_WORDS];
    uint32_t i;
    memset(padded, 0, sizeof(padded));
    for(i = 0u; i < count && i < CC312_PKA_REGISTER_WORDS; ++i) {
        padded[i] = words[i];
    }
    cc312_sram_write_words(cc312_map(reg), padded, CC312_PKA_REGISTER_WORDS);
    noxtls_secure_zero(padded, sizeof(padded));
}
#endif /* !CC31X_DELEGATE_P256_TO_SW */

/**
 * @internal
 * @brief CC312 PKA read little-endian.
 * @param reg Reg parameter.
 * @param words Words parameter.
 * @param count Count parameter.
 */
static void cc312_read_le(uint32_t reg, uint32_t *words, uint32_t count)
{
    uint32_t i;
    if(!cc312_wait(CC312_PKA_DONE_OFF)) {
        return;
    }
    cc312_mmio_write(CC312_PKA_SRAM_RADDR_OFF, cc312_map(reg));
    if(!cc312_wait(CC312_PKA_DONE_OFF)) {
        return;
    }
    for(i = 0u; i < count; ++i) {
        words[i] = cc312_mmio_read(CC312_PKA_SRAM_RDATA_OFF);
    }
}

/**
 * @internal
 * @brief CC312 PKA big-endian to little-endian words.
 * @param words Words parameter.
 * @param word_count Word count.
 * @param be Big-endian input.
 * @param be_len Big-endian len in bytes.
 */
static void cc312_be_to_le_words(uint32_t *words, uint32_t word_count,
                                 const uint8_t *be, uint32_t be_len)
{
    uint32_t i;
    memset(words, 0, (size_t)word_count * sizeof(uint32_t));
    for(i = 0u; i < be_len; ++i) {
        uint32_t byte_pos = be_len - 1u - i;
        uint32_t word_idx = byte_pos >> 2;
        uint32_t shift = (byte_pos & 3u) << 3;
        if(word_idx < word_count) {
            words[word_idx] |= ((uint32_t)be[i]) << shift;
        }
    }
}

/**
 * @internal
 * @brief CC312 PKA little-endian words to big-endian.
 * @param be Big-endian parameter.
 * @param be_len Big-endian len in bytes.
 * @param words Words input.
 * @param word_count Word count.
 */
static void cc312_le_words_to_be(uint8_t *be, uint32_t be_len,
                                 const uint32_t *words, uint32_t word_count)
{
    uint32_t i;
    memset(be, 0, (size_t)be_len);
    for(i = 0u; i < be_len; ++i) {
        uint32_t byte_pos = be_len - 1u - i;
        uint32_t word_idx = byte_pos >> 2;
        uint32_t shift = (byte_pos & 3u) << 3;
        if(word_idx < word_count) {
            be[i] = (uint8_t)((words[word_idx] >> shift) & 0xffu);
        }
    }
}

#if !CC31X_DELEGATE_P256_TO_SW
/**
 * @internal
 * @brief CC312 PKA write big-endian.
 * @param reg Reg parameter.
 * @param value Value input.
 */
static void cc312_write_be(uint32_t reg, const uint8_t value[CC312_P256_BYTES])
{
    uint32_t words[CC312_P256_WORDS];
    cc312_be_to_le_words(words, CC312_P256_WORDS, value, CC312_P256_BYTES);
    cc312_write_le(reg, words, CC312_P256_WORDS);
    noxtls_secure_zero(words, sizeof(words));
}

/**
 * @internal
 * @brief CC312 PKA read big-endian.
 * @param reg Reg parameter.
 * @param value Value parameter.
 */
static void cc312_read_be(uint32_t reg, uint8_t value[CC312_P256_BYTES])
{
    uint32_t words[CC312_P256_WORDS];
    memset(words, 0, sizeof(words));
    cc312_read_le(reg, words, CC312_P256_WORDS);
    if(s_cc312_fault == 0u) {
        cc312_le_words_to_be(value, CC312_P256_BYTES, words, CC312_P256_WORDS);
    }
    noxtls_secure_zero(words, sizeof(words));
}
#endif /* !CC31X_DELEGATE_P256_TO_SW */

/**
 * @internal
 * @brief CC312 PKA clear SRAM range.
 * @param word_count Word count.
 */
static void cc312_clear_sram_range(uint32_t word_count)
{
    uint32_t cleared = 0u;

    /* A failed pipeline operation must not turn cleanup into repeated full
     * timeouts.  Reset once, then clear the SRAM window or give up after one
     * additional bounded wait. */
    if(s_cc312_fault != 0u) {
        cc312_mmio_write(CC312_PKA_RESET_OFF, 1u);
        s_cc312_fault = 0u;
        if(!cc312_wait(CC312_PKA_DONE_OFF)) {
            return;
        }
    }
    if(word_count > CC312_PKA_SRAM_WORDS) {
        word_count = CC312_PKA_SRAM_WORDS;
    }
    while(cleared < word_count) {
        uint32_t chunk = word_count - cleared;
        if(chunk > CC312_PKA_REGISTER_WORDS) {
            chunk = CC312_PKA_REGISTER_WORDS;
        }
        cc312_sram_write_padded(cleared, NULL, 0u, chunk);
        if(s_cc312_fault != 0u) {
            break;
        }
        cleared += chunk;
    }
}

#if !CC31X_DELEGATE_P256_TO_SW
/**
 * @internal
 * @brief CC312 PKA clear SRAM.
 */
static void cc312_clear_sram(void)
{
    cc312_clear_sram_range(CC312_PKA_REGISTER_COUNT * CC312_PKA_REGISTER_WORDS);
}

/**
 * @internal
 * @brief CC312 PKA is zero.
 * @param reg Reg parameter.
 * @return Computed result or status value.
 */
static int cc312_is_zero(uint32_t reg)
{
    uint32_t opcode;
    if(s_cc312_fault != 0u || !cc312_wait(CC312_PKA_PIPE_READY_OFF)) {
        return 0;
    }
    opcode = cc312_opcode(CC312_OP_XOR_COMPARE, reg, 0u, 0u, 1u, 1u);
    opcode |= (1u << 17); /* B is immediate zero. */
    cc312_mmio_write(CC312_PKA_OPCODE_OFF, opcode);
    if(!cc312_wait(CC312_PKA_DONE_OFF)) {
        return 0;
    }
    s_cc312_last_status = cc312_mmio_read(CC312_PKA_STATUS_OFF);
    return (s_cc312_last_status & CC312_PKA_STATUS_ZERO) != 0u;
}

/**
 * @internal
 * @brief CC312 PKA equal.
 * @param a A parameter.
 * @param b B parameter.
 * @return Computed result or status value.
 */
static int cc312_equal(uint32_t a, uint32_t b)
{
    if(s_cc312_fault != 0u || !cc312_wait(CC312_PKA_PIPE_READY_OFF)) {
        return 0;
    }
    cc312_mmio_write(CC312_PKA_OPCODE_OFF,
                     cc312_opcode(CC312_OP_XOR_COMPARE, a, b, 0u, 1u, 1u));
    if(!cc312_wait(CC312_PKA_DONE_OFF)) {
        return 0;
    }
    s_cc312_last_status = cc312_mmio_read(CC312_PKA_STATUS_OFF);
    return (s_cc312_last_status & CC312_PKA_STATUS_ZERO) != 0u;
}

/**
 * @internal
 * @brief CC312 PKA equal immediate.
 * @param reg Reg parameter.
 * @param immediate Immediate parameter.
 * @return Computed result or status value.
 */
static int cc312_equal_immediate(uint32_t reg, uint32_t immediate)
{
    uint32_t opcode;
    if(s_cc312_fault != 0u || immediate > 15u ||
       !cc312_wait(CC312_PKA_PIPE_READY_OFF)) {
        return 0;
    }
    opcode = cc312_opcode(CC312_OP_XOR_COMPARE, reg, immediate, 0u, 1u, 1u);
    opcode |= (1u << 17);
    cc312_mmio_write(CC312_PKA_OPCODE_OFF, opcode);
    if(!cc312_wait(CC312_PKA_DONE_OFF)) {
        return 0;
    }
    s_cc312_last_status = cc312_mmio_read(CC312_PKA_STATUS_OFF);
    return (s_cc312_last_status & CC312_PKA_STATUS_ZERO) != 0u;
}

/**
 * @internal
 * @brief CC312 PKA init.
 * @return Computed result or status value.
 */
static int cc312_init(void)
{
    uint32_t reg;
    cc312_wrapper_enable(1u);
    cc312_mmio_write(CC312_PKA_CLOCK_OFF, 1u);
    cc312_mmio_write(CC312_PKA_RESET_OFF, 1u);
    if(!cc312_wait(CC312_PKA_DONE_OFF)) {
        return 0;
    }

    cc312_mmio_write(CC312_PKA_L0_OFF, 256u);
    cc312_mmio_write(CC312_PKA_L1_OFF, CC312_PKA_REGISTER_BYTES * 8u);
    for(reg = 0u; reg < CC312_PKA_REGISTER_COUNT; ++reg) {
        cc312_mmio_write(CC312_PKA_MAP_OFF + reg * 4u,
                         reg * CC312_PKA_REGISTER_WORDS);
    }
    cc312_mmio_write(CC312_PKA_SPECIAL_MAP_OFF,
                     CC312_REG_N | (CC312_REG_NP << 5) |
                     (CC312_REG_TEMP0 << 10) | (CC312_REG_TEMP1 << 15));

    cc312_write_be(CC312_REG_N, s_p256_prime);
    cc312_write_le(CC312_REG_NP, s_p256_barrett_np, 3u);
    {
        uint32_t modulus_mask[CC312_P256_WORDS];
        for(reg = 0u; reg < CC312_P256_WORDS; ++reg) {
            modulus_mask[reg] = 0xffffffffu;
        }
        cc312_write_le(CC312_REG_N_MASK, modulus_mask, CC312_P256_WORDS);
        noxtls_secure_zero(modulus_mask, sizeof(modulus_mask));
    }
    cc312_write_be(CC312_REG_B, s_p256_b);
    cc312_write_be(CC312_REG_P_MINUS_2, s_p256_p_minus_2);
    cc312_write_le(CC312_REG_ZERO, NULL, 0u);
    cc312_mod_add(CC312_REG_B, CC312_REG_B, CC312_REG_B3);
    cc312_mod_add(CC312_REG_B3, CC312_REG_B, CC312_REG_B3);
    return cc312_wait(CC312_PKA_DONE_OFF) && s_cc312_fault == 0u;
}

/* Complete, exception-free projective doubling for short-Weierstrass a=-3.
 * Coordinates are affine x=X/Z and y=Y/Z. Reads R, writes D. */
/**
 * @internal
 * @brief CC312 PKA double.
 */
static void cc312_double(void)
{
    cc312_mod_mul(CC312_REG_RX, CC312_REG_RX, CC312_REG_T0); /* xx */
    cc312_mod_mul(CC312_REG_RY, CC312_REG_RY, CC312_REG_T1); /* yy */
    cc312_mod_mul(CC312_REG_RZ, CC312_REG_RZ, CC312_REG_T2); /* zz */
    cc312_mod_mul(CC312_REG_RX, CC312_REG_RY, CC312_REG_T3);
    cc312_mod_add(CC312_REG_T3, CC312_REG_T3, CC312_REG_T3); /* xy2 */
    cc312_mod_mul(CC312_REG_RX, CC312_REG_RZ, CC312_REG_T4);
    cc312_mod_add(CC312_REG_T4, CC312_REG_T4, CC312_REG_T4); /* xz2 */
    cc312_mul_a(CC312_REG_T4, CC312_REG_T5);                 /* axz2 */
    cc312_mod_mul(CC312_REG_T2, CC312_REG_B3, CC312_REG_T6);
    cc312_mod_add(CC312_REG_T5, CC312_REG_T6, CC312_REG_T6); /* bzz3 */
    cc312_mod_sub(CC312_REG_T1, CC312_REG_T6, CC312_REG_T7); /* yy-bzz3 */
    cc312_mod_add(CC312_REG_T1, CC312_REG_T6, CC312_REG_T8); /* yy+bzz3 */
    cc312_mod_mul(CC312_REG_T8, CC312_REG_T7, CC312_REG_DY);
    cc312_mod_mul(CC312_REG_T7, CC312_REG_T3, CC312_REG_DX);
    cc312_mod_mul(CC312_REG_T4, CC312_REG_B3, CC312_REG_T6); /* bxz3 */
    cc312_mul_a(CC312_REG_T2, CC312_REG_T5);                 /* azz */
    cc312_mod_sub(CC312_REG_T0, CC312_REG_T5, CC312_REG_T8);
    cc312_mul_a(CC312_REG_T8, CC312_REG_T8);
    cc312_mod_add(CC312_REG_T8, CC312_REG_T6, CC312_REG_T8); /* b3_xz */
    cc312_mod_add(CC312_REG_T0, CC312_REG_T0, CC312_REG_T6);
    cc312_mod_add(CC312_REG_T6, CC312_REG_T0, CC312_REG_T6);
    cc312_mod_add(CC312_REG_T6, CC312_REG_T5, CC312_REG_T6); /* 3xx+azz */
    cc312_mod_mul(CC312_REG_T6, CC312_REG_T8, CC312_REG_T6);
    cc312_mod_add(CC312_REG_DY, CC312_REG_T6, CC312_REG_DY);
    cc312_mod_mul(CC312_REG_RY, CC312_REG_RZ, CC312_REG_T5);
    cc312_mod_add(CC312_REG_T5, CC312_REG_T5, CC312_REG_T5); /* yz2 */
    cc312_mod_mul(CC312_REG_T8, CC312_REG_T5, CC312_REG_T6);
    cc312_mod_sub(CC312_REG_DX, CC312_REG_T6, CC312_REG_DX);
    cc312_mod_mul(CC312_REG_T5, CC312_REG_T1, CC312_REG_T6);
    cc312_mod_add(CC312_REG_T6, CC312_REG_T6, CC312_REG_T6);
    cc312_mod_add(CC312_REG_T6, CC312_REG_T6, CC312_REG_DZ); /* 4*yz2*yy */
}

/* Complete mixed addition: A = D + affine P. */
/**
 * @internal
 * @brief CC312 PKA add mixed.
 */
static void cc312_add_mixed(void)
{
    cc312_mod_mul(CC312_REG_DX, CC312_REG_PX, CC312_REG_T0); /* xx */
    cc312_mod_mul(CC312_REG_DY, CC312_REG_PY, CC312_REG_T1); /* yy */
    cc312_mod_add(CC312_REG_DX, CC312_REG_DY, CC312_REG_T2);
    cc312_mod_add(CC312_REG_PX, CC312_REG_PY, CC312_REG_T3);
    cc312_mod_mul(CC312_REG_T2, CC312_REG_T3, CC312_REG_T2);
    cc312_mod_add(CC312_REG_T0, CC312_REG_T1, CC312_REG_T3);
    cc312_mod_sub(CC312_REG_T2, CC312_REG_T3, CC312_REG_T2); /* xy pairs */
    cc312_mod_mul(CC312_REG_PX, CC312_REG_DZ, CC312_REG_T3);
    cc312_mod_add(CC312_REG_T3, CC312_REG_DX, CC312_REG_T3); /* xz pairs */
    cc312_mod_mul(CC312_REG_PY, CC312_REG_DZ, CC312_REG_T4);
    cc312_mod_add(CC312_REG_T4, CC312_REG_DY, CC312_REG_T4); /* yz pairs */
    cc312_mul_a(CC312_REG_T3, CC312_REG_T5);                 /* axz */
    cc312_mod_mul(CC312_REG_DZ, CC312_REG_B3, CC312_REG_T6);
    cc312_mod_add(CC312_REG_T5, CC312_REG_T6, CC312_REG_T6); /* bz3 */
    cc312_mod_sub(CC312_REG_T1, CC312_REG_T6, CC312_REG_T7);
    cc312_mod_add(CC312_REG_T1, CC312_REG_T6, CC312_REG_T8);
    cc312_mul_a(CC312_REG_DZ, CC312_REG_T5);                 /* azz */
    cc312_mod_add(CC312_REG_T0, CC312_REG_T0, CC312_REG_T6);
    cc312_mod_add(CC312_REG_T6, CC312_REG_T0, CC312_REG_T6);
    cc312_mod_add(CC312_REG_T6, CC312_REG_T5, CC312_REG_T6); /* 3xx+azz */
    cc312_mod_sub(CC312_REG_T0, CC312_REG_T5, CC312_REG_T1);
    cc312_mul_a(CC312_REG_T1, CC312_REG_T1);
    cc312_mod_mul(CC312_REG_T3, CC312_REG_B3, CC312_REG_T3);
    cc312_mod_add(CC312_REG_T1, CC312_REG_T3, CC312_REG_T3); /* b3*xz pairs */
    cc312_mod_mul(CC312_REG_T7, CC312_REG_T2, CC312_REG_T1);
    cc312_mod_mul(CC312_REG_T4, CC312_REG_T3, CC312_REG_T5);
    cc312_mod_sub(CC312_REG_T1, CC312_REG_T5, CC312_REG_AX);
    cc312_mod_mul(CC312_REG_T8, CC312_REG_T7, CC312_REG_T1);
    cc312_mod_mul(CC312_REG_T6, CC312_REG_T3, CC312_REG_T5);
    cc312_mod_add(CC312_REG_T1, CC312_REG_T5, CC312_REG_AY);
    cc312_mod_mul(CC312_REG_T8, CC312_REG_T4, CC312_REG_T1);
    cc312_mod_mul(CC312_REG_T2, CC312_REG_T6, CC312_REG_T5);
    cc312_mod_add(CC312_REG_T1, CC312_REG_T5, CC312_REG_AZ);
}

/* Swap PKA register map pointers between R=(RX,RY,RZ) and D=(DX,DY,DZ). */
/**
 * @internal
 * @brief CC312 PKA swap r d.
 */
static void cc312_swap_r_d(void)
{
    uint32_t i;
    if(!cc312_wait(CC312_PKA_DONE_OFF)) {
        return;
    }
    for(i = 0u; i < 3u; ++i) {
        uint32_t r_map = cc312_map(CC312_REG_RX + i);
        uint32_t d_map = cc312_map(CC312_REG_DX + i);
        cc312_mmio_write(CC312_PKA_MAP_OFF + (CC312_REG_RX + i) * 4u, d_map);
        cc312_mmio_write(CC312_PKA_MAP_OFF + (CC312_REG_DX + i) * 4u, r_map);
    }
}

/* Constant-time register-map selection: R = (bit ? A : D), keeping R/D/A disjoint. */
/**
 * @internal
 * @brief CC312 PKA select result.
 * @param bit Bit parameter.
 */
static void cc312_select_result(uint32_t bit)
{
    uint32_t mask = 0u - (bit & 1u);
    uint32_t r[3];
    uint32_t d[3];
    uint32_t a[3];
    uint32_t i;
    if(!cc312_wait(CC312_PKA_DONE_OFF)) {
        return;
    }
    for(i = 0u; i < 3u; ++i) {
        r[i] = cc312_map(CC312_REG_RX + i);
        d[i] = cc312_map(CC312_REG_DX + i);
        a[i] = cc312_map(CC312_REG_AX + i);
    }
    for(i = 0u; i < 3u; ++i) {
        uint32_t chosen = (d[i] & ~mask) | (a[i] & mask);
        uint32_t new_d = (r[i] & ~mask) | (d[i] & mask);
        uint32_t new_a = (a[i] & ~mask) | (r[i] & mask);
        cc312_mmio_write(CC312_PKA_MAP_OFF + (CC312_REG_RX + i) * 4u, chosen);
        cc312_mmio_write(CC312_PKA_MAP_OFF + (CC312_REG_DX + i) * 4u, new_d);
        cc312_mmio_write(CC312_PKA_MAP_OFF + (CC312_REG_AX + i) * 4u, new_a);
    }
}

/**
 * @internal
 * @brief CC312 PKA make blinded scalar.
 * @param out Output buffer or value.
 * @param scalar Scalar value buffer.
 * @param multiplier Multiplier parameter.
 */
static void cc312_make_blinded_scalar(uint32_t out[CC312_BLINDED_SCALAR_WORDS],
                                      const uint8_t scalar[CC312_P256_BYTES],
                                      uint32_t multiplier)
{
    uint64_t carry = 0u;
    uint32_t i;
    for(i = 0u; i < CC312_P256_WORDS; ++i) {
        uint64_t product = (uint64_t)s_p256_order_le[i] * multiplier + carry;
        out[i] = (uint32_t)product;
        carry = product >> 32;
    }
    out[8] = (uint32_t)carry;
    carry = 0u;
    for(i = 0u; i < CC312_P256_WORDS; ++i) {
        uint32_t off = CC312_P256_BYTES - 4u * (i + 1u);
        uint32_t word = ((uint32_t)scalar[off] << 24) |
                        ((uint32_t)scalar[off + 1u] << 16) |
                        ((uint32_t)scalar[off + 2u] << 8) |
                        (uint32_t)scalar[off + 3u];
        uint64_t sum = (uint64_t)out[i] + word + carry;
        out[i] = (uint32_t)sum;
        carry = sum >> 32;
    }
    out[8] += (uint32_t)carry;
}

/* Constant-time conditional negation modulo p256: y = neg_mask ? (p - y) : y.
 * Valid for all non-identity P-256 points (prime order n implies 0 < y < p). */
/**
 * @internal
 * @brief CC312 PKA constant-time cond neg P-256.
 * @param y Y parameter.
 * @param neg_mask Neg mask parameter.
 */
static void cc312_ct_cond_neg_p256(uint32_t y[CC312_P256_WORDS], uint32_t neg_mask)
{
    uint64_t borrow = 0u;
    uint32_t i;
    for(i = 0u; i < CC312_P256_WORDS; ++i) {
        uint64_t diff = (uint64_t)s_p256_prime_le[i] - (uint64_t)y[i] - borrow;
        uint32_t ny = (uint32_t)diff;
        borrow = (diff >> 63) & 1u;
        y[i] = (y[i] & ~neg_mask) | (ny & neg_mask);
    }
}

/* Constant-time linear scan of the 8-entry affine Booth table (1P..8P). */
/**
 * @internal
 * @brief CC312 PKA constant-time select point.
 * @param out_x Out x output buffer.
 * @param out_y Out y output buffer.
 * @param tbl_x Tbl x input.
 * @param tbl_y Tbl y input.
 * @param idx Idx parameter.
 */
static void cc312_ct_select_point(uint32_t out_x[CC312_P256_WORDS],
                                  uint32_t out_y[CC312_P256_WORDS],
                                  const uint32_t tbl_x[CC312_BOOTH_TABLE_SIZE][CC312_P256_WORDS],
                                  const uint32_t tbl_y[CC312_BOOTH_TABLE_SIZE][CC312_P256_WORDS],
                                  uint32_t idx)
{
    uint32_t k;
    uint32_t w;
    memset(out_x, 0, CC312_P256_WORDS * sizeof(uint32_t));
    memset(out_y, 0, CC312_P256_WORDS * sizeof(uint32_t));
    for(k = 0u; k < CC312_BOOTH_TABLE_SIZE; ++k) {
        uint32_t diff = k ^ idx;
        uint32_t neq = (diff | (0u - diff)) >> 31;
        uint32_t mask = neq - 1u; /* 0xffffffff when k == idx, else 0 */
        for(w = 0u; w < CC312_P256_WORDS; ++w) {
            out_x[w] |= tbl_x[k][w] & mask;
            out_y[w] |= tbl_y[k][w] & mask;
        }
    }
}

/* Precompute affine multiples 1P..8P for 4-bit signed Booth scalar multiply
 * using 4 doublings, 3 mixed additions, and a single Montgomery batch inversion
 * (1 modular exponentiation instead of 7).  Expects affine P in REG_PX/REG_PY. */
/**
 * @internal
 * @brief CC312 PKA precompute booth table.
 * @param tbl_x Tbl x parameter.
 * @param tbl_y Tbl y parameter.
 * @return Computed result or status value.
 */
static int cc312_precompute_booth_table(uint32_t tbl_x[CC312_BOOTH_TABLE_SIZE][CC312_P256_WORDS],
                                        uint32_t tbl_y[CC312_BOOTH_TABLE_SIZE][CC312_P256_WORDS])
{
    uint32_t proj_z[CC312_BOOTH_TABLE_SIZE - 1u][CC312_P256_WORDS];
    uint32_t prod_z[CC312_BOOTH_TABLE_SIZE - 1u][CC312_P256_WORDS];
    static const uint32_t one[1] = { 1u };
    uint32_t k;
    int ok = 0;

    memset(proj_z, 0, sizeof(proj_z));
    memset(prod_z, 0, sizeof(prod_z));

    /* 1P = (PX, PY) */
    cc312_read_le(CC312_REG_PX, tbl_x[0], CC312_P256_WORDS);
    cc312_read_le(CC312_REG_PY, tbl_y[0], CC312_P256_WORDS);
    if(s_cc312_fault != 0u) {
        goto done;
    }

    /* R = (PX : PY : 1) */
    cc312_write_le(CC312_REG_RX, tbl_x[0], CC312_P256_WORDS);
    cc312_write_le(CC312_REG_RY, tbl_y[0], CC312_P256_WORDS);
    cc312_write_le(CC312_REG_RZ, one, 1u);

    /* 2P = double(1P) -> D */
    cc312_double();
    cc312_read_le(CC312_REG_DX, tbl_x[1], CC312_P256_WORDS);
    cc312_read_le(CC312_REG_DY, tbl_y[1], CC312_P256_WORDS);
    cc312_read_le(CC312_REG_DZ, proj_z[0], CC312_P256_WORDS);

    /* 3P = 2P + 1P -> A (D holds 2P, P holds 1P) */
    cc312_add_mixed();
    cc312_read_le(CC312_REG_AX, tbl_x[2], CC312_P256_WORDS);
    cc312_read_le(CC312_REG_AY, tbl_y[2], CC312_P256_WORDS);
    cc312_read_le(CC312_REG_AZ, proj_z[1], CC312_P256_WORDS);

    /* 4P = double(2P) -> D */
    cc312_swap_r_d();
    cc312_double();
    cc312_read_le(CC312_REG_DX, tbl_x[3], CC312_P256_WORDS);
    cc312_read_le(CC312_REG_DY, tbl_y[3], CC312_P256_WORDS);
    cc312_read_le(CC312_REG_DZ, proj_z[2], CC312_P256_WORDS);

    /* 5P = 4P + 1P -> A */
    cc312_add_mixed();
    cc312_read_le(CC312_REG_AX, tbl_x[4], CC312_P256_WORDS);
    cc312_read_le(CC312_REG_AY, tbl_y[4], CC312_P256_WORDS);
    cc312_read_le(CC312_REG_AZ, proj_z[3], CC312_P256_WORDS);

    /* 6P = double(3P) -> D */
    cc312_write_le(CC312_REG_RX, tbl_x[2], CC312_P256_WORDS);
    cc312_write_le(CC312_REG_RY, tbl_y[2], CC312_P256_WORDS);
    cc312_write_le(CC312_REG_RZ, proj_z[1], CC312_P256_WORDS);
    cc312_double();
    cc312_read_le(CC312_REG_DX, tbl_x[5], CC312_P256_WORDS);
    cc312_read_le(CC312_REG_DY, tbl_y[5], CC312_P256_WORDS);
    cc312_read_le(CC312_REG_DZ, proj_z[4], CC312_P256_WORDS);

    /* 7P = 6P + 1P -> A */
    cc312_add_mixed();
    cc312_read_le(CC312_REG_AX, tbl_x[6], CC312_P256_WORDS);
    cc312_read_le(CC312_REG_AY, tbl_y[6], CC312_P256_WORDS);
    cc312_read_le(CC312_REG_AZ, proj_z[5], CC312_P256_WORDS);

    /* 8P = double(4P) -> D */
    cc312_write_le(CC312_REG_RX, tbl_x[3], CC312_P256_WORDS);
    cc312_write_le(CC312_REG_RY, tbl_y[3], CC312_P256_WORDS);
    cc312_write_le(CC312_REG_RZ, proj_z[2], CC312_P256_WORDS);
    cc312_double();
    cc312_read_le(CC312_REG_DX, tbl_x[7], CC312_P256_WORDS);
    cc312_read_le(CC312_REG_DY, tbl_y[7], CC312_P256_WORDS);
    cc312_read_le(CC312_REG_DZ, proj_z[6], CC312_P256_WORDS);
    if(s_cc312_fault != 0u) {
        goto done;
    }

    /* Montgomery simultaneous inversion of Z_2..Z_8 (proj_z[0..6]). */
    memcpy(prod_z[0], proj_z[0], sizeof(prod_z[0]));
    cc312_write_le(CC312_REG_T0, proj_z[0], CC312_P256_WORDS);
    for(k = 1u; k < (CC312_BOOTH_TABLE_SIZE - 1u); ++k) {
        cc312_write_le(CC312_REG_T1, proj_z[k], CC312_P256_WORDS);
        cc312_mod_mul(CC312_REG_T0, CC312_REG_T1, CC312_REG_T0);
        cc312_read_le(CC312_REG_T0, prod_z[k], CC312_P256_WORDS);
        if(s_cc312_fault != 0u) {
            goto done;
        }
    }
    if(cc312_is_zero(CC312_REG_T0)) {
        goto done;
    }

    cc312_mod_exp(CC312_REG_T0, CC312_REG_P_MINUS_2, CC312_REG_ZINV);
    if(!cc312_wait(CC312_PKA_DONE_OFF) || s_cc312_fault != 0u) {
        goto done;
    }
    cc312_mod_mul(CC312_REG_T0, CC312_REG_ZINV, CC312_REG_T1);
    if(!cc312_equal_immediate(CC312_REG_T1, 1u)) {
        goto done;
    }

    /* Unwind prefix products from 8P (k=6) down to 3P (k=1). */
    for(k = CC312_BOOTH_TABLE_SIZE - 2u; k >= 1u; --k) {
        uint32_t pt_idx = k + 1u;
        cc312_write_le(CC312_REG_T0, prod_z[k - 1u], CC312_P256_WORDS);
        cc312_mod_mul(CC312_REG_ZINV, CC312_REG_T0, CC312_REG_T1); /* Z_{k+2}^{-1} */
        cc312_write_le(CC312_REG_T2, proj_z[k], CC312_P256_WORDS);
        cc312_mod_mul(CC312_REG_ZINV, CC312_REG_T2, CC312_REG_ZINV);

        cc312_write_le(CC312_REG_T2, tbl_x[pt_idx], CC312_P256_WORDS);
        cc312_mod_mul(CC312_REG_T2, CC312_REG_T1, CC312_REG_T2);
        cc312_write_le(CC312_REG_T3, tbl_y[pt_idx], CC312_P256_WORDS);
        cc312_mod_mul(CC312_REG_T3, CC312_REG_T1, CC312_REG_T3);
        cc312_read_le(CC312_REG_T2, tbl_x[pt_idx], CC312_P256_WORDS);
        cc312_read_le(CC312_REG_T3, tbl_y[pt_idx], CC312_P256_WORDS);
        if(s_cc312_fault != 0u) {
            goto done;
        }
    }

    /* Final point 2P (k=0): REG_ZINV holds Z_2^{-1}. */
    cc312_write_le(CC312_REG_T2, tbl_x[1], CC312_P256_WORDS);
    cc312_mod_mul(CC312_REG_T2, CC312_REG_ZINV, CC312_REG_T2);
    cc312_write_le(CC312_REG_T3, tbl_y[1], CC312_P256_WORDS);
    cc312_mod_mul(CC312_REG_T3, CC312_REG_ZINV, CC312_REG_T3);
    cc312_read_le(CC312_REG_T2, tbl_x[1], CC312_P256_WORDS);
    cc312_read_le(CC312_REG_T3, tbl_y[1], CC312_P256_WORDS);
    if(s_cc312_fault == 0u) {
        ok = 1;
    }

done:
    noxtls_secure_zero(proj_z, sizeof(proj_z));
    noxtls_secure_zero(prod_z, sizeof(prod_z));
    return ok;
}

/**
 * @internal
 * @brief CC312 PKA validate point.
 * @param x X parameter.
 * @param y Y parameter.
 * @return Computed result or status value.
 */
static int cc312_validate_point(uint32_t x, uint32_t y)
{
    /* y^2 == x^3 - 3x + b */
    cc312_mod_mul(y, y, CC312_REG_T0);
    cc312_mod_mul(x, x, CC312_REG_T1);
    cc312_mod_mul(CC312_REG_T1, x, CC312_REG_T1);
    cc312_mul_a(x, CC312_REG_T2);
    cc312_mod_add(CC312_REG_T1, CC312_REG_T2, CC312_REG_T1);
    cc312_mod_add(CC312_REG_T1, CC312_REG_B, CC312_REG_T1);
    return cc312_equal(CC312_REG_T0, CC312_REG_T1);
}

/**
 * @internal
 * @brief CC312 PKA is P-256.
 * @param curve Elliptic curve parameters.
 * @return Computed result or status value.
 */
static int cc312_is_p256(const ecc_curve_params_t *curve)
{
    const ecc_curve_params_t *ref = noxtls_ecc_curve_get(NOXTLS_ECC_SECP256R1);
    return curve != NULL && ref != NULL && curve->size == CC312_P256_BYTES &&
           (curve->n_size == 0u || curve->n_size == CC312_P256_BYTES) &&
           curve->p != NULL && curve->a != NULL && curve->b != NULL && curve->n != NULL &&
           curve->G.size == CC312_P256_BYTES &&
           memcmp(curve->p, ref->p, CC312_P256_BYTES) == 0 &&
           memcmp(curve->a, ref->a, CC312_P256_BYTES) == 0 &&
           memcmp(curve->b, ref->b, CC312_P256_BYTES) == 0 &&
           memcmp(curve->n, ref->n, CC312_P256_BYTES) == 0 &&
           memcmp(curve->G.x, ref->G.x, CC312_P256_BYTES) == 0 &&
           memcmp(curve->G.y, ref->G.y, CC312_P256_BYTES) == 0;
}
#endif /* !CC31X_DELEGATE_P256_TO_SW */

/**
 * @brief ECC accel is ready.
 * @return Computed result or status value.
 */
int noxtls_ecc_accel_is_ready(void)
{
    return s_cc312_ready != 0u;
}
/**
 * @brief ECC accel operation count.
 * @return Computed result or status value.
 */
uint32_t noxtls_ecc_accel_operation_count(void)
{
    return s_cc312_operations;
}
/**
 * @brief CC31x PKA mod exp operation count.
 * @return Computed result or status value.
 */
uint32_t noxtls_cc31x_mod_exp_operation_count(void)
{
    return s_cc312_modexp_operations;
}
/**
 * @brief ECC accel fallback count.
 * @return Computed result or status value.
 */
uint32_t noxtls_ecc_accel_fallback_count(void)
{
    return s_cc312_fallbacks;
}
/**
 * @brief ECC accel note fallback.
 */
void noxtls_ecc_accel_note_fallback(void)
{
    ++s_cc312_fallbacks;
}
/**
 * @brief ECC accel last rc.
 * @return Computed result or status value.
 */
int32_t noxtls_ecc_accel_last_rc(void)
{
    return s_cc312_last_rc;
}
/**
 * @brief ECC accel last status.
 * @return Computed result or status value.
 */
uint32_t noxtls_ecc_accel_last_status(void)
{
    return s_cc312_last_status;
}
/**
 * @brief ECC accel last stage.
 * @return Computed result or status value.
 */
uint32_t noxtls_ecc_accel_last_stage(void)
{
    return s_cc312_last_stage;
}
/**
 * @brief ECC accel input echo ok.
 * @return Computed result or status value.
 */
int noxtls_ecc_accel_input_echo_ok(void)
{
    return s_cc312_input_echo_ok != 0u;
}

static noxtls_return_t cc312_p384_point_multiply(ecc_point_t *result,
                                                 const uint8_t *scalar,
                                                 const ecc_point_t *point,
                                                 const ecc_curve_params_t *curve);

/**
 * @brief ECC point multiply accel port.
 * @param result Output result.
 * @param scalar Scalar value buffer.
 * @param point Elliptic curve point.
 * @param curve Elliptic curve parameters.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecc_point_multiply_accel_port(ecc_point_t *result,
                                                     const uint8_t *scalar,
                                                     const ecc_point_t *point,
                                                     const ecc_curve_params_t *curve)
{
    if(curve != NULL && curve->size == 48u) {
        return cc312_p384_point_multiply(result, scalar, point, curve);
    }
#if CC31X_DELEGATE_P256_TO_SW
    (void)result;
    (void)scalar;
    (void)point;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#else
    uint32_t blinded[CC312_BLINDED_SCALAR_WORDS];
    uint32_t tbl_x[CC312_BOOTH_TABLE_SIZE][CC312_P256_WORDS];
    uint32_t tbl_y[CC312_BOOTH_TABLE_SIZE][CC312_P256_WORDS];
    uint32_t sel_x[CC312_P256_WORDS];
    uint32_t sel_y[CC312_P256_WORDS];
    uint8_t entropy[4];
    uint8_t echo_x[CC312_P256_BYTES];
    uint8_t echo_y[CC312_P256_BYTES];
    uint32_t multiplier;
    int32_t win;
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if(result == NULL || scalar == NULL || point == NULL || !cc312_is_p256(curve) ||
       point->size != CC312_P256_BYTES) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
#if (!defined(NOXTLS_CC31X_HOST_MOCK) || !NOXTLS_CC31X_HOST_MOCK) && \
    defined(NOXTLS_ECC_P256_FAST) && NOXTLS_ECC_P256_FAST && \
    defined(NOXTLS_ECC_P256_FLASH_PRECOMPUTE) && NOXTLS_ECC_P256_FLASH_PRECOMPUTE
    /* Fixed-base k*G is ~4x faster in software (precomputed comb + Cortex-M4
     * UMAAL Montgomery arithmetic) than CC310/CC312 variable-base PKA. */
    if(memcmp(point->x, curve->G.x, CC312_P256_BYTES) == 0 &&
       memcmp(point->y, curve->G.y, CC312_P256_BYTES) == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
#endif
    memset(blinded, 0, sizeof(blinded));
    memset(tbl_x, 0, sizeof(tbl_x));
    memset(tbl_y, 0, sizeof(tbl_y));
    memset(sel_x, 0, sizeof(sel_x));
    memset(sel_y, 0, sizeof(sel_y));
    memset(entropy, 0, sizeof(entropy));

    if(noxtls_drbg_get_entropy(entropy, sizeof(entropy)) != NOXTLS_RETURN_SUCCESS) {
        goto cleanup_stack;
    }
    multiplier = ((uint32_t)entropy[0] << 24) | ((uint32_t)entropy[1] << 16) |
                 ((uint32_t)entropy[2] << 8) | (uint32_t)entropy[3];
    /* Keep multiplier in [2^30 + 1, 2^31 - 1] so blinded = k + r*n < 2^287
     * (bit 287 == 0), ensuring exact 72-window 4-bit signed Booth recoding. */
    multiplier = (multiplier & 0x7fffffffu) | 0x40000001u;
    cc312_make_blinded_scalar(blinded, scalar, multiplier);
    noxtls_secure_zero(entropy, sizeof(entropy));

    if(!noxtls_nordic_crypto_try_acquire()) {
        goto cleanup_stack;
    }
    /* All s_cc312_* globals are mutated strictly while holding the crypto lock. */
    s_cc312_last_stage = 1u;
    s_cc312_last_status = 0u;
    s_cc312_input_echo_ok = 0u;
    s_cc312_fault = 0u;
    s_cc312_last_stage = 2u;
    if(!cc312_init()) {
        goto cleanup_hw;
    }
    s_cc312_last_stage = 3u;

    cc312_write_be(CC312_REG_PX, point->x);
    cc312_write_be(CC312_REG_PY, point->y);
    cc312_read_be(CC312_REG_PX, echo_x);
    cc312_read_be(CC312_REG_PY, echo_y);
    s_cc312_input_echo_ok =
        (memcmp(echo_x, point->x, sizeof(echo_x)) == 0 &&
         memcmp(echo_y, point->y, sizeof(echo_y)) == 0) ? 1u : 0u;
    noxtls_secure_zero(echo_x, sizeof(echo_x));
    noxtls_secure_zero(echo_y, sizeof(echo_y));
    if(s_cc312_input_echo_ok == 0u ||
       !cc312_validate_point(CC312_REG_PX, CC312_REG_PY)) {
        goto cleanup_hw;
    }
    s_cc312_last_stage = 4u;

    if(!cc312_precompute_booth_table(tbl_x, tbl_y)) {
        goto cleanup_hw;
    }

    /* Projective identity (0:1:0) in R and D. */
    {
        static const uint32_t one[1] = { 1u };
        cc312_write_le(CC312_REG_RX, NULL, 0u);
        cc312_write_le(CC312_REG_RY, one, 1u);
        cc312_write_le(CC312_REG_RZ, NULL, 0u);
        cc312_write_le(CC312_REG_DX, NULL, 0u);
        cc312_write_le(CC312_REG_DY, one, 1u);
        cc312_write_le(CC312_REG_DZ, NULL, 0u);
    }

    /* Constant-time 4-bit signed Booth scalar multiplication over 72 windows
     * (288 doublings + 72 mixed additions, down from 288 additions). */
    for(win = (int32_t)CC312_BOOTH_WINDOWS - 1; win >= 0; --win) {
        uint32_t v;
        uint32_t neg;
        uint32_t neg_mask;
        uint32_t mag;
        uint32_t nonzero;
        uint32_t idx;

        if(win == 0) {
            v = (blinded[0] & 0x0fu) << 1;
        } else {
            uint32_t bit_pos = ((uint32_t)win * 4u) - 1u;
            uint32_t word_idx = bit_pos >> 5;
            uint32_t bit_off = bit_pos & 31u;
            v = blinded[word_idx] >> bit_off;
            if(bit_off > 27u) {
                v |= blinded[word_idx + 1u] << (32u - bit_off);
            }
            v &= 0x1fu;
        }

        neg = (v >> 4) & 1u;
        neg_mask = 0u - neg;
        mag = (((v ^ (neg_mask & 31u)) + 1u) >> 1) & 0x0fu;
        nonzero = (mag | (0u - mag)) >> 31;
        idx = (mag - nonzero) & 7u;

        if(win < (int32_t)CC312_BOOTH_WINDOWS - 1) {
            cc312_double();
            cc312_swap_r_d();
            cc312_double();
            cc312_swap_r_d();
            cc312_double();
            cc312_swap_r_d();
            cc312_double();
        }

        cc312_ct_select_point(sel_x, sel_y, tbl_x, tbl_y, idx);
        cc312_ct_cond_neg_p256(sel_y, neg_mask);
        cc312_write_le(CC312_REG_PX, sel_x, CC312_P256_WORDS);
        cc312_write_le(CC312_REG_PY, sel_y, CC312_P256_WORDS);
        cc312_add_mixed();
        cc312_select_result(nonzero);
        if(s_cc312_fault != 0u) {
            goto cleanup_hw;
        }
    }

    s_cc312_last_stage = 5u;
    if(cc312_is_zero(CC312_REG_RZ)) {
        goto cleanup_hw;
    }
    s_cc312_last_stage = 51u;

    cc312_mod_exp(CC312_REG_RZ, CC312_REG_P_MINUS_2, CC312_REG_ZINV);
    if(!cc312_wait(CC312_PKA_DONE_OFF) || s_cc312_fault != 0u) {
        goto cleanup_hw;
    }
    s_cc312_last_stage = 52u;
    cc312_mod_mul(CC312_REG_RZ, CC312_REG_ZINV, CC312_REG_T0);
    if(!cc312_equal_immediate(CC312_REG_T0, 1u)) {
        goto cleanup_hw;
    }
    s_cc312_last_stage = 53u;
    cc312_mod_mul(CC312_REG_RX, CC312_REG_ZINV, CC312_REG_AX);
    cc312_mod_mul(CC312_REG_RY, CC312_REG_ZINV, CC312_REG_AY);
    if(!cc312_wait(CC312_PKA_DONE_OFF) || s_cc312_fault != 0u) {
        goto cleanup_hw;
    }
    s_cc312_last_stage = 54u;
    if(!cc312_validate_point(CC312_REG_AX, CC312_REG_AY)) {
        goto cleanup_hw;
    }
    s_cc312_last_stage = 6u;

    cc312_read_be(CC312_REG_AX, result->x);
    cc312_read_be(CC312_REG_AY, result->y);
    if(s_cc312_fault != 0u) {
        /* A read timed out: the result is incomplete, never report it. */
        noxtls_secure_zero(result->x, CC312_P256_BYTES);
        noxtls_secure_zero(result->y, CC312_P256_BYTES);
        goto cleanup_hw;
    }
    result->size = CC312_P256_BYTES;
    ++s_cc312_operations;
    s_cc312_ready = 1u;
    rc = NOXTLS_RETURN_SUCCESS;
    /* Keep the successful-output stage consistent with the nRF54 CRACEN
     * backend and the shared on-target accelerator KAT. Stage 7 is reserved
     * for an operation that reached its terminal hardware state but has not
     * yet produced a verified result; stage 8 means the affine output was
     * read, validated, and accepted by this backend. */
    s_cc312_last_stage = 8u;

cleanup_hw:
    s_cc312_last_status = cc312_mmio_read(CC312_PKA_STATUS_OFF);
    cc312_clear_sram();
    cc312_mmio_write(CC312_PKA_CLOCK_OFF, 0u);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        s_cc312_ready = 0u;
    }
    s_cc312_last_rc = rc;
    noxtls_nordic_crypto_release();
cleanup_stack:
    noxtls_secure_zero(blinded, sizeof(blinded));
    noxtls_secure_zero(tbl_x, sizeof(tbl_x));
    noxtls_secure_zero(tbl_y, sizeof(tbl_y));
    noxtls_secure_zero(sel_x, sizeof(sel_x));
    noxtls_secure_zero(sel_y, sizeof(sel_y));
    noxtls_secure_zero(entropy, sizeof(entropy));
    noxtls_secure_zero(echo_x, sizeof(echo_x));
    noxtls_secure_zero(echo_y, sizeof(echo_y));
    return rc;
#endif /* CC31X_DELEGATE_P256_TO_SW */
}

/* =========================================================================
 * Clean-room CC310 / CC312 PKA MOD_EXP (RSA / DH / CRT modular exponentiation)
 * ========================================================================= */

/**
 * @internal
 * @brief CC312 PKA big-endian bitlen.
 * @param buf Buf input.
 * @param len Length in bytes or elements.
 * @return Computed result or status value.
 */
static uint32_t cc312_be_bitlen(const uint8_t *buf, uint32_t len)
{
    uint32_t i;
    for(i = 0u; i < len; ++i) {
        if(buf[i] != 0u) {
            uint8_t b = buf[i];
            uint32_t bits = 0u;
            while(b != 0u) {
                ++bits;
                b >>= 1;
            }
            return ((len - 1u - i) * 8u) + bits;
        }
    }
    return 0u;
}

/* Compare two n_words little-endian integers: return -1 if a < b, 0 if ==, 1 if >. */
/**
 * @internal
 * @brief CC312 PKA cmp little-endian.
 * @param a A input.
 * @param b B input.
 * @param n_words N words.
 * @return Computed result or status value.
 */
static int cc312_cmp_le(const uint32_t *a, const uint32_t *b, uint32_t n_words)
{
    uint32_t i;
    for(i = n_words; i > 0u; --i) {
        uint32_t aw = a[i - 1u];
        uint32_t bw = b[i - 1u];
        if(aw != bw) {
            return (aw < bw) ? -1 : 1;
        }
    }
    return 0;
}

/* Subtract b from a in-place (a -= b, assuming a >= b). */
/**
 * @internal
 * @brief CC312 PKA sub little-endian.
 * @param a A parameter.
 * @param b B input.
 * @param n_words N words.
 */
static void cc312_sub_le(uint32_t *a, const uint32_t *b, uint32_t n_words)
{
    uint64_t borrow = 0u;
    uint32_t i;
    for(i = 0u; i < n_words; ++i) {
        uint64_t diff = (uint64_t)a[i] - (uint64_t)b[i] - borrow;
        a[i] = (uint32_t)diff;
        borrow = (diff >> 63) & 1u;
    }
}

/* Compute exact CC310/CC312 PKA Barrett tag Np = floor(2^(n_bits + 71) / N)
 * for any odd modulus N with exact bit length n_bits (2^(n_bits-1) < N < 2^n_bits).
 * Because N > 2^(n_bits-1), Np is strictly < 2^72 and fits in 3 little-endian words.
 * Uses normalized 3-limb Knuth long division (~20x faster than bit-by-bit). */
/**
 * @internal
 * @brief CC312 PKA compute barrett np.
 * @param np_out Np out output buffer.
 * @param n_le N little-endian input.
 * @param n_words N words.
 * @param n_bits N bits.
 */
static void cc312_compute_barrett_np(uint32_t np_out[3],
                                     const uint32_t *n_le,
                                     uint32_t n_words,
                                     uint32_t n_bits)
{
    uint32_t d[CC312_MODEXP_MAX_OP_WORDS];
    uint32_t rem[CC312_MODEXP_MAX_OP_WORDS + 1u];
    uint32_t shift = (32u - (n_bits & 31u)) & 31u;
    uint32_t d_hi;
    uint32_t i;
    int32_t step;

    memset(d, 0, (size_t)n_words * sizeof(uint32_t));
    memset(rem, 0, (size_t)(n_words + 1u) * sizeof(uint32_t));

    /* Normalize d = N * 2^shift so bit (32*n_words - 1) is 1 (d_hi >= 0x80000000). */
    if(shift == 0u) {
        memcpy(d, n_le, (size_t)n_words * sizeof(uint32_t));
    } else {
        uint32_t carry = 0u;
        for(i = 0u; i < n_words; ++i) {
            uint32_t w = n_le[i];
            d[i] = (w << shift) | carry;
            carry = w >> (32u - shift);
        }
    }
    d_hi = d[n_words - 1u];

    /* Numerator is 2^(32*n_words + 71) = (2^7) * 2^(32*(n_words + 2)).
     * Three Knuth word-division steps produce exact limbs np_out[2], np_out[1], np_out[0]. */
    rem[n_words] = 0x80u;

    for(step = 2; step >= 0; --step) {
        uint32_t qhat;
        uint64_t borrow = 0u;
        uint32_t rem_top;

        if(step < 2) {
            for(i = n_words; i > 0u; --i) {
                rem[i] = rem[i - 1u];
            }
            rem[0] = 0u;
        }

        if(rem[n_words] >= d_hi) {
            qhat = 0xffffffffu;
        } else {
            uint64_t num64 = ((uint64_t)rem[n_words] << 32) | (uint64_t)rem[n_words - 1u];
            qhat = (uint32_t)(num64 / (uint64_t)d_hi);
        }

        /* Subtract qhat * d from rem[0..n_words]. */
        for(i = 0u; i < n_words; ++i) {
            uint64_t prod = ((uint64_t)qhat * (uint64_t)d[i]) + borrow;
            uint32_t sub = (uint32_t)prod;
            borrow = prod >> 32;
            if(rem[i] < sub) {
                ++borrow;
            }
            rem[i] -= sub;
        }
        rem_top = rem[n_words] - (uint32_t)borrow;
        if((uint64_t)rem[n_words] < borrow) {
            /* Underflow: Knuth Theorem B guarantees at most 2 add-back steps. */
            int32_t signed_top = (int32_t)rem_top;
            while(signed_top < 0) {
                uint64_t carry = 0u;
                --qhat;
                for(i = 0u; i < n_words; ++i) {
                    uint64_t sum = (uint64_t)rem[i] + (uint64_t)d[i] + carry;
                    rem[i] = (uint32_t)sum;
                    carry = sum >> 32;
                }
                signed_top += (int32_t)carry;
            }
            rem[n_words] = (uint32_t)signed_top;
        } else {
            rem[n_words] = rem_top;
        }

        np_out[(uint32_t)step] = qhat;
    }

    noxtls_secure_zero(d, sizeof(d));
    noxtls_secure_zero(rem, sizeof(rem));
}

/**
 * @brief Hardware-accelerated modular exponentiation: out = base^exponent mod modulus.
 *
 * Uses CC310/CC312 PKA opcode CC312_OP_MOD_EXP (0x13).
 * On nRF52840 CC310 (2 KiB PKA SRAM), accelerates all odd moduli from 128 to
 * 2048 bits (RSA-1024, RSA-2048 full/CRT, RSA-3072 CRT 1536-bit factors,
 * RSA-4096 CRT 2048-bit factors, FFDHE-2048). On nRF5340 CC312 (4 KiB PKA
 * SRAM), accelerates up to 3072 bits. Unsupported sizes, even moduli, or busy
 * hardware return NOXTLS_RETURN_NOT_SUPPORTED for clean software fallback.
 * @param out Output buffer or value.
 * @param base Base input.
 * @param exponent Exponent input.
 * @param exp_len Exp len in bytes.
 * @param modulus Modulus input.
 * @param mod_len Mod len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_cc31x_pka_mod_exp(uint8_t *out,
                                         const uint8_t *base,
                                         const uint8_t *exponent,
                                         uint32_t exp_len,
                                         const uint8_t *modulus,
                                         uint32_t mod_len)
{
    uint32_t n_le[CC312_MODEXP_MAX_OP_WORDS];
    uint32_t base_res_le[CC312_MODEXP_MAX_OP_WORDS];
    uint32_t exp_le[CC312_MODEXP_MAX_OP_WORDS];
    uint32_t np_le[3];
    uint32_t n_bits;
    uint32_t e_bits;
    uint32_t n_bytes;
    uint32_t n_words;
    uint32_t op_words;
    uint32_t reg_words;
    uint32_t total_words;
    uint32_t i;
    uint32_t base_nonzero = 0u;
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if(out == NULL || base == NULL || exponent == NULL || modulus == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(mod_len == 0u || exp_len == 0u) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    /* CC31x PKA MOD_EXP requires an odd modulus in [MIN_BITS, MAX_BITS]. */
    if((modulus[mod_len - 1u] & 1u) == 0u) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    n_bits = cc312_be_bitlen(modulus, mod_len);
    if(n_bits < CC312_MODEXP_MIN_BITS || n_bits > CC312_MODEXP_MAX_BITS) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    e_bits = cc312_be_bitlen(exponent, exp_len);
    if(e_bits == 0u || e_bits > n_bits) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    n_bytes = (n_bits + 7u) / 8u;
    n_words = (n_bits + 31u) / 32u;
    op_words = ((n_bits + 63u) / 64u) * 2u;
    reg_words = op_words + CC312_MODEXP_EXTRA_WORDS;
    total_words = (6u * reg_words) + CC312_MODEXP_NP_WORDS;

    if(n_words > CC312_MODEXP_MAX_OP_WORDS ||
       reg_words > CC312_MODEXP_MAX_REG_WORDS ||
       total_words > CC312_PKA_SRAM_WORDS) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    /* Reject bases with non-zero bytes above the active modulus width. */
    if(mod_len > n_bytes) {
        for(i = 0u; i < (mod_len - n_bytes); ++i) {
            if(base[i] != 0u) {
                return NOXTLS_RETURN_NOT_SUPPORTED;
            }
        }
    }

    memset(n_le, 0, sizeof(n_le));
    memset(base_res_le, 0, sizeof(base_res_le));
    memset(exp_le, 0, sizeof(exp_le));
    memset(np_le, 0, sizeof(np_le));

    cc312_be_to_le_words(n_le, n_words, modulus + (mod_len - n_bytes), n_bytes);
    cc312_be_to_le_words(base_res_le, n_words, base + (mod_len - n_bytes), n_bytes);
    {
        uint32_t e_bytes = (e_bits + 7u) / 8u;
        cc312_be_to_le_words(exp_le, n_words, exponent + (exp_len - e_bytes), e_bytes);
    }

    /* Ensure 0 <= base < N; a single subtraction covers all base < 2*N. */
    if(cc312_cmp_le(base_res_le, n_le, n_words) >= 0) {
        cc312_sub_le(base_res_le, n_le, n_words);
        if(cc312_cmp_le(base_res_le, n_le, n_words) >= 0) {
            goto cleanup_stack;
        }
    }

    for(i = 0u; i < n_words; ++i) {
        base_nonzero |= base_res_le[i];
    }
    if(base_nonzero == 0u) {
        /* 0^e mod N = 0 for e > 0, N > 1. */
        memset(out, 0, (size_t)mod_len);
        rc = NOXTLS_RETURN_SUCCESS;
        goto cleanup_stack;
    }

    cc312_compute_barrett_np(np_le, n_le, n_words, n_bits);

    if(!noxtls_nordic_crypto_try_acquire()) {
        goto cleanup_stack;
    }

    s_cc312_fault = 0u;
    cc312_wrapper_enable(1u);
    cc312_mmio_write(CC312_PKA_CLOCK_OFF, 1u);
    cc312_mmio_write(CC312_PKA_RESET_OFF, 1u);
    if(!cc312_wait(CC312_PKA_DONE_OFF)) {
        goto cleanup_hw;
    }

    cc312_mmio_write(CC312_PKA_L0_OFF, n_bits);
    cc312_mmio_write(CC312_PKA_L1_OFF, reg_words * 32u);

    /* Pack the 6 full registers + 4-word Np tightly within CC312_PKA_SRAM_WORDS. */
    cc312_mmio_write(CC312_PKA_MAP_OFF + (CC312_ME_REG_N * 4u), 0u);
    cc312_mmio_write(CC312_PKA_MAP_OFF + (CC312_ME_REG_NP * 4u), reg_words);
    cc312_mmio_write(CC312_PKA_MAP_OFF + (CC312_ME_REG_BASE * 4u),
                     reg_words + CC312_MODEXP_NP_WORDS);
    cc312_mmio_write(CC312_PKA_MAP_OFF + (CC312_ME_REG_EXP * 4u),
                     (2u * reg_words) + CC312_MODEXP_NP_WORDS);
    cc312_mmio_write(CC312_PKA_MAP_OFF + (CC312_ME_REG_RES * 4u),
                     (3u * reg_words) + CC312_MODEXP_NP_WORDS);
    cc312_mmio_write(CC312_PKA_MAP_OFF + (CC312_REG_TEMP0 * 4u),
                     (4u * reg_words) + CC312_MODEXP_NP_WORDS);
    cc312_mmio_write(CC312_PKA_MAP_OFF + (CC312_REG_TEMP1 * 4u),
                     (5u * reg_words) + CC312_MODEXP_NP_WORDS);

    cc312_mmio_write(CC312_PKA_SPECIAL_MAP_OFF,
                     CC312_ME_REG_N | (CC312_ME_REG_NP << 5) |
                     (CC312_REG_TEMP0 << 10) | (CC312_REG_TEMP1 << 15));

    cc312_sram_write_padded(cc312_map(CC312_ME_REG_N), n_le, n_words, reg_words);
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_NP), np_le, 3u, CC312_MODEXP_NP_WORDS);
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_BASE), base_res_le, n_words, reg_words);
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_EXP), exp_le, n_words, reg_words);
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_RES), NULL, 0u, reg_words);
    cc312_sram_write_padded(cc312_map(CC312_REG_TEMP0), NULL, 0u, reg_words);
    cc312_sram_write_padded(cc312_map(CC312_REG_TEMP1), NULL, 0u, reg_words);
    if(s_cc312_fault != 0u) {
        goto cleanup_hw;
    }

    cc312_submit(CC312_OP_MOD_EXP, CC312_ME_REG_BASE, CC312_ME_REG_EXP,
                 CC312_ME_REG_RES, 0u);
    if(!cc312_wait(CC312_PKA_DONE_OFF) || s_cc312_fault != 0u) {
        goto cleanup_hw;
    }

    memset(base_res_le, 0, sizeof(base_res_le));
    cc312_read_le(CC312_ME_REG_RES, base_res_le, n_words);
    if(s_cc312_fault != 0u) {
        goto cleanup_hw;
    }

    if((n_bits & 31u) != 0u) {
        base_res_le[n_words - 1u] &= (1u << (n_bits & 31u)) - 1u;
    }
    if(cc312_cmp_le(base_res_le, n_le, n_words) >= 0) {
        goto cleanup_hw;
    }

    cc312_le_words_to_be(out, mod_len, base_res_le, n_words);
    ++s_cc312_modexp_operations;
    rc = NOXTLS_RETURN_SUCCESS;

cleanup_hw:
    s_cc312_last_status = cc312_mmio_read(CC312_PKA_STATUS_OFF);
    cc312_clear_sram_range(total_words);
    cc312_mmio_write(CC312_PKA_CLOCK_OFF, 0u);
    noxtls_nordic_crypto_release();
cleanup_stack:
    noxtls_secure_zero(n_le, sizeof(n_le));
    noxtls_secure_zero(base_res_le, sizeof(base_res_le));
    noxtls_secure_zero(exp_le, sizeof(exp_le));
    noxtls_secure_zero(np_le, sizeof(np_le));
    return rc;
}

/* Constant-time conditional subtraction on LE words: if a >= m, a -= m. */
/**
 * @internal
 * @brief CC312 PKA constant-time cond sub little-endian.
 * @param a A parameter.
 * @param m M input.
 * @param nw Nw parameter.
 */
static void cc312_ct_cond_sub_le(uint32_t *a, const uint32_t *m, uint32_t nw)
{
    uint32_t tmp[CC312_MODEXP_MAX_OP_WORDS];
    uint32_t borrow = 0u;
    uint32_t mask;
    uint32_t i;

    for(i = 0u; i < nw; ++i) {
        uint32_t ai = a[i];
        uint32_t mi = m[i];
        uint32_t d1 = ai - mi;
        uint32_t d2 = d1 - borrow;
        borrow = ((ai < mi) ? 1u : 0u) | ((d1 < borrow) ? 1u : 0u);
        tmp[i] = d2;
    }
    mask = 0u - (borrow ^ 1u);
    for(i = 0u; i < nw; ++i) {
        a[i] = (a[i] & ~mask) | (tmp[i] & mask);
    }
    noxtls_secure_zero(tmp, (size_t)nw * sizeof(uint32_t));
}

/**
 * @internal
 * @brief CC312 PKA little-endian is one.
 * @param w W input.
 * @param nw Nw parameter.
 * @return Computed result or status value.
 */
static int cc312_le_is_one(const uint32_t *w, uint32_t nw)
{
    uint32_t acc = w[0] ^ 1u;
    uint32_t i;
    for(i = 1u; i < nw; ++i) {
        acc |= w[i];
    }
    return (acc == 0u) ? 1 : 0;
}

/**
 * @internal
 * @brief CC312 PKA little-endian is zero.
 * @param w W input.
 * @param nw Nw parameter.
 * @return Computed result or status value.
 */
static uint32_t cc312_le_is_zero(const uint32_t *w, uint32_t nw)
{
    uint32_t acc = 0u;
    uint32_t i;
    for(i = 0u; i < nw; ++i) {
        acc |= w[i];
    }
    return 1u - ((acc | (0u - acc)) >> 31);
}

/* Configure a 7-register + Np PKA session for odd modulus n_le (n_bits, reg_words).
 * Registers mapped: 0=N, 1=NP, 2=BASE, 3=EXP, 4=RES, 5=AUX, 30=TEMP0, 31=TEMP1. */
/**
 * @internal
 * @brief CC312 PKA PKA begin mod session.
 * @param n_le N little-endian input.
 * @param np_le Np little-endian input.
 * @param n_words N words.
 * @param n_bits N bits.
 * @param reg_words Reg words.
 * @param total_words_out Total words out output buffer.
 * @return Computed result or status value.
 */
static int cc312_pka_begin_mod_session(const uint32_t *n_le,
                                       const uint32_t np_le[3],
                                       uint32_t n_words,
                                       uint32_t n_bits,
                                       uint32_t reg_words,
                                       uint32_t *total_words_out)
{
    uint32_t total = (7u * reg_words) + CC312_MODEXP_NP_WORDS;
    if(total > CC312_PKA_SRAM_WORDS) {
        return 0;
    }
    *total_words_out = total;

    s_cc312_fault = 0u;
    cc312_wrapper_enable(1u);
    (void)cc312_mmio_read(CC312_PKA_DONE_OFF);
    cc312_mmio_write(CC312_PKA_CLOCK_OFF, 1u);
    (void)cc312_mmio_read(CC312_PKA_DONE_OFF);
    cc312_mmio_write(CC312_PKA_RESET_OFF, 1u);
    if(!cc312_wait(CC312_PKA_DONE_OFF)) {
        return 0;
    }

    cc312_mmio_write(CC312_PKA_L0_OFF, n_bits);
    cc312_mmio_write(CC312_PKA_L1_OFF, reg_words * 32u);

    cc312_mmio_write(CC312_PKA_MAP_OFF + (CC312_ME_REG_N * 4u), 0u);
    cc312_mmio_write(CC312_PKA_MAP_OFF + (CC312_ME_REG_NP * 4u), reg_words);
    cc312_mmio_write(CC312_PKA_MAP_OFF + (CC312_ME_REG_BASE * 4u),
                     reg_words + CC312_MODEXP_NP_WORDS);
    cc312_mmio_write(CC312_PKA_MAP_OFF + (CC312_ME_REG_EXP * 4u),
                     (2u * reg_words) + CC312_MODEXP_NP_WORDS);
    cc312_mmio_write(CC312_PKA_MAP_OFF + (CC312_ME_REG_RES * 4u),
                     (3u * reg_words) + CC312_MODEXP_NP_WORDS);
    cc312_mmio_write(CC312_PKA_MAP_OFF + (CC312_ME_REG_AUX * 4u),
                     (4u * reg_words) + CC312_MODEXP_NP_WORDS);
    cc312_mmio_write(CC312_PKA_MAP_OFF + (CC312_REG_TEMP0 * 4u),
                     (5u * reg_words) + CC312_MODEXP_NP_WORDS);
    cc312_mmio_write(CC312_PKA_MAP_OFF + (CC312_REG_TEMP1 * 4u),
                     (6u * reg_words) + CC312_MODEXP_NP_WORDS);

    cc312_mmio_write(CC312_PKA_SPECIAL_MAP_OFF,
                     CC312_ME_REG_N | (CC312_ME_REG_NP << 5) |
                     (CC312_REG_TEMP0 << 10) | (CC312_REG_TEMP1 << 15));

    cc312_sram_write_padded(cc312_map(CC312_ME_REG_N), n_le, n_words, reg_words);
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_NP), np_le, 3u, CC312_MODEXP_NP_WORDS);
    cc312_sram_write_padded(cc312_map(CC312_REG_TEMP0), NULL, 0u, reg_words);
    cc312_sram_write_padded(cc312_map(CC312_REG_TEMP1), NULL, 0u, reg_words);
    return (s_cc312_fault == 0u) ? 1 : 0;
}

/**
 * @brief Hardware-accelerated modular multiplication: out = (a * b) mod modulus.
 *
 * Uses CC310/CC312 PKA opcode CC312_OP_MOD_MUL (0x11) for odd moduli in
 * [128, CC312_MODEXP_MAX_BITS] bits when a and b fit within mod_len bytes.
 * @param out Output buffer or value.
 * @param a A input.
 * @param a_len A len in bytes.
 * @param b B input.
 * @param b_len B len in bytes.
 * @param modulus Modulus input.
 * @param mod_len Mod len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_cc31x_pka_mod_mul(uint8_t *out,
                                         const uint8_t *a,
                                         uint32_t a_len,
                                         const uint8_t *b,
                                         uint32_t b_len,
                                         const uint8_t *modulus,
                                         uint32_t mod_len)
{
    uint32_t n_le[CC312_MODEXP_MAX_OP_WORDS];
    uint32_t a_le[CC312_MODEXP_MAX_OP_WORDS];
    uint32_t b_le[CC312_MODEXP_MAX_OP_WORDS];
    uint32_t np_le[3];
    uint32_t n_bits;
    uint32_t n_bytes;
    uint32_t n_words;
    uint32_t op_words;
    uint32_t reg_words;
    uint32_t total_words = 0u;
    uint32_t i;
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if(out == NULL || a == NULL || b == NULL || modulus == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(mod_len == 0u || a_len == 0u || b_len == 0u || (modulus[mod_len - 1u] & 1u) == 0u) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    n_bits = cc312_be_bitlen(modulus, mod_len);
    if(n_bits < CC312_MODEXP_MIN_BITS || n_bits > CC312_MODEXP_MAX_BITS) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    n_bytes = (n_bits + 7u) / 8u;
    n_words = (n_bits + 31u) / 32u;
    op_words = ((n_bits + 63u) / 64u) * 2u;
    reg_words = op_words + CC312_MODEXP_EXTRA_WORDS;
    if(n_words > CC312_MODEXP_MAX_OP_WORDS ||
       ((7u * reg_words) + CC312_MODEXP_NP_WORDS) > CC312_PKA_SRAM_WORDS) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    /* Require operands to fit within n_bytes (no significant bytes above active width). */
    if(a_len > n_bytes) {
        for(i = 0u; i < (a_len - n_bytes); ++i) {
            if(a[i] != 0u) {
                return NOXTLS_RETURN_NOT_SUPPORTED;
            }
        }
    }
    if(b_len > n_bytes) {
        for(i = 0u; i < (b_len - n_bytes); ++i) {
            if(b[i] != 0u) {
                return NOXTLS_RETURN_NOT_SUPPORTED;
            }
        }
    }

    memset(n_le, 0, sizeof(n_le));
    memset(a_le, 0, sizeof(a_le));
    memset(b_le, 0, sizeof(b_le));
    memset(np_le, 0, sizeof(np_le));

    cc312_be_to_le_words(n_le, n_words, modulus + (mod_len - n_bytes), n_bytes);
    {
        uint32_t al = (a_len > n_bytes) ? n_bytes : a_len;
        uint32_t bl = (b_len > n_bytes) ? n_bytes : b_len;
        cc312_be_to_le_words(a_le, n_words, a + (a_len - al), al);
        cc312_be_to_le_words(b_le, n_words, b + (b_len - bl), bl);
    }

    /* Constant-time reduce if in [N, 2N); reject if still >= N. */
    cc312_ct_cond_sub_le(a_le, n_le, n_words);
    cc312_ct_cond_sub_le(b_le, n_le, n_words);
    if(cc312_cmp_le(a_le, n_le, n_words) >= 0 || cc312_cmp_le(b_le, n_le, n_words) >= 0) {
        goto cleanup_stack;
    }

    cc312_compute_barrett_np(np_le, n_le, n_words, n_bits);

    if(!noxtls_nordic_crypto_try_acquire()) {
        goto cleanup_stack;
    }
    if(!cc312_pka_begin_mod_session(n_le, np_le, n_words, n_bits, reg_words, &total_words)) {
        goto cleanup_hw;
    }

    cc312_sram_write_padded(cc312_map(CC312_ME_REG_BASE), a_le, n_words, reg_words);
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_EXP), b_le, n_words, reg_words);
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_RES), NULL, 0u, reg_words);
    if(s_cc312_fault != 0u) {
        goto cleanup_hw;
    }

    cc312_submit(CC312_OP_MOD_MUL, CC312_ME_REG_BASE, CC312_ME_REG_EXP,
                 CC312_ME_REG_RES, 0u);
    if(!cc312_wait(CC312_PKA_DONE_OFF) || s_cc312_fault != 0u) {
        goto cleanup_hw;
    }

    memset(a_le, 0, sizeof(a_le));
    cc312_read_le(CC312_ME_REG_RES, a_le, n_words);
    if(s_cc312_fault != 0u) {
        goto cleanup_hw;
    }
    if((n_bits & 31u) != 0u) {
        a_le[n_words - 1u] &= (1u << (n_bits & 31u)) - 1u;
    }
    if(cc312_cmp_le(a_le, n_le, n_words) >= 0) {
        goto cleanup_hw;
    }

    cc312_le_words_to_be(out, mod_len, a_le, n_words);
    rc = NOXTLS_RETURN_SUCCESS;

cleanup_hw:
    s_cc312_last_status = cc312_mmio_read(CC312_PKA_STATUS_OFF);
    if(total_words > 0u) {
        cc312_clear_sram_range(total_words);
    }
    cc312_mmio_write(CC312_PKA_CLOCK_OFF, 0u);
    noxtls_nordic_crypto_release();
cleanup_stack:
    noxtls_secure_zero(n_le, sizeof(n_le));
    noxtls_secure_zero(a_le, sizeof(a_le));
    noxtls_secure_zero(b_le, sizeof(b_le));
    noxtls_secure_zero(np_le, sizeof(np_le));
    return rc;
}

/* Execute CC312_OP_MOD_INV (0x15) inside an active PKA session with N in REG_N.
 * CC310/CC312 hardware MOD_INV requires an odd operand; for even a in [2, N-1]
 * with odd N, N - a is odd and a^-1 = N - (N - a)^-1 (mod N).
 * Overwrites src_reg during hardware GCD; verifies orig_reg * dst_reg == 1 (mod N)
 * using chk_reg, which is both necessary and sufficient for gcd(a, N) == 1. */
/**
 * @internal
 * @brief CC312 PKA PKA mod inv active.
 * @param dst_reg Dst reg parameter.
 * @param src_reg Src reg parameter.
 * @param orig_reg Orig reg parameter.
 * @param chk_reg Chk reg parameter.
 * @param n_le N little-endian input.
 * @param n_words N words.
 * @param reg_words Reg words.
 * @return Computed result or status value.
 */
static int cc312_pka_mod_inv_active(uint32_t dst_reg,
                                    uint32_t src_reg,
                                    uint32_t orig_reg,
                                    uint32_t chk_reg,
                                    const uint32_t *n_le,
                                    uint32_t n_words,
                                    uint32_t reg_words)
{
    uint32_t tmp[CC312_MODEXP_MAX_OP_WORDS];
    uint32_t is_even;
    int ok = 0;

    memset(tmp, 0, (size_t)n_words * sizeof(uint32_t));
    cc312_read_le(src_reg, tmp, n_words);
    if(s_cc312_fault != 0u || cc312_le_is_zero(tmp, n_words) != 0u) {
        noxtls_secure_zero(tmp, (size_t)n_words * sizeof(uint32_t));
        return 0;
    }
    /* Save intact copy of a into orig_reg for post-inversion check. */
    cc312_sram_write_padded(cc312_map(orig_reg), tmp, n_words, reg_words);
    is_even = (tmp[0] & 1u) ^ 1u;

    if(is_even != 0u) {
        /* Compute N - a in LE words (guaranteed odd for odd N) and write to src_reg. */
        uint32_t borrow = 0u;
        uint32_t i;
        for(i = 0u; i < n_words; ++i) {
            uint32_t ni = n_le[i];
            uint32_t ti = tmp[i];
            uint32_t d1 = ni - ti;
            uint32_t d2 = d1 - borrow;
            borrow = ((ni < ti) ? 1u : 0u) | ((d1 < borrow) ? 1u : 0u);
            tmp[i] = d2;
        }
        cc312_sram_write_padded(cc312_map(src_reg), tmp, n_words, reg_words);
    }
    noxtls_secure_zero(tmp, (size_t)n_words * sizeof(uint32_t));

    cc312_submit(CC312_OP_MOD_INV, 0u, src_reg, dst_reg, 0u);
    if(!cc312_wait(CC312_PKA_DONE_OFF) || s_cc312_fault != 0u) {
        return 0;
    }

    if(is_even != 0u) {
        /* Result is N - dst_reg. */
        uint32_t borrow = 0u;
        uint32_t i;
        cc312_read_le(dst_reg, tmp, n_words);
        if(s_cc312_fault != 0u) {
            noxtls_secure_zero(tmp, (size_t)n_words * sizeof(uint32_t));
            return 0;
        }
        for(i = 0u; i < n_words; ++i) {
            uint32_t ni = n_le[i];
            uint32_t ti = tmp[i];
            uint32_t d1 = ni - ti;
            uint32_t d2 = d1 - borrow;
            borrow = ((ni < ti) ? 1u : 0u) | ((d1 < borrow) ? 1u : 0u);
            tmp[i] = d2;
        }
        cc312_sram_write_padded(cc312_map(dst_reg), tmp, n_words, reg_words);
        noxtls_secure_zero(tmp, (size_t)n_words * sizeof(uint32_t));
    }

    /* Verify orig_reg * dst_reg == 1 (mod N). */
    cc312_submit(CC312_OP_MOD_MUL, orig_reg, dst_reg, chk_reg, 0u);
    if(!cc312_wait(CC312_PKA_DONE_OFF) || s_cc312_fault != 0u) {
        return 0;
    }
    cc312_read_le(chk_reg, tmp, n_words);
    if(s_cc312_fault == 0u) {
        ok = cc312_le_is_one(tmp, n_words);
    }
    noxtls_secure_zero(tmp, (size_t)n_words * sizeof(uint32_t));
    return ok;
}

/**
 * @brief Hardware-accelerated modular inverse: out = a^-1 mod modulus (public/blinded inputs).
 *
 * Uses CC310/CC312 PKA opcode CC312_OP_MOD_INV (0x15), which computes REG_R = REG_B^-1 mod N
 * and overwrites REG_B with gcd(a, N). Verifies gcd == 1 and a * out == 1 (mod N).
 * @param out Output buffer or value.
 * @param a A input.
 * @param a_len A len in bytes.
 * @param modulus Modulus input.
 * @param mod_len Mod len in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_cc31x_pka_mod_inv(uint8_t *out,
                                         const uint8_t *a,
                                         uint32_t a_len,
                                         const uint8_t *modulus,
                                         uint32_t mod_len)
{
    uint32_t n_le[CC312_MODEXP_MAX_OP_WORDS];
    uint32_t a_le[CC312_MODEXP_MAX_OP_WORDS];
    uint32_t res_le[CC312_MODEXP_MAX_OP_WORDS];
    uint32_t np_le[3];
    uint32_t n_bits;
    uint32_t n_bytes;
    uint32_t n_words;
    uint32_t op_words;
    uint32_t reg_words;
    uint32_t total_words = 0u;
    uint32_t i;
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if(out == NULL || a == NULL || modulus == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(mod_len == 0u || a_len == 0u || (modulus[mod_len - 1u] & 1u) == 0u) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    n_bits = cc312_be_bitlen(modulus, mod_len);
    if(n_bits < CC312_MODEXP_MIN_BITS || n_bits > CC312_MODEXP_MAX_BITS) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    n_bytes = (n_bits + 7u) / 8u;
    n_words = (n_bits + 31u) / 32u;
    op_words = ((n_bits + 63u) / 64u) * 2u;
    reg_words = op_words + CC312_MODEXP_EXTRA_WORDS;
    if(n_words > CC312_MODEXP_MAX_OP_WORDS ||
       ((7u * reg_words) + CC312_MODEXP_NP_WORDS) > CC312_PKA_SRAM_WORDS) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    if(a_len > n_bytes) {
        for(i = 0u; i < (a_len - n_bytes); ++i) {
            if(a[i] != 0u) {
                return NOXTLS_RETURN_NOT_SUPPORTED;
            }
        }
    }

    memset(n_le, 0, sizeof(n_le));
    memset(a_le, 0, sizeof(a_le));
    memset(res_le, 0, sizeof(res_le));
    memset(np_le, 0, sizeof(np_le));

    cc312_be_to_le_words(n_le, n_words, modulus + (mod_len - n_bytes), n_bytes);
    {
        uint32_t al = (a_len > n_bytes) ? n_bytes : a_len;
        cc312_be_to_le_words(a_le, n_words, a + (a_len - al), al);
    }

    if(cc312_cmp_le(a_le, n_le, n_words) >= 0) {
        cc312_sub_le(a_le, n_le, n_words);
        if(cc312_cmp_le(a_le, n_le, n_words) >= 0) {
            goto cleanup_stack;
        }
    }
    if(cc312_le_is_zero(a_le, n_words) != 0u) {
        rc = NOXTLS_RETURN_FAILED;
        goto cleanup_stack;
    }

    cc312_compute_barrett_np(np_le, n_le, n_words, n_bits);

    if(!noxtls_nordic_crypto_try_acquire()) {
        goto cleanup_stack;
    }
    if(!cc312_pka_begin_mod_session(n_le, np_le, n_words, n_bits, reg_words, &total_words)) {
        goto cleanup_hw;
    }

    /* REG_EXP receives a; cc312_pka_mod_inv_active saves a in REG_BASE and verifies a*inv == 1. */
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_EXP), a_le, n_words, reg_words);
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_RES), NULL, 0u, reg_words);
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_AUX), NULL, 0u, reg_words);
    if(s_cc312_fault != 0u) {
        goto cleanup_hw;
    }

    if(!cc312_pka_mod_inv_active(CC312_ME_REG_RES, CC312_ME_REG_EXP,
                                 CC312_ME_REG_BASE, CC312_ME_REG_AUX,
                                 n_le, n_words, reg_words)) {
        rc = (s_cc312_fault != 0u) ? NOXTLS_RETURN_NOT_SUPPORTED : NOXTLS_RETURN_FAILED;
        goto cleanup_hw;
    }

    memset(res_le, 0, sizeof(res_le));
    cc312_read_le(CC312_ME_REG_RES, res_le, n_words);
    if(s_cc312_fault != 0u) {
        goto cleanup_hw;
    }
    if((n_bits & 31u) != 0u) {
        res_le[n_words - 1u] &= (1u << (n_bits & 31u)) - 1u;
    }
    if(cc312_cmp_le(res_le, n_le, n_words) >= 0) {
        goto cleanup_hw;
    }

    cc312_le_words_to_be(out, mod_len, res_le, n_words);
    rc = NOXTLS_RETURN_SUCCESS;

cleanup_hw:
    s_cc312_last_status = cc312_mmio_read(CC312_PKA_STATUS_OFF);
    if(total_words > 0u) {
        cc312_clear_sram_range(total_words);
    }
    cc312_mmio_write(CC312_PKA_CLOCK_OFF, 0u);
    noxtls_nordic_crypto_release();
cleanup_stack:
    noxtls_secure_zero(n_le, sizeof(n_le));
    noxtls_secure_zero(a_le, sizeof(a_le));
    noxtls_secure_zero(res_le, sizeof(res_le));
    noxtls_secure_zero(np_le, sizeof(np_le));
    return rc;
}

/* Constant-time 5-bit fixed-window modular exponentiation inside an active PKA session
 * (N and Np already loaded). Uses CC312_OP_MOD_MUL (0x11) and interleaves 4 register-resident
 * 8-word CT scan chunks between the 5 hardware squarings so each ~950-cycle CPU scan hides
 * completely behind a ~2625-cycle PKA squaring with zero PKA stalls. */
/**
 * @internal
 * @brief CC312 PKA PKA mod exp win5 constant-time.
 * @param res_le Res little-endian output buffer.
 * @param base_le Base little-endian input.
 * @param exp_le Exp little-endian input.
 * @param n_words N words.
 * @param n_bits N bits.
 * @param reg_words Reg words.
 * @return Computed result or status value.
 */
static int cc312_pka_mod_exp_win5_ct(uint32_t *res_le,
                                     const uint32_t *base_le,
                                     const uint32_t *exp_le,
                                     uint32_t n_words,
                                     uint32_t n_bits,
                                     uint32_t reg_words)
{
    uint32_t tbl[32][32];
    uint32_t sel[32];
    uint32_t aux_addr;
    uint32_t n_wins;
    int32_t win;
    uint32_t k;
    uint32_t w;
    int ok = 0;

    if(n_words == 0u || n_words > 32u || n_bits == 0u) {
        return 0;
    }

    memset(tbl, 0, sizeof(tbl));
    memset(sel, 0, sizeof(sel));
    tbl[0][0] = 1u;
    memcpy(tbl[1], base_le, (size_t)n_words * sizeof(uint32_t));
    aux_addr = cc312_map(CC312_ME_REG_AUX);

    /* Precompute base^2..base^31 into tbl[2..31] and zero-pad AUX once (read-only in loop). */
    cc312_sram_write_padded(aux_addr, NULL, 0u, reg_words);
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_BASE), base_le, n_words, reg_words);
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_RES), base_le, n_words, reg_words);
    if(s_cc312_fault != 0u) {
        goto done;
    }

    for(k = 2u; k < 32u; ++k) {
        cc312_submit(CC312_OP_MOD_MUL, CC312_ME_REG_RES, CC312_ME_REG_BASE,
                     CC312_ME_REG_RES, 0u);
        cc312_read_le(CC312_ME_REG_RES, tbl[k], n_words);
        if(s_cc312_fault != 0u) {
            goto done;
        }
    }

    n_wins = (n_bits + 4u) / 5u;

    /* Load top window directly into REG_RES. */
    {
        uint32_t bit_pos = (n_wins - 1u) * 5u;
        uint32_t wi = bit_pos >> 5;
        uint32_t bo = bit_pos & 31u;
        uint32_t digit = exp_le[wi] >> bo;
        if(bo > 27u && (wi + 1u) < n_words) {
            digit |= exp_le[wi + 1u] << (32u - bo);
        }
        digit &= 0x1fu;
        memset(sel, 0, (size_t)n_words * sizeof(uint32_t));
        for(k = 0u; k < 32u; ++k) {
            uint32_t diff = k ^ digit;
            uint32_t mask = ((diff | (0u - diff)) >> 31) - 1u;
            for(w = 0u; w < n_words; ++w) {
                sel[w] |= tbl[k][w] & mask;
            }
        }
        cc312_sram_write_padded(cc312_map(CC312_ME_REG_RES), sel, n_words, reg_words);
        if(s_cc312_fault != 0u) {
            goto done;
        }
    }

    /* Remaining windows: interleave 4 register-resident 8-word CT scan chunks between the
     * 5 PKA squarings when n_words == 32 (RSA-2048 CRT), keeping s0..s7 in CPU registers. */
    for(win = (int32_t)n_wins - 2; win >= 0; --win) {
        uint32_t bit_pos = (uint32_t)win * 5u;
        uint32_t wi = bit_pos >> 5;
        uint32_t bo = bit_pos & 31u;
        uint32_t digit;
        uint32_t chunk;

        digit = exp_le[wi] >> bo;
        if(bo > 27u && (wi + 1u) < n_words) {
            digit |= exp_le[wi + 1u] << (32u - bo);
        }
        digit &= 0x1fu;

        if(n_words == 32u) {
            for(chunk = 0u; chunk < 4u; ++chunk) {
                uint32_t w0 = chunk * 8u;
                uint32_t s0 = 0u;
                uint32_t s1 = 0u;
                uint32_t s2 = 0u;
                uint32_t s3 = 0u;
                uint32_t s4 = 0u;
                uint32_t s5 = 0u;
                uint32_t s6 = 0u;
                uint32_t s7 = 0u;

                cc312_submit(CC312_OP_MOD_MUL, CC312_ME_REG_RES, CC312_ME_REG_RES,
                             CC312_ME_REG_RES, 0u);
                for(k = 0u; k < 32u; ++k) {
                    uint32_t diff = k ^ digit;
                    uint32_t mask = ((diff | (0u - diff)) >> 31) - 1u;
                    const uint32_t *row = &tbl[k][w0];
                    s0 |= row[0] & mask;
                    s1 |= row[1] & mask;
                    s2 |= row[2] & mask;
                    s3 |= row[3] & mask;
                    s4 |= row[4] & mask;
                    s5 |= row[5] & mask;
                    s6 |= row[6] & mask;
                    s7 |= row[7] & mask;
                }
                sel[w0 + 0u] = s0;
                sel[w0 + 1u] = s1;
                sel[w0 + 2u] = s2;
                sel[w0 + 3u] = s3;
                sel[w0 + 4u] = s4;
                sel[w0 + 5u] = s5;
                sel[w0 + 6u] = s6;
                sel[w0 + 7u] = s7;
            }
            cc312_submit(CC312_OP_MOD_MUL, CC312_ME_REG_RES, CC312_ME_REG_RES,
                         CC312_ME_REG_RES, 0u);
        } else {
            memset(sel, 0, (size_t)n_words * sizeof(uint32_t));
            for(chunk = 0u; chunk < 4u; ++chunk) {
                uint32_t k_start = chunk * 8u;
                uint32_t k_end = k_start + 8u;
                cc312_submit(CC312_OP_MOD_MUL, CC312_ME_REG_RES, CC312_ME_REG_RES,
                             CC312_ME_REG_RES, 0u);
                for(k = k_start; k < k_end; ++k) {
                    uint32_t diff = k ^ digit;
                    uint32_t mask = ((diff | (0u - diff)) >> 31) - 1u;
                    for(w = 0u; w < n_words; ++w) {
                        sel[w] |= tbl[k][w] & mask;
                    }
                }
            }
            cc312_submit(CC312_OP_MOD_MUL, CC312_ME_REG_RES, CC312_ME_REG_RES,
                         CC312_ME_REG_RES, 0u);
        }

        cc312_sram_write_padded(aux_addr, sel, n_words, n_words);
        cc312_submit(CC312_OP_MOD_MUL, CC312_ME_REG_RES, CC312_ME_REG_AUX,
                     CC312_ME_REG_RES, 0u);
        if(s_cc312_fault != 0u) {
            goto done;
        }
    }

    if(!cc312_wait(CC312_PKA_DONE_OFF) || s_cc312_fault != 0u) {
        goto done;
    }
    cc312_read_le(CC312_ME_REG_RES, res_le, n_words);
    if(s_cc312_fault == 0u) {
        ok = 1;
    }

done:
    noxtls_secure_zero(tbl, sizeof(tbl));
    noxtls_secure_zero(sel, sizeof(sel));
    return ok;
}

/* Constant-time split reduction inside an active PKA session:
 * dst_reg = (x_le[0..2*pw-1]) mod p_le, where p_le has bit (32*pw - 1) set so
 * r_p = 2^(32*pw) - p_le satisfies 0 < r_p < p_le. Clobbers BASE, EXP, AUX. */
/**
 * @internal
 * @brief CC312 PKA PKA split mod constant-time.
 * @param dst_reg Dst reg parameter.
 * @param x_le X little-endian input.
 * @param p_le P little-endian input.
 * @param rp_le Rp little-endian input.
 * @param pw Pw parameter.
 * @param reg_words Reg words.
 * @return Computed result or status value.
 */
static int cc312_pka_split_mod_ct(uint32_t dst_reg,
                                  const uint32_t *x_le,
                                  const uint32_t *p_le,
                                  const uint32_t *rp_le,
                                  uint32_t pw,
                                  uint32_t reg_words)
{
    uint32_t lo[32];
    uint32_t hi[32];

    if(pw > 32u) {
        return 0;
    }
    memcpy(lo, x_le, (size_t)pw * sizeof(uint32_t));
    memcpy(hi, x_le + pw, (size_t)pw * sizeof(uint32_t));
    cc312_ct_cond_sub_le(lo, p_le, pw);
    cc312_ct_cond_sub_le(hi, p_le, pw);

    cc312_sram_write_padded(cc312_map(CC312_ME_REG_BASE), hi, pw, reg_words);
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_EXP), rp_le, pw, reg_words);
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_AUX), lo, pw, reg_words);
    noxtls_secure_zero(lo, sizeof(lo));
    noxtls_secure_zero(hi, sizeof(hi));
    if(s_cc312_fault != 0u) {
        return 0;
    }

    cc312_submit(CC312_OP_MOD_MUL, CC312_ME_REG_BASE, CC312_ME_REG_EXP,
                 CC312_ME_REG_BASE, 0u);
    cc312_submit(CC312_OP_MOD_ADD, CC312_ME_REG_BASE, CC312_ME_REG_AUX,
                 dst_reg, 0u);
    return (s_cc312_fault == 0u) ? 1 : 0;
}

/* Out (2*pw words) = addend (pw words) + a (pw words) * b (pw words), LE 32-bit limbs. */
/**
 * @internal
 * @brief CC312 PKA garner recombine little-endian.
 * @param out Output buffer or value.
 * @param addend Addend input.
 * @param a A input.
 * @param b B input.
 * @param pw Pw parameter.
 */
static void cc312_garner_recombine_le(uint32_t *out,
                                      const uint32_t *addend,
                                      const uint32_t *a,
                                      const uint32_t *b,
                                      uint32_t pw)
{
    uint32_t i;
    uint32_t j;

    memset(out, 0, (size_t)(2u * pw) * sizeof(uint32_t));
    for(i = 0u; i < pw; ++i) {
        out[i] = addend[i];
    }
    for(i = 0u; i < pw; ++i) {
        uint32_t ai = a[i];
        uint32_t carry = 0u;
        for(j = 0u; j < pw; ++j) {
#if defined(__ARM_FEATURE_DSP) && defined(__arm__) && defined(__thumb2__) && defined(__GNUC__)
            uint32_t lo = out[i + j];
            __asm__("umaal %0, %1, %2, %3" : "+r"(lo), "+r"(carry) : "r"(ai), "r"(b[j]));
            out[i + j] = lo;
#else
            uint64_t t = (uint64_t)out[i + j] + ((uint64_t)ai * (uint64_t)b[j]) + (uint64_t)carry;
            out[i + j] = (uint32_t)t;
            carry = (uint32_t)(t >> 32);
#endif
        }
        for(j = i + pw; (j < (2u * pw)) && (carry != 0u); ++j) {
            uint32_t s = out[j] + carry;
            carry = (s < out[j]) ? 1u : 0u;
            out[j] = s;
        }
    }
}

/**
 * @brief Fused clean-room CC310/CC312 PKA blinded + fault-checked RSA CRT private op.
 *
 * Uses 3 PKA sessions total:
 *   1. mod q: per-prime NX-15 masked blinding (r_q, s_q) + CT 5-bit windowed m2 = x_q^dq * r_q^-1
 *   2. mod p: per-prime NX-15 masked blinding (r_p, s_p) + CT 5-bit windowed m1 = x_p^dp * r_p^-1
 *             + Garner recombination y = m2 + ((m1 - m2) * qi mod p) * q
 *   3. mod n: full-modulus Bellcore fault verification y^e == input (mod n) before release.
 * @param output Output output buffer.
 * @param input Input input.
 * @param len Length in bytes or elements.
 * @param n N input.
 * @param e E input.
 * @param e_len E len in bytes.
 * @param p P input.
 * @param q Q input.
 * @param dp Dp input.
 * @param dq Dq input.
 * @param qi Qi input.
 * @param rand_r Rand r input.
 * @param rand_s Rand s input.
 * @param fault Optional fault-detection flag output.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_cc31x_pka_rsa_crt_private_op(uint8_t *output,
                                                    const uint8_t *input,
                                                    uint32_t len,
                                                    const uint8_t *n,
                                                    const uint8_t *e,
                                                    uint32_t e_len,
                                                    const uint8_t *p,
                                                    const uint8_t *q,
                                                    const uint8_t *dp,
                                                    const uint8_t *dq,
                                                    const uint8_t *qi,
                                                    const uint8_t *rand_r,
                                                    const uint8_t *rand_s,
                                                    uint32_t *fault)
{
    uint32_t n_le[CC312_MODEXP_MAX_OP_WORDS];
    uint32_t e_le[CC312_MODEXP_MAX_OP_WORDS];
    uint32_t in_le[CC312_MODEXP_MAX_OP_WORDS];
    uint32_t x_le[CC312_MODEXP_MAX_OP_WORDS];
    uint32_t y_le[CC312_MODEXP_MAX_OP_WORDS];
    uint32_t p_le[32];
    uint32_t q_le[32];
    uint32_t rp_le[32];
    uint32_t rq_le[32];
    uint32_t dp_le[32];
    uint32_t dq_le[32];
    uint32_t qi_le[32];
    uint32_t r_p_le[32];
    uint32_t s_p_le[32];
    uint32_t r_q_le[32];
    uint32_t s_q_le[32];
    uint32_t m1_le[32];
    uint32_t m2_le[32];
    uint32_t r_inv_le[32];
    uint32_t h_le[32];
    uint32_t np_n[3];
    uint32_t np_p[3];
    uint32_t np_q[3];
    uint32_t pl;
    uint32_t nw;
    uint32_t pw;
    uint32_t n_bits;
    uint32_t p_bits;
    uint32_t q_bits;
    uint32_t e_bits;
    uint32_t reg_w_n;
    uint32_t reg_w_p;
    uint32_t total_words = 0u;
    uint32_t max_cleared = 0u;
    uint32_t i;
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if(output == NULL || input == NULL || n == NULL || e == NULL ||
       p == NULL || q == NULL || dp == NULL || dq == NULL || qi == NULL ||
       rand_r == NULL || rand_s == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    /* Support exact word-aligned RSA CRT moduli up to 2048-bit (1024-bit CRT primes). */
    if((len < 32u) || ((len & 7u) != 0u) || (len > (CC312_MODEXP_MAX_OP_WORDS * 4u))) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    pl = len >> 1;
    nw = len >> 2;
    pw = pl >> 2;
    if(pw > 32u || (n[len - 1u] & 1u) == 0u || (p[pl - 1u] & 1u) == 0u || (q[pl - 1u] & 1u) == 0u) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    n_bits = cc312_be_bitlen(n, len);
    p_bits = cc312_be_bitlen(p, pl);
    q_bits = cc312_be_bitlen(q, pl);
    e_bits = cc312_be_bitlen(e, e_len);
    if(n_bits != (len * 8u) || p_bits != (pl * 8u) || q_bits != (pl * 8u) ||
       e_bits == 0u || e_bits > n_bits || n_bits > CC312_MODEXP_MAX_BITS) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    /* For per-prime r_p^e / r_q^e blinding, require e < 2^(p_bits) (always true for standard RSA). */
    if(e_bits > p_bits) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    reg_w_n = (((n_bits + 63u) / 64u) * 2u) + CC312_MODEXP_EXTRA_WORDS;
    reg_w_p = (((p_bits + 63u) / 64u) * 2u) + CC312_MODEXP_EXTRA_WORDS;
    if(((7u * reg_w_n) + CC312_MODEXP_NP_WORDS) > CC312_PKA_SRAM_WORDS) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    memset(n_le, 0, sizeof(n_le));
    memset(e_le, 0, sizeof(e_le));
    memset(in_le, 0, sizeof(in_le));
    memset(x_le, 0, sizeof(x_le));
    memset(y_le, 0, sizeof(y_le));
    memset(p_le, 0, sizeof(p_le));
    memset(q_le, 0, sizeof(q_le));
    memset(rp_le, 0, sizeof(rp_le));
    memset(rq_le, 0, sizeof(rq_le));
    memset(dp_le, 0, sizeof(dp_le));
    memset(dq_le, 0, sizeof(dq_le));
    memset(qi_le, 0, sizeof(qi_le));
    memset(r_p_le, 0, sizeof(r_p_le));
    memset(s_p_le, 0, sizeof(s_p_le));
    memset(r_q_le, 0, sizeof(r_q_le));
    memset(s_q_le, 0, sizeof(s_q_le));
    memset(m1_le, 0, sizeof(m1_le));
    memset(m2_le, 0, sizeof(m2_le));
    memset(r_inv_le, 0, sizeof(r_inv_le));
    memset(h_le, 0, sizeof(h_le));

    cc312_be_to_le_words(n_le, nw, n, len);
    {
        uint32_t eb = (e_bits + 7u) / 8u;
        cc312_be_to_le_words(e_le, nw, e + (e_len - eb), eb);
    }
    cc312_be_to_le_words(in_le, nw, input, len);
    cc312_be_to_le_words(p_le, pw, p, pl);
    cc312_be_to_le_words(q_le, pw, q, pl);
    cc312_be_to_le_words(dp_le, pw, dp, pl);
    cc312_be_to_le_words(dq_le, pw, dq, pl);
    cc312_be_to_le_words(qi_le, pw, qi, pl);

    /* Independent pl-byte blinding/masking scalars per CRT prime from rand_r and rand_s. */
    cc312_be_to_le_words(r_p_le, pw, rand_r, pl);
    cc312_be_to_le_words(r_q_le, pw, rand_r + pl, pl);
    cc312_be_to_le_words(s_p_le, pw, rand_s, pl);
    cc312_be_to_le_words(s_q_le, pw, rand_s + pl, pl);

    cc312_ct_cond_sub_le(r_p_le, p_le, pw);
    cc312_ct_cond_sub_le(s_p_le, p_le, pw);
    cc312_ct_cond_sub_le(r_q_le, q_le, pw);
    cc312_ct_cond_sub_le(s_q_le, q_le, pw);
    if((cc312_le_is_zero(r_p_le, pw) | cc312_le_is_zero(s_p_le, pw) |
        cc312_le_is_zero(r_q_le, pw) | cc312_le_is_zero(s_q_le, pw)) != 0u ||
       cc312_cmp_le(in_le, n_le, nw) >= 0) {
        goto cleanup_stack;
    }

    /* Compute 2^(32*pw) - p and 2^(32*pw) - q (exact 2's complement over pw words). */
    {
        uint32_t bp = 0u;
        uint32_t bq = 0u;
        for(i = 0u; i < pw; ++i) {
            uint32_t d1p = 0u - p_le[i];
            uint32_t d2p = d1p - bp;
            bp = ((p_le[i] != 0u) ? 1u : 0u) | ((d1p < bp) ? 1u : 0u);
            rp_le[i] = d2p;

            uint32_t d1q = 0u - q_le[i];
            uint32_t d2q = d1q - bq;
            bq = ((q_le[i] != 0u) ? 1u : 0u) | ((d1q < bq) ? 1u : 0u);
            rq_le[i] = d2q;
        }
    }

    cc312_compute_barrett_np(np_n, n_le, nw, n_bits);
    cc312_compute_barrett_np(np_p, p_le, pw, p_bits);
    cc312_compute_barrett_np(np_q, q_le, pw, q_bits);

    if(!noxtls_nordic_crypto_try_acquire()) {
        goto cleanup_stack;
    }

    /* ---- PKA Session 1 (mod q): blinded m2 = ((in mod q) * r_q^e)^dq * r_q^-1 mod q ---- */
    if(!cc312_pka_begin_mod_session(q_le, np_q, pw, q_bits, reg_w_p, &total_words)) {
        goto cleanup_hw;
    }
    if(total_words > max_cleared) {
        max_cleared = total_words;
    }

    /* Masked inverse: r_q_inv = (r_q * s_q)^-1 * s_q mod q (NX-15). */
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_BASE), r_q_le, pw, reg_w_p);
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_EXP), s_q_le, pw, reg_w_p);
    cc312_submit(CC312_OP_MOD_MUL, CC312_ME_REG_BASE, CC312_ME_REG_EXP, CC312_ME_REG_RES, 0u);
    if(!cc312_pka_mod_inv_active(CC312_ME_REG_AUX, CC312_ME_REG_RES,
                                 CC312_ME_REG_BASE, CC312_ME_REG_EXP,
                                 q_le, pw, reg_w_p)) {
        goto cleanup_hw;
    }
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_EXP), s_q_le, pw, reg_w_p);
    cc312_submit(CC312_OP_MOD_MUL, CC312_ME_REG_AUX, CC312_ME_REG_EXP, CC312_ME_REG_RES, 0u);
    cc312_read_le(CC312_ME_REG_RES, r_inv_le, pw);

    /* Blinded base mod q: x_q = (in mod q) * (r_q^e mod q) mod q. */
    if(!cc312_pka_split_mod_ct(CC312_ME_REG_RES, in_le, q_le, rq_le, pw, reg_w_p)) {
        goto cleanup_hw;
    }
    cc312_read_le(CC312_ME_REG_RES, h_le, pw);
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_BASE), r_q_le, pw, reg_w_p);
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_EXP), e_le, pw, reg_w_p);
    cc312_submit(CC312_OP_MOD_EXP, CC312_ME_REG_BASE, CC312_ME_REG_EXP, CC312_ME_REG_RES, 0u);
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_AUX), h_le, pw, reg_w_p);
    cc312_submit(CC312_OP_MOD_MUL, CC312_ME_REG_RES, CC312_ME_REG_AUX, CC312_ME_REG_RES, 0u);
    cc312_read_le(CC312_ME_REG_RES, h_le, pw);
    if(s_cc312_fault != 0u) {
        goto cleanup_hw;
    }

    if(!cc312_pka_mod_exp_win5_ct(m2_le, h_le, dq_le, pw, q_bits, reg_w_p)) {
        goto cleanup_hw;
    }
    /* Unblind m2 = m2_blind * r_q_inv mod q. */
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_BASE), m2_le, pw, reg_w_p);
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_EXP), r_inv_le, pw, reg_w_p);
    cc312_submit(CC312_OP_MOD_MUL, CC312_ME_REG_BASE, CC312_ME_REG_EXP, CC312_ME_REG_RES, 0u);
    cc312_read_le(CC312_ME_REG_RES, m2_le, pw);
    if(s_cc312_fault != 0u) {
        goto cleanup_hw;
    }

    /* ---- PKA Session 2 (mod p): blinded m1 + Garner recombination in one mod-p session ---- */
    if(!cc312_pka_begin_mod_session(p_le, np_p, pw, p_bits, reg_w_p, &total_words)) {
        goto cleanup_hw;
    }
    if(total_words > max_cleared) {
        max_cleared = total_words;
    }

    /* Masked inverse: r_p_inv = (r_p * s_p)^-1 * s_p mod p (NX-15). */
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_BASE), r_p_le, pw, reg_w_p);
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_EXP), s_p_le, pw, reg_w_p);
    cc312_submit(CC312_OP_MOD_MUL, CC312_ME_REG_BASE, CC312_ME_REG_EXP, CC312_ME_REG_RES, 0u);
    if(!cc312_pka_mod_inv_active(CC312_ME_REG_AUX, CC312_ME_REG_RES,
                                 CC312_ME_REG_BASE, CC312_ME_REG_EXP,
                                 p_le, pw, reg_w_p)) {
        goto cleanup_hw;
    }
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_EXP), s_p_le, pw, reg_w_p);
    cc312_submit(CC312_OP_MOD_MUL, CC312_ME_REG_AUX, CC312_ME_REG_EXP, CC312_ME_REG_RES, 0u);
    cc312_read_le(CC312_ME_REG_RES, r_inv_le, pw);

    /* Blinded base mod p: x_p = (in mod p) * (r_p^e mod p) mod p. */
    if(!cc312_pka_split_mod_ct(CC312_ME_REG_RES, in_le, p_le, rp_le, pw, reg_w_p)) {
        goto cleanup_hw;
    }
    cc312_read_le(CC312_ME_REG_RES, h_le, pw);
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_BASE), r_p_le, pw, reg_w_p);
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_EXP), e_le, pw, reg_w_p);
    cc312_submit(CC312_OP_MOD_EXP, CC312_ME_REG_BASE, CC312_ME_REG_EXP, CC312_ME_REG_RES, 0u);
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_AUX), h_le, pw, reg_w_p);
    cc312_submit(CC312_OP_MOD_MUL, CC312_ME_REG_RES, CC312_ME_REG_AUX, CC312_ME_REG_RES, 0u);
    cc312_read_le(CC312_ME_REG_RES, h_le, pw);
    if(s_cc312_fault != 0u) {
        goto cleanup_hw;
    }

    if(!cc312_pka_mod_exp_win5_ct(m1_le, h_le, dp_le, pw, p_bits, reg_w_p)) {
        goto cleanup_hw;
    }

    /* Unblind m1 AND compute Garner h_y = (m1 - (m2 mod p)) * qi mod p in one pipeline! */
    memcpy(h_le, m2_le, (size_t)pw * sizeof(uint32_t));
    cc312_ct_cond_sub_le(h_le, p_le, pw);
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_BASE), m1_le, pw, reg_w_p);
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_EXP), r_inv_le, pw, reg_w_p);
    cc312_submit(CC312_OP_MOD_MUL, CC312_ME_REG_BASE, CC312_ME_REG_EXP, CC312_ME_REG_BASE, 0u);
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_EXP), h_le, pw, reg_w_p);
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_AUX), qi_le, pw, reg_w_p);
    cc312_submit(CC312_OP_MOD_SUB, CC312_ME_REG_BASE, CC312_ME_REG_EXP, CC312_ME_REG_RES, 0u);
    cc312_submit(CC312_OP_MOD_MUL, CC312_ME_REG_RES, CC312_ME_REG_AUX, CC312_ME_REG_RES, 0u);
    cc312_read_le(CC312_ME_REG_RES, h_le, pw);
    if(s_cc312_fault != 0u) {
        goto cleanup_hw;
    }
    cc312_garner_recombine_le(y_le, m2_le, h_le, q_le, pw);

    /* ---- PKA Session 3 (mod n): full-modulus Bellcore fault check y^e == input ---- */
    if(!cc312_pka_begin_mod_session(n_le, np_n, nw, n_bits, reg_w_n, &total_words)) {
        goto cleanup_hw;
    }
    if(total_words > max_cleared) {
        max_cleared = total_words;
    }

    cc312_sram_write_padded(cc312_map(CC312_ME_REG_BASE), y_le, nw, reg_w_n);
    cc312_sram_write_padded(cc312_map(CC312_ME_REG_EXP), e_le, nw, reg_w_n);
    cc312_submit(CC312_OP_MOD_EXP, CC312_ME_REG_BASE, CC312_ME_REG_EXP, CC312_ME_REG_RES, 0u);
    cc312_read_le(CC312_ME_REG_RES, x_le, nw);
    if(s_cc312_fault != 0u) {
        goto cleanup_hw;
    }

    {
        uint32_t diff = 0u;
        for(i = 0u; i < nw; ++i) {
            diff |= x_le[i] ^ in_le[i];
        }
        if(diff != 0u) {
            if(fault != NULL) {
                *fault = 1u;
            }
            rc = NOXTLS_RETURN_FAILED;
            goto cleanup_hw;
        }
    }

    cc312_le_words_to_be(output, len, y_le, nw);
    s_cc312_modexp_operations += 2u;
    rc = NOXTLS_RETURN_SUCCESS;

cleanup_hw:
    s_cc312_last_status = cc312_mmio_read(CC312_PKA_STATUS_OFF);
    if(max_cleared > 0u) {
        cc312_clear_sram_range(max_cleared);
    }
    cc312_mmio_write(CC312_PKA_CLOCK_OFF, 0u);
    noxtls_nordic_crypto_release();
cleanup_stack:
    noxtls_secure_zero(n_le, sizeof(n_le));
    noxtls_secure_zero(e_le, sizeof(e_le));
    noxtls_secure_zero(in_le, sizeof(in_le));
    noxtls_secure_zero(x_le, sizeof(x_le));
    noxtls_secure_zero(y_le, sizeof(y_le));
    noxtls_secure_zero(p_le, sizeof(p_le));
    noxtls_secure_zero(q_le, sizeof(q_le));
    noxtls_secure_zero(rp_le, sizeof(rp_le));
    noxtls_secure_zero(rq_le, sizeof(rq_le));
    noxtls_secure_zero(dp_le, sizeof(dp_le));
    noxtls_secure_zero(dq_le, sizeof(dq_le));
    noxtls_secure_zero(qi_le, sizeof(qi_le));
    noxtls_secure_zero(r_p_le, sizeof(r_p_le));
    noxtls_secure_zero(s_p_le, sizeof(s_p_le));
    noxtls_secure_zero(r_q_le, sizeof(r_q_le));
    noxtls_secure_zero(s_q_le, sizeof(s_q_le));
    noxtls_secure_zero(m1_le, sizeof(m1_le));
    noxtls_secure_zero(m2_le, sizeof(m2_le));
    noxtls_secure_zero(r_inv_le, sizeof(r_inv_le));
    noxtls_secure_zero(h_le, sizeof(h_le));
    noxtls_secure_zero(np_n, sizeof(np_n));
    noxtls_secure_zero(np_p, sizeof(np_p));
    noxtls_secure_zero(np_q, sizeof(np_q));
    return rc;
}

static const noxtls_bn_platform_ops_t s_cc31x_bn_ops = {
    NULL,
    &noxtls_cc31x_pka_mod_exp
};

static const noxtls_bn_platform_ext_ops_t s_cc31x_bn_ext_ops = {
    &noxtls_cc31x_pka_mod_mul,
    &noxtls_cc31x_pka_mod_inv,
    &noxtls_cc31x_pka_rsa_crt_private_op
};

/**
 * @brief Register the CC310/CC312 PKA modular arithmetic hooks with NoxTLS bignum.
 */
void noxtls_cc31x_bn_register(void)
{
    noxtls_bn_platform_register(&s_cc31x_bn_ops);
    noxtls_bn_platform_register_ext(&s_cc31x_bn_ext_ops);
}

/* =========================================================================
 * Unified Clean-Room CC310 / CC312 PKA Jacobian ECC Engine (P-256 & P-384)
 *
 * Uses short-Weierstrass a = -3 Jacobian coordinates (8 MOD_MUL doubling,
 * 11 MOD_MUL mixed addition), Meloni co-Z odd-multiple tables, PKA-resident
 * affine point storage (regs 14..29), and hardware CC312_OP_MOD_INV (0x15).
 *
 * Register layout (31 full regs * reg_w + 4-word Np):
 *   P-256 (nw=8,  reg_w=12): 31*12 + 4 = 376 words <= 512 (CC310 SRAM)
 *   P-384 (nw=12, reg_w=16): 31*16 + 4 = 500 words <= 512 (CC310 SRAM)
 * ========================================================================= */

#define CC312_JREG_N          0u
#define CC312_JREG_NP         1u
#define CC312_JREG_RX         2u
#define CC312_JREG_RY         3u
#define CC312_JREG_RZ         4u
#define CC312_JREG_PX         5u
#define CC312_JREG_PY         6u
#define CC312_JREG_T0         7u
#define CC312_JREG_T1         8u
#define CC312_JREG_T2         9u
#define CC312_JREG_T3         10u
#define CC312_JREG_T4         11u
#define CC312_JREG_ZERO       12u
#define CC312_JREG_ONE        13u
/* 16 PKA-resident registers (14..29): 8 affine points (1Q..15Q) in muladd (disjoint from
 * ZERO=12 and ONE=13!), or scratch Jacobian points A=(14..16), D=(17..19), B=(20..22),
 * lam=(23..25) in CT mul. ZPROD1/2 and ZINV share 27..29 only when QBASE is not live. */
#define CC312_JREG_QBASE      14u
#define CC312_JREG_AX         14u
#define CC312_JREG_AY         15u
#define CC312_JREG_AZ         16u
#define CC312_JREG_DX         17u
#define CC312_JREG_DY         18u
#define CC312_JREG_DZ         19u
#define CC312_JREG_BX         20u
#define CC312_JREG_BY         21u
#define CC312_JREG_BZ         22u
#define CC312_JREG_LAM        23u
#define CC312_JREG_LAM2       24u
#define CC312_JREG_LAM3       25u
#define CC312_JREG_ZPROD1     27u
#define CC312_JREG_ZPROD2     28u
#define CC312_JREG_ZINV       29u

#define CC312_JAC_MAX_WORDS   12u
#define CC312_JAC_WNAF_WIDTH  5u
#define CC312_JAC_WNAF_TABLE  8u
#define CC312_JAC_WNAF_MAXLEN 385u

#if (!defined(NOXTLS_CC31X_HOST_MOCK) || !NOXTLS_CC31X_HOST_MOCK) && \
    defined(NOXTLS_ECC_P384_FAST) && NOXTLS_ECC_P384_FAST && \
    defined(NOXTLS_ECC_P384_FLASH_PRECOMPUTE) && NOXTLS_ECC_P384_FLASH_PRECOMPUTE
extern const uint32_t *noxtls_ecc_p384_comb_g_table(uint32_t *comb_w, uint32_t *comb_d);
#define CC312_HAVE_P384_FLASH_COMB 1
#else
#define CC312_HAVE_P384_FLASH_COMB 0
#endif

typedef struct {
    const uint32_t *p_le;
    const uint32_t *np_le;
    const uint32_t *b_le;
    const uint32_t *n_le;
    const uint32_t *gx_le;
    const uint32_t *gy_le;
    uint32_t nw;
    uint32_t reg_w;
    uint32_t bits;
    uint32_t bytes;
} cc312_jac_curve_t;

static const uint32_t s_jac_p256_p_le[8] = {
    0xffffffffu, 0xffffffffu, 0xffffffffu, 0x00000000u,
    0x00000000u, 0x00000000u, 0x00000001u, 0xffffffffu
};
static const uint32_t s_jac_p256_np[3] = {
    0xffffffffu, 0x0000007fu, 0x00000080u
};
static const uint32_t s_jac_p256_b_le[8] = {
    0x27d2604bu, 0x3bce3c3eu, 0xcc53b0f6u, 0x651d06b0u,
    0x769886bcu, 0xb3ebbd55u, 0xaa3a93e7u, 0x5ac635d8u
};
static const uint32_t s_jac_p256_n_le[8] = {
    0xfc632551u, 0xf3b9cac2u, 0xa7179e84u, 0xbce6faadu,
    0xffffffffu, 0xffffffffu, 0x00000000u, 0xffffffffu
};
static const uint32_t s_jac_p256_gx_le[8] = {
    0xd898c296u, 0xf4a13945u, 0x2deb33a0u, 0x77037d81u,
    0x63a440f2u, 0xf8bce6e5u, 0xe12c4247u, 0x6b17d1f2u
};
static const uint32_t s_jac_p256_gy_le[8] = {
    0x37bf51f5u, 0xcbb64068u, 0x6b315eceu, 0x2bce3357u,
    0x7c0f9e16u, 0x8ee7eb4au, 0xfe1a7f9bu, 0x4fe342e2u
};

static const uint32_t s_jac_p384_p_le[12] = {
    0xffffffffu, 0x00000000u, 0x00000000u, 0xffffffffu,
    0xfffffffeu, 0xffffffffu, 0xffffffffu, 0xffffffffu,
    0xffffffffu, 0xffffffffu, 0xffffffffu, 0xffffffffu
};
/* floor(2^(384 + 71) / p384) = 2^71 exactly. */
static const uint32_t s_jac_p384_np[3] = {
    0x00000000u, 0x00000000u, 0x00000080u
};
static const uint32_t s_jac_p384_b_le[12] = {
    0xd3ec2aefu, 0x2a85c8edu, 0x8a2ed19du, 0xc656398du,
    0x5013875au, 0x0314088fu, 0xfe814112u, 0x181d9c6eu,
    0xe3f82d19u, 0x988e056bu, 0xe23ee7e4u, 0xb3312fa7u
};
static const uint32_t s_jac_p384_n_le[12] = {
    0xccc52973u, 0xecec196au, 0x48b0a77au, 0x581a0db2u,
    0xf4372ddfu, 0xc7634d81u, 0xffffffffu, 0xffffffffu,
    0xffffffffu, 0xffffffffu, 0xffffffffu, 0xffffffffu
};
static const uint32_t s_jac_p384_gx_le[12] = {
    0x72760ab7u, 0x3a545e38u, 0xbf55296cu, 0x5502f25du,
    0x82542a38u, 0x59f741e0u, 0x8ba79b98u, 0x6e1d3b62u,
    0xf320ad74u, 0x8eb1c71eu, 0xbe8b0537u, 0xaa87ca22u
};
static const uint32_t s_jac_p384_gy_le[12] = {
    0x90ea0e5fu, 0x7a431d7cu, 0x1d7e819du, 0x0a60b1ceu,
    0xb5f0b8c0u, 0xe9da3113u, 0x289a147cu, 0xf8f41dbdu,
    0x9292dc29u, 0x5d9e98bfu, 0x96262c6fu, 0x3617de4au
};

static const cc312_jac_curve_t s_jac_curve_p256 = {
    s_jac_p256_p_le, s_jac_p256_np, s_jac_p256_b_le, s_jac_p256_n_le,
    s_jac_p256_gx_le, s_jac_p256_gy_le, 8u, 12u, 256u, 32u
};

static const cc312_jac_curve_t s_jac_curve_p384 = {
    s_jac_p384_p_le, s_jac_p384_np, s_jac_p384_b_le, s_jac_p384_n_le,
    s_jac_p384_gx_le, s_jac_p384_gy_le, 12u, 16u, 384u, 48u
};

/**
 * @internal
 * @brief CC312 PKA Jacobian match curve.
 * @param curve Elliptic curve parameters.
 * @return Pointer to the resulting object, or NULL on failure.
 */
static const cc312_jac_curve_t *cc312_jac_match_curve(const ecc_curve_params_t *curve)
{
    const ecc_curve_params_t *ref;
    if(curve == NULL || curve->p == NULL || curve->a == NULL ||
       curve->b == NULL || curve->n == NULL) {
        return NULL;
    }
    if(curve->size == 32u && (curve->n_size == 0u || curve->n_size == 32u) &&
       curve->G.size == 32u) {
        ref = noxtls_ecc_curve_get(NOXTLS_ECC_SECP256R1);
        if(ref != NULL &&
           memcmp(curve->p, ref->p, 32u) == 0 &&
           memcmp(curve->a, ref->a, 32u) == 0 &&
           memcmp(curve->b, ref->b, 32u) == 0 &&
           memcmp(curve->n, ref->n, 32u) == 0) {
            return &s_jac_curve_p256;
        }
    } else if(curve->size == 48u && (curve->n_size == 0u || curve->n_size == 48u) &&
              curve->G.size == 48u) {
        ref = noxtls_ecc_curve_get(NOXTLS_ECC_SECP384R1);
        if(ref != NULL &&
           memcmp(curve->p, ref->p, 48u) == 0 &&
           memcmp(curve->a, ref->a, 48u) == 0 &&
           memcmp(curve->b, ref->b, 48u) == 0 &&
           memcmp(curve->n, ref->n, 48u) == 0) {
            return &s_jac_curve_p384;
        }
    }
    return NULL;
}

/**
 * @internal
 * @brief CC312 PKA Jacobian init.
 * @param c C input.
 * @param total_words_out Total words out output buffer.
 * @return Computed result or status value.
 */
static int cc312_jac_init(const cc312_jac_curve_t *c, uint32_t *total_words_out)
{
    static const uint32_t one[1] = { 1u };
    uint32_t total = (31u * c->reg_w) + CC312_MODEXP_NP_WORDS;
    uint32_t r;

    if(total > CC312_PKA_SRAM_WORDS) {
        return 0;
    }
    *total_words_out = total;

    s_cc312_fault = 0u;
    cc312_wrapper_enable(1u);
    (void)cc312_mmio_read(CC312_PKA_DONE_OFF);
    cc312_mmio_write(CC312_PKA_CLOCK_OFF, 1u);
    (void)cc312_mmio_read(CC312_PKA_DONE_OFF);
    cc312_mmio_write(CC312_PKA_RESET_OFF, 1u);
    if(!cc312_wait(CC312_PKA_DONE_OFF)) {
        return 0;
    }

    cc312_mmio_write(CC312_PKA_L0_OFF, c->bits);
    cc312_mmio_write(CC312_PKA_L1_OFF, c->reg_w * 32u);

    cc312_mmio_write(CC312_PKA_MAP_OFF + (CC312_JREG_N * 4u), 0u);
    cc312_mmio_write(CC312_PKA_MAP_OFF + (CC312_JREG_NP * 4u), c->reg_w);
    for(r = 2u; r < 32u; ++r) {
        cc312_mmio_write(CC312_PKA_MAP_OFF + (r * 4u),
                         ((r - 1u) * c->reg_w) + CC312_MODEXP_NP_WORDS);
    }
    cc312_mmio_write(CC312_PKA_SPECIAL_MAP_OFF,
                     CC312_JREG_N | (CC312_JREG_NP << 5) |
                     (CC312_REG_TEMP0 << 10) | (CC312_REG_TEMP1 << 15));

    cc312_sram_write_padded(cc312_map(CC312_JREG_N), c->p_le, c->nw, c->reg_w);
    cc312_sram_write_padded(cc312_map(CC312_JREG_NP), c->np_le, 3u, CC312_MODEXP_NP_WORDS);
    cc312_sram_write_padded(cc312_map(CC312_JREG_ZERO), NULL, 0u, c->reg_w);
    cc312_sram_write_padded(cc312_map(CC312_JREG_ONE), one, 1u, c->reg_w);
    cc312_sram_write_padded(cc312_map(CC312_REG_TEMP0), NULL, 0u, c->reg_w);
    cc312_sram_write_padded(cc312_map(CC312_REG_TEMP1), NULL, 0u, c->reg_w);
    return (s_cc312_fault == 0u) ? 1 : 0;
}

/**
 * @internal
 * @brief CC312 PKA Jacobian is zero.
 * @param reg Reg parameter.
 * @return Computed result or status value.
 */
static int cc312_jac_is_zero(uint32_t reg)
{
    uint32_t opcode;
    if(s_cc312_fault != 0u || !cc312_wait(CC312_PKA_PIPE_READY_OFF)) {
        return 0;
    }
    opcode = cc312_opcode(CC312_OP_XOR_COMPARE, reg, 0u, 0u, 0u, 1u) | (1u << 17);
    cc312_mmio_write(CC312_PKA_OPCODE_OFF, opcode);
    if(!cc312_wait(CC312_PKA_DONE_OFF)) {
        return 0;
    }
    s_cc312_last_status = cc312_mmio_read(CC312_PKA_STATUS_OFF);
    return (s_cc312_last_status & CC312_PKA_STATUS_ZERO) != 0u;
}

/**
 * @internal
 * @brief CC312 PKA Jacobian equal.
 * @param a A parameter.
 * @param b B parameter.
 * @return Computed result or status value.
 */
static int cc312_jac_equal(uint32_t a, uint32_t b)
{
    if(s_cc312_fault != 0u || !cc312_wait(CC312_PKA_PIPE_READY_OFF)) {
        return 0;
    }
    cc312_mmio_write(CC312_PKA_OPCODE_OFF,
                     cc312_opcode(CC312_OP_XOR_COMPARE, a, b, 0u, 0u, 1u));
    if(!cc312_wait(CC312_PKA_DONE_OFF)) {
        return 0;
    }
    s_cc312_last_status = cc312_mmio_read(CC312_PKA_STATUS_OFF);
    return (s_cc312_last_status & CC312_PKA_STATUS_ZERO) != 0u;
}

/* Validate affine point (x, y) is on y^2 = x^3 - 3x + b (mod p). Clobbers T0..T3. */
/**
 * @internal
 * @brief CC312 PKA Jacobian validate point.
 * @param c C input.
 * @param x X parameter.
 * @param y Y parameter.
 * @return Computed result or status value.
 */
static int cc312_jac_validate_point(const cc312_jac_curve_t *c, uint32_t x, uint32_t y)
{
    cc312_sram_write_padded(cc312_map(CC312_JREG_T3), c->b_le, c->nw, c->reg_w);
    cc312_submit(CC312_OP_MOD_MUL, y, y, CC312_JREG_T0, 0u);             /* y^2 */
    cc312_submit(CC312_OP_MOD_MUL, x, x, CC312_JREG_T1, 0u);             /* x^2 */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T1, x, CC312_JREG_T1, 0u); /* x^3 */
    cc312_submit(CC312_OP_MOD_ADD, x, x, CC312_JREG_T2, 0u);             /* 2x */
    cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_T2, x, CC312_JREG_T2, 0u); /* 3x */
    cc312_submit(CC312_OP_MOD_SUB, CC312_JREG_T1, CC312_JREG_T2, CC312_JREG_T1, 0u);
    cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_T1, CC312_JREG_T3, CC312_JREG_T1, 0u);
    return cc312_jac_equal(CC312_JREG_T0, CC312_JREG_T1);
}

/* Pipelined in-place Jacobian doubling for a = -3: (rx, ry, rz) = 2*(rx, ry, rz).
 * 8 MOD_MUL + 12 MOD_ADD/MOD_SUB, zero DONE waits, zero divisions by 2.
 * Preserves Z=0 (identity). Clobbers T0..T3. */
/**
 * @internal
 * @brief CC312 PKA Jacobian dbl regs.
 * @param rx Rx parameter.
 * @param ry Ry parameter.
 * @param rz Rz parameter.
 */
static void cc312_jac_dbl_regs(uint32_t rx, uint32_t ry, uint32_t rz)
{
    cc312_submit(CC312_OP_MOD_MUL, rz, rz, CC312_JREG_T1, 0u);                  /* T1 = Z^2 */
    cc312_submit(CC312_OP_MOD_SUB, rx, CC312_JREG_T1, CC312_JREG_T2, 0u);       /* T2 = X - Z^2 */
    cc312_submit(CC312_OP_MOD_ADD, rx, CC312_JREG_T1, CC312_JREG_T1, 0u);       /* T1 = X + Z^2 */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T2, CC312_JREG_T1, CC312_JREG_T2, 0u); /* X^2 - Z^4 */
    cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_T2, CC312_JREG_T2, CC312_JREG_T1, 0u); /* 2*(X^2-Z^4) */
    cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_T1, CC312_JREG_T2, CC312_JREG_T2, 0u); /* M = 3*(X^2-Z^4) */
    cc312_submit(CC312_OP_MOD_ADD, ry, ry, CC312_JREG_T1, 0u);                  /* 2*Y */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T1, rz, rz, 0u);                  /* Z3 = 2*Y*Z */
    cc312_submit(CC312_OP_MOD_MUL, ry, ry, CC312_JREG_T0, 0u);                  /* Y^2 */
    cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_T0, CC312_JREG_T0, CC312_JREG_T0, 0u); /* 2*Y^2 */
    cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_T0, CC312_JREG_T0, CC312_JREG_T3, 0u); /* 4*Y^2 */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T3, rx, CC312_JREG_T3, 0u);       /* S = 4*X*Y^2 */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T0, CC312_JREG_T0, CC312_JREG_T0, 0u); /* 4*Y^4 */
    cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_T0, CC312_JREG_T0, CC312_JREG_T0, 0u); /* 8*Y^4 */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T2, CC312_JREG_T2, rx, 0u);       /* M^2 */
    cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_T3, CC312_JREG_T3, CC312_JREG_T1, 0u); /* 2*S */
    cc312_submit(CC312_OP_MOD_SUB, rx, CC312_JREG_T1, rx, 0u);                  /* X3 = M^2 - 2*S */
    cc312_submit(CC312_OP_MOD_SUB, CC312_JREG_T3, rx, CC312_JREG_T3, 0u);       /* S - X3 */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T2, CC312_JREG_T3, ry, 0u);       /* M*(S - X3) */
    cc312_submit(CC312_OP_MOD_SUB, ry, CC312_JREG_T0, ry, 0u);                  /* Y3 = M*(S-X3) - 8*Y^4 */
}

/* Out-of-place Jacobian doubling: (dx, dy, dz) = 2*(rx, ry, rz). Preserves R. */
/**
 * @internal
 * @brief CC312 PKA Jacobian dbl out.
 * @param dx Dx parameter.
 * @param dy Dy parameter.
 * @param dz Dz parameter.
 * @param rx Rx parameter.
 * @param ry Ry parameter.
 * @param rz Rz parameter.
 */
static void cc312_jac_dbl_out(uint32_t dx, uint32_t dy, uint32_t dz,
                              uint32_t rx, uint32_t ry, uint32_t rz)
{
    cc312_submit(CC312_OP_MOD_ADD, rx, CC312_JREG_ZERO, dx, 0u);
    cc312_submit(CC312_OP_MOD_ADD, ry, CC312_JREG_ZERO, dy, 0u);
    cc312_submit(CC312_OP_MOD_ADD, rz, CC312_JREG_ZERO, dz, 0u);
    cc312_jac_dbl_regs(dx, dy, dz);
}

/* VARIABLE TIME: in-place Jacobian mixed addition R += (neg_y ? -P : P) for affine P.
 * 11 MOD_MUL + 6 MOD_ADD/MOD_SUB; handles R == O, R == P, and R == -P cleanly. */
/**
 * @internal
 * @brief CC312 PKA Jacobian madd vartime.
 * @param px_reg Px reg parameter.
 * @param py_reg Py reg parameter.
 * @param neg_y Neg y parameter.
 * @param r_is_inf R is inf parameter.
 */
static void cc312_jac_madd_vartime(uint32_t px_reg, uint32_t py_reg,
                                   int neg_y, uint32_t *r_is_inf)
{
    uint32_t py_use = py_reg;

    if(*r_is_inf != 0u) {
        cc312_submit(CC312_OP_MOD_ADD, px_reg, CC312_JREG_ZERO, CC312_JREG_RX, 0u);
        if(neg_y != 0) {
            cc312_submit(CC312_OP_MOD_SUB, CC312_JREG_ZERO, py_reg, CC312_JREG_RY, 0u);
        } else {
            cc312_submit(CC312_OP_MOD_ADD, py_reg, CC312_JREG_ZERO, CC312_JREG_RY, 0u);
        }
        cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_ONE, CC312_JREG_ZERO, CC312_JREG_RZ, 0u);
        *r_is_inf = 0u;
        return;
    }

    if(neg_y != 0) {
        cc312_submit(CC312_OP_MOD_SUB, CC312_JREG_ZERO, py_reg, CC312_JREG_T4, 0u);
        py_use = CC312_JREG_T4;
    }

    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_RZ, CC312_JREG_RZ, CC312_JREG_T0, 0u); /* Z1^2 */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T0, CC312_JREG_RZ, CC312_JREG_T1, 0u); /* Z1^3 */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T0, px_reg, CC312_JREG_T0, 0u);        /* U2 */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T1, py_use, CC312_JREG_T1, 0u);        /* S2 */
    cc312_submit(CC312_OP_MOD_SUB, CC312_JREG_T0, CC312_JREG_RX, CC312_JREG_T0, 0u); /* H = U2 - X1 */
    cc312_submit(CC312_OP_MOD_SUB, CC312_JREG_T1, CC312_JREG_RY, CC312_JREG_T1, 0u); /* r = S2 - Y1 */

    if(cc312_jac_is_zero(CC312_JREG_T0)) {
        if(cc312_jac_is_zero(CC312_JREG_T1)) {
            cc312_jac_dbl_regs(CC312_JREG_RX, CC312_JREG_RY, CC312_JREG_RZ);
        } else {
            cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_ZERO, CC312_JREG_ZERO, CC312_JREG_RZ, 0u);
            *r_is_inf = 1u;
        }
        return;
    }

    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T0, CC312_JREG_T0, CC312_JREG_T2, 0u); /* HH */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T2, CC312_JREG_T0, CC312_JREG_T3, 0u); /* HHH */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_RX, CC312_JREG_T2, CC312_JREG_T2, 0u); /* V = X1*HH */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_RZ, CC312_JREG_T0, CC312_JREG_RZ, 0u); /* Z3 = Z1*H */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T1, CC312_JREG_T1, CC312_JREG_RX, 0u); /* r^2 */
    cc312_submit(CC312_OP_MOD_SUB, CC312_JREG_RX, CC312_JREG_T3, CC312_JREG_RX, 0u); /* r^2 - HHH */
    cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_T2, CC312_JREG_T2, CC312_JREG_T0, 0u); /* 2*V */
    cc312_submit(CC312_OP_MOD_SUB, CC312_JREG_RX, CC312_JREG_T0, CC312_JREG_RX, 0u); /* X3 */
    cc312_submit(CC312_OP_MOD_SUB, CC312_JREG_T2, CC312_JREG_RX, CC312_JREG_T2, 0u); /* V - X3 */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T1, CC312_JREG_T2, CC312_JREG_T2, 0u); /* r*(V-X3) */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_RY, CC312_JREG_T3, CC312_JREG_T3, 0u); /* Y1*HHH */
    cc312_submit(CC312_OP_MOD_SUB, CC312_JREG_T2, CC312_JREG_T3, CC312_JREG_RY, 0u); /* Y3 */
}

/* VARIABLE TIME: width-w non-adjacent form of a scalar (nw words, bits total). */
/**
 * @internal
 * @brief CC312 PKA Jacobian wNAF.
 * @param naf Naf parameter.
 * @param k K input.
 * @param nw Nw parameter.
 * @param bits Bits parameter.
 * @param width Width parameter.
 */
static void cc312_jac_wnaf(int8_t naf[CC312_JAC_WNAF_MAXLEN],
                           const uint32_t *k,
                           uint32_t nw,
                           uint32_t bits,
                           uint32_t width)
{
    const uint32_t half = 1u << (width - 1u);
    const uint32_t mod = 1u << width;
    const uint32_t mask = mod - 1u;
    const uint32_t naf_len = bits + 1u;
    uint32_t carry = 0u;
    uint32_t i = 0u;

    while(i < naf_len) {
        const uint32_t bit = (i < bits) ? ((k[i >> 5] >> (i & 31u)) & 1u) : 0u;
        if((bit ^ carry) == 0u) {
            naf[i] = 0;
            i += 1u;
        } else {
            uint32_t w = carry;
            uint32_t zend;
            uint32_t j;
            if(i < bits) {
                uint32_t word = i >> 5;
                uint32_t shift = i & 31u;
                uint32_t raw = k[word] >> shift;
                if(((shift + width) > 32u) && ((word + 1u) < nw)) {
                    raw |= k[word + 1u] << (32u - shift);
                }
                w += raw & mask;
            }
            if(w > half) {
                naf[i] = (int8_t)((int32_t)w - (int32_t)mod);
                carry = 1u;
            } else {
                naf[i] = (int8_t)w;
                carry = 0u;
            }
            zend = i + width;
            if(zend > naf_len) {
                zend = naf_len;
            }
            for(j = i + 1u; j < zend; j += 1u) {
                naf[j] = 0;
            }
            i = zend;
        }
    }
}

/* VARIABLE TIME: Meloni co-Z projective odd multiples 1P, 3P, ..., 15P in PKA.
 * Input affine P is in (PX, PY). Stores projective coordinates into tbl_x/tbl_y (and
 * hs[0]=z2, hs[1..7]=H_i) and writes zprod = z2 * H_1 * ... * H_7 into zprod_reg.
 * Clobbers RX, RY, RZ, T0..T4, AX, AY. Returns 1 on success, 0 on degenerate H_i == 0. */
/**
 * @internal
 * @brief CC312 PKA Jacobian odd table proj.
 * @param c C input.
 * @param tbl_x Tbl x parameter.
 * @param tbl_y Tbl y parameter.
 * @param hs Hs parameter.
 * @param zprod_reg Zprod reg parameter.
 * @return Computed result or status value.
 */
static int cc312_jac_odd_table_proj(const cc312_jac_curve_t *c,
                                    uint32_t tbl_x[CC312_JAC_WNAF_TABLE][CC312_JAC_MAX_WORDS],
                                    uint32_t tbl_y[CC312_JAC_WNAF_TABLE][CC312_JAC_MAX_WORDS],
                                    uint32_t hs[CC312_JAC_WNAF_TABLE][CC312_JAC_MAX_WORDS],
                                    uint32_t zprod_reg)
{
    uint32_t i;

    cc312_read_le(CC312_JREG_PX, tbl_x[0], c->nw);
    cc312_read_le(CC312_JREG_PY, tbl_y[0], c->nw);
    if(s_cc312_fault != 0u) {
        return 0;
    }

    /* 2P = (DX=AX, DY=AY, z2=zprod_reg) from affine P (Z=1), and rescaled 1P=(RX, RY) at Z=z2:
     * M = 3*(x^2 - 1), z2 = 2*y, qx = 4*x*y^2, qy = 8*y^4, dx = M^2 - 2*qx, dy = M*(qx - dx) - qy. */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_PX, CC312_JREG_PX, CC312_JREG_T0, 0u);
    cc312_submit(CC312_OP_MOD_SUB, CC312_JREG_T0, CC312_JREG_ONE, CC312_JREG_T0, 0u);
    cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_T0, CC312_JREG_T0, CC312_JREG_T1, 0u);
    cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_T0, CC312_JREG_T1, CC312_JREG_T2, 0u); /* M */
    cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_PY, CC312_JREG_PY, zprod_reg, 0u);     /* z2 = 2*y */
    if(cc312_jac_is_zero(zprod_reg)) {
        return 0;
    }
    cc312_read_le(zprod_reg, hs[0], c->nw);

    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_PY, CC312_JREG_PY, CC312_JREG_T1, 0u); /* y^2 */
    cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_T1, CC312_JREG_T1, CC312_JREG_T1, 0u); /* 2*y^2 */
    cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_T1, CC312_JREG_T1, CC312_JREG_T0, 0u); /* 4*y^2 */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_PX, CC312_JREG_T0, CC312_JREG_RX, 0u); /* qx = 4*x*y^2 */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T1, CC312_JREG_T1, CC312_JREG_RY, 0u); /* 4*y^4 */
    cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_RY, CC312_JREG_RY, CC312_JREG_RY, 0u); /* qy = 8*y^4 */

    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T2, CC312_JREG_T2, CC312_JREG_AX, 0u); /* M^2 */
    cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_RX, CC312_JREG_RX, CC312_JREG_T1, 0u); /* 2*qx */
    cc312_submit(CC312_OP_MOD_SUB, CC312_JREG_AX, CC312_JREG_T1, CC312_JREG_AX, 0u); /* dx */
    cc312_submit(CC312_OP_MOD_SUB, CC312_JREG_RX, CC312_JREG_AX, CC312_JREG_T1, 0u); /* qx - dx */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T2, CC312_JREG_T1, CC312_JREG_AY, 0u); /* M*(qx-dx) */
    cc312_submit(CC312_OP_MOD_SUB, CC312_JREG_AY, CC312_JREG_RY, CC312_JREG_AY, 0u); /* dy */

    /* Meloni co-Z chain: D=(AX,AY) and Q=(RX,RY) share Z_i; produces (2i+1)P. */
    for(i = 1u; i < CC312_JAC_WNAF_TABLE; ++i) {
        cc312_submit(CC312_OP_MOD_SUB, CC312_JREG_RX, CC312_JREG_AX, CC312_JREG_T0, 0u); /* H_i = Qx - Dx */
        if(cc312_jac_is_zero(CC312_JREG_T0)) {
            return 0;
        }
        cc312_read_le(CC312_JREG_T0, hs[i], c->nw);
        cc312_submit(CC312_OP_MOD_MUL, zprod_reg, CC312_JREG_T0, zprod_reg, 0u);         /* zprod *= H_i */
        cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T0, CC312_JREG_T0, CC312_JREG_T0, 0u); /* C = H_i^2 */
        cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_AX, CC312_JREG_T0, CC312_JREG_T1, 0u); /* Wa = Dx * C */
        cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_RX, CC312_JREG_T0, CC312_JREG_T2, 0u); /* Wb = Qx * C */
        cc312_submit(CC312_OP_MOD_SUB, CC312_JREG_T2, CC312_JREG_T1, CC312_JREG_T3, 0u); /* H_i^3 = Wb - Wa */
        cc312_submit(CC312_OP_MOD_SUB, CC312_JREG_RY, CC312_JREG_AY, CC312_JREG_T4, 0u); /* r = Qy - Dy */
        cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_AY, CC312_JREG_T3, CC312_JREG_AY, 0u); /* A = Dy * H_i^3 */
        cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T4, CC312_JREG_T4, CC312_JREG_RX, 0u); /* r^2 */
        cc312_submit(CC312_OP_MOD_SUB, CC312_JREG_RX, CC312_JREG_T1, CC312_JREG_RX, 0u);
        cc312_submit(CC312_OP_MOD_SUB, CC312_JREG_RX, CC312_JREG_T2, CC312_JREG_RX, 0u); /* X_{2i+1} */
        cc312_submit(CC312_OP_MOD_SUB, CC312_JREG_T1, CC312_JREG_RX, CC312_JREG_T2, 0u); /* Wa - X */
        cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T4, CC312_JREG_T2, CC312_JREG_RY, 0u);
        cc312_submit(CC312_OP_MOD_SUB, CC312_JREG_RY, CC312_JREG_AY, CC312_JREG_RY, 0u); /* Y_{2i+1} */
        cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_T1, CC312_JREG_ZERO, CC312_JREG_AX, 0u); /* rescaled Dx */
        cc312_read_le(CC312_JREG_RX, tbl_x[i], c->nw);
        cc312_read_le(CC312_JREG_RY, tbl_y[i], c->nw);
        if(s_cc312_fault != 0u) {
            return 0;
        }
    }
    return (s_cc312_fault == 0u) ? 1 : 0;
}

/* Unwind Meloni co-Z projective odd table using Z_last^-1 in inv_reg.
 * If load_to_qregs != 0, stores final affine points directly into PKA regs JREG_QBASE..29. */
/**
 * @internal
 * @brief CC312 PKA Jacobian odd table unwind.
 * @param c C input.
 * @param tbl_x Tbl x parameter.
 * @param tbl_y Tbl y parameter.
 * @param hs Hs input.
 * @param inv_reg Inv reg parameter.
 * @param load_to_qregs Load to qregs parameter.
 * @return Computed result or status value.
 */
static int cc312_jac_odd_table_unwind(const cc312_jac_curve_t *c,
                                      uint32_t tbl_x[CC312_JAC_WNAF_TABLE][CC312_JAC_MAX_WORDS],
                                      uint32_t tbl_y[CC312_JAC_WNAF_TABLE][CC312_JAC_MAX_WORDS],
                                      const uint32_t hs[CC312_JAC_WNAF_TABLE][CC312_JAC_MAX_WORDS],
                                      uint32_t inv_reg,
                                      int load_to_qregs)
{
    uint32_t i;

    if(load_to_qregs != 0) {
        cc312_sram_write_padded(cc312_map(CC312_JREG_QBASE), tbl_x[0], c->nw, c->reg_w);
        cc312_sram_write_padded(cc312_map(CC312_JREG_QBASE + 1u), tbl_y[0], c->nw, c->reg_w);
    }

    for(i = CC312_JAC_WNAF_TABLE - 1u; i > 0u; --i) {
        uint32_t dst_x = (load_to_qregs != 0) ? (CC312_JREG_QBASE + (2u * i)) : CC312_JREG_T2;
        uint32_t dst_y = (load_to_qregs != 0) ? (CC312_JREG_QBASE + (2u * i) + 1u) : CC312_JREG_T3;

        cc312_sram_write_padded(cc312_map(CC312_JREG_T2), tbl_x[i], c->nw, c->reg_w);
        cc312_sram_write_padded(cc312_map(CC312_JREG_T3), tbl_y[i], c->nw, c->reg_w);
        cc312_submit(CC312_OP_MOD_MUL, inv_reg, inv_reg, CC312_JREG_T0, 0u);          /* inv^2 */
        cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T2, CC312_JREG_T0, dst_x, 0u);      /* x_i */
        cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T0, inv_reg, CC312_JREG_T0, 0u);    /* inv^3 */
        cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T3, CC312_JREG_T0, dst_y, 0u);      /* y_i */
        if(load_to_qregs == 0) {
            cc312_read_le(dst_x, tbl_x[i], c->nw);
            cc312_read_le(dst_y, tbl_y[i], c->nw);
        }
        if(i > 1u) {
            cc312_sram_write_padded(cc312_map(CC312_JREG_T1), hs[i], c->nw, c->reg_w);
            cc312_submit(CC312_OP_MOD_MUL, inv_reg, CC312_JREG_T1, inv_reg, 0u);
        }
        if(s_cc312_fault != 0u) {
            return 0;
        }
    }
    return (s_cc312_fault == 0u) ? 1 : 0;
}

/**
 * @brief VARIABLE TIME CC310/CC312 PKA joint scalar multiply: result = scalar1*point1 + scalar2*point2.
 *
 * Accelerates ECDSA verification for both P-256 and P-384 using interleaved width-5 wNAF,
 * PKA-resident odd multiples for point2 (regs 14..29), shared single hardware MOD_INV for
 * both tables, pipelined a=-3 Jacobian doubling/mixed addition, and hardware MOD_INV affine finish.
 * @param result Output result.
 * @param scalar1 First scalar value buffer.
 * @param point1 First elliptic curve point.
 * @param scalar2 Second scalar value buffer.
 * @param point2 Second elliptic curve point.
 * @param curve Elliptic curve parameters.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_ecc_point_muladd_accel_port(ecc_point_t *result,
                                                   const uint8_t *scalar1,
                                                   const ecc_point_t *point1,
                                                   const uint8_t *scalar2,
                                                   const ecc_point_t *point2,
                                                   const ecc_curve_params_t *curve)
{
    const cc312_jac_curve_t *c;
    uint32_t k1[CC312_JAC_MAX_WORDS];
    uint32_t k2[CC312_JAC_MAX_WORDS];
    uint32_t tbl1_x[CC312_JAC_WNAF_TABLE][CC312_JAC_MAX_WORDS];
    uint32_t tbl1_y[CC312_JAC_WNAF_TABLE][CC312_JAC_MAX_WORDS];
    uint32_t tbl2_x[CC312_JAC_WNAF_TABLE][CC312_JAC_MAX_WORDS];
    uint32_t tbl2_y[CC312_JAC_WNAF_TABLE][CC312_JAC_MAX_WORDS];
    uint32_t hs1[CC312_JAC_WNAF_TABLE][CC312_JAC_MAX_WORDS];
    uint32_t hs2[CC312_JAC_WNAF_TABLE][CC312_JAC_MAX_WORDS];
    int8_t naf1[CC312_JAC_WNAF_MAXLEN];
    int8_t naf2[CC312_JAC_WNAF_MAXLEN];
    uint32_t total_words = 0u;
    uint32_t px_addr;
    uint32_t py_addr;
    uint32_t r_is_inf = 1u;
    uint32_t i;
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if(result == NULL || scalar1 == NULL || point1 == NULL ||
       scalar2 == NULL || point2 == NULL || curve == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    c = cc312_jac_match_curve(curve);
    if(c == NULL || point1->size != c->bytes || point2->size != c->bytes) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    memset(k1, 0, sizeof(k1));
    memset(k2, 0, sizeof(k2));
    memset(tbl1_x, 0, sizeof(tbl1_x));
    memset(tbl1_y, 0, sizeof(tbl1_y));
    memset(tbl2_x, 0, sizeof(tbl2_x));
    memset(tbl2_y, 0, sizeof(tbl2_y));
    memset(hs1, 0, sizeof(hs1));
    memset(hs2, 0, sizeof(hs2));
    memset(naf1, 0, sizeof(naf1));
    memset(naf2, 0, sizeof(naf2));

    cc312_be_to_le_words(k1, c->nw, scalar1, c->bytes);
    cc312_be_to_le_words(k2, c->nw, scalar2, c->bytes);
    cc312_jac_wnaf(naf1, k1, c->nw, c->bits, CC312_JAC_WNAF_WIDTH);
    cc312_jac_wnaf(naf2, k2, c->nw, c->bits, CC312_JAC_WNAF_WIDTH);

    if(!noxtls_nordic_crypto_try_acquire()) {
        goto cleanup_stack;
    }
    if(!cc312_jac_init(c, &total_words)) {
        goto cleanup_hw;
    }

    px_addr = cc312_map(CC312_JREG_PX);
    py_addr = cc312_map(CC312_JREG_PY);

    /* Load & validate point1, build Meloni co-Z projective odd table 1. */
    cc312_be_to_le_words(tbl1_x[0], c->nw, point1->x, c->bytes);
    cc312_be_to_le_words(tbl1_y[0], c->nw, point1->y, c->bytes);
    cc312_sram_write_padded(px_addr, tbl1_x[0], c->nw, c->reg_w);
    cc312_sram_write_padded(py_addr, tbl1_y[0], c->nw, c->reg_w);
    if(!cc312_jac_validate_point(c, CC312_JREG_PX, CC312_JREG_PY)) {
        goto cleanup_hw;
    }
    if(!cc312_jac_odd_table_proj(c, tbl1_x, tbl1_y, hs1, CC312_JREG_ZPROD1)) {
        goto cleanup_hw;
    }

    /* Load & validate point2, build Meloni co-Z projective odd table 2. */
    cc312_be_to_le_words(tbl2_x[0], c->nw, point2->x, c->bytes);
    cc312_be_to_le_words(tbl2_y[0], c->nw, point2->y, c->bytes);
    cc312_sram_write_padded(px_addr, tbl2_x[0], c->nw, c->reg_w);
    cc312_sram_write_padded(py_addr, tbl2_y[0], c->nw, c->reg_w);
    if(!cc312_jac_validate_point(c, CC312_JREG_PX, CC312_JREG_PY)) {
        goto cleanup_hw;
    }
    if(!cc312_jac_odd_table_proj(c, tbl2_x, tbl2_y, hs2, CC312_JREG_ZPROD2)) {
        goto cleanup_hw;
    }

    /* Shared single PKA MOD_INV for both ZPROD1 and ZPROD2! */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_ZPROD1, CC312_JREG_ZPROD2, CC312_JREG_T0, 0u);
    if(!cc312_pka_mod_inv_active(CC312_JREG_ZINV, CC312_JREG_T0,
                                 CC312_JREG_T1, CC312_JREG_T2,
                                 c->p_le, c->nw, c->reg_w)) {
        goto cleanup_hw;
    }
    /* inv1 = ZINV * ZPROD2, inv2 = ZINV * ZPROD1 (use RX/RY temporarily before loop). */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_ZINV, CC312_JREG_ZPROD2, CC312_JREG_RX, 0u);
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_ZINV, CC312_JREG_ZPROD1, CC312_JREG_RY, 0u);
    if(s_cc312_fault != 0u) {
        goto cleanup_hw;
    }

    /* Unwind table 1 into stack RAM, table 2 directly into PKA regs 14..29! */
    if(!cc312_jac_odd_table_unwind(c, tbl1_x, tbl1_y, hs1, CC312_JREG_RX, 0)) {
        goto cleanup_hw;
    }
    if(!cc312_jac_odd_table_unwind(c, tbl2_x, tbl2_y, hs2, CC312_JREG_RY, 1)) {
        goto cleanup_hw;
    }

    /* Main interleaved wNAF loop. */
    cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_ZERO, CC312_JREG_ZERO, CC312_JREG_RZ, 0u);
    r_is_inf = 1u;
    for(i = c->bits + 1u; i > 0u; --i) {
        const uint32_t bit = i - 1u;
        const int8_t d1 = naf1[bit];
        const int8_t d2 = naf2[bit];

        if(r_is_inf == 0u) {
            cc312_jac_dbl_regs(CC312_JREG_RX, CC312_JREG_RY, CC312_JREG_RZ);
        }
        if(d2 != 0) {
            const uint32_t mag = (d2 > 0) ? (uint32_t)d2 : (uint32_t)(-(int32_t)d2);
            const uint32_t idx = mag >> 1;
            cc312_jac_madd_vartime(CC312_JREG_QBASE + (2u * idx),
                                   CC312_JREG_QBASE + (2u * idx) + 1u,
                                   (d2 < 0) ? 1 : 0, &r_is_inf);
        }
        if(d1 != 0) {
            const uint32_t mag = (d1 > 0) ? (uint32_t)d1 : (uint32_t)(-(int32_t)d1);
            const uint32_t idx = mag >> 1;
            cc312_sram_write_padded(px_addr, tbl1_x[idx], c->nw, c->reg_w);
            cc312_sram_write_padded(py_addr, tbl1_y[idx], c->nw, c->reg_w);
            cc312_jac_madd_vartime(CC312_JREG_PX, CC312_JREG_PY,
                                   (d1 < 0) ? 1 : 0, &r_is_inf);
        }
        if(s_cc312_fault != 0u) {
            goto cleanup_hw;
        }
    }

    if(r_is_inf != 0u || cc312_jac_is_zero(CC312_JREG_RZ)) {
        memset(result->x, 0, c->bytes);
        memset(result->y, 0, c->bytes);
        result->size = c->bytes;
        rc = NOXTLS_RETURN_SUCCESS;
        goto cleanup_hw;
    }

    /* Affine conversion via hardware MOD_INV (0x15): x = X * Z^-2, y = Y * Z^-3. */
    if(!cc312_pka_mod_inv_active(CC312_JREG_ZINV, CC312_JREG_RZ,
                                 CC312_JREG_T0, CC312_JREG_T1,
                                 c->p_le, c->nw, c->reg_w)) {
        goto cleanup_hw;
    }
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_ZINV, CC312_JREG_ZINV, CC312_JREG_T0, 0u);
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_RX, CC312_JREG_T0, CC312_JREG_PX, 0u);
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T0, CC312_JREG_ZINV, CC312_JREG_T0, 0u);
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_RY, CC312_JREG_T0, CC312_JREG_PY, 0u);
    if(!cc312_wait(CC312_PKA_DONE_OFF) || s_cc312_fault != 0u) {
        goto cleanup_hw;
    }
    if(!cc312_jac_validate_point(c, CC312_JREG_PX, CC312_JREG_PY)) {
        goto cleanup_hw;
    }

    cc312_read_le(CC312_JREG_PX, tbl1_x[0], c->nw);
    cc312_read_le(CC312_JREG_PY, tbl1_y[0], c->nw);
    if(s_cc312_fault != 0u) {
        goto cleanup_hw;
    }

    cc312_le_words_to_be(result->x, c->bytes, tbl1_x[0], c->nw);
    cc312_le_words_to_be(result->y, c->bytes, tbl1_y[0], c->nw);
    result->size = c->bytes;
    ++s_cc312_operations;
    rc = NOXTLS_RETURN_SUCCESS;

cleanup_hw:
    s_cc312_last_status = cc312_mmio_read(CC312_PKA_STATUS_OFF);
    if(total_words > 0u) {
        cc312_clear_sram_range(total_words);
    }
    cc312_mmio_write(CC312_PKA_CLOCK_OFF, 0u);
    noxtls_nordic_crypto_release();
cleanup_stack:
    noxtls_secure_zero(k1, sizeof(k1));
    noxtls_secure_zero(k2, sizeof(k2));
    noxtls_secure_zero(tbl1_x, sizeof(tbl1_x));
    noxtls_secure_zero(tbl1_y, sizeof(tbl1_y));
    noxtls_secure_zero(tbl2_x, sizeof(tbl2_x));
    noxtls_secure_zero(tbl2_y, sizeof(tbl2_y));
    noxtls_secure_zero(hs1, sizeof(hs1));
    noxtls_secure_zero(hs2, sizeof(hs2));
    noxtls_secure_zero(naf1, sizeof(naf1));
    noxtls_secure_zero(naf2, sizeof(naf2));
    return rc;
}

/* Constant-time Jacobian mixed addition A = R + affine P (reads R and PX/PY, writes A).
 * Leaves H = U2 - X1 in T0 and r = S2 - Y1 in T1 for optional last-step equality check. */
/**
 * @internal
 * @brief CC312 PKA Jacobian madd out constant-time.
 */
static void cc312_jac_madd_out_ct(void)
{
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_RZ, CC312_JREG_RZ, CC312_JREG_T0, 0u); /* Z1^2 */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T0, CC312_JREG_RZ, CC312_JREG_T1, 0u); /* Z1^3 */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T0, CC312_JREG_PX, CC312_JREG_T0, 0u); /* U2 */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T1, CC312_JREG_PY, CC312_JREG_T1, 0u); /* S2 */
    cc312_submit(CC312_OP_MOD_SUB, CC312_JREG_T0, CC312_JREG_RX, CC312_JREG_T0, 0u); /* H */
    cc312_submit(CC312_OP_MOD_SUB, CC312_JREG_T1, CC312_JREG_RY, CC312_JREG_T1, 0u); /* r */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T0, CC312_JREG_T0, CC312_JREG_T2, 0u); /* HH */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T2, CC312_JREG_T0, CC312_JREG_T3, 0u); /* HHH */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_RX, CC312_JREG_T2, CC312_JREG_T2, 0u); /* V */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_RZ, CC312_JREG_T0, CC312_JREG_AZ, 0u); /* AZ = Z1*H */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T1, CC312_JREG_T1, CC312_JREG_AX, 0u); /* r^2 */
    cc312_submit(CC312_OP_MOD_SUB, CC312_JREG_AX, CC312_JREG_T3, CC312_JREG_AX, 0u); /* r^2 - HHH */
    cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_T2, CC312_JREG_T2, CC312_JREG_T4, 0u); /* 2*V */
    cc312_submit(CC312_OP_MOD_SUB, CC312_JREG_AX, CC312_JREG_T4, CC312_JREG_AX, 0u); /* AX */
    cc312_submit(CC312_OP_MOD_SUB, CC312_JREG_T2, CC312_JREG_AX, CC312_JREG_T2, 0u); /* V - AX */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T1, CC312_JREG_T2, CC312_JREG_T2, 0u); /* r*(V-AX) */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_RY, CC312_JREG_T3, CC312_JREG_T3, 0u); /* Y1*HHH */
    cc312_submit(CC312_OP_MOD_SUB, CC312_JREG_T2, CC312_JREG_T3, CC312_JREG_AY, 0u); /* AY */
}

/* Constant-time 2-way PKA register-map swap: if swap_mask == 0xffffffff, swaps R and src
 * (keeps both disjoint so no PKA register alias occurs). */
/**
 * @internal
 * @brief CC312 PKA Jacobian constant-time swap point.
 * @param dst_base Dst base parameter.
 * @param src_base Src base parameter.
 * @param swap_mask Swap mask parameter.
 */
static void cc312_jac_ct_swap_point(uint32_t dst_base, uint32_t src_base, uint32_t swap_mask)
{
    uint32_t i;
    if(!cc312_wait(CC312_PKA_DONE_OFF)) {
        return;
    }
    for(i = 0u; i < 3u; ++i) {
        uint32_t dm = cc312_map(dst_base + i);
        uint32_t sm = cc312_map(src_base + i);
        uint32_t d = (dm ^ sm) & swap_mask;
        cc312_mmio_write(CC312_PKA_MAP_OFF + ((dst_base + i) * 4u), dm ^ d);
        cc312_mmio_write(CC312_PKA_MAP_OFF + ((src_base + i) * 4u), sm ^ d);
    }
}

/* Constant-time conditional negation mod p384: y = neg_mask ? (p384 - y) : y. */
/**
 * @internal
 * @brief CC312 PKA constant-time cond neg P-384.
 * @param y Y parameter.
 * @param neg_mask Neg mask parameter.
 */
static void cc312_ct_cond_neg_p384(uint32_t y[12], uint32_t neg_mask)
{
    uint32_t borrow = 0u;
    uint32_t i;
    for(i = 0u; i < 12u; ++i) {
        uint32_t pi = s_jac_p384_p_le[i];
        uint32_t yi = y[i];
        uint32_t d1 = pi - yi;
        uint32_t d2 = d1 - borrow;
        borrow = ((pi < yi) ? 1u : 0u) | ((d1 < borrow) ? 1u : 0u);
        y[i] = (yi & ~neg_mask) | (d2 & neg_mask);
    }
}

/* Constant-time P-384 blinded scalar k' = k + m * n384 (13 LE words, bit 415 == 0). */
/**
 * @internal
 * @brief CC312 PKA make blinded P-384 scalar.
 * @param out Output buffer or value.
 * @param scalar Scalar value buffer.
 * @param multiplier Multiplier parameter.
 */
static void cc312_make_blinded_p384_scalar(uint32_t out[13],
                                           const uint8_t scalar[48],
                                           uint32_t multiplier)
{
    uint64_t carry = 0u;
    uint32_t i;
    for(i = 0u; i < 12u; ++i) {
        uint64_t prod = ((uint64_t)s_jac_p384_n_le[i] * (uint64_t)multiplier) + carry;
        out[i] = (uint32_t)prod;
        carry = prod >> 32;
    }
    out[12] = (uint32_t)carry;
    carry = 0u;
    for(i = 0u; i < 12u; ++i) {
        uint32_t off = 48u - (4u * (i + 1u));
        uint32_t word = ((uint32_t)scalar[off] << 24) |
                        ((uint32_t)scalar[off + 1u] << 16) |
                        ((uint32_t)scalar[off + 2u] << 8) |
                        (uint32_t)scalar[off + 3u];
        uint64_t sum = (uint64_t)out[i] + (uint64_t)word + carry;
        out[i] = (uint32_t)sum;
        carry = sum >> 32;
    }
    out[12] += (uint32_t)carry;
}

/* Constant-time P-384 scalar multiplication on CC310/CC312 PKA:
 *   - Fixed base G: constant-time Flash comb (W=6, D=64 -> ~18 ms!) with projective
 *     coordinate randomization and blinded hardware MOD_INV affine conversion.
 *   - Variable base Q: constant-time 4-bit signed Booth (104 windows -> ~45 ms!)
 *     with scalar blinding, Meloni-style affine 1Q..8Q precomp, and blinded MOD_INV. */
/**
 * @internal
 * @brief CC312 PKA P-384 point multiply.
 * @param result Output result.
 * @param scalar Scalar value buffer.
 * @param point Elliptic curve point.
 * @param curve Elliptic curve parameters.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t cc312_p384_point_multiply(ecc_point_t *result,
                                                 const uint8_t *scalar,
                                                 const ecc_point_t *point,
                                                 const ecc_curve_params_t *curve)
{
    const cc312_jac_curve_t *c;
    uint32_t blinded[13];
    uint32_t k_le[12];
    uint32_t tbl_x[8][12];
    uint32_t tbl_y[8][12];
    uint32_t sel_x[12];
    uint32_t sel_y[12];
    uint32_t hs[8][12];
    uint8_t entropy[4];
    uint32_t rnd32;
    uint32_t total_words = 0u;
    uint32_t px_addr;
    uint32_t py_addr;
#if CC312_HAVE_P384_FLASH_COMB
    uint32_t is_g = 0u;
#endif
    uint32_t r_inf_mask = 0xffffffffu;
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if(result == NULL || scalar == NULL || point == NULL || curve == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    c = cc312_jac_match_curve(curve);
    if(c != &s_jac_curve_p384 || point->size != 48u) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    memset(blinded, 0, sizeof(blinded));
    memset(k_le, 0, sizeof(k_le));
    memset(tbl_x, 0, sizeof(tbl_x));
    memset(tbl_y, 0, sizeof(tbl_y));
    memset(sel_x, 0, sizeof(sel_x));
    memset(sel_y, 0, sizeof(sel_y));
    memset(hs, 0, sizeof(hs));
    memset(entropy, 0, sizeof(entropy));

    if(noxtls_drbg_get_entropy(entropy, sizeof(entropy)) != NOXTLS_RETURN_SUCCESS) {
        goto cleanup_stack;
    }
    rnd32 = ((uint32_t)entropy[0] << 24) | ((uint32_t)entropy[1] << 16) |
            ((uint32_t)entropy[2] << 8) | (uint32_t)entropy[3];
    rnd32 = (rnd32 & 0x7fffffffu) | 0x40000001u;
    noxtls_secure_zero(entropy, sizeof(entropy));

    cc312_be_to_le_words(k_le, 12u, scalar, 48u);
#if CC312_HAVE_P384_FLASH_COMB
    if(memcmp(point->x, curve->G.x, 48u) == 0 && memcmp(point->y, curve->G.y, 48u) == 0) {
        is_g = 1u;
    }
#endif

    if(!noxtls_nordic_crypto_try_acquire()) {
        goto cleanup_stack;
    }
    if(!cc312_jac_init(c, &total_words)) {
        goto cleanup_hw;
    }

    px_addr = cc312_map(CC312_JREG_PX);
    py_addr = cc312_map(CC312_JREG_PY);

    /* Generate full 384-bit non-zero random lambda = (rnd32 * Gx + 1) mod p384
     * for projective coordinate randomization and MOD_INV blinding. */
    {
        uint32_t seed[12];
        memset(seed, 0, sizeof(seed));
        seed[0] = rnd32;
        cc312_sram_write_padded(cc312_map(CC312_JREG_T0), seed, 12u, c->reg_w);
        cc312_sram_write_padded(cc312_map(CC312_JREG_T1), s_jac_p384_gx_le, 12u, c->reg_w);
        cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T0, CC312_JREG_T1, CC312_JREG_LAM, 0u);
        cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_LAM, CC312_JREG_ONE, CC312_JREG_LAM, 0u);
        cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_LAM, CC312_JREG_LAM, CC312_JREG_LAM2, 0u);
        cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_LAM2, CC312_JREG_LAM, CC312_JREG_LAM3, 0u);
        noxtls_secure_zero(seed, sizeof(seed));
    }
    if(s_cc312_fault != 0u) {
        goto cleanup_hw;
    }

#if CC312_HAVE_P384_FLASH_COMB
    if(is_g != 0u) {
        uint32_t comb_w = 0u;
        uint32_t comb_d = 0u;
        const uint32_t *comb_tbl = noxtls_ecc_p384_comb_g_table(&comb_w, &comb_d);
        const uint32_t entries = (1u << comb_w) - 1u;
        uint32_t col;

        /* Initialize R = (0, 0, 0), r_inf_mask = 0xffffffff. */
        cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_ZERO, CC312_JREG_ZERO, CC312_JREG_RX, 0u);
        cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_ZERO, CC312_JREG_ZERO, CC312_JREG_RY, 0u);
        cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_ZERO, CC312_JREG_ZERO, CC312_JREG_RZ, 0u);
        r_inf_mask = 0xffffffffu;

        for(col = comb_d; col > 0u; --col) {
            const uint32_t cidx = col - 1u;
            uint32_t digit = 0u;
            uint32_t b;
            uint32_t e;
            uint32_t w;
            uint32_t nz_mask;
            uint32_t use_b_mask;
            uint32_t use_a_mask;

            if(col < comb_d) {
                /* Start PKA doubling first so the CT comb scan overlaps behind it! */
                cc312_jac_dbl_regs(CC312_JREG_RX, CC312_JREG_RY, CC312_JREG_RZ);
            }

            /* Extract comb digit and register-resident CT-scan all 2^W - 1 Flash entries
             * (4 passes x 6 words in CPU registers so scan hides behind PKA doubling!). */
            for(b = 0u; b < comb_w; ++b) {
                uint32_t pos = cidx + (comb_d * b);
                digit |= ((k_le[pos >> 5] >> (pos & 31u)) & 1u) << b;
            }
            for(w = 0u; w < 24u; w += 6u) {
                uint32_t a0 = 0u;
                uint32_t a1 = 0u;
                uint32_t a2 = 0u;
                uint32_t a3 = 0u;
                uint32_t a4 = 0u;
                uint32_t a5 = 0u;
                uint32_t *dst = (w < 12u) ? (sel_x + w) : (sel_y + (w - 12u));
                for(e = 0u; e < entries; ++e) {
                    uint32_t diff = digit ^ (e + 1u);
                    uint32_t mask = ((diff | (0u - diff)) >> 31) - 1u;
                    const uint32_t *t = comb_tbl + (e * 24u) + w;
                    a0 |= t[0] & mask;
                    a1 |= t[1] & mask;
                    a2 |= t[2] & mask;
                    a3 |= t[3] & mask;
                    a4 |= t[4] & mask;
                    a5 |= t[5] & mask;
                }
                dst[0] = a0;
                dst[1] = a1;
                dst[2] = a2;
                dst[3] = a3;
                dst[4] = a4;
                dst[5] = a5;
            }

            nz_mask = 0u - ((digit | (0u - digit)) >> 31);
            cc312_sram_write_padded(px_addr, sel_x, 12u, c->reg_w);
            cc312_sram_write_padded(py_addr, sel_y, 12u, c->reg_w);

            /* B = blinded affine P = (PX * lam^2, PY * lam^3, lam); A = R + P. */
            cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_PX, CC312_JREG_LAM2, CC312_JREG_BX, 0u);
            cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_PY, CC312_JREG_LAM3, CC312_JREG_BY, 0u);
            cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_LAM, CC312_JREG_ZERO, CC312_JREG_BZ, 0u);
            cc312_jac_madd_out_ct();

            use_b_mask = nz_mask & r_inf_mask;
            use_a_mask = nz_mask & ~r_inf_mask;

            if(cidx == 0u) {
                /* Last column can meet R == P (for k = n + 2e): handle via CT doubling D. */
                uint32_t h_zero = cc312_jac_is_zero(CC312_JREG_T0) ? 0xffffffffu : 0u;
                uint32_t r_zero = cc312_jac_is_zero(CC312_JREG_T1) ? 0xffffffffu : 0u;
                uint32_t use_d_mask = use_a_mask & h_zero & r_zero;
                cc312_jac_dbl_out(CC312_JREG_DX, CC312_JREG_DY, CC312_JREG_DZ,
                                  CC312_JREG_RX, CC312_JREG_RY, CC312_JREG_RZ);
                cc312_jac_ct_swap_point(CC312_JREG_RX, CC312_JREG_AX, use_a_mask & ~use_d_mask);
                cc312_jac_ct_swap_point(CC312_JREG_RX, CC312_JREG_DX, use_d_mask);
                cc312_jac_ct_swap_point(CC312_JREG_RX, CC312_JREG_BX, use_b_mask);
            } else {
                cc312_jac_ct_swap_point(CC312_JREG_RX, CC312_JREG_AX, use_a_mask);
                cc312_jac_ct_swap_point(CC312_JREG_RX, CC312_JREG_BX, use_b_mask);
            }
            r_inf_mask &= ~nz_mask;
            if(s_cc312_fault != 0u) {
                goto cleanup_hw;
            }
        }
    } else
#endif
    {
        /* Variable-base CT 4-bit signed Booth for P-384 (104 windows over 416-bit blinded scalar). */
        int32_t win;
        uint32_t k;
        uint32_t w;

        cc312_be_to_le_words(tbl_x[0], 12u, point->x, 48u);
        cc312_be_to_le_words(tbl_y[0], 12u, point->y, 48u);
        cc312_sram_write_padded(px_addr, tbl_x[0], 12u, c->reg_w);
        cc312_sram_write_padded(py_addr, tbl_y[0], 12u, c->reg_w);
        if(!cc312_jac_validate_point(c, CC312_JREG_PX, CC312_JREG_PY)) {
            goto cleanup_hw;
        }

        /* Precompute affine 1Q..8Q using projective doublings/mixed adds + 1 blinded MOD_INV. */
        cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_PX, CC312_JREG_ZERO, CC312_JREG_RX, 0u);
        cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_PY, CC312_JREG_ZERO, CC312_JREG_RY, 0u);
        cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_ONE, CC312_JREG_ZERO, CC312_JREG_RZ, 0u);

        /* 2Q = dbl(1Q) */
        cc312_jac_dbl_regs(CC312_JREG_RX, CC312_JREG_RY, CC312_JREG_RZ);
        cc312_read_le(CC312_JREG_RX, tbl_x[1], 12u);
        cc312_read_le(CC312_JREG_RY, tbl_y[1], 12u);
        cc312_read_le(CC312_JREG_RZ, hs[1], 12u);

        /* 3Q = 2Q + 1Q */
        cc312_jac_madd_out_ct();
        cc312_read_le(CC312_JREG_AX, tbl_x[2], 12u);
        cc312_read_le(CC312_JREG_AY, tbl_y[2], 12u);
        cc312_read_le(CC312_JREG_AZ, hs[2], 12u);

        /* 4Q = dbl(2Q) (R still holds 2Q) */
        cc312_jac_dbl_regs(CC312_JREG_RX, CC312_JREG_RY, CC312_JREG_RZ);
        cc312_read_le(CC312_JREG_RX, tbl_x[3], 12u);
        cc312_read_le(CC312_JREG_RY, tbl_y[3], 12u);
        cc312_read_le(CC312_JREG_RZ, hs[3], 12u);

        /* 5Q = 4Q + 1Q */
        cc312_jac_madd_out_ct();
        cc312_read_le(CC312_JREG_AX, tbl_x[4], 12u);
        cc312_read_le(CC312_JREG_AY, tbl_y[4], 12u);
        cc312_read_le(CC312_JREG_AZ, hs[4], 12u);

        /* 8Q = dbl(4Q) (R still holds 4Q) */
        cc312_jac_dbl_regs(CC312_JREG_RX, CC312_JREG_RY, CC312_JREG_RZ);
        cc312_read_le(CC312_JREG_RX, tbl_x[7], 12u);
        cc312_read_le(CC312_JREG_RY, tbl_y[7], 12u);
        cc312_read_le(CC312_JREG_RZ, hs[7], 12u);

        /* 6Q = dbl(3Q), 7Q = 6Q + 1Q */
        cc312_sram_write_padded(cc312_map(CC312_JREG_RX), tbl_x[2], 12u, c->reg_w);
        cc312_sram_write_padded(cc312_map(CC312_JREG_RY), tbl_y[2], 12u, c->reg_w);
        cc312_sram_write_padded(cc312_map(CC312_JREG_RZ), hs[2], 12u, c->reg_w);
        cc312_jac_dbl_regs(CC312_JREG_RX, CC312_JREG_RY, CC312_JREG_RZ);
        cc312_read_le(CC312_JREG_RX, tbl_x[5], 12u);
        cc312_read_le(CC312_JREG_RY, tbl_y[5], 12u);
        cc312_read_le(CC312_JREG_RZ, hs[5], 12u);
        cc312_jac_madd_out_ct();
        cc312_read_le(CC312_JREG_AX, tbl_x[6], 12u);
        cc312_read_le(CC312_JREG_AY, tbl_y[6], 12u);
        cc312_read_le(CC312_JREG_AZ, hs[6], 12u);
        if(s_cc312_fault != 0u) {
            goto cleanup_hw;
        }

        /* Montgomery simultaneous inversion of Z_2..Z_8 (hs[1..7]) using 1 hardware MOD_INV. */
        {
            uint32_t prod_z[7][12];
            memset(prod_z, 0, sizeof(prod_z));
            memcpy(prod_z[0], hs[1], sizeof(prod_z[0]));
            cc312_sram_write_padded(cc312_map(CC312_JREG_T0), hs[1], 12u, c->reg_w);
            for(k = 2u; k <= 7u; ++k) {
                cc312_sram_write_padded(cc312_map(CC312_JREG_T1), hs[k], 12u, c->reg_w);
                cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T0, CC312_JREG_T1, CC312_JREG_T0, 0u);
                cc312_read_le(CC312_JREG_T0, prod_z[k - 1u], 12u);
                if(s_cc312_fault != 0u) {
                    noxtls_secure_zero(prod_z, sizeof(prod_z));
                    goto cleanup_hw;
                }
            }
            if(!cc312_pka_mod_inv_active(CC312_JREG_ZINV, CC312_JREG_T0,
                                         CC312_JREG_T1, CC312_JREG_T2,
                                         c->p_le, 12u, c->reg_w)) {
                noxtls_secure_zero(prod_z, sizeof(prod_z));
                goto cleanup_hw;
            }
            for(k = 7u; k >= 2u; --k) {
                cc312_sram_write_padded(cc312_map(CC312_JREG_T0), prod_z[k - 2u], 12u, c->reg_w);
                cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_ZINV, CC312_JREG_T0, CC312_JREG_T1, 0u); /* Z_k^-1 */
                cc312_sram_write_padded(cc312_map(CC312_JREG_T2), hs[k], 12u, c->reg_w);
                cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_ZINV, CC312_JREG_T2, CC312_JREG_ZINV, 0u);

                cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T1, CC312_JREG_T1, CC312_JREG_T0, 0u); /* Z_k^-2 */
                cc312_sram_write_padded(cc312_map(CC312_JREG_T2), tbl_x[k], 12u, c->reg_w);
                cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T2, CC312_JREG_T0, CC312_JREG_T2, 0u);
                cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T0, CC312_JREG_T1, CC312_JREG_T0, 0u); /* Z_k^-3 */
                cc312_sram_write_padded(cc312_map(CC312_JREG_T3), tbl_y[k], 12u, c->reg_w);
                cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T3, CC312_JREG_T0, CC312_JREG_T3, 0u);
                cc312_read_le(CC312_JREG_T2, tbl_x[k], 12u);
                cc312_read_le(CC312_JREG_T3, tbl_y[k], 12u);
                if(s_cc312_fault != 0u) {
                    noxtls_secure_zero(prod_z, sizeof(prod_z));
                    goto cleanup_hw;
                }
            }
            /* k = 1 (2Q): ZINV holds Z_2^-1. */
            cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_ZINV, CC312_JREG_ZINV, CC312_JREG_T0, 0u);
            cc312_sram_write_padded(cc312_map(CC312_JREG_T2), tbl_x[1], 12u, c->reg_w);
            cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T2, CC312_JREG_T0, CC312_JREG_T2, 0u);
            cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T0, CC312_JREG_ZINV, CC312_JREG_T0, 0u);
            cc312_sram_write_padded(cc312_map(CC312_JREG_T3), tbl_y[1], 12u, c->reg_w);
            cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T3, CC312_JREG_T0, CC312_JREG_T3, 0u);
            cc312_read_le(CC312_JREG_T2, tbl_x[1], 12u);
            cc312_read_le(CC312_JREG_T3, tbl_y[1], 12u);
            noxtls_secure_zero(prod_z, sizeof(prod_z));
            if(s_cc312_fault != 0u) {
                goto cleanup_hw;
            }
        }

        cc312_make_blinded_p384_scalar(blinded, scalar, rnd32);

        /* Initialize R = identity (0, 0, 0). */
        cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_ZERO, CC312_JREG_ZERO, CC312_JREG_RX, 0u);
        cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_ZERO, CC312_JREG_ZERO, CC312_JREG_RY, 0u);
        cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_ZERO, CC312_JREG_ZERO, CC312_JREG_RZ, 0u);
        r_inf_mask = 0xffffffffu;

        /* 104 windows of 4-bit signed Booth (104 * 4 = 416 bits, bit 415 == 0). */
        for(win = 103; win >= 0; --win) {
            uint32_t v;
            uint32_t neg;
            uint32_t neg_mask;
            uint32_t mag;
            uint32_t nz_mask;
            uint32_t idx;
            uint32_t use_b_mask;
            uint32_t use_a_mask;

            if(win < 103) {
                cc312_jac_dbl_regs(CC312_JREG_RX, CC312_JREG_RY, CC312_JREG_RZ);
                cc312_jac_dbl_regs(CC312_JREG_RX, CC312_JREG_RY, CC312_JREG_RZ);
                cc312_jac_dbl_regs(CC312_JREG_RX, CC312_JREG_RY, CC312_JREG_RZ);
                cc312_jac_dbl_regs(CC312_JREG_RX, CC312_JREG_RY, CC312_JREG_RZ);
            }

            if(win == 0) {
                v = (blinded[0] & 0x0fu) << 1;
            } else {
                uint32_t bit_pos = ((uint32_t)win * 4u) - 1u;
                uint32_t word_idx = bit_pos >> 5;
                uint32_t bit_off = bit_pos & 31u;
                v = blinded[word_idx] >> bit_off;
                if(bit_off > 27u) {
                    v |= blinded[word_idx + 1u] << (32u - bit_off);
                }
                v &= 0x1fu;
            }

            neg = (v >> 4) & 1u;
            neg_mask = 0u - neg;
            mag = (((v ^ (neg_mask & 31u)) + 1u) >> 1) & 0x0fu;
            nz_mask = 0u - ((mag | (0u - mag)) >> 31);
            idx = (mag - (nz_mask & 1u)) & 7u;

            memset(sel_x, 0, sizeof(sel_x));
            memset(sel_y, 0, sizeof(sel_y));
            for(k = 0u; k < 8u; ++k) {
                uint32_t diff = k ^ idx;
                uint32_t mask = ((diff | (0u - diff)) >> 31) - 1u;
                for(w = 0u; w < 12u; ++w) {
                    sel_x[w] |= tbl_x[k][w] & mask;
                    sel_y[w] |= tbl_y[k][w] & mask;
                }
            }
            cc312_ct_cond_neg_p384(sel_y, neg_mask);
            cc312_sram_write_padded(px_addr, sel_x, 12u, c->reg_w);
            cc312_sram_write_padded(py_addr, sel_y, 12u, c->reg_w);

            /* B = blinded affine P = (PX*lam^2, PY*lam^3, lam); A = R + P. */
            cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_PX, CC312_JREG_LAM2, CC312_JREG_BX, 0u);
            cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_PY, CC312_JREG_LAM3, CC312_JREG_BY, 0u);
            cc312_submit(CC312_OP_MOD_ADD, CC312_JREG_LAM, CC312_JREG_ZERO, CC312_JREG_BZ, 0u);
            cc312_jac_madd_out_ct();

            use_b_mask = nz_mask & r_inf_mask;
            use_a_mask = nz_mask & ~r_inf_mask;

            if(win == 0) {
                uint32_t h_zero = cc312_jac_is_zero(CC312_JREG_T0) ? 0xffffffffu : 0u;
                uint32_t r_zero = cc312_jac_is_zero(CC312_JREG_T1) ? 0xffffffffu : 0u;
                uint32_t use_d_mask = use_a_mask & h_zero & r_zero;
                cc312_jac_dbl_out(CC312_JREG_DX, CC312_JREG_DY, CC312_JREG_DZ,
                                  CC312_JREG_RX, CC312_JREG_RY, CC312_JREG_RZ);
                cc312_jac_ct_swap_point(CC312_JREG_RX, CC312_JREG_AX, use_a_mask & ~use_d_mask);
                cc312_jac_ct_swap_point(CC312_JREG_RX, CC312_JREG_DX, use_d_mask);
                cc312_jac_ct_swap_point(CC312_JREG_RX, CC312_JREG_BX, use_b_mask);
            } else {
                cc312_jac_ct_swap_point(CC312_JREG_RX, CC312_JREG_AX, use_a_mask);
                cc312_jac_ct_swap_point(CC312_JREG_RX, CC312_JREG_BX, use_b_mask);
            }
            r_inf_mask &= ~nz_mask;
            if(s_cc312_fault != 0u) {
                goto cleanup_hw;
            }
        }
    }

    if(r_inf_mask != 0u || cc312_jac_is_zero(CC312_JREG_RZ)) {
        memset(result->x, 0, 48u);
        memset(result->y, 0, 48u);
        result->size = 48u;
        rc = NOXTLS_RETURN_SUCCESS;
        goto cleanup_hw;
    }

    /* Blinded affine conversion: Z_inv = (RZ * LAM)^-1 * LAM mod p384. */
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_RZ, CC312_JREG_LAM, CC312_JREG_T0, 0u);
    if(!cc312_pka_mod_inv_active(CC312_JREG_ZINV, CC312_JREG_T0,
                                 CC312_JREG_T1, CC312_JREG_T2,
                                 c->p_le, 12u, c->reg_w)) {
        goto cleanup_hw;
    }
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_ZINV, CC312_JREG_LAM, CC312_JREG_ZINV, 0u);
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_ZINV, CC312_JREG_ZINV, CC312_JREG_T0, 0u);
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_RX, CC312_JREG_T0, CC312_JREG_PX, 0u);
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_T0, CC312_JREG_ZINV, CC312_JREG_T0, 0u);
    cc312_submit(CC312_OP_MOD_MUL, CC312_JREG_RY, CC312_JREG_T0, CC312_JREG_PY, 0u);
    if(!cc312_wait(CC312_PKA_DONE_OFF) || s_cc312_fault != 0u) {
        goto cleanup_hw;
    }
    if(!cc312_jac_validate_point(c, CC312_JREG_PX, CC312_JREG_PY)) {
        goto cleanup_hw;
    }

    cc312_read_le(CC312_JREG_PX, sel_x, 12u);
    cc312_read_le(CC312_JREG_PY, sel_y, 12u);
    if(s_cc312_fault != 0u) {
        goto cleanup_hw;
    }

    cc312_le_words_to_be(result->x, 48u, sel_x, 12u);
    cc312_le_words_to_be(result->y, 48u, sel_y, 12u);
    result->size = 48u;
    ++s_cc312_operations;
    s_cc312_ready = 1u;
    rc = NOXTLS_RETURN_SUCCESS;

cleanup_hw:
    s_cc312_last_status = cc312_mmio_read(CC312_PKA_STATUS_OFF);
    if(total_words > 0u) {
        cc312_clear_sram_range(total_words);
    }
    cc312_mmio_write(CC312_PKA_CLOCK_OFF, 0u);
    noxtls_nordic_crypto_release();
cleanup_stack:
    noxtls_secure_zero(blinded, sizeof(blinded));
    noxtls_secure_zero(k_le, sizeof(k_le));
    noxtls_secure_zero(tbl_x, sizeof(tbl_x));
    noxtls_secure_zero(tbl_y, sizeof(tbl_y));
    noxtls_secure_zero(sel_x, sizeof(sel_x));
    noxtls_secure_zero(sel_y, sizeof(sel_y));
    noxtls_secure_zero(hs, sizeof(hs));
    noxtls_secure_zero(entropy, sizeof(entropy));
    return rc;
}
