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
* File:    noxtls_nrf54_pke.c
* Summary: CRACEN BA414EP: ECDSA P-256 verify, Ed25519 verify, P-256 point multiply
*
*****************************************************************************/

/**
 * @file noxtls_nrf54_pke.c
 * @brief Public-key operations on the CRACEN BA414EP engine.
 * @ingroup noxtls_nrf54
 *
 * Command sequence (one command per call):
 *   1. power the PKE / IKG module and wait until neither reports busy;
 *   2. nRF54L15: load the microcode into the code RAM once and read it back;
 *   3. clear a completion interrupt latched by the power-up (CONTROL.CLEARIRQ,
 *      EVENTS_PKEIKG) before anything is armed;
 *   4. write COMMAND, then the operands (aligned 32-bit writes only), then the
 *      slot pointers when the command uses them;
 *   5. CONTROL = START | CLEARIRQ; the PKE interrupt is armed only after START
 *      and the CPU sleeps in the port wait hook until STATUS.BUSY clears;
 *   6. read the result, wipe the operand memory, power the module down.
 * STATUS error flags: point not on curve, operand out of range, invalid
 * signature, not invertible, not a quadratic residue and wrong order are
 * verification rejections; any other flag (or a timeout) makes the caller fall
 * back to software.
 */

#include <stddef.h>
#include <string.h>

#include "noxtls_nrf54_pke.h"
#include "noxtls_nrf54_ba414ep_ucode.h"

/** @brief Bytes per operand-memory word. */
#define NOXTLS_NRF54_PKE_WORD_BYTES     4U
/** @brief Bits per byte. */
#define NOXTLS_NRF54_PKE_BITS_PER_BYTE  8U
/** @brief Byte holding the x-parity bit of an encoded Edwards point (RFC 8032 §5.1.2). */
#define NOXTLS_NRF54_PKE_ED_SIGN_BYTE   31U
/** @brief x-parity bit of the last byte of an encoded Edwards point. */
#define NOXTLS_NRF54_PKE_ED_SIGN_BIT    0x80U
/** @brief Blinding factor: bits 63..62 must be clear (big-endian first byte mask). */
#define NOXTLS_NRF54_PKE_BLIND_TOP_MSK  0x3FU
/** @brief Blinding factor: bit 61 must be set. */
#define NOXTLS_NRF54_PKE_BLIND_TOP_SET  0x20U
/** @brief Blinding factor: must be odd. */
#define NOXTLS_NRF54_PKE_BLIND_ODD      0x01U
/** @brief Operand bytes - 1 field of a 32-byte command. */
#define NOXTLS_NRF54_PKE_OPSZ_32        ((NOXTLS_NRF54_PKE_OPERAND_BYTES - 1U) << NOXTLS_NRF54_PK_OPSZ_POS)
/** @brief Operand bytes - 1 field of the clear-memory command (operand size 1). */
#define NOXTLS_NRF54_PKE_OPSZ_1         0U
/** @brief X25519 clamp mask for byte 0 (RFC 7748 §5). */
#define NOXTLS_NRF54_PKE_X25519_CLAMP0  0xF8U
/** @brief X25519 clamp masks for byte 31 (RFC 7748 §5). */
#define NOXTLS_NRF54_PKE_X25519_CLAMP31 0x7FU
#define NOXTLS_NRF54_PKE_X25519_SET31   0x40U
/** @brief Minimum modular exponentiation modulus bytes. */
#define NOXTLS_NRF54_PKE_MODEXP_MIN     16U
/** @brief Status value reported for a command that did not finish in time. */
#define NOXTLS_NRF54_PKE_ST_TIMEOUT     NOXTLS_NRF54_PK_ST_BUSY

/** Module state. */
typedef struct {
    uint32_t slot_size;              /**< Operand slot bytes. */
    uint8_t ucode_loaded;            /**< Non-zero once the nRF54L15 microcode is in place. */
    noxtls_nrf54_pke_stats_t stats;  /**< Counters. */
} noxtls_nrf54_pke_t;

/** Module state. */
static noxtls_nrf54_pke_t s_noxtls_nrf54_pke = { NOXTLS_NRF54_PK_SLOT_SMALL, 0U, { 0U, 0U, 0U, 0U, 0U } };

/**
 * @brief Whether the instance is CRACEN Lite (nRF54LM20).
 * @internal
 *
 * @return 1 on CRACEN Lite.
 */
static uint8_t noxtls_nrf54_pke_lite(void)
{
    return (noxtls_nrf54_cracen_hw()->variant == NOXTLS_NRF54_VARIANT_LITE) ? 1U : 0U;
}

/**
 * @brief Offset of a slot byte inside CRACENCORE.
 * @internal
 *
 * @param[in] slot Slot.
 * @param[in] off  Byte offset inside the slot (multiple of 4).
 *
 * @return CRACENCORE offset.
 */
static uint32_t noxtls_nrf54_pke_addr(uint32_t slot, uint32_t off)
{
    return NOXTLS_NRF54_PK_DATA + (slot * s_noxtls_nrf54_pke.slot_size) + off;
}

/**
 * @brief Write bytes to operand memory with aligned word stores.
 * @internal
 *
 * @param[in] slot Slot.
 * @param[in] off  Byte offset inside the slot (multiple of 4).
 * @param[in] src  Bytes (memory order).
 * @param[in] len  Bytes (multiple of 4).
 */
static void noxtls_nrf54_pke_put(uint32_t slot, uint32_t off, const uint8_t *src, uint32_t len)
{
    uint32_t i;

    for (i = 0U; i < len; i += NOXTLS_NRF54_PKE_WORD_BYTES) {
        uint32_t w = (uint32_t)src[i] | ((uint32_t)src[i + 1U] << NOXTLS_NRF54_PKE_BITS_PER_BYTE) |
                     ((uint32_t)src[i + 2U] << (2U * NOXTLS_NRF54_PKE_BITS_PER_BYTE)) |
                     ((uint32_t)src[i + 3U] << (3U * NOXTLS_NRF54_PKE_BITS_PER_BYTE));

        noxtls_nrf54_core_wr(noxtls_nrf54_pke_addr(slot, off + i), w);
    }
}

/**
 * @brief Read bytes from operand memory with aligned word loads.
 * @internal
 *
 * @param[in]  slot Slot.
 * @param[in]  off  Byte offset (multiple of 4).
 * @param[out] dst  Bytes.
 * @param[in]  len  Bytes (multiple of 4).
 */
static void noxtls_nrf54_pke_get(uint32_t slot, uint32_t off, uint8_t *dst, uint32_t len)
{
    uint32_t i;

    for (i = 0U; i < len; i += NOXTLS_NRF54_PKE_WORD_BYTES) {
        uint32_t w = noxtls_nrf54_core_rd(noxtls_nrf54_pke_addr(slot, off + i));

        dst[i] = (uint8_t)w;
        dst[i + 1U] = (uint8_t)(w >> NOXTLS_NRF54_PKE_BITS_PER_BYTE);
        dst[i + 2U] = (uint8_t)(w >> (2U * NOXTLS_NRF54_PKE_BITS_PER_BYTE));
        dst[i + 3U] = (uint8_t)(w >> (3U * NOXTLS_NRF54_PKE_BITS_PER_BYTE));
    }
}

/**
 * @brief Offset of a big-endian operand of @p opsz bytes (right-aligned in its slot).
 * @internal
 *
 * @param[in] opsz Operand bytes.
 *
 * @return Byte offset inside the slot.
 */
static uint32_t noxtls_nrf54_pke_be_off(uint32_t opsz)
{
    return s_noxtls_nrf54_pke.slot_size - opsz;
}

/**
 * @brief Zero-fill @p len bytes (multiple of 4) inside a slot with aligned word stores.
 * @internal
 */
static void noxtls_nrf54_pke_zero(uint32_t slot, uint32_t off, uint32_t len)
{
    uint32_t i;

    for (i = 0U; i < len; i += NOXTLS_NRF54_PKE_WORD_BYTES) {
        noxtls_nrf54_core_wr(noxtls_nrf54_pke_addr(slot, off + i), 0U);
    }
}

/**
 * @brief Write a right-aligned big-endian operand of @p src_len <= @p opsz bytes, zero-padding the head.
 * @internal
 */
static void noxtls_nrf54_pke_put_be_padded(uint32_t slot, uint32_t opsz, const uint8_t *src, uint32_t src_len)
{
    uint32_t base_off = noxtls_nrf54_pke_be_off(opsz);
    uint32_t pad = opsz - src_len;
    uint32_t i;

    for (i = 0U; i < opsz; i += NOXTLS_NRF54_PKE_WORD_BYTES) {
        uint32_t w = 0U;
        uint32_t b;

        for (b = 0U; b < NOXTLS_NRF54_PKE_WORD_BYTES; b++) {
            uint32_t pos = i + b;

            if (pos >= pad) {
                w |= ((uint32_t)src[pos - pad] << (b * NOXTLS_NRF54_PKE_BITS_PER_BYTE));
            }
        }
        noxtls_nrf54_core_wr(noxtls_nrf54_pke_addr(slot, base_off + i), w);
    }
}

/**
 * @brief Write the adjusted 8-byte big-endian blinding factor into slot 15.
 * @internal
 */
static void noxtls_nrf54_pke_put_blind_be(const uint8_t *blind, uint32_t opsz)
{
    uint8_t b[NOXTLS_NRF54_PK_BLIND_BYTES];
    uint32_t off = noxtls_nrf54_pke_be_off(opsz);

    (void)memcpy(b, blind, sizeof(b));
    b[0] = (uint8_t)((b[0] & NOXTLS_NRF54_PKE_BLIND_TOP_MSK) | NOXTLS_NRF54_PKE_BLIND_TOP_SET);
    b[NOXTLS_NRF54_PK_BLIND_BYTES - 1U] |= NOXTLS_NRF54_PKE_BLIND_ODD;
    if (opsz > NOXTLS_NRF54_PK_BLIND_BYTES) {
        noxtls_nrf54_pke_zero(NOXTLS_NRF54_PK_SLOT_BLIND, off, opsz - NOXTLS_NRF54_PK_BLIND_BYTES);
    }
    noxtls_nrf54_pke_put(NOXTLS_NRF54_PK_SLOT_BLIND, s_noxtls_nrf54_pke.slot_size - NOXTLS_NRF54_PK_BLIND_BYTES, b,
                         NOXTLS_NRF54_PK_BLIND_BYTES);
    noxtls_nrf54_wipe(b, (uint32_t)sizeof(b));
}

/**
 * @brief Load the microcode into the nRF54L15 code RAM and read it back.
 * @internal
 *
 * @return 1 when the code RAM holds the image.
 */
static uint8_t noxtls_nrf54_pke_load_ucode(void)
{
    uint32_t i;
    uint8_t ok = 1U;

    for (i = 0U; i < NOXTLS_NRF54_BA414EP_UCODE_WORDS; i++) {
        noxtls_nrf54_core_wr(NOXTLS_NRF54_PK_CODE + (i * NOXTLS_NRF54_PKE_WORD_BYTES), noxtls_nrf54_ba414ep_ucode[i]);
    }
    /* The read-back both checks the image and orders the device writes before START. */
    for (i = 0U; (i < NOXTLS_NRF54_BA414EP_UCODE_WORDS) && (ok != 0U); i++) {
        if (noxtls_nrf54_core_rd(NOXTLS_NRF54_PK_CODE + (i * NOXTLS_NRF54_PKE_WORD_BYTES)) !=
            noxtls_nrf54_ba414ep_ucode[i]) {
            ok = 0U;
        }
    }
    s_noxtls_nrf54_pke.stats.ucode_loads++;
    s_noxtls_nrf54_pke.ucode_loaded = ok;
    return ok;
}

/**
 * @brief Whether the PKE or the IKG reports busy.
 * @internal
 *
 * @return Non-zero while busy.
 */
static uint32_t noxtls_nrf54_pke_engine_busy(void)
{
    return (noxtls_nrf54_core_rd(NOXTLS_NRF54_PK_STATUS) & NOXTLS_NRF54_PK_ST_BUSY) |
           (noxtls_nrf54_core_rd(NOXTLS_NRF54_IKG_PKESTATUS) & NOXTLS_NRF54_IKG_ST_BUSY_MSK);
}

/**
 * @brief Acquire CRACEN, power the PKE and prepare it for a command.
 * @internal
 *
 * @param[in] req_hw_bits Required bits in PK_HWCONFIG (e.g. NOXTLS_NRF54_PK_HW_P256 / P384), or 0.
 *
 * @return NOXTLS_RETURN_SUCCESS (CRACEN owned) or NOXTLS_RETURN_NOT_SUPPORTED (released).
 */
static noxtls_return_t noxtls_nrf54_pke_begin(uint32_t req_hw_bits)
{
    noxtls_return_t rc = noxtls_nrf54_cracen_acquire(NOXTLS_NRF54_MOD_PKE);

    if (rc == NOXTLS_RETURN_SUCCESS) {
        uint32_t spins = (uint32_t)NOXTLS_NRF54_CONFIG_PKE_READY_SPINS;
        uint32_t hwconfig;

        if ((noxtls_nrf54_cracen_caps()->inclips & NOXTLS_NRF54_INCLIPS_BA414EP) == 0U) {
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
        }
        while ((rc == NOXTLS_RETURN_SUCCESS) && (noxtls_nrf54_pke_engine_busy() != 0U) && (spins > 0U)) {
            spins--;
        }
        if ((rc == NOXTLS_RETURN_SUCCESS) && (noxtls_nrf54_pke_engine_busy() != 0U)) {
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
        }
        if ((rc == NOXTLS_RETURN_SUCCESS) && (noxtls_nrf54_pke_lite() == 0U) &&
            (s_noxtls_nrf54_pke.ucode_loaded == 0U) && (noxtls_nrf54_pke_load_ucode() == 0U)) {
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            hwconfig = noxtls_nrf54_core_rd(NOXTLS_NRF54_PK_HWCONFIG);
            s_noxtls_nrf54_pke.slot_size = ((hwconfig & NOXTLS_NRF54_PK_HW_MAXOPSZ_MSK) > NOXTLS_NRF54_PK_SLOT_SMALL) ?
                                           NOXTLS_NRF54_PK_SLOT_LARGE : NOXTLS_NRF54_PK_SLOT_SMALL;
            if ((req_hw_bits != 0U) && ((hwconfig & req_hw_bits) != req_hw_bits)) {
                rc = NOXTLS_RETURN_NOT_SUPPORTED;
            }
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            /* A completion latched at power-up must not satisfy the first wait. */
            noxtls_nrf54_core_wr(NOXTLS_NRF54_PK_CONTROL, NOXTLS_NRF54_PK_CTRL_CLEARIRQ);
            noxtls_nrf54_event_clear(NOXTLS_NRF54_EVENTS_PKEIKG);
        } else {
            noxtls_nrf54_cracen_release_modules(NOXTLS_NRF54_MOD_PKE);
        }
    }
    return rc;
}

/**
 * @brief Completion check: the engine no longer reports busy.
 * @internal
 *
 * @param[in] ctx Unused.
 *
 * @return Non-zero when idle.
 */
static uint8_t noxtls_nrf54_pke_done(void *ctx)
{
    (void)ctx;
    return ((noxtls_nrf54_core_rd(NOXTLS_NRF54_PK_STATUS) & NOXTLS_NRF54_PK_ST_BUSY) == 0U) ? 1U : 0U;
}

/**
 * @brief Start the programmed command and wait for it.
 * @internal
 *
 * @param[in] pointers POINTERS value, or 0 when the command does not use them.
 *
 * @return STATUS error flags, or NOXTLS_NRF54_PKE_ST_TIMEOUT.
 */
static uint32_t noxtls_nrf54_pke_run(uint32_t pointers)
{
    noxtls_nrf54_pke_t *pk = &s_noxtls_nrf54_pke;
    uint32_t status;

    if (pointers != 0U) {
        noxtls_nrf54_core_wr(NOXTLS_NRF54_PK_POINTERS, pointers);
    }
    noxtls_nrf54_core_wr(NOXTLS_NRF54_PK_CONTROL, NOXTLS_NRF54_PK_CTRL_START | NOXTLS_NRF54_PK_CTRL_CLEARIRQ);
    if (noxtls_nrf54_cracen_wait(NOXTLS_NRF54_MOD_PKE, noxtls_nrf54_pke_done, NULL,
                                 NOXTLS_NRF54_CONFIG_PKE_TIMEOUT_US) != NOXTLS_RETURN_SUCCESS) {
        status = NOXTLS_NRF54_PKE_ST_TIMEOUT;
        /* Powering the module down stops the command; reload the microcode next time. */
        pk->ucode_loaded = 0U;
    } else {
        status = noxtls_nrf54_core_rd(NOXTLS_NRF54_PK_STATUS) & NOXTLS_NRF54_PK_ST_ERR_MSK;
        if ((status & NOXTLS_NRF54_PK_ST_BAD_UCODE) != 0U) {
            pk->ucode_loaded = 0U;
        }
    }
    noxtls_nrf54_core_wr(NOXTLS_NRF54_PK_CONTROL, NOXTLS_NRF54_PK_CTRL_CLEARIRQ);
    pk->stats.commands++;
    pk->stats.last_status = status;
    return status;
}

/**
 * @brief Wipe the used operand memory, then power down and release CRACEN.
 * @internal
 *
 * @param[in] slots Bit mask of the slots used (nRF54L15 word wipe).
 * @param[in] opsz  Used operand bytes per slot (multiple of 4; 0 wipes full slot).
 * @param[in] be    Non-zero for big-endian (right-aligned) operands.
 */
static void noxtls_nrf54_pke_end(uint32_t slots, uint32_t opsz, uint8_t be)
{
    if (noxtls_nrf54_pke_lite() != 0U) {
        uint32_t spins = (uint32_t)NOXTLS_NRF54_CONFIG_PKE_READY_SPINS;

        /* CRACEN Lite: the engine clears its whole operand memory. */
        noxtls_nrf54_core_wr(NOXTLS_NRF54_PK_COMMAND, NOXTLS_NRF54_PK_OP_CLEAR_MEM | NOXTLS_NRF54_PKE_OPSZ_1);
        noxtls_nrf54_core_wr(NOXTLS_NRF54_PK_CONTROL, NOXTLS_NRF54_PK_CTRL_START | NOXTLS_NRF54_PK_CTRL_CLEARIRQ);
        while ((noxtls_nrf54_pke_done(NULL) == 0U) && (spins > 0U)) {
            spins--;
        }
        noxtls_nrf54_core_wr(NOXTLS_NRF54_PK_CONTROL, NOXTLS_NRF54_PK_CTRL_CLEARIRQ);
    } else {
        uint32_t wlen = ((opsz != 0U) && (opsz <= s_noxtls_nrf54_pke.slot_size)) ? opsz : s_noxtls_nrf54_pke.slot_size;
        uint32_t start_off = (be != 0U) ? (s_noxtls_nrf54_pke.slot_size - wlen) : 0U;
        uint32_t slot;

        /* The base CRACEN has no clear-memory command: wipe only the written words per slot. */
        for (slot = 0U; slot < (uint32_t)(sizeof(slots) * NOXTLS_NRF54_PKE_BITS_PER_BYTE); slot++) {
            if ((slots & (UINT32_C(1) << slot)) != 0U) {
                noxtls_nrf54_pke_zero(slot, start_off, wlen);
            }
        }
    }
    noxtls_nrf54_event_clear(NOXTLS_NRF54_EVENTS_PKEIKG);
    noxtls_nrf54_cracen_release_modules(NOXTLS_NRF54_MOD_PKE);
}

/**
 * @brief Map the status of a verification.
 * @internal
 *
 * @param[in] status Error flags or NOXTLS_NRF54_PKE_ST_TIMEOUT.
 *
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_FAILED (rejected) or NOXTLS_RETURN_NOT_SUPPORTED.
 */
static noxtls_return_t noxtls_nrf54_pke_map(uint32_t status)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if (status == 0U) {
        /* Valid. */
    } else if ((status & ~NOXTLS_NRF54_PK_ST_REJECT) == 0U) {
        s_noxtls_nrf54_pke.stats.rejects++;
        rc = NOXTLS_RETURN_FAILED;
    } else {
        s_noxtls_nrf54_pke.stats.errors++;
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
    }
    return rc;
}

/**
 * @brief Map a built-in prime curve selector to its PK_HWCONFIG bit.
 * @internal
 */
static uint32_t noxtls_nrf54_pke_curve_hwbit(uint32_t curve_sel, uint32_t opsz)
{
    uint32_t bit = 0U;

    if ((curve_sel == NOXTLS_NRF54_PK_CURVE_P256) && (opsz == NOXTLS_NRF54_PKE_OPERAND_BYTES)) {
        bit = NOXTLS_NRF54_PK_HW_P256;
    } else if ((curve_sel == NOXTLS_NRF54_PK_CURVE_P384) && (opsz == NOXTLS_NRF54_PKE_P384_BYTES)) {
        bit = NOXTLS_NRF54_PK_HW_P384;
    } else {
        /* Unsupported curve/size pair. */
    }
    return bit;
}

/**
 * @brief Nrf54 pke ecdsa verify.
 * @param curve_sel Parameter curve_sel.
 * @param opsz Parameter opsz.
 * @param qx Parameter qx.
 * @param qy Parameter qy.
 * @param h Parameter h.
 * @param r Parameter r.
 * @param s Parameter s.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_nrf54_pke_ecdsa_verify(uint32_t curve_sel, uint32_t opsz, const uint8_t *qx, const uint8_t *qy,
                                              const uint8_t *h, const uint8_t *r, const uint8_t *s)
{
    noxtls_return_t rc;
    uint32_t hwbit = noxtls_nrf54_pke_curve_hwbit(curve_sel, opsz);

    if ((qx == NULL) || (qy == NULL) || (h == NULL) || (r == NULL) || (s == NULL)) {
        rc = NOXTLS_RETURN_NULL;
    } else if (hwbit == 0U) {
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
    } else {
        rc = noxtls_nrf54_pke_begin(hwbit);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            uint32_t off = noxtls_nrf54_pke_be_off(opsz);

            noxtls_nrf54_core_wr(NOXTLS_NRF54_PK_COMMAND, NOXTLS_NRF54_PK_OP_ECDSA_VERIFY |
                                 NOXTLS_NRF54_PK_FLAG_BIG_ENDIAN | curve_sel |
                                 ((opsz - 1U) << NOXTLS_NRF54_PK_OPSZ_POS));
            noxtls_nrf54_pke_put(NOXTLS_NRF54_PK_SLOT_ECDSA_QX, off, qx, opsz);
            noxtls_nrf54_pke_put(NOXTLS_NRF54_PK_SLOT_ECDSA_QY, off, qy, opsz);
            noxtls_nrf54_pke_put(NOXTLS_NRF54_PK_SLOT_ECDSA_R, off, r, opsz);
            noxtls_nrf54_pke_put(NOXTLS_NRF54_PK_SLOT_ECDSA_S, off, s, opsz);
            noxtls_nrf54_pke_put(NOXTLS_NRF54_PK_SLOT_ECDSA_H, off, h, opsz);
            rc = noxtls_nrf54_pke_map(noxtls_nrf54_pke_run(0U));
            noxtls_nrf54_pke_end((UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_ECDSA_QX) |
                                 (UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_ECDSA_QY) |
                                 (UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_ECDSA_R) |
                                 (UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_ECDSA_S) |
                                 (UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_ECDSA_H), opsz, 1U);
        }
    }
    return rc;
}

/**
 * @brief Nrf54 pke ecdsa p256 verify.
 * @param qx Parameter qx.
 * @param qy Parameter qy.
 * @param h Parameter h.
 * @param r Parameter r.
 * @param s Parameter s.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_nrf54_pke_ecdsa_p256_verify(const uint8_t *qx, const uint8_t *qy, const uint8_t *h,
                                                   const uint8_t *r, const uint8_t *s)
{
    return noxtls_nrf54_pke_ecdsa_verify(NOXTLS_NRF54_PK_CURVE_P256, NOXTLS_NRF54_PKE_OPERAND_BYTES, qx, qy, h, r, s);
}

/**
 * @brief Nrf54 pke ecdsa sign.
 * @param curve_sel Parameter curve_sel.
 * @param opsz Parameter opsz.
 * @param d Parameter d.
 * @param k Parameter k.
 * @param h Parameter h.
 * @param blind Parameter blind.
 * @param r Parameter r.
 * @param s Parameter s.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_nrf54_pke_ecdsa_sign(uint32_t curve_sel, uint32_t opsz, const uint8_t *d, const uint8_t *k,
                                            const uint8_t *h, const uint8_t *blind, uint8_t *r, uint8_t *s)
{
    noxtls_return_t rc;
    uint32_t hwbit = noxtls_nrf54_pke_curve_hwbit(curve_sel, opsz);

    if ((d == NULL) || (k == NULL) || (h == NULL) || (blind == NULL) || (r == NULL) || (s == NULL)) {
        rc = NOXTLS_RETURN_NULL;
    } else if (hwbit == 0U) {
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
    } else {
        rc = noxtls_nrf54_pke_begin(hwbit);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            uint32_t off = noxtls_nrf54_pke_be_off(opsz);
            uint32_t status;

            noxtls_nrf54_core_wr(NOXTLS_NRF54_PK_COMMAND, NOXTLS_NRF54_PK_OP_ECDSA_SIGN |
                                 NOXTLS_NRF54_PK_FLAG_BIG_ENDIAN | curve_sel |
                                 NOXTLS_NRF54_PK_FLAG_RAND_SCALAR | NOXTLS_NRF54_PK_FLAG_RAND_PROJ |
                                 ((opsz - 1U) << NOXTLS_NRF54_PK_OPSZ_POS));
            noxtls_nrf54_pke_put(NOXTLS_NRF54_PK_SLOT_ECDSA_D, off, d, opsz);
            noxtls_nrf54_pke_put(NOXTLS_NRF54_PK_SLOT_ECDSA_K, off, k, opsz);
            noxtls_nrf54_pke_put(NOXTLS_NRF54_PK_SLOT_ECDSA_H, off, h, opsz);
            noxtls_nrf54_pke_put_blind_be(blind, opsz);
            status = noxtls_nrf54_pke_run(0U);
            if (status == 0U) {
                noxtls_nrf54_pke_get(NOXTLS_NRF54_PK_SLOT_ECDSA_R, off, r, opsz);
                noxtls_nrf54_pke_get(NOXTLS_NRF54_PK_SLOT_ECDSA_S, off, s, opsz);
            } else if (status == NOXTLS_NRF54_PK_ST_NOT_INVERTIBLE) {
                noxtls_nrf54_wipe(r, opsz);
                noxtls_nrf54_wipe(s, opsz);
                rc = NOXTLS_RETURN_BAD_DATA;
            } else {
                s_noxtls_nrf54_pke.stats.errors++;
                noxtls_nrf54_wipe(r, opsz);
                noxtls_nrf54_wipe(s, opsz);
                rc = NOXTLS_RETURN_NOT_SUPPORTED;
            }
            noxtls_nrf54_pke_end((UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_ECDSA_D) |
                                 (UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_ECDSA_K) |
                                 (UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_ECDSA_R) |
                                 (UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_ECDSA_S) |
                                 (UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_ECDSA_H) |
                                 (UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_BLIND), opsz, 1U);
        }
    }
    return rc;
}

/**
 * @brief Write the y-coordinate of an encoded Edwards point (x-parity bit cleared).
 * @internal
 *
 * @param[in] slot Slot.
 * @param[in] pt   Encoded point (32 bytes).
 */
static void noxtls_nrf54_pke_put_y(uint32_t slot, const uint8_t *pt)
{
    uint8_t y[NOXTLS_NRF54_PKE_OPERAND_BYTES];

    (void)memcpy(y, pt, sizeof(y));
    y[NOXTLS_NRF54_PKE_ED_SIGN_BYTE] &= (uint8_t)~NOXTLS_NRF54_PKE_ED_SIGN_BIT;
    noxtls_nrf54_pke_put(slot, 0U, y, NOXTLS_NRF54_PKE_OPERAND_BYTES);
}

/**
 * @brief Nrf54 pke ed25519 verify.
 * @param pub Parameter pub.
 * @param sig Parameter sig.
 * @param k Parameter k.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_nrf54_pke_ed25519_verify(const uint8_t *pub, const uint8_t *sig, const uint8_t *k)
{
    noxtls_return_t rc;

    if ((pub == NULL) || (sig == NULL) || (k == NULL)) {
        rc = NOXTLS_RETURN_NULL;
    } else {
        rc = noxtls_nrf54_pke_begin(0U);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            uint32_t cmd = NOXTLS_NRF54_PK_OP_EDDSA_VERIFY | NOXTLS_NRF54_PK_CURVE_ED25519 | NOXTLS_NRF54_PKE_OPSZ_32;

            /* RFC 8032 §5.1.3: the top bit of the last byte is the parity of x. */
            if ((pub[NOXTLS_NRF54_PKE_ED_SIGN_BYTE] & NOXTLS_NRF54_PKE_ED_SIGN_BIT) != 0U) {
                cmd |= NOXTLS_NRF54_PK_FLAG_ED_AX_ODD;
            }
            if ((sig[NOXTLS_NRF54_PKE_ED_SIGN_BYTE] & NOXTLS_NRF54_PKE_ED_SIGN_BIT) != 0U) {
                cmd |= NOXTLS_NRF54_PK_FLAG_ED_RX_ODD;
            }
            noxtls_nrf54_core_wr(NOXTLS_NRF54_PK_COMMAND, cmd);
            /* k is a 512-bit little-endian integer split over two slots; the engine reduces it mod L. */
            noxtls_nrf54_pke_put(NOXTLS_NRF54_PK_SLOT_ED_K, 0U, k, NOXTLS_NRF54_PKE_OPERAND_BYTES);
            noxtls_nrf54_pke_put(NOXTLS_NRF54_PK_SLOT_ED_K + 1U, 0U, &k[NOXTLS_NRF54_PKE_OPERAND_BYTES],
                                 NOXTLS_NRF54_PKE_OPERAND_BYTES);
            noxtls_nrf54_pke_put_y(NOXTLS_NRF54_PK_SLOT_ED_AY, pub);
            noxtls_nrf54_pke_put(NOXTLS_NRF54_PK_SLOT_ED_S, 0U, &sig[NOXTLS_NRF54_PKE_OPERAND_BYTES],
                                 NOXTLS_NRF54_PKE_OPERAND_BYTES);
            noxtls_nrf54_pke_put_y(NOXTLS_NRF54_PK_SLOT_ED_RY, sig);
            rc = noxtls_nrf54_pke_map(noxtls_nrf54_pke_run(0U));
            noxtls_nrf54_pke_end((UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_ED_K) | (UINT32_C(1) << (NOXTLS_NRF54_PK_SLOT_ED_K + 1U)) |
                                 (UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_ED_AY) | (UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_ED_S) |
                                 (UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_ED_RY), NOXTLS_NRF54_PKE_OPERAND_BYTES, 0U);
        }
    }
    return rc;
}

/**
 * @brief Nrf54 pke ed25519 ptmul.
 * @param r_le Parameter r_le.
 * @param r_len Parameter r_len.
 * @param out_enc Parameter out_enc.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_nrf54_pke_ed25519_ptmul(const uint8_t *r_le, uint32_t r_len, uint8_t *out_enc)
{
    noxtls_return_t rc;

    if ((r_le == NULL) || (out_enc == NULL)) {
        rc = NOXTLS_RETURN_NULL;
    } else if ((r_len != NOXTLS_NRF54_PKE_OPERAND_BYTES) && (r_len != NOXTLS_NRF54_PKE_ED25519_K_BYTES)) {
        rc = NOXTLS_RETURN_INVALID_PARAM;
    } else {
        rc = noxtls_nrf54_pke_begin(0U);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            uint8_t rx[NOXTLS_NRF54_PKE_OPERAND_BYTES];
            uint32_t status;

            noxtls_nrf54_core_wr(NOXTLS_NRF54_PK_COMMAND, NOXTLS_NRF54_PK_OP_EDDSA_PTMUL |
                                 NOXTLS_NRF54_PK_CURVE_ED25519 | NOXTLS_NRF54_PKE_OPSZ_32);
            noxtls_nrf54_pke_put(NOXTLS_NRF54_PK_SLOT_ED_PTMUL_R, 0U, r_le, NOXTLS_NRF54_PKE_OPERAND_BYTES);
            if (r_len == NOXTLS_NRF54_PKE_ED25519_K_BYTES) {
                noxtls_nrf54_pke_put(NOXTLS_NRF54_PK_SLOT_ED_PTMUL_R + 1U, 0U, &r_le[NOXTLS_NRF54_PKE_OPERAND_BYTES],
                                     NOXTLS_NRF54_PKE_OPERAND_BYTES);
            } else {
                noxtls_nrf54_pke_zero(NOXTLS_NRF54_PK_SLOT_ED_PTMUL_R + 1U, 0U, NOXTLS_NRF54_PKE_OPERAND_BYTES);
            }
            status = noxtls_nrf54_pke_run(0U);
            if (status == 0U) {
                noxtls_nrf54_pke_get(NOXTLS_NRF54_PK_SLOT_ED_PTMUL_RX, 0U, rx, NOXTLS_NRF54_PKE_OPERAND_BYTES);
                noxtls_nrf54_pke_get(NOXTLS_NRF54_PK_SLOT_ED_PTMUL_RY, 0U, out_enc, NOXTLS_NRF54_PKE_OPERAND_BYTES);
                if ((rx[0] & 1U) != 0U) {
                    out_enc[NOXTLS_NRF54_PKE_ED_SIGN_BYTE] |= NOXTLS_NRF54_PKE_ED_SIGN_BIT;
                }
            } else {
                s_noxtls_nrf54_pke.stats.errors++;
                noxtls_nrf54_wipe(out_enc, NOXTLS_NRF54_PKE_OPERAND_BYTES);
                rc = NOXTLS_RETURN_NOT_SUPPORTED;
            }
            noxtls_nrf54_wipe(rx, (uint32_t)sizeof(rx));
            noxtls_nrf54_pke_end((UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_ED_PTMUL_R) |
                                 (UINT32_C(1) << (NOXTLS_NRF54_PK_SLOT_ED_PTMUL_R + 1U)) |
                                 (UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_ED_PTMUL_RX) |
                                 (UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_ED_PTMUL_RY),
                                 NOXTLS_NRF54_PKE_OPERAND_BYTES, 0U);
        }
    }
    return rc;
}

/**
 * @brief Nrf54 pke x25519.
 * @param k Parameter k.
 * @param u Parameter u.
 * @param out Parameter out.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_nrf54_pke_x25519(const uint8_t *k, const uint8_t *u, uint8_t *out)
{
    noxtls_return_t rc;

    if ((k == NULL) || (u == NULL) || (out == NULL)) {
        rc = NOXTLS_RETURN_NULL;
    } else {
        rc = noxtls_nrf54_pke_begin(0U);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            uint8_t k_clamped[NOXTLS_NRF54_PKE_OPERAND_BYTES];
            uint8_t u_masked[NOXTLS_NRF54_PKE_OPERAND_BYTES];
            uint32_t status;

            (void)memcpy(k_clamped, k, sizeof(k_clamped));
            k_clamped[0] &= NOXTLS_NRF54_PKE_X25519_CLAMP0;
            k_clamped[NOXTLS_NRF54_PKE_ED_SIGN_BYTE] =
                (uint8_t)((k_clamped[NOXTLS_NRF54_PKE_ED_SIGN_BYTE] & NOXTLS_NRF54_PKE_X25519_CLAMP31) |
                          NOXTLS_NRF54_PKE_X25519_SET31);
            (void)memcpy(u_masked, u, sizeof(u_masked));
            u_masked[NOXTLS_NRF54_PKE_ED_SIGN_BYTE] &= NOXTLS_NRF54_PKE_X25519_CLAMP31;

            noxtls_nrf54_core_wr(NOXTLS_NRF54_PK_COMMAND, NOXTLS_NRF54_PK_OP_MG_PTMUL |
                                 NOXTLS_NRF54_PK_CURVE_X25519 | NOXTLS_NRF54_PKE_OPSZ_32);
            noxtls_nrf54_pke_put(NOXTLS_NRF54_PK_SLOT_MG_U, 0U, u_masked, NOXTLS_NRF54_PKE_OPERAND_BYTES);
            noxtls_nrf54_pke_put(NOXTLS_NRF54_PK_SLOT_MG_K, 0U, k_clamped, NOXTLS_NRF54_PKE_OPERAND_BYTES);
            noxtls_nrf54_wipe(k_clamped, (uint32_t)sizeof(k_clamped));
            noxtls_nrf54_wipe(u_masked, (uint32_t)sizeof(u_masked));
            status = noxtls_nrf54_pke_run(NOXTLS_NRF54_PK_SLOT_MG_U |
                                          (NOXTLS_NRF54_PK_SLOT_MG_K << NOXTLS_NRF54_PK_PTR_B_POS) |
                                          (NOXTLS_NRF54_PK_SLOT_MG_OUT << NOXTLS_NRF54_PK_PTR_C_POS));
            if (status == 0U) {
                noxtls_nrf54_pke_get(NOXTLS_NRF54_PK_SLOT_MG_OUT, 0U, out, NOXTLS_NRF54_PKE_OPERAND_BYTES);
            } else {
                s_noxtls_nrf54_pke.stats.errors++;
                noxtls_nrf54_wipe(out, NOXTLS_NRF54_PKE_OPERAND_BYTES);
                rc = NOXTLS_RETURN_NOT_SUPPORTED;
            }
            noxtls_nrf54_pke_end((UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_MG_U) |
                                 (UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_MG_K) |
                                 (UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_MG_OUT),
                                 NOXTLS_NRF54_PKE_OPERAND_BYTES, 0U);
        }
    }
    return rc;
}

/**
 * @brief Nrf54 pke ecc mul.
 * @param curve_sel Parameter curve_sel.
 * @param opsz Parameter opsz.
 * @param k Parameter k.
 * @param px Parameter px.
 * @param py Parameter py.
 * @param blind Parameter blind.
 * @param rx Parameter rx.
 * @param ry Parameter ry.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_nrf54_pke_ecc_mul(uint32_t curve_sel, uint32_t opsz, const uint8_t *k, const uint8_t *px,
                                         const uint8_t *py, const uint8_t *blind, uint8_t *rx, uint8_t *ry)
{
    noxtls_return_t rc;
    uint32_t hwbit = noxtls_nrf54_pke_curve_hwbit(curve_sel, opsz);

    if ((k == NULL) || (px == NULL) || (py == NULL) || (blind == NULL) || (rx == NULL) || (ry == NULL)) {
        rc = NOXTLS_RETURN_NULL;
    } else if (hwbit == 0U) {
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
    } else {
        rc = noxtls_nrf54_pke_begin(hwbit);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            uint32_t off = noxtls_nrf54_pke_be_off(opsz);
            uint32_t status;

            noxtls_nrf54_core_wr(NOXTLS_NRF54_PK_COMMAND, NOXTLS_NRF54_PK_OP_ECC_PTMUL | NOXTLS_NRF54_PK_FLAG_BIG_ENDIAN |
                                 curve_sel | NOXTLS_NRF54_PK_FLAG_RESQUARE |
                                 NOXTLS_NRF54_PK_FLAG_RAND_SCALAR | NOXTLS_NRF54_PK_FLAG_RAND_PROJ |
                                 ((opsz - 1U) << NOXTLS_NRF54_PK_OPSZ_POS));
            noxtls_nrf54_pke_put(NOXTLS_NRF54_PK_SLOT_PTMUL_PX, off, px, opsz);
            noxtls_nrf54_pke_put(NOXTLS_NRF54_PK_SLOT_PTMUL_PY, off, py, opsz);
            noxtls_nrf54_pke_put(NOXTLS_NRF54_PK_SLOT_PTMUL_K, off, k, opsz);
            noxtls_nrf54_pke_put_blind_be(blind, opsz);
            status = noxtls_nrf54_pke_run(NOXTLS_NRF54_PK_SLOT_PTMUL_PX |
                                          (NOXTLS_NRF54_PK_SLOT_PTMUL_K << NOXTLS_NRF54_PK_PTR_B_POS) |
                                          (NOXTLS_NRF54_PK_SLOT_PTMUL_RX << NOXTLS_NRF54_PK_PTR_C_POS));
            if (status == 0U) {
                noxtls_nrf54_pke_get(NOXTLS_NRF54_PK_SLOT_PTMUL_RX, off, rx, opsz);
                noxtls_nrf54_pke_get(NOXTLS_NRF54_PK_SLOT_PTMUL_RY, off, ry, opsz);
            } else {
                s_noxtls_nrf54_pke.stats.errors++;
                noxtls_nrf54_wipe(rx, opsz);
                noxtls_nrf54_wipe(ry, opsz);
                rc = NOXTLS_RETURN_NOT_SUPPORTED;
            }
            noxtls_nrf54_pke_end((UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_PTMUL_K) | (UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_PTMUL_RX) |
                                 (UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_PTMUL_RY) | (UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_PTMUL_PX) |
                                 (UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_PTMUL_PY) | (UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_BLIND),
                                 opsz, 1U);
        }
    }
    return rc;
}

/**
 * @brief Nrf54 pke p256 mul.
 * @param k Parameter k.
 * @param px Parameter px.
 * @param py Parameter py.
 * @param blind Parameter blind.
 * @param rx Parameter rx.
 * @param ry Parameter ry.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_nrf54_pke_p256_mul(const uint8_t *k, const uint8_t *px, const uint8_t *py,
                                          const uint8_t *blind, uint8_t *rx, uint8_t *ry)
{
    return noxtls_nrf54_pke_ecc_mul(NOXTLS_NRF54_PK_CURVE_P256, NOXTLS_NRF54_PKE_OPERAND_BYTES, k, px, py, blind, rx, ry);
}

/**
 * @brief Nrf54 pke mod exp.
 * @param out Parameter out.
 * @param base Parameter base.
 * @param exp Parameter exp.
 * @param exp_len Parameter exp_len.
 * @param mod Parameter mod.
 * @param mod_len Parameter mod_len.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_nrf54_pke_mod_exp(uint8_t *out, const uint8_t *base, const uint8_t *exp, uint32_t exp_len,
                                         const uint8_t *mod, uint32_t mod_len)
{
    noxtls_return_t rc;

    if ((out == NULL) || (base == NULL) || (exp == NULL) || (mod == NULL)) {
        rc = NOXTLS_RETURN_NULL;
    } else if ((mod_len < NOXTLS_NRF54_PKE_MODEXP_MIN) || (mod_len > NOXTLS_NRF54_PK_SLOT_SMALL) ||
               ((mod_len & (NOXTLS_NRF54_PKE_WORD_BYTES - 1U)) != 0U) || ((mod[mod_len - 1U] & 1U) == 0U) ||
               (exp_len == 0U) || (exp_len > mod_len) || (memcmp(base, mod, mod_len) >= 0)) {
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
    } else {
        rc = noxtls_nrf54_pke_begin(0U);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            if (mod_len > s_noxtls_nrf54_pke.slot_size) {
                noxtls_nrf54_pke_end(0U, 0U, 1U);
                rc = NOXTLS_RETURN_NOT_SUPPORTED;
            } else {
                uint32_t off = noxtls_nrf54_pke_be_off(mod_len);
                uint32_t status;

                noxtls_nrf54_core_wr(NOXTLS_NRF54_PK_COMMAND, NOXTLS_NRF54_PK_OP_MOD_EXP |
                                     NOXTLS_NRF54_PK_FLAG_RESQUARE | NOXTLS_NRF54_PK_FLAG_BIG_ENDIAN |
                                     ((mod_len - 1U) << NOXTLS_NRF54_PK_OPSZ_POS));
                noxtls_nrf54_pke_put(NOXTLS_NRF54_PK_SLOT_MODEXP_M, off, mod, mod_len);
                noxtls_nrf54_pke_put(NOXTLS_NRF54_PK_SLOT_MODEXP_BASE, off, base, mod_len);
                noxtls_nrf54_pke_put_be_padded(NOXTLS_NRF54_PK_SLOT_MODEXP_EXP, mod_len, exp, exp_len);
                status = noxtls_nrf54_pke_run(NOXTLS_NRF54_PK_SLOT_MODEXP_BASE |
                                              (NOXTLS_NRF54_PK_SLOT_MODEXP_EXP << NOXTLS_NRF54_PK_PTR_B_POS) |
                                              (NOXTLS_NRF54_PK_SLOT_MODEXP_RES << NOXTLS_NRF54_PK_PTR_C_POS));
                if (status == 0U) {
                    noxtls_nrf54_pke_get(NOXTLS_NRF54_PK_SLOT_MODEXP_RES, off, out, mod_len);
                } else {
                    s_noxtls_nrf54_pke.stats.errors++;
                    noxtls_nrf54_wipe(out, mod_len);
                    rc = NOXTLS_RETURN_NOT_SUPPORTED;
                }
                noxtls_nrf54_pke_end((UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_MODEXP_M) |
                                     (UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_MODEXP_BASE) |
                                     (UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_MODEXP_EXP) |
                                     (UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_MODEXP_RES), mod_len, 1U);
            }
        }
    }
    return rc;
}

/**
 * @brief Nrf54 pke mod mult.
 * @param out Parameter out.
 * @param a Parameter a.
 * @param b Parameter b.
 * @param mod Parameter mod.
 * @param mod_len Parameter mod_len.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_nrf54_pke_mod_mult(uint8_t *out, const uint8_t *a, const uint8_t *b,
                                          const uint8_t *mod, uint32_t mod_len)
{
    noxtls_return_t rc;

    if ((out == NULL) || (a == NULL) || (b == NULL) || (mod == NULL)) {
        rc = NOXTLS_RETURN_NULL;
    } else if ((mod_len < NOXTLS_NRF54_PKE_MODEXP_MIN) || (mod_len > NOXTLS_NRF54_PK_SLOT_SMALL) ||
               ((mod_len & (NOXTLS_NRF54_PKE_WORD_BYTES - 1U)) != 0U) || ((mod[mod_len - 1U] & 1U) == 0U) ||
               (memcmp(a, mod, mod_len) >= 0) || (memcmp(b, mod, mod_len) >= 0)) {
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
    } else {
        rc = noxtls_nrf54_pke_begin(0U);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            if (mod_len > s_noxtls_nrf54_pke.slot_size) {
                noxtls_nrf54_pke_end(0U, 0U, 1U);
                rc = NOXTLS_RETURN_NOT_SUPPORTED;
            } else {
                uint32_t off = noxtls_nrf54_pke_be_off(mod_len);
                uint32_t status;

                noxtls_nrf54_core_wr(NOXTLS_NRF54_PK_COMMAND, NOXTLS_NRF54_PK_OP_MOD_MULT_ODD |
                                     NOXTLS_NRF54_PK_FLAG_RESQUARE | NOXTLS_NRF54_PK_FLAG_BIG_ENDIAN |
                                     ((mod_len - 1U) << NOXTLS_NRF54_PK_OPSZ_POS));
                noxtls_nrf54_pke_put(NOXTLS_NRF54_PK_SLOT_MODEXP_M, off, mod, mod_len);
                noxtls_nrf54_pke_put(NOXTLS_NRF54_PK_SLOT_MODEXP_BASE, off, a, mod_len);
                noxtls_nrf54_pke_put(NOXTLS_NRF54_PK_SLOT_MODEXP_EXP, off, b, mod_len);
                status = noxtls_nrf54_pke_run(NOXTLS_NRF54_PK_SLOT_MODEXP_BASE |
                                              (NOXTLS_NRF54_PK_SLOT_MODEXP_EXP << NOXTLS_NRF54_PK_PTR_B_POS) |
                                              (NOXTLS_NRF54_PK_SLOT_MODEXP_RES << NOXTLS_NRF54_PK_PTR_C_POS));
                if (status == 0U) {
                    noxtls_nrf54_pke_get(NOXTLS_NRF54_PK_SLOT_MODEXP_RES, off, out, mod_len);
                } else {
                    s_noxtls_nrf54_pke.stats.errors++;
                    noxtls_nrf54_wipe(out, mod_len);
                    rc = NOXTLS_RETURN_NOT_SUPPORTED;
                }
                noxtls_nrf54_pke_end((UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_MODEXP_M) |
                                     (UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_MODEXP_BASE) |
                                     (UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_MODEXP_EXP) |
                                     (UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_MODEXP_RES), mod_len, 1U);
            }
        }
    }
    return rc;
}

/**
 * @brief Nrf54 pke mod inv.
 * @param out Parameter out.
 * @param a Parameter a.
 * @param mod Parameter mod.
 * @param mod_len Parameter mod_len.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_nrf54_pke_mod_inv(uint8_t *out, const uint8_t *a,
                                         const uint8_t *mod, uint32_t mod_len)
{
    noxtls_return_t rc;

    if ((out == NULL) || (a == NULL) || (mod == NULL)) {
        rc = NOXTLS_RETURN_NULL;
    } else if ((mod_len < NOXTLS_NRF54_PKE_MODEXP_MIN) || (mod_len > NOXTLS_NRF54_PK_SLOT_SMALL) ||
               ((mod_len & (NOXTLS_NRF54_PKE_WORD_BYTES - 1U)) != 0U) || ((mod[mod_len - 1U] & 1U) == 0U) ||
               (memcmp(a, mod, mod_len) >= 0)) {
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
    } else {
        rc = noxtls_nrf54_pke_begin(0U);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            if (mod_len > s_noxtls_nrf54_pke.slot_size) {
                noxtls_nrf54_pke_end(0U, 0U, 1U);
                rc = NOXTLS_RETURN_NOT_SUPPORTED;
            } else {
                uint32_t off = noxtls_nrf54_pke_be_off(mod_len);
                uint32_t status;

                noxtls_nrf54_core_wr(NOXTLS_NRF54_PK_COMMAND, NOXTLS_NRF54_PK_OP_MOD_INV_ODD |
                                     NOXTLS_NRF54_PK_FLAG_BIG_ENDIAN |
                                     ((mod_len - 1U) << NOXTLS_NRF54_PK_OPSZ_POS));
                noxtls_nrf54_pke_put(NOXTLS_NRF54_PK_SLOT_MODEXP_M, off, mod, mod_len);
                noxtls_nrf54_pke_put(NOXTLS_NRF54_PK_SLOT_MODEXP_EXP, off, a, mod_len);
                status = noxtls_nrf54_pke_run((NOXTLS_NRF54_PK_SLOT_MODEXP_EXP << NOXTLS_NRF54_PK_PTR_B_POS) |
                                              (NOXTLS_NRF54_PK_SLOT_MODEXP_RES << NOXTLS_NRF54_PK_PTR_C_POS));
                if (status == 0U) {
                    noxtls_nrf54_pke_get(NOXTLS_NRF54_PK_SLOT_MODEXP_RES, off, out, mod_len);
                } else {
                    noxtls_nrf54_wipe(out, mod_len);
                    rc = NOXTLS_RETURN_NOT_SUPPORTED;
                }
                noxtls_nrf54_pke_end((UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_MODEXP_M) |
                                     (UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_MODEXP_EXP) |
                                     (UINT32_C(1) << NOXTLS_NRF54_PK_SLOT_MODEXP_RES), mod_len, 1U);
            }
        }
    }
    return rc;
}

/**
 * @brief Nrf54 pke stats.
 * @return Operation result or status value.
 */
const noxtls_nrf54_pke_stats_t *noxtls_nrf54_pke_stats(void)
{
    return &s_noxtls_nrf54_pke.stats;
}

/**
 * @brief Nrf54 pke invalidate ucode.
 */
void noxtls_nrf54_pke_invalidate_ucode(void)
{
    s_noxtls_nrf54_pke.ucode_loaded = 0U;
}
