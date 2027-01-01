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
* File:    noxtls_nrf54_hash.c
* Summary: CRACEN BA413 SHA-2 block function (SHA-224/256/384/512)
*
*****************************************************************************/

/**
 * @file noxtls_nrf54_hash.c
 * @brief SHA-2 compression of whole blocks on the CRACEN BA413 hash engine.
 * @ingroup noxtls_nrf54
 *
 * One CryptoMaster job per chunk (FIPS 180-4 §6.2 / §6.4 hash computation):
 *   fetch: [config word = algorithm, no final flag] [H, header type, LAST]
 *          [message blocks, LAST | REALIGN]
 *   push:  [new H]
 * Message data outside the DMA window is copied through the bounce buffer.
 */

#include <stddef.h>
#include <string.h>

#include "noxtls_nrf54_hash.h"

/** @brief Bytes of the BA413 configuration word. */
#define NOXTLS_NRF54_HASH_CFG_BYTES     4U

/** Module state (data RAM: read and written by the DMA). */
static noxtls_nrf54_hash_t s_noxtls_nrf54_hash;

/**
 * @brief Run one job over @p len bytes (whole blocks) at @p src.
 * @internal
 *
 * @param[in] st  Module state (cfg and state set).
 * @param[in] src Message (DMA readable).
 * @param[in] len Bytes.
 * @param[in] ssz State bytes.
 *
 * @return noxtls_nrf54_cracen_cm_run() result.
 */
static noxtls_return_t noxtls_nrf54_hash_job(noxtls_nrf54_hash_t *st, const uint8_t *src, uint32_t len, uint32_t ssz)
{
    noxtls_nrf54_desc_set(&st->fetch[0], &st->cfg, NOXTLS_NRF54_HASH_CFG_BYTES | NOXTLS_NRF54_DESC_REALIGN,
                          NOXTLS_NRF54_HASH_TAG_CFG);
    noxtls_nrf54_desc_set(&st->fetch[1], st->state, ssz | NOXTLS_NRF54_DESC_REALIGN, NOXTLS_NRF54_HASH_TAG_STATE);
    noxtls_nrf54_desc_set(&st->fetch[2], src, len, NOXTLS_NRF54_HASH_TAG_DATA);
    noxtls_nrf54_desc_link(st->fetch, 3U, 1U);
    noxtls_nrf54_desc_set(&st->push[0], st->state, ssz, 0U);
    noxtls_nrf54_desc_link(st->push, 1U, 0U);
    return noxtls_nrf54_cracen_cm_run(st->fetch, st->push, len);
}

/**
 * @brief Nrf54 hash blocks.
 * @param alg Parameter alg.
 * @param state Parameter state.
 * @param data Parameter data.
 * @param blocks Parameter blocks.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_nrf54_hash_blocks(noxtls_nrf54_sha_t alg, uint8_t *state, const uint8_t *data, uint32_t blocks)
{
    noxtls_nrf54_hash_t *st = &s_noxtls_nrf54_hash;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
    uint32_t bsz = (alg == NOXTLS_NRF54_SHA512) ? NOXTLS_NRF54_HASH_BLOCK_512 : NOXTLS_NRF54_HASH_BLOCK_256;
    uint32_t ssz = (alg == NOXTLS_NRF54_SHA512) ? NOXTLS_NRF54_HASH_STATE_512 : NOXTLS_NRF54_HASH_STATE_256;
    uint32_t algo = (alg == NOXTLS_NRF54_SHA512) ? NOXTLS_NRF54_HASH_ALGO_SHA512 : NOXTLS_NRF54_HASH_ALGO_SHA256;

    if ((state == NULL) || ((data == NULL) && (blocks != 0U))) {
        rc = NOXTLS_RETURN_NULL;
    } else if ((alg != NOXTLS_NRF54_SHA256) && (alg != NOXTLS_NRF54_SHA512)) {
        rc = NOXTLS_RETURN_INVALID_PARAM;
    } else if (blocks == 0U) {
        /* Nothing to process. */
    } else {
        rc = noxtls_nrf54_cracen_acquire(NOXTLS_NRF54_MOD_CM);
        if ((rc == NOXTLS_RETURN_SUCCESS) && ((noxtls_nrf54_cracen_caps()->hash_algos & algo) == 0U)) {
            noxtls_nrf54_cracen_release_modules(NOXTLS_NRF54_MOD_CM);
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            uint64_t remaining = (uint64_t)blocks * (uint64_t)bsz;
            const uint8_t *src = data;
            uint32_t bounce_used = 0U;

            st->cfg = algo;
            (void)memcpy(st->state, state, ssz);
            while ((remaining != 0U) && (rc == NOXTLS_RETURN_SUCCESS)) {
                uint32_t n = (remaining > (uint64_t)NOXTLS_NRF54_CONFIG_MAX_CHUNK) ?
                             (uint32_t)NOXTLS_NRF54_CONFIG_MAX_CHUNK : (uint32_t)remaining;

                if (noxtls_nrf54_dma_in_ok(src, n) != 0U) {
                    rc = noxtls_nrf54_hash_job(st, src, n, ssz);
                } else {
                    if (n > (uint32_t)NOXTLS_NRF54_CONFIG_BOUNCE_SIZE) {
                        n = (uint32_t)NOXTLS_NRF54_CONFIG_BOUNCE_SIZE;
                    }
                    (void)memcpy(st->bounce, src, n);
                    if (n > bounce_used) {
                        bounce_used = n;
                    }
                    rc = noxtls_nrf54_hash_job(st, st->bounce, n, ssz);
                }
                src = &src[n];
                remaining -= (uint64_t)n;
            }
            if (rc == NOXTLS_RETURN_SUCCESS) {
                (void)memcpy(state, st->state, ssz);
            }
            noxtls_nrf54_wipe(st->state, ssz);
            if (bounce_used != 0U) {
                noxtls_nrf54_wipe(st->bounce, bounce_used);
            }
            noxtls_nrf54_cracen_release_modules(NOXTLS_NRF54_MOD_CM);
        }
    }
    return rc;
}

/**
 * @brief Append message fetch descriptors for a 4-byte-aligned BA413 HW-padded job.
 * @internal
 *
 * @param[in,out] st          Module state.
 * @param[in,out] nf          Fetch descriptor count.
 * @param[in]     data        Message bytes.
 * @param[in]     len         Message length in bytes.
 * @param[out]    bounce_used Bytes written into st->bounce.
 *
 * @return NOXTLS_RETURN_SUCCESS or NOXTLS_RETURN_NOT_SUPPORTED.
 */
static noxtls_return_t noxtls_nrf54_hash_append_msg(noxtls_nrf54_hash_t *st, uint32_t *nf, const uint8_t *data,
                                                    uint32_t len, uint32_t *bounce_used)
{
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if (len == 0U) {
        (void)memset(st->bounce, 0, NOXTLS_NRF54_HASH_EMPTY_IGN);
        *bounce_used = NOXTLS_NRF54_HASH_EMPTY_IGN;
        noxtls_nrf54_desc_set(&st->fetch[*nf], st->bounce, NOXTLS_NRF54_HASH_EMPTY_IGN | NOXTLS_NRF54_DESC_REALIGN,
                              NOXTLS_NRF54_HASH_TAG_DATA |
                              (NOXTLS_NRF54_HASH_EMPTY_IGN << NOXTLS_NRF54_TAG_IGN_POS));
        (*nf)++;
    } else if (len > NOXTLS_NRF54_CONFIG_MAX_CHUNK) {
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
    } else if (noxtls_nrf54_dma_in_ok(data, len) != 0U) {
        uint32_t rem = len & NOXTLS_NRF54_HASH_BUS_MSK;
        uint32_t full = len - rem;

        if (full != 0U) {
            noxtls_nrf54_desc_set(&st->fetch[*nf], data, full, NOXTLS_NRF54_HASH_TAG_DATA);
            (*nf)++;
        }
        if (rem != 0U) {
            uint32_t pad = (NOXTLS_NRF54_HASH_BUS_MSK + 1U) - rem;

            (void)memset(st->bounce, 0, NOXTLS_NRF54_HASH_BUS_MSK + 1U);
            (void)memcpy(st->bounce, &data[full], rem);
            *bounce_used = NOXTLS_NRF54_HASH_BUS_MSK + 1U;
            noxtls_nrf54_desc_set(&st->fetch[*nf], st->bounce,
                                  (NOXTLS_NRF54_HASH_BUS_MSK + 1U) | NOXTLS_NRF54_DESC_REALIGN,
                                  NOXTLS_NRF54_HASH_TAG_DATA | (pad << NOXTLS_NRF54_TAG_IGN_POS));
            (*nf)++;
        }
    } else {
        uint32_t aligned = (len + NOXTLS_NRF54_HASH_BUS_MSK) & ~NOXTLS_NRF54_HASH_BUS_MSK;

        if (aligned <= (uint32_t)NOXTLS_NRF54_CONFIG_BOUNCE_SIZE) {
            uint32_t pad = aligned - len;

            (void)memset(st->bounce, 0, aligned);
            (void)memcpy(st->bounce, data, len);
            *bounce_used = aligned;
            noxtls_nrf54_desc_set(&st->fetch[*nf], st->bounce, aligned | NOXTLS_NRF54_DESC_REALIGN,
                                  NOXTLS_NRF54_HASH_TAG_DATA | (pad << NOXTLS_NRF54_TAG_IGN_POS));
            (*nf)++;
        } else {
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
        }
    }
    return rc;
}

/**
 * @brief Nrf54 hash digest.
 * @param algo_bits Parameter algo_bits.
 * @param digest_len Parameter digest_len.
 * @param data Parameter data.
 * @param len Parameter len.
 * @param digest Parameter digest.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_nrf54_hash_digest(uint32_t algo_bits, uint32_t digest_len, const uint8_t *data,
                                         uint32_t len, uint8_t *digest)
{
    noxtls_nrf54_hash_t *st = &s_noxtls_nrf54_hash;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if ((digest == NULL) || ((data == NULL) && (len != 0U))) {
        rc = NOXTLS_RETURN_NULL;
    } else if ((digest_len == 0U) || (digest_len > NOXTLS_NRF54_HASH_STATE_512) ||
               ((digest_len & NOXTLS_NRF54_HASH_BUS_MSK) != 0U)) {
        rc = NOXTLS_RETURN_INVALID_PARAM;
    } else {
        rc = noxtls_nrf54_cracen_acquire(NOXTLS_NRF54_MOD_CM);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            const noxtls_nrf54_caps_t *caps = noxtls_nrf54_cracen_caps();
            uint32_t bounce_used = 0U;

            if (((caps->hash_algos & algo_bits) == 0U) ||
                ((caps->hash_caps & NOXTLS_NRF54_BA413_CAP_HWPAD) == 0U)) {
                rc = NOXTLS_RETURN_NOT_SUPPORTED;
            } else {
                uint32_t nf = 1U;

                st->cfg = algo_bits | NOXTLS_NRF54_HASH_CFG_HWPAD | NOXTLS_NRF54_HASH_CFG_FINAL;
                noxtls_nrf54_desc_set(&st->fetch[0], &st->cfg,
                                      NOXTLS_NRF54_HASH_CFG_BYTES | NOXTLS_NRF54_DESC_REALIGN,
                                      NOXTLS_NRF54_HASH_TAG_CFG);
                rc = noxtls_nrf54_hash_append_msg(st, &nf, data, len, &bounce_used);
                if (rc == NOXTLS_RETURN_SUCCESS) {
                    noxtls_nrf54_desc_link(st->fetch, nf, 1U);
                    noxtls_nrf54_desc_set(&st->push[0], st->state, digest_len, 0U);
                    noxtls_nrf54_desc_link(st->push, 1U, 0U);
                    rc = noxtls_nrf54_cracen_cm_run(st->fetch, st->push, len);
                    if (rc == NOXTLS_RETURN_SUCCESS) {
                        (void)memcpy(digest, st->state, digest_len);
                    }
                }
            }
            noxtls_nrf54_wipe(st->state, digest_len);
            if (bounce_used != 0U) {
                noxtls_nrf54_wipe(st->bounce, bounce_used);
            }
            noxtls_nrf54_cracen_release_modules(NOXTLS_NRF54_MOD_CM);
        }
    }
    return rc;
}

/**
 * @brief Nrf54 hmac.
 * @param algo_bits Parameter algo_bits.
 * @param block_len Parameter block_len.
 * @param digest_len Parameter digest_len.
 * @param key Parameter key.
 * @param key_len Parameter key_len.
 * @param data Parameter data.
 * @param data_len Parameter data_len.
 * @param mac Parameter mac.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_nrf54_hmac(uint32_t algo_bits, uint32_t block_len, uint32_t digest_len,
                                  const uint8_t *key, uint32_t key_len, const uint8_t *data,
                                  uint32_t data_len, uint8_t *mac)
{
    noxtls_nrf54_hash_t *st = &s_noxtls_nrf54_hash;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
    uint8_t hashed_key[NOXTLS_NRF54_HASH_STATE_512];
    const uint8_t *use_key = key;
    uint32_t use_klen = key_len;

    if ((mac == NULL) || ((key == NULL) && (key_len != 0U)) || ((data == NULL) && (data_len != 0U))) {
        rc = NOXTLS_RETURN_NULL;
    } else if ((block_len == 0U) || (block_len > (uint32_t)sizeof(st->key_buf)) ||
               (digest_len == 0U) || (digest_len > NOXTLS_NRF54_HASH_STATE_512) ||
               ((digest_len & NOXTLS_NRF54_HASH_BUS_MSK) != 0U)) {
        rc = NOXTLS_RETURN_INVALID_PARAM;
    } else {
        /* RFC 2104: keys longer than one block are hashed first. */
        if (key_len > block_len) {
            rc = noxtls_nrf54_hash_digest(algo_bits, digest_len, key, key_len, hashed_key);
            if (rc == NOXTLS_RETURN_SUCCESS) {
                use_key = hashed_key;
                use_klen = digest_len;
            }
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_nrf54_cracen_acquire(NOXTLS_NRF54_MOD_CM);
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            const noxtls_nrf54_caps_t *caps = noxtls_nrf54_cracen_caps();
            uint32_t bounce_used = 0U;
            uint32_t key_used = 0U;

            if (((caps->hash_algos & algo_bits) == 0U) ||
                ((caps->hash_caps & (NOXTLS_NRF54_BA413_CAP_HMAC | NOXTLS_NRF54_BA413_CAP_HWPAD)) !=
                 (NOXTLS_NRF54_BA413_CAP_HMAC | NOXTLS_NRF54_BA413_CAP_HWPAD))) {
                rc = NOXTLS_RETURN_NOT_SUPPORTED;
            } else {
                uint32_t nf = 2U;

                st->cfg = algo_bits | NOXTLS_NRF54_HASH_CFG_HMAC | NOXTLS_NRF54_HASH_CFG_HWPAD |
                          NOXTLS_NRF54_HASH_CFG_FINAL;
                noxtls_nrf54_desc_set(&st->fetch[0], &st->cfg,
                                      NOXTLS_NRF54_HASH_CFG_BYTES | NOXTLS_NRF54_DESC_REALIGN,
                                      NOXTLS_NRF54_HASH_TAG_CFG);
                if (use_klen == 0U) {
                    (void)memset(st->key_buf, 0, NOXTLS_NRF54_HASH_EMPTY_IGN);
                    key_used = NOXTLS_NRF54_HASH_EMPTY_IGN;
                    noxtls_nrf54_desc_set(&st->fetch[1], st->key_buf,
                                          NOXTLS_NRF54_HASH_EMPTY_IGN | NOXTLS_NRF54_DESC_REALIGN,
                                          NOXTLS_NRF54_HASH_TAG_KEY |
                                          (NOXTLS_NRF54_HASH_EMPTY_IGN << NOXTLS_NRF54_TAG_IGN_POS));
                } else {
                    uint32_t kaligned = (use_klen + NOXTLS_NRF54_HASH_BUS_MSK) & ~NOXTLS_NRF54_HASH_BUS_MSK;

                    (void)memset(st->key_buf, 0, kaligned);
                    (void)memcpy(st->key_buf, use_key, use_klen);
                    key_used = kaligned;
                    noxtls_nrf54_desc_set(&st->fetch[1], st->key_buf, kaligned | NOXTLS_NRF54_DESC_REALIGN,
                                          NOXTLS_NRF54_HASH_TAG_KEY |
                                          ((kaligned - use_klen) << NOXTLS_NRF54_TAG_IGN_POS));
                }
                rc = noxtls_nrf54_hash_append_msg(st, &nf, data, data_len, &bounce_used);
                if (rc == NOXTLS_RETURN_SUCCESS) {
                    noxtls_nrf54_desc_link(st->fetch, nf, 1U);
                    noxtls_nrf54_desc_set(&st->push[0], st->state, digest_len, 0U);
                    noxtls_nrf54_desc_link(st->push, 1U, 0U);
                    rc = noxtls_nrf54_cracen_cm_run(st->fetch, st->push, data_len);
                    if (rc == NOXTLS_RETURN_SUCCESS) {
                        (void)memcpy(mac, st->state, digest_len);
                    }
                }
            }
            noxtls_nrf54_wipe(st->state, digest_len);
            if (key_used != 0U) {
                noxtls_nrf54_wipe(st->key_buf, key_used);
            }
            if (bounce_used != 0U) {
                noxtls_nrf54_wipe(st->bounce, bounce_used);
            }
            noxtls_nrf54_cracen_release_modules(NOXTLS_NRF54_MOD_CM);
        }
    }
    noxtls_nrf54_wipe(hashed_key, (uint32_t)sizeof(hashed_key));
    return rc;
}

/**
 * @brief Nrf54 sha3 blocks.
 * @param mode Parameter mode.
 * @param rate Parameter rate.
 * @param state Parameter state.
 * @param is_initial Parameter is_initial.
 * @param data Parameter data.
 * @param blocks Parameter blocks.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_nrf54_sha3_blocks(uint32_t mode, uint32_t rate, uint8_t *state, uint8_t is_initial,
                                         const uint8_t *data, uint32_t blocks)
{
    noxtls_nrf54_hash_t *st = &s_noxtls_nrf54_hash;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if ((state == NULL) || ((data == NULL) && (blocks != 0U))) {
        rc = NOXTLS_RETURN_NULL;
    } else if ((rate == 0U) || (rate >= NOXTLS_NRF54_SHA3_STATE_BYTES)) {
        rc = NOXTLS_RETURN_INVALID_PARAM;
    } else if (blocks == 0U) {
        /* Nothing to process. */
    } else {
        rc = noxtls_nrf54_cracen_acquire(NOXTLS_NRF54_MOD_CM);
        if ((rc == NOXTLS_RETURN_SUCCESS) &&
            ((noxtls_nrf54_cracen_caps()->inclips & NOXTLS_NRF54_INCLIPS_BA418) == 0U)) {
            noxtls_nrf54_cracen_release_modules(NOXTLS_NRF54_MOD_CM);
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            uint32_t max_blk = (uint32_t)NOXTLS_NRF54_CONFIG_MAX_CHUNK / rate;
            uint32_t bounce_blk = (uint32_t)NOXTLS_NRF54_CONFIG_BOUNCE_SIZE / rate;
            uint32_t rem_blk = blocks;
            const uint8_t *src = data;
            uint8_t first = is_initial;
            uint32_t bounce_used = 0U;
            uint8_t direct_state = (((uintptr_t)state & NOXTLS_NRF54_HASH_BUS_MSK) == 0U) &&
                                   (noxtls_nrf54_dma_in_ok(state, NOXTLS_NRF54_SHA3_STATE_BYTES) != 0U) &&
                                   (noxtls_nrf54_dma_out_ok(state, NOXTLS_NRF54_SHA3_STATE_BYTES) != 0U);
            uint8_t *dma_state = (direct_state != 0U) ? state : st->state;

            st->cfg = mode | NOXTLS_NRF54_SHA3_CFG_SAVE_CTX;
            if ((first == 0U) && (direct_state == 0U)) {
                (void)memcpy(st->state, state, NOXTLS_NRF54_SHA3_STATE_BYTES);
            }
            while ((rem_blk != 0U) && (rc == NOXTLS_RETURN_SUCCESS)) {
                uint32_t take_blk = (rem_blk > max_blk) ? max_blk : rem_blk;
                uint32_t n = take_blk * rate;
                const uint8_t *dma_src = src;
                uint32_t nf = 1U;

                if (noxtls_nrf54_dma_in_ok(src, n) == 0U) {
                    if (bounce_blk == 0U) {
                        rc = NOXTLS_RETURN_NOT_SUPPORTED;
                    } else {
                        if (take_blk > bounce_blk) {
                            take_blk = bounce_blk;
                            n = take_blk * rate;
                        }
                        (void)memcpy(st->bounce, src, n);
                        if (n > bounce_used) {
                            bounce_used = n;
                        }
                        dma_src = st->bounce;
                    }
                }
                if (rc == NOXTLS_RETURN_SUCCESS) {
                    noxtls_nrf54_desc_set(&st->fetch[0], &st->cfg,
                                          NOXTLS_NRF54_HASH_CFG_BYTES | NOXTLS_NRF54_DESC_REALIGN,
                                          NOXTLS_NRF54_SHA3_TAG_CFG);
                    if (first == 0U) {
                        noxtls_nrf54_desc_set(&st->fetch[nf], dma_state,
                                              NOXTLS_NRF54_SHA3_STATE_BYTES | NOXTLS_NRF54_DESC_REALIGN,
                                              NOXTLS_NRF54_SHA3_TAG_STATE);
                        nf++;
                    }
                    noxtls_nrf54_desc_set(&st->fetch[nf], dma_src, n, NOXTLS_NRF54_SHA3_TAG_DATA);
                    nf++;
                    noxtls_nrf54_desc_link(st->fetch, nf, 1U);
                    noxtls_nrf54_desc_set(&st->push[0], dma_state, NOXTLS_NRF54_SHA3_STATE_BYTES, 0U);
                    noxtls_nrf54_desc_link(st->push, 1U, 0U);
                    rc = noxtls_nrf54_cracen_cm_run(st->fetch, st->push, n);
                    first = 0U;
                    src = &src[n];
                    rem_blk -= take_blk;
                }
            }
            if (direct_state == 0U) {
                if (rc == NOXTLS_RETURN_SUCCESS) {
                    (void)memcpy(state, st->state, NOXTLS_NRF54_SHA3_STATE_BYTES);
                }
                noxtls_nrf54_wipe(st->state, NOXTLS_NRF54_SHA3_STATE_BYTES);
            }
            if (bounce_used != 0U) {
                noxtls_nrf54_wipe(st->bounce, bounce_used);
            }
            noxtls_nrf54_cracen_release_modules(NOXTLS_NRF54_MOD_CM);
        }
    }
    return rc;
}

/** Read-only zero block in RAM (BSS) so BA418 DMA reads it directly without bouncing. */
static uint8_t s_noxtls_nrf54_sha3_zero[72];

/**
 * @brief Nrf54 keccak permute.
 * @param state Parameter state.
 * @return Operation result or status value.
 */
noxtls_return_t noxtls_nrf54_keccak_permute(uint8_t *state)
{
    /* Absorbing one all-zero SHA3-512 rate block (72B) into a loaded Keccak state computes
     * Keccak-f[1600](state XOR 0) = Keccak-f[1600](state) in a single BA418 DMA job. */
    return noxtls_nrf54_sha3_blocks(NOXTLS_NRF54_SHA3_MODE_512, (uint32_t)sizeof(s_noxtls_nrf54_sha3_zero), state,
                                    0U, s_noxtls_nrf54_sha3_zero, 1U);
}
