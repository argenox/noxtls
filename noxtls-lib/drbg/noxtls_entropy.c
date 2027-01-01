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
* File:    noxtls_entropy.c
* Summary: Entropy sources, conditioning, SP 800-90B health tests and NV seed
*
*****************************************************************************/

#include <stdint.h>
#include "noxtls_config.h"
#include "noxtls_common.h"

#if NOXTLS_FEATURE_ENTROPY_FRAMEWORK

#include "common/noxtls_ct.h"
#include "common/noxtls_threading.h"
#include "mdigest/sha256/noxtls_sha256.h"
#include "noxtls_drbg.h"
#include "noxtls_drbg_internal.h"
#include "noxtls_entropy.h"

#define ENTROPY_POOL_LEN        32U
#define ENTROPY_CHUNK_LEN       32U
/* n + 64 bits of input entropy per n = 256 bit output block (SP 800-90C vetted conditioning). */
#define ENTROPY_BLOCK_BITS      320U
/* Credited source entropy (the NV seed credit not counted) that the first block after reading the
 * NV seed takes before the seed is replaced: the highest DRBG security strength. */
#define ENTROPY_SEED_FRESH_BITS 256U
/* Registered sources plus the automatically included callback source. */
#define ENTROPY_SLOTS           (NOXTLS_ENTROPY_MAX_SOURCES + 1U)

typedef struct
{
    noxtls_entropy_source_cb_t read;
    void *ctx;
    uint32_t rct_cutoff;
    uint32_t apt_cutoff;
    uint32_t rct_count;       /* length of the current run */
    uint32_t apt_count;       /* occurrences of apt_value in the window */
    uint32_t apt_pos;         /* samples seen in the window */
    uint8_t rct_value;
    uint8_t apt_value;
    uint8_t bits;             /* min-entropy estimate per byte */
    uint8_t started;          /* start-up test passed */
    uint8_t is_default;       /* reads noxtls_drbg_internal_source_entropy() */
} entropy_source_t;

/* Slot NOXTLS_ENTROPY_MAX_SOURCES is reserved for the automatically included callback. */
static entropy_source_t s_sources[ENTROPY_SLOTS];
static uint32_t s_source_count = 0U;
static uint8_t s_pool[ENTROPY_POOL_LEN];
static uint64_t s_block_counter = 0U;
static uint8_t s_failed = 0U;

static noxtls_entropy_nv_read_cb_t s_nv_read = NULL;
static noxtls_entropy_nv_write_cb_t s_nv_write = NULL;
static void *s_nv_ctx = NULL;
static uint32_t s_nv_credit = 0U;
static uint8_t s_nv_loaded = 0U;

static noxtls_entropy_lock_cb_t s_lock_cb = NULL;
static noxtls_entropy_lock_cb_t s_unlock_cb = NULL;
static void *s_lock_user = NULL;

/* Adaptive proportion cutoffs for W = 512, alpha = 2^-30 and H = 1..8 bits per sample:
 * 1 + CRITBINOM(512, 2^-H, 1 - alpha) (SP 800-90B 4.4.2). */
static const uint16_t k_apt_cutoff[8] = { 325U, 190U, 114U, 71U, 46U, 31U, 22U, 16U };

static void entropy_lock(void)
{
    if (s_lock_cb != NULL) {
        s_lock_cb(s_lock_user);
    } else {
        NOXTLS_GLOBAL_LOCK(NOXTLS_LOCK_ENTROPY);
    }
}

static void entropy_unlock(void)
{
    if (s_unlock_cb != NULL) {
        s_unlock_cb(s_lock_user);
    } else {
        NOXTLS_GLOBAL_UNLOCK(NOXTLS_LOCK_ENTROPY);
    }
}

static void entropy_source_restart(entropy_source_t *src)
{
    src->rct_count = 0U;
    src->apt_count = 0U;
    src->apt_pos = 0U;
    src->started = 0U;
}

static void entropy_source_fill(entropy_source_t *dst, const noxtls_entropy_source_config_t *config,
                                uint8_t is_default)
{
    const uint32_t h = (config->entropy_bits_per_byte == 0U) ? 1U : (uint32_t)config->entropy_bits_per_byte;

    noxtls_secure_zero(dst, sizeof(*dst));
    dst->read = config->read;
    dst->ctx = config->ctx;
    dst->bits = config->entropy_bits_per_byte;
    dst->is_default = is_default;
    /* SP 800-90B 4.4.1: C = 1 + ceil(alpha_exp / H). */
    dst->rct_cutoff = (config->rct_cutoff != 0U) ? (uint32_t)config->rct_cutoff :
                      (1U + ((NOXTLS_ENTROPY_HEALTH_ALPHA_EXP + h - 1U) / h));
    dst->apt_cutoff = (config->apt_cutoff != 0U) ? (uint32_t)config->apt_cutoff : (uint32_t)k_apt_cutoff[h - 1U];
}

static noxtls_return_t entropy_add(const noxtls_entropy_source_config_t *config, uint8_t is_default)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if (config->entropy_bits_per_byte > 8U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if ((config->rct_cutoff == 1U) || (config->apt_cutoff == 1U) ||
        ((uint32_t)config->apt_cutoff > NOXTLS_ENTROPY_APT_WINDOW)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    entropy_lock();
    if (s_source_count < NOXTLS_ENTROPY_MAX_SOURCES) {
        entropy_source_fill(&s_sources[s_source_count], config, is_default);
        s_source_count += 1U;
        rc = NOXTLS_RETURN_SUCCESS;
    }
    entropy_unlock();
    return rc;
}

noxtls_return_t noxtls_entropy_add_source(const noxtls_entropy_source_config_t *config)
{
    if ((config == NULL) || (config->read == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    return entropy_add(config, 0U);
}

noxtls_return_t noxtls_entropy_add_default_source(uint8_t entropy_bits_per_byte)
{
    noxtls_entropy_source_config_t config = { NULL, NULL, 0U, 0U, 0U };

    config.entropy_bits_per_byte = entropy_bits_per_byte;
    return entropy_add(&config, 1U);
}

/* Continuous health tests on one raw sample; non-zero when a test fails. */
static uint32_t entropy_health_sample(entropy_source_t *src, uint8_t sample)
{
    uint32_t failed = 0U;

    /* Repetition count test. */
    if ((src->rct_count != 0U) && (sample == src->rct_value)) {
        src->rct_count += 1U;
        if (src->rct_count >= src->rct_cutoff) {
            failed = 1U;
        }
    } else {
        src->rct_value = sample;
        src->rct_count = 1U;
    }
    /* Adaptive proportion test. */
    if (src->apt_pos == 0U) {
        src->apt_value = sample;
        src->apt_count = 1U;
    } else if (sample == src->apt_value) {
        src->apt_count += 1U;
        if (src->apt_count >= src->apt_cutoff) {
            failed = 1U;
        }
    } else {
        /* MISRA 15.7: different sample */
    }
    src->apt_pos += 1U;
    if (src->apt_pos >= NOXTLS_ENTROPY_APT_WINDOW) {
        src->apt_pos = 0U;
    }
    return failed;
}

/*
 * Read @p len raw bytes from a source, run the health tests and, when @p hash is not
 * NULL, absorb them. A read error fails the request; a test failure latches.
 */
static noxtls_return_t entropy_read(entropy_source_t *src, uint32_t len, noxtls_sha_ctx_t *hash)
{
    uint8_t chunk[ENTROPY_CHUNK_LEN];
    uint32_t done = 0U;
    uint32_t i;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    while ((rc == NOXTLS_RETURN_SUCCESS) && (done < len)) {
        const uint32_t n = ((len - done) > ENTROPY_CHUNK_LEN) ? ENTROPY_CHUNK_LEN : (len - done);
        uint32_t bad = 0U;

        rc = (src->is_default != 0U) ? noxtls_drbg_internal_source_entropy(chunk, n) : src->read(src->ctx, chunk, n);
        if (rc != NOXTLS_RETURN_SUCCESS) {
            rc = NOXTLS_RETURN_FAILED;
            break;
        }
        for (i = 0U; i < n; i += 1U) {
            bad |= entropy_health_sample(src, chunk[i]);
        }
        if (bad != 0U) {
            s_failed = 1U;
            rc = NOXTLS_RETURN_FAILED;
        } else if (hash != NULL) {
            rc = noxtls_sha256_update(hash, chunk, n);
        } else {
            /* MISRA 15.7: start-up samples are discarded */
        }
        done += n;
    }
    noxtls_secure_zero(chunk, sizeof(chunk));
    return rc;
}

/* Callback source included automatically unless it was registered explicitly. */
static entropy_source_t *entropy_auto_source(void)
{
    entropy_source_t *src = &s_sources[NOXTLS_ENTROPY_MAX_SOURCES];
    uint32_t i;

    if (noxtls_drbg_get_entropy_callback() == NULL) {
        return NULL;
    }
    for (i = 0U; i < s_source_count; i += 1U) {
        if (s_sources[i].is_default != 0U) {
            return NULL;
        }
    }
    if (src->is_default == 0U) {
        noxtls_entropy_source_config_t config = { NULL, NULL, 8U, 0U, 0U };
        entropy_source_fill(src, &config, 1U);
    }
    return src;
}

/* Collect the slots in use; returns their number. */
static uint32_t entropy_active_sources(entropy_source_t *list[ENTROPY_SLOTS])
{
    entropy_source_t *extra = entropy_auto_source();
    uint32_t n = 0U;
    uint32_t i;

    for (i = 0U; i < s_source_count; i += 1U) {
        list[n] = &s_sources[i];
        n += 1U;
    }
    if (extra != NULL) {
        list[n] = extra;
        n += 1U;
    }
    return n;
}

static noxtls_return_t entropy_startup_locked(entropy_source_t *const *list, uint32_t count)
{
    uint32_t i;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    for (i = 0U; (i < count) && (rc == NOXTLS_RETURN_SUCCESS); i += 1U) {
        if (list[i]->started == 0U) {
            rc = entropy_read(list[i], NOXTLS_ENTROPY_STARTUP_SAMPLES, NULL);
            if (rc == NOXTLS_RETURN_SUCCESS) {
                list[i]->started = 1U;
            }
        }
    }
    return rc;
}

/* digest = SHA-256(label || a || b) */
static noxtls_return_t entropy_derive(uint8_t label, const uint8_t *a, const uint8_t *b, uint8_t *digest)
{
    noxtls_sha_ctx_t hash;
    noxtls_return_t rc = noxtls_sha256_init(&hash, NOXTLS_HASH_SHA_256);

    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha256_update(&hash, &label, 1U);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha256_update(&hash, a, ENTROPY_POOL_LEN);
    }
    if ((rc == NOXTLS_RETURN_SUCCESS) && (b != NULL)) {
        rc = noxtls_sha256_update(&hash, b, ENTROPY_POOL_LEN);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha256_finish(&hash, digest);
    }
    noxtls_secure_zero(&hash, sizeof(hash));
    return rc;
}

/* Replace the stored seed with one derived from the pool; the pool moves on too. */
static noxtls_return_t entropy_store_seed_locked(void)
{
    uint8_t seed[NOXTLS_ENTROPY_NV_SEED_LEN];
    uint8_t next[ENTROPY_POOL_LEN];
    noxtls_return_t rc;

    rc = entropy_derive(0x53U, s_pool, NULL, seed);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = entropy_derive(0x50U, s_pool, NULL, next);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_copy_u8(s_pool, sizeof(s_pool), next, sizeof(next));
        if (s_nv_write(s_nv_ctx, seed, NOXTLS_ENTROPY_NV_SEED_LEN) != NOXTLS_RETURN_SUCCESS) {
            rc = NOXTLS_RETURN_FAILED;
        }
    }
    noxtls_secure_zero(seed, sizeof(seed));
    noxtls_secure_zero(next, sizeof(next));
    return rc;
}

/* One conditioned block of 32 bytes from the pool and all sources. */
static noxtls_return_t entropy_block_locked(entropy_source_t *const *list, uint32_t count,
                                            uint32_t need_bits, uint8_t *out)
{
    noxtls_sha_ctx_t hash;
    uint8_t digest[ENTROPY_POOL_LEN];
    uint8_t next[ENTROPY_POOL_LEN];
    uint8_t header[9];
    uint32_t credited = 0U;
    uint32_t share;
    uint32_t i;
    noxtls_return_t rc;

    for (i = 0U; i < count; i += 1U) {
        credited += (list[i]->bits != 0U) ? 1U : 0U;
    }
    if ((need_bits != 0U) && (credited == 0U)) {
        return NOXTLS_RETURN_FAILED;
    }
    share = (credited != 0U) ? ((need_bits + credited - 1U) / credited) : 0U;

    header[0] = 0x4FU;
    s_block_counter += 1U;
    for (i = 0U; i < 8U; i += 1U) {
        header[1U + i] = (uint8_t)(s_block_counter >> (56U - (8U * i)));
    }
    rc = noxtls_sha256_init(&hash, NOXTLS_HASH_SHA_256);
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha256_update(&hash, header, (uint32_t)sizeof(header));
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha256_update(&hash, s_pool, ENTROPY_POOL_LEN);
    }
    for (i = 0U; (i < count) && (rc == NOXTLS_RETURN_SUCCESS); i += 1U) {
        /* A source without credit, or with nothing required of it (NV seed credit), still contributes. */
        uint32_t len = ENTROPY_CHUNK_LEN;

        if ((list[i]->bits != 0U) && (share != 0U)) {
            len = (share + (uint32_t)list[i]->bits - 1U) / (uint32_t)list[i]->bits;
        }
        rc = entropy_read(list[i], len, &hash);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha256_finish(&hash, digest);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        /* The pool never equals released output: it is updated through a second hash. */
        rc = entropy_derive(0x4EU, s_pool, digest, next);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_copy_u8(s_pool, sizeof(s_pool), next, sizeof(next));
        noxtls_copy_u8(out, sizeof(digest), digest, sizeof(digest));
    }
    noxtls_secure_zero(&hash, sizeof(hash));
    noxtls_secure_zero(digest, sizeof(digest));
    noxtls_secure_zero(next, sizeof(next));
    return rc;
}

/*
 * Mix the stored seed into the pool. The caller writes its replacement after the first block,
 * which has taken at least ENTROPY_SEED_FRESH_BITS from the sources, and releases nothing
 * before that.
 */
static noxtls_return_t entropy_load_seed_locked(void)
{
    uint8_t seed[NOXTLS_ENTROPY_NV_SEED_LEN];
    uint8_t next[ENTROPY_POOL_LEN];
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if (s_nv_read(s_nv_ctx, seed, NOXTLS_ENTROPY_NV_SEED_LEN) == NOXTLS_RETURN_SUCCESS) {
        rc = entropy_derive(0x52U, s_pool, seed, next);
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_copy_u8(s_pool, sizeof(s_pool), next, sizeof(next));
    }
    noxtls_secure_zero(seed, sizeof(seed));
    noxtls_secure_zero(next, sizeof(next));
    return rc;
}

noxtls_return_t noxtls_entropy_gather(uint8_t *out, uint32_t len)
{
    entropy_source_t *list[ENTROPY_SLOTS];
    uint8_t block[ENTROPY_POOL_LEN];
    uint32_t count;
    uint32_t done = 0U;
    uint8_t seeding = 0U; /* the NV seed is mixed in and not yet replaced */
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if (out == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    entropy_lock();
    if (s_failed != 0U) {
        rc = NOXTLS_RETURN_FAILED;
    }
    count = entropy_active_sources(list);
    if ((count == 0U) && (s_nv_read == NULL)) {
        rc = NOXTLS_RETURN_FAILED;
    }
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = entropy_startup_locked(list, count);
    }
    if ((rc == NOXTLS_RETURN_SUCCESS) && (s_nv_read != NULL) && (s_nv_loaded == 0U)) {
        rc = entropy_load_seed_locked();
        if (rc == NOXTLS_RETURN_SUCCESS) {
            seeding = 1U;
        }
    }
    while ((rc == NOXTLS_RETURN_SUCCESS) && (done < len)) {
        uint32_t need_bits = ENTROPY_BLOCK_BITS;

        if (seeding != 0U) {
            /* The NV seed credit (at most 256) counts towards this block only, and never
             * below what the replacement seed needs from the sources. */
            need_bits -= s_nv_credit;
            if (need_bits < ENTROPY_SEED_FRESH_BITS) {
                need_bits = ENTROPY_SEED_FRESH_BITS;
            }
        }
        rc = entropy_block_locked(list, count, need_bits, block);
        /* Replace the seed before any of this output reaches the caller. */
        if ((rc == NOXTLS_RETURN_SUCCESS) && (seeding != 0U)) {
            rc = entropy_store_seed_locked();
            if (rc == NOXTLS_RETURN_SUCCESS) {
                s_nv_loaded = 1U;
                seeding = 0U;
            }
        }
        if (rc == NOXTLS_RETURN_SUCCESS) {
            const uint32_t n = ((len - done) > ENTROPY_POOL_LEN) ? ENTROPY_POOL_LEN : (len - done);
            noxtls_copy_u8(&out[done], (size_t)n, block, (size_t)n);
            done += n;
        }
    }
    entropy_unlock();
    noxtls_secure_zero(block, sizeof(block));
    if (rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(out, (size_t)len);
    }
    return rc;
}

noxtls_return_t noxtls_entropy_startup_test(void)
{
    entropy_source_t *list[ENTROPY_SLOTS];
    uint32_t count;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    entropy_lock();
    count = entropy_active_sources(list);
    if (s_failed == 0U) {
        rc = entropy_startup_locked(list, count);
    }
    entropy_unlock();
    return rc;
}

noxtls_return_t noxtls_entropy_set_nv_seed(noxtls_entropy_nv_read_cb_t read_cb,
                                           noxtls_entropy_nv_write_cb_t write_cb,
                                           void *ctx, uint32_t credit_bits)
{
    if ((read_cb == NULL) || (write_cb == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if (credit_bits > (NOXTLS_ENTROPY_NV_SEED_LEN * 8U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    entropy_lock();
    s_nv_read = read_cb;
    s_nv_write = write_cb;
    s_nv_ctx = ctx;
    s_nv_credit = credit_bits;
    s_nv_loaded = 0U;
    entropy_unlock();
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_entropy_update_nv_seed(void)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    entropy_lock();
    if ((s_nv_write != NULL) && (s_nv_loaded != 0U) && (s_failed == 0U)) {
        rc = entropy_store_seed_locked();
    }
    entropy_unlock();
    return rc;
}

int noxtls_entropy_is_active(void)
{
    return ((s_source_count != 0U) || (s_nv_read != NULL)) ? 1 : 0;
}

int noxtls_entropy_has_failed(void)
{
    return (int)s_failed;
}

void noxtls_entropy_reset(void)
{
    uint32_t i;

    entropy_lock();
    s_failed = 0U;
    for (i = 0U; i < ENTROPY_SLOTS; i += 1U) {
        entropy_source_restart(&s_sources[i]);
    }
    entropy_unlock();
}

void noxtls_entropy_free(void)
{
    entropy_lock();
    noxtls_secure_zero(s_sources, sizeof(s_sources));
    noxtls_secure_zero(s_pool, sizeof(s_pool));
    s_source_count = 0U;
    s_block_counter = 0U;
    s_failed = 0U;
    s_nv_read = NULL;
    s_nv_write = NULL;
    s_nv_ctx = NULL;
    s_nv_credit = 0U;
    s_nv_loaded = 0U;
    entropy_unlock();
}

noxtls_return_t noxtls_entropy_set_lock_callbacks(noxtls_entropy_lock_cb_t lock_cb,
                                                  noxtls_entropy_lock_cb_t unlock_cb,
                                                  void *lock_user)
{
    if ((lock_cb == NULL) != (unlock_cb == NULL)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    s_lock_cb = lock_cb;
    s_unlock_cb = unlock_cb;
    s_lock_user = (lock_cb != NULL) ? lock_user : NULL;
    return NOXTLS_RETURN_SUCCESS;
}

#endif /* NOXTLS_FEATURE_ENTROPY_FRAMEWORK */
