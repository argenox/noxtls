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
* File:    noxtls_entropy.h
* Summary: Entropy sources, conditioning, SP 800-90B health tests and NV seed
*
*****************************************************************************/

/** @addtogroup noxtls_drbg */
/** @{ */

#ifndef NOXTLS_ENTROPY_H_
#define NOXTLS_ENTROPY_H_

#include <stdint.h>
#include "noxtls_config.h"
#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Framework behind noxtls_drbg_get_entropy() (NOXTLS_FEATURE_ENTROPY_FRAMEWORK).
 *
 * It is inactive until a source or an NV seed is registered; until then the
 * single callback / platform source behaves as in earlier releases. Once active:
 *  - every registered source, plus the callback installed with
 *    noxtls_drbg_set_entropy_callback() (assumed full entropy), contributes to
 *    every request;
 *  - each source passes a start-up test and then continuous SP 800-90B 4.4
 *    repetition count and adaptive proportion tests on its raw samples (bytes);
 *  - output is conditioned with SHA-256: each 32-byte output block needs
 *    320 bits of estimated input entropy (SP 800-90C, n + 64); the NV seed
 *    credit is subtracted once, from the first block after the seed is read,
 *    which still takes at least 256 bits from the sources;
 *  - a health test failure is latched: every request and every DRBG generate
 *    fails until noxtls_entropy_reset().
 */

/** Maximum number of sources registered with noxtls_entropy_add_source(). */
#ifndef NOXTLS_ENTROPY_MAX_SOURCES
#define NOXTLS_ENTROPY_MAX_SOURCES        4U
#endif
/** Raw samples (bytes) tested and discarded before a source is first used (SP 800-90B 4.3: at least 1024). */
#ifndef NOXTLS_ENTROPY_STARTUP_SAMPLES
#define NOXTLS_ENTROPY_STARTUP_SAMPLES    1024U
#endif
/** False-positive probability 2^-ALPHA used for the default repetition count cutoff. */
#ifndef NOXTLS_ENTROPY_HEALTH_ALPHA_EXP
#define NOXTLS_ENTROPY_HEALTH_ALPHA_EXP   30U
#endif
/** Adaptive proportion test window (SP 800-90B 4.4.2, non-binary data). */
#define NOXTLS_ENTROPY_APT_WINDOW         512U
/** Size of the NV seed in bytes. */
#define NOXTLS_ENTROPY_NV_SEED_LEN        32U

/**
 * @brief Raw noise source: fill exactly @p len bytes or return an error.
 */
typedef noxtls_return_t (*noxtls_entropy_source_cb_t)(void *ctx, uint8_t *out, uint32_t len);

/** Description of one source. */
typedef struct
{
    noxtls_entropy_source_cb_t read;  /**< Required. */
    void *ctx;                        /**< Passed to @c read. */
    /** Conservative min-entropy estimate per byte of raw output, 0..8. 0 = mixed in but not
     *  credited (health tests then use the cutoffs of 1 bit per byte unless set below). */
    uint8_t entropy_bits_per_byte;
    uint16_t rct_cutoff;              /**< Repetition count cutoff, 0 = derived from the estimate. */
    uint16_t apt_cutoff;              /**< Adaptive proportion cutoff (window 512), 0 = derived. */
} noxtls_entropy_source_config_t;

/** Persistent seed storage. @c read and @c write move exactly @p len bytes. */
typedef noxtls_return_t (*noxtls_entropy_nv_read_cb_t)(void *ctx, uint8_t *seed, uint32_t len);
typedef noxtls_return_t (*noxtls_entropy_nv_write_cb_t)(void *ctx, const uint8_t *seed, uint32_t len);

/** Lock serializing the framework state (the DRBG lock is not used: it is already held by some callers). */
typedef void (*noxtls_entropy_lock_cb_t)(void *lock_user);

/**
 * @brief Register a source. Its start-up test runs on the next request.
 *
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_NULL; NOXTLS_RETURN_INVALID_PARAM (estimate above 8,
 *         a cutoff below 2 or an APT cutoff above the window); NOXTLS_RETURN_FAILED (table full)
 */
noxtls_return_t noxtls_entropy_add_source(const noxtls_entropy_source_config_t *config);

/**
 * @brief Register the source selected by noxtls_drbg_set_entropy_source() / _callback()
 *        (platform RNG, hardware port or callback) so that it is health tested and conditioned.
 *
 * @param entropy_bits_per_byte Its estimate, 0..8
 */
noxtls_return_t noxtls_entropy_add_default_source(uint8_t entropy_bits_per_byte);

/**
 * @brief Install an NV seed for devices with a weak noise source.
 *
 * The seed is read once, before the first output, and mixed into the internal pool.
 * The first block after that takes at least 256 bits of credited entropy from the
 * sources, then the replacement seed is written, and only then is output released.
 * So a stored seed is never behind two released outputs, also across resets. If the
 * sources cannot deliver, or a read or write fails, there is no output and the stored
 * seed stays. Since the sources always supply 256 of the 320 bits, a credit above 64
 * has no further effect.
 *
 * @param credit_bits Entropy credited to the seed, 0..256. Credit only a seed that
 *        was provisioned with secret full-entropy data and that an attacker cannot
 *        read or roll back.
 */
noxtls_return_t noxtls_entropy_set_nv_seed(noxtls_entropy_nv_read_cb_t read_cb,
                                           noxtls_entropy_nv_write_cb_t write_cb,
                                           void *ctx, uint32_t credit_bits);

/** @brief Write a fresh seed now (for example before power down). Fails until a request has read
 *  and replaced the installed NV seed. */
noxtls_return_t noxtls_entropy_update_nv_seed(void);

/** @brief Run the start-up tests of all sources now instead of on the first request. */
noxtls_return_t noxtls_entropy_startup_test(void);

/** @brief Conditioned entropy output; what noxtls_drbg_get_entropy() returns while active. */
noxtls_return_t noxtls_entropy_gather(uint8_t *out, uint32_t len);

/** @brief Non-zero once a source or an NV seed is registered. */
int noxtls_entropy_is_active(void);

/** @brief Non-zero while a health test failure is latched. */
int noxtls_entropy_has_failed(void);

/** @brief Clear a latched failure; all sources must pass the start-up test again. */
void noxtls_entropy_reset(void);

/** @brief Remove all sources, the NV seed, the latched failure and the pool. */
void noxtls_entropy_free(void);

/** @brief Install the lock (both callbacks or neither), before other threads use the library.
 *  Without callbacks the threading layer's entropy mutex is used (NOXTLS_FEATURE_THREADING). */
noxtls_return_t noxtls_entropy_set_lock_callbacks(noxtls_entropy_lock_cb_t lock_cb,
                                                  noxtls_entropy_lock_cb_t unlock_cb,
                                                  void *lock_user);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_ENTROPY_H_ */

/** @} */
