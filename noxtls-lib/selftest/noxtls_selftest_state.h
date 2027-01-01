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
* File:    noxtls_selftest_state.h
* Summary: Module self-test state (sticky error state)
*
*****************************************************************************/

/** @addtogroup noxtls_selftest */
/** @{ */

#ifndef NOXTLS_SELFTEST_STATE_H_
#define NOXTLS_SELFTEST_STATE_H_

#include <stdint.h>
#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef uint32_t noxtls_selftest_state_t;
#define NOXTLS_SELFTEST_STATE_NOT_RUN ((noxtls_selftest_state_t)0U) /**< No self-test has completed. */
#define NOXTLS_SELFTEST_STATE_PASSED  ((noxtls_selftest_state_t)1U) /**< The last self-test run passed. */
#define NOXTLS_SELFTEST_STATE_FAILED  ((noxtls_selftest_state_t)2U) /**< Error state; sticky until restart. */

/** Called once when the module enters the error state. */
typedef void (*noxtls_selftest_error_cb_t)(void *user);

/** @return the current module self-test state. */
noxtls_selftest_state_t noxtls_selftest_get_state(void);

/** @return 1 unless the module is in the error state. */
int noxtls_selftest_is_operational(void);

/**
 * @brief Enter the sticky error state.
 *
 * Used by the self-test runner and the pairwise consistency tests. An
 * integrator may also call it (for example from a firmware integrity check).
 */
void noxtls_selftest_set_error(void);

/** @return 1 when key generation may proceed: operational, or a self-test run is in progress. */
int noxtls_selftest_keygen_allowed(void);

/** @brief Used by the self-test runner to mark a run in progress. */
void noxtls_selftest_set_running(int running);

/** @brief Record a passing self-test run. No effect in the error state. */
void noxtls_selftest_set_passed(void);

/** @brief Install a callback that runs when the module enters the error state (NULL removes it). */
void noxtls_selftest_set_error_callback(noxtls_selftest_error_cb_t cb, void *user);

#if defined(NOXTLS_SELFTEST_FAULT_INJECTION) && (NOXTLS_SELFTEST_FAULT_INJECTION != 0)
/** @brief Test builds only: leave the error state, as a restart would. */
void noxtls_selftest_reset(void);
#endif

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_SELFTEST_STATE_H_ */

/** @} */
