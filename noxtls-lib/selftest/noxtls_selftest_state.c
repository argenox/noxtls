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
* File:    noxtls_selftest_state.c
* Summary: Module self-test state (sticky error state)
*
*****************************************************************************/

#include <stddef.h>

#include "noxtls_selftest_state.h"
#include "common/noxtls_threading.h"

static volatile noxtls_selftest_state_t selftest_state = NOXTLS_SELFTEST_STATE_NOT_RUN;
static noxtls_selftest_error_cb_t selftest_error_cb = NULL;
static void *selftest_error_user = NULL;
/* Per thread where available: a self-test in progress must not let another thread generate keys
 * while the module is in the error state. */
static NOXTLS_THREAD_LOCAL volatile int selftest_running = 0;

noxtls_selftest_state_t noxtls_selftest_get_state(void)
{
    return selftest_state;
}

int noxtls_selftest_is_operational(void)
{
    return (selftest_state != NOXTLS_SELFTEST_STATE_FAILED) ? 1 : 0;
}

int noxtls_selftest_keygen_allowed(void)
{
    const int operational = noxtls_selftest_is_operational();

    return ((selftest_running != 0) || (operational != 0)) ? 1 : 0;
}

void noxtls_selftest_set_running(int running)
{
    selftest_running = running;
}

void noxtls_selftest_set_error(void)
{
    if(selftest_state != NOXTLS_SELFTEST_STATE_FAILED) {
        selftest_state = NOXTLS_SELFTEST_STATE_FAILED;
        if(selftest_error_cb != NULL) {
            selftest_error_cb(selftest_error_user);
        }
    }
}

void noxtls_selftest_set_passed(void)
{
    if(selftest_state != NOXTLS_SELFTEST_STATE_FAILED) {
        selftest_state = NOXTLS_SELFTEST_STATE_PASSED;
    }
}

void noxtls_selftest_set_error_callback(noxtls_selftest_error_cb_t cb, void *user)
{
    selftest_error_cb = cb;
    selftest_error_user = user;
}

#if defined(NOXTLS_SELFTEST_FAULT_INJECTION) && (NOXTLS_SELFTEST_FAULT_INJECTION != 0)
void noxtls_selftest_reset(void)
{
    selftest_state = NOXTLS_SELFTEST_STATE_NOT_RUN;
}
#endif
