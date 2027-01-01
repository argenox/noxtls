/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
*
* This file is part of the NoxTLS Library.
*
* File:    noxtls_freertos.h
* Summary: FreeRTOS adapters for NoxTLS threading and time.
*
*****************************************************************************/

/**
 * @file noxtls_freertos.h
 * @brief FreeRTOS adapters for the NoxTLS threading layer and time source.
 */

#ifndef NOXTLS_FREERTOS_H_
#define NOXTLS_FREERTOS_H_

#include <stdint.h>

#include "noxtls_common.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Register FreeRTOS mutexes with the NoxTLS threading layer and the port TLS layer.
 *
 * Call once, before the first NoxTLS use, from a single task.
 *
 * @return NOXTLS_RETURN_SUCCESS or an error.
 */
noxtls_return_t noxtls_freertos_threading_init(void);

/**
 * @brief Set the calendar time (for example from SNTP) and register the time source.
 *
 * Until this is called NoxTLS has no time. Elapsed time is taken from the tick count,
 * so the time must be read at least once per tick counter wrap (49 days at 1 kHz
 * with a 32 bit TickType_t) or be set again.
 *
 * @param[in] unix_seconds Current time in seconds since 1970-01-01 UTC, not negative.
 * @return NOXTLS_RETURN_SUCCESS or an error.
 */
noxtls_return_t noxtls_freertos_time_set(int64_t unix_seconds);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_FREERTOS_H_ */
