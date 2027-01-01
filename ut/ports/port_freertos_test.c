/* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial */
/* FreeRTOS threading and time adapters against mock kernel functions. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "noxtls_freertos.h"
#include "common/noxtls_threading.h"
#include "FreeRTOS.h"
#include "semphr.h"
#include "task.h"

#define CHECK(cond) do { if(!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); return 1; } } while(0)

static TickType_t mock_tick;
static int mock_live;

TickType_t xTaskGetTickCount(void) { return mock_tick; }
SemaphoreHandle_t xSemaphoreCreateMutex(void) { mock_live++; return calloc(1, sizeof(int)); }
void vSemaphoreDelete(SemaphoreHandle_t s) { mock_live--; free(s); }
BaseType_t xSemaphoreTake(SemaphoreHandle_t s, TickType_t wait)
{
    (void)wait;
    if(*(int *)s != 0) {
        return pdFALSE;
    }
    *(int *)s = 1;
    return pdTRUE;
}
BaseType_t xSemaphoreGive(SemaphoreHandle_t s)
{
    if(*(int *)s == 0) {
        return pdFALSE;
    }
    *(int *)s = 0;
    return pdTRUE;
}

#if defined(NOXTLS_PORT_TEST_MOCK_CORE)
/* The core threading layer is not in this tree yet: record what the adapter registers. */
static const noxtls_threading_ops_t *mock_ops;
static int64_t (*mock_time_fn)(void);

noxtls_return_t noxtls_threading_set_ops(const noxtls_threading_ops_t *ops)
{
    mock_ops = ops;
    return NOXTLS_RETURN_SUCCESS;
}

void noxtls_platform_set_time(int64_t (*time_fn)(void))
{
    mock_time_fn = time_fn;
}
#endif

int main(void)
{
#if defined(NOXTLS_PORT_TEST_MOCK_CORE) || NOXTLS_FEATURE_THREADING
    CHECK(noxtls_freertos_threading_init() == NOXTLS_RETURN_SUCCESS);
#else
    /* Without the threading layer the core refuses to take mutex operations. */
    CHECK(noxtls_freertos_threading_init() == NOXTLS_RETURN_NOT_SUPPORTED);
#endif
    CHECK(noxtls_freertos_time_set(-1) == NOXTLS_RETURN_INVALID_PARAM);
    mock_tick = 0xFFFFFC00U;
    CHECK(noxtls_freertos_time_set(1700000000) == NOXTLS_RETURN_SUCCESS);

#if defined(NOXTLS_PORT_TEST_MOCK_CORE)
    {
        noxtls_mutex_t m;
        int live = mock_live;

        memset(&m, 0, sizeof(m));
        CHECK(mock_ops != NULL);
        CHECK(mock_ops->mutex_init(&m) == NOXTLS_RETURN_SUCCESS);
        CHECK(mock_ops->mutex_lock(&m) == NOXTLS_RETURN_SUCCESS);
        CHECK(mock_ops->mutex_unlock(&m) == NOXTLS_RETURN_SUCCESS);
        CHECK(mock_ops->mutex_unlock(&m) == NOXTLS_RETURN_FAILED);
        mock_ops->mutex_free(&m);
        mock_ops->mutex_free(&m);
        CHECK(mock_live == live);
        CHECK(mock_ops->mutex_lock(&m) == NOXTLS_RETURN_NULL);

        CHECK(mock_time_fn != NULL);
        CHECK(mock_time_fn() == 1700000000);
        mock_tick += 1500U;          /* wraps the 32 bit tick */
        CHECK(mock_time_fn() == 1700000001);
        mock_tick += 500U;           /* the remainder is kept */
        CHECK(mock_time_fn() == 1700000002);
    }
#endif
    printf("PASS adapters\n");
    return 0;
}
