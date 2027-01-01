/* Minimal FreeRTOS declarations for the adapter host test. */
#ifndef MOCK_FREERTOS_H_
#define MOCK_FREERTOS_H_

#include <stddef.h>
#include <stdint.h>

typedef uint32_t TickType_t;
typedef long BaseType_t;
#define pdTRUE ((BaseType_t)1)
#define pdFALSE ((BaseType_t)0)
#define portMAX_DELAY ((TickType_t)0xFFFFFFFFU)
#define configTICK_RATE_HZ 1000U

#endif
