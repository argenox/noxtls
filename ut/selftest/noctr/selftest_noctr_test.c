/*
 * SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
 *
 * With CTR_DRBG compiled out, the self-test, the power-on self-test and
 * psa_crypto_init() must pass and must not enter the error state (issue 228).
 */
#include <stdio.h>

#include "noxtls_common.h"
#include "noxtls_selftest.h"
#include "psa/crypto.h"

#if NOXTLS_FEATURE_CTR_DRBG || !NOXTLS_SELFTEST_POWER_ON
#error "Build with NOXTLS_FEATURE_CTR_DRBG=0 and NOXTLS_SELFTEST_POWER_ON=1."
#endif

static int s_failures;

#define CHECK(cond) do { if(!(cond)) { \
    fprintf(stderr, "%s:%d: FAIL: %s\n", __FILE__, __LINE__, #cond); s_failures += 1; } } while(0)

int main(void)
{
    noxtls_selftest_report_t report;

    CHECK(noxtls_selftest_run(NOXTLS_SELFTEST_ALL, &report) == NOXTLS_RETURN_SUCCESS);
    CHECK(report.failed == 0U);
    CHECK(((report.passed | report.failed) & NOXTLS_SELFTEST_CTR_DRBG) == 0U);
    CHECK(noxtls_selftest_is_operational() == 1);
    CHECK(noxtls_selftest_power_on() == NOXTLS_RETURN_SUCCESS);
    CHECK(psa_crypto_init() == PSA_SUCCESS);
    printf("selftest_noctr_test: %d failure(s)\n", s_failures);
    return (s_failures == 0) ? 0 : 1;
}
