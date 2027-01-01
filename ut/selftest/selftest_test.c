/*
 * Unified self-test API: a full run passes, the report is consistent, and with
 * NOXTLS_SELFTEST_FAULT_INJECTION (second build of this file) a forced
 * known-answer failure is reported and the error state is sticky.
 */
#include <stdio.h>
#include <string.h>

#include "noxtls_selftest.h"

static int g_failures = 0;

#define CHECK(cond, what) \
    do { \
        if(!(cond)) { \
            (void)printf("FAIL: %s (line %d)\n", (what), __LINE__); \
            g_failures += 1; \
        } \
    } while(0)

static void print_failed(const noxtls_selftest_report_t *report)
{
    uint32_t i;

    for(i = 0U; i < 64U; i += 1U) {
        if((report->failed & NOXTLS_SELFTEST_BIT(i)) != 0U) {
            (void)printf("  self-test failed: %s\n", noxtls_selftest_name(NOXTLS_SELFTEST_BIT(i)));
        }
    }
}

static uint32_t popcount64(uint64_t v)
{
    uint32_t n = 0U;

    while(v != 0U) {
        n += (uint32_t)(v & 1U);
        v >>= 1U;
    }
    return n;
}

static void test_full_run(void)
{
    noxtls_selftest_report_t report;
    const noxtls_selftest_mask_t available = noxtls_selftest_available();
    noxtls_return_t rc;
    uint32_t i;

    CHECK(noxtls_selftest_get_state() == NOXTLS_SELFTEST_STATE_NOT_RUN, "initial state");
    CHECK(noxtls_selftest_is_operational() == 1, "operational before any run");

    rc = noxtls_selftest_run(NOXTLS_SELFTEST_ALL, &report);
    print_failed(&report);
    CHECK(rc == NOXTLS_RETURN_SUCCESS, "full run");
    CHECK(report.failed == 0U, "no failed tests");
    CHECK(report.passed == available, "every available test passed");
    CHECK(report.tests_run == popcount64(available), "test count");
    CHECK(report.unavailable == (noxtls_selftest_mask_t)(NOXTLS_SELFTEST_ALL & ~available), "unavailable mask");
    CHECK(noxtls_selftest_get_state() == NOXTLS_SELFTEST_STATE_PASSED, "state passed");
    CHECK(noxtls_selftest_power_on() == NOXTLS_RETURN_SUCCESS, "power-on after pass");

    for(i = 0U; i < 64U; i += 1U) {
        const noxtls_selftest_mask_t bit = NOXTLS_SELFTEST_BIT(i);
        CHECK((noxtls_selftest_name(bit) != NULL) == ((available & bit) != 0U), "name matches availability");
    }
    (void)printf("%u known-answer tests passed\n", report.tests_run);
}

static void test_selection(void)
{
    noxtls_selftest_report_t report;

    CHECK(noxtls_selftest_run(NOXTLS_SELFTEST_HMAC, &report) == NOXTLS_RETURN_SUCCESS, "single test");
    CHECK((report.tests_run == 1U) && (report.passed == NOXTLS_SELFTEST_HMAC), "single test report");
    CHECK(noxtls_selftest_run(0U, &report) == NOXTLS_RETURN_NOT_SUPPORTED, "empty mask");
    CHECK(noxtls_selftest_run(NOXTLS_SELFTEST_BIT(63U), &report) == NOXTLS_RETURN_NOT_SUPPORTED,
          "reserved bit");
    CHECK(report.unavailable == NOXTLS_SELFTEST_BIT(63U), "reserved bit reported unavailable");
    CHECK(noxtls_selftest_run(NOXTLS_SELFTEST_HMAC, NULL) == NOXTLS_RETURN_SUCCESS, "NULL report");
}

#if defined(NOXTLS_SELFTEST_FAULT_INJECTION) && (NOXTLS_SELFTEST_FAULT_INJECTION != 0)
static int g_callbacks = 0;

static void error_cb(void *user)
{
    *(int *)user += 1;
}

static void test_forced_failure(void)
{
    noxtls_selftest_report_t report;

    noxtls_selftest_set_error_callback(error_cb, &g_callbacks);
    noxtls_selftest_reset();
    noxtls_selftest_inject_fault(NOXTLS_SELFTEST_AES_ECB);

    CHECK(noxtls_selftest_run(NOXTLS_SELFTEST_ALL, &report) == NOXTLS_RETURN_FAILED, "forced failure");
    CHECK(report.failed == NOXTLS_SELFTEST_AES_ECB, "failed test identified");
    CHECK(report.tests_failed == 1U, "one failure counted");
    CHECK((report.passed & NOXTLS_SELFTEST_AES_ECB) == 0U, "failed test not in passed mask");
    CHECK((report.passed & NOXTLS_SELFTEST_HMAC) != 0U, "later tests still run");
    CHECK(noxtls_selftest_get_state() == NOXTLS_SELFTEST_STATE_FAILED, "error state");
    CHECK(noxtls_selftest_is_operational() == 0, "not operational");
    CHECK(g_callbacks == 1, "error callback called once");

    /* The error state is sticky: a later passing run does not clear it. */
    noxtls_selftest_inject_fault(0U);
    CHECK(noxtls_selftest_run(NOXTLS_SELFTEST_ALL, &report) == NOXTLS_RETURN_FAILED, "sticky after pass");
    CHECK(report.failed == 0U, "rerun itself passes");
    CHECK(noxtls_selftest_get_state() == NOXTLS_SELFTEST_STATE_FAILED, "still in error state");
    CHECK(noxtls_selftest_power_on() == NOXTLS_RETURN_FAILED, "power-on refused");
    noxtls_selftest_set_error();
    CHECK(g_callbacks == 1, "no second callback");

    noxtls_selftest_reset();
    noxtls_selftest_set_error_callback(NULL, NULL);
    CHECK(noxtls_selftest_power_on() == NOXTLS_RETURN_SUCCESS, "power-on runs after restart");

    /* Exercise every available self-test bit's fault-injection negative branch. */
    {
        const noxtls_selftest_mask_t avail = noxtls_selftest_available();
        uint32_t bit_idx;
        for(bit_idx = 0U; bit_idx < 64U; bit_idx += 1U) {
            const noxtls_selftest_mask_t bit = NOXTLS_SELFTEST_BIT(bit_idx);
            if((avail & bit) == 0U) {
                continue;
            }
            noxtls_selftest_reset();
            noxtls_selftest_inject_fault(bit);
            CHECK(noxtls_selftest_run(bit, &report) == NOXTLS_RETURN_FAILED, "per-bit forced failure");
            CHECK(report.failed == bit, "per-bit failed mask");
            CHECK(noxtls_selftest_get_state() == NOXTLS_SELFTEST_STATE_FAILED, "per-bit error state");
        }
        noxtls_selftest_inject_fault(0U);
        noxtls_selftest_reset();
        CHECK(noxtls_selftest_power_on() == NOXTLS_RETURN_SUCCESS, "power-on after per-bit sweep");
    }
}
#endif

int main(void)
{
    test_full_run();
    test_selection();
#if defined(NOXTLS_SELFTEST_FAULT_INJECTION) && (NOXTLS_SELFTEST_FAULT_INJECTION != 0)
    test_forced_failure();
#endif
    if(g_failures != 0) {
        (void)printf("%d check(s) failed\n", g_failures);
        return 1;
    }
    (void)printf("self-test API tests passed\n");
    return 0;
}
