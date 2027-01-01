/* Shared helpers of the PSA frontend tests. */
#ifndef PSA_TEST_COMMON_H_
#define PSA_TEST_COMMON_H_

#include <stdio.h>
#include <string.h>

#include "psa/crypto.h"
#include "noxtls_psa.h"

static int g_failures = 0;

#define CHECK(cond) \
    do { \
        if(!(cond)) { \
            (void)printf("FAIL line %d: %s\n", __LINE__, #cond); \
            g_failures += 1; \
        } \
    } while(0)

#define CHECK_STATUS(call, want) \
    do { \
        const psa_status_t got_ = (call); \
        if(got_ != (want)) { \
            (void)printf("FAIL line %d: status %d, want %d: %s\n", __LINE__, (int)got_, (int)(want), #call); \
            g_failures += 1; \
        } \
    } while(0)

#define CHECK_OK(call) CHECK_STATUS(call, PSA_SUCCESS)

static psa_key_attributes_t make_attr(psa_key_type_t type, psa_key_usage_t usage, psa_algorithm_t alg)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;

    psa_set_key_type(&attr, type);
    psa_set_key_usage_flags(&attr, usage);
    psa_set_key_algorithm(&attr, alg);
    return attr;
}

static psa_key_id_t import_key(psa_key_type_t type, psa_key_usage_t usage, psa_algorithm_t alg,
                               const uint8_t *data, size_t length)
{
    const psa_key_attributes_t attr = make_attr(type, usage, alg);
    psa_key_id_t key = PSA_KEY_ID_NULL;
    const psa_status_t status = psa_import_key(&attr, data, length, &key);

    if(status != PSA_SUCCESS) {
        (void)printf("FAIL: import of type 0x%04x: %d\n", (unsigned)type, (int)status);
        g_failures += 1;
    }
    return key;
}

static void fill(uint8_t *out, size_t length, uint8_t seed)
{
    size_t i;

    for(i = 0U; i < length; i += 1U) {
        out[i] = (uint8_t)((i * 7U) + seed);
    }
}

static int test_result(const char *name)
{
    noxtls_psa_crypto_deinit();
    if(g_failures != 0) {
        (void)printf("%s: %d check(s) failed\n", name, g_failures);
        return 1;
    }
    (void)printf("%s: passed\n", name);
    return 0;
}

#endif
