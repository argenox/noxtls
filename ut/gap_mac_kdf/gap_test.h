/* Shared helpers for the hash / MAC / KDF / Ascon / HPKE tests. */
#ifndef NOXTLS_GAP_TEST_H_
#define NOXTLS_GAP_TEST_H_

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int gap_failures = 0;

#define CHECK(cond) \
    do { \
        if(!(cond)) { \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            gap_failures++; \
        } \
    } while(0)

#define CHECK_RC(expr) CHECK((expr) == NOXTLS_RETURN_SUCCESS)

static inline uint32_t unhex(const char *s, uint8_t *out)
{
    uint32_t n = 0;
    while(s[0] != '\0' && s[1] != '\0') {
        unsigned v = 0;
        (void)sscanf(s, "%2x", &v);
        out[n++] = (uint8_t)v;
        s += 2;
    }
    return n;
}

static inline int hex_eq(const uint8_t *data, const char *hex)
{
    uint8_t tmp[512];
    uint32_t n = (uint32_t)(strlen(hex) / 2U);
    if(n > sizeof(tmp)) {
        return 0;
    }
    (void)unhex(hex, tmp);
    return memcmp(data, tmp, n) == 0;
}

static inline int gap_report(const char *name)
{
    if(gap_failures != 0) {
        fprintf(stderr, "%s: %d failure(s)\n", name, gap_failures);
        return 1;
    }
    printf("%s: PASS\n", name);
    return 0;
}

#endif
