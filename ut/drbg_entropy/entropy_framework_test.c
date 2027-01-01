/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    entropy_framework_test.c
* Summary: Entropy framework: conditioning, SP 800-90B health tests, latched failure, NV seed
*****************************************************************************/
#include <stdint.h>
#include <string.h>

#include "crypto_sym_test_util.h"
#include "noxtls_config.h"
#include "drbg/noxtls_drbg.h"
#include "drbg/noxtls_entropy.h"

/* Test sources: a counter-based "noise" generator with injectable faults. */
#define FAULT_NONE     0
#define FAULT_STUCK    1  /* one repeated value: repetition count test */
#define FAULT_BIASED   2  /* every other byte equal: adaptive proportion test */
#define FAULT_ERROR    3  /* read error */

typedef struct
{
    uint32_t state;
    uint32_t bytes;
    int fault;
} source_t;

static noxtls_return_t read_source(void *ctx, uint8_t *out, uint32_t len)
{
    source_t *s = (source_t *)ctx;
    uint32_t i;

    if (s->fault == FAULT_ERROR) {
        return NOXTLS_RETURN_FAILED;
    }
    for (i = 0U; i < len; i += 1U) {
        s->state = (s->state * 1103515245U) + 12345U;
        out[i] = (uint8_t)(s->state >> 23U);
        if (s->fault == FAULT_STUCK) {
            out[i] = 0x5AU;
        } else if ((s->fault == FAULT_BIASED) && ((s->bytes & 1U) == 0U)) {
            out[i] = 0x33U;
        }
        s->bytes += 1U;
    }
    return NOXTLS_RETURN_SUCCESS;
}

static uint8_t g_nv[NOXTLS_ENTROPY_NV_SEED_LEN];
static uint32_t g_nv_reads;
static uint32_t g_nv_writes;
static int g_nv_read_fail;
static int g_nv_write_fail;

static noxtls_return_t nv_read(void *ctx, uint8_t *seed, uint32_t len)
{
    (void)ctx;
    g_nv_reads += 1U;
    if (g_nv_read_fail != 0) {
        return NOXTLS_RETURN_FAILED;
    }
    (void)memcpy(seed, g_nv, len);
    return NOXTLS_RETURN_SUCCESS;
}

static noxtls_return_t nv_write(void *ctx, const uint8_t *seed, uint32_t len)
{
    (void)ctx;
    g_nv_writes += 1U;
    if (g_nv_write_fail != 0) {
        return NOXTLS_RETURN_FAILED;
    }
    (void)memcpy(g_nv, seed, len);
    return NOXTLS_RETURN_SUCCESS;
}

static uint32_t g_cb_calls;

static noxtls_return_t legacy_cb(uint8_t *out, uint32_t len)
{
    static uint32_t x = 7U;
    uint32_t i;

    g_cb_calls += 1U;
    for (i = 0U; i < len; i += 1U) {
        x = (x * 1664525U) + 1013904223U;
        out[i] = (uint8_t)(x >> 24U);
    }
    return NOXTLS_RETURN_SUCCESS;
}

static noxtls_return_t add(source_t *s, uint8_t bits)
{
    noxtls_entropy_source_config_t c = { read_source, NULL, 0U, 0U, 0U };

    c.ctx = s;
    c.entropy_bits_per_byte = bits;
    return noxtls_entropy_add_source(&c);
}

static void sources(void)
{
    source_t a = { 1U, 0U, FAULT_NONE };
    source_t b = { 99U, 0U, FAULT_NONE };
    noxtls_entropy_source_config_t bad = { read_source, NULL, 9U, 0U, 0U };
    uint8_t x[80];
    uint8_t y[80];
    uint32_t before;
    uint32_t i;

    cs_section("sources");
    noxtls_entropy_free();
    CHECK(noxtls_entropy_is_active() == 0);
    CHECK_RC(noxtls_entropy_gather(x, sizeof(x)), NOXTLS_RETURN_FAILED);
    CHECK_RC(noxtls_entropy_add_source(NULL), NOXTLS_RETURN_NULL);
    CHECK_RC(noxtls_entropy_add_source(&bad), NOXTLS_RETURN_INVALID_PARAM);
    bad.entropy_bits_per_byte = 8U;
    bad.apt_cutoff = NOXTLS_ENTROPY_APT_WINDOW + 1U;
    CHECK_RC(noxtls_entropy_add_source(&bad), NOXTLS_RETURN_INVALID_PARAM);
    CHECK_RC(add(&a, 4U), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(add(&b, 1U), NOXTLS_RETURN_SUCCESS);
    CHECK(noxtls_entropy_is_active() != 0);
    CHECK_RC(noxtls_drbg_get_entropy(x, sizeof(x)), NOXTLS_RETURN_SUCCESS);
    CHECK(a.bytes >= NOXTLS_ENTROPY_STARTUP_SAMPLES);
    CHECK(b.bytes >= NOXTLS_ENTROPY_STARTUP_SAMPLES);
    before = a.bytes;
    CHECK_RC(noxtls_drbg_get_entropy(y, sizeof(y)), NOXTLS_RETURN_SUCCESS);
    CHECK(memcmp(x, y, sizeof(x)) != 0);
    /* 3 blocks of 320 bits split over two sources: 160 bits each, 40 bytes at 4 bits per byte. */
    CHECK((a.bytes - before) == (3U * 40U));
    for (i = 0U; i < 2U; i += 1U) {
        CHECK_RC(add(&a, 4U), NOXTLS_RETURN_SUCCESS);
    }
    CHECK_RC(add(&a, 4U), NOXTLS_RETURN_FAILED);

    cs_section("uncredited source only");
    noxtls_entropy_free();
    CHECK_RC(add(&a, 0U), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_entropy_gather(x, 32U), NOXTLS_RETURN_FAILED);
    CHECK(noxtls_entropy_has_failed() == 0);
}

static void health(int fault, int at_startup)
{
    source_t s = { 5U, 0U, FAULT_NONE };
    source_t good = { 11U, 0U, FAULT_NONE };
    drbg_state_t st;
    uint8_t x[64];

    cs_section("health tests");
    noxtls_entropy_free();
    CHECK_RC(add(&good, 8U), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(add(&s, 8U), NOXTLS_RETURN_SUCCESS);
    if (at_startup != 0) {
        s.fault = fault;
        CHECK_RC(noxtls_entropy_startup_test(), NOXTLS_RETURN_FAILED);
    } else {
        uint32_t i;

        CHECK_RC(noxtls_entropy_startup_test(), NOXTLS_RETURN_SUCCESS);
        CHECK_RC(drbg_instantiate(&st, DRBG_AES256, NULL, 0U, NULL, 0U, NULL, 0U), NOXTLS_RETURN_SUCCESS);
        CHECK_RC(drbg_generate(&st, x, 256U, NULL, 0U), NOXTLS_RETURN_SUCCESS);
        s.fault = fault;
        for (i = 0U; (i < 64U) && (noxtls_entropy_has_failed() == 0); i += 1U) {
            (void)noxtls_entropy_gather(x, 32U);
        }
    }
    if (fault == FAULT_ERROR) {
        /* A read error fails the request but is not latched. */
        CHECK(noxtls_entropy_has_failed() == 0);
        s.fault = FAULT_NONE;
        CHECK_RC(noxtls_entropy_gather(x, 32U), NOXTLS_RETURN_SUCCESS);
    } else {
        CHECK(noxtls_entropy_has_failed() != 0);
        s.fault = FAULT_NONE;
        (void)memset(x, 0xAA, sizeof(x));
        CHECK_RC(noxtls_entropy_gather(x, sizeof(x)), NOXTLS_RETURN_FAILED);
        CHECK(cs_all_byte(x, sizeof(x), 0U));
        if (at_startup == 0) {
            /* The failure blocks an already instantiated DRBG. */
            CHECK_RC(drbg_generate(&st, x, 256U, NULL, 0U), NOXTLS_RETURN_FAILED);
        }
        noxtls_entropy_reset();
        CHECK(noxtls_entropy_has_failed() == 0);
        CHECK_RC(noxtls_entropy_gather(x, 32U), NOXTLS_RETURN_SUCCESS);
        if (at_startup == 0) {
            CHECK_RC(drbg_generate(&st, x, 256U, NULL, 0U), NOXTLS_RETURN_SUCCESS);
        }
    }
    if (at_startup == 0) {
        (void)noxtls_drbg_uninstantiate(&st);
    }
}

/* Source that puts the value 0 exactly @c hits times into every 512-sample window,
 * starting with the first sample and evenly spread, so only the APT can trip. */
typedef struct
{
    uint32_t pos;
    uint32_t hits;
} apt_source_t;

static noxtls_return_t read_apt_source(void *ctx, uint8_t *out, uint32_t len)
{
    apt_source_t *s = (apt_source_t *)ctx;
    uint32_t i;

    for (i = 0U; i < len; i += 1U) {
        const uint32_t p = s->pos % NOXTLS_ENTROPY_APT_WINDOW;
        /* p is a hit when it is ceil(k * window / hits) for some k. */
        const uint32_t r = (p * s->hits) % NOXTLS_ENTROPY_APT_WINDOW;

        out[i] = (r < s->hits) ? 0U : (uint8_t)(1U + (p % 251U));
        s->pos += 1U;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/* The default APT cutoffs are 1 + CRITBINOM(512, 2^-H, 1 - 2^-30) for H = 1..8. */
static void apt_cutoffs(void)
{
    static const uint32_t cutoff[8] = { 325U, 190U, 114U, 71U, 46U, 31U, 22U, 16U };
    uint32_t h;
    uint32_t below;

    cs_section("APT cutoffs");
    for (h = 1U; h <= 8U; h += 1U) {
        for (below = 0U; below < 2U; below += 1U) {
            apt_source_t s = { 0U, 0U };
            noxtls_entropy_source_config_t c = { read_apt_source, NULL, 0U, 0U, 0U };

            s.hits = cutoff[h - 1U] - below;
            c.ctx = &s;
            c.entropy_bits_per_byte = (uint8_t)h;
            noxtls_entropy_free();
            CHECK_RC(noxtls_entropy_add_source(&c), NOXTLS_RETURN_SUCCESS);
            CHECK_RC(noxtls_entropy_startup_test(),
                     (below != 0U) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_FAILED);
            CHECK(noxtls_entropy_has_failed() == ((below != 0U) ? 0 : 1));
        }
    }
    noxtls_entropy_free();
}

static void nv_seed(void)
{
    source_t s = { 3U, 0U, FAULT_NONE };
    uint8_t x[32];
    uint8_t old[NOXTLS_ENTROPY_NV_SEED_LEN];
    uint32_t before;

    cs_section("NV seed");
    noxtls_entropy_free();
    (void)memset(g_nv, 0x11, sizeof(g_nv));
    CHECK_RC(noxtls_entropy_set_nv_seed(NULL, nv_write, NULL, 0U), NOXTLS_RETURN_NULL);
    CHECK_RC(noxtls_entropy_set_nv_seed(nv_read, nv_write, NULL, 257U), NOXTLS_RETURN_INVALID_PARAM);
    CHECK_RC(add(&s, 1U), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_entropy_set_nv_seed(nv_read, nv_write, NULL, 256U), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_entropy_update_nv_seed(), NOXTLS_RETURN_FAILED); /* not loaded yet */
    (void)memcpy(old, g_nv, sizeof(old));
    g_nv_reads = 0U;
    g_nv_writes = 0U;
    CHECK_RC(noxtls_entropy_startup_test(), NOXTLS_RETURN_SUCCESS);
    before = s.bytes;
    CHECK_RC(noxtls_entropy_gather(x, 32U), NOXTLS_RETURN_SUCCESS);
    CHECK((s.bytes - before) == 256U); /* 256 fresh bits at 1 bit per byte, not 320 - 256 */
    CHECK((g_nv_reads == 1U) && (g_nv_writes == 1U));
    CHECK(memcmp(old, g_nv, sizeof(old)) != 0); /* replaced before first output */
    CHECK(memcmp(x, g_nv, sizeof(x)) != 0);
    CHECK_RC(noxtls_entropy_gather(x, 32U), NOXTLS_RETURN_SUCCESS);
    CHECK((g_nv_reads == 1U) && (g_nv_writes == 1U));
    (void)memcpy(old, g_nv, sizeof(old));
    CHECK_RC(noxtls_entropy_update_nv_seed(), NOXTLS_RETURN_SUCCESS);
    CHECK(memcmp(old, g_nv, sizeof(old)) != 0);

    /* A seed that cannot be read or replaced blocks output. */
    noxtls_entropy_free();
    CHECK_RC(add(&s, 8U), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_entropy_set_nv_seed(nv_read, nv_write, NULL, 0U), NOXTLS_RETURN_SUCCESS);
    g_nv_read_fail = 1;
    CHECK_RC(noxtls_entropy_gather(x, 32U), NOXTLS_RETURN_FAILED);
    g_nv_read_fail = 0;
    g_nv_write_fail = 1;
    CHECK_RC(noxtls_entropy_gather(x, 32U), NOXTLS_RETURN_FAILED);
    g_nv_write_fail = 0;
    CHECK_RC(noxtls_entropy_gather(x, 32U), NOXTLS_RETURN_SUCCESS);
}

/* One boot with the stored seed 0x11.. and a source whose data depends on @p state:
 * returns the seed written back. */
static void nv_boot(uint32_t state, uint8_t *written)
{
    source_t s = { 0U, 0U, FAULT_NONE };
    uint8_t x[32];

    s.state = state;
    noxtls_entropy_free();
    (void)memset(g_nv, 0x11, sizeof(g_nv));
    CHECK_RC(add(&s, 8U), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_entropy_set_nv_seed(nv_read, nv_write, NULL, 256U), NOXTLS_RETURN_SUCCESS);
    g_nv_writes = 0U;
    CHECK_RC(noxtls_entropy_gather(x, 32U), NOXTLS_RETURN_SUCCESS);
    CHECK(g_nv_writes == 1U);
    (void)memcpy(written, g_nv, NOXTLS_ENTROPY_NV_SEED_LEN);
}

static void nv_seed_replacement(void)
{
    source_t s = { 3U, 0U, FAULT_NONE };
    uint8_t first[NOXTLS_ENTROPY_NV_SEED_LEN];
    uint8_t second[NOXTLS_ENTROPY_NV_SEED_LEN];
    uint8_t x[96];
    uint32_t before;

    cs_section("NV seed replacement depends on the sources");
    nv_boot(100U, first);
    nv_boot(200U, second);
    CHECK(memcmp(first, second, sizeof(first)) != 0);
    nv_boot(100U, second);
    CHECK(memcmp(first, second, sizeof(first)) == 0); /* the test sources are deterministic */

    /* No source data, no replacement. */
    noxtls_entropy_free();
    (void)memset(g_nv, 0x11, sizeof(g_nv));
    CHECK_RC(add(&s, 8U), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_entropy_set_nv_seed(nv_read, nv_write, NULL, 256U), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_entropy_startup_test(), NOXTLS_RETURN_SUCCESS);
    g_nv_writes = 0U;
    s.fault = FAULT_ERROR;
    CHECK_RC(noxtls_entropy_gather(x, 32U), NOXTLS_RETURN_FAILED);
    CHECK_RC(noxtls_entropy_gather(x, 0U), NOXTLS_RETURN_SUCCESS);
    CHECK(g_nv_writes == 0U);
    CHECK(cs_all_byte(g_nv, sizeof(g_nv), 0x11U));
    CHECK_RC(noxtls_entropy_update_nv_seed(), NOXTLS_RETURN_FAILED);

    cs_section("NV seed credit counts once");
    noxtls_entropy_free();
    s.fault = FAULT_NONE;
    CHECK_RC(add(&s, 1U), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_entropy_set_nv_seed(nv_read, nv_write, NULL, 256U), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_entropy_startup_test(), NOXTLS_RETURN_SUCCESS);
    /* A request that fails releases nothing and so does not use up the credit. */
    g_nv_write_fail = 1;
    before = s.bytes;
    CHECK_RC(noxtls_entropy_gather(x, 64U), NOXTLS_RETURN_FAILED);
    CHECK((s.bytes - before) == 256U);
    g_nv_write_fail = 0;
    before = s.bytes;
    CHECK_RC(noxtls_entropy_gather(x, sizeof(x)), NOXTLS_RETURN_SUCCESS);
    CHECK((s.bytes - before) == (256U + 320U + 320U));
    before = s.bytes;
    CHECK_RC(noxtls_entropy_gather(x, 32U), NOXTLS_RETURN_SUCCESS);
    CHECK((s.bytes - before) == 320U);
    noxtls_entropy_free();
}

/* A source that stops after @c left bytes. */
typedef struct
{
    source_t inner;
    uint32_t left;
} short_source_t;

static noxtls_return_t read_short_source(void *ctx, uint8_t *out, uint32_t len)
{
    short_source_t *s = (short_source_t *)ctx;

    if (len > s->left) {
        return NOXTLS_RETURN_FAILED;
    }
    s->left -= len;
    return read_source(&s->inner, out, len);
}

/* Power cut at the seed write: nothing is stored, and nothing may have reached the caller. */
static const uint8_t *g_watched_output;
static int g_output_seen_at_write;

static noxtls_return_t nv_write_power_cut(void *ctx, const uint8_t *seed, uint32_t len)
{
    (void)ctx;
    (void)seed;
    (void)len;
    g_nv_writes += 1U;
    if (!cs_all_byte(g_watched_output, 32U, 0xAAU)) {
        g_output_seen_at_write = 1;
    }
    return NOXTLS_RETURN_FAILED;
}

/* Power up with the stored seed, a source of 8 bits per byte and 256 bits of seed credit. */
static void nv_power_up(source_t *s, noxtls_entropy_nv_write_cb_t write_cb)
{
    noxtls_entropy_free();
    CHECK_RC(add(s, 8U), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_entropy_set_nv_seed(nv_read, write_cb, NULL, 256U), NOXTLS_RETURN_SUCCESS);
    g_nv_writes = 0U;
}

/* No stored seed is ever behind two released outputs, whenever the device resets. */
static void nv_seed_reset(void)
{
    source_t s = { 31U, 0U, FAULT_NONE };
    short_source_t weak = { { 41U, 0U, FAULT_NONE }, 0U };
    noxtls_entropy_source_config_t c = { read_short_source, NULL, 8U, 0U, 0U };
    uint8_t stored[NOXTLS_ENTROPY_NV_SEED_LEN];
    uint8_t x[32];

    cs_section("NV seed and reset");
    (void)memset(g_nv, 0x22, sizeof(g_nv));
    (void)memcpy(stored, g_nv, sizeof(stored));

    /* Reset during the first request, at the write: no output exists from this seed. */
    nv_power_up(&s, nv_write_power_cut);
    (void)memset(x, 0xAA, sizeof(x));
    g_watched_output = x;
    g_output_seen_at_write = 0;
    CHECK_RC(noxtls_entropy_gather(x, sizeof(x)), NOXTLS_RETURN_FAILED);
    CHECK(g_nv_writes == 1U);
    CHECK(g_output_seen_at_write == 0);
    CHECK(cs_all_byte(x, sizeof(x), 0U));
    CHECK(memcmp(stored, g_nv, sizeof(stored)) == 0);

    /* The next boot releases output from it for the first time, and replaces it first. */
    nv_power_up(&s, nv_write);
    CHECK_RC(noxtls_entropy_gather(x, sizeof(x)), NOXTLS_RETURN_SUCCESS);
    CHECK(g_nv_writes == 1U);
    CHECK(memcmp(stored, g_nv, sizeof(stored)) != 0);
    /* A reset right after that request cannot credit the old seed again. */
    (void)memcpy(stored, g_nv, sizeof(stored));
    nv_power_up(&s, nv_write);
    CHECK_RC(noxtls_entropy_gather(x, sizeof(x)), NOXTLS_RETURN_SUCCESS);
    CHECK(memcmp(stored, g_nv, sizeof(stored)) != 0);

    /* Sources that end one chunk short of 256 bits: no output, the stored seed stays. */
    (void)memcpy(stored, g_nv, sizeof(stored));
    noxtls_entropy_free();
    c.ctx = &weak;
    weak.left = NOXTLS_ENTROPY_STARTUP_SAMPLES;
    CHECK_RC(noxtls_entropy_add_source(&c), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_entropy_set_nv_seed(nv_read, nv_write, NULL, 256U), NOXTLS_RETURN_SUCCESS);
    CHECK_RC(noxtls_entropy_startup_test(), NOXTLS_RETURN_SUCCESS);
    weak.left = 31U;
    g_nv_writes = 0U;
    (void)memset(x, 0xAA, sizeof(x));
    CHECK_RC(noxtls_entropy_gather(x, sizeof(x)), NOXTLS_RETURN_FAILED);
    CHECK(cs_all_byte(x, sizeof(x), 0U));
    CHECK(g_nv_writes == 0U);
    CHECK(memcmp(stored, g_nv, sizeof(stored)) == 0);
    CHECK_RC(noxtls_entropy_update_nv_seed(), NOXTLS_RETURN_FAILED);
    weak.left = 32U;
    CHECK_RC(noxtls_entropy_gather(x, sizeof(x)), NOXTLS_RETURN_SUCCESS);
    CHECK(g_nv_writes == 1U);
    noxtls_entropy_free();
}

static void legacy_callback(void)
{
    source_t s = { 21U, 0U, FAULT_NONE };
    uint8_t x[48];

    cs_section("single callback");
    noxtls_entropy_free();
    noxtls_drbg_set_entropy_callback(legacy_cb);
    noxtls_drbg_set_entropy_source(NOXTLS_ENTROPY_SOURCE_CUSTOM);
    /* Framework inactive: the callback is called directly, once per request. */
    g_cb_calls = 0U;
    CHECK_RC(noxtls_drbg_get_entropy(x, sizeof(x)), NOXTLS_RETURN_SUCCESS);
    CHECK(g_cb_calls == 1U);
    /* With another source it contributes as one source, after its start-up test. */
    CHECK_RC(add(&s, 8U), NOXTLS_RETURN_SUCCESS);
    g_cb_calls = 0U;
    CHECK_RC(noxtls_drbg_get_entropy(x, sizeof(x)), NOXTLS_RETURN_SUCCESS);
    CHECK(g_cb_calls > 1U);
    /* Registered explicitly as the only source. */
    noxtls_entropy_free();
    CHECK_RC(noxtls_entropy_add_default_source(8U), NOXTLS_RETURN_SUCCESS);
    g_cb_calls = 0U;
    CHECK_RC(noxtls_drbg_get_entropy(x, sizeof(x)), NOXTLS_RETURN_SUCCESS);
    CHECK(g_cb_calls != 0U);
    noxtls_entropy_free();
    noxtls_drbg_set_entropy_callback(NULL);
}

int main(void)
{
    noxtls_drbg_set_entropy_callback(NULL);
    sources();
    health(FAULT_STUCK, 1);
    health(FAULT_STUCK, 0);
    health(FAULT_BIASED, 1);
    health(FAULT_BIASED, 0);
    health(FAULT_ERROR, 0);
    apt_cutoffs();
    nv_seed();
    nv_seed_replacement();
    nv_seed_reset();
    legacy_callback();
    return cs_finish("entropy_framework_test");
}
