/* Keyed and variable-length BLAKE2 (RFC 7693); expected values from Python hashlib. */
#include "gap_test.h"
#include "mdigest/blake2/noxtls_blake2.h"

typedef noxtls_return_t (*blake2_init_fn)(noxtls_blake2_ctx_t *, uint32_t, const uint8_t *, uint32_t);

static void run(blake2_init_fn init, uint32_t outlen, const uint8_t *key, uint32_t key_len,
                const uint8_t *msg, uint32_t len, uint32_t step, const char *expect)
{
    noxtls_blake2_ctx_t ctx;
    noxtls_blake2_ctx_t copy;
    uint8_t out[64];
    uint32_t off = 0;

    CHECK_RC(init(&ctx, outlen, key, key_len));
    while(off < len) {
        uint32_t n = (len - off < step) ? (len - off) : step;
        CHECK_RC(noxtls_blake2_update(&ctx, msg + off, n));
        off += n;
    }
    CHECK_RC(noxtls_blake2_clone(&copy, &ctx));
    CHECK_RC(noxtls_blake2_finish(&copy, out));
    CHECK(hex_eq(out, expect));
}

int main(void)
{
    uint8_t msg[255];
    uint8_t key[64];
    noxtls_blake2_ctx_t ctx;
    uint32_t i;
    uint32_t step;

    for(i = 0; i < 255U; i++) msg[i] = (uint8_t)i;
    for(i = 0; i < 64U; i++) key[i] = (uint8_t)i;
    CHECK_RC(noxtls_blake2_self_test());
    for(step = 1U; step <= 255U; step += 63U) {
        run(noxtls_blake2s_init, 32U, key, 32U, msg, 255U, step,
            "3fb735061abc519dfe979e54c1ee5bfad0a9d858b3315bad34bde999efd724dd");
        run(noxtls_blake2b_init, 64U, key, 64U, msg, 255U, step,
            "142709d62e28fcccd0af97fad0f8465b971e82201dc51070faa0372aa43e92484be1c1e73ba10906d5d1853db6a4106e"
            "0a7bf9800d373d6dee2d46d62ef2a461");
    }
    run(noxtls_blake2b_init, 20U, NULL, 0U, (const uint8_t *)"abc", 3U, 3U,
        "384264f676f39536840523f284921cdc68b6846b");
    CHECK(noxtls_blake2s_init(&ctx, 0U, NULL, 0U) == NOXTLS_RETURN_INVALID_PARAM);
    CHECK(noxtls_blake2s_init(&ctx, 33U, NULL, 0U) == NOXTLS_RETURN_INVALID_PARAM);
    CHECK(noxtls_blake2s_init(&ctx, 32U, key, 33U) == NOXTLS_RETURN_INVALID_PARAM);
    CHECK(noxtls_blake2b_init(&ctx, 65U, NULL, 0U) == NOXTLS_RETURN_INVALID_PARAM);
    CHECK(noxtls_blake2b_init(&ctx, 64U, key, 65U) == NOXTLS_RETURN_INVALID_PARAM);
    CHECK(noxtls_blake2b_init(&ctx, 64U, NULL, 1U) == NOXTLS_RETURN_NULL);
    return gap_report("blake2_keyed_test");
}
