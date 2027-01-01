/* BLAKE3: official reference test vectors. */
#include "gap_test.h"
#include "mdigest/blake3/noxtls_blake3.h"
#include "blake3_vectors.h"

static void run(noxtls_blake3_ctx_t *ctx, const uint8_t *msg, uint32_t len, uint32_t step, const char *expect)
{
    uint8_t out[64];
    uint32_t off = 0;

    while(off < len) {
        uint32_t n = (len - off < step) ? (len - off) : step;
        CHECK_RC(noxtls_blake3_update(ctx, msg + off, n));
        off += n;
    }
    CHECK_RC(noxtls_blake3_finish(ctx, out, 64U));
    CHECK(hex_eq(out, expect));
}

int main(void)
{
    static uint8_t msg[31744];
    static const uint32_t steps[] = { 1U, 63U, 1024U, 1025U, 31744U };
    static const char key[] = "whats the Elvish word for friend";
    static const char context[] = "BLAKE3 2019-12-27 16:29:52 test vectors context";
    noxtls_blake3_ctx_t ctx;
    uint32_t i;
    size_t v;
    size_t s;

    for(i = 0; i < sizeof(msg); i++) msg[i] = (uint8_t)(i % 251U);
    CHECK_RC(noxtls_blake3_self_test());
    for(v = 0; v < sizeof(blake3_vectors) / sizeof(blake3_vectors[0]); v++) {
        const blake3_vector_t *t = &blake3_vectors[v];
        for(s = 0; s < sizeof(steps) / sizeof(steps[0]); s++) {
            CHECK_RC(noxtls_blake3_init(&ctx));
            run(&ctx, msg, t->len, steps[s], t->hash);
            CHECK_RC(noxtls_blake3_init_keyed(&ctx, (const uint8_t *)key));
            run(&ctx, msg, t->len, steps[s], t->keyed);
            CHECK_RC(noxtls_blake3_init_derive_key(&ctx, (const uint8_t *)context, (uint32_t)strlen(context)));
            run(&ctx, msg, t->len, steps[s], t->derive);
        }
    }
    CHECK(noxtls_blake3_init(NULL) == NOXTLS_RETURN_NULL);
    CHECK(noxtls_blake3_init_keyed(&ctx, NULL) == NOXTLS_RETURN_NULL);
    return gap_report("blake3_test");
}
