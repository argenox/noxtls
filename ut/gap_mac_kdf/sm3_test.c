/* SM3: GB/T 32905 examples (cross-checked with OpenSSL). */
#include "gap_test.h"
#include "mdigest/sm3/noxtls_sm3.h"

int main(void)
{
    uint8_t msg[64];
    uint8_t out[32];
    noxtls_sm3_ctx_t ctx;
    noxtls_sm3_ctx_t copy;
    uint32_t i;
    uint32_t split;

    for(i = 0; i < 64U; i++) msg[i] = (uint8_t)("abcd"[i % 4U]);
    CHECK_RC(noxtls_sm3_self_test());
    for(split = 0; split <= 64U; split++) {
        CHECK_RC(noxtls_sm3_init(&ctx));
        CHECK_RC(noxtls_sm3_update(&ctx, msg, split));
        CHECK_RC(noxtls_sm3_clone(&copy, &ctx));
        CHECK_RC(noxtls_sm3_update(&copy, msg + split, 64U - split));
        CHECK_RC(noxtls_sm3_finish(&copy, out));
        CHECK(hex_eq(out, "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732"));
    }
    CHECK(noxtls_sm3_update(&ctx, NULL, 1U) == NOXTLS_RETURN_NULL);
    return gap_report("sm3_test");
}
