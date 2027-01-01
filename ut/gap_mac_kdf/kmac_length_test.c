/*
 * KMAC and KMACXOF minimum output length, and tag verification with its
 * minimum tag length. KMAC itself is checked against known answers in
 * sp800_185_test.
 */
#include "gap_test.h"
#include "mdigest/sha3/noxtls_sp800_185.h"

static uint8_t key[32];
static const uint8_t data[4] = { 0U, 1U, 2U, 3U };

static void test_strength(uint32_t strength)
{
    noxtls_sp800_185_ctx_t ctx;
    uint8_t out[80];
    uint8_t ref[80];
    uint32_t len;

    for(len = 1U; len <= 3U; len++) {
        memset(out, 0xa5, sizeof(out));
        CHECK(noxtls_kmac(strength, key, 32U, NULL, 0U, data, 4U, out, len) == NOXTLS_RETURN_INVALID_PARAM);
        CHECK(out[0] == 0U);

        /* Streaming final: refused, and the context can still produce a valid length. */
        CHECK_RC(noxtls_kmac_init(&ctx, strength, key, 32U, NULL, 0U));
        CHECK_RC(noxtls_sp800_185_update(&ctx, data, 4U));
        CHECK(noxtls_sp800_185_final(&ctx, out, len) == NOXTLS_RETURN_INVALID_PARAM);
        CHECK_RC(noxtls_sp800_185_final(&ctx, out, 4U));

        /* KMACXOF: a short first squeeze is refused, later short ones are not. */
        CHECK_RC(noxtls_kmac_init(&ctx, strength, key, 32U, NULL, 0U));
        CHECK_RC(noxtls_sp800_185_update(&ctx, data, 4U));
        CHECK(noxtls_sp800_185_squeeze(&ctx, out, len) == NOXTLS_RETURN_INVALID_PARAM);
        CHECK(noxtls_sp800_185_squeeze(&ctx, out, 0U) == NOXTLS_RETURN_INVALID_PARAM);
        CHECK_RC(noxtls_sp800_185_squeeze(&ctx, out, 4U));
        CHECK_RC(noxtls_sp800_185_squeeze(&ctx, out + 4, len));
    }
    CHECK_RC(noxtls_kmac(strength, key, 32U, NULL, 0U, data, 4U, out, 4U));

    /* cSHAKE and TupleHash keep their short outputs. */
    CHECK_RC(noxtls_cshake(strength, NULL, 0U, NULL, 0U, data, 4U, out, 1U));
    CHECK_RC(noxtls_tuplehash_init(&ctx, strength, NULL, 0U));
    CHECK_RC(noxtls_sp800_185_final(&ctx, out, 1U));

    /* Verify: whole tags of 16 bytes or more, longer than one internal block too. */
    for(len = 16U; len <= 80U; len += 32U) {
        CHECK_RC(noxtls_kmac(strength, key, 32U, key, 5U, data, 4U, ref, len));
        CHECK_RC(noxtls_kmac_verify(strength, key, 32U, key, 5U, data, 4U, ref, len));
        ref[len - 1U] ^= 1U;
        CHECK(noxtls_kmac_verify(strength, key, 32U, key, 5U, data, 4U, ref, len) == NOXTLS_RETURN_FAILED);
        ref[len - 1U] ^= 1U;
        ref[0] ^= 0x80U;
        CHECK(noxtls_kmac_verify(strength, key, 32U, key, 5U, data, 4U, ref, len) == NOXTLS_RETURN_FAILED);
    }
    /* A prefix of a longer tag is not a shorter tag. */
    CHECK_RC(noxtls_kmac(strength, key, 32U, NULL, 0U, data, 4U, ref, 32U));
    CHECK(noxtls_kmac_verify(strength, key, 32U, NULL, 0U, data, 4U, ref, 16U) == NOXTLS_RETURN_FAILED);

    /* 4 to 15 bytes only through the truncated variant, 1 to 3 through neither. */
    for(len = 1U; len <= 15U; len++) {
        memset(ref, 0, sizeof(ref));
        if(len >= 4U) {
            CHECK_RC(noxtls_kmac(strength, key, 32U, NULL, 0U, data, 4U, ref, len));
            CHECK_RC(noxtls_kmac_verify_truncated(strength, key, 32U, NULL, 0U, data, 4U, ref, len));
        } else {
            CHECK(noxtls_kmac_verify_truncated(strength, key, 32U, NULL, 0U, data, 4U, ref, len) ==
                  NOXTLS_RETURN_INVALID_PARAM);
        }
        CHECK(noxtls_kmac_verify(strength, key, 32U, NULL, 0U, data, 4U, ref, len) == NOXTLS_RETURN_INVALID_PARAM);
    }
    CHECK(noxtls_kmac_verify(strength, key, 32U, NULL, 0U, data, 4U, NULL, 16U) == NOXTLS_RETURN_NULL);
    CHECK(noxtls_kmac_verify(strength, NULL, 1U, NULL, 0U, data, 4U, ref, 16U) == NOXTLS_RETURN_NULL);
}

int main(void)
{
    uint32_t i;

    for(i = 0U; i < sizeof(key); i++) key[i] = (uint8_t)(0x40U + i);
    test_strength(128U);
    test_strength(256U);
    return gap_report("kmac_length_test");
}
