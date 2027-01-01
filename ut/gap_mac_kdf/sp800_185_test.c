/*
 * cSHAKE, KMAC and TupleHash. Inputs are those of the NIST SP 800-185 samples;
 * expected values were computed with PyCryptodome.
 */
#include "gap_test.h"
#include "mdigest/sha3/noxtls_sp800_185.h"

int main(void)
{
    uint8_t data[200];
    uint8_t key[32];
    uint8_t out[64];
    uint8_t out2[64];
    uint8_t t1[3] = { 0x00, 0x01, 0x02 };
    uint8_t t2[6] = { 0x10, 0x11, 0x12, 0x13, 0x14, 0x15 };
    uint8_t t3[9] = { 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28 };
    const uint8_t *email = (const uint8_t *)"Email Signature";
    const uint8_t *tag = (const uint8_t *)"My Tagged Application";
    noxtls_sp800_185_ctx_t ctx;
    uint32_t i;
    uint32_t strength;

    for(i = 0; i < sizeof(data); i++) data[i] = (uint8_t)i;
    for(i = 0; i < sizeof(key); i++) key[i] = (uint8_t)(0x40U + i);

    CHECK_RC(noxtls_sp800_185_self_test());
    CHECK_RC(noxtls_cshake(128U, NULL, 0U, email, 15U, data, 4U, out, 32U));
    CHECK(hex_eq(out, "c1c36925b6409a04f1b504fcbca9d82b4017277cb5ed2b2065fc1d3814d5aaf5"));
    CHECK_RC(noxtls_cshake(256U, NULL, 0U, email, 15U, data, 200U, out, 64U));
    CHECK(hex_eq(out, "07dc27b11e51fbac75bc7b3c1d983e8b4b85fb1defaf218912ac86430273091727f42b17ed1df63e8ec118f04b23633c"
                      "1dfb1574c8fb55cb45da8e25afb092bb"));
    /* Empty N and S: cSHAKE is SHAKE. */
    {
        noxtls_sha3_ctx_t shake;
        CHECK_RC(noxtls_shake128_init(&shake));
        CHECK_RC(noxtls_shake128_update(&shake, data, 200U));
        CHECK_RC(noxtls_shake128_final(&shake));
        CHECK_RC(noxtls_shake128_squeeze(&shake, out2, 64U));
        CHECK_RC(noxtls_cshake(128U, NULL, 0U, NULL, 0U, data, 200U, out, 64U));
        CHECK(memcmp(out, out2, 64U) == 0);
    }
    CHECK_RC(noxtls_kmac(128U, key, 32U, tag, 21U, data, 4U, out, 32U));
    CHECK(hex_eq(out, "3b1fba963cd8b0b59e8c1a6d71888b7143651af8ba0a7070c0979e2811324aa5"));
    CHECK_RC(noxtls_kmac(128U, key, 32U, tag, 21U, data, 200U, out, 32U));
    CHECK(hex_eq(out, "1f5b4e6cca02209e0dcb5ca635b89a15e271ecc760071dfd805faa38f9729230"));
    CHECK_RC(noxtls_kmac(256U, key, 32U, tag, 21U, data, 4U, out, 64U));
    CHECK(hex_eq(out, "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7f69d4cc3de9d104a351689f27cf6f595"
                      "1f0103f33f4f24871024d9c27773a8dd"));
    CHECK_RC(noxtls_kmac(256U, key, 32U, tag, 21U, data, 200U, out, 64U));
    CHECK(hex_eq(out, "b58618f71f92e1d56c1b8c55ddd7cd188b97b4ca4d99831eb2699a837da2e4d970fbacfde50033aea585f1a2708510c3"
                      "2d07880801bd182898fe476876fc8965"));

    /* Byte-at-a-time streaming gives the one-shot result. */
    CHECK_RC(noxtls_kmac_init(&ctx, 128U, key, 32U, tag, 21U));
    for(i = 0; i < 200U; i++) CHECK_RC(noxtls_sp800_185_update(&ctx, &data[i], 1U));
    CHECK_RC(noxtls_sp800_185_final(&ctx, out, 32U));
    CHECK(hex_eq(out, "1f5b4e6cca02209e0dcb5ca635b89a15e271ecc760071dfd805faa38f9729230"));
    CHECK(noxtls_sp800_185_update(&ctx, data, 1U) == NOXTLS_RETURN_BAD_STATE);
    CHECK(noxtls_sp800_185_final(&ctx, out, 32U) == NOXTLS_RETURN_BAD_STATE);

    /* KMACXOF128, NIST sample #1 (L encoded as 0); incremental squeeze matches one squeeze. */
    CHECK_RC(noxtls_kmac_init(&ctx, 128U, key, 32U, NULL, 0U));
    CHECK_RC(noxtls_sp800_185_update(&ctx, data, 4U));
    CHECK_RC(noxtls_sp800_185_squeeze(&ctx, out, 32U));
    CHECK(hex_eq(out, "cd83740bbd92ccc8cf032b1481a0f4460e7ca9dd12b08a0c4031178bacd6ec35"));
    CHECK_RC(noxtls_kmac_init(&ctx, 128U, key, 32U, NULL, 0U));
    CHECK_RC(noxtls_sp800_185_update(&ctx, data, 4U));
    CHECK_RC(noxtls_sp800_185_squeeze(&ctx, out2, 5U));
    CHECK_RC(noxtls_sp800_185_squeeze(&ctx, out2 + 5, 27U));
    CHECK(memcmp(out, out2, 32U) == 0);

    for(strength = 128U; strength <= 256U; strength += 128U) {
        uint32_t len = strength / 4U;
        CHECK_RC(noxtls_tuplehash_init(&ctx, strength, (const uint8_t *)"My Tuple App", 12U));
        CHECK_RC(noxtls_sp800_185_update(&ctx, t1, 3U));
        CHECK_RC(noxtls_sp800_185_update(&ctx, t2, 6U));
        CHECK_RC(noxtls_sp800_185_update(&ctx, t3, 9U));
        CHECK_RC(noxtls_sp800_185_final(&ctx, out, len));
        CHECK(hex_eq(out, (strength == 128U) ?
              "e60f202c89a2631eda8d4c588ca5fd07f39e5151998deccf973adb3804bb6e84" :
              "45000be63f9b6bfd89f54717670f69a9bc763591a4f05c50d68891a744bcc6e7d6d5b5e82c018da999ed35b0bb49c967"
              "8e526abd8e85c13ed254021db9e790ce"));
    }
    CHECK(noxtls_cshake_init(&ctx, 192U, NULL, 0U, NULL, 0U) == NOXTLS_RETURN_INVALID_PARAM);
    CHECK(noxtls_sp800_185_update(&ctx, data, 1U) == NOXTLS_RETURN_BAD_STATE);
    CHECK(noxtls_kmac_init(&ctx, 128U, NULL, 1U, NULL, 0U) == NOXTLS_RETURN_NULL);
    CHECK(noxtls_kmac(128U, key, 32U, NULL, 0U, data, 4U, out, 0U) == NOXTLS_RETURN_INVALID_PARAM);
    return gap_report("sp800_185_test");
}
