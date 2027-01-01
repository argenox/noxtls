/*
 * NIST SP 800-232. Known answers are the reference (official) vectors; the
 * longer-input values were generated with the Zig standard library's Ascon.
 */
#include "gap_test.h"
#include "encryption/ascon/noxtls_ascon.h"

static uint8_t msg[100];
static uint8_t key[16];
static uint8_t nonce[16];

static void aead_case(uint32_t aad_len, uint32_t pt_len, const char *ct_hex, const char *tag_hex)
{
    uint8_t ct[100];
    uint8_t pt[100];
    uint8_t tag[16];
    uint8_t bad[100];

    CHECK_RC(noxtls_ascon_aead128_encrypt(key, nonce, msg, aad_len, msg, pt_len, ct, tag));
    CHECK(ct_hex == NULL || hex_eq(ct, ct_hex));
    CHECK(tag_hex == NULL || hex_eq(tag, tag_hex));
    CHECK_RC(noxtls_ascon_aead128_decrypt(key, nonce, msg, aad_len, ct, pt_len, tag, pt));
    CHECK(memcmp(pt, msg, pt_len) == 0);
    /* In place. */
    memcpy(pt, ct, pt_len);
    CHECK_RC(noxtls_ascon_aead128_decrypt(key, nonce, msg, aad_len, pt, pt_len, tag, pt));
    CHECK(memcmp(pt, msg, pt_len) == 0);
    /* Modified tag, ciphertext or associated data is rejected and no plaintext is left. */
    tag[15] ^= 1U;
    memset(pt, 0x5a, sizeof(pt));
    CHECK(noxtls_ascon_aead128_decrypt(key, nonce, msg, aad_len, ct, pt_len, tag, pt) == NOXTLS_RETURN_BAD_DATA);
    for(uint32_t i = 0; i < pt_len; i++) CHECK(pt[i] == 0U);
    tag[15] ^= 1U;
    if(pt_len != 0U) {
        ct[0] ^= 0x80U;
        CHECK(noxtls_ascon_aead128_decrypt(key, nonce, msg, aad_len, ct, pt_len, tag, pt) == NOXTLS_RETURN_BAD_DATA);
        ct[0] ^= 0x80U;
    }
    memcpy(bad, msg, sizeof(bad));
    bad[0] ^= 1U;
    if(aad_len != 0U) {
        CHECK(noxtls_ascon_aead128_decrypt(key, nonce, bad, aad_len, ct, pt_len, tag, pt) == NOXTLS_RETURN_BAD_DATA);
        CHECK(noxtls_ascon_aead128_decrypt(key, nonce, msg, aad_len - 1U, ct, pt_len, tag, pt) ==
              NOXTLS_RETURN_BAD_DATA);
    }
}

int main(void)
{
    uint8_t out[64];
    uint8_t out2[64];
    uint8_t custom[257] = { 0x10, 0x11 };
    noxtls_ascon_ctx_t ctx;
    noxtls_ascon_ctx_t copy;
    uint32_t i;
    uint32_t a;
    uint32_t p;

    for(i = 0; i < 100U; i++) msg[i] = (uint8_t)i;
    for(i = 0; i < 16U; i++) {
        key[i] = (uint8_t)i;
        nonce[i] = (uint8_t)(16U + i);
    }
    CHECK_RC(noxtls_ascon_self_test());

    aead_case(0U, 0U, NULL, "4f9c278211bec9316bf68f46ee8b2ec6");
    /* The reference vector's one-byte inputs are 0x30 (AD) and 0x20 (PT). */
    {
        uint8_t ad = 0x30;
        uint8_t pt = 0x20;
        uint8_t ct;
        uint8_t tag[16];
        CHECK_RC(noxtls_ascon_aead128_encrypt(key, nonce, &ad, 1U, NULL, 0U, NULL, tag));
        CHECK(hex_eq(tag, "cccb674fe18a09a285d6ab11b35675c0"));
        CHECK_RC(noxtls_ascon_aead128_encrypt(key, nonce, NULL, 0U, &pt, 1U, &ct, tag));
        CHECK(ct == 0xe8U && hex_eq(tag, "dd576aba1cd3e6fc704de02aedb79588"));
    }
    aead_case(5U, 8U, "5062ed0fc1df91dc", "060abacf5e27070993e7b483e125f1dd");
    aead_case(17U, 16U, "327f2e8edfcc10b57bf84f85aec505a8", "a943044007413bfa265104bd038731f8");
    aead_case(33U, 17U, "10d9c36ace17fa17e80c42200399430b6e", "d733407be5b7b2453a63424962e30627");
    aead_case(15U, 40U, "73537efb49916b98353de1bb60784ef2a0e5da8fba85843f49364c06e85eca8cbeb29fe910e9be36",
              "6a3cbe0a44d8431d5245814038e68807");
    aead_case(1U, 64U, "6207902b37f3a149bce25d0d9f0d504e1e5674ae75a398fed488a23e42fa42ed335c68637e917774ef4a225a3a890ed8"
                       "9eaa17c9cbb114b4a9f17b63e165e280", "894d13e11a949b8b4716681db1391cdf");
    /* Every length around the 16-byte rate round-trips and authenticates. */
    for(a = 0; a <= 33U; a++) {
        for(p = 0; p <= 33U; p++) aead_case(a, p, NULL, NULL);
    }

    CHECK_RC(noxtls_ascon_hash256(NULL, 0U, out));
    CHECK(hex_eq(out, "0b3be5850f2f6b98caf29f8fdea89b64a1fa70aa249b8f839bd53baa304d92b2"));
    CHECK_RC(noxtls_ascon_hash256(msg, 1U, out));
    CHECK(hex_eq(out, "0728621035af3ed2bca03bf6fde900f9456f5330e4b5ee23e7f6a1e70291bc80"));
    CHECK_RC(noxtls_ascon_hash256(msg, 4U, out));
    CHECK(hex_eq(out, "d7e4c7ed9b8a325cd08b9ef259f8877054ecd8304fe1b2d7fd847137df6727ee"));
    CHECK_RC(noxtls_ascon_hash256(msg, 100U, out));
    CHECK(hex_eq(out, "a4bc453c84f824f10092e8e9031799957e984a29bbae5e84345e82f48dd71192"));
    /* Byte-wise absorb with a clone taken halfway. */
    CHECK_RC(noxtls_ascon_hash256_init(&ctx));
    for(i = 0; i < 100U; i++) {
        if(i == 51U) CHECK_RC(noxtls_ascon_clone(&copy, &ctx));
        CHECK_RC(noxtls_ascon_update(&ctx, &msg[i], 1U));
    }
    CHECK_RC(noxtls_ascon_update(&copy, &msg[51], 49U));
    CHECK_RC(noxtls_ascon_hash256_final(&ctx, out));
    CHECK_RC(noxtls_ascon_hash256_final(&copy, out2));
    CHECK(memcmp(out, out2, 32U) == 0);
    CHECK(hex_eq(out, "a4bc453c84f824f10092e8e9031799957e984a29bbae5e84345e82f48dd71192"));
    CHECK(noxtls_ascon_update(&ctx, msg, 1U) == NOXTLS_RETURN_BAD_STATE);

    CHECK_RC(noxtls_ascon_xof128_init(&ctx));
    CHECK_RC(noxtls_ascon_squeeze(&ctx, out, 64U));
    CHECK(hex_eq(out, "473d5e6164f58b39dfd84aacdb8ae42ec2d91fed33388ee0d960d9b3993295c6"
                      "ad77855a5d3b13fe6ad9e6098988373af7d0956d05a8f1665d2c67d1a3ad10ff"));
    CHECK(noxtls_ascon_update(&ctx, msg, 1U) == NOXTLS_RETURN_BAD_STATE);
    CHECK(noxtls_ascon_hash256_final(&ctx, out) == NOXTLS_RETURN_BAD_STATE);
    CHECK_RC(noxtls_ascon_xof128_init(&ctx));
    CHECK_RC(noxtls_ascon_update(&ctx, msg, 100U));
    CHECK_RC(noxtls_ascon_squeeze(&ctx, out, 3U));
    CHECK_RC(noxtls_ascon_squeeze(&ctx, out + 3, 29U));
    CHECK(hex_eq(out, "2439db2420dfd26d4b6feef7415476b481cfc482ada8f8c8a135f4ed247f9728"));

    CHECK_RC(noxtls_ascon_cxof128_init(&ctx, NULL, 0U));
    CHECK_RC(noxtls_ascon_squeeze(&ctx, out, 64U));
    CHECK(hex_eq(out, "4f50159ef70bb3dad8807e034eaebd44c4fa2cbbc8cf1f05511ab66cdcc52990"
                      "5ca12083fc186ad899b270b1473dc5f7ec88d1052082dcdfe69fb75d269e7b74"));
    CHECK_RC(noxtls_ascon_cxof128_init(&ctx, custom, 1U));
    CHECK_RC(noxtls_ascon_squeeze(&ctx, out, 64U));
    CHECK(hex_eq(out, "0c93a483e7d574d49fe52cce03ee646117977d57a8aa57704ab4daf44b501430"
                      "ff6ac11a5d1fd6f2154b5c65728268270c8bb578508487b8965718ada6272fd6"));
    CHECK_RC(noxtls_ascon_cxof128_init(&ctx, msg, 19U));
    CHECK_RC(noxtls_ascon_update(&ctx, msg, 100U));
    CHECK_RC(noxtls_ascon_squeeze(&ctx, out, 32U));
    CHECK(hex_eq(out, "a4c39221ea7b273dddfcd308a2592c869395d4885e4a0125d5c40d2b2e3fa4d7"));

    CHECK(noxtls_ascon_cxof128_init(&ctx, custom, 257U) == NOXTLS_RETURN_INVALID_PARAM);
    CHECK_RC(noxtls_ascon_cxof128_init(&ctx, custom, 256U));
    CHECK(noxtls_ascon_aead128_encrypt(NULL, nonce, NULL, 0U, NULL, 0U, NULL, out) == NOXTLS_RETURN_NULL);
    CHECK(noxtls_ascon_aead128_encrypt(key, nonce, NULL, 1U, NULL, 0U, NULL, out) == NOXTLS_RETURN_NULL);
    return gap_report("ascon_test");
}
