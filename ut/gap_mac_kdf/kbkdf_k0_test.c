/*
 * SP 800-108r1 CMAC key control variant, K(0) = CMAC(KI, fixed input).
 * Expected values come from pyca/cryptography: counter mode from KBKDFCMAC over
 * "fixed input || K(0)" with K(0) from its CMAC (checked against a Python model
 * of the section 4.1 text), feedback mode from a Python model of section 4.2
 * over pyca CMAC. KI = 00 01 02 ...
 */
#include "gap_test.h"
#include "kdf/noxtls_kbkdf.h"

int main(void)
{
    noxtls_kbkdf_params_t p = { NOXTLS_KBKDF_MODE_COUNTER, NOXTLS_KBKDF_PRF_AES_CMAC, NOXTLS_HASH_SHA_256, 32U,
                                NULL, 0U };
    static const uint8_t label[] = "label";
    static const uint8_t context[] = "context";
    static const uint8_t fixed[] = "fixed input data";
    static const uint8_t full[17] = { 'l', 'a', 'b', 'e', 'l', 0U, 'c', 'o', 'n', 't', 'e', 'x', 't',
                                      0U, 0U, 1U, 0x40U };
    static const char *const counter_hex[3] = { "1aaadf0ad3e88b91bef519083380ebb7b01f91b7bc1c70d2342e47a4b18fde17e794be295ddabe8f", "c80a0d73265d53f45cc82e5dd61aa5d43e333a48e60f60381671ec8c41631d30ce945a43156f006c", "2e72ba5f261c0e0961ac5002c4c8dbadea93ec6e8af133adb466dae149af0114ade2eec232a9e409" };
    uint8_t key[32];
    uint8_t out[40];
    uint8_t plain[40];
    uint32_t i;

    for(i = 0U; i < 32U; i++) key[i] = (uint8_t)i;

    for(i = 0U; i < 3U; i++) {
        CHECK_RC(noxtls_kbkdf_cmac_k0(&p, key, 16U + (8U * i), label, 5U, context, 7U, out, 40U));
        CHECK(hex_eq(out, counter_hex[i]));
        CHECK_RC(noxtls_kbkdf_fixed_cmac_k0(&p, key, 16U + (8U * i), full, 17U, out, 40U));
        CHECK(hex_eq(out, counter_hex[i]));
    }
    CHECK_RC(noxtls_kbkdf(&p, key, 16U, label, 5U, context, 7U, plain, 40U));
    CHECK_RC(noxtls_kbkdf_cmac_k0(&p, key, 16U, label, 5U, context, 7U, out, 40U));
    CHECK(memcmp(out, plain, 40U) != 0);
    p.counter_bits = 8U;
    CHECK_RC(noxtls_kbkdf_fixed_cmac_k0(&p, key, 16U, fixed, 16U, out, 40U));
    CHECK(hex_eq(out, "64415d3533f6aa1bc69ccb0487280bc97055f581d114513f2ca88e2110fd0f27f43085c74a02d7a0"));

    p.mode = NOXTLS_KBKDF_MODE_FEEDBACK;
    CHECK_RC(noxtls_kbkdf_fixed_cmac_k0(&p, key, 16U, fixed, 16U, out, 40U));
    CHECK(hex_eq(out, "4ff46787ee784f7f8d4971052d85d90b82c9aabd729a71ef9e58f08e22b971bb06183e1f7f27e5d8"));
    p.counter_bits = 32U;
    CHECK_RC(noxtls_kbkdf_cmac_k0(&p, key, 16U, label, 5U, context, 7U, out, 40U));
    CHECK(hex_eq(out, "f7abed6eaec97c2ab6bc496eae8a717dfeef61569ee5612b6812fd8c21322459785e47bdfedac9d2"));

    /* Feedback mode: no caller IV, and the counter is required. */
    p.iv = key;
    p.iv_len = 16U;
    memset(out, 0xa5, sizeof(out));
    CHECK(noxtls_kbkdf_cmac_k0(&p, key, 16U, label, 5U, context, 7U, out, 40U) == NOXTLS_RETURN_INVALID_PARAM);
    CHECK(out[0] == 0U);
    p.iv = NULL;
    p.iv_len = 0U;
    p.counter_bits = 0U;
    CHECK(noxtls_kbkdf_fixed_cmac_k0(&p, key, 16U, fixed, 16U, out, 40U) == NOXTLS_RETURN_INVALID_PARAM);

    p.counter_bits = 32U;
    p.prf = NOXTLS_KBKDF_PRF_HMAC;
    CHECK(noxtls_kbkdf_cmac_k0(&p, key, 32U, label, 5U, context, 7U, out, 40U) == NOXTLS_RETURN_INVALID_ALGORITHM);
    p.prf = NOXTLS_KBKDF_PRF_AES_CMAC;
    CHECK(noxtls_kbkdf_cmac_k0(&p, key, 17U, label, 5U, context, 7U, out, 40U) == NOXTLS_RETURN_INVALID_KEY_SIZE);
    CHECK(noxtls_kbkdf_cmac_k0(NULL, key, 16U, label, 5U, context, 7U, out, 40U) == NOXTLS_RETURN_NULL);
    CHECK(noxtls_kbkdf_cmac_k0(&p, key, 16U, label, 5U, context, 7U, NULL, 40U) == NOXTLS_RETURN_NULL);
    return gap_report("kbkdf_k0_test");
}
