/*
 * SP 800-108, SP 800-56C and X9.63 KDFs. Expected values come from the
 * pyca/cryptography implementations (counter mode, one-step, two-step, X9.63)
 * and an independent Python rendering of SP 800-108 (feedback mode).
 */
#include "gap_test.h"
#include "kdf/noxtls_kbkdf.h"

static uint8_t K[32];
static uint8_t Z[32];
static uint8_t salt[16];
static const uint8_t label[] = "label";
static const uint8_t context[] = "context";
static const uint8_t fixed[] = "fixed input data";
static const uint8_t info[] = "fixed info";

#if NOXTLS_FEATURE_SP800_108
static void test_kbkdf(void)
{
    noxtls_kbkdf_params_t p = { NOXTLS_KBKDF_MODE_COUNTER, NOXTLS_KBKDF_PRF_HMAC, NOXTLS_HASH_SHA_256, 32U, NULL, 0U };
    uint8_t iv[32];
    uint8_t out[64];
    uint8_t full[5 + 1 + 7 + 4];
    uint32_t i;

    for(i = 0; i < 32U; i++) iv[i] = (uint8_t)(0xa0U + i);
    CHECK_RC(noxtls_kbkdf_self_test());
    CHECK_RC(noxtls_kbkdf(&p, K, 32U, label, 5U, context, 7U, out, 40U));
    CHECK(hex_eq(out, "c5115a8e2c9cf655fabbfecbe725e440a9838838f5b46130c654f368f780edd650d532c0fdeb6a35"));

#if NOXTLS_FEATURE_SHA384
    p.hash_algo = NOXTLS_HASH_SHA_384;
    p.counter_bits = 8U;
    CHECK_RC(noxtls_kbkdf_fixed(&p, K, 32U, fixed, 16U, out, 60U));
    CHECK(hex_eq(out, "40341d49721c632d56cbe3c2be6ed206da12577ee578cb022fcf8be3441779f0ec31d81bd4c3eb2d2e78c980"
                      "9fdccfe37e83cc5ba95629d9ac592872"));
    p.hash_algo = NOXTLS_HASH_SHA_256;
    p.counter_bits = 32U;
#endif

    /* Feedback mode, with counter: fixed input is Label || 0 || Context || [L]. */
    memcpy(full, "label\0context", 13U);
    full[13] = 0U; full[14] = 0U; full[15] = 1U; full[16] = 0x40U;
    p.mode = NOXTLS_KBKDF_MODE_FEEDBACK;
    p.iv = iv;
    p.iv_len = 32U;
    CHECK_RC(noxtls_kbkdf_fixed(&p, K, 32U, full, 17U, out, 40U));
    CHECK(hex_eq(out, "429d4a1f9b421653d084fd6ab43e90f9b9c51c5f4cc5f6001d37b614fade3bffc70f88ab29314deb"));
    CHECK_RC(noxtls_kbkdf(&p, K, 32U, label, 5U, context, 7U, out, 40U));
    CHECK(hex_eq(out, "429d4a1f9b421653d084fd6ab43e90f9b9c51c5f4cc5f6001d37b614fade3bffc70f88ab29314deb"));

#if NOXTLS_FEATURE_AES_CMAC
    p.mode = NOXTLS_KBKDF_MODE_COUNTER;
    p.prf = NOXTLS_KBKDF_PRF_AES_CMAC;
    p.iv = NULL;
    p.iv_len = 0U;
    CHECK_RC(noxtls_kbkdf(&p, K, 16U, label, 5U, context, 7U, out, 40U));
    CHECK(hex_eq(out, "3fc9b552ad320ef843abf45fe0209ce553353235b587ffa35dfd387b410da1c1a60066f8b9f805ce"));
    p.mode = NOXTLS_KBKDF_MODE_FEEDBACK;
    p.iv = iv;
    p.iv_len = 16U;
    p.counter_bits = 0U;
    CHECK_RC(noxtls_kbkdf_fixed(&p, K, 16U, fixed, 16U, out, 40U));
    CHECK(hex_eq(out, "362748615cd38a00ea3802de4197930449697af7e039e8af73976e2e981a2eda9a54a5b9431676c8"));
    CHECK(noxtls_kbkdf_fixed(&p, K, 17U, fixed, 16U, out, 40U) == NOXTLS_RETURN_INVALID_KEY_SIZE);
#endif

    /* Negative and boundary cases. */
    memset(&p, 0, sizeof(p));
    p.mode = NOXTLS_KBKDF_MODE_COUNTER;
    p.prf = NOXTLS_KBKDF_PRF_HMAC;
    p.hash_algo = NOXTLS_HASH_SHA_256;
    p.counter_bits = 0U;
    CHECK(noxtls_kbkdf_fixed(&p, K, 32U, fixed, 16U, out, 32U) == NOXTLS_RETURN_INVALID_PARAM);
    p.counter_bits = 12U;
    CHECK(noxtls_kbkdf_fixed(&p, K, 32U, fixed, 16U, out, 32U) == NOXTLS_RETURN_INVALID_PARAM);
    p.counter_bits = 8U;
    CHECK(noxtls_kbkdf_fixed(&p, K, 32U, fixed, 16U, out, 0U) == NOXTLS_RETURN_INVALID_PARAM);
    CHECK(noxtls_kbkdf_fixed(&p, K, 0U, fixed, 16U, out, 32U) == NOXTLS_RETURN_INVALID_PARAM);
    CHECK(noxtls_kbkdf_fixed(NULL, K, 32U, fixed, 16U, out, 32U) == NOXTLS_RETURN_NULL);
    {
        static uint8_t big[255U * 32U + 1U];
        CHECK_RC(noxtls_kbkdf_fixed(&p, K, 32U, fixed, 16U, big, 255U * 32U));
        CHECK(noxtls_kbkdf_fixed(&p, K, 32U, fixed, 16U, big, 255U * 32U + 1U) == NOXTLS_RETURN_INVALID_PARAM);
    }
    p.hash_algo = NOXTLS_HASH_MD5;
    CHECK(noxtls_kbkdf_fixed(&p, K, 32U, fixed, 16U, out, 32U) == NOXTLS_RETURN_INVALID_ALGORITHM);
    p.prf = 9U;
    CHECK(noxtls_kbkdf_fixed(&p, K, 32U, fixed, 16U, out, 32U) == NOXTLS_RETURN_INVALID_ALGORITHM);
}
#endif

#if NOXTLS_FEATURE_SP800_56C
static void test_56c(void)
{
    noxtls_kbkdf_params_t p = { NOXTLS_KBKDF_MODE_COUNTER, NOXTLS_KBKDF_PRF_HMAC, NOXTLS_HASH_SHA_256, 32U, NULL, 0U };
    uint8_t out[48];

    CHECK_RC(noxtls_sp800_56c_self_test());
    CHECK_RC(noxtls_sp800_56c_one_step_hash(NOXTLS_HASH_SHA_256, Z, 32U, info, 10U, out, 48U));
    CHECK(hex_eq(out, "80953fde9ef025e83ea78596f383afb2202bb7cfa1f80ce507d35b7d372e9099d679be0515429aa6628d232ea037724b"));
#if NOXTLS_FEATURE_SHA384
    CHECK_RC(noxtls_sp800_56c_one_step_hmac(NOXTLS_HASH_SHA_384, salt, 16U, Z, 32U, info, 10U, out, 48U));
    CHECK(hex_eq(out, "3dd861f0065e4eb203620e16c21889292ccdcc218fb244ad3432190a838e37c61a5db607d61a5cba8ac6f72582792ccd"));
#endif
    CHECK_RC(noxtls_sp800_56c_one_step_hmac(NOXTLS_HASH_SHA_256, NULL, 0U, Z, 32U, info, 10U, out, 48U));
    CHECK(hex_eq(out, "6ae9c4db3d413af22fcef6c0a8bf92732664bf7458b5d99fb878b66b294afb0bb7695e95b6d34daa77eb6632e9e63ae2"));
    CHECK_RC(noxtls_sp800_56c_two_step(&p, salt, 16U, Z, 32U, info, 10U, out, 48U));
    CHECK(hex_eq(out, "3160ddff37b68a70ca9efbdb8c1b75fd92f25cdb4ffa4ccd67494bea6a23afc2ad541b1f59917463d04a571bbdb09070"));
#if NOXTLS_FEATURE_AES_CMAC
    p.prf = NOXTLS_KBKDF_PRF_AES_CMAC;
    CHECK_RC(noxtls_sp800_56c_two_step(&p, salt, 16U, Z, 32U, info, 10U, out, 48U));
    CHECK(hex_eq(out, "0fe34414abe88e2db540cf9c81c79e3ef704f072b3103ca856694091f251d0b882d2d248231049f1a972486656a95cca"));
#endif
    CHECK(noxtls_sp800_56c_one_step_hash(NOXTLS_HASH_MD5, Z, 32U, info, 10U, out, 16U) ==
          NOXTLS_RETURN_INVALID_ALGORITHM);
    CHECK(noxtls_sp800_56c_one_step_hash(NOXTLS_HASH_SHA_256, Z, 0U, info, 10U, out, 16U) ==
          NOXTLS_RETURN_INVALID_PARAM);
    CHECK(noxtls_sp800_56c_one_step_hmac(NOXTLS_HASH_SHA_256, NULL, 1U, Z, 32U, info, 10U, out, 16U) ==
          NOXTLS_RETURN_NULL);
}
#endif

#if NOXTLS_FEATURE_X963KDF
static void test_x963(void)
{
    uint8_t out[48];

    CHECK_RC(noxtls_x963_kdf_self_test());
    CHECK_RC(noxtls_x963_kdf(NOXTLS_HASH_SHA_256, Z, 32U, info, 10U, out, 48U));
    CHECK(hex_eq(out, "66c5af59ee77c83679c84300af489a3aeeb18a8a824688fefe4c7fe6baba3c80d0ac20a4f5ee44314568949b374e6d12"));
    CHECK(noxtls_x963_kdf(NOXTLS_HASH_SHA_256, Z, 32U, NULL, 1U, out, 48U) == NOXTLS_RETURN_NULL);
    CHECK(noxtls_x963_kdf(NOXTLS_HASH_SHA_256, Z, 32U, NULL, 0U, out, 0U) == NOXTLS_RETURN_INVALID_PARAM);
}
#endif

int main(void)
{
    uint32_t i;

    for(i = 0; i < 32U; i++) {
        K[i] = (uint8_t)i;
        Z[i] = (uint8_t)(0x30U + i);
    }
    for(i = 0; i < 16U; i++) salt[i] = (uint8_t)(0x50U + i);
#if NOXTLS_FEATURE_SP800_108
    test_kbkdf();
#endif
#if NOXTLS_FEATURE_SP800_56C
    test_56c();
#endif
#if NOXTLS_FEATURE_X963KDF
    test_x963();
#endif
    return gap_report("kbkdf_test");
}
