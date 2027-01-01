/* Public TLS 1.2 PRF. SHA-256 and SHA-384 vectors widely used for RFC 5246 (IETF TLS list). */
#include "gap_test.h"
#include "tls/noxtls_tls_kdf.h"

static void check_prf(noxtls_hash_algos_t algo, const char *secret_hex, const char *seed_hex,
                      uint32_t out_len, const char *expect)
{
    uint8_t secret[16];
    uint8_t seed[16];
    uint8_t out[160];

    (void)unhex(secret_hex, secret);
    (void)unhex(seed_hex, seed);
    CHECK_RC(noxtls_tls12_prf(algo, secret, 16U, (const uint8_t *)"test label", 10U, seed, 16U, out, out_len));
    CHECK(hex_eq(out, expect));
}

int main(void)
{
    uint8_t key[16] = { 0 };
    uint8_t out[16];

    check_prf(NOXTLS_HASH_SHA_256, "9bbe436ba940f017b17652849a71db35", "a0ba9f936cda311827a6f796ffd5198c", 100U,
              "e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a6b301791e90d35c9c9a46b4e14baf9af"
              "0fa022f7077def17abfd3797c0564bab4fbc91666e9def9b97fce34f796789baa48082d122ee42c5a72e5a5110fff701"
              "87347b66");
#if NOXTLS_FEATURE_SHA384
    check_prf(NOXTLS_HASH_SHA_384, "b80b733d6ceefcdc71566ea48e5567df", "cd665cf6a8447dd6ff8b27555edb7465", 148U,
              "7b0c18e9ced410ed1804f2cfa34a336a1c14dffb4900bb5fd7942107e81c83cde9ca0faa60be9fe34f82b1233c9146a0"
              "e534cb400fed2700884f9dc236f80edd8bfa961144c9e8d792eca722a7b32fc3d416d473ebc2c5fd4abfdad05d918425"
              "9b5bf8cd4d90fa0d31e2dec479e4f1a26066f2eea9a69236a3e52655c9e9aee691c8f3a26854308d5eaa3be85e099070"
              "3d73e56f");
#endif
    CHECK(noxtls_tls12_prf(NOXTLS_HASH_SHA1, key, 16U, NULL, 0U, key, 16U, out, 16U) ==
          NOXTLS_RETURN_INVALID_ALGORITHM);
    CHECK(noxtls_tls12_prf(NOXTLS_HASH_SHA_256, key, 16U, NULL, 0U, key, 16U, out, 0U) ==
          NOXTLS_RETURN_INVALID_PARAM);
    CHECK(noxtls_tls12_prf(NOXTLS_HASH_SHA_256, NULL, 16U, NULL, 0U, key, 16U, out, 16U) == NOXTLS_RETURN_NULL);
    return gap_report("tls12_prf_test");
}
