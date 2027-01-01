/* ECIES: independent known-answer vectors, round trips and rejection of bad input. */
#include "gap_test.h"
#include "pkc/ecies/noxtls_ecies.h"
#include "pkc/ecies/noxtls_ecies_internal.h"
#include "ecies_vectors.h"

static int curve_available(uint8_t curve)
{
    return (noxtls_ecies_overhead(curve) != 0U) ? 1 : 0;
}

static void test_vectors(void)
{
    size_t v;

    for(v = 0; v < sizeof(ecies_vectors) / sizeof(ecies_vectors[0]); v++) {
        const ecies_vector_t *t = &ecies_vectors[v];
        uint8_t sk_r[32], pk_r[65], sk_e[32], pk_e[65], info[64], aad[64], pt[128], out[256], back[128];
        uint32_t pk_len, info_len, aad_len, pt_len, out_len = sizeof(out), back_len = sizeof(back);

        if(!curve_available(t->curve)) continue;
        (void)unhex(t->sk_r, sk_r);
        pk_len = unhex(t->pk_r, pk_r);
        (void)unhex(t->sk_e, sk_e);
        (void)unhex(t->pk_e, pk_e);
        info_len = unhex(t->info, info);
        aad_len = unhex(t->aad, aad);
        pt_len = unhex(t->pt, pt);
        CHECK_RC(noxtls_ecies_encrypt_kat(t->curve, t->aead, pk_r, pk_len, sk_e, pk_e, info, info_len,
                                          aad, aad_len, pt, pt_len, out, &out_len));
        CHECK(out_len == pt_len + noxtls_ecies_overhead(t->curve) && hex_eq(out, t->ct));
        CHECK_RC(noxtls_ecies_decrypt(t->curve, t->aead, sk_r, info, info_len, aad, aad_len,
                                      out, out_len, back, &back_len));
        CHECK(back_len == pt_len && memcmp(back, pt, pt_len) == 0);
    }
}

static void test_roundtrip_and_errors(uint8_t curve)
{
    static const uint8_t msg[40] = { 1U, 2U, 3U };
    static const uint8_t info[3] = { 'a', 'b', 'c' };
    uint8_t sk[32], pk[65], other_sk[32], other_pk[65], out[200], out2[200], back[64];
    uint32_t pk_len = sizeof(pk), other_len = sizeof(other_pk), out_len = sizeof(out), out2_len = sizeof(out2);
    uint32_t back_len;
    uint32_t positions[4];
    uint32_t i;

    if(!curve_available(curve)) return;
    CHECK_RC(noxtls_ecies_keygen(curve, sk, pk, &pk_len));
    CHECK_RC(noxtls_ecies_keygen(curve, other_sk, other_pk, &other_len));
    CHECK_RC(noxtls_ecies_encrypt(curve, NOXTLS_ECIES_AES_256_GCM, pk, pk_len, info, 3U, NULL, 0U,
                                  msg, sizeof(msg), out, &out_len));
    CHECK_RC(noxtls_ecies_encrypt(curve, NOXTLS_ECIES_AES_256_GCM, pk, pk_len, info, 3U, NULL, 0U,
                                  msg, sizeof(msg), out2, &out2_len));
    CHECK(out_len == out2_len && memcmp(out, out2, out_len) != 0); /* fresh ephemeral key */
    back_len = sizeof(back);
    CHECK_RC(noxtls_ecies_decrypt(curve, NOXTLS_ECIES_AES_256_GCM, sk, info, 3U, NULL, 0U,
                                  out, out_len, back, &back_len));
    CHECK(back_len == sizeof(msg) && memcmp(back, msg, sizeof(msg)) == 0);

    /* One flipped bit in the encapsulated key, the ciphertext or the tag. */
    positions[0] = 1U;
    positions[1] = pk_len - 1U;
    positions[2] = pk_len;
    positions[3] = out_len - 1U;
    for(i = 0U; i < 4U; i++) {
        out[positions[i]] ^= 1U;
        back_len = sizeof(back);
        memset(back, 0x5A, sizeof(back));
        CHECK(noxtls_ecies_decrypt(curve, NOXTLS_ECIES_AES_256_GCM, sk, info, 3U, NULL, 0U,
                                   out, out_len, back, &back_len) == NOXTLS_RETURN_BAD_DATA);
        CHECK(back_len == 0U && back[0] == 0U && back[sizeof(msg) - 1U] == 0U);
        out[positions[i]] ^= 1U;
    }
    /* Wrong key, info, AAD or AEAD; truncation. */
    back_len = sizeof(back);
    CHECK(noxtls_ecies_decrypt(curve, NOXTLS_ECIES_AES_256_GCM, other_sk, info, 3U, NULL, 0U,
                               out, out_len, back, &back_len) == NOXTLS_RETURN_BAD_DATA);
    back_len = sizeof(back);
    CHECK(noxtls_ecies_decrypt(curve, NOXTLS_ECIES_AES_256_GCM, sk, info, 2U, NULL, 0U,
                               out, out_len, back, &back_len) == NOXTLS_RETURN_BAD_DATA);
    back_len = sizeof(back);
    CHECK(noxtls_ecies_decrypt(curve, NOXTLS_ECIES_AES_256_GCM, sk, info, 3U, info, 1U,
                               out, out_len, back, &back_len) == NOXTLS_RETURN_BAD_DATA);
    back_len = sizeof(back);
    CHECK(noxtls_ecies_decrypt(curve, NOXTLS_ECIES_AES_128_GCM, sk, info, 3U, NULL, 0U,
                               out, out_len, back, &back_len) == NOXTLS_RETURN_BAD_DATA);
    back_len = sizeof(back);
    CHECK(noxtls_ecies_decrypt(curve, NOXTLS_ECIES_AES_256_GCM, sk, info, 3U, NULL, 0U,
                               out, noxtls_ecies_overhead(curve) - 1U, back, &back_len) == NOXTLS_RETURN_BAD_DATA);
    /* A low-order (X25519) or off-curve (P-256) encapsulated key. */
    memset(out2, 0, pk_len);
    if(curve == NOXTLS_ECIES_CURVE_P256) out2[0] = 4U;
    back_len = sizeof(back);
    CHECK(noxtls_ecies_decrypt(curve, NOXTLS_ECIES_AES_256_GCM, sk, info, 3U, NULL, 0U,
                               out2, out_len, back, &back_len) == NOXTLS_RETURN_BAD_DATA);

    /* Argument and buffer checks. */
    out2_len = 10U;
    CHECK(noxtls_ecies_encrypt(curve, NOXTLS_ECIES_AES_128_GCM, pk, pk_len, NULL, 0U, NULL, 0U,
                               msg, sizeof(msg), out2, &out2_len) == NOXTLS_RETURN_BUFFER_TOO_SMALL);
    CHECK(out2_len == sizeof(msg) + noxtls_ecies_overhead(curve));
    out2_len = sizeof(out2);
    CHECK(noxtls_ecies_encrypt(curve, NOXTLS_ECIES_AES_128_GCM, pk, pk_len - 1U, NULL, 0U, NULL, 0U,
                               msg, sizeof(msg), out2, &out2_len) == NOXTLS_RETURN_INVALID_PARAM);
    CHECK(noxtls_ecies_encrypt(curve, 9U, pk, pk_len, NULL, 0U, NULL, 0U,
                               msg, sizeof(msg), out2, &out2_len) == NOXTLS_RETURN_NOT_SUPPORTED);
    CHECK(noxtls_ecies_encrypt(curve, NOXTLS_ECIES_AES_128_GCM, pk, pk_len, NULL, 1U, NULL, 0U,
                               msg, sizeof(msg), out2, &out2_len) == NOXTLS_RETURN_NULL);
    back_len = 1U;
    CHECK(noxtls_ecies_decrypt(curve, NOXTLS_ECIES_AES_256_GCM, sk, info, 3U, NULL, 0U,
                               out, out_len, back, &back_len) == NOXTLS_RETURN_BUFFER_TOO_SMALL);
    CHECK(back_len == sizeof(msg));
}

int main(void)
{
    test_vectors();
    test_roundtrip_and_errors(NOXTLS_ECIES_CURVE_X25519);
    test_roundtrip_and_errors(NOXTLS_ECIES_CURVE_P256);
    CHECK(noxtls_ecies_overhead(0U) == 0U);
    return gap_report("ecies_test");
}
