/* HPKE: RFC 9180 appendix A vectors plus receiver vectors from independent implementations. */
#include "gap_test.h"
#include "pkc/hpke/noxtls_hpke.h"
#include "pkc/hpke/noxtls_hpke_internal.h"
#if NOXTLS_FEATURE_X25519
#include "pkc/x25519/noxtls_x25519.h"
#endif
#include "hpke_vectors.h"
#include "hpke_auth_vectors.h"
#include <stdlib.h>
#include "noxtls_memory.h"

typedef struct {
    uint16_t kem;
    uint8_t psk;
    const char *ikm_e;
    const char *ikm_r;
    const char *pk_r;
    const char *enc;
    const char *ct0;
} rfc_vector_t;

#define RFC_INFO "4f6465206f6e2061204772656369616e2055726e"
#define RFC_PT "4265617574792069732074727574682c20747275746820626561757479"
#define RFC_AAD "436f756e742d30"
#define RFC_PSK "0247fd33b913760fa1fa51e1892d9f307fbe65eb171e8132c2af18555a738b82"
#define RFC_PSK_ID "456e6e796e20447572696e206172616e204d6f726961"

/* RFC 9180 A.1.1, A.1.2 and A.3.1 (all HKDF-SHA256 / AES-128-GCM). */
static const rfc_vector_t rfc_vectors[] = {
    { NOXTLS_HPKE_KEM_X25519_HKDF_SHA256, 0U,
      "7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234",
      "6db9df30aa07dd42ee5e8181afdb977e538f5e1fec8a06223f33f7013e525037",
      "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d",
      "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
      "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a" },
    { NOXTLS_HPKE_KEM_X25519_HKDF_SHA256, 1U,
      "78628c354e46f3e169bd231be7b2ff1c77aa302460a26dbfa15515684c00130b",
      "d4a09d09f575fef425905d2ab396c1449141463f698f8efdb7accfaff8995098",
      "9fed7e8c17387560e92cc6462a68049657246a09bfa8ade7aefe589672016366",
      "0ad0950d9fb9588e59690b74f1237ecdf1d775cd60be2eca57af5a4b0471c91b",
      "e52c6fed7f758d0cf7145689f21bc1be6ec9ea097fef4e959440012f4feb73fb611b946199e681f4cfc34db8ea" },
    { NOXTLS_HPKE_KEM_P256_HKDF_SHA256, 0U,
      "4270e54ffd08d79d5928020af4686d8f6b7d35dbe470265f1f5aa22816ce860e",
      "668b37171f1072f3cf12ea8a236a45df23fc13b82af3609ad1e354f6ef817550",
      "04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a826a779b4cf969b8a0e539c7f62fb3d30a"
      "d6aa8f80e30f1d128aafd68a2ce72ea0",
      "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be"
      "863c403ce65c9bfcb9382657222d18c4",
      "5ad590bb8baa577f8619db35a36311226a896e7342a6d836d8b7bcd2f20b6c7f9076ac232e3ab2523f39513434" }
};

static int kem_available(uint16_t kem)
{
    uint8_t sk[32];
    uint8_t pk[65];
    uint32_t len = sizeof(pk);
    return noxtls_hpke_keygen(kem, sk, pk, &len) != NOXTLS_RETURN_NOT_SUPPORTED;
}

static void test_rfc_vectors(void)
{
    size_t v;

    for(v = 0; v < sizeof(rfc_vectors) / sizeof(rfc_vectors[0]); v++) {
        const rfc_vector_t *t = &rfc_vectors[v];
        noxtls_hpke_suite_t suite = { 0, NOXTLS_HPKE_KDF_HKDF_SHA256, NOXTLS_HPKE_AEAD_AES_128_GCM };
        noxtls_hpke_ctx_t s;
        noxtls_hpke_ctx_t r;
        uint8_t ikm_e[32], ikm_r[32], sk_r[32], pk_r[65], pk_expect[65], enc[65];
        uint8_t info[32], psk[32], psk_id[32], pt[32], aad[16], ct[64], back[64];
        uint32_t pk_len = sizeof(pk_r), enc_len = sizeof(enc), ct_len = sizeof(ct), back_len = sizeof(back);
        uint32_t info_len = unhex(RFC_INFO, info);
        uint32_t pt_len = unhex(RFC_PT, pt);
        uint32_t aad_len = unhex(RFC_AAD, aad);
        uint32_t psk_len = t->psk ? unhex(RFC_PSK, psk) : 0U;
        uint32_t psk_id_len = t->psk ? unhex(RFC_PSK_ID, psk_id) : 0U;

        suite.kem_id = t->kem;
        if(!kem_available(t->kem)) continue;
        (void)unhex(t->ikm_e, ikm_e);
        (void)unhex(t->ikm_r, ikm_r);
        (void)unhex(t->pk_r, pk_expect);
        CHECK_RC(noxtls_hpke_derive_keypair(t->kem, ikm_r, 32U, sk_r, pk_r, &pk_len));
        CHECK(memcmp(pk_r, pk_expect, pk_len) == 0);
        CHECK_RC(noxtls_hpke_setup_sender_kat(&s, &suite, pk_r, pk_len, info, info_len,
                                              t->psk ? psk : NULL, psk_len, t->psk ? psk_id : NULL, psk_id_len,
                                              ikm_e, 32U, enc, &enc_len));
        CHECK(enc_len == pk_len && hex_eq(enc, t->enc));
        CHECK_RC(noxtls_hpke_seal(&s, aad, aad_len, pt, pt_len, ct, &ct_len));
        CHECK(ct_len == pt_len + 16U && hex_eq(ct, t->ct0));
        if(t->psk) {
            CHECK_RC(noxtls_hpke_setup_psk_receiver(&r, &suite, enc, enc_len, sk_r, info, info_len,
                                                    psk, psk_len, psk_id, psk_id_len));
        } else {
            CHECK_RC(noxtls_hpke_setup_base_receiver(&r, &suite, enc, enc_len, sk_r, info, info_len));
        }
        CHECK_RC(noxtls_hpke_open(&r, aad, aad_len, ct, ct_len, back, &back_len));
        CHECK(back_len == pt_len && memcmp(back, pt, pt_len) == 0);
    }
}

static void test_interop_vectors(void)
{
    static const uint8_t info[] = "noxtls hpke interop";
    static const uint8_t psk_id[] = "test psk id";
    static const uint8_t ec[] = "exporter context";
    static const char msg0[] = "first message";
    static const char msg1[] = "second message, somewhat longer than the first one";
    uint8_t psk[32];
    size_t v;
    uint32_t i;
    uint32_t ran = 0;

    for(i = 0; i < 32U; i++) psk[i] = (uint8_t)(0x80U + i);
    for(v = 0; v < sizeof(hpke_vectors) / sizeof(hpke_vectors[0]); v++) {
        const hpke_vector_t *t = &hpke_vectors[v];
        noxtls_hpke_suite_t suite = { t->kem, t->kdf, t->aead };
        noxtls_hpke_ctx_t r;
        uint8_t sk[32], enc[65], ct[96], pt[96], exported[48];
        uint32_t enc_len = unhex(t->enc, enc);
        uint32_t ct_len, pt_len;
        noxtls_return_t rc;

        (void)unhex(t->sk, sk);
        if(t->psk) {
            rc = noxtls_hpke_setup_psk_receiver(&r, &suite, enc, enc_len, sk, info, 19U, psk, 32U, psk_id, 11U);
        } else {
            rc = noxtls_hpke_setup_base_receiver(&r, &suite, enc, enc_len, sk, info, 19U);
        }
        if(rc == NOXTLS_RETURN_NOT_SUPPORTED) continue;
        CHECK_RC(rc);
        ran++;
        ct_len = unhex(t->ct0, ct);
        pt_len = sizeof(pt);
        CHECK_RC(noxtls_hpke_open(&r, (const uint8_t *)"aad-0", 5U, ct, ct_len, pt, &pt_len));
        CHECK(pt_len == strlen(msg0) && memcmp(pt, msg0, pt_len) == 0);
        ct_len = unhex(t->ct1, ct);
        /* A forged message is rejected and does not advance the sequence number. */
        ct[0] ^= 1U;
        pt_len = sizeof(pt);
        CHECK(noxtls_hpke_open(&r, NULL, 0U, ct, ct_len, pt, &pt_len) == NOXTLS_RETURN_BAD_DATA);
        ct[0] ^= 1U;
        pt_len = sizeof(pt);
        CHECK_RC(noxtls_hpke_open(&r, NULL, 0U, ct, ct_len, pt, &pt_len));
        CHECK(pt_len == strlen(msg1) && memcmp(pt, msg1, pt_len) == 0);
        CHECK_RC(noxtls_hpke_export(&r, ec, 16U, exported, 48U));
        CHECK(hex_eq(exported, t->exported));
    }
    CHECK(ran != 0U);
}

static void test_roundtrip_and_errors(void)
{
    static const uint16_t kems[] = { NOXTLS_HPKE_KEM_X25519_HKDF_SHA256, NOXTLS_HPKE_KEM_P256_HKDF_SHA256 };
    size_t k;

    CHECK(noxtls_hpke_self_test() == NOXTLS_RETURN_SUCCESS || noxtls_hpke_self_test() == NOXTLS_RETURN_NOT_SUPPORTED);
    for(k = 0; k < 2U; k++) {
        noxtls_hpke_suite_t suite = { 0, NOXTLS_HPKE_KDF_HKDF_SHA256, NOXTLS_HPKE_AEAD_AES_256_GCM };
        noxtls_hpke_ctx_t s, r;
        uint8_t sk[32], pk[65], enc[65], psk[32] = { 1 }, ct[64], pt[64], a[32], b[32];
        uint32_t pk_len = sizeof(pk), enc_len = sizeof(enc), ct_len = sizeof(ct), pt_len = sizeof(pt);

        suite.kem_id = kems[k];
        if(!kem_available(kems[k])) continue;
        CHECK_RC(noxtls_hpke_keygen(suite.kem_id, sk, pk, &pk_len));
        CHECK_RC(noxtls_hpke_setup_base_sender(&s, &suite, pk, pk_len, NULL, 0U, enc, &enc_len));
        CHECK_RC(noxtls_hpke_setup_base_receiver(&r, &suite, enc, enc_len, sk, NULL, 0U));
        CHECK_RC(noxtls_hpke_seal(&s, NULL, 0U, NULL, 0U, ct, &ct_len));
        CHECK(ct_len == 16U);
        CHECK_RC(noxtls_hpke_open(&r, NULL, 0U, ct, ct_len, pt, &pt_len));
        CHECK(pt_len == 0U);
        CHECK_RC(noxtls_hpke_export(&s, NULL, 0U, a, 32U));
        CHECK_RC(noxtls_hpke_export(&r, NULL, 0U, b, 32U));
        CHECK(memcmp(a, b, 32U) == 0);

        /* Role and state checks. */
        ct_len = sizeof(ct);
        CHECK(noxtls_hpke_seal(&r, NULL, 0U, pk, 1U, ct, &ct_len) == NOXTLS_RETURN_BAD_STATE);
        pt_len = sizeof(pt);
        CHECK(noxtls_hpke_open(&s, NULL, 0U, ct, 16U, pt, &pt_len) == NOXTLS_RETURN_BAD_STATE);
        CHECK(noxtls_hpke_open(&r, NULL, 0U, ct, 15U, pt, &pt_len) == NOXTLS_RETURN_BAD_DATA);
        ct_len = 16U;
        CHECK(noxtls_hpke_seal(&s, NULL, 0U, pk, 1U, ct, &ct_len) == NOXTLS_RETURN_BUFFER_TOO_SMALL && ct_len == 17U);
        CHECK(noxtls_hpke_export(&s, NULL, 0U, a, 0U) == NOXTLS_RETURN_INVALID_PARAM);
        CHECK_RC(noxtls_hpke_free(&s));
        CHECK(noxtls_hpke_export(&s, NULL, 0U, a, 32U) == NOXTLS_RETURN_BAD_STATE);

        /* Invalid inputs. */
        enc_len = sizeof(enc);
        CHECK(noxtls_hpke_setup_base_sender(&s, &suite, pk, pk_len - 1U, NULL, 0U, enc, &enc_len) ==
              NOXTLS_RETURN_INVALID_PARAM);
        CHECK(noxtls_hpke_setup_psk_sender(&s, &suite, pk, pk_len, NULL, 0U, psk, 31U, psk, 4U, enc, &enc_len) ==
              NOXTLS_RETURN_INVALID_PARAM);
        CHECK(noxtls_hpke_setup_psk_sender(&s, &suite, pk, pk_len, NULL, 0U, psk, 32U, psk, 0U, enc, &enc_len) ==
              NOXTLS_RETURN_INVALID_PARAM);
        enc_len = pk_len - 1U;
        CHECK(noxtls_hpke_setup_base_sender(&s, &suite, pk, pk_len, NULL, 0U, enc, &enc_len) ==
              NOXTLS_RETURN_BUFFER_TOO_SMALL && enc_len == pk_len);
        /* Low-order (X25519) or off-curve (P-256) recipient key. */
        memset(pk, 0, sizeof(pk));
        if(suite.kem_id == NOXTLS_HPKE_KEM_P256_HKDF_SHA256) pk[0] = 0x04U;
        enc_len = sizeof(enc);
        CHECK(noxtls_hpke_setup_base_sender(&s, &suite, pk, pk_len, NULL, 0U, enc, &enc_len) !=
              NOXTLS_RETURN_SUCCESS);
        suite.aead_id = 0x9999U;
        CHECK(noxtls_hpke_setup_base_sender(&s, &suite, pk, pk_len, NULL, 0U, enc, &enc_len) ==
              NOXTLS_RETURN_NOT_SUPPORTED);
    }
    {
        uint8_t sk[32], pk[65];
        uint32_t len = sizeof(pk);
        CHECK(noxtls_hpke_keygen(0x0012U, sk, pk, &len) == NOXTLS_RETURN_NOT_SUPPORTED);
    }
}

/* RFC 9180 A.1.3.1 (Auth) and A.1.4.1 (AuthPSK), sequence numbers 0 and 1:
 * X25519, HKDF-SHA256, AES-128-GCM. */
typedef struct { uint8_t psk; const char *sk_r; const char *sk_s; const char *enc; const char *ct0; const char *ct1; } rfc_auth_vector_t;
static const rfc_auth_vector_t rfc_auth_vectors[] = {
    { 0U,
      "fdea67cf831f1ca98d8e27b1f6abeb5b7745e9d35348b80fa407ff6958f9137e",
      "dc4a146313cce60a278a5323d321f051c5707e9c45ba21a3479fecdf76fc69dd",
      "23fb952571a14a25e3d678140cd0e5eb47a0961bb18afcf85896e5453c312e76",
      "5fd92cc9d46dbf8943e72a07e42f363ed5f721212cd90bcfd072bfd9f44e06b80fd17824947496e21b680c141b",
      "d3736bb256c19bfa93d79e8f80b7971262cb7c887e35c26370cfed62254369a1b52e3d505b79dd699f002bc8ed" },
    { 1U,
      "cb29a95649dc5656c2d054c1aa0d3df0493155e9d5da6d7e344ed8b6a64a9423",
      "fc1c87d2f3832adb178b431fce2ac77c7ca2fd680f3406c77b5ecdf818b119f4",
      "820818d3c23993492cc5623ab437a48a0a7ca3e9639c140fe1e33811eb844b7c",
      "a84c64df1e11d8fd11450039d4fe64ff0c8a99fca0bd72c2d4c3e0400bc14a40f27e45e141a24001697737533e",
      "4d19303b848f424fc3c3beca249b2c6de0a34083b8e909b6aa4c3688505c05ffe0c8f57a0a4c5ab9da127435d9" }
};

/* Public key of an HPKE private key, through the sender's own encoding. */
static uint32_t auth_public(uint16_t kem, const uint8_t *sk, uint8_t *pk)
{
#if NOXTLS_FEATURE_X25519
    if(kem == NOXTLS_HPKE_KEM_X25519_HKDF_SHA256) {
        return (noxtls_x25519_public_key(sk, pk) == NOXTLS_RETURN_SUCCESS) ? 32U : 0U;
    }
#endif
    (void)kem;
    (void)sk;
    (void)pk;
    return 0U;
}

static noxtls_return_t auth_receiver(noxtls_hpke_ctx_t *r, const noxtls_hpke_suite_t *suite, int use_psk,
                                     const uint8_t *enc, uint32_t enc_len, const uint8_t *sk_r,
                                     const uint8_t *info, uint32_t info_len, const uint8_t *psk,
                                     const uint8_t *psk_id, uint32_t psk_id_len,
                                     const uint8_t *pk_s, uint32_t pk_s_len)
{
    if(use_psk != 0) {
        return noxtls_hpke_setup_auth_psk_receiver(r, suite, enc, enc_len, sk_r, info, info_len, psk, 32U,
                                                   psk_id, psk_id_len, pk_s, pk_s_len);
    }
    return noxtls_hpke_setup_auth_receiver(r, suite, enc, enc_len, sk_r, info, info_len, pk_s, pk_s_len);
}

static void test_rfc_auth_vectors(void)
{
    size_t v;

    if(!kem_available(NOXTLS_HPKE_KEM_X25519_HKDF_SHA256)) return;
    for(v = 0; v < sizeof(rfc_auth_vectors) / sizeof(rfc_auth_vectors[0]); v++) {
        const rfc_auth_vector_t *t = &rfc_auth_vectors[v];
        const noxtls_hpke_suite_t suite = { NOXTLS_HPKE_KEM_X25519_HKDF_SHA256, NOXTLS_HPKE_KDF_HKDF_SHA256,
                                            NOXTLS_HPKE_AEAD_AES_128_GCM };
        noxtls_hpke_ctx_t r;
        uint8_t sk_r[32], sk_s[32], pk_s[65], enc[65], info[32], psk[32], psk_id[32], pt[32], out[64], ct[64];
        uint32_t enc_len = unhex(t->enc, enc);
        uint32_t info_len = unhex(RFC_INFO, info);
        uint32_t pt_len = unhex(RFC_PT, pt);
        uint32_t psk_id_len = unhex(RFC_PSK_ID, psk_id);
        uint32_t ct_len, out_len, pk_s_len;
        noxtls_return_t rc;

        (void)unhex(RFC_PSK, psk);
        (void)unhex(t->sk_r, sk_r);
        (void)unhex(t->sk_s, sk_s);
        pk_s_len = auth_public(suite.kem_id, sk_s, pk_s);
        rc = auth_receiver(&r, &suite, t->psk, enc, enc_len, sk_r, info, info_len, psk, psk_id, psk_id_len,
                           pk_s, pk_s_len);
        if(rc == NOXTLS_RETURN_NOT_SUPPORTED) continue;
        CHECK_RC(rc);
        ct_len = unhex(t->ct0, ct);
        out_len = sizeof(out);
        CHECK_RC(noxtls_hpke_open(&r, (const uint8_t *)"Count-0", 7U, ct, ct_len, out, &out_len));
        CHECK(out_len == pt_len && memcmp(out, pt, pt_len) == 0);
        ct_len = unhex(t->ct1, ct);
        out_len = sizeof(out);
        CHECK_RC(noxtls_hpke_open(&r, (const uint8_t *)"Count-1", 7U, ct, ct_len, out, &out_len));
        CHECK(out_len == pt_len && memcmp(out, pt, pt_len) == 0);
    }
}

/* Receiver vectors of the other suites, then a sender of ours against the same
 * receiver keys, a wrong sender key and argument checks. */
static void test_auth_interop_and_errors(void)
{
    static const uint8_t info[] = "noxtls hpke interop";
    static const uint8_t psk_id[] = "test psk id";
    static const char msg0[] = "first message";
    static const char msg1[] = "second message, somewhat longer than the first one";
    uint8_t psk[32];
    uint32_t i;
    uint32_t ran = 0U;
    size_t v;

    for(i = 0; i < 32U; i++) psk[i] = (uint8_t)(0x80U + i);
    for(v = 0; v < sizeof(hpke_auth_vectors) / sizeof(hpke_auth_vectors[0]); v++) {
        const hpke_auth_vector_t *t = &hpke_auth_vectors[v];
        const noxtls_hpke_suite_t suite = { t->kem, NOXTLS_HPKE_KDF_HKDF_SHA256, t->aead };
        noxtls_hpke_ctx_t s;
        noxtls_hpke_ctx_t r;
        uint8_t sk_r[32], sk_s[32], pk_r[65], pk_s[65], enc[65], ct[96], pt[96], other_sk[32], other_pk[65];
        uint32_t enc_len = unhex(t->enc, enc);
        uint32_t pk_s_len = unhex(t->pk_s, pk_s);
        uint32_t ct_len, pt_len, len, pk_r_len, other_len = sizeof(other_pk);
        noxtls_return_t rc;

        if(!kem_available(t->kem)) continue;
        (void)unhex(t->sk_r, sk_r);
        (void)unhex(t->sk_s, sk_s);
        rc = auth_receiver(&r, &suite, t->psk, enc, enc_len, sk_r, info, 19U, psk, psk_id, 11U, pk_s, pk_s_len);
        if(rc == NOXTLS_RETURN_NOT_SUPPORTED) continue;
        CHECK_RC(rc);
        ran++;
        ct_len = unhex(t->ct0, ct);
        pt_len = sizeof(pt);
        CHECK_RC(noxtls_hpke_open(&r, (const uint8_t *)"aad-0", 5U, ct, ct_len, pt, &pt_len));
        CHECK(pt_len == strlen(msg0) && memcmp(pt, msg0, pt_len) == 0);
        ct_len = unhex(t->ct1, ct);
        pt_len = sizeof(pt);
        CHECK_RC(noxtls_hpke_open(&r, NULL, 0U, ct, ct_len, pt, &pt_len));
        CHECK(pt_len == strlen(msg1) && memcmp(pt, msg1, pt_len) == 0);

        /* Our sender to the same recipient. */
        CHECK_RC(noxtls_hpke_keygen(t->kem, other_sk, other_pk, &other_len));
        pk_r_len = sizeof(pk_r);
        CHECK_RC(noxtls_hpke_keygen(t->kem, sk_r, pk_r, &pk_r_len)); /* a fresh recipient */
        len = sizeof(enc);
        if(t->psk) {
            CHECK_RC(noxtls_hpke_setup_auth_psk_sender(&s, &suite, pk_r, pk_r_len, info, 19U, psk, 32U, psk_id,
                                                       11U, sk_s, enc, &len));
        } else {
            CHECK_RC(noxtls_hpke_setup_auth_sender(&s, &suite, pk_r, pk_r_len, info, 19U, sk_s, enc, &len));
        }
        ct_len = sizeof(ct);
        CHECK_RC(noxtls_hpke_seal(&s, NULL, 0U, (const uint8_t *)msg0, (uint32_t)strlen(msg0), ct, &ct_len));
        CHECK_RC(auth_receiver(&r, &suite, t->psk, enc, len, sk_r, info, 19U, psk, psk_id, 11U, pk_s, pk_s_len));
        pt_len = sizeof(pt);
        CHECK_RC(noxtls_hpke_open(&r, NULL, 0U, ct, ct_len, pt, &pt_len));
        CHECK(pt_len == strlen(msg0) && memcmp(pt, msg0, pt_len) == 0);
        /* Another sender's public key does not open the message. */
        CHECK_RC(auth_receiver(&r, &suite, t->psk, enc, len, sk_r, info, 19U, psk, psk_id, 11U,
                               other_pk, other_len));
        pt_len = sizeof(pt);
        CHECK(noxtls_hpke_open(&r, NULL, 0U, ct, ct_len, pt, &pt_len) == NOXTLS_RETURN_BAD_DATA);
        /* Missing or truncated sender key, short PSK. */
        CHECK(noxtls_hpke_setup_auth_receiver(&r, &suite, enc, len, sk_r, info, 19U, NULL, 0U)
              == NOXTLS_RETURN_NULL);
        CHECK(noxtls_hpke_setup_auth_receiver(&r, &suite, enc, len, sk_r, info, 19U, pk_s, pk_s_len - 1U)
              == NOXTLS_RETURN_INVALID_PARAM);
        len = sizeof(enc);
        CHECK(noxtls_hpke_setup_auth_sender(&s, &suite, pk_r, pk_r_len, info, 19U, NULL, enc, &len)
              == NOXTLS_RETURN_NULL);
        CHECK(noxtls_hpke_setup_auth_psk_sender(&s, &suite, pk_r, pk_r_len, info, 19U, psk, 31U, psk_id, 11U,
                                                sk_s, enc, &len) == NOXTLS_RETURN_INVALID_PARAM);
    }
    if(kem_available(NOXTLS_HPKE_KEM_X25519_HKDF_SHA256) || kem_available(NOXTLS_HPKE_KEM_P256_HKDF_SHA256)) {
        CHECK(ran != 0U);
    }
}

#if NOXTLS_FEATURE_ECC && !NOXTLS_CONFIG_STATIC_MEMORY && !NOXTLS_USE_STATIC_BUFFERS
static uint32_t s_alloc_count;
static uint32_t s_alloc_refuse;

static void *refuse_once_calloc(size_t n, size_t size)
{
    s_alloc_count++;
    return (s_alloc_count == s_alloc_refuse) ? NULL : calloc(n, size);
}

/* One refused allocation must give an error, never another key pair (issue 225). */
static void test_derive_keypair_allocation_failure(void)
{
    uint8_t ikm[32], sk[32], pk[65], sk_ref[32], pk_ref[65];
    uint32_t len = sizeof(pk_ref);
    uint32_t k;

    if(!kem_available(NOXTLS_HPKE_KEM_P256_HKDF_SHA256)) {
        return;
    }
    memset(ikm, 0x5a, sizeof(ikm));
    CHECK_RC(noxtls_hpke_derive_keypair(NOXTLS_HPKE_KEM_P256_HKDF_SHA256, ikm, 32U, sk_ref, pk_ref, &len));
    CHECK_RC(noxtls_platform_set_allocator(refuse_once_calloc, free));
    for(k = 1U; k <= 64U; k++) {
        s_alloc_count = 0U;
        s_alloc_refuse = k;
        len = sizeof(pk);
        if(noxtls_hpke_derive_keypair(NOXTLS_HPKE_KEM_P256_HKDF_SHA256, ikm, 32U, sk, pk, &len) ==
           NOXTLS_RETURN_SUCCESS) {
            CHECK(memcmp(sk, sk_ref, 32U) == 0);
            CHECK(memcmp(pk, pk_ref, 65U) == 0);
        }
    }
    CHECK_RC(noxtls_platform_set_allocator(NULL, NULL));
}
#endif

int main(void)
{
#if NOXTLS_FEATURE_ECC && !NOXTLS_CONFIG_STATIC_MEMORY && !NOXTLS_USE_STATIC_BUFFERS
    test_derive_keypair_allocation_failure();
#endif
    test_rfc_vectors();
    test_interop_vectors();
    test_roundtrip_and_errors();
    test_rfc_auth_vectors();
    test_auth_interop_and_errors();
    return gap_report("hpke_test");
}
