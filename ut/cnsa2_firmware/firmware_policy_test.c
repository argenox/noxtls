#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "common/noxtls_ct.h"
#include "pkc/firmware/noxtls_firmware.h"
#if NOXTLS_FEATURE_ML_DSA
#include "pkc/mldsa/noxtls_mldsa.h"
#endif
#if NOXTLS_FEATURE_LMS_HSS
#include "pkc/lms/noxtls_lms.h"
#endif
#if NOXTLS_FEATURE_XMSS
#include "pkc/xmss/noxtls_xmss.h"
#endif

static int s_failures = 0;

#define CHECK(c) do { if(!(c)) { \
    (void)printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
    s_failures++; \
} } while(0)

#if NOXTLS_FEATURE_LMS_HSS
static uint8_t s_lms_private_key[NOXTLS_HSS_PRIVATE_KEY_LEN];
static uint32_t s_lms_workspace[32768U / sizeof(uint32_t)];

static noxtls_return_t persist_lms_key(void *user, const uint8_t *private_key,
                                      uint32_t private_key_len)
{
    uint8_t *stored = (uint8_t *)user;
    if((stored == NULL) || (private_key == NULL) ||
       (private_key_len != NOXTLS_HSS_PRIVATE_KEY_LEN)) {
        return NOXTLS_RETURN_FAILED;
    }
    (void)memcpy(stored, private_key, NOXTLS_HSS_PRIVATE_KEY_LEN);
    return NOXTLS_RETURN_SUCCESS;
}

static void test_lms_signed_manifest_verification(void)
{
    noxtls_hss_params_t params;
    noxtls_hss_key_t signing_key;
    noxtls_firmware_manifest_t manifest;
    noxtls_firmware_verify_ctx_t verify;
    uint8_t public_key[NOXTLS_HSS_MAX_PUBLIC_KEY_LEN];
    uint8_t signature[NOXTLS_LMS_MAX_LMS_SIGNATURE_LEN];
    uint8_t seed[32];
    uint8_t id[16];
    uint8_t wire[NOXTLS_FW_MANIFEST_LEN];
    const uint8_t image[] = { 0x10U, 0x20U, 0x30U, 0x40U, 0x50U };
    uint8_t digest[NOXTLS_FW_IMAGE_DIGEST_LEN];
    noxtls_sha512_ctx_t hash_ctx;
    uint32_t signature_len = 0U;
    uint32_t i;
    uint32_t workspace_len;
    noxtls_return_t rc;

    noxtls_secure_zero(&params, sizeof(params));
    params.format = NOXTLS_LMS_FORMAT_LMS;
    params.levels = 1U;
    params.lms_type[0] = NOXTLS_LMS_TYPE_SHA256_M32_H5;
    params.ots_type[0] = NOXTLS_LMOTS_TYPE_SHA256_N32_W8;
    for(i = 0U; i < (uint32_t)sizeof(seed); i++) {
        seed[i] = (uint8_t)(i + 1U);
    }
    for(i = 0U; i < (uint32_t)sizeof(id); i++) {
        id[i] = (uint8_t)(0x40U + i);
    }
    workspace_len = noxtls_hss_workspace_len(&params, 5U);
    CHECK((workspace_len != 0U) &&
          (workspace_len <= (uint32_t)sizeof(s_lms_workspace)));
    if((workspace_len == 0U) || (workspace_len > (uint32_t)sizeof(s_lms_workspace))) {
        return;
    }

    rc = noxtls_hss_keygen(&params, seed, id, public_key,
                           noxtls_hss_public_key_len(&params),
                           s_lms_private_key, sizeof(s_lms_private_key));
    CHECK(rc == NOXTLS_RETURN_SUCCESS);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return;
    }
    noxtls_secure_zero(&signing_key, sizeof(signing_key));
    rc = noxtls_hss_key_load(&signing_key, s_lms_private_key,
                             sizeof(s_lms_private_key), (uint8_t *)(void *)s_lms_workspace,
                             workspace_len, 5U, 0U, persist_lms_key,
                             s_lms_private_key);
    CHECK(rc == NOXTLS_RETURN_SUCCESS);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return;
    }

    noxtls_secure_zero(&manifest, sizeof(manifest));
    manifest.algorithm = NOXTLS_FW_ALG_LMS;
    manifest.parameter = NOXTLS_LMS_TYPE_SHA256_M32_H5;
    manifest.parameter2 = NOXTLS_LMOTS_TYPE_SHA256_N32_W8;
    manifest.security_version = 1U;
    manifest.image_length = (uint32_t)sizeof(image);
    (void)memset(manifest.product_id, 0x11, sizeof(manifest.product_id));
    (void)memset(manifest.component_id, 0x22, sizeof(manifest.component_id));
    rc = noxtls_sha512_init(&hash_ctx, NOXTLS_HASH_SHA_384);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha512_update(&hash_ctx, image, sizeof(image));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha512_finish(&hash_ctx, digest);
    }
    noxtls_secure_zero(&hash_ctx, sizeof(hash_ctx));
    CHECK(rc == NOXTLS_RETURN_SUCCESS);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_hss_key_free(&signing_key);
        return;
    }
    (void)memcpy(manifest.image_sha384, digest, sizeof(digest));
    rc = noxtls_firmware_manifest_encode(&manifest, wire, sizeof(wire));
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_hss_sign(&signing_key, wire, sizeof(wire), signature,
                             (uint32_t)sizeof(signature), &signature_len);
    }
    CHECK(rc == NOXTLS_RETURN_SUCCESS);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_firmware_verify_init(&verify, &manifest,
                                         manifest.product_id, manifest.component_id,
                                         public_key, noxtls_hss_public_key_len(&params),
                                         signature, signature_len, NULL, 0U);
        CHECK(rc == NOXTLS_RETURN_SUCCESS);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            CHECK(noxtls_firmware_verify_update(&verify, image, sizeof(image)) == NOXTLS_RETURN_SUCCESS);
            CHECK(noxtls_firmware_verify_finish(&verify) == NOXTLS_RETURN_SUCCESS);
        }
        noxtls_firmware_verify_clear(&verify);
    }
    noxtls_hss_key_free(&signing_key);
    noxtls_secure_zero(s_lms_private_key, sizeof(s_lms_private_key));
    noxtls_secure_zero(s_lms_workspace, sizeof(s_lms_workspace));
    noxtls_secure_zero(signature, sizeof(signature));
    noxtls_secure_zero(digest, sizeof(digest));
}
#endif

#if NOXTLS_FEATURE_LMS_HSS
static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24U);
    p[1] = (uint8_t)(v >> 16U);
    p[2] = (uint8_t)(v >> 8U);
    p[3] = (uint8_t)v;
}
#endif

static void base_manifest(noxtls_firmware_manifest_t *m)
{
    uint32_t i;
    noxtls_secure_zero(m, sizeof(*m));
    m->algorithm = NOXTLS_FW_ALG_ML_DSA_87;
    m->parameter = 3U;
    m->security_version = 7U;
    m->image_length = 23U;
    for(i = 0U; i < NOXTLS_FW_ID_LEN; i++) {
        m->product_id[i] = (uint8_t)(i + 1U);
        m->component_id[i] = (uint8_t)(0x80U + i);
    }
}

static void test_manifest_canonical_encoding(void)
{
    noxtls_firmware_manifest_t m;
    noxtls_firmware_manifest_t decoded;
    uint8_t wire[NOXTLS_FW_MANIFEST_LEN];

    base_manifest(&m);
    (void)memset(m.image_sha384, 0x5a, sizeof(m.image_sha384));
    CHECK(noxtls_firmware_manifest_encode(&m, wire, sizeof(wire)) == NOXTLS_RETURN_SUCCESS);
    CHECK(memcmp(wire, "NOXFWC2\0", 8U) == 0);
    CHECK(wire[8] == 1U);
    CHECK(wire[9] == NOXTLS_FW_ALG_ML_DSA_87);
    CHECK(noxtls_firmware_manifest_decode(&decoded, wire, sizeof(wire)) == NOXTLS_RETURN_SUCCESS);
    CHECK(decoded.algorithm == m.algorithm);
    CHECK(decoded.parameter == m.parameter);
    CHECK(decoded.parameter2 == m.parameter2);
    CHECK(decoded.security_version == m.security_version);
    CHECK(decoded.image_length == m.image_length);
    CHECK(memcmp(decoded.product_id, m.product_id, NOXTLS_FW_ID_LEN) == 0);
    CHECK(memcmp(decoded.component_id, m.component_id, NOXTLS_FW_ID_LEN) == 0);
    CHECK(memcmp(decoded.image_sha384, m.image_sha384, NOXTLS_FW_IMAGE_DIGEST_LEN) == 0);
    CHECK(noxtls_firmware_manifest_decode(&decoded, wire, sizeof(wire) - 1U) == NOXTLS_RETURN_INVALID_PARAM);
    wire[10] = 1U;
    CHECK(noxtls_firmware_manifest_decode(&decoded, wire, sizeof(wire)) == NOXTLS_RETURN_BAD_DATA);
    wire[10] = 0U;
    wire[0] ^= 1U;
    CHECK(noxtls_firmware_manifest_decode(&decoded, wire, sizeof(wire)) == NOXTLS_RETURN_BAD_DATA);
}

static void test_algorithm_allow_list(void)
{
    noxtls_firmware_manifest_t m;
    uint8_t public_key[2592U]; /* Largest enabled ML-DSA-87 public key. */

    base_manifest(&m);
    noxtls_secure_zero(public_key, sizeof(public_key));

#if NOXTLS_FEATURE_ML_DSA
    noxtls_return_t rc;
    m.algorithm = NOXTLS_FW_ALG_ML_DSA_87;
    m.parameter = NOXTLS_MLDSA_87;
    rc = noxtls_firmware_policy_check(&m, public_key,
                                      noxtls_mldsa_public_key_len(NOXTLS_MLDSA_87),
                                      noxtls_mldsa_signature_len(NOXTLS_MLDSA_87));
    CHECK(rc == NOXTLS_RETURN_SUCCESS);
    m.parameter = NOXTLS_MLDSA_65;
    CHECK(noxtls_firmware_policy_check(&m, public_key,
                                      noxtls_mldsa_public_key_len(NOXTLS_MLDSA_65),
                                      noxtls_mldsa_signature_len(NOXTLS_MLDSA_65)) != NOXTLS_RETURN_SUCCESS);
#else
    m.algorithm = NOXTLS_FW_ALG_ML_DSA_87;
    m.parameter = 3U;
    CHECK(noxtls_firmware_policy_check(&m, public_key, 2592U, 4627U) != NOXTLS_RETURN_SUCCESS);
#endif

#if NOXTLS_FEATURE_LMS_HSS
    {
        noxtls_hss_params_t params;
        m.algorithm = NOXTLS_FW_ALG_LMS;
        m.parameter = NOXTLS_LMS_TYPE_SHA256_M32_H5;
        m.parameter2 = NOXTLS_LMOTS_TYPE_SHA256_N32_W8;
        noxtls_secure_zero(&params, sizeof(params));
        params.format = NOXTLS_LMS_FORMAT_LMS;
        params.levels = 1U;
        params.lms_type[0] = m.parameter;
        params.ots_type[0] = m.parameter2;
        put32(public_key, m.parameter);
        put32(&public_key[4], m.parameter2);
        CHECK(noxtls_firmware_policy_check(&m, public_key,
                                           noxtls_hss_public_key_len(&params),
                                           noxtls_hss_signature_len(&params)) == NOXTLS_RETURN_SUCCESS);
        m.parameter2 = NOXTLS_LMOTS_TYPE_SHA256_N24_W8;
        CHECK(noxtls_firmware_policy_check(&m, public_key,
                                           noxtls_hss_public_key_len(&params),
                                           noxtls_hss_signature_len(&params)) != NOXTLS_RETURN_SUCCESS);
    }
#endif

#if NOXTLS_FEATURE_XMSS
    {
        noxtls_xmss_param_info_t info;
        m.algorithm = NOXTLS_FW_ALG_XMSS;
        m.parameter = NOXTLS_XMSS_SHA2_10_256;
        m.parameter2 = 0U;
        if(noxtls_xmss_get_param_info(m.parameter, &info) == NOXTLS_RETURN_SUCCESS) {
            CHECK(info.sp800_208 == 1U);
            CHECK(info.is_mt == 0U);
            put32(public_key, info.oid);
            CHECK(noxtls_firmware_policy_check(&m, public_key, info.public_key_len,
                                               info.signature_len) == NOXTLS_RETURN_SUCCESS);
            put32(public_key, info.oid ^ 1U);
            CHECK(noxtls_firmware_policy_check(&m, public_key, info.public_key_len,
                                               info.signature_len) != NOXTLS_RETURN_SUCCESS);
        }
        m.algorithm = NOXTLS_FW_ALG_XMSS_MT;
        m.parameter = NOXTLS_XMSSMT_SHA2_20_2_256;
        CHECK(noxtls_firmware_policy_check(&m, public_key, 68U, 100U) != NOXTLS_RETURN_SUCCESS);
    }
#endif

    m.algorithm = NOXTLS_FW_ALG_HSS;
    CHECK(noxtls_firmware_policy_check(&m, public_key, sizeof(public_key), 100U) != NOXTLS_RETURN_SUCCESS);
    m.algorithm = NOXTLS_FW_ALG_XMSS_MT;
    CHECK(noxtls_firmware_policy_check(&m, public_key, sizeof(public_key), 100U) != NOXTLS_RETURN_SUCCESS);
    m.algorithm = NOXTLS_FW_ALG_SLH_DSA;
    CHECK(noxtls_firmware_policy_check(&m, public_key, sizeof(public_key), 100U) != NOXTLS_RETURN_SUCCESS);
    m.algorithm = 0xffU;
    CHECK(noxtls_firmware_policy_check(&m, public_key, sizeof(public_key), 100U) == NOXTLS_RETURN_NOT_SUPPORTED);
}

int main(void)
{
    test_manifest_canonical_encoding();
    test_algorithm_allow_list();
#if NOXTLS_FEATURE_LMS_HSS
    test_lms_signed_manifest_verification();
#endif
    if(s_failures != 0) {
        (void)printf("%d firmware policy check(s) failed\n", s_failures);
        return 1;
    }
    (void)printf("CNSA 2.0 firmware policy checks passed\n");
    return 0;
}
