#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "applications/firmware_secure_boot/verify_then_boot.h"
#include "common/noxtls_ct.h"
#include "mdigest/sha512/noxtls_sha512.h"
#include "pkc/mldsa/noxtls_mldsa.h"

#define TEST_IMAGE_LEN 1301U
#define TEST_MLDSA_WORK_WORDS (NOXTLS_FW_MLDSA_WORKSPACE_LEN / sizeof(uint32_t))

static uint8_t s_public_key[NOXTLS_MLDSA_MAX_PUBLIC_KEY_LEN];
static uint8_t s_secret_key[NOXTLS_MLDSA_MAX_SECRET_KEY_LEN];
static uint8_t s_signature[NOXTLS_MLDSA_MAX_SIGNATURE_LEN];
static uint8_t s_image[TEST_IMAGE_LEN];
static uint8_t s_zero_randomness[NOXTLS_MLDSA_RND_LEN];
static uint32_t s_workspace[TEST_MLDSA_WORK_WORDS];
static noxtls_firmware_manifest_t s_manifest;
static uint8_t s_manifest_wire[NOXTLS_FW_MANIFEST_LEN];
static uint32_t s_signature_len = 0U;
static int s_failures = 0;

typedef struct
{
    uint8_t *image;
    uint32_t image_len;
    uint32_t bytes_read;
    uint64_t floor;
    uint32_t commits;
    uint32_t boots;
    uint32_t force_commit_error;
} test_platform_t;

#define CHECK(c) do { if(!(c)) { \
    (void)printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
    s_failures++; \
} } while(0)

static noxtls_return_t read_image(void *user, uint32_t offset, uint8_t *out,
                                  uint32_t capacity, uint32_t *read_len)
{
    test_platform_t *p = (test_platform_t *)user;
    uint32_t take;
    if((p == NULL) || (out == NULL) || (read_len == NULL) || (offset >= p->image_len)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    take = p->image_len - offset;
    if(take > capacity) {
        take = capacity;
    }
    (void)memcpy(out, &p->image[offset], take);
    *read_len = take;
    p->bytes_read += take;
    return NOXTLS_RETURN_SUCCESS;
}

static noxtls_return_t read_floor(void *user, uint64_t *floor_out)
{
    test_platform_t *p = (test_platform_t *)user;
    if((p == NULL) || (floor_out == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    /* This also checks the example consumes the complete image before asking
     * the platform to read or change the rollback floor. */
    if(p->bytes_read != p->image_len) {
        return NOXTLS_RETURN_FAILED;
    }
    *floor_out = p->floor;
    return NOXTLS_RETURN_SUCCESS;
}

static noxtls_return_t compare_advance(void *user, uint64_t expected_floor,
                                      uint64_t desired_floor)
{
    test_platform_t *p = (test_platform_t *)user;
    if(p == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(p->force_commit_error != 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    if((p->floor != expected_floor) || (desired_floor < expected_floor)) {
        return NOXTLS_RETURN_FAILED;
    }
    if(desired_floor > p->floor) {
        p->floor = desired_floor;
    }
    p->commits++;
    return NOXTLS_RETURN_SUCCESS;
}

static noxtls_return_t boot_image(void *user, const noxtls_firmware_manifest_t *manifest)
{
    test_platform_t *p = (test_platform_t *)user;
    if((p == NULL) || (manifest == NULL) || (p->commits != 1U) ||
       (p->floor != manifest->security_version)) {
        return NOXTLS_RETURN_FAILED;
    }
    p->boots++;
    return NOXTLS_RETURN_SUCCESS;
}

static noxtls_return_t sign_manifest(void)
{
    uint8_t seed[NOXTLS_MLDSA_SEED_LEN];
    uint8_t digest[NOXTLS_FW_IMAGE_DIGEST_LEN];
    uint32_t sig_len = (uint32_t)sizeof(s_signature);
    uint32_t i;
    noxtls_sha512_ctx_t hash_ctx;
    noxtls_return_t rc;

    for(i = 0U; i < (uint32_t)sizeof(seed); i++) {
        seed[i] = (uint8_t)(0x31U + i);
    }
    for(i = 0U; i < TEST_IMAGE_LEN; i++) {
        s_image[i] = (uint8_t)((i * 17U) + 9U);
    }
    noxtls_secure_zero(&s_manifest, sizeof(s_manifest));
    s_manifest.algorithm = NOXTLS_FW_ALG_ML_DSA_87;
    s_manifest.parameter = NOXTLS_MLDSA_87;
    s_manifest.security_version = 7U;
    s_manifest.image_length = TEST_IMAGE_LEN;
    for(i = 0U; i < NOXTLS_FW_ID_LEN; i++) {
        s_manifest.product_id[i] = (uint8_t)(i + 1U);
        s_manifest.component_id[i] = (uint8_t)(0xa0U + i);
    }

    rc = noxtls_sha512_init(&hash_ctx, NOXTLS_HASH_SHA_384);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha512_update(&hash_ctx, s_image, TEST_IMAGE_LEN);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha512_finish(&hash_ctx, digest);
    }
    noxtls_secure_zero(&hash_ctx, sizeof(hash_ctx));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    (void)memcpy(s_manifest.image_sha384, digest, sizeof(digest));
    noxtls_secure_zero(digest, sizeof(digest));

    rc = noxtls_mldsa_keygen_ex(NOXTLS_MLDSA_87, seed, s_public_key, s_secret_key,
                                s_workspace, NOXTLS_FW_MLDSA_WORKSPACE_LEN);
    noxtls_secure_zero(seed, sizeof(seed));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = noxtls_firmware_manifest_encode(&s_manifest, s_manifest_wire,
                                         sizeof(s_manifest_wire));
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_mldsa_sign_ex(NOXTLS_MLDSA_87, s_secret_key,
                                  s_manifest_wire, sizeof(s_manifest_wire),
                                  NULL, 0U, s_zero_randomness,
                                  s_signature, &sig_len,
                                  s_workspace, NOXTLS_FW_MLDSA_WORKSPACE_LEN);
    }
    s_signature_len = sig_len;
    return rc;
}

static void init_platform(test_platform_t *platform, uint8_t *image, uint32_t len,
                          uint64_t floor)
{
    noxtls_secure_zero(platform, sizeof(*platform));
    platform->image = image;
    platform->image_len = len;
    platform->floor = floor;
}

static noxtls_return_t process(test_platform_t *platform,
                               const uint8_t product_id[NOXTLS_FW_ID_LEN],
                               const uint8_t component_id[NOXTLS_FW_ID_LEN])
{
    return noxtls_fw_verify_then_boot(&s_manifest, product_id, component_id,
                                      s_public_key, noxtls_mldsa_public_key_len(NOXTLS_MLDSA_87),
                                      s_signature, s_signature_len,
                                      s_workspace, NOXTLS_FW_MLDSA_WORKSPACE_LEN,
                                      read_image, platform,
                                      read_floor, compare_advance, platform,
                                      boot_image, platform);
}

static void test_verified_before_boot_and_counter(void)
{
    test_platform_t platform;
    uint8_t bad_image[TEST_IMAGE_LEN];
    uint8_t mismatched_product[NOXTLS_FW_ID_LEN];

    init_platform(&platform, s_image, TEST_IMAGE_LEN, 4U);
    CHECK(process(&platform, s_manifest.product_id, s_manifest.component_id) == NOXTLS_RETURN_SUCCESS);
    CHECK(platform.bytes_read == TEST_IMAGE_LEN);
    CHECK(platform.floor == s_manifest.security_version);
    CHECK(platform.commits == 1U);
    CHECK(platform.boots == 1U);

    init_platform(&platform, s_image, TEST_IMAGE_LEN, 4U);
    (void)memcpy(bad_image, s_image, sizeof(bad_image));
    bad_image[9] ^= 0x80U;
    platform.image = bad_image;
    CHECK(process(&platform, s_manifest.product_id, s_manifest.component_id) != NOXTLS_RETURN_SUCCESS);
    CHECK(platform.commits == 0U);
    CHECK(platform.boots == 0U);

    init_platform(&platform, s_image, TEST_IMAGE_LEN, 8U);
    CHECK(process(&platform, s_manifest.product_id, s_manifest.component_id) != NOXTLS_RETURN_SUCCESS);
    CHECK(platform.commits == 0U);
    CHECK(platform.boots == 0U);

    init_platform(&platform, s_image, TEST_IMAGE_LEN, 4U);
    (void)memcpy(mismatched_product, s_manifest.product_id, sizeof(mismatched_product));
    mismatched_product[0] ^= 1U;
    CHECK(process(&platform, mismatched_product, s_manifest.component_id) != NOXTLS_RETURN_SUCCESS);
    CHECK(platform.bytes_read == 0U);
    CHECK(platform.commits == 0U);
    CHECK(platform.boots == 0U);

    init_platform(&platform, s_image, TEST_IMAGE_LEN, 4U);
    platform.force_commit_error = 1U;
    CHECK(process(&platform, s_manifest.product_id, s_manifest.component_id) != NOXTLS_RETURN_SUCCESS);
    CHECK(platform.commits == 0U);
    CHECK(platform.boots == 0U);
}

static void test_signed_security_version(void)
{
    test_platform_t platform;
    uint64_t original_svn = s_manifest.security_version;

    /* Changing the SVN without a release-HSM signature invalidates the
     * canonical signed manifest before image or counter access. */
    s_manifest.security_version++;
    init_platform(&platform, s_image, TEST_IMAGE_LEN, 4U);
    CHECK(process(&platform, s_manifest.product_id, s_manifest.component_id) != NOXTLS_RETURN_SUCCESS);
    CHECK(platform.bytes_read == 0U);
    CHECK(platform.commits == 0U);
    CHECK(platform.boots == 0U);
    s_manifest.security_version = original_svn;
}

int main(void)
{
    noxtls_return_t rc = sign_manifest();
    CHECK(rc == NOXTLS_RETURN_SUCCESS);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        test_verified_before_boot_and_counter();
        test_signed_security_version();
    }
    noxtls_secure_zero(s_secret_key, sizeof(s_secret_key));
    noxtls_secure_zero(s_workspace, sizeof(s_workspace));
    noxtls_secure_zero(s_signature, sizeof(s_signature));
    if(s_failures != 0) {
        (void)printf("%d firmware boot sequence check(s) failed\n", s_failures);
        return 1;
    }
    (void)printf("CNSA 2.0 firmware boot sequence checks passed\n");
    return 0;
}
