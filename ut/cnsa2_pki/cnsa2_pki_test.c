/* CNSA 2.0 PKIX profile tests against OpenSSL-generated ML-DSA-87 certificates and CRLs. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "certs/noxtls_x509.h"

static int read_file(const char *path, uint8_t **data_out, uint32_t *len_out)
{
    FILE *fp = NULL;
    long file_len = 0L;
    uint8_t *data = NULL;
    int ok = 0;

    if((path == NULL) || (data_out == NULL) || (len_out == NULL)) {
        return 0;
    }
    *data_out = NULL;
    *len_out = 0U;
    fp = fopen(path, "rb");
    if(fp == NULL) {
        return 0;
    }
    if((fseek(fp, 0L, SEEK_END) != 0) || ((file_len = ftell(fp)) <= 0L) ||
       (fseek(fp, 0L, SEEK_SET) != 0) || ((uint64_t)file_len > UINT32_MAX)) {
        (void)fclose(fp);
        return 0;
    }
    data = (uint8_t *)malloc((size_t)file_len);
    if(data != NULL) {
        if(fread(data, 1U, (size_t)file_len, fp) == (size_t)file_len) {
            *data_out = data;
            *len_out = (uint32_t)file_len;
            data = NULL;
            ok = 1;
        }
    }
    free(data);
    (void)fclose(fp);
    return ok;
}

static int expect_rc(const char *name, noxtls_return_t got, noxtls_return_t expected)
{
    if(got != expected) {
        (void)fprintf(stderr, "FAIL %s: got %d expected %d\n", name, (int)got, (int)expected);
        return 0;
    }
    (void)printf("PASS %s\n", name);
    return 1;
}

static int append_der_length(uint8_t *buffer, uint32_t capacity, uint32_t *offset, uint32_t length)
{
    if((buffer == NULL) || (offset == NULL) || (*offset >= capacity)) {
        return 0;
    }
    if(length < 128U) {
        buffer[(*offset)++] = (uint8_t)length;
        return 1;
    }
    if(length <= 0xFFU) {
        if(capacity - *offset < 2U) return 0;
        buffer[(*offset)++] = 0x81U;
        buffer[(*offset)++] = (uint8_t)length;
        return 1;
    }
    if(length <= 0xFFFFU) {
        if(capacity - *offset < 3U) return 0;
        buffer[(*offset)++] = 0x82U;
        buffer[(*offset)++] = (uint8_t)(length >> 8);
        buffer[(*offset)++] = (uint8_t)length;
        return 1;
    }
    if(length <= 0xFFFFFFU) {
        if(capacity - *offset < 4U) return 0;
        buffer[(*offset)++] = 0x83U;
        buffer[(*offset)++] = (uint8_t)(length >> 16);
        buffer[(*offset)++] = (uint8_t)(length >> 8);
        buffer[(*offset)++] = (uint8_t)length;
        return 1;
    }
    return 0;
}

static int append_der_tlv(uint8_t *buffer, uint32_t capacity, uint32_t *offset,
                          uint8_t tag, const uint8_t *value, uint32_t value_len)
{
    if((buffer == NULL) || (offset == NULL) || ((*offset) >= capacity) ||
       ((value_len > 0U) && (value == NULL))) {
        return 0;
    }
    buffer[(*offset)++] = tag;
    if((append_der_length(buffer, capacity, offset, value_len) == 0) ||
       (capacity - *offset < value_len)) {
        return 0;
    }
    if(value_len > 0U) {
        memcpy(&buffer[*offset], value, value_len);
        *offset += value_len;
    }
    return 1;
}

static int encode_mldsa_pkcs8(uint8_t choice, const uint8_t seed[32],
                              const uint8_t *expanded, uint32_t expanded_len,
                              uint8_t *out, uint32_t out_capacity, uint32_t *out_len)
{
    static const uint8_t oid_mldsa87[] = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x03U, 0x13U };
    static const uint8_t version_zero[] = { 0x00U };
    uint8_t algorithm[32];
    uint8_t private_choice[6000];
    uint8_t both_content[6000];
    uint8_t private_info[6500];
    uint32_t algorithm_len = 0U;
    uint32_t choice_len = 0U;
    uint32_t both_len = 0U;
    uint32_t info_len = 0U;
    uint32_t offset = 0U;

    if((seed == NULL) || (expanded == NULL) || (out == NULL) || (out_len == NULL) ||
       (expanded_len != noxtls_mldsa_secret_key_len(NOXTLS_MLDSA_87))) {
        return 0;
    }
    if((append_der_tlv(algorithm, (uint32_t)sizeof(algorithm), &algorithm_len,
                       0x06U, oid_mldsa87, (uint32_t)sizeof(oid_mldsa87)) == 0) ||
       (append_der_tlv(private_info, (uint32_t)sizeof(private_info), &info_len,
                       0x02U, version_zero, (uint32_t)sizeof(version_zero)) == 0) ||
       (append_der_tlv(private_choice, (uint32_t)sizeof(private_choice), &choice_len,
                       0x80U, seed, 32U) == 0)) {
        return 0;
    }
    if(choice == 1U) {
        choice_len = 0U;
        if(append_der_tlv(private_choice, (uint32_t)sizeof(private_choice), &choice_len,
                          0x04U, expanded, expanded_len) == 0) {
            return 0;
        }
    } else if(choice == 2U) {
        both_len = 0U;
        if((append_der_tlv(both_content, (uint32_t)sizeof(both_content), &both_len,
                           0x04U, seed, 32U) == 0) ||
           (append_der_tlv(both_content, (uint32_t)sizeof(both_content), &both_len,
                           0x04U, expanded, expanded_len) == 0)) {
            return 0;
        }
        choice_len = 0U;
        if(append_der_tlv(private_choice, (uint32_t)sizeof(private_choice), &choice_len,
                          0x30U, both_content, both_len) == 0) {
            return 0;
        }
    } else if(choice != 0U) {
        return 0;
    }
    offset = 0U;
    if((append_der_tlv(private_info, (uint32_t)sizeof(private_info), &info_len,
                       0x30U, algorithm, algorithm_len) == 0) ||
       (append_der_tlv(private_info, (uint32_t)sizeof(private_info), &info_len,
                       0x04U, private_choice, choice_len) == 0)) {
        return 0;
    }
    if(append_der_tlv(out, out_capacity, &offset, 0x30U, private_info, info_len) == 0) {
        return 0;
    }
    *out_len = offset;
    return 1;
}

static int test_mldsa_pkcs8_choices(void)
{
    uint8_t seed[32];
    uint8_t *public_key = NULL;
    uint8_t *expanded = NULL;
    uint8_t *der = NULL;
    uint32_t public_len = noxtls_mldsa_public_key_len(NOXTLS_MLDSA_87);
    uint32_t expanded_len = noxtls_mldsa_secret_key_len(NOXTLS_MLDSA_87);
    uint32_t der_len = 0U;
    uint32_t i = 0U;
    int ok = 1;

    for(i = 0U; i < (uint32_t)sizeof(seed); i += 1U) {
        seed[i] = (uint8_t)i;
    }
    public_key = (uint8_t *)malloc((size_t)public_len);
    expanded = (uint8_t *)malloc((size_t)expanded_len);
    der = (uint8_t *)malloc(7000U);
    if((public_key == NULL) || (expanded == NULL) || (der == NULL)) {
        ok = 0;
        goto cleanup;
    }
    if(noxtls_mldsa_keygen_ex(NOXTLS_MLDSA_87, seed, public_key, expanded, NULL, 0U) != NOXTLS_RETURN_SUCCESS) {
        ok = 0;
        goto cleanup;
    }
    for(i = 0U; i < 3U; i += 1U) {
        x509_private_key_t parsed;
        uint32_t parsed_secret_len = 0U;
        uint32_t parsed_param = 0U;
        const uint8_t *parsed_secret = NULL;
        memset(&parsed, 0, sizeof(parsed));
        if(noxtls_x509_private_key_init(&parsed) != NOXTLS_RETURN_SUCCESS) {
            ok = 0;
            break;
        }
        if((encode_mldsa_pkcs8((uint8_t)i, seed, expanded, expanded_len,
                               der, 7000U, &der_len) == 0) ||
           (noxtls_x509_private_key_parse_der(&parsed, der, der_len) != NOXTLS_RETURN_SUCCESS)) {
            (void)fprintf(stderr, "FAIL RFC 9881 PKCS#8 choice %u parse\n", (unsigned)i);
            ok = 0;
        } else {
            parsed_secret = noxtls_x509_private_key_get_pqc_secret(&parsed, &parsed_secret_len, &parsed_param);
            if((parsed_secret == NULL) || (parsed_secret_len != expanded_len) ||
               (parsed_param != (uint32_t)NOXTLS_MLDSA_87) ||
               (memcmp(parsed_secret, expanded, (size_t)expanded_len) != 0)) {
                (void)fprintf(stderr, "FAIL RFC 9881 PKCS#8 choice %u expanded key mismatch\n", (unsigned)i);
                ok = 0;
            } else {
                (void)printf("PASS RFC 9881 PKCS#8 choice %u\n", (unsigned)i);
            }
        }
        (void)noxtls_x509_private_key_free(&parsed);
        if(ok == 0) break;
    }
    if(ok != 0) {
        x509_private_key_t malformed;
        uint8_t wrong_seed[32];
        memcpy(wrong_seed, seed, sizeof(wrong_seed));
        wrong_seed[0] ^= 1U;
        memset(&malformed, 0, sizeof(malformed));
        if(noxtls_x509_private_key_init(&malformed) != NOXTLS_RETURN_SUCCESS) {
            ok = 0;
        } else {
            if((encode_mldsa_pkcs8(2U, wrong_seed, expanded, expanded_len,
                                   der, 7000U, &der_len) == 0) ||
               (noxtls_x509_private_key_parse_der(&malformed, der, der_len) == NOXTLS_RETURN_SUCCESS)) {
                (void)fprintf(stderr, "FAIL inconsistent RFC 9881 both form accepted\n");
                ok = 0;
            } else {
                (void)printf("PASS inconsistent RFC 9881 both form rejected\n");
            }
            (void)noxtls_x509_private_key_free(&malformed);
        }
    }

cleanup:
    if(expanded != NULL) {
        memset(expanded, 0, (size_t)expanded_len);
    }
    if(public_key != NULL) {
        memset(public_key, 0, (size_t)public_len);
    }
    if(der != NULL) {
        memset(der, 0, 7000U);
    }
    free(public_key);
    free(expanded);
    free(der);
    return ok;
}

static int expect_cert_der_rejected(const char *name, const uint8_t *der, uint32_t der_len)
{
    x509_certificate_t malformed;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    memset(&malformed, 0, sizeof(malformed));
    if(noxtls_x509_certificate_init(&malformed) != NOXTLS_RETURN_SUCCESS) {
        (void)fprintf(stderr, "FAIL %s: certificate init\n", name);
        return 0;
    }
    rc = noxtls_x509_certificate_parse_der_nocopy(&malformed, der, der_len);
    (void)noxtls_x509_certificate_free(&malformed);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        (void)fprintf(stderr, "FAIL %s: malformed DER accepted\n", name);
        return 0;
    }
    (void)printf("PASS %s\n", name);
    return 1;
}

static int expect_cnsa2_leaf_rejected(const char *name, const uint8_t *der, uint32_t der_len)
{
    x509_certificate_t cert;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    memset(&cert, 0, sizeof(cert));
    if(noxtls_x509_certificate_init(&cert) != NOXTLS_RETURN_SUCCESS) {
        (void)fprintf(stderr, "FAIL %s: certificate init\n", name);
        return 0;
    }
    rc = noxtls_x509_certificate_parse_der_nocopy(&cert, der, der_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_x509_cnsa2_tls_auth_certificate_is_compliant(&cert, X509_EKU_SERVER_AUTH);
    }
    (void)noxtls_x509_certificate_free(&cert);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        (void)fprintf(stderr, "FAIL %s: CNSA profile accepted malformed signature encoding\n", name);
        return 0;
    }
    (void)printf("PASS %s\n", name);
    return 1;
}

int main(int argc, char **argv)
{
    uint8_t *root_der = NULL;
    uint8_t *intermediate_der = NULL;
    uint8_t *leaf_der = NULL;
    uint8_t *intermediate_crl_der = NULL;
    uint8_t *root_crl_der = NULL;
    uint8_t *revoked_crl_der = NULL;
    uint8_t *private_key_der = NULL;
    uint8_t *bad_crl_der = NULL;
    uint32_t root_len = 0U;
    uint32_t intermediate_len = 0U;
    uint32_t leaf_len = 0U;
    uint32_t intermediate_crl_len = 0U;
    uint32_t root_crl_len = 0U;
    uint32_t revoked_crl_len = 0U;
    uint32_t private_key_len = 0U;
    x509_certificate_chain_t anchors;
    x509_certificate_chain_t presented;
    x509_certificate_chain_t leaf_anchor;
    x509_certificate_t leaf;
    noxtls_x509_crl_t intermediate_crl;
    noxtls_x509_crl_t root_crl;
    noxtls_x509_crl_t revoked_crl;
    noxtls_x509_verify_policy_t policy;
    noxtls_x509_verify_flags_t flags = 0U;
    x509_private_key_t private_key;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    int ok = 1;
    int anchors_init = 0;
    int presented_init = 0;
    int leaf_anchor_init = 0;
    int leaf_init = 0;
    int intermediate_crl_init = 0;
    int root_crl_init = 0;
    int revoked_crl_init = 0;
    int private_key_init = 0;
    int crls_linked = 0;
    int64_t verify_time = 0;

    memset(&anchors, 0, sizeof(anchors));
    memset(&presented, 0, sizeof(presented));
    memset(&leaf_anchor, 0, sizeof(leaf_anchor));
    memset(&leaf, 0, sizeof(leaf));
    memset(&intermediate_crl, 0, sizeof(intermediate_crl));
    memset(&root_crl, 0, sizeof(root_crl));
    memset(&revoked_crl, 0, sizeof(revoked_crl));
    memset(&policy, 0, sizeof(policy));
    memset(&private_key, 0, sizeof(private_key));

    if((argc != 8) ||
       !read_file(argv[1], &root_der, &root_len) ||
       !read_file(argv[2], &intermediate_der, &intermediate_len) ||
       !read_file(argv[3], &leaf_der, &leaf_len) ||
       !read_file(argv[4], &intermediate_crl_der, &intermediate_crl_len) ||
       !read_file(argv[5], &root_crl_der, &root_crl_len) ||
       !read_file(argv[6], &revoked_crl_der, &revoked_crl_len) ||
       !read_file(argv[7], &private_key_der, &private_key_len)) {
        (void)fprintf(stderr, "FAIL reading CNSA PKI fixture files\n");
        ok = 0;
        goto cleanup;
    }

    if(test_mldsa_pkcs8_choices() == 0) {
        ok = 0;
    }

    rc = noxtls_x509_certificate_chain_init(&anchors);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)fprintf(stderr, "FAIL initializing certificate test objects\n");
        ok = 0;
        goto cleanup;
    }
    anchors_init = 1;
    rc = noxtls_x509_certificate_chain_init(&presented);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)fprintf(stderr, "FAIL initializing certificate test objects\n");
        ok = 0;
        goto cleanup;
    }
    presented_init = 1;
    rc = noxtls_x509_certificate_chain_init(&leaf_anchor);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)fprintf(stderr, "FAIL initializing leaf-anchor test object\n");
        ok = 0;
        goto cleanup;
    }
    leaf_anchor_init = 1;
    rc = noxtls_x509_certificate_init(&leaf);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)fprintf(stderr, "FAIL initializing certificate test objects\n");
        ok = 0;
        goto cleanup;
    }
    leaf_init = 1;
    if(noxtls_x509_crl_init(&intermediate_crl) != NOXTLS_RETURN_SUCCESS) {
        (void)fprintf(stderr, "FAIL initializing certificate test objects\n");
        ok = 0;
        goto cleanup;
    }
    intermediate_crl_init = 1;
    if(noxtls_x509_crl_init(&root_crl) != NOXTLS_RETURN_SUCCESS) {
        (void)fprintf(stderr, "FAIL initializing certificate test objects\n");
        ok = 0;
        goto cleanup;
    }
    root_crl_init = 1;
    if(noxtls_x509_crl_init(&revoked_crl) != NOXTLS_RETURN_SUCCESS) {
        (void)fprintf(stderr, "FAIL initializing certificate test objects\n");
        ok = 0;
        goto cleanup;
    }
    revoked_crl_init = 1;
    if(noxtls_x509_private_key_init(&private_key) != NOXTLS_RETURN_SUCCESS) {
        (void)fprintf(stderr, "FAIL initializing certificate test objects\n");
        ok = 0;
        goto cleanup;
    }
    private_key_init = 1;

    rc = noxtls_x509_certificate_chain_add_der_nocopy(&anchors, root_der, root_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)fprintf(stderr, "FAIL parsing root certificate: %d\n", (int)rc);
        ok = 0;
        goto cleanup;
    }
    rc = noxtls_x509_certificate_chain_add_der_nocopy(&presented, intermediate_der, intermediate_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)fprintf(stderr, "FAIL parsing intermediate certificate: %d\n", (int)rc);
        ok = 0;
        goto cleanup;
    }
    rc = noxtls_x509_certificate_parse_der_nocopy(&leaf, leaf_der, leaf_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)fprintf(stderr, "FAIL parsing server certificate: %d\n", (int)rc);
        ok = 0;
        goto cleanup;
    }
    rc = noxtls_x509_crl_parse_der_nocopy(&intermediate_crl, intermediate_crl_der, intermediate_crl_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)fprintf(stderr, "FAIL parsing intermediate CRL: %d\n", (int)rc);
        ok = 0;
        goto cleanup;
    }
    rc = noxtls_x509_crl_parse_der_nocopy(&root_crl, root_crl_der, root_crl_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)fprintf(stderr, "FAIL parsing root CRL: %d\n", (int)rc);
        ok = 0;
        goto cleanup;
    }
    rc = noxtls_x509_crl_parse_der_nocopy(&revoked_crl, revoked_crl_der, revoked_crl_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)fprintf(stderr, "FAIL parsing revoked CRL: %d\n", (int)rc);
        ok = 0;
        goto cleanup;
    }
    rc = noxtls_x509_private_key_parse_der(&private_key, private_key_der, private_key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)fprintf(stderr, "FAIL parsing OpenSSL ML-DSA PKCS#8 private key: %d\n", (int)rc);
        ok = 0;
        goto cleanup;
    }
    intermediate_crl.next = &root_crl;
    crls_linked = 1;

    verify_time = (int64_t)time(NULL);
    policy.trust_anchors = &anchors;
    policy.crl = &intermediate_crl;
    policy.required_eku = X509_EKU_SERVER_AUTH;
    policy.time_mode = NOXTLS_X509_TIME_EXPLICIT;
    policy.verify_time = verify_time;
    policy.require_key_usage_extension = 1U;
    policy.required_key_usage = X509_KEY_USAGE_DIGITAL_SIGNATURE;
    policy.require_crl_coverage = 1U;

    if(!expect_rc("OpenSSL ML-DSA-87 PKCS#8", private_key.key_type == X509_PRIVATE_KEY_ML_DSA &&
                  private_key.pqc_param == (uint32_t)NOXTLS_MLDSA_87 &&
                  private_key.pqc_secret_key_len == noxtls_mldsa_secret_key_len(NOXTLS_MLDSA_87) ?
                  NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_FAILED, NOXTLS_RETURN_SUCCESS)) {
        ok = 0;
    }
    if(!expect_rc("local leaf profile", noxtls_x509_cnsa2_tls_auth_certificate_is_compliant(&leaf, X509_EKU_SERVER_AUTH),
                  NOXTLS_RETURN_SUCCESS)) {
        ok = 0;
    }
    if(!expect_rc("local chain profile", noxtls_x509_cnsa2_tls_auth_chain_is_compliant(&leaf, &presented, X509_EKU_SERVER_AUTH),
                  NOXTLS_RETURN_SUCCESS)) {
        ok = 0;
    }
    rc = noxtls_x509_verify_cnsa2_tls_peer_cert_with_policy(&leaf, &presented, &policy, &flags);
    if(!expect_rc("selected-path CRL success", rc, NOXTLS_RETURN_SUCCESS)) {
        ok = 0;
    }
    if(((flags & NOXTLS_X509_VERIFY_FLAG_CRL_USED) == 0U) ||
       ((flags & NOXTLS_X509_VERIFY_FLAG_CRL_LEVEL_UNCOVERED) != 0U)) {
        (void)fprintf(stderr, "FAIL success flags do not show covered CRL path: 0x%08x\n", (unsigned)flags);
        ok = 0;
    }

    if(!expect_rc("wrong EKU role", noxtls_x509_cnsa2_tls_auth_certificate_is_compliant(&leaf, X509_EKU_CLIENT_AUTH),
                  NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED)) {
        ok = 0;
    }
    {
        noxtls_x509_verify_policy_t invalid_policy = policy;
        invalid_policy.time_mode = NOXTLS_X509_TIME_SYSTEM;
        if(!expect_rc("explicit clock required", noxtls_x509_verify_cnsa2_tls_peer_cert_with_policy(&leaf, &presented, &invalid_policy, NULL),
                      NOXTLS_RETURN_INVALID_PARAM)) {
            ok = 0;
        }
        invalid_policy = policy;
        invalid_policy.crl = NULL;
        if(!expect_rc("CRL required", noxtls_x509_verify_cnsa2_tls_peer_cert_with_policy(&leaf, &presented, &invalid_policy, NULL),
                      NOXTLS_RETURN_INVALID_PARAM)) {
            ok = 0;
        }
    }
    if((noxtls_x509_certificate_chain_add_der_nocopy(&leaf_anchor, leaf_der, leaf_len) != NOXTLS_RETURN_SUCCESS) ||
       (noxtls_x509_verify_cnsa2_tls_peer_cert_with_policy(&leaf, &presented,
           &(noxtls_x509_verify_policy_t){.trust_anchors = &leaf_anchor,
                                         .crl = &intermediate_crl,
                                         .required_eku = X509_EKU_SERVER_AUTH,
                                         .time_mode = NOXTLS_X509_TIME_EXPLICIT,
                                         .verify_time = verify_time}, NULL) != NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED)) {
        (void)fprintf(stderr, "FAIL pinned end-entity anchor bypassed strict CA/CRL checks\n");
        ok = 0;
    } else {
        (void)printf("PASS pinned end-entity anchor rejected\n");
    }
    {
        x509_certificate_t malformed_leaf = leaf;
        malformed_leaf.version = 1U;
        if(!expect_rc("v2 certificate rejected", noxtls_x509_verify_cnsa2_tls_peer_cert_with_policy(&malformed_leaf, &presented, &policy, NULL),
                      NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED)) {
            ok = 0;
        }
    }
    {
        uint8_t *bad_der = (uint8_t *)malloc((size_t)leaf_len + 1U);
        if(bad_der == NULL) {
            (void)fprintf(stderr, "FAIL allocating malformed DER test input\n");
            ok = 0;
        } else {
            uint32_t signature_unused_offset = (uint32_t)((uintptr_t)(leaf.signature - 1) - (uintptr_t)leaf_der);
            uint32_t outer_sig_oid_last = (uint32_t)((uintptr_t)(leaf.signature_algorithm_oid + leaf.signature_algorithm_oid_len - 1U) - (uintptr_t)leaf_der);
            memcpy(bad_der, leaf_der, leaf_len);
            bad_der[leaf_len] = 0U;
            if(!expect_cert_der_rejected("trailing certificate DER rejected", bad_der, leaf_len + 1U)) {
                ok = 0;
            }
            memcpy(bad_der, leaf_der, leaf_len);
            bad_der[signature_unused_offset] = 1U;
            if(!expect_cnsa2_leaf_rejected("nonzero ML-DSA signature unused bits rejected", bad_der, leaf_len)) {
                ok = 0;
            }
            memcpy(bad_der, leaf_der, leaf_len);
            bad_der[outer_sig_oid_last] = 0x12U;
            if(!expect_cert_der_rejected("inner/outer signature algorithm mismatch rejected", bad_der, leaf_len)) {
                ok = 0;
            }
            free(bad_der);
        }
    }
    {
        noxtls_x509_crl_t no_root_coverage = intermediate_crl;
        no_root_coverage.next = NULL;
        no_root_coverage.has_next_update = 1U;
        policy.crl = &no_root_coverage;
        if(!expect_rc("all path levels need CRL coverage", noxtls_x509_verify_cnsa2_tls_peer_cert_with_policy(&leaf, &presented, &policy, &flags),
                      NOXTLS_RETURN_CRL_VERIFY_FAILED)) {
            ok = 0;
        }
        policy.crl = &intermediate_crl;
    }
    {
        noxtls_x509_crl_t stale = intermediate_crl;
        stale.next = &root_crl;
        stale.next_update_time = verify_time - 1;
        policy.crl = &stale;
        if(!expect_rc("expired CRL rejected", noxtls_x509_verify_cnsa2_tls_peer_cert_with_policy(&leaf, &presented, &policy, NULL),
                      NOXTLS_RETURN_CRL_EXPIRED)) {
            ok = 0;
        }
        policy.crl = &intermediate_crl;
    }
    {
        noxtls_x509_crl_t only_revoked_intermediate = revoked_crl;
        only_revoked_intermediate.next = &root_crl;
        policy.crl = &only_revoked_intermediate;
        if(!expect_rc("revoked leaf rejected", noxtls_x509_verify_cnsa2_tls_peer_cert_with_policy(&leaf, &presented, &policy, NULL),
                      NOXTLS_RETURN_CERT_REVOKED)) {
            ok = 0;
        }
        policy.crl = &intermediate_crl;
    }
    {
        noxtls_x509_crl_t damaged;
        uint32_t mutate_at = intermediate_crl_len - 1U;
        bad_crl_der = (uint8_t *)malloc((size_t)intermediate_crl_len);
        if((bad_crl_der == NULL) || (mutate_at >= intermediate_crl_len)) {
            (void)fprintf(stderr, "FAIL allocating bad-signature CRL fixture\n");
            ok = 0;
        } else {
            memcpy(bad_crl_der, intermediate_crl_der, (size_t)intermediate_crl_len);
            bad_crl_der[mutate_at] ^= 0x01U;
            memset(&damaged, 0, sizeof(damaged));
            if((noxtls_x509_crl_init(&damaged) != NOXTLS_RETURN_SUCCESS) ||
               (noxtls_x509_crl_parse_der_nocopy(&damaged, bad_crl_der, intermediate_crl_len) != NOXTLS_RETURN_SUCCESS)) {
                (void)fprintf(stderr, "FAIL parsing mutated CRL\n");
                ok = 0;
            } else {
                damaged.next = &root_crl;
                policy.crl = &damaged;
                if(!expect_rc("bad CRL signature rejected", noxtls_x509_verify_cnsa2_tls_peer_cert_with_policy(&leaf, &presented, &policy, NULL),
                              NOXTLS_RETURN_CRL_VERIFY_FAILED)) {
                    ok = 0;
                }
                damaged.next = NULL;
                noxtls_x509_crl_free(&damaged);
                policy.crl = &intermediate_crl;
            }
        }
    }

cleanup:
    if(crls_linked != 0) {
        intermediate_crl.next = NULL;
    }
    if(private_key_init != 0) {
        (void)noxtls_x509_private_key_free(&private_key);
    }
    if(revoked_crl_init != 0) {
        noxtls_x509_crl_free(&revoked_crl);
    }
    if(root_crl_init != 0) {
        noxtls_x509_crl_free(&root_crl);
    }
    if(intermediate_crl_init != 0) {
        noxtls_x509_crl_free(&intermediate_crl);
    }
    if(leaf_init != 0) {
        (void)noxtls_x509_certificate_free(&leaf);
    }
    if(presented_init != 0) {
        (void)noxtls_x509_certificate_chain_free(&presented);
    }
    if(leaf_anchor_init != 0) {
        (void)noxtls_x509_certificate_chain_free(&leaf_anchor);
    }
    if(anchors_init != 0) {
        (void)noxtls_x509_certificate_chain_free(&anchors);
    }
    free(root_der);
    free(intermediate_der);
    free(leaf_der);
    free(intermediate_crl_der);
    free(root_crl_der);
    free(revoked_crl_der);
    free(private_key_der);
    free(bad_crl_der);
    if(ok == 0) {
        return 1;
    }
    (void)printf("CNSA 2.0 PKI profile gate passed\n");
    return 0;
}
