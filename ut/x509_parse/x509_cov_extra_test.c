/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    x509_cov_extra_test.c
* Summary: High-ROI branch coverage for noxtls_x509.c & noxtls_x509_ca.c:
*          malformed PKCS#8 keys, CRL verification/revocation/coverage,
*          cert_identical mismatches, sign/verify errors, and CA edge cases.
*****************************************************************************/

#include "lb_fixture.h"
#include "certs/noxtls_x509.h"
#include "certs/noxtls_x509_signer.h"
#if NOXTLS_FEATURE_X509_CA
#include "certs/noxtls_x509_ca.h"
#endif

#include <string.h>
#include <time.h>

/* ========================================================================= */
/* 1. Malformed PKCS#8 / private key parsing error paths                     */
/* ========================================================================= */
static int t_x509_malformed_pkcs8(void)
{
    x509_private_key_t pk;
    uint8_t mut[2048];
    size_t base = lb_alloc_live_bytes();

    /* NULL / empty / truncated inputs. */
    LB_CHECK_OK(noxtls_x509_private_key_init(&pk));
    LB_CHECK(noxtls_x509_private_key_parse_der(NULL, lb_ec_server_key, lb_ec_server_key_len) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(noxtls_x509_private_key_parse_der(&pk, NULL, 16U) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(noxtls_x509_private_key_parse_der(&pk, lb_ec_server_key, 0U) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(noxtls_x509_private_key_parse_der(&pk, lb_ec_server_key, 4U) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(noxtls_x509_private_key_parse_der(&pk, lb_ec_server_key, lb_ec_server_key_len - 3U) != NOXTLS_RETURN_SUCCESS);
    (void)noxtls_x509_private_key_free(&pk);

    /* Non-SEQUENCE outer tag, bad PKCS#8 version (v=5), unknown algorithm OID. */
    {
        static const uint8_t bad_tag[6] = { 0x31, 0x04, 0x02, 0x01, 0x00, 0x00 };
        static const uint8_t bad_ver[16] = {
            0x30, 0x0E,
            0x02, 0x01, 0x05,                   /* version = 5 (invalid) */
            0x30, 0x05, 0x06, 0x03, 0x2A, 0x03, 0x04, /* bogus OID */
            0x04, 0x02, 0x01, 0x02
        };
        static const uint8_t bad_oid[16] = {
            0x30, 0x0E,
            0x02, 0x01, 0x00,                   /* version = 0 */
            0x30, 0x05, 0x06, 0x03, 0x2A, 0x86, 0x77, /* unknown algorithm OID */
            0x04, 0x02, 0x01, 0x02
        };
        static const uint8_t bad_ec_curve[24] = {
            0x30, 0x16,
            0x02, 0x01, 0x00,
            0x30, 0x0D,
            0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, /* id-ecPublicKey */
            0x06, 0x02, 0x2A, 0x7F,                                /* unknown curve OID */
            0x04, 0x02, 0x01, 0x02
        };
        static const uint8_t bad_rsa_inner[22] = {
            0x30, 0x14,
            0x02, 0x01, 0x00,
            0x30, 0x0D,
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, /* rsaEncryption */
            0x05, 0x00,
            0x04, 0x00 /* empty privateKey OCTET STRING */
        };
        const uint8_t *samples[] = { bad_tag, bad_ver, bad_oid, bad_ec_curve, bad_rsa_inner };
        const uint32_t lens[] = { sizeof(bad_tag), sizeof(bad_ver), sizeof(bad_oid), sizeof(bad_ec_curve), sizeof(bad_rsa_inner) };
        uint32_t i;

        for (i = 0U; i < 5U; i += 1U) {
            LB_CHECK_OK(noxtls_x509_private_key_init(&pk));
            LB_CHECK(noxtls_x509_private_key_parse_der(&pk, samples[i], lens[i]) != NOXTLS_RETURN_SUCCESS);
            (void)noxtls_x509_private_key_free(&pk);
        }
    }

    /* Truncate RSA key at multiple cut points and corrupt inner bytes. */
    if (lb_rsa_server_key_len <= sizeof(mut)) {
        uint32_t cut;
        for (cut = 8U; cut < 80U; cut += 12U) {
            LB_CHECK_OK(noxtls_x509_private_key_init(&pk));
            LB_CHECK(noxtls_x509_private_key_parse_der(&pk, lb_rsa_server_key, cut) != NOXTLS_RETURN_SUCCESS);
            (void)noxtls_x509_private_key_free(&pk);
        }
        (void)memcpy(mut, lb_rsa_server_key, lb_rsa_server_key_len);
        mut[lb_rsa_server_key_len - 1U] ^= 0xFFU;
        LB_CHECK_OK(noxtls_x509_private_key_init(&pk));
        (void)noxtls_x509_private_key_parse_der(&pk, mut, lb_rsa_server_key_len);
        (void)noxtls_x509_private_key_free(&pk);
    }

    /* Wrong conversion type (EC key -> RSA, RSA key -> EC). */
    {
        rsa_key_t rk;
        ecc_key_t ek;
        LB_CHECK_OK(noxtls_x509_private_key_init(&pk));
        LB_CHECK_OK(noxtls_x509_private_key_parse_der(&pk, lb_ec_server_key, lb_ec_server_key_len));
        LB_CHECK(noxtls_x509_private_key_to_rsa_key(&pk, &rk) != NOXTLS_RETURN_SUCCESS);
        (void)noxtls_x509_private_key_free(&pk);

        LB_CHECK_OK(noxtls_x509_private_key_init(&pk));
        LB_CHECK_OK(noxtls_x509_private_key_parse_der(&pk, lb_rsa_server_key, lb_rsa_server_key_len));
        LB_CHECK(noxtls_x509_private_key_to_ecc_key(&pk, &ek) != NOXTLS_RETURN_SUCCESS);
        (void)noxtls_x509_private_key_free(&pk);
    }

    return lb_expect_no_leak(base, "malformed pkcs8");
}

/* ========================================================================= */
/* 2. CRL verification, nocopy parse, chain coverage & cert_identical        */
/* ========================================================================= */
static int t_x509_crl_and_chain_helpers(void)
{
    x509_certificate_t leaf, inter, root, rsa_leaf, rsa_root;
    x509_certificate_chain_t chain, anchors;
    noxtls_x509_verify_policy_t policy;
    size_t base = lb_alloc_live_bytes();

    LB_CHECK_OK(noxtls_x509_certificate_init(&leaf));
    LB_CHECK_OK(noxtls_x509_certificate_init(&inter));
    LB_CHECK_OK(noxtls_x509_certificate_init(&root));
    LB_CHECK_OK(noxtls_x509_certificate_init(&rsa_leaf));
    LB_CHECK_OK(noxtls_x509_certificate_init(&rsa_root));
    LB_CHECK_OK(noxtls_x509_certificate_parse_der(&leaf, lb_ec_server_cert, lb_ec_server_cert_len));
    LB_CHECK_OK(noxtls_x509_certificate_parse_der(&inter, lb_ec_int_cert, lb_ec_int_cert_len));
    LB_CHECK_OK(noxtls_x509_certificate_parse_der(&root, lb_ec_root_cert, lb_ec_root_cert_len));
    LB_CHECK_OK(noxtls_x509_certificate_parse_der(&rsa_leaf, lb_rsa_server_cert, lb_rsa_server_cert_len));
    LB_CHECK_OK(noxtls_x509_certificate_parse_der(&rsa_root, lb_rsa_root_cert, lb_rsa_root_cert_len));

    /* Exercise x509_cert_identical paths: duplicate cert in chain, anchor match, non-matching certs. */
    LB_CHECK_OK(noxtls_x509_certificate_chain_init(&chain));
    LB_CHECK_OK(noxtls_x509_certificate_chain_init(&anchors));
    LB_CHECK_OK(noxtls_x509_certificate_chain_add(&chain, &inter));
    LB_CHECK_OK(noxtls_x509_certificate_chain_add(&chain, &inter)); /* duplicate exercises identical check */
    LB_CHECK_OK(noxtls_x509_certificate_chain_add(&anchors, &rsa_root));
    LB_CHECK_OK(noxtls_x509_certificate_chain_add(&anchors, &root));

    (void)memset(&policy, 0, sizeof(policy));
    policy.trust_anchors = &anchors;
    {
        noxtls_x509_verify_flags_t flags = 0U;
        LB_CHECK_OK(noxtls_x509_verify_cert_with_policy(&leaf, &chain, &policy, &flags));
    }

    /* Signature verification negative branches: wrong issuer cert, NULL args. */
    LB_CHECK(noxtls_x509_certificate_verify_signature(&leaf, &rsa_root) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(noxtls_x509_certificate_verify_signature(NULL, &inter) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(noxtls_x509_certificate_verify_signature(&leaf, NULL) != NOXTLS_RETURN_SUCCESS);

    /* Self-signed CA + CRL write + nocopy parse + CRL verification & coverage enforcement. */
#if NOXTLS_HAVE_CERT_WRITE && NOXTLS_FEATURE_X509_CA
    {
        static const uint8_t oid_ec_pub[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 };
        static const uint8_t oid_p256_tlv[] = { 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
        ecc_key_t ca_key, leaf_key;
        noxtls_x509_signer_t ca_signer, leaf_signer;
        uint8_t ca_dn[128], leaf_dn[128], ca_spki[128], leaf_spki[128], pub_uncomp[65];
        uint32_t ca_dn_len = 0U, leaf_dn_len = 0U, ca_spki_len = 0U, leaf_spki_len = 0U, pub_len = sizeof(pub_uncomp);
        uint8_t ca_der[2048], csr_der[2048], issued_der[2048], crl_der[2048];
        uint32_t ca_der_len = 0U, csr_der_len = 0U, issued_der_len = 0U, crl_len = 0U;
        uint8_t ca_ser[4] = { 0x10, 0x01, 0x02, 0x03 };
        uint8_t lf_ser[4] = { 0x20, 0x04, 0x05, 0x06 };
        noxtls_x509_extensions_t ca_ext, req_ext;
        noxtls_x509_cert_params_t cert_p;
        noxtls_x509_csr_params_t csr_p;
        noxtls_x509_csr_t parsed_csr;
        noxtls_x509_issue_policy_t iss_pol;
        noxtls_x509_issue_params_t iss_p;
        noxtls_x509_general_name_t san[1];
        x509_certificate_t my_ca, my_leaf;
        x509_certificate_chain_t my_anchors;
        noxtls_x509_crl_params_t cp;
        noxtls_x509_revoked_t entries[2];
        noxtls_x509_crl_t crl;
        noxtls_x509_verify_flags_t flags = 0U;
        const uint8_t *ser = NULL;
        uint32_t ser_len = 0U;
        int64_t now = (int64_t)time(NULL);

        LB_CHECK_OK(noxtls_ecc_key_generate(&ca_key, NOXTLS_ECC_SECP256R1));
        LB_CHECK_OK(noxtls_ecc_key_generate(&leaf_key, NOXTLS_ECC_SECP256R1));
        LB_CHECK_OK(noxtls_x509_signer_init_ecc(&ca_signer, &ca_key, NOXTLS_HASH_SHA_256));
        LB_CHECK_OK(noxtls_x509_signer_init_ecc(&leaf_signer, &leaf_key, NOXTLS_HASH_SHA_256));

        LB_CHECK_OK(noxtls_x509_dn_from_string((const uint8_t *)"/O=CovTest/CN=CovCA", ca_dn, sizeof(ca_dn), &ca_dn_len));
        LB_CHECK_OK(noxtls_x509_dn_from_string((const uint8_t *)"/O=CovTest/CN=cov.local", leaf_dn, sizeof(leaf_dn), &leaf_dn_len));

        pub_len = sizeof(pub_uncomp);
        LB_CHECK_OK(noxtls_ecc_point_encode(&ca_key.Q, ca_key.curve, 0U, pub_uncomp, &pub_len));
        LB_CHECK_OK(noxtls_x509_write_spki(oid_ec_pub, sizeof(oid_ec_pub), oid_p256_tlv, sizeof(oid_p256_tlv),
                                           pub_uncomp, pub_len, ca_spki, sizeof(ca_spki), &ca_spki_len));
        pub_len = sizeof(pub_uncomp);
        LB_CHECK_OK(noxtls_ecc_point_encode(&leaf_key.Q, leaf_key.curve, 0U, pub_uncomp, &pub_len));
        LB_CHECK_OK(noxtls_x509_write_spki(oid_ec_pub, sizeof(oid_ec_pub), oid_p256_tlv, sizeof(oid_p256_tlv),
                                           pub_uncomp, pub_len, leaf_spki, sizeof(leaf_spki), &leaf_spki_len));

        (void)memset(&ca_ext, 0, sizeof(ca_ext));
        ca_ext.basic_constraints = NOXTLS_X509_BC_CA;
        ca_ext.key_usage_bits = (uint16_t)(X509_KEY_USAGE_KEY_CERT_SIGN | X509_KEY_USAGE_CRL_SIGN);
        ca_ext.add_subject_key_id = 1U;
        (void)memset(&cert_p, 0, sizeof(cert_p));
        cert_p.serial = ca_ser; cert_p.serial_len = sizeof(ca_ser);
        cert_p.issuer_der = ca_dn; cert_p.issuer_len = ca_dn_len;
        cert_p.subject_der = ca_dn; cert_p.subject_len = ca_dn_len;
        cert_p.not_before = now - 3600; cert_p.not_after = now + 86400;
        cert_p.spki = ca_spki; cert_p.spki_len = ca_spki_len;
        cert_p.extensions = &ca_ext;
        LB_CHECK_OK(noxtls_x509_write_certificate(&cert_p, &ca_signer, ca_der, sizeof(ca_der), &ca_der_len));

        LB_CHECK_OK(noxtls_x509_certificate_init(&my_ca));
        LB_CHECK_OK(noxtls_x509_certificate_parse_der(&my_ca, ca_der, ca_der_len));

        /* Create CSR with SAN + KU + EKU and issue leaf cert via noxtls_x509_issue_certificate(). */
        san[0].type = NOXTLS_X509_SAN_DNS;
        san[0].value = (const uint8_t *)"cov.local";
        san[0].value_len = 9U;
        (void)memset(&req_ext, 0, sizeof(req_ext));
        req_ext.san = san; req_ext.san_count = 1U;
        req_ext.key_usage_bits = X509_KEY_USAGE_DIGITAL_SIGNATURE;
        req_ext.ext_key_usage_bits = X509_EKU_SERVER_AUTH;
        (void)memset(&csr_p, 0, sizeof(csr_p));
        csr_p.subject_der = leaf_dn; csr_p.subject_len = leaf_dn_len;
        csr_p.spki = leaf_spki; csr_p.spki_len = leaf_spki_len;
        csr_p.extensions = &req_ext;
        LB_CHECK_OK(noxtls_x509_write_csr(&csr_p, &leaf_signer, csr_der, sizeof(csr_der), &csr_der_len));
        LB_CHECK_OK(noxtls_x509_csr_parse_der(&parsed_csr, csr_der, csr_der_len));
        LB_CHECK_OK(noxtls_x509_csr_verify_signature(&parsed_csr));

        (void)memset(&iss_pol, 0, sizeof(iss_pol));
        iss_pol.copy_flags = NOXTLS_X509_COPY_SAN | NOXTLS_X509_COPY_KEY_USAGE | NOXTLS_X509_COPY_EXT_KEY_USAGE;
        iss_pol.allowed_key_usage = X509_KEY_USAGE_DIGITAL_SIGNATURE;
        iss_pol.allowed_ext_key_usage = X509_EKU_SERVER_AUTH;
        (void)memset(&iss_p, 0, sizeof(iss_p));
        iss_p.issuer = &my_ca;
        iss_p.csr = &parsed_csr;
        iss_p.serial = lf_ser; iss_p.serial_len = sizeof(lf_ser);
        iss_p.not_before = now - 1800; iss_p.not_after = now + 7200;
        iss_p.policy = &iss_pol;
        LB_CHECK_OK(noxtls_x509_issue_certificate(&iss_p, &ca_signer, issued_der, sizeof(issued_der), &issued_der_len));

        LB_CHECK_OK(noxtls_x509_certificate_init(&my_leaf));
        LB_CHECK_OK(noxtls_x509_certificate_parse_der(&my_leaf, issued_der, issued_der_len));

        /* Issue CRL revoking my_leaf and test CRL verification + coverage enforcement. */
        (void)memset(entries, 0, sizeof(entries));
        entries[0].serial = my_leaf.serial_number;
        entries[0].serial_len = my_leaf.serial_number_len;
        entries[0].revocation_time = now - 600;
        entries[0].reason = NOXTLS_X509_CRL_REASON_KEY_COMPROMISE;
        entries[1].serial = rsa_leaf.serial_number;
        entries[1].serial_len = rsa_leaf.serial_number_len;
        entries[1].revocation_time = now - 300;
        entries[1].reason = NOXTLS_X509_CRL_REASON_SUPERSEDED;

        (void)memset(&cp, 0, sizeof(cp));
        cp.issuer = &my_ca;
        cp.this_update = now - 1800;
        cp.next_update = now + 86400;
        cp.crl_number = 1U;
        cp.revoked = entries;
        cp.revoked_count = 2U;

        LB_CHECK_OK(noxtls_x509_write_crl(&cp, &ca_signer, crl_der, sizeof(crl_der), &crl_len));
        LB_CHECK_OK(noxtls_x509_crl_init(&crl));
        LB_CHECK_OK(noxtls_x509_crl_parse_der_nocopy(&crl, crl_der, crl_len));
        LB_CHECK_EQ(noxtls_x509_crl_serial_is_revoked(&crl, &my_leaf), 1);
        LB_CHECK_EQ(noxtls_x509_crl_serial_is_revoked(&crl, &my_ca), 0);
        LB_CHECK_OK(noxtls_x509_crl_get_revoked_serial(&crl, 0U, &ser, &ser_len));
        LB_CHECK(ser != NULL && ser_len == my_leaf.serial_number_len);
        LB_CHECK(noxtls_x509_crl_get_revoked_serial(&crl, 99U, &ser, &ser_len) != NOXTLS_RETURN_SUCCESS);
        LB_CHECK_EQ(noxtls_x509_crl_serial_is_revoked(NULL, &my_leaf), 0);

        /* Verify my_leaf with CRL -> MUST return REVOKED; verify leaf (different CA) with require_crl_coverage=1 -> MUST fail. */
        LB_CHECK_OK(noxtls_x509_certificate_chain_init(&my_anchors));
        LB_CHECK_OK(noxtls_x509_certificate_chain_add(&my_anchors, &my_ca));
        (void)memset(&policy, 0, sizeof(policy));
        policy.trust_anchors = &my_anchors;
        policy.crl = &crl;
        policy.require_crl_coverage = 1U;
        LB_CHECK_EQ(noxtls_x509_verify_cert_with_policy(&my_leaf, NULL, &policy, &flags), NOXTLS_RETURN_CERT_REVOKED);

        policy.trust_anchors = &anchors;
        policy.crl = &crl;
        policy.require_crl_coverage = 1U;
        LB_CHECK_EQ(noxtls_x509_verify_cert_with_policy(&leaf, &chain, &policy, &flags), NOXTLS_RETURN_CRL_VERIFY_FAILED);

        noxtls_x509_crl_free(&crl);

        /* Truncated & malformed CRL parse errors. */
        LB_CHECK_OK(noxtls_x509_crl_init(&crl));
        LB_CHECK(noxtls_x509_crl_parse_der(&crl, crl_der, 10U) != NOXTLS_RETURN_SUCCESS);
        LB_CHECK(noxtls_x509_crl_parse_der_nocopy(&crl, NULL, 10U) != NOXTLS_RETURN_SUCCESS);
        noxtls_x509_crl_free(&crl);

        (void)noxtls_x509_certificate_chain_free(&my_anchors);
        (void)noxtls_x509_certificate_free(&my_leaf);
        (void)noxtls_x509_certificate_free(&my_ca);
        (void)noxtls_ecc_key_free(&leaf_key);
        (void)noxtls_ecc_key_free(&ca_key);
    }
#endif

    (void)noxtls_x509_certificate_chain_free(&chain);
    (void)noxtls_x509_certificate_chain_free(&anchors);
    (void)noxtls_x509_certificate_free(&leaf);
    (void)noxtls_x509_certificate_free(&inter);
    (void)noxtls_x509_certificate_free(&root);
    (void)noxtls_x509_certificate_free(&rsa_leaf);
    (void)noxtls_x509_certificate_free(&rsa_root);
    return lb_expect_no_leak(base, "crl and chain helpers");
}

/* ========================================================================= */
/* 3. X.509 CA issuance edge cases                                           */
/* ========================================================================= */
static int t_x509_ca_edges(void)
{
#if NOXTLS_FEATURE_X509_CA && NOXTLS_HAVE_CERT_WRITE
    noxtls_x509_csr_t csr;
    noxtls_x509_issue_params_t ip;
    noxtls_x509_signer_t signer;
    x509_certificate_t leaf;
    ecc_key_t key;
    uint8_t out[2048];
    uint32_t out_len = 0U;
    uint8_t serial[4] = { 0x01, 0x02, 0x03, 0x04 };
    size_t base = lb_alloc_live_bytes();

    /* Malformed CSR parse errors & NULL checks. */
    (void)memset(&csr, 0, sizeof(csr));
    LB_CHECK(noxtls_x509_csr_parse_der(NULL, serial, 4U) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(noxtls_x509_csr_parse_der(&csr, NULL, 4U) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(noxtls_x509_csr_parse_der(&csr, serial, 4U) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(noxtls_x509_csr_parse_pem(&csr, (const uint8_t *)"not pem", 7U, out, sizeof(out)) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(noxtls_x509_csr_verify_signature(NULL) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(noxtls_x509_csr_get_extension(NULL, serial, 4U, NULL, NULL, NULL) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(noxtls_x509_csr_get_san(NULL, 0U, NULL, NULL, NULL) != NOXTLS_RETURN_SUCCESS);

    /* Issue certificate argument validation: NULLs, non-CA issuer, empty serial, bad dates. */
    LB_CHECK_OK(noxtls_ecc_key_generate(&key, NOXTLS_ECC_SECP256R1));
    LB_CHECK_OK(noxtls_x509_signer_init_ecc(&signer, &key, NOXTLS_HASH_SHA_256));
    LB_CHECK_OK(noxtls_x509_certificate_init(&leaf));
    LB_CHECK_OK(noxtls_x509_certificate_parse_der(&leaf, lb_ec_server_cert, lb_ec_server_cert_len));

    (void)memset(&ip, 0, sizeof(ip));
    LB_CHECK(noxtls_x509_issue_certificate(NULL, &signer, out, sizeof(out), &out_len) != NOXTLS_RETURN_SUCCESS);
    LB_CHECK(noxtls_x509_issue_certificate(&ip, NULL, out, sizeof(out), &out_len) != NOXTLS_RETURN_SUCCESS);
    ip.issuer = &leaf; /* end-entity leaf is NOT a CA */
    ip.csr = &csr;
    ip.serial = serial;
    ip.serial_len = sizeof(serial);
    ip.not_before = 1700000000;
    ip.not_after = 1800000000;
    LB_CHECK(noxtls_x509_issue_certificate(&ip, &signer, out, sizeof(out), &out_len) != NOXTLS_RETURN_SUCCESS);

    (void)noxtls_x509_certificate_free(&leaf);
    (void)noxtls_ecc_key_free(&key);
    return lb_expect_no_leak(base, "x509 ca edges");
#else
    return LB_SKIP;
#endif
}

static const lb_test_case_t k_cases[] = {
    { "x509_cov_malformed_pkcs8", t_x509_malformed_pkcs8 },
    { "x509_cov_crl_and_chain", t_x509_crl_and_chain_helpers },
    { "x509_cov_ca_edges", t_x509_ca_edges },
};

int main(int argc, char **argv)
{
    return lb_main(argc, argv, "x509_cov_extra", k_cases, sizeof(k_cases) / sizeof(k_cases[0]));
}
