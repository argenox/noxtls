/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    fuzz_x509_cert_der.c
* Summary: libFuzzer target for X.509 certificate DER/PEM parsing, SANs,
*          extensions, and hostname matching.
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>

#include "noxtls_common.h"
#include "certs/noxtls_x509.h"
#include "certs/noxtls_x509_ext.h"

#define FUZZ_MAX_CERT_INPUT 65536U

static void exercise_parsed_cert(const x509_certificate_t *cert)
{
    static const uint8_t host_exact[] = "example.com";
    static const uint8_t host_sub[] = "sub.example.com";
    static const uint8_t host_local[] = "localhost";
    uint8_t dn_buf[256];
    uint32_t san_count;
    uint32_t i;
    noxtls_x509_extension_iter_t ext_iter;

    (void)noxtls_x509_certificate_matches_hostname(cert, host_exact, (uint32_t)(sizeof(host_exact) - 1U));
    (void)noxtls_x509_certificate_matches_hostname(cert, host_sub, (uint32_t)(sizeof(host_sub) - 1U));
    (void)noxtls_x509_certificate_matches_hostname(cert, host_local, (uint32_t)(sizeof(host_local) - 1U));

    (void)noxtls_x509_certificate_get_subject_dn(cert, dn_buf, (uint32_t)sizeof(dn_buf));
    (void)noxtls_x509_certificate_get_issuer_dn(cert, dn_buf, (uint32_t)sizeof(dn_buf));
    (void)noxtls_x509_certificate_check_validity(cert);

    san_count = noxtls_x509_certificate_san_count(cert, NOXTLS_X509_SAN_ANY);
    (void)noxtls_x509_certificate_san_count(cert, NOXTLS_X509_SAN_DNS);
    (void)noxtls_x509_certificate_san_count(cert, NOXTLS_X509_SAN_IP);

    for (i = 0U; i < san_count && i < 16U; i++) {
        const uint8_t *san_val = NULL;
        uint32_t san_len = 0U;
        (void)noxtls_x509_certificate_get_san(cert, NOXTLS_X509_SAN_ANY, i, &san_val, &san_len);
    }

    if (noxtls_x509_extension_iter_init(&ext_iter, cert) == NOXTLS_RETURN_SUCCESS) {
        for (i = 0U; i < 32U; i++) {
            noxtls_x509_extension_t ext;
            int has_ext = 0;
            if (noxtls_x509_extension_iter_next(&ext_iter, &ext, &has_ext) != NOXTLS_RETURN_SUCCESS || !has_ext) {
                break;
            }
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    x509_certificate_t cert;
    const uint8_t *spki_oid = NULL;
    uint32_t spki_oid_len = 0U;

    if (size > FUZZ_MAX_CERT_INPUT) {
        return 0;
    }

    /* 1. Owned DER parse */
    if (noxtls_x509_certificate_init(&cert) == NOXTLS_RETURN_SUCCESS) {
        if (noxtls_x509_certificate_parse_der(&cert, data, (uint32_t)size) == NOXTLS_RETURN_SUCCESS) {
            exercise_parsed_cert(&cert);
        }
        (void)noxtls_x509_certificate_free(&cert);
    }

    /* 2. PEM parse */
    if (noxtls_x509_certificate_init(&cert) == NOXTLS_RETURN_SUCCESS) {
        if (noxtls_x509_certificate_parse_pem(&cert, data, (uint32_t)size) == NOXTLS_RETURN_SUCCESS) {
            exercise_parsed_cert(&cert);
        }
        (void)noxtls_x509_certificate_free(&cert);
    }

    /* 3. Borrowed zero-copy DER parse + fast SPKI OID walk */
    if (noxtls_x509_certificate_init(&cert) == NOXTLS_RETURN_SUCCESS) {
        if (noxtls_x509_certificate_parse_der_nocopy(&cert, data, (uint32_t)size) == NOXTLS_RETURN_SUCCESS) {
            exercise_parsed_cert(&cert);
        }
        (void)noxtls_x509_certificate_free(&cert);
    }

    (void)noxtls_x509_der_get_spki_algorithm(data, (uint32_t)size, &spki_oid, &spki_oid_len);

    return 0;
}
