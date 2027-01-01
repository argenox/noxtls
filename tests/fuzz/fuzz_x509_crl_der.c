/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    fuzz_x509_crl_der.c
* Summary: libFuzzer target for X.509 CRL DER/PEM parsing and revoked serial
*          inspection.
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>

#include "noxtls_common.h"
#include "certs/noxtls_x509.h"

#define FUZZ_MAX_CRL_INPUT 65536U

static void exercise_parsed_crl(const noxtls_x509_crl_t *crl)
{
    uint32_t i;
    uint8_t dn_buf[256];

    if (crl->issuer != NULL && crl->issuer_len > 0U) {
        (void)noxtls_x509_parse_distinguished_name(crl->issuer, crl->issuer_len,
                                                   dn_buf, (uint32_t)sizeof(dn_buf));
    }

    for (i = 0U; i < crl->revoked_count && i < 16U; i++) {
        const uint8_t *serial = NULL;
        uint32_t serial_len = 0U;
        (void)noxtls_x509_crl_get_revoked_serial(crl, i, &serial, &serial_len);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    noxtls_x509_crl_t crl;

    if (size > FUZZ_MAX_CRL_INPUT) {
        return 0;
    }

    /* 1. Owned DER CRL parse */
    if (noxtls_x509_crl_init(&crl) == NOXTLS_RETURN_SUCCESS) {
        if (noxtls_x509_crl_parse_der(&crl, data, (uint32_t)size) == NOXTLS_RETURN_SUCCESS) {
            exercise_parsed_crl(&crl);
        }
        noxtls_x509_crl_free(&crl);
    }

    /* 2. PEM CRL parse */
    if (noxtls_x509_crl_init(&crl) == NOXTLS_RETURN_SUCCESS) {
        if (noxtls_x509_crl_parse_pem(&crl, data, (uint32_t)size) == NOXTLS_RETURN_SUCCESS) {
            exercise_parsed_crl(&crl);
        }
        noxtls_x509_crl_free(&crl);
    }

    /* 3. Zero-copy DER CRL parse */
    if (noxtls_x509_crl_init(&crl) == NOXTLS_RETURN_SUCCESS) {
        if (noxtls_x509_crl_parse_der_nocopy(&crl, data, (uint32_t)size) == NOXTLS_RETURN_SUCCESS) {
            exercise_parsed_crl(&crl);
        }
        noxtls_x509_crl_free(&crl);
    }

    return 0;
}
