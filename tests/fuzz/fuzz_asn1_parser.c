/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    fuzz_asn1_parser.c
* Summary: libFuzzer target for ASN.1 DER TLV parser, DER encoders, DN/time
*          parsers, and strict X.509 extension DER walker.
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>

#include "noxtls_common.h"
#include "certs/asn1.h"
#include "certs/noxtls_x509.h"
#include "certs/noxtls_x509_ext.h"

#define FUZZ_MAX_ASN1_INPUT 32768U

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    uint8_t dn_out[256];
    uint8_t time_out[64];
    noxtls_x509_extension_iter_t iter;
    noxtls_x509_extension_t ext;
    int found = 0;
    static const uint8_t san_oid[] = { 0x55U, 0x1DU, 0x11U }; /* 2.5.29.17 */

    if (size > FUZZ_MAX_ASN1_INPUT) {
        return 0;
    }

    /* 1. Direct ASN.1 DER structural parser (TLV, INTEGER, OID, BIT/OCTET STRING, SEQUENCE, SET) */
    (void)noxtls_parse_der(data, (uint32_t)size);

    /* 2. Distinguished Name and UTCTime/GeneralizedTime parsers */
    (void)noxtls_x509_parse_distinguished_name(data, (uint32_t)size, dn_out, (uint32_t)sizeof(dn_out));
    (void)noxtls_x509_parse_time(data, (uint32_t)size, time_out, (uint32_t)sizeof(time_out));

    /* 3. Strict X.509 Extensions DER walker */
    if (noxtls_x509_extension_iter_init_der(&iter, data, (uint32_t)size) == NOXTLS_RETURN_SUCCESS) {
        uint32_t i;
        for (i = 0U; i < 32U; i++) {
            int has_ext = 0;
            if (noxtls_x509_extension_iter_next(&iter, &ext, &has_ext) != NOXTLS_RETURN_SUCCESS || !has_ext) {
                break;
            }
        }
    }
    (void)noxtls_x509_extensions_find_der(data, (uint32_t)size, san_oid, (uint32_t)sizeof(san_oid), &ext, &found);

    /* 4. Round-trip ASN.1 DER encoding helpers -> DER parser */
    if (size > 0U && size <= 512U) {
        uint8_t enc_buf[1024];
        uint32_t n;

        n = noxtls_asn1_put_integer(enc_buf, (uint32_t)sizeof(enc_buf), data, (uint32_t)size);
        if (n > 0U) {
            (void)noxtls_parse_der(enc_buf, n);
        }

        n = noxtls_asn1_put_octet_string(enc_buf, (uint32_t)sizeof(enc_buf), data, (uint32_t)size);
        if (n > 0U) {
            (void)noxtls_parse_der(enc_buf, n);
        }

        n = noxtls_asn1_put_bit_string(enc_buf, (uint32_t)sizeof(enc_buf), data, (uint32_t)size);
        if (n > 0U) {
            (void)noxtls_parse_der(enc_buf, n);
        }

        n = noxtls_asn1_put_oid_raw(enc_buf, (uint32_t)sizeof(enc_buf), data, (uint32_t)size);
        if (n > 0U) {
            (void)noxtls_parse_der(enc_buf, n);
        }

        n = noxtls_asn1_put_sequence(enc_buf, (uint32_t)sizeof(enc_buf), data, (uint32_t)size);
        if (n > 0U) {
            (void)noxtls_parse_der(enc_buf, n);
        }

        n = noxtls_asn1_put_set(enc_buf, (uint32_t)sizeof(enc_buf), data, (uint32_t)size);
        if (n > 0U) {
            (void)noxtls_parse_der(enc_buf, n);
        }

        n = noxtls_asn1_put_explicit(enc_buf, (uint32_t)sizeof(enc_buf), (uint8_t)(data[0] & 0x1FU),
                                     data, (uint32_t)size);
        if (n > 0U) {
            (void)noxtls_parse_der(enc_buf, n);
        }
    }

    return 0;
}
