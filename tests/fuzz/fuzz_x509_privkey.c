/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* File:    fuzz_x509_privkey.c
* Summary: libFuzzer target for X.509 private key DER/PEM and password-
*          encrypted key parsing.
*****************************************************************************/

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "noxtls_common.h"
#include "certs/noxtls_x509.h"

#define FUZZ_MAX_PRIVKEY_INPUT 32768U
#define FUZZ_DER_TO_PEM_MAX_IN 4096U

static size_t fuzz_wrap_der_as_pem(const uint8_t *der, size_t der_len,
                                   uint8_t *out, size_t out_cap)
{
    static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    static const char hdr[] = "-----BEGIN EC PRIVATE KEY-----\n";
    static const char ftr[] = "\n-----END EC PRIVATE KEY-----\n";
    size_t pos = 0U;
    size_t i = 0U;
    size_t col = 0U;

    if ((der_len == 0U) || (der_len > FUZZ_DER_TO_PEM_MAX_IN)) {
        return 0U;
    }
    if ((sizeof(hdr) - 1U) + ((der_len + 2U) / 3U) * 4U + (der_len / 48U) + (sizeof(ftr) - 1U) + 4U > out_cap) {
        return 0U;
    }

    memcpy(out + pos, hdr, sizeof(hdr) - 1U);
    pos += sizeof(hdr) - 1U;

    for (i = 0U; i < der_len; i += 3U) {
        uint32_t v = ((uint32_t)der[i]) << 16U;
        if ((i + 1U) < der_len) {
            v |= ((uint32_t)der[i + 1U]) << 8U;
        }
        if ((i + 2U) < der_len) {
            v |= (uint32_t)der[i + 2U];
        }
        out[pos++] = (uint8_t)b64[(v >> 18U) & 0x3FU];
        out[pos++] = (uint8_t)b64[(v >> 12U) & 0x3FU];
        out[pos++] = ((i + 1U) < der_len) ? (uint8_t)b64[(v >> 6U) & 0x3FU] : (uint8_t)'=';
        out[pos++] = ((i + 2U) < der_len) ? (uint8_t)b64[v & 0x3FU] : (uint8_t)'=';
        col += 4U;
        if (col >= 64U && (i + 3U) < der_len) {
            out[pos++] = (uint8_t)'\n';
            col = 0U;
        }
    }

    memcpy(out + pos, ftr, sizeof(ftr) - 1U);
    pos += sizeof(ftr) - 1U;
    return pos;
}

static void exercise_parsed_key(const x509_private_key_t *key)
{
    uint32_t out_len = 0U;
    uint32_t out_param = 0U;

    (void)noxtls_x509_private_key_get_eddsa_seed(key, &out_len);
    (void)noxtls_x509_private_key_get_pqc_secret(key, &out_len, &out_param);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    x509_private_key_t key;

    if (size > FUZZ_MAX_PRIVKEY_INPUT) {
        return 0;
    }

    /* 1. Unencrypted DER private key parse (PKCS#1 / PKCS#8 / SEC1) */
    if (noxtls_x509_private_key_init(&key) == NOXTLS_RETURN_SUCCESS) {
        if (noxtls_x509_private_key_parse_der(&key, data, (uint32_t)size) == NOXTLS_RETURN_SUCCESS) {
            exercise_parsed_key(&key);
        }
        (void)noxtls_x509_private_key_free(&key);
    }

    /* 2. Unencrypted PEM private key parse */
    if (noxtls_x509_private_key_init(&key) == NOXTLS_RETURN_SUCCESS) {
        if (noxtls_x509_private_key_parse_pem(&key, data, (uint32_t)size) == NOXTLS_RETURN_SUCCESS) {
            exercise_parsed_key(&key);
        }
        (void)noxtls_x509_private_key_free(&key);
    }

    /* 2b. Synthesize PEM armor from DER inputs in memory so PEM parsing is exercised
     *     without storing PEM-formatted private key fixtures in the repository. */
    if ((size >= 2U) && (size <= FUZZ_DER_TO_PEM_MAX_IN) && (data[0] == 0x30U)) {
        uint8_t pem_buf[6144];
        size_t pem_len = fuzz_wrap_der_as_pem(data, size, pem_buf, sizeof(pem_buf));
        if (pem_len > 0U) {
            if (noxtls_x509_private_key_init(&key) == NOXTLS_RETURN_SUCCESS) {
                if (noxtls_x509_private_key_parse_pem(&key, pem_buf, (uint32_t)pem_len) == NOXTLS_RETURN_SUCCESS) {
                    exercise_parsed_key(&key);
                }
                (void)noxtls_x509_private_key_free(&key);
            }
            if (noxtls_x509_private_key_init(&key) == NOXTLS_RETURN_SUCCESS) {
                static const uint8_t pw[] = "test";
                if (noxtls_x509_private_key_parse_pem_with_password(
                        &key, pem_buf, (uint32_t)pem_len, pw, 4U) == NOXTLS_RETURN_SUCCESS) {
                    exercise_parsed_key(&key);
                }
                (void)noxtls_x509_private_key_free(&key);
            }
        }
    }

    /* 3. Password-protected PEM and DER parse using a small password slice */
    if (size >= 2U) {
        uint32_t pw_len = (uint32_t)(data[0] & 0x0FU);
        const uint8_t *pw = data + 1U;
        const uint8_t *payload = NULL;
        uint32_t payload_len = 0U;

        if ((size_t)(1U + pw_len) <= size) {
            payload = data + 1U + pw_len;
            payload_len = (uint32_t)(size - 1U - pw_len);

            if (noxtls_x509_private_key_init(&key) == NOXTLS_RETURN_SUCCESS) {
                if (noxtls_x509_private_key_parse_pem_with_password(&key, payload, payload_len,
                                                                    pw, pw_len) == NOXTLS_RETURN_SUCCESS) {
                    exercise_parsed_key(&key);
                }
                (void)noxtls_x509_private_key_free(&key);
            }

            if (noxtls_x509_private_key_init(&key) == NOXTLS_RETURN_SUCCESS) {
                if (noxtls_x509_private_key_parse_der_with_password(&key, payload, payload_len,
                                                                    pw, pw_len) == NOXTLS_RETURN_SUCCESS) {
                    exercise_parsed_key(&key);
                }
                (void)noxtls_x509_private_key_free(&key);
            }
        }
    }

    return 0;
}
