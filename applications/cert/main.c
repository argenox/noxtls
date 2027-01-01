/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
*
*
* NOTICE:  All information contained herein, source code, binaries and
* derived works is, and remains
* the property of Argenox Technologies and its suppliers,
* if any.  The intellectual and technical concepts contained
* herein are proprietary to Argenox Technologies
* and its suppliers may be covered by U.S. and Foreign Patents,
* patents in process, and are protected by trade secret or copyright law.
* Dissemination of this information or reproduction of this material
* is strictly forbidden unless prior written permission is obtained
* from Argenox Technologies.
*
* THIS SOFTWARE IS PROVIDED BY ARGENOX "AS IS" AND
* ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
* WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
* DISCLAIMED. IN NO EVENT SHALL ARGENOX TECHNOLOGIES LLC BE LIABLE FOR ANY
* DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
* (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
* LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
* ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
* (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
* SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*
* CONTACT: info@argenox.com
*
*
* This file is part of the NoxTLS Library.
*
* File:    main.c
* Summary: X.509 Certificate & PKI Utility Application
*
*/

/**
 * @file main.c
 * @brief X.509 certificate, key, CRL, PKCS#12, OCSP, and CMS utility.
 * @defgroup noxtls_app_cert Cert utility
 * @details
 * Operations: read, write, info, convert, verify, keyinfo, keymatch, keywrite,
 * crl, pkcs12, ocsp, cms, debug, keydebug.
 */

/* MUST be the FIRST #include: app-local noxtls_config.h (project policy) */
#include "noxtls_config.h"

#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#include "noxtls_version.h"
#include "noxtls-lib/common/noxtls_memory.h"
#include "noxtls-lib/common/noxtls_memory_compat.h"
#include "noxtls-lib/common/noxtls_time.h"
#include "noxtls_common.h"
#include "noxtls-lib/certs/noxtls_x509.h"
#include "noxtls-lib/certs/noxtls_x509_pin.h"
#include "noxtls-lib/certs/noxtls_keys.h"
#include "noxtls-lib/certs/certificates.h"
#if NOXTLS_FEATURE_PKCS12
#include "noxtls-lib/certs/noxtls_pkcs12.h"
#endif
#if NOXTLS_FEATURE_OCSP
#include "noxtls-lib/certs/noxtls_ocsp.h"
#endif
#if NOXTLS_FEATURE_CMS
#include "noxtls-lib/certs/noxtls_cms.h"
#include "noxtls-lib/certs/noxtls_x509_signer.h"
#endif
#include "noxtls-lib/pkc/rsa/noxtls_rsa.h"
#if NOXTLS_FEATURE_ED25519
#include "noxtls-lib/pkc/ed25519/noxtls_ed25519.h"
#endif
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
#include "noxtls-lib/pkc/ed448/noxtls_ed448.h"
#endif
#if NOXTLS_FEATURE_X25519
#include "noxtls-lib/pkc/x25519/noxtls_x25519.h"
#endif
#if NOXTLS_FEATURE_X448
#include "noxtls-lib/pkc/x448/noxtls_x448.h"
#endif
#if NOXTLS_FEATURE_SHA256
#include "noxtls-lib/mdigest/sha256/noxtls_sha256.h"
#endif
#include "utility/base64.h"
#include "noxtls_ct.h"

/* ============================================================================
 * Application-private static workspace (per project policy)
 * ============================================================================ */
static uint8_t  g_app_workspace[NOXTLS_APP_STATIC_BUFFER_SIZE];
static size_t   g_app_workspace_off = 0U;
#define APP_WORKSPACE_ALIGN ((size_t)16U)

static void *app_workspace_alloc(size_t n)
{
    size_t off = (g_app_workspace_off + (APP_WORKSPACE_ALIGN - 1U)) &
                 ~(APP_WORKSPACE_ALIGN - 1U);
    if(n == 0U || off > sizeof(g_app_workspace) ||
       n > sizeof(g_app_workspace) - off) {
        return NULL;
    }
    g_app_workspace_off = off + n;
    return &g_app_workspace[off];
}

/**
 * @internal
 * @brief App workspace free.
 * @param p Parameter.
 */
static void app_workspace_free(void *p)
{
    (void)p;
}

/**
 * @internal
 * @brief App workspace reset.
 */
static void app_workspace_reset(void)
{
    if(g_app_workspace_off > 0U) {
        noxtls_secure_zero(g_app_workspace, g_app_workspace_off);
    }
    g_app_workspace_off = 0U;
}

#undef malloc
#undef free
#define malloc(n) app_workspace_alloc(n)
#define free(p)   app_workspace_free(p)

#ifdef NOXTLS_VERSION_MAJOR
#define APP_VERSION_MAJOR NOXTLS_VERSION_MAJOR
#define APP_VERSION_MINOR NOXTLS_VERSION_MINOR
#define APP_VERSION_BUILD NOXTLS_VERSION_PATCH
#else
#define APP_VERSION_MAJOR 0
#define APP_VERSION_MINOR 5
#define APP_VERSION_BUILD 50
#endif

typedef enum {
    CERT_OP_READ,
    CERT_OP_WRITE,
    CERT_OP_INFO,
    CERT_OP_CONVERT,
    CERT_OP_VERIFY,
    CERT_OP_KEY_INFO,
    CERT_OP_KEY_MATCH,
    CERT_OP_KEY_WRITE,
    CERT_OP_CRL,
    CERT_OP_PKCS12,
    CERT_OP_OCSP,
    CERT_OP_CMS,
    CERT_OP_DEBUG,
    CERT_OP_KEY_DEBUG
} cert_operation_t;

typedef enum {
    CERT_FORMAT_AUTO = 0,
    CERT_FORMAT_DER,
    CERT_FORMAT_PEM
} cert_format_t;

uint8_t debug_lvl = 0;

/* ============================================================================
 * File, Option, Password, Time, and Formatting Helpers
 * ============================================================================ */

static FILE *noxtls_fopen(const uint8_t *filename, const uint8_t *mode)
{
#ifdef _MSC_VER
    FILE *fp = NULL;
    if(fopen_s(&fp, (const char *)filename, (const char *)mode) != 0) {
        return NULL;
    }
    return fp;
#else
    return fopen((const char *)filename, (const char *)mode);
#endif
}

static FILE *noxtls_fopen_private(const uint8_t *filename)
{
#ifdef _WIN32
    return noxtls_fopen(filename, (const uint8_t *)"wb");
#else
    FILE *fp = NULL;
    int fd = open((const char *)filename, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, (mode_t)0600);

    if(fd < 0) {
        return NULL;
    }
    if(fchmod(fd, (mode_t)0600) != 0) {
        (void)close(fd);
        return NULL;
    }
    fp = fdopen(fd, "wb");
    if(fp == NULL) {
        (void)close(fd);
    }
    return fp;
#endif
}

/**
 * @internal
 * @brief Parse format.
 * @param format Parameter.
 * @param parsed Parameter.
 * @return Status code or result value.
 */
static int parse_format(const uint8_t *format, cert_format_t *parsed)
{
    if(parsed == NULL) {
        return -1;
    }
    if(format == NULL || noxtls_u8_strcmp(format, (const uint8_t *)"auto") == 0) {
        *parsed = CERT_FORMAT_AUTO;
        return 0;
    }
    if(noxtls_u8_strcmp(format, (const uint8_t *)"der") == 0 ||
       noxtls_u8_strcmp(format, (const uint8_t *)"DER") == 0) {
        *parsed = CERT_FORMAT_DER;
        return 0;
    }
    if(noxtls_u8_strcmp(format, (const uint8_t *)"pem") == 0 ||
       noxtls_u8_strcmp(format, (const uint8_t *)"PEM") == 0) {
        *parsed = CERT_FORMAT_PEM;
        return 0;
    }
    return -1;
}

/**
 * @internal
 * @brief Arg eq.
 * @param arg Parameter.
 * @param opt Parameter.
 * @return Status code or result value.
 */
static int arg_eq(const uint8_t *arg, const char *opt)
{
    return ((arg != NULL) && (opt != NULL) && (strcmp((const char *)arg, opt) == 0)) ? 1 : 0;
}

/**
 * @internal
 * @brief Arg is any.
 * @param arg Parameter.
 * @param o1 Parameter.
 * @param o2 Parameter.
 * @param o3 Parameter.
 * @return Status code or result value.
 */
static int arg_is_any(const uint8_t *arg, const char *o1, const char *o2, const char *o3)
{
    return (arg_eq(arg, o1) || arg_eq(arg, o2) || arg_eq(arg, o3)) ? 1 : 0;
}

/* Match an option that takes a value. Returns:
 *   1 if matched (advances *idx if value was in next argv element)
 *   0 if not matched
 *  -1 if matched but missing required value */
/**
 * @internal
 * @brief Arg take val.
 * @param argc Parameter.
 * @param argv Parameter.
 * @param idx Parameter.
 * @param o1 Parameter.
 * @param o2 Parameter.
 * @param o3 Parameter.
 * @param val_out Parameter.
 * @return Status code or result value.
 */
static int arg_take_val(int argc, uint8_t **argv, int *idx,
                        const char *o1, const char *o2, const char *o3,
                        const uint8_t **val_out)
{
    const uint8_t *arg = argv[*idx];
    const char *opts[3];
    int k;

    opts[0] = o1;
    opts[1] = o2;
    opts[2] = o3;

    for(k = 0; k < 3; k++) {
        size_t olen;
        if(opts[k] == NULL) {
            continue;
        }
        if(strcmp((const char *)arg, opts[k]) == 0) {
            if((*idx + 1) >= argc) {
                printf("Error: Option '%s' requires an argument\n", opts[k]);
                return -1;
            }
            *idx += 1;
            *val_out = argv[*idx];
            return 1;
        }
        olen = strlen(opts[k]);
        if((olen > 2U) && (strncmp((const char *)arg, opts[k], olen) == 0) && (arg[olen] == (uint8_t)'=')) {
            *val_out = &arg[olen + 1U];
            return 1;
        }
    }
    return 0;
}

/**
 * @internal
 * @brief Parse int64 str.
 * @param s Parameter.
 * @param out Parameter.
 * @return Status code or result value.
 */
static int parse_int64_str(const uint8_t *s, int64_t *out)
{
    char *endp = NULL;
    long long v;

    if((s == NULL) || (s[0] == 0U) || (out == NULL)) {
        return -1;
    }
    v = strtoll((const char *)s, &endp, 10);
    if((endp == NULL) || (*endp != '\0')) {
        return -1;
    }
    *out = (int64_t)v;
    return 0;
}

/**
 * @internal
 * @brief Read file alloc.
 * @param filename Parameter.
 * @param data Parameter.
 * @param len Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t read_file_alloc(const uint8_t *filename, uint8_t **data, uint32_t *len)
{
    FILE *fp = NULL;
    long file_size = 0;
    uint8_t *buffer = NULL;

    if(filename == NULL || data == NULL || len == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    fp = noxtls_fopen(filename, (const uint8_t *)"rb");
    if(fp == NULL) {
        return NOXTLS_RETURN_FAILED;
    }
    if(fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NOXTLS_RETURN_FAILED;
    }
    file_size = ftell(fp);
    if(file_size < 0 || (unsigned long)file_size > (unsigned long)UINT32_MAX) {
        fclose(fp);
        return NOXTLS_RETURN_FAILED;
    }
    if(fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return NOXTLS_RETURN_FAILED;
    }

    buffer = (uint8_t *)malloc((size_t)file_size + 1U);
    if(buffer == NULL) {
        fclose(fp);
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    if(file_size > 0) {
        size_t read_count = fread(buffer, 1, (size_t)file_size, fp);
        if(read_count != (size_t)file_size) {
            free(buffer);
            fclose(fp);
            return NOXTLS_RETURN_FAILED;
        }
    }
    buffer[file_size] = 0U;

    fclose(fp);
    *data = buffer;
    *len = (uint32_t)file_size;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @internal
 * @brief Write file bytes.
 * @param filename Parameter.
 * @param data Parameter.
 * @param len Parameter.
 * @param is_private Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t write_file_bytes(const uint8_t *filename, const uint8_t *data, uint32_t len, int is_private)
{
    FILE *fp = (is_private != 0) ? noxtls_fopen_private(filename)
                                 : noxtls_fopen(filename, (const uint8_t *)"wb");
    if(fp == NULL) {
        return NOXTLS_RETURN_FAILED;
    }
    if((len > 0U) && (fwrite(data, 1U, (size_t)len, fp) != (size_t)len)) {
        fclose(fp);
        return NOXTLS_RETURN_FAILED;
    }
    fclose(fp);
    return NOXTLS_RETURN_SUCCESS;
}

/* Resolve OpenSSL-style password specifier: pass:<str>, env:<VAR>, file:<path>, or literal <str>. */
/**
 * @internal
 * @brief Resolve pass arg.
 * @param spec Parameter.
 * @param out Parameter.
 * @param out_max Parameter.
 * @param out_len Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t resolve_pass_arg(const uint8_t *spec, uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    const char *s = (const char *)spec;
    size_t len = 0U;

    if((spec == NULL) || (out == NULL) || (out_len == NULL) || (out_max == 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    *out_len = 0U;
    out[0] = 0U;

    if(strncmp(s, "pass:", 5U) == 0) {
        const char *p = s + 5U;
        len = strlen(p);
        if(len >= (size_t)out_max) {
            return NOXTLS_RETURN_BUFFER_TOO_SMALL;
        }
        memcpy(out, p, len + 1U);
        *out_len = (uint32_t)len;
        return NOXTLS_RETURN_SUCCESS;
    }
    if(strncmp(s, "env:", 4U) == 0) {
        const char *env_val = getenv(s + 4U);
        if(env_val == NULL) {
            printf("Error: Environment variable '%s' is not set\n", s + 4U);
            return NOXTLS_RETURN_FAILED;
        }
        len = strlen(env_val);
        if(len >= (size_t)out_max) {
            return NOXTLS_RETURN_BUFFER_TOO_SMALL;
        }
        memcpy(out, env_val, len + 1U);
        *out_len = (uint32_t)len;
        return NOXTLS_RETURN_SUCCESS;
    }
    if(strncmp(s, "file:", 5U) == 0) {
        FILE *fp = noxtls_fopen((const uint8_t *)(s + 5U), (const uint8_t *)"rb");
        if(fp == NULL) {
            printf("Error: Cannot open password file '%s'\n", s + 5U);
            return NOXTLS_RETURN_FAILED;
        }
        if(fgets((char *)out, (int)out_max, fp) == NULL) {
            fclose(fp);
            out[0] = 0U;
            *out_len = 0U;
            return NOXTLS_RETURN_SUCCESS;
        }
        fclose(fp);
        len = strlen((const char *)out);
        while((len > 0U) && ((out[len - 1U] == (uint8_t)'\n') || (out[len - 1U] == (uint8_t)'\r'))) {
            len -= 1U;
            out[len] = 0U;
        }
        *out_len = (uint32_t)len;
        return NOXTLS_RETURN_SUCCESS;
    }

    /* Literal password */
    len = strlen(s);
    if(len >= (size_t)out_max) {
        return NOXTLS_RETURN_BUFFER_TOO_SMALL;
    }
    memcpy(out, s, len + 1U);
    *out_len = (uint32_t)len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @internal
 * @brief Buffer looks like pem.
 * @param data Parameter.
 * @param len Parameter.
 * @return Status code or result value.
 */
static int buffer_looks_like_pem(const uint8_t *data, uint32_t len)
{
    uint32_t i;
    if((data == NULL) || (len < 11U)) {
        return 0;
    }
    for(i = 0U; i + 11U <= len; i++) {
        if(memcmp(&data[i], "-----BEGIN ", 11U) == 0) {
            return 1;
        }
    }
    return 0;
}

/**
 * @internal
 * @brief Load certificate with format.
 * @param cert Parameter.
 * @param input_file Parameter.
 * @param input_format Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t load_certificate_with_format(
    x509_certificate_t *cert,
    const uint8_t *input_file,
    cert_format_t input_format)
{
    uint8_t *data = NULL;
    uint32_t len = 0U;
    noxtls_return_t rc;
    int try_pem = 0;

    rc = read_file_alloc(input_file, &data, &len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    if(input_format == CERT_FORMAT_PEM) {
        try_pem = 1;
    } else if(input_format == CERT_FORMAT_DER) {
        try_pem = 0;
    } else {
        try_pem = buffer_looks_like_pem(data, len);
    }

    if(try_pem != 0) {
        uint32_t offset = 0U;
        noxtls_pem_block_t blk;
        int found = 0;

        while(noxtls_pem_next(data, len, &offset, &blk) == NOXTLS_RETURN_SUCCESS) {
            if((noxtls_pem_label_is(&blk, (const uint8_t *)"CERTIFICATE") != 0) ||
               (noxtls_pem_label_is(&blk, (const uint8_t *)"X509 CERTIFICATE") != 0) ||
               (noxtls_pem_label_is(&blk, (const uint8_t *)"TRUSTED CERTIFICATE") != 0)) {
                uint8_t *der = (uint8_t *)malloc((size_t)blk.body_len + 1U);
                uint32_t der_len = 0U;
                if(der == NULL) {
                    free(data);
                    return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
                }
                rc = noxtls_pem_decode(&blk, der, blk.body_len, &der_len);
                if(rc == NOXTLS_RETURN_SUCCESS) {
                    rc = noxtls_x509_certificate_parse_der(cert, der, der_len);
                }
                free(der);
                found = 1;
                break;
            }
        }
        if(found == 0) {
            rc = noxtls_x509_certificate_parse_pem(cert, data, len);
        }
    } else {
        rc = noxtls_x509_certificate_parse_der(cert, data, len);
    }

    free(data);
    return rc;
}

/**
 * @internal
 * @brief Load cert chain file.
 * @param chain Parameter.
 * @param filename Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t load_cert_chain_file(x509_certificate_chain_t *chain, const uint8_t *filename)
{
    uint8_t *data = NULL;
    uint32_t len = 0U;
    uint32_t added = 0U;
    uint32_t failed = 0U;
    noxtls_return_t rc;

    rc = read_file_alloc(filename, &data, &len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    if(buffer_looks_like_pem(data, len) != 0) {
        rc = noxtls_x509_certificate_chain_add_pem(chain, data, len, &added, &failed);
        if((rc != NOXTLS_RETURN_SUCCESS) && (added > 0U)) {
            printf("Warning: Loaded %u certificate(s) from %s (%u skipped due to parse errors)\n",
                   added, (const char *)filename, failed);
            rc = NOXTLS_RETURN_SUCCESS;
        }
    } else {
        rc = noxtls_x509_certificate_chain_add_der(chain, data, len);
    }

    free(data);
    return rc;
}

/**
 * @internal
 * @brief Load private key ex.
 * @param key Parameter.
 * @param input_file Parameter.
 * @param input_format Parameter.
 * @param password Parameter.
 * @param password_len Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t load_private_key_ex(
    x509_private_key_t *key,
    const uint8_t *input_file,
    cert_format_t input_format,
    const uint8_t *password,
    uint32_t password_len)
{
    uint8_t *data = NULL;
    uint32_t len = 0U;
    noxtls_return_t rc;
    int is_pem = 0;

    rc = read_file_alloc(input_file, &data, &len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    if(input_format == CERT_FORMAT_PEM) {
        is_pem = 1;
    } else if(input_format == CERT_FORMAT_DER) {
        is_pem = 0;
    } else {
        is_pem = buffer_looks_like_pem(data, len);
    }

    if(is_pem != 0) {
        rc = noxtls_x509_private_key_parse_pem_with_password(key, data, len, password, password_len);
    } else {
        rc = noxtls_x509_private_key_parse_der_with_password(key, data, len, password, password_len);
    }

    noxtls_secure_zero(data, (size_t)len);
    free(data);
    return rc;
}

/* Format Unix seconds since 1970-01-01 UTC as "YYYY-MM-DD HH:MM:SS UTC" (Howard Hinnant civil-from-days). */
/**
 * @internal
 * @brief Format unix time utc.
 * @param ts Parameter.
 * @param out Parameter.
 * @param out_size Parameter.
 */
static void format_unix_time_utc(int64_t ts, char *out, size_t out_size)
{
    int64_t days;
    int64_t rem;
    int64_t z;
    int64_t era;
    uint64_t doe;
    uint64_t yoe;
    int64_t y;
    uint64_t doy;
    uint64_t mp;
    uint32_t d;
    uint32_t m;
    uint32_t hh;
    uint32_t mm;
    uint32_t ss;

    if((out == NULL) || (out_size == 0U)) {
        return;
    }
    days = ts / 86400;
    rem = ts % 86400;
    if(rem < 0) {
        rem += 86400;
        days -= 1;
    }
    hh = (uint32_t)(rem / 3600);
    mm = (uint32_t)((rem % 3600) / 60);
    ss = (uint32_t)(rem % 60);

    z = days + 719468;
    era = (z >= 0 ? z : z - 146096) / 146097;
    doe = (uint64_t)(z - era * 146097);
    yoe = (doe - doe / 1460U + doe / 36524U - doe / 146096U) / 365U;
    y = (int64_t)yoe + era * 400;
    doy = doe - (365U * yoe + yoe / 4U - yoe / 100U);
    mp = (5U * doy + 2U) / 153U;
    d = (uint32_t)(doy - (153U * mp + 2U) / 5U + 1U);
    m = (uint32_t)(mp + (mp < 10U ? 3U : (uint64_t)(int64_t)-9));
    if(m <= 2U) {
        y += 1;
    }

    (void)snprintf(out, out_size, "%04" PRId64 "-%02u-%02u %02u:%02u:%02u UTC",
                   y, m, d, hh, mm, ss);
}

/**
 * @internal
 * @brief Print return reason.
 * @param rc Parameter.
 * @param bad_data_label Parameter.
 */
static void print_return_reason(noxtls_return_t rc, const uint8_t *bad_data_label)
{
    switch(rc) {
        case NOXTLS_RETURN_SUCCESS:
            printf("  Reason: Success\n");
            break;
        case NOXTLS_RETURN_NULL:
            printf("  Reason: NULL parameter\n");
            break;
        case NOXTLS_RETURN_FAILED:
            printf("  Reason: File not found, invalid format, or operation failed\n");
            break;
        case NOXTLS_RETURN_INVALID_PARAM:
            printf("  Reason: Invalid parameter\n");
            break;
        case NOXTLS_RETURN_INVALID_BLOCK_SIZE:
            printf("  Reason: Invalid block size\n");
            break;
        case NOXTLS_RETURN_INVALID_ALGORITHM:
            printf("  Reason: Invalid or unsupported algorithm\n");
            break;
        case NOXTLS_RETURN_BAD_DATA:
            printf("  Reason: %s\n", (const char *)bad_data_label);
            break;
        case NOXTLS_RETURN_TIMEOUT:
            printf("  Reason: Operation timed out\n");
            break;
        case NOXTLS_RETURN_NOT_SUPPORTED:
            printf("  Reason: Not supported in this build or for this key/algorithm\n");
            break;
        case NOXTLS_RETURN_NOT_INITIALIZED:
            printf("  Reason: Not initialized\n");
            break;
        case NOXTLS_RETURN_NOT_ENOUGH_MEMORY:
            printf("  Reason: Not enough memory\n");
            break;
        case NOXTLS_RETURN_NOT_ENOUGH_ENTROPY:
            printf("  Reason: Not enough entropy\n");
            break;
        case NOXTLS_RETURN_CERT_PARSE_FAILED:
            printf("  Reason: Certificate parsing failed\n");
            break;
        case NOXTLS_RETURN_CERT_VERIFY_FAILED:
            printf("  Reason: Certificate verification failed\n");
            break;
        case NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED:
            printf("  Reason: Certificate signature verification failed\n");
            break;
        case NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH:
            printf("  Reason: Hostname does not match certificate\n");
            break;
        case NOXTLS_RETURN_CERT_EXPIRED:
            printf("  Reason: Certificate has expired\n");
            break;
        case NOXTLS_RETURN_CERT_NOT_YET_VALID:
            printf("  Reason: Certificate is not yet valid\n");
            break;
        case NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED:
            printf("  Reason: Certificate chain / trust anchor validation failed\n");
            break;
        case NOXTLS_RETURN_CERT_REVOKED:
            printf("  Reason: Certificate is revoked\n");
            break;
        case NOXTLS_RETURN_CRL_PARSE_FAILED:
            printf("  Reason: CRL parsing failed\n");
            break;
        case NOXTLS_RETURN_CRL_VERIFY_FAILED:
            printf("  Reason: CRL signature or coverage verification failed\n");
            break;
        case NOXTLS_RETURN_CRL_EXPIRED:
            printf("  Reason: CRL is expired or not yet valid\n");
            break;
        case NOXTLS_RETURN_CERT_VERIFY_PURPOSE:
            printf("  Reason: Certificate is not valid for the requested purpose / key usage\n");
            break;
        case NOXTLS_RETURN_AUTH_FAILED:
            printf("  Reason: Authentication / MAC or password verification failed\n");
            break;
        case NOXTLS_RETURN_BUFFER_TOO_SMALL:
            printf("  Reason: Output buffer too small\n");
            break;
        default:
            printf("  Reason: Error code %u\n", (unsigned int)rc);
            break;
    }
}

/**
 * @brief Print hex.
 * @param data Parameter.
 * @param len Parameter.
 */
void print_hex(const uint8_t *data, uint32_t len)
{
    uint32_t i;
    for(i = 0U; i < len; i++) {
        printf("%02x", data[i]);
    }
    printf("\n");
}

/**
 * @internal
 * @brief Print colon hex upper.
 * @param data Parameter.
 * @param len Parameter.
 */
static void print_colon_hex_upper(const uint8_t *data, uint32_t len)
{
    uint32_t i;
    for(i = 0U; i < len; i++) {
        if(i > 0U) {
            printf(":");
        }
        printf("%02X", data[i]);
    }
}

/**
 * @internal
 * @brief Oid eq.
 * @param oid Parameter.
 * @param oid_len Parameter.
 * @param ref Parameter.
 * @param ref_len Parameter.
 * @return Status code or result value.
 */
static int oid_eq(const uint8_t *oid, uint32_t oid_len, const uint8_t *ref, uint32_t ref_len)
{
    return ((oid != NULL) && (oid_len == ref_len) && (memcmp(oid, ref, (size_t)ref_len) == 0)) ? 1 : 0;
}

/**
 * @internal
 * @brief Format oid dotted.
 * @param oid Parameter.
 * @param oid_len Parameter.
 * @param out Parameter.
 * @param out_size Parameter.
 */
static void format_oid_dotted(const uint8_t *oid, uint32_t oid_len, char *out, size_t out_size)
{
    size_t pos = 0U;
    uint32_t arc = 0U;
    uint32_t i;

    if((out == NULL) || (out_size == 0U)) {
        return;
    }
    out[0] = '\0';
    if((oid == NULL) || (oid_len == 0U)) {
        (void)snprintf(out, out_size, "(none)");
        return;
    }
    pos = (size_t)snprintf(out, out_size, "%u.%u", (unsigned int)(oid[0] / 40U), (unsigned int)(oid[0] % 40U));
    for(i = 1U; (i < oid_len) && (pos < out_size); i++) {
        arc = (arc << 7U) | ((uint32_t)oid[i] & 0x7FU);
        if((oid[i] & 0x80U) == 0U) {
            int n = snprintf(out + pos, out_size - pos, ".%u", (unsigned int)arc);
            if(n > 0) {
                pos += (size_t)n;
            }
            arc = 0U;
        }
    }
}

static const char *lookup_oid_name(const uint8_t *oid, uint32_t oid_len)
{
    static const uint8_t oid_rsa[]          = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x01U };
    static const uint8_t oid_md5_rsa[]      = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x04U };
    static const uint8_t oid_sha1_rsa[]     = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x05U };
    static const uint8_t oid_rsassa_pss[]   = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x0AU };
    static const uint8_t oid_sha256_rsa[]   = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x0BU };
    static const uint8_t oid_sha384_rsa[]   = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x0CU };
    static const uint8_t oid_sha512_rsa[]   = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x0DU };
    static const uint8_t oid_sha224_rsa[]   = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x0EU };
    static const uint8_t oid_ec_pubkey[]    = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x02U, 0x01U };
    static const uint8_t oid_ecdsa_sha1[]   = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x04U, 0x01U };
    static const uint8_t oid_ecdsa_sha224[] = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x04U, 0x03U, 0x01U };
    static const uint8_t oid_ecdsa_sha256[] = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x04U, 0x03U, 0x02U };
    static const uint8_t oid_ecdsa_sha384[] = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x04U, 0x03U, 0x03U };
    static const uint8_t oid_ecdsa_sha512[] = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x04U, 0x03U, 0x04U };
    static const uint8_t oid_x25519[]       = { 0x2BU, 0x65U, 0x6EU };
    static const uint8_t oid_x448[]         = { 0x2BU, 0x65U, 0x6FU };
    static const uint8_t oid_ed25519[]      = { 0x2BU, 0x65U, 0x70U };
    static const uint8_t oid_ed448[]        = { 0x2BU, 0x65U, 0x71U };
    static const uint8_t oid_mldsa44[]      = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x03U, 0x11U };
    static const uint8_t oid_mldsa65[]      = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x03U, 0x12U };
    static const uint8_t oid_mldsa87[]      = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x03U, 0x13U };
    static const uint8_t oid_mlkem512[]     = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x04U, 0x01U };
    static const uint8_t oid_mlkem768[]     = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x04U, 0x02U };
    static const uint8_t oid_mlkem1024[]    = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x04U, 0x03U };
    static const uint8_t oid_falcon512[]    = { 0x2BU, 0xCEU, 0x0FU, 0x03U, 0x06U };
    static const uint8_t oid_falcon1024[]   = { 0x2BU, 0xCEU, 0x0FU, 0x03U, 0x07U };
    static const uint8_t oid_nist_sig_pfx[] = { 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x03U };
    static const char *const slhdsa_names[12] = {
        "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f",
        "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f",
        "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f",
        "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f",
        "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f",
        "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f"
    };

    if(oid_eq(oid, oid_len, oid_rsa, (uint32_t)sizeof(oid_rsa))) {
        return "rsaEncryption";
    }
    if(oid_eq(oid, oid_len, oid_md5_rsa, (uint32_t)sizeof(oid_md5_rsa))) {
        return "md5WithRSAEncryption";
    }
    if(oid_eq(oid, oid_len, oid_sha1_rsa, (uint32_t)sizeof(oid_sha1_rsa))) {
        return "sha1WithRSAEncryption";
    }
    if(oid_eq(oid, oid_len, oid_rsassa_pss, (uint32_t)sizeof(oid_rsassa_pss))) {
        return "RSASSA-PSS";
    }
    if(oid_eq(oid, oid_len, oid_sha224_rsa, (uint32_t)sizeof(oid_sha224_rsa))) {
        return "sha224WithRSAEncryption";
    }
    if(oid_eq(oid, oid_len, oid_sha256_rsa, (uint32_t)sizeof(oid_sha256_rsa))) {
        return "sha256WithRSAEncryption";
    }
    if(oid_eq(oid, oid_len, oid_sha384_rsa, (uint32_t)sizeof(oid_sha384_rsa))) {
        return "sha384WithRSAEncryption";
    }
    if(oid_eq(oid, oid_len, oid_sha512_rsa, (uint32_t)sizeof(oid_sha512_rsa))) {
        return "sha512WithRSAEncryption";
    }
    if(oid_eq(oid, oid_len, oid_ec_pubkey, (uint32_t)sizeof(oid_ec_pubkey))) {
        return "id-ecPublicKey";
    }
    if(oid_eq(oid, oid_len, oid_ecdsa_sha1, (uint32_t)sizeof(oid_ecdsa_sha1))) {
        return "ecdsa-with-SHA1";
    }
    if(oid_eq(oid, oid_len, oid_ecdsa_sha224, (uint32_t)sizeof(oid_ecdsa_sha224))) {
        return "ecdsa-with-SHA224";
    }
    if(oid_eq(oid, oid_len, oid_ecdsa_sha256, (uint32_t)sizeof(oid_ecdsa_sha256))) {
        return "ecdsa-with-SHA256";
    }
    if(oid_eq(oid, oid_len, oid_ecdsa_sha384, (uint32_t)sizeof(oid_ecdsa_sha384))) {
        return "ecdsa-with-SHA384";
    }
    if(oid_eq(oid, oid_len, oid_ecdsa_sha512, (uint32_t)sizeof(oid_ecdsa_sha512))) {
        return "ecdsa-with-SHA512";
    }
    if(oid_eq(oid, oid_len, oid_x25519, (uint32_t)sizeof(oid_x25519))) {
        return "X25519";
    }
    if(oid_eq(oid, oid_len, oid_x448, (uint32_t)sizeof(oid_x448))) {
        return "X448";
    }
    if(oid_eq(oid, oid_len, oid_ed25519, (uint32_t)sizeof(oid_ed25519))) {
        return "Ed25519";
    }
    if(oid_eq(oid, oid_len, oid_ed448, (uint32_t)sizeof(oid_ed448))) {
        return "Ed448";
    }
    if(oid_eq(oid, oid_len, oid_mldsa44, (uint32_t)sizeof(oid_mldsa44))) {
        return "ML-DSA-44";
    }
    if(oid_eq(oid, oid_len, oid_mldsa65, (uint32_t)sizeof(oid_mldsa65))) {
        return "ML-DSA-65";
    }
    if(oid_eq(oid, oid_len, oid_mldsa87, (uint32_t)sizeof(oid_mldsa87))) {
        return "ML-DSA-87";
    }
    if(oid_eq(oid, oid_len, oid_mlkem512, (uint32_t)sizeof(oid_mlkem512))) {
        return "ML-KEM-512";
    }
    if(oid_eq(oid, oid_len, oid_mlkem768, (uint32_t)sizeof(oid_mlkem768))) {
        return "ML-KEM-768";
    }
    if(oid_eq(oid, oid_len, oid_mlkem1024, (uint32_t)sizeof(oid_mlkem1024))) {
        return "ML-KEM-1024";
    }
    if(oid_eq(oid, oid_len, oid_falcon512, (uint32_t)sizeof(oid_falcon512))) {
        return "Falcon-512";
    }
    if(oid_eq(oid, oid_len, oid_falcon1024, (uint32_t)sizeof(oid_falcon1024))) {
        return "Falcon-1024";
    }

    if((oid != NULL) && (oid_len == 9U) && (memcmp(oid, oid_nist_sig_pfx, 8U) == 0) &&
       (oid[8] >= 0x14U) && (oid[8] <= 0x1FU)) {
        return slhdsa_names[oid[8] - 0x14U];
    }
    return NULL;
}

static const char *lookup_curve_name(const uint8_t *oid, uint32_t oid_len)
{
    static const uint8_t oid_p192[]   = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x03U, 0x01U, 0x01U };
    static const uint8_t oid_p256[]   = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x03U, 0x01U, 0x07U };
    static const uint8_t oid_p224[]   = { 0x2BU, 0x81U, 0x04U, 0x00U, 0x21U };
    static const uint8_t oid_p384[]   = { 0x2BU, 0x81U, 0x04U, 0x00U, 0x22U };
    static const uint8_t oid_p521[]   = { 0x2BU, 0x81U, 0x04U, 0x00U, 0x23U };
    static const uint8_t oid_192k1[]  = { 0x2BU, 0x81U, 0x04U, 0x00U, 0x1FU };
    static const uint8_t oid_224k1[]  = { 0x2BU, 0x81U, 0x04U, 0x00U, 0x20U };
    static const uint8_t oid_256k1[]  = { 0x2BU, 0x81U, 0x04U, 0x00U, 0x0AU };
    static const uint8_t oid_bp256[]  = { 0x2BU, 0x24U, 0x03U, 0x03U, 0x02U, 0x08U, 0x01U, 0x01U, 0x07U };
    static const uint8_t oid_bp384[]  = { 0x2BU, 0x24U, 0x03U, 0x03U, 0x02U, 0x08U, 0x01U, 0x01U, 0x0BU };
    static const uint8_t oid_bp512[]  = { 0x2BU, 0x24U, 0x03U, 0x03U, 0x02U, 0x08U, 0x01U, 0x01U, 0x0DU };

    if(oid_eq(oid, oid_len, oid_p256, (uint32_t)sizeof(oid_p256))) {
        return "prime256v1 (P-256, 256 bit)";
    }
    if(oid_eq(oid, oid_len, oid_p384, (uint32_t)sizeof(oid_p384))) {
        return "secp384r1 (P-384, 384 bit)";
    }
    if(oid_eq(oid, oid_len, oid_p521, (uint32_t)sizeof(oid_p521))) {
        return "secp521r1 (P-521, 521 bit)";
    }
    if(oid_eq(oid, oid_len, oid_p224, (uint32_t)sizeof(oid_p224))) {
        return "secp224r1 (P-224, 224 bit)";
    }
    if(oid_eq(oid, oid_len, oid_p192, (uint32_t)sizeof(oid_p192))) {
        return "secp192r1 (P-192, 192 bit)";
    }
    if(oid_eq(oid, oid_len, oid_256k1, (uint32_t)sizeof(oid_256k1))) {
        return "secp256k1 (256 bit)";
    }
    if(oid_eq(oid, oid_len, oid_224k1, (uint32_t)sizeof(oid_224k1))) {
        return "secp224k1 (224 bit)";
    }
    if(oid_eq(oid, oid_len, oid_192k1, (uint32_t)sizeof(oid_192k1))) {
        return "secp192k1 (192 bit)";
    }
    if(oid_eq(oid, oid_len, oid_bp256, (uint32_t)sizeof(oid_bp256))) {
        return "brainpoolP256r1 (256 bit)";
    }
    if(oid_eq(oid, oid_len, oid_bp384, (uint32_t)sizeof(oid_bp384))) {
        return "brainpoolP384r1 (384 bit)";
    }
    if(oid_eq(oid, oid_len, oid_bp512, (uint32_t)sizeof(oid_bp512))) {
        return "brainpoolP512r1 (512 bit)";
    }
    return NULL;
}

/**
 * @internal
 * @brief Compute bit length.
 * @param bytes Parameter.
 * @param len Parameter.
 * @return Status code or result value.
 */
static uint32_t compute_bit_length(const uint8_t *bytes, uint32_t len)
{
    uint32_t i = 0U;
    uint8_t msb;
    uint32_t bits;

    if((bytes == NULL) || (len == 0U)) {
        return 0U;
    }
    while((i < len) && (bytes[i] == 0U)) {
        i += 1U;
    }
    if(i == len) {
        return 0U;
    }
    msb = bytes[i];
    bits = (len - i - 1U) * 8U;
    while(msb != 0U) {
        bits += 1U;
        msb >>= 1U;
    }
    return bits;
}

/**
 * @internal
 * @brief Print oid label.
 * @param oid Parameter.
 * @param oid_len Parameter.
 */
static void print_oid_label(const uint8_t *oid, uint32_t oid_len)
{
    const char *name = lookup_oid_name(oid, oid_len);
    char dotted[96];

    if(name != NULL) {
        printf("%s", name);
    } else {
        format_oid_dotted(oid, oid_len, dotted, sizeof(dotted));
        printf("%s", dotted);
    }
}

/**
 * @internal
 * @brief Print certificate time.
 * @param time_raw Parameter.
 * @param time_len Parameter.
 */
static void print_certificate_time(const uint8_t *time_raw, uint32_t time_len)
{
    uint8_t time_str[64];

    if((time_raw == NULL) || (time_len == 0U)) {
        printf("(not available)\n");
        return;
    }
    if(noxtls_x509_parse_time(time_raw, time_len, time_str, (uint32_t)sizeof(time_str)) == NOXTLS_RETURN_SUCCESS) {
        printf("%s UTC\n", (const char *)time_str);
    } else {
        printf("%.*s\n", (int)time_len, (const char *)time_raw);
    }
}

/**
 * @internal
 * @brief Compute cert sha256.
 * @param cert Parameter.
 * @param digest Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t compute_cert_sha256(const x509_certificate_t *cert, uint8_t digest[32])
{
#if NOXTLS_FEATURE_SHA256
    noxtls_sha_ctx_t ctx;
    noxtls_return_t rc;

    if((cert == NULL) || (cert->raw_data == NULL) || (cert->raw_data_len == 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    rc = noxtls_sha256_init(&ctx, NOXTLS_HASH_SHA_256);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha256_update(&ctx, cert->raw_data, cert->raw_data_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha256_finish(&ctx, digest);
    }
    return rc;
#else
    (void)cert;
    (void)digest;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/* ============================================================================
 * Usage & Version
 * ============================================================================ */

/**
 * @brief Print usage.
 * @param name Parameter.
 */
void print_usage(const uint8_t *name)
{
    const char *prog = (const char *)name;
    printf("usage: %s <operation> [options]\n", prog);
    printf("\nSupported Operations:\n\n");
    printf("  info       - Display certificate details or extract fields (alias: read)\n");
    printf("  read       - Read and display certificate information\n");
    printf("  write      - Write/convert certificate between DER and PEM\n");
    printf("  convert    - Convert certificate between DER and PEM (alias for write)\n");
    printf("  verify     - RFC 5280 certificate chain, CRL, hostname, and CNSA 2.0 verification\n");
    printf("  keyinfo    - Inspect private key (supports --passin for encrypted keys)\n");
    printf("  keymatch   - Check whether a private key matches a certificate\n");
    printf("  keywrite   - Convert, export public key (--pubout), or encrypt (--passout) private keys\n");
    printf("  crl        - Inspect CRL, verify issuer signature, and check revoked serials\n");
    printf("  pkcs12     - Create (--export) or parse/inspect PKCS#12 (.p12/.pfx) bundles\n");
    printf("  ocsp       - Inspect AIA OCSP URLs, build OCSP requests, verify OCSP responses\n");
    printf("  cms        - Sign, verify, encrypt, and decrypt CMS (RFC 5652/5083) messages\n");
    printf("  debug      - Print detailed debug dump of a certificate\n");
    printf("  keydebug   - Print detailed debug dump of a private key\n");

    printf("\nCommon Options:\n");
    printf("  -i <file>                 Input file (cert, key, CRL, PKCS#12, or CMS)\n");
    printf("  -o <file>                 Output file\n");
    printf("  -I <der|pem|auto>         Input format (default: auto)\n");
    printf("  -O|-f <der|pem>           Output format\n");
    printf("  -P|--passin <spec>        Input password (pass:..., env:..., file:..., or literal)\n");
    printf("  --passout <spec>          Output password (pass:..., env:..., file:..., or literal)\n");
    printf("  -d                        Enable debug mode\n");
    printf("  -v|--version              Version information\n");
    printf("  -h|--help                 Help\n");

    printf("\nKey Operation Options:\n");
    printf("  info/read:  --subject --issuer --dates --serial --fingerprint --spki-pin --pubkey\n");
    printf("              --checkend <sec> --checkhost <host> --noout --text\n");
    printf("  verify:     -C|--CAfile <ca> [-u|--untrusted <chain>] [-r|--CRLfile <crl>]\n");
    printf("              [-H|--verify_hostname <host>] [-p|--purpose server|client|code|email|ocsp|any]\n");
    printf("              [-t|--attime <epoch>] [--cnsa2]\n");
    printf("  keywrite:   -i <key> [-o <out>] [--passin <spec>] [--passout <spec>] [--pubout]\n");
    printf("  crl:        -i <crl> [-C|--CAfile <issuer>] [--check-serial <hex>]\n");
    printf("  pkcs12:     --export -i <cert> -k <key> [-C <ca>] -o <out.p12> [--passout <spec>]\n");
    printf("              -i <in.p12> [--passin <spec>] [--info] [--nocerts] [--nokeys] [-o <out.pem>]\n");
    printf("  ocsp:       --url -i <cert> | --reqout <file> -i <cert> -C <issuer> |\n");
    printf("              --respin <file> -i <cert> -C <issuer> [-t <epoch>]\n");
    printf("  cms:        --sign|--verify|--encrypt|--decrypt -i <in> [-o <out>] [-c <cert>]\n");
    printf("              [-k <key>] [-C <ca>] [--content <file>] [--detached] [--noattr] [--cbc]\n\n");
}

/**
 * @brief Print version.
 */
void print_version(void)
{
#ifdef NOXTLS_VERSION_STRING
    printf("Certificate Utility v%s\n", NOXTLS_VERSION_STRING);
#else
    printf("Certificate Utility v%d.%d.%d\n", APP_VERSION_MAJOR, APP_VERSION_MINOR, APP_VERSION_BUILD);
#endif
    printf("Build %s %s\n", __DATE__, __TIME__);
    printf("Copyright Argenox Technologies LLC. All Rights Reserved.\n");
}

/* ============================================================================
 * Certificate Printing & Inspection
 * ============================================================================ */

/**
 * @internal
 * @brief Print key usage bits.
 * @param ku Parameter.
 * @param critical Parameter.
 */
static void print_key_usage_bits(uint16_t ku, uint8_t critical)
{
    int first = 1;
    static const struct {
        uint16_t bit;
        const char *name;
    } ku_map[] = {
        { (uint16_t)X509_KEY_USAGE_DIGITAL_SIGNATURE, "Digital Signature" },
        { (uint16_t)X509_KEY_USAGE_NON_REPUDIATION,   "Non Repudiation" },
        { (uint16_t)X509_KEY_USAGE_KEY_ENCIPHERMENT,  "Key Encipherment" },
        { (uint16_t)X509_KEY_USAGE_DATA_ENCIPHERMENT, "Data Encipherment" },
        { (uint16_t)X509_KEY_USAGE_KEY_AGREEMENT,     "Key Agreement" },
        { (uint16_t)X509_KEY_USAGE_KEY_CERT_SIGN,     "Certificate Sign" },
        { (uint16_t)X509_KEY_USAGE_CRL_SIGN,          "CRL Sign" },
        { (uint16_t)X509_KEY_USAGE_ENCIPHER_ONLY,     "Encipher Only" },
        { (uint16_t)X509_KEY_USAGE_DECIPHER_ONLY,     "Decipher Only" }
    };
    size_t i;

    printf("  X509v3 Key Usage%s: ", (critical != 0U) ? " (critical)" : "");
    for(i = 0U; i < (sizeof(ku_map) / sizeof(ku_map[0])); i++) {
        if((ku & ku_map[i].bit) != 0U) {
            printf("%s%s", (first != 0) ? "" : ", ", ku_map[i].name);
            first = 0;
        }
    }
    if(first != 0) {
        printf("(none)");
    }
    printf("\n");
}

/**
 * @internal
 * @brief Print eku bits.
 * @param eku Parameter.
 */
static void print_eku_bits(uint32_t eku)
{
    int first = 1;
    static const struct {
        uint32_t bit;
        const char *name;
    } eku_map[] = {
        { X509_EKU_SERVER_AUTH,      "TLS Web Server Authentication" },
        { X509_EKU_CLIENT_AUTH,      "TLS Web Client Authentication" },
        { X509_EKU_CODE_SIGNING,     "Code Signing" },
        { X509_EKU_EMAIL_PROTECTION, "E-mail Protection" },
        { X509_EKU_TIME_STAMPING,    "Time Stamping" },
        { X509_EKU_OCSP_SIGNING,     "OCSP Signing" },
        { X509_EKU_ANY,              "Any Extended Key Usage" }
    };
    size_t i;

    printf("  X509v3 Extended Key Usage: ");
    for(i = 0U; i < (sizeof(eku_map) / sizeof(eku_map[0])); i++) {
        if((eku & eku_map[i].bit) != 0U) {
            printf("%s%s", (first != 0) ? "" : ", ", eku_map[i].name);
            first = 0;
        }
    }
    if(first != 0) {
        printf("(unrecognized OIDs)");
    }
    printf("\n");
}

/**
 * @internal
 * @brief Print san entries.
 * @param cert Parameter.
 */
static void print_san_entries(const x509_certificate_t *cert)
{
    noxtls_x509_san_iter_t iter;
    uint8_t type = 0U;
    const uint8_t *val = NULL;
    uint32_t val_len = 0U;
    int has_entry = 0;
    int first = 1;

    if(noxtls_x509_san_iter_init(&iter, cert) != NOXTLS_RETURN_SUCCESS) {
        return;
    }
    while((noxtls_x509_san_iter_next(&iter, &type, &val, &val_len, &has_entry) == NOXTLS_RETURN_SUCCESS) &&
          (has_entry != 0)) {
        if(first != 0) {
            printf("  X509v3 Subject Alternative Name: ");
            first = 0;
        } else {
            printf(", ");
        }
        if(type == NOXTLS_X509_SAN_DNS) {
            printf("DNS:%.*s", (int)val_len, (const char *)val);
        } else if(type == NOXTLS_X509_SAN_EMAIL) {
            printf("email:%.*s", (int)val_len, (const char *)val);
        } else if(type == NOXTLS_X509_SAN_URI) {
            printf("URI:%.*s", (int)val_len, (const char *)val);
        } else if(type == NOXTLS_X509_SAN_IP) {
            if(val_len == 4U) {
                printf("IP:%u.%u.%u.%u", val[0], val[1], val[2], val[3]);
            } else if(val_len == 16U) {
                uint32_t g;
                printf("IP:");
                for(g = 0U; g < 16U; g += 2U) {
                    if(g > 0U) {
                        printf(":");
                    }
                    printf("%x", ((unsigned int)val[g] << 8U) | (unsigned int)val[g + 1U]);
                }
            } else {
                printf("IP:(%u bytes)", val_len);
            }
        } else if(type == NOXTLS_X509_SAN_DIRECTORY) {
            uint8_t dir_dn[256];
            if(noxtls_x509_parse_distinguished_name(val, val_len, dir_dn, (uint32_t)sizeof(dir_dn)) == NOXTLS_RETURN_SUCCESS) {
                printf("DirName:%s", (const char *)dir_dn);
            } else {
                printf("DirName:(%u bytes)", val_len);
            }
        } else {
            printf("otherName[%u]:(%u bytes)", (unsigned int)type, val_len);
        }
    }
    if(first == 0) {
        printf("\n");
    }
}

/**
 * @brief Print certificate info.
 * @param cert Parameter.
 */
void print_certificate_info(const x509_certificate_t *cert)
{
    uint8_t dn_text[512];
    const uint8_t *not_before = NULL;
    const uint8_t *not_after = NULL;
    uint32_t not_before_len = 0U;
    uint32_t not_after_len = 0U;
    uint8_t fp_sha256[32];
    uint8_t spki_pin[NOXTLS_X509_SPKI_PIN_LEN];
    int has_any_ext = 0;

    if(cert == NULL || !cert->parsed) {
        printf("Certificate not parsed or invalid\n");
        return;
    }

    printf("\n=== Certificate Information ===\n\n");

    printf("Version: %u (0x%x)\n", (unsigned int)cert->version + 1U, (unsigned int)cert->version);

    printf("Serial Number: ");
    print_hex(cert->serial_number, cert->serial_number_len);

    printf("Signature Algorithm: ");
    print_oid_label(cert->signature_algorithm_oid, cert->signature_algorithm_oid_len);
    printf("\n");

    dn_text[0] = 0U;
    (void)noxtls_x509_certificate_get_issuer_dn(cert, dn_text, (uint32_t)sizeof(dn_text));
    printf("Issuer: %s\n", (const char *)dn_text);

    dn_text[0] = 0U;
    (void)noxtls_x509_certificate_get_subject_dn(cert, dn_text, (uint32_t)sizeof(dn_text));
    printf("Subject: %s\n", (const char *)dn_text);

    (void)noxtls_x509_certificate_get_validity_raw(cert, &not_before, &not_before_len, &not_after, &not_after_len);
    printf("Not Before: ");
    print_certificate_time(not_before, not_before_len);
    printf("Not After:  ");
    print_certificate_time(not_after, not_after_len);

    /* Public Key Algorithm & Parameters */
    if(cert->rsa_modulus != NULL) {
        uint32_t bits = compute_bit_length(cert->rsa_modulus, cert->rsa_modulus_len);
        const char *alg = lookup_oid_name(cert->public_key_algorithm_oid, cert->public_key_algorithm_oid_len);
        printf("Public Key Algorithm: %s (%u bit)\n", (alg != NULL) ? alg : "RSA", bits);
        printf("  Modulus (%u bytes): ", cert->rsa_modulus_len);
        print_hex(cert->rsa_modulus, cert->rsa_modulus_len);
        printf("  Exponent (%u bytes): ", cert->rsa_exponent_len);
        print_hex(cert->rsa_exponent, cert->rsa_exponent_len);
    } else if(cert->ecc_public_key != NULL) {
        const char *curve_name = lookup_curve_name(cert->ecc_curve_oid, cert->ecc_curve_oid_len);
        printf("Public Key Algorithm: ECDSA / EC (id-ecPublicKey)\n");
        if(curve_name != NULL) {
            printf("  Curve: %s\n", curve_name);
        } else {
            char dotted[96];
            format_oid_dotted(cert->ecc_curve_oid, cert->ecc_curve_oid_len, dotted, sizeof(dotted));
            printf("  Curve OID: %s\n", dotted);
        }
        printf("  Public Key (%u bytes): ", cert->ecc_public_key_len);
        print_hex(cert->ecc_public_key, cert->ecc_public_key_len);
    } else if(cert->has_ed25519 != 0U) {
        printf("Public Key Algorithm: Ed25519 (256 bit)\n");
        printf("  Public Key (32 bytes): ");
        print_hex(cert->ed25519_public_key, 32U);
    } else if(cert->has_ed448 != 0U) {
        printf("Public Key Algorithm: Ed448 (456 bit)\n");
        printf("  Public Key (57 bytes): ");
        print_hex(cert->ed448_public_key, 57U);
    } else if(cert->has_mldsa != 0U) {
        printf("Public Key Algorithm: ");
        print_oid_label(cert->public_key_algorithm_oid, cert->public_key_algorithm_oid_len);
        printf(" (%u bytes)\n", cert->public_key_len);
    } else if(cert->has_mlkem != 0U) {
        printf("Public Key Algorithm: ");
        print_oid_label(cert->public_key_algorithm_oid, cert->public_key_algorithm_oid_len);
        printf(" (%u bytes)\n", cert->public_key_len);
    } else if(cert->has_slhdsa != 0U) {
        printf("Public Key Algorithm: ");
        print_oid_label(cert->public_key_algorithm_oid, cert->public_key_algorithm_oid_len);
        printf(" (%u bytes)\n", cert->public_key_len);
    } else if(cert->has_falcon != 0U) {
        printf("Public Key Algorithm: ");
        print_oid_label(cert->public_key_algorithm_oid, cert->public_key_algorithm_oid_len);
        printf(" (%u bytes)\n", cert->public_key_len);
    } else {
        printf("Public Key Algorithm: ");
        print_oid_label(cert->public_key_algorithm_oid, cert->public_key_algorithm_oid_len);
        printf(" (%u bytes)\n", cert->public_key_len);
        if((cert->public_key != NULL) && (cert->public_key_len > 0U) && (cert->public_key_len <= 64U)) {
            printf("  Public Key: ");
            print_hex(cert->public_key, cert->public_key_len);
        }
    }

    /* X.509v3 Extensions */
    if((cert->basic_constraints_ca >= 0) ||
       ((cert->ext_flags & (X509_EXT_FLAG_KEY_USAGE | X509_EXT_FLAG_EXT_KEY_USAGE | X509_EXT_FLAG_SUBJECT_ALT_NAME)) != 0U) ||
       ((cert->subject_key_id != NULL) && (cert->subject_key_id_len > 0U)) ||
       ((cert->authority_key_id != NULL) && (cert->authority_key_id_len > 0U)) ||
       (cert->extensions != NULL)) {
        has_any_ext = 1;
    }

    if(has_any_ext != 0) {
        printf("X509v3 Extensions:\n");
        if(cert->basic_constraints_ca >= 0) {
            printf("  X509v3 Basic Constraints%s: CA:%s",
                   (cert->basic_constraints_critical != 0U) ? " (critical)" : "",
                   (cert->basic_constraints_ca > 0) ? "TRUE" : "FALSE");
            if(cert->basic_constraints_path_len != X509_BC_PATH_LEN_ABSENT) {
                printf(", pathlen:%d", (int)cert->basic_constraints_path_len);
            }
            printf("\n");
        }
        if((cert->ext_flags & X509_EXT_FLAG_KEY_USAGE) != 0U) {
            print_key_usage_bits(cert->key_usage_bits, cert->key_usage_critical);
        }
        if((cert->ext_flags & X509_EXT_FLAG_EXT_KEY_USAGE) != 0U) {
            print_eku_bits(cert->ext_key_usage_bits);
        }
        print_san_entries(cert);
        if((cert->subject_key_id != NULL) && (cert->subject_key_id_len > 0U)) {
            printf("  X509v3 Subject Key Identifier: ");
            print_colon_hex_upper(cert->subject_key_id, cert->subject_key_id_len);
            printf("\n");
        }
        if((cert->authority_key_id != NULL) && (cert->authority_key_id_len > 0U)) {
            printf("  X509v3 Authority Key Identifier: ");
            print_colon_hex_upper(cert->authority_key_id, cert->authority_key_id_len);
            printf("\n");
        }
#if NOXTLS_FEATURE_OCSP
        {
            uint32_t entry = 0U;
            const uint8_t *uri = NULL;
            uint32_t uri_len = 0U;
            int printed_aia_hdr = 0;

            while(noxtls_x509_certificate_get_aia_uri(cert, NOXTLS_X509_AIA_OCSP, entry, &uri, &uri_len) == NOXTLS_RETURN_SUCCESS) {
                if(printed_aia_hdr == 0) {
                    printf("  Authority Information Access:\n");
                    printed_aia_hdr = 1;
                }
                printf("    OCSP - URI:%.*s\n", (int)uri_len, (const char *)uri);
                entry += 1U;
            }
            entry = 0U;
            while(noxtls_x509_certificate_get_aia_uri(cert, NOXTLS_X509_AIA_CA_ISSUERS, entry, &uri, &uri_len) == NOXTLS_RETURN_SUCCESS) {
                if(printed_aia_hdr == 0) {
                    printf("  Authority Information Access:\n");
                    printed_aia_hdr = 1;
                }
                printf("    CA Issuers - URI:%.*s\n", (int)uri_len, (const char *)uri);
                entry += 1U;
            }
        }
#endif
    }

    /* Fingerprints & SPKI Pin */
    if(compute_cert_sha256(cert, fp_sha256) == NOXTLS_RETURN_SUCCESS) {
        printf("SHA256 Fingerprint: ");
        print_colon_hex_upper(fp_sha256, 32U);
        printf("\n");
    }
    if((cert->raw_data != NULL) &&
       (noxtls_x509_spki_sha256(cert->raw_data, cert->raw_data_len, spki_pin) == NOXTLS_RETURN_SUCCESS)) {
        uint8_t pin_b64[64];
        int b64_len = noxtls_base64_encode(spki_pin, NOXTLS_X509_SPKI_PIN_LEN, pin_b64);
        if((b64_len > 0) && ((size_t)b64_len < sizeof(pin_b64))) {
            pin_b64[b64_len] = 0U;
            printf("SPKI SHA256 Pin: pin-sha256=\"%s\"\n", (const char *)pin_b64);
        }
    }

    printf("Signature Length: %u bytes\n\n", cert->signature_len);
}

/* ============================================================================
 * Private Key Printing
 * ============================================================================ */

static const char *pqc_param_name(x509_private_key_type_t key_type, uint32_t param)
{
    if(key_type == X509_PRIVATE_KEY_ML_DSA) {
#if NOXTLS_FEATURE_ML_DSA
        if(param == (uint32_t)NOXTLS_MLDSA_44) {
            return "ML-DSA-44";
        }
        if(param == (uint32_t)NOXTLS_MLDSA_65) {
            return "ML-DSA-65";
        }
        if(param == (uint32_t)NOXTLS_MLDSA_87) {
            return "ML-DSA-87";
        }
#endif
        return "ML-DSA";
    }
    if(key_type == X509_PRIVATE_KEY_SLH_DSA) {
#if NOXTLS_FEATURE_SLH_DSA
        static const char *const names[12] = {
            "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f",
            "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f",
            "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f",
            "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f",
            "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f",
            "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f"
        };
        if((param >= (uint32_t)NOXTLS_SLHDSA_SHA2_128S) &&
           ((param - (uint32_t)NOXTLS_SLHDSA_SHA2_128S) < 12U)) {
            return names[param - (uint32_t)NOXTLS_SLHDSA_SHA2_128S];
        }
#endif
        return "SLH-DSA";
    }
    if(key_type == X509_PRIVATE_KEY_FALCON) {
#if NOXTLS_FEATURE_FALCON
        if(param == (uint32_t)NOXTLS_FALCON_512) {
            return "Falcon-512";
        }
        if(param == (uint32_t)NOXTLS_FALCON_1024) {
            return "Falcon-1024";
        }
#endif
        return "Falcon";
    }
    (void)param;
    return "Unknown";
}

/**
 * @brief Print private key info.
 * @param key Parameter.
 */
void print_private_key_info(const x509_private_key_t *key)
{
    const char *fmt_str;

    if(key == NULL || !key->parsed) {
        printf("Private key not parsed or invalid\n");
        return;
    }

    fmt_str = (key->format == X509_PRIVATE_KEY_FORMAT_PKCS1) ? "PKCS#1" :
              (key->format == X509_PRIVATE_KEY_FORMAT_PKCS8) ? "PKCS#8" :
              (key->format == X509_PRIVATE_KEY_FORMAT_SEC1)  ? "SEC1"   : "Unknown";

    printf("\n=== Private Key Information ===\n\n");

    if(key->key_type == X509_PRIVATE_KEY_RSA) {
        uint32_t bits = compute_bit_length(key->rsa_modulus, key->rsa_modulus_len);
        printf("Key Type: %s (%u bit)\n", (key->rsa_pss_restricted != 0U) ? "RSA-PSS" : "RSA", bits);
        printf("Format: %s\n", fmt_str);

        if(key->rsa_modulus != NULL) {
            printf("RSA Modulus Length: %u bytes\n", key->rsa_modulus_len);
            printf("RSA Modulus: ");
            print_hex(key->rsa_modulus, key->rsa_modulus_len);
        }
        if(key->rsa_public_exponent != NULL) {
            printf("RSA Public Exponent Length: %u bytes\n", key->rsa_public_exponent_len);
            printf("RSA Public Exponent: ");
            print_hex(key->rsa_public_exponent, key->rsa_public_exponent_len);
        }
        if(key->rsa_private_exponent != NULL) {
            printf("RSA Private Exponent: present (%u bytes)\n", key->rsa_private_exponent_len);
        }
        if(key->rsa_prime1 != NULL) {
            printf("RSA Prime 1 (p): present (%u bytes)\n", key->rsa_prime1_len);
        }
        if(key->rsa_prime2 != NULL) {
            printf("RSA Prime 2 (q): present (%u bytes)\n", key->rsa_prime2_len);
        }
    } else if(key->key_type == X509_PRIVATE_KEY_ECC) {
        const char *curve_name = lookup_curve_name(key->ecc_curve_oid, key->ecc_curve_oid_len);
        printf("Key Type: ECC\n");
        printf("Format: %s\n", fmt_str);
        if(curve_name != NULL) {
            printf("Curve: %s\n", curve_name);
        } else if(key->ecc_curve_oid_len > 0U) {
            char dotted[96];
            format_oid_dotted(key->ecc_curve_oid, key->ecc_curve_oid_len, dotted, sizeof(dotted));
            printf("Curve OID: %s\n", dotted);
        }
        if(key->ecc_private_key != NULL) {
            printf("ECC Private Scalar: present (%u bytes)\n", key->ecc_private_key_len);
        }
        if(key->ecc_public_key != NULL) {
            printf("ECC Public Key (%u bytes): ", key->ecc_public_key_len);
            print_hex(key->ecc_public_key, key->ecc_public_key_len);
        }
    } else if(key->key_type == X509_PRIVATE_KEY_ED25519) {
        printf("Key Type: Ed25519 (256 bit)\n");
        printf("Format: %s\n", fmt_str);
        printf("Private Seed: present (%u bytes)\n", key->eddsa_seed_len);
#if NOXTLS_FEATURE_ED25519
        if((key->eddsa_seed != NULL) && (key->eddsa_seed_len == NOXTLS_ED25519_PRIVATE_KEY_SIZE)) {
            uint8_t pub[NOXTLS_ED25519_PUBLIC_KEY_SIZE];
            if(noxtls_ed25519_public_key(key->eddsa_seed, pub) == NOXTLS_RETURN_SUCCESS) {
                printf("Derived Public Key (32 bytes): ");
                print_hex(pub, NOXTLS_ED25519_PUBLIC_KEY_SIZE);
            }
        }
#endif
    } else if(key->key_type == X509_PRIVATE_KEY_ED448) {
        printf("Key Type: Ed448 (456 bit)\n");
        printf("Format: %s\n", fmt_str);
        printf("Private Seed: present (%u bytes)\n", key->eddsa_seed_len);
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
        if((key->eddsa_seed != NULL) && (key->eddsa_seed_len == NOXTLS_ED448_PRIVATE_KEY_SIZE)) {
            uint8_t pub[NOXTLS_ED448_PUBLIC_KEY_SIZE];
            if(noxtls_ed448_public_key(key->eddsa_seed, pub) == NOXTLS_RETURN_SUCCESS) {
                printf("Derived Public Key (57 bytes): ");
                print_hex(pub, NOXTLS_ED448_PUBLIC_KEY_SIZE);
            }
        }
#endif
    } else if(key->key_type == X509_PRIVATE_KEY_X25519) {
        printf("Key Type: X25519 (256 bit)\n");
        printf("Format: %s\n", fmt_str);
        printf("Private Key: present (%u bytes)\n", key->eddsa_seed_len);
#if NOXTLS_FEATURE_X25519
        if((key->eddsa_seed != NULL) && (key->eddsa_seed_len == NOXTLS_X25519_KEY_SIZE)) {
            uint8_t pub[NOXTLS_X25519_KEY_SIZE];
            if(noxtls_x25519_public_key(key->eddsa_seed, pub) == NOXTLS_RETURN_SUCCESS) {
                printf("Derived Public Key (32 bytes): ");
                print_hex(pub, NOXTLS_X25519_KEY_SIZE);
            }
        }
#endif
    } else if(key->key_type == X509_PRIVATE_KEY_X448) {
        printf("Key Type: X448 (448 bit)\n");
        printf("Format: %s\n", fmt_str);
        printf("Private Key: present (%u bytes)\n", key->eddsa_seed_len);
#if NOXTLS_FEATURE_X448
        if((key->eddsa_seed != NULL) && (key->eddsa_seed_len == NOXTLS_X448_KEY_SIZE)) {
            uint8_t pub[NOXTLS_X448_KEY_SIZE];
            if(noxtls_x448_public_key(key->eddsa_seed, pub) == NOXTLS_RETURN_SUCCESS) {
                printf("Derived Public Key (56 bytes): ");
                print_hex(pub, NOXTLS_X448_KEY_SIZE);
            }
        }
#endif
    } else if((key->key_type == X509_PRIVATE_KEY_ML_DSA) ||
              (key->key_type == X509_PRIVATE_KEY_SLH_DSA) ||
              (key->key_type == X509_PRIVATE_KEY_FALCON)) {
        printf("Key Type: %s\n", pqc_param_name(key->key_type, key->pqc_param));
        printf("Format: %s\n", fmt_str);
        printf("Secret Key: present (%u bytes)\n", key->pqc_secret_key_len);
    } else {
        printf("Key Type: Unknown (%u)\n", (unsigned int)key->key_type);
        printf("Format: %s\n", fmt_str);
    }

    if(key->encrypted != 0) {
        printf("Status: Encrypted (provide -P / --passin to decrypt)\n");
    } else {
        printf("Status: Unencrypted / Decrypted\n");
    }

    printf("\n");
}

/* ============================================================================
 * read / info handler (OpenSSL x509 parity)
 * ============================================================================ */

/**
 * @brief Read certificate handler.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
noxtls_return_t read_certificate_handler(int argc, uint8_t **argv)
{
    const uint8_t *input_file = NULL;
    const uint8_t *output_file = NULL;
    const uint8_t *checkhost = NULL;
    const uint8_t *checkend_str = NULL;
    const uint8_t *fmt_str = NULL;
    cert_format_t input_format = CERT_FORMAT_AUTO;
    int opt_subject = 0;
    int opt_issuer = 0;
    int opt_dates = 0;
    int opt_serial = 0;
    int opt_fingerprint = 0;
    int opt_spki_pin = 0;
    int opt_pubkey = 0;
    int opt_checkend = 0;
    int opt_noout = 0;
    int opt_text = 0;
    int64_t checkend_sec = 0;
    int any_selective = 0;
    x509_certificate_t cert;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
    noxtls_return_t overall_rc = NOXTLS_RETURN_SUCCESS;
    int i;

    for(i = 1; i < argc; i++) {
        int m;
        if((m = arg_take_val(argc, argv, &i, "-i", "--in", "-in", &input_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-o", "--out", "-out", &output_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-I", "--inform", "-inform", &fmt_str)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            if(parse_format(fmt_str, &input_format) != 0) {
                printf("Error: Invalid input format '%s'. Use 'der', 'pem', or 'auto'\n", (const char *)fmt_str);
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, NULL, "--checkend", "-checkend", &checkend_str)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            if(parse_int64_str(checkend_str, &checkend_sec) != 0) {
                printf("Error: Invalid --checkend seconds '%s'\n", (const char *)checkend_str);
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            opt_checkend = 1;
            any_selective = 1;
        } else if((m = arg_take_val(argc, argv, &i, NULL, "--checkhost", "-checkhost", &checkhost)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            any_selective = 1;
        } else if(arg_is_any(argv[i], "--subject", "-subject", NULL)) {
            opt_subject = 1;
            any_selective = 1;
        } else if(arg_is_any(argv[i], "--issuer", "-issuer", NULL)) {
            opt_issuer = 1;
            any_selective = 1;
        } else if(arg_is_any(argv[i], "--dates", "-dates", NULL)) {
            opt_dates = 1;
            any_selective = 1;
        } else if(arg_is_any(argv[i], "--serial", "-serial", NULL)) {
            opt_serial = 1;
            any_selective = 1;
        } else if(arg_is_any(argv[i], "--fingerprint", "-fingerprint", NULL)) {
            opt_fingerprint = 1;
            any_selective = 1;
        } else if(arg_is_any(argv[i], "--spki-pin", "-spki-pin", NULL)) {
            opt_spki_pin = 1;
            any_selective = 1;
        } else if(arg_is_any(argv[i], "--pubkey", "-pubkey", NULL)) {
            opt_pubkey = 1;
            any_selective = 1;
        } else if(arg_is_any(argv[i], "--noout", "-noout", NULL)) {
            opt_noout = 1;
        } else if(arg_is_any(argv[i], "--text", "-text", NULL)) {
            opt_text = 1;
        } else if(arg_eq(argv[i], "-d")) {
            debug_lvl = 1;
        } else {
            printf("Error: Unknown option '%s'\n", (const char *)argv[i]);
            return NOXTLS_RETURN_INVALID_PARAM;
        }
    }

    if(input_file == NULL) {
        printf("Error: Input file required (-i)\n");
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    (void)noxtls_x509_certificate_init(&cert);
    rc = load_certificate_with_format(&cert, input_file, input_format);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("Error: Failed to load certificate from %s\n", (const char *)input_file);
        print_return_reason(rc, (const uint8_t *)"Invalid certificate data");
        (void)noxtls_x509_certificate_free(&cert);
        return rc;
    }

    if((opt_text != 0) || ((any_selective == 0) && (opt_noout == 0))) {
        print_certificate_info(&cert);
    }

    if(opt_subject != 0) {
        uint8_t dn[512];
        dn[0] = 0U;
        (void)noxtls_x509_certificate_get_subject_dn(&cert, dn, (uint32_t)sizeof(dn));
        printf("subject=%s\n", (const char *)dn);
    }
    if(opt_issuer != 0) {
        uint8_t dn[512];
        dn[0] = 0U;
        (void)noxtls_x509_certificate_get_issuer_dn(&cert, dn, (uint32_t)sizeof(dn));
        printf("issuer=%s\n", (const char *)dn);
    }
    if(opt_dates != 0) {
        const uint8_t *nb = NULL;
        const uint8_t *na = NULL;
        uint32_t nb_len = 0U;
        uint32_t na_len = 0U;
        (void)noxtls_x509_certificate_get_validity_raw(&cert, &nb, &nb_len, &na, &na_len);
        printf("notBefore=");
        print_certificate_time(nb, nb_len);
        printf("notAfter=");
        print_certificate_time(na, na_len);
    }
    if(opt_serial != 0) {
        printf("serial=");
        print_hex(cert.serial_number, cert.serial_number_len);
    }
    if(opt_fingerprint != 0) {
        uint8_t fp[32];
        rc = compute_cert_sha256(&cert, fp);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            printf("SHA256 Fingerprint=");
            print_colon_hex_upper(fp, 32U);
            printf("\n");
        } else {
            printf("Error: SHA-256 fingerprint not available\n");
            overall_rc = rc;
        }
    }
    if(opt_spki_pin != 0) {
        uint8_t pin[NOXTLS_X509_SPKI_PIN_LEN];
        rc = noxtls_x509_spki_sha256(cert.raw_data, cert.raw_data_len, pin);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            uint8_t pin_b64[64];
            int b64_len = noxtls_base64_encode(pin, NOXTLS_X509_SPKI_PIN_LEN, pin_b64);
            if((b64_len > 0) && ((size_t)b64_len < sizeof(pin_b64))) {
                pin_b64[b64_len] = 0U;
                printf("pin-sha256=%s\n", (const char *)pin_b64);
            }
        } else {
            printf("Error: Failed to compute SPKI SHA-256 pin\n");
            overall_rc = rc;
        }
    }
    if(opt_pubkey != 0) {
        const uint8_t *spki = NULL;
        uint32_t spki_len = 0U;
        rc = noxtls_x509_der_get_spki(cert.raw_data, cert.raw_data_len, &spki, &spki_len);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            static const uint8_t pub_label[] = "PUBLIC KEY";
            uint32_t pem_cap = noxtls_pem_buffer_size(10U, spki_len);
            uint8_t *pem_buf = (pem_cap != 0U) ? (uint8_t *)malloc((size_t)pem_cap) : NULL;
            uint32_t pem_len = 0U;
            if(pem_buf == NULL) {
                printf("Error: Out of memory encoding public key PEM\n");
                overall_rc = NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            } else {
                rc = noxtls_pem_encode(pub_label, spki, spki_len, pem_buf, pem_cap, &pem_len);
                if(rc == NOXTLS_RETURN_SUCCESS) {
                    if(output_file != NULL) {
                        rc = write_file_bytes(output_file, pem_buf, pem_len, 0);
                        if(rc != NOXTLS_RETURN_SUCCESS) {
                            printf("Error: Failed to write public key to %s\n", (const char *)output_file);
                            overall_rc = rc;
                        }
                    } else {
                        printf("%s", (const char *)pem_buf);
                    }
                } else {
                    printf("Error: Failed to encode public key PEM\n");
                    overall_rc = rc;
                }
                free(pem_buf);
            }
        } else {
            printf("Error: Failed to extract SubjectPublicKeyInfo from certificate\n");
            overall_rc = rc;
        }
    }
    if(opt_checkend != 0) {
        int64_t now = noxtls_time_unix_seconds();
        int64_t nb_ts = 0;
        int64_t na_ts = 0;
        if(now < 0) {
            printf("Error: System clock unavailable for --checkend\n");
            overall_rc = NOXTLS_RETURN_FAILED;
        } else if(noxtls_x509_certificate_get_validity(&cert, &nb_ts, &na_ts) != NOXTLS_RETURN_SUCCESS) {
            printf("Certificate will expire (invalid validity dates)\n");
            overall_rc = NOXTLS_RETURN_CERT_EXPIRED;
        } else if((checkend_sec > 0 && now > (INT64_MAX - checkend_sec)) ||
                  ((now + checkend_sec) > na_ts)) {
            printf("Certificate will expire\n");
            overall_rc = NOXTLS_RETURN_CERT_EXPIRED;
        } else {
            printf("Certificate will not expire\n");
        }
    }
    if(checkhost != NULL) {
        rc = noxtls_x509_certificate_matches_hostname(&cert, checkhost, 0U);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            printf("Hostname %s does match certificate\n", (const char *)checkhost);
        } else {
            printf("Hostname %s does NOT match certificate\n", (const char *)checkhost);
            overall_rc = rc;
        }
    }

    (void)noxtls_x509_certificate_free(&cert);
    return overall_rc;
}

/* ============================================================================
 * write / convert handler
 * ============================================================================ */

/**
 * @brief Write certificate handler.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
noxtls_return_t write_certificate_handler(int argc, uint8_t **argv)
{
    const uint8_t *input_file = NULL;
    const uint8_t *output_file = NULL;
    const uint8_t *fmt_str = NULL;
    cert_format_t input_format = CERT_FORMAT_AUTO;
    cert_format_t output_format = CERT_FORMAT_PEM;
    x509_certificate_t cert;
    uint8_t *output_data = NULL;
    const uint8_t *write_data = NULL;
    uint32_t output_len = 0U;
    noxtls_return_t rc;
    int i;

    for(i = 1; i < argc; i++) {
        int m;
        if((m = arg_take_val(argc, argv, &i, "-i", "--in", "-in", &input_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-o", "--out", "-out", &output_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-f", "-O", "--outform", &fmt_str)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            if(parse_format(fmt_str, &output_format) != 0 || output_format == CERT_FORMAT_AUTO) {
                printf("Error: Invalid output format. Use 'der' or 'pem'\n");
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-I", "--inform", "-inform", &fmt_str)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            if(parse_format(fmt_str, &input_format) != 0) {
                printf("Error: Invalid input format. Use 'der', 'pem', or 'auto'\n");
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if(arg_eq(argv[i], "-d")) {
            debug_lvl = 1;
        } else {
            printf("Error: Unknown option '%s'\n", (const char *)argv[i]);
            return NOXTLS_RETURN_INVALID_PARAM;
        }
    }

    if(input_file == NULL || output_file == NULL) {
        printf("Error: Both input (-i) and output (-o) files required\n");
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    (void)noxtls_x509_certificate_init(&cert);
    rc = load_certificate_with_format(&cert, input_file, input_format);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("Error: Failed to load certificate from %s\n", (const char *)input_file);
        print_return_reason(rc, (const uint8_t *)"Invalid certificate data");
        (void)noxtls_x509_certificate_free(&cert);
        return rc;
    }

    if(output_format == CERT_FORMAT_PEM) {
        uint32_t pem_cap = noxtls_certificate_pem_buffer_size(cert.raw_data_len);
        output_data = (pem_cap != 0U) ? (uint8_t *)malloc((size_t)pem_cap) : NULL;
        if(output_data == NULL) {
            (void)noxtls_x509_certificate_free(&cert);
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        rc = noxtls_certificate_der_to_pem_ex(cert.raw_data, cert.raw_data_len, output_data, pem_cap, &output_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            free(output_data);
            (void)noxtls_x509_certificate_free(&cert);
            return rc;
        }
        write_data = output_data;
    } else {
        write_data = cert.raw_data;
        output_len = cert.raw_data_len;
    }

    rc = write_file_bytes(output_file, write_data, output_len, 0);
    if(output_format == CERT_FORMAT_PEM) {
        free(output_data);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("Error: Failed to write certificate to %s\n", (const char *)output_file);
        (void)noxtls_x509_certificate_free(&cert);
        return rc;
    }

    printf("Certificate written to %s (%u bytes)\n", (const char *)output_file, output_len);
    (void)noxtls_x509_certificate_free(&cert);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Info certificate handler.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
noxtls_return_t info_certificate_handler(int argc, uint8_t **argv)
{
    return read_certificate_handler(argc, argv);
}

/**
 * @brief Convert certificate handler.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
noxtls_return_t convert_certificate_handler(int argc, uint8_t **argv)
{
    return write_certificate_handler(argc, argv);
}

/* ============================================================================
 * verify handler (RFC 5280 path validation, CRL, hostname, purpose, CNSA 2.0)
 * ============================================================================ */

/**
 * @internal
 * @brief Parse purpose str.
 * @param s Parameter.
 * @param eku_out Parameter.
 * @return Status code or result value.
 */
static int parse_purpose_str(const uint8_t *s, uint32_t *eku_out)
{
    if((s == NULL) || (eku_out == NULL)) {
        return -1;
    }
    if(arg_is_any(s, "server", "sslserver", "serverAuth")) {
        *eku_out = X509_EKU_SERVER_AUTH;
        return 0;
    }
    if(arg_is_any(s, "client", "sslclient", "clientAuth")) {
        *eku_out = X509_EKU_CLIENT_AUTH;
        return 0;
    }
    if(arg_is_any(s, "code", "codesign", "codeSigning")) {
        *eku_out = X509_EKU_CODE_SIGNING;
        return 0;
    }
    if(arg_is_any(s, "email", "smimesign", "emailProtection")) {
        *eku_out = X509_EKU_EMAIL_PROTECTION;
        return 0;
    }
    if(arg_is_any(s, "ocsp", "ocspSigning", NULL)) {
        *eku_out = X509_EKU_OCSP_SIGNING;
        return 0;
    }
    if(arg_is_any(s, "any", "none", NULL)) {
        *eku_out = 0U;
        return 0;
    }
    return -1;
}

/**
 * @internal
 * @brief Print verify failure details.
 * @param rc Parameter.
 * @param flags Parameter.
 */
static void print_verify_failure_details(noxtls_return_t rc, noxtls_x509_verify_flags_t flags)
{
    noxtls_cert_verify_failure_info_t info;

    print_return_reason(rc, (const uint8_t *)"Invalid certificate data");
    memset(&info, 0, sizeof(info));
    noxtls_cert_verify_failure_get(&info);
    if(info.populated != 0) {
        if(info.subject_dn[0] != 0U) {
            printf("  Failed cert (depth %u): %s\n", info.cert_index, (const char *)info.subject_dn);
        }
        if((info.not_before[0] != 0U) || (info.not_after[0] != 0U)) {
            printf("  Validity: notBefore=%s notAfter=%s\n",
                   (const char *)info.not_before, (const char *)info.not_after);
        }
        if(info.expected_hostname[0] != 0U) {
            printf("  Expected hostname: %s\n", (const char *)info.expected_hostname);
        }
    }
    if(flags != 0U) {
        printf("  Flags:");
        if((flags & NOXTLS_X509_VERIFY_FLAG_CERT_REVOKED) != 0U) {
            printf(" CERT_REVOKED");
        }
        if((flags & NOXTLS_X509_VERIFY_FLAG_CRL_EXPIRED) != 0U) {
            printf(" CRL_EXPIRED");
        }
        if((flags & NOXTLS_X509_VERIFY_FLAG_CRL_BAD_SIGNATURE) != 0U) {
            printf(" CRL_BAD_SIGNATURE");
        }
        if((flags & NOXTLS_X509_VERIFY_FLAG_CRL_NO_MATCH) != 0U) {
            printf(" CRL_NO_MATCH");
        }
        if((flags & NOXTLS_X509_VERIFY_FLAG_CRL_USED) != 0U) {
            printf(" CRL_USED");
        }
        if((flags & NOXTLS_X509_VERIFY_FLAG_CRL_LEVEL_UNCOVERED) != 0U) {
            printf(" CRL_LEVEL_UNCOVERED");
        }
        if((flags & NOXTLS_X509_VERIFY_FLAG_TIME_NOT_CHECKED) != 0U) {
            printf(" TIME_NOT_CHECKED");
        }
        printf("\n");
    }
}

/**
 * @brief Verify certificate handler.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
noxtls_return_t verify_certificate_handler(int argc, uint8_t **argv)
{
    const uint8_t *input_file = NULL;
    const uint8_t *ca_file = NULL;
    const uint8_t *untrusted_file = NULL;
    const uint8_t *crl_file = NULL;
    const uint8_t *hostname = NULL;
    const uint8_t *purpose_str = NULL;
    const uint8_t *attime_str = NULL;
    uint32_t required_eku = 0U;
    int has_attime = 0;
    int64_t attime = 0;
    int use_cnsa2 = 0;
    x509_certificate_t cert;
    x509_certificate_chain_t ca_chain;
    x509_certificate_chain_t untrusted_chain;
    noxtls_x509_crl_t crl;
    int ca_loaded = 0;
    int untrusted_loaded = 0;
    int crl_loaded = 0;
    noxtls_x509_verify_flags_t flags = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
    int i;

    for(i = 1; i < argc; i++) {
        int m;
        if((m = arg_take_val(argc, argv, &i, "-i", "--in", "-in", &input_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-C", "--CAfile", "-CAfile", &ca_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-u", "--untrusted", "-untrusted", &untrusted_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-r", "--CRLfile", "-CRLfile", &crl_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-H", "--verify_hostname", "-verify_hostname", &hostname)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, NULL, "--verify-hostname", NULL, &hostname)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-p", "--purpose", "-purpose", &purpose_str)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            if(parse_purpose_str(purpose_str, &required_eku) != 0) {
                printf("Error: Invalid purpose '%s' (use server|client|code|email|ocsp|any)\n",
                       (const char *)purpose_str);
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-t", "--attime", "-attime", &attime_str)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            if(parse_int64_str(attime_str, &attime) != 0) {
                printf("Error: Invalid --attime epoch '%s'\n", (const char *)attime_str);
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            has_attime = 1;
        } else if(arg_is_any(argv[i], "--cnsa2", "-cnsa2", NULL)) {
            use_cnsa2 = 1;
        } else if(arg_eq(argv[i], "-d")) {
            debug_lvl = 1;
        } else {
            printf("Error: Unknown option '%s'\n", (const char *)argv[i]);
            return NOXTLS_RETURN_INVALID_PARAM;
        }
    }

    if(input_file == NULL) {
        printf("Error: Input file required (-i)\n");
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    (void)noxtls_x509_certificate_init(&cert);
    (void)noxtls_x509_certificate_chain_init(&ca_chain);
    (void)noxtls_x509_certificate_chain_init(&untrusted_chain);
    (void)noxtls_x509_crl_init(&crl);
    noxtls_cert_verify_failure_clear();

    rc = load_certificate_with_format(&cert, input_file, CERT_FORMAT_AUTO);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("Error: Failed to load certificate from %s\n", (const char *)input_file);
        print_return_reason(rc, (const uint8_t *)"Invalid certificate data");
        goto cleanup;
    }

    if(crl_file != NULL) {
        rc = noxtls_x509_crl_load_file(&crl, crl_file);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: Failed to load CRL from %s\n", (const char *)crl_file);
            print_return_reason(rc, (const uint8_t *)"Invalid CRL data");
            goto cleanup;
        }
        crl_loaded = 1;
    }

    if(ca_file != NULL) {
        noxtls_x509_verify_policy_t policy;

        rc = load_cert_chain_file(&ca_chain, ca_file);
        if((rc != NOXTLS_RETURN_SUCCESS) || (ca_chain.count == 0U)) {
            printf("Error: Failed to load CA certificate(s) from %s\n", (const char *)ca_file);
            print_return_reason(rc, (const uint8_t *)"Invalid CA bundle");
            if(rc == NOXTLS_RETURN_SUCCESS) {
                rc = NOXTLS_RETURN_CERT_PARSE_FAILED;
            }
            goto cleanup;
        }
        ca_loaded = 1;

        if(untrusted_file != NULL) {
            rc = load_cert_chain_file(&untrusted_chain, untrusted_file);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                printf("Error: Failed to load untrusted intermediate(s) from %s\n", (const char *)untrusted_file);
                print_return_reason(rc, (const uint8_t *)"Invalid intermediate chain");
                goto cleanup;
            }
            untrusted_loaded = 1;
        }

        memset(&policy, 0, sizeof(policy));
        policy.trust_anchors = &ca_chain;
        policy.crl = (crl_loaded != 0) ? &crl : NULL;
        policy.required_eku = required_eku;
        if(has_attime != 0) {
            policy.time_mode = NOXTLS_X509_TIME_EXPLICIT;
            policy.verify_time = attime;
        } else {
            policy.time_mode = NOXTLS_X509_TIME_SYSTEM;
        }

        if(use_cnsa2 != 0) {
            if(has_attime == 0) {
                policy.time_mode = NOXTLS_X509_TIME_EXPLICIT;
                policy.verify_time = noxtls_time_unix_seconds();
            }
            if(policy.required_eku == 0U) {
                policy.required_eku = X509_EKU_SERVER_AUTH;
            }
            policy.require_crl_coverage = 1U;
            rc = noxtls_x509_verify_cnsa2_tls_peer_cert_with_policy(
                &cert,
                (untrusted_loaded != 0) ? &untrusted_chain : NULL,
                &policy,
                &flags);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                printf("%s: CNSA 2.0 verification FAILED\n", (const char *)input_file);
                print_verify_failure_details(rc, flags);
                goto cleanup;
            }
        } else {
            noxtls_x509_path_t path;
            noxtls_x509_verify_params_t params;

            memset(&path, 0, sizeof(path));
            memset(&params, 0, sizeof(params));
            params.policy = &policy;
            params.path = &path;

            rc = noxtls_x509_verify_cert_path(
                &cert,
                (untrusted_loaded != 0) ? &untrusted_chain : NULL,
                &params,
                &flags);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                printf("%s: verification FAILED\n", (const char *)input_file);
                print_verify_failure_details(rc, flags);
                noxtls_x509_path_free(&path);
                goto cleanup;
            }

            printf("%s: OK (chain depth %u)\n", (const char *)input_file, path.count);
            if(debug_lvl != 0U) {
                uint32_t d;
                for(d = 0U; d < path.count; d++) {
                    uint8_t dn[256];
                    dn[0] = 0U;
                    (void)noxtls_x509_certificate_get_subject_dn(path.certs[d], dn, (uint32_t)sizeof(dn));
                    printf("  [%u] %s\n", d, (const char *)dn);
                }
            }
            if((flags & NOXTLS_X509_VERIFY_FLAG_CRL_USED) != 0U) {
                printf("  CRL status: checked (not revoked)\n");
            } else if((crl_loaded != 0) && ((flags & NOXTLS_X509_VERIFY_FLAG_CRL_NO_MATCH) != 0U)) {
                printf("  Warning: supplied CRL did not match any issuer in chain\n");
            }
            noxtls_x509_path_free(&path);
        }

        if(hostname != NULL) {
            rc = noxtls_x509_certificate_matches_hostname(&cert, hostname, 0U);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                printf("Hostname verification (%s): FAILED\n", (const char *)hostname);
                print_verify_failure_details(rc, 0U);
                goto cleanup;
            }
            printf("Hostname verification (%s): PASSED\n", (const char *)hostname);
        }

        if(use_cnsa2 != 0) {
            printf("%s: CNSA 2.0 verification OK\n", (const char *)input_file);
        }
    } else {
        /* Standalone mode (no -C / --CAfile): check validity, self-signature if self-issued, optional CRL & hostname */
        noxtls_return_t overall_rc = NOXTLS_RETURN_SUCCESS;
        noxtls_return_t step_rc;
        int self_issued = 0;

        if(use_cnsa2 != 0) {
            printf("Error: --cnsa2 requires -C/--CAfile trust anchors and -r/--CRLfile\n");
            rc = NOXTLS_RETURN_INVALID_PARAM;
            goto cleanup;
        }

        printf("\n=== Certificate Verification (Standalone) ===\n\n");

        step_rc = (has_attime != 0)
                      ? noxtls_x509_certificate_check_validity_at(&cert, attime)
                      : noxtls_x509_certificate_check_validity(&cert);
        if(step_rc == NOXTLS_RETURN_SUCCESS) {
            printf("Certificate validity: PASSED\n");
        } else {
            printf("Certificate validity: FAILED\n");
            print_verify_failure_details(step_rc, 0U);
            overall_rc = step_rc;
        }

        if((cert.issuer != NULL) && (cert.subject != NULL) &&
           (cert.issuer_len == cert.subject_len) &&
           (memcmp(cert.issuer, cert.subject, cert.issuer_len) == 0)) {
            self_issued = 1;
        }
        if(self_issued != 0) {
            step_rc = noxtls_x509_certificate_verify_signature(&cert, &cert);
            if(step_rc == NOXTLS_RETURN_SUCCESS) {
                printf("Self-signature verification: PASSED\n");
            } else {
                printf("Self-signature verification: FAILED\n");
                print_verify_failure_details(step_rc, 0U);
                if(overall_rc == NOXTLS_RETURN_SUCCESS) {
                    overall_rc = step_rc;
                }
            }
        }

        if(crl_loaded != 0) {
            if(noxtls_x509_crl_serial_is_revoked(&crl, &cert) != 0) {
                printf("CRL revocation check: REVOKED\n");
                if(overall_rc == NOXTLS_RETURN_SUCCESS) {
                    overall_rc = NOXTLS_RETURN_CERT_REVOKED;
                }
            } else {
                printf("CRL revocation check: not listed\n");
            }
        }

        if(hostname != NULL) {
            step_rc = noxtls_x509_certificate_matches_hostname(&cert, hostname, 0U);
            if(step_rc == NOXTLS_RETURN_SUCCESS) {
                printf("Hostname verification (%s): PASSED\n", (const char *)hostname);
            } else {
                printf("Hostname verification (%s): FAILED\n", (const char *)hostname);
                print_verify_failure_details(step_rc, 0U);
                if(overall_rc == NOXTLS_RETURN_SUCCESS) {
                    overall_rc = step_rc;
                }
            }
        }

        printf("Certificate version: v%u\n", (unsigned int)cert.version + 1U);
        rc = overall_rc;
    }

cleanup:
    if(crl_loaded != 0) {
        noxtls_x509_crl_free(&crl);
    }
    if(untrusted_loaded != 0) {
        (void)noxtls_x509_certificate_chain_free(&untrusted_chain);
    }
    if(ca_loaded != 0) {
        (void)noxtls_x509_certificate_chain_free(&ca_chain);
    }
    (void)noxtls_x509_certificate_free(&cert);
    return rc;
}

/* ============================================================================
 * keyinfo handler
 * ============================================================================ */

/**
 * @brief Keyinfo handler.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
noxtls_return_t keyinfo_handler(int argc, uint8_t **argv)
{
    const uint8_t *input_file = NULL;
    const uint8_t *fmt_str = NULL;
    const uint8_t *passin_spec = NULL;
    cert_format_t input_format = CERT_FORMAT_AUTO;
    uint8_t pass_buf[512];
    uint32_t pass_len = 0U;
    x509_private_key_t key;
    noxtls_return_t rc;
    int i;

    for(i = 1; i < argc; i++) {
        int m;
        if((m = arg_take_val(argc, argv, &i, "-i", "--in", "-in", &input_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-I", "--inform", "-inform", &fmt_str)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            if(parse_format(fmt_str, &input_format) != 0) {
                printf("Error: Invalid input format '%s'\n", (const char *)fmt_str);
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-P", "--passin", "-passin", &passin_spec)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if(arg_eq(argv[i], "-d")) {
            debug_lvl = 1;
        } else {
            printf("Error: Unknown option '%s'\n", (const char *)argv[i]);
            return NOXTLS_RETURN_INVALID_PARAM;
        }
    }

    if(input_file == NULL) {
        printf("Error: Input file required (-i)\n");
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    if(passin_spec != NULL) {
        rc = resolve_pass_arg(passin_spec, pass_buf, (uint32_t)sizeof(pass_buf), &pass_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(pass_buf, sizeof(pass_buf));
            return rc;
        }
    }

    (void)noxtls_x509_private_key_init(&key);
    rc = load_private_key_ex(&key, input_file, input_format,
                             (passin_spec != NULL) ? pass_buf : NULL, pass_len);
    noxtls_secure_zero(pass_buf, sizeof(pass_buf));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("Error: Failed to load private key from %s\n", (const char *)input_file);
        if((key.encrypted != 0) && (passin_spec == NULL)) {
            printf("  Reason: Private key is encrypted; supply -P / --passin <pass:...|env:...|file:...>\n");
        } else {
            print_return_reason(rc, (const uint8_t *)"Invalid private key data or wrong password");
        }
        (void)noxtls_x509_private_key_free(&key);
        return rc;
    }

    print_private_key_info(&key);
    (void)noxtls_x509_private_key_free(&key);
    return NOXTLS_RETURN_SUCCESS;
}

/* ============================================================================
 * keymatch handler
 * ============================================================================ */

/**
 * @internal
 * @brief Keymatch trim integer.
 * @param value Parameter.
 * @param value_len Parameter.
 */
static void keymatch_trim_integer(const uint8_t **value, uint32_t *value_len)
{
    if((value == NULL) || (value_len == NULL) || (*value == NULL)) {
        return;
    }
    while((*value_len > 1U) && ((*value)[0] == 0U)) {
        *value = &(*value)[1];
        (*value_len)--;
    }
}

/**
 * @internal
 * @brief Keymatch integer equal.
 * @param left Parameter.
 * @param left_len Parameter.
 * @param right Parameter.
 * @param right_len Parameter.
 * @return Status code or result value.
 */
static int keymatch_integer_equal(const uint8_t *left, uint32_t left_len,
                                  const uint8_t *right, uint32_t right_len)
{
    keymatch_trim_integer(&left, &left_len);
    keymatch_trim_integer(&right, &right_len);
    if((left == NULL) || (right == NULL) || (left_len == 0U) || (right_len == 0U)) {
        return 0;
    }
    return (left_len == right_len) &&
           (noxtls_ct_memcmp(left, right, (size_t)left_len) == 0);
}

static const uint8_t s_keymatch_challenge[] = "NoxTLS certificate/private-key match check v1";

/**
 * @internal
 * @brief Keymatch rsa signature.
 * @param cert Parameter.
 * @param key Parameter.
 * @param matches Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t keymatch_rsa_signature(const x509_certificate_t *cert,
                                              const x509_private_key_t *key,
                                              int *matches)
{
    const uint8_t *modulus = cert->rsa_modulus;
    const uint8_t *exponent = cert->rsa_exponent;
    uint32_t modulus_len = cert->rsa_modulus_len;
    uint32_t exponent_len = cert->rsa_exponent_len;
    rsa_key_size_t rsa_size;
    rsa_key_t private_rsa;
    rsa_key_t certificate_rsa;
    uint8_t signature[RSA_MAX_KEY_SIZE / 8U];
    uint32_t signature_len = (uint32_t)sizeof(signature);
    noxtls_return_t rc;
    int private_rsa_ready = 0;
    int certificate_rsa_ready = 0;

    if((cert->rsa_modulus == NULL) || (cert->rsa_exponent == NULL) ||
       (key->rsa_modulus == NULL) || (key->rsa_public_exponent == NULL)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(!keymatch_integer_equal(cert->rsa_modulus, cert->rsa_modulus_len,
                               key->rsa_modulus, key->rsa_modulus_len) ||
       !keymatch_integer_equal(cert->rsa_exponent, cert->rsa_exponent_len,
                               key->rsa_public_exponent, key->rsa_public_exponent_len)) {
        return NOXTLS_RETURN_SUCCESS;
    }

    keymatch_trim_integer(&modulus, &modulus_len);
    keymatch_trim_integer(&exponent, &exponent_len);
    if(modulus_len == 128U) {
        rsa_size = RSA_1024_BIT;
    } else if(modulus_len == 256U) {
        rsa_size = RSA_2048_BIT;
    } else if(modulus_len == 384U) {
        rsa_size = RSA_3072_BIT;
    } else if(modulus_len == 512U) {
        rsa_size = RSA_4096_BIT;
    } else {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    rc = noxtls_x509_private_key_to_rsa_key(key, &private_rsa);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    private_rsa_ready = 1;
    rc = noxtls_rsa_key_init(&certificate_rsa, rsa_size);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        certificate_rsa_ready = 1;
        if((modulus_len > certificate_rsa.key_bytes) ||
           (exponent_len > certificate_rsa.key_bytes)) {
            rc = NOXTLS_RETURN_BAD_DATA;
        } else {
            memcpy(&certificate_rsa.n[certificate_rsa.key_bytes - modulus_len], modulus, modulus_len);
            memcpy(&certificate_rsa.e[certificate_rsa.key_bytes - exponent_len], exponent, exponent_len);
            rc = noxtls_rsa_sign(&private_rsa, s_keymatch_challenge,
                                 (uint32_t)(sizeof(s_keymatch_challenge) - 1U),
                                 signature, &signature_len, NOXTLS_HASH_SHA_256);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                rc = noxtls_rsa_verify(&certificate_rsa, s_keymatch_challenge,
                                       (uint32_t)(sizeof(s_keymatch_challenge) - 1U),
                                       signature, signature_len, NOXTLS_HASH_SHA_256);
                if(rc == NOXTLS_RETURN_SUCCESS) {
                    *matches = 1;
                } else if((rc == NOXTLS_RETURN_FAILED) || (rc == NOXTLS_RETURN_BAD_DATA)) {
                    *matches = 0;
                    rc = NOXTLS_RETURN_SUCCESS;
                }
            }
        }
    }

    noxtls_secure_zero(signature, sizeof(signature));
    if(certificate_rsa_ready != 0) {
        (void)noxtls_rsa_key_free(&certificate_rsa);
    }
    if(private_rsa_ready != 0) {
        (void)noxtls_rsa_key_free(&private_rsa);
    }
    return rc;
}

#if NOXTLS_FEATURE_ML_DSA || NOXTLS_FEATURE_SLH_DSA || NOXTLS_FEATURE_FALCON
/**
 * @internal
 * @brief Keymatch pqc signature.
 * @param cert Parameter.
 * @param key Parameter.
 * @param matches Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t keymatch_pqc_signature(const x509_certificate_t *cert,
                                              const x509_private_key_t *key,
                                              int *matches)
{
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;
    uint32_t signature_max = 0U;
    uint32_t signature_len = 0U;
    uint8_t *signature = NULL;

    if((cert == NULL) || (key == NULL) || (matches == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    if(key->key_type == X509_PRIVATE_KEY_ML_DSA) {
#if NOXTLS_FEATURE_ML_DSA
        if((cert->has_mldsa == 0U) || (cert->mldsa_param != (noxtls_mldsa_param_t)key->pqc_param)) {
            return NOXTLS_RETURN_SUCCESS;
        }
        signature_max = noxtls_mldsa_signature_len((noxtls_mldsa_param_t)key->pqc_param);
#else
        return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    } else if(key->key_type == X509_PRIVATE_KEY_SLH_DSA) {
#if NOXTLS_FEATURE_SLH_DSA
        if((cert->has_slhdsa == 0U) || (cert->slhdsa_param != (noxtls_slhdsa_param_t)key->pqc_param)) {
            return NOXTLS_RETURN_SUCCESS;
        }
        signature_max = noxtls_slhdsa_signature_len((noxtls_slhdsa_param_t)key->pqc_param);
#else
        return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    } else if(key->key_type == X509_PRIVATE_KEY_FALCON) {
#if NOXTLS_FEATURE_FALCON
        if((cert->has_falcon == 0U) || (cert->falcon_param != (noxtls_falcon_param_t)key->pqc_param)) {
            return NOXTLS_RETURN_SUCCESS;
        }
        signature_max = noxtls_falcon_signature_len((noxtls_falcon_param_t)key->pqc_param);
#else
        return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    } else {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    if((signature_max == 0U) || (key->raw_data == NULL) || (key->raw_data_len == 0U)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    signature = (uint8_t *)malloc((size_t)signature_max);
    if(signature == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }

    rc = noxtls_x509_private_key_sign_data(key->raw_data, key->raw_data_len,
                                           s_keymatch_challenge, (uint32_t)(sizeof(s_keymatch_challenge) - 1U),
                                           NOXTLS_HASH_SHA_256, signature, signature_max,
                                           &signature_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        if(key->key_type == X509_PRIVATE_KEY_ML_DSA) {
#if NOXTLS_FEATURE_ML_DSA
            rc = noxtls_mldsa_verify((noxtls_mldsa_param_t)key->pqc_param,
                                     cert->mldsa_public_key, s_keymatch_challenge,
                                     (uint32_t)(sizeof(s_keymatch_challenge) - 1U),
                                     signature, signature_len);
#else
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
#endif
        } else if(key->key_type == X509_PRIVATE_KEY_SLH_DSA) {
#if NOXTLS_FEATURE_SLH_DSA
            rc = noxtls_slhdsa_verify((noxtls_slhdsa_param_t)key->pqc_param,
                                      cert->slhdsa_public_key, s_keymatch_challenge,
                                      (uint32_t)(sizeof(s_keymatch_challenge) - 1U),
                                      signature, signature_len);
#else
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
#endif
        } else {
#if NOXTLS_FEATURE_FALCON
            rc = noxtls_falcon_verify((noxtls_falcon_param_t)key->pqc_param,
                                      cert->falcon_public_key, s_keymatch_challenge,
                                      (uint32_t)(sizeof(s_keymatch_challenge) - 1U),
                                      signature, signature_len);
#else
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
#endif
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            *matches = 1;
        } else if((rc == NOXTLS_RETURN_FAILED) || (rc == NOXTLS_RETURN_BAD_DATA)) {
            *matches = 0;
            rc = NOXTLS_RETURN_SUCCESS;
        }
    }

    noxtls_secure_zero(signature, (size_t)signature_max);
    free(signature);
    return rc;
}
#endif

/**
 * @internal
 * @brief Certificate matches private key.
 * @param cert Parameter.
 * @param key Parameter.
 * @param matches Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t certificate_matches_private_key(const x509_certificate_t *cert,
                                                     const x509_private_key_t *key,
                                                     int *matches)
{
    if((cert == NULL) || (key == NULL) || (matches == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *matches = 0;

    if(key->key_type == X509_PRIVATE_KEY_RSA) {
        return keymatch_rsa_signature(cert, key, matches);
    }

    if(key->key_type == X509_PRIVATE_KEY_ECC) {
        noxtls_return_t rc;
        void *cert_key = NULL;
        uint32_t cert_key_type = 0U;
        ecc_key_t private_key_ec;
        ecc_key_t derived_key;
        ecc_key_t *cert_key_ec;

        if((cert->ecc_public_key == NULL) || (cert->ecc_public_key_len == 0U)) {
            return NOXTLS_RETURN_SUCCESS;
        }
        rc = noxtls_x509_certificate_get_public_key(cert, &cert_key, &cert_key_type);
        if((rc != NOXTLS_RETURN_SUCCESS) || (cert_key == NULL) || (cert_key_type != 2U)) {
            if(cert_key != NULL) {
                cert_key_ec = (ecc_key_t *)cert_key;
                (void)noxtls_ecc_key_free(cert_key_ec);
                (void)noxtls_free(cert_key_ec);
            }
            return (rc == NOXTLS_RETURN_SUCCESS) ? NOXTLS_RETURN_BAD_DATA : rc;
        }
        cert_key_ec = (ecc_key_t *)cert_key;

        rc = noxtls_x509_private_key_to_ecc_key(key, &private_key_ec);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_ecc_key_free(cert_key_ec);
            (void)noxtls_free(cert_key_ec);
            return rc;
        }

        if(private_key_ec.curve_kind == cert_key_ec->curve_kind) {
            if((private_key_ec.Q.size == cert_key_ec->Q.size) && (private_key_ec.Q.size > 0U)) {
                *matches = (noxtls_ct_memcmp(private_key_ec.Q.x, cert_key_ec->Q.x,
                                             (size_t)private_key_ec.Q.size) == 0) &&
                           (noxtls_ct_memcmp(private_key_ec.Q.y, cert_key_ec->Q.y,
                                             (size_t)private_key_ec.Q.size) == 0);
            } else {
                memset(&derived_key, 0, sizeof(derived_key));
                rc = noxtls_ecc_key_import_private(&derived_key, private_key_ec.curve_kind,
                                                   key->ecc_private_key,
                                                   key->ecc_private_key_len);
                if(rc == NOXTLS_RETURN_SUCCESS) {
                    *matches = (derived_key.Q.size == cert_key_ec->Q.size) &&
                               (noxtls_ct_memcmp(derived_key.Q.x, cert_key_ec->Q.x,
                                                 (size_t)derived_key.Q.size) == 0) &&
                               (noxtls_ct_memcmp(derived_key.Q.y, cert_key_ec->Q.y,
                                                 (size_t)derived_key.Q.size) == 0);
                }
                (void)noxtls_ecc_key_free(&derived_key);
            }
        }

        (void)noxtls_ecc_key_free(&private_key_ec);
        (void)noxtls_ecc_key_free(cert_key_ec);
        (void)noxtls_free(cert_key_ec);
        return rc;
    }

    if(key->key_type == X509_PRIVATE_KEY_ED25519) {
#if NOXTLS_FEATURE_ED25519
        const uint8_t *seed;
        uint32_t seed_len = 0U;
        uint8_t derived_public[NOXTLS_ED25519_PUBLIC_KEY_SIZE];
        noxtls_return_t rc;
        if(cert->has_ed25519 == 0U) {
            return NOXTLS_RETURN_SUCCESS;
        }
        seed = noxtls_x509_private_key_get_eddsa_seed(key, &seed_len);
        if((seed == NULL) || (seed_len != NOXTLS_ED25519_PRIVATE_KEY_SIZE)) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        rc = noxtls_ed25519_public_key(seed, derived_public);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            *matches = noxtls_ct_memcmp(derived_public, cert->ed25519_public_key,
                                        sizeof(derived_public)) == 0;
        }
        noxtls_secure_zero(derived_public, sizeof(derived_public));
        return rc;
#else
        return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    }

    if(key->key_type == X509_PRIVATE_KEY_ED448) {
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
        const uint8_t *seed;
        uint32_t seed_len = 0U;
        uint8_t derived_public[NOXTLS_ED448_PUBLIC_KEY_SIZE];
        noxtls_return_t rc;
        if(cert->has_ed448 == 0U) {
            return NOXTLS_RETURN_SUCCESS;
        }
        seed = noxtls_x509_private_key_get_eddsa_seed(key, &seed_len);
        if((seed == NULL) || (seed_len != NOXTLS_ED448_PRIVATE_KEY_SIZE)) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        rc = noxtls_ed448_public_key(seed, derived_public);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            *matches = noxtls_ct_memcmp(derived_public, cert->ed448_public_key,
                                        sizeof(derived_public)) == 0;
        }
        noxtls_secure_zero(derived_public, sizeof(derived_public));
        return rc;
#else
        return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    }

#if NOXTLS_FEATURE_ML_DSA || NOXTLS_FEATURE_SLH_DSA || NOXTLS_FEATURE_FALCON
    if((key->key_type == X509_PRIVATE_KEY_ML_DSA) ||
       (key->key_type == X509_PRIVATE_KEY_SLH_DSA) ||
       (key->key_type == X509_PRIVATE_KEY_FALCON)) {
        return keymatch_pqc_signature(cert, key, matches);
    }
#endif

    return NOXTLS_RETURN_NOT_SUPPORTED;
}

/**
 * @internal
 * @brief Keymatch handler.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t keymatch_handler(int argc, uint8_t **argv)
{
    const uint8_t *cert_file = NULL;
    const uint8_t *key_file = NULL;
    const uint8_t *passin_spec = NULL;
    uint8_t pass_buf[512];
    uint32_t pass_len = 0U;
    x509_certificate_t cert;
    x509_private_key_t key;
    noxtls_return_t rc;
    int matches = 0;
    int i;

    for(i = 1; i < argc; i++) {
        int m;
        if((m = arg_take_val(argc, argv, &i, "-i", "--in", "-in", &cert_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-k", "--inkey", "-inkey", &key_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-P", "--passin", "-passin", &passin_spec)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if(arg_eq(argv[i], "-d")) {
            debug_lvl = 1;
        } else {
            printf("Error: Unknown option '%s'\n", (const char *)argv[i]);
            return NOXTLS_RETURN_INVALID_PARAM;
        }
    }

    if((cert_file == NULL) || (key_file == NULL)) {
        printf("Error: certificate (-i) and private key (-k) are required\n");
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    if(passin_spec != NULL) {
        rc = resolve_pass_arg(passin_spec, pass_buf, (uint32_t)sizeof(pass_buf), &pass_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(pass_buf, sizeof(pass_buf));
            return rc;
        }
    }

    (void)noxtls_x509_certificate_init(&cert);
    (void)noxtls_x509_private_key_init(&key);
    rc = load_certificate_with_format(&cert, cert_file, CERT_FORMAT_AUTO);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("Error: Cannot load certificate from %s\n", (const char *)cert_file);
        print_return_reason(rc, (const uint8_t *)"Invalid certificate data");
        noxtls_secure_zero(pass_buf, sizeof(pass_buf));
        (void)noxtls_x509_certificate_free(&cert);
        (void)noxtls_x509_private_key_free(&key);
        return rc;
    }

    rc = load_private_key_ex(&key, key_file, CERT_FORMAT_AUTO,
                             (passin_spec != NULL) ? pass_buf : NULL, pass_len);
    noxtls_secure_zero(pass_buf, sizeof(pass_buf));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("Error: Cannot load private key from %s\n", (const char *)key_file);
        print_return_reason(rc, (const uint8_t *)"Invalid private key data");
        (void)noxtls_x509_certificate_free(&cert);
        (void)noxtls_x509_private_key_free(&key);
        return rc;
    }

    rc = certificate_matches_private_key(&cert, &key, &matches);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        if(matches != 0) {
            printf("Private key matches the certificate public key.\n");
        } else {
            printf("Private key does not match the certificate public key.\n");
            rc = NOXTLS_RETURN_FAILED;
        }
    } else {
        printf("Error: NoxTLS could not compare this private key and certificate\n");
        print_return_reason(rc, (const uint8_t *)"Key match operation failed");
    }

    (void)noxtls_x509_certificate_free(&cert);
    (void)noxtls_x509_private_key_free(&key);
    return rc;
}

/* ============================================================================
 * keywrite handler (--pubout, --passin, --passout, 64-char PEM wrapping)
 * ============================================================================ */

#if NOXTLS_FEATURE_KEY_WRITE
/**
 * @internal
 * @brief Ensure material pubkey.
 * @param material Parameter.
 * @param pub_buf Parameter.
 * @param pub_buf_cap Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t ensure_material_pubkey(noxtls_key_material_t *material,
                                              uint8_t *pub_buf, uint32_t pub_buf_cap)
{
    if((material->type == NOXTLS_KEY_TYPE_RSA) || (material->type == NOXTLS_KEY_TYPE_RSA_PSS)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if((material->pub != NULL) && (material->pub_len > 0U)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(material->type == NOXTLS_KEY_TYPE_EC) {
        ecc_key_t ec;
        noxtls_return_t rc;
        uint32_t coord_size;
        memset(&ec, 0, sizeof(ec));
        rc = noxtls_ecc_key_import_private(&ec, (ecc_curve_t)material->param,
                                           material->priv, material->priv_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_ecc_key_free(&ec);
            return rc;
        }
        coord_size = ec.Q.size;
        if((coord_size == 0U) || ((1U + 2U * coord_size) > pub_buf_cap)) {
            (void)noxtls_ecc_key_free(&ec);
            return NOXTLS_RETURN_BUFFER_TOO_SMALL;
        }
        pub_buf[0] = 0x04U;
        memcpy(&pub_buf[1], ec.Q.x, (size_t)coord_size);
        memcpy(&pub_buf[1U + coord_size], ec.Q.y, (size_t)coord_size);
        material->pub = pub_buf;
        material->pub_len = 1U + (2U * coord_size);
        (void)noxtls_ecc_key_free(&ec);
        return NOXTLS_RETURN_SUCCESS;
    }
#if NOXTLS_FEATURE_ED25519
    if(material->type == NOXTLS_KEY_TYPE_ED25519) {
        noxtls_return_t rc;
        if(pub_buf_cap < NOXTLS_ED25519_PUBLIC_KEY_SIZE) {
            return NOXTLS_RETURN_BUFFER_TOO_SMALL;
        }
        rc = noxtls_ed25519_public_key(material->priv, pub_buf);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            material->pub = pub_buf;
            material->pub_len = NOXTLS_ED25519_PUBLIC_KEY_SIZE;
        }
        return rc;
    }
#endif
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
    if(material->type == NOXTLS_KEY_TYPE_ED448) {
        noxtls_return_t rc;
        if(pub_buf_cap < NOXTLS_ED448_PUBLIC_KEY_SIZE) {
            return NOXTLS_RETURN_BUFFER_TOO_SMALL;
        }
        rc = noxtls_ed448_public_key(material->priv, pub_buf);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            material->pub = pub_buf;
            material->pub_len = NOXTLS_ED448_PUBLIC_KEY_SIZE;
        }
        return rc;
    }
#endif
#if NOXTLS_FEATURE_X25519
    if(material->type == NOXTLS_KEY_TYPE_X25519) {
        noxtls_return_t rc;
        if(pub_buf_cap < NOXTLS_X25519_KEY_SIZE) {
            return NOXTLS_RETURN_BUFFER_TOO_SMALL;
        }
        rc = noxtls_x25519_public_key(material->priv, pub_buf);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            material->pub = pub_buf;
            material->pub_len = NOXTLS_X25519_KEY_SIZE;
        }
        return rc;
    }
#endif
#if NOXTLS_FEATURE_X448
    if(material->type == NOXTLS_KEY_TYPE_X448) {
        noxtls_return_t rc;
        if(pub_buf_cap < NOXTLS_X448_KEY_SIZE) {
            return NOXTLS_RETURN_BUFFER_TOO_SMALL;
        }
        rc = noxtls_x448_public_key(material->priv, pub_buf);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            material->pub = pub_buf;
            material->pub_len = NOXTLS_X448_KEY_SIZE;
        }
        return rc;
    }
#endif
    (void)pub_buf;
    (void)pub_buf_cap;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}
#endif

/**
 * @brief Keywrite handler.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
noxtls_return_t keywrite_handler(int argc, uint8_t **argv)
{
    const uint8_t *input_file = NULL;
    const uint8_t *output_file = NULL;
    const uint8_t *fmt_str = NULL;
    const uint8_t *passin_spec = NULL;
    const uint8_t *passout_spec = NULL;
    const uint8_t *iter_str = NULL;
    cert_format_t input_format = CERT_FORMAT_AUTO;
    cert_format_t output_format = CERT_FORMAT_PEM;
    int pubout = 0;
    uint32_t iterations = 0U;
    uint8_t passin_buf[512];
    uint32_t passin_len = 0U;
    uint8_t passout_buf[512];
    uint32_t passout_len = 0U;
    x509_private_key_t key;
    uint8_t *output_data = NULL;
    uint32_t output_len = 0U;
    int output_allocated = 0;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
    int i;

    for(i = 1; i < argc; i++) {
        int m;
        if((m = arg_take_val(argc, argv, &i, "-i", "--in", "-in", &input_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-o", "--out", "-out", &output_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-f", "-O", "--outform", &fmt_str)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            if(parse_format(fmt_str, &output_format) != 0 || output_format == CERT_FORMAT_AUTO) {
                printf("Error: Invalid output format. Use 'der' or 'pem'\n");
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-I", "--inform", "-inform", &fmt_str)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            if(parse_format(fmt_str, &input_format) != 0) {
                printf("Error: Invalid input format. Use 'der', 'pem', or 'auto'\n");
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-P", "--passin", "-passin", &passin_spec)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, NULL, "--passout", "-passout", &passout_spec)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, NULL, "--iterations", "-iter", &iter_str)) != 0) {
            int64_t iv = 0;
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            if((parse_int64_str(iter_str, &iv) != 0) || (iv < 0) || (iv > (int64_t)UINT32_MAX)) {
                printf("Error: Invalid iteration count '%s'\n", (const char *)iter_str);
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            iterations = (uint32_t)iv;
        } else if(arg_is_any(argv[i], "--pubout", "-pubout", NULL)) {
            pubout = 1;
        } else if(arg_eq(argv[i], "-d")) {
            debug_lvl = 1;
        } else {
            printf("Error: Unknown option '%s'\n", (const char *)argv[i]);
            return NOXTLS_RETURN_INVALID_PARAM;
        }
    }

    if(input_file == NULL) {
        printf("Error: Input file required (-i)\n");
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((output_file == NULL) && (pubout == 0)) {
        printf("Error: Output file required (-o)\n");
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((pubout != 0) && (passout_spec != NULL)) {
        printf("Error: --pubout and --passout cannot be combined\n");
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    if(passin_spec != NULL) {
        rc = resolve_pass_arg(passin_spec, passin_buf, (uint32_t)sizeof(passin_buf), &passin_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(passin_buf, sizeof(passin_buf));
            return rc;
        }
    }
    if(passout_spec != NULL) {
        rc = resolve_pass_arg(passout_spec, passout_buf, (uint32_t)sizeof(passout_buf), &passout_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(passin_buf, sizeof(passin_buf));
            noxtls_secure_zero(passout_buf, sizeof(passout_buf));
            return rc;
        }
    }

    (void)noxtls_x509_private_key_init(&key);
    rc = load_private_key_ex(&key, input_file, input_format,
                             (passin_spec != NULL) ? passin_buf : NULL, passin_len);
    noxtls_secure_zero(passin_buf, sizeof(passin_buf));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("Error: Failed to load private key from %s\n", (const char *)input_file);
        print_return_reason(rc, (const uint8_t *)"Invalid private key data or wrong password");
        noxtls_secure_zero(passout_buf, sizeof(passout_buf));
        (void)noxtls_x509_private_key_free(&key);
        return rc;
    }

    if(pubout != 0) {
#if NOXTLS_FEATURE_KEY_WRITE
        rsa_key_t rsa_tmp;
        noxtls_key_material_t material;
        uint8_t derived_pub[256];
        uint32_t out_cap = 16384U;

        memset(&rsa_tmp, 0, sizeof(rsa_tmp));
        memset(&material, 0, sizeof(material));
        rc = noxtls_key_material_from_private_key(&key, &rsa_tmp, &material);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = ensure_material_pubkey(&material, derived_pub, (uint32_t)sizeof(derived_pub));
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            output_data = (uint8_t *)malloc((size_t)out_cap);
            if(output_data == NULL) {
                rc = NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            } else {
                output_allocated = 1;
                if(output_format == CERT_FORMAT_PEM) {
                    rc = noxtls_key_write_public_pem(&material, NOXTLS_KEY_FORMAT_SPKI,
                                                     output_data, out_cap, &output_len);
                } else {
                    rc = noxtls_key_write_public_der(&material, NOXTLS_KEY_FORMAT_SPKI,
                                                     output_data, out_cap, &output_len);
                }
            }
        }
        noxtls_secure_zero(derived_pub, sizeof(derived_pub));
        if(material.rsa != NULL) {
            (void)noxtls_rsa_key_free(&rsa_tmp);
        }
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: Failed to export public key\n");
            print_return_reason(rc, (const uint8_t *)"Public key export failed");
            goto cleanup;
        }
#else
        printf("Error: Public key export (--pubout) requires -DNOXTLS_CFG_FEATURE_KEY_WRITE=ON\n");
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
        goto cleanup;
#endif
    } else if(passout_spec != NULL) {
#if NOXTLS_FEATURE_KEY_WRITE
        rsa_key_t rsa_tmp;
        noxtls_key_material_t material;
        uint32_t out_cap = 16384U;

        memset(&rsa_tmp, 0, sizeof(rsa_tmp));
        memset(&material, 0, sizeof(material));
        rc = noxtls_key_material_from_private_key(&key, &rsa_tmp, &material);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            output_data = (uint8_t *)malloc((size_t)out_cap);
            if(output_data == NULL) {
                rc = NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            } else {
                output_allocated = 1;
                if(output_format == CERT_FORMAT_PEM) {
                    rc = noxtls_key_write_encrypted_pkcs8_pem(&material, passout_buf, passout_len,
                                                              iterations, output_data, out_cap, &output_len);
                } else {
                    rc = noxtls_key_write_encrypted_pkcs8_der(&material, passout_buf, passout_len,
                                                              iterations, output_data, out_cap, &output_len);
                }
            }
        }
        if(material.rsa != NULL) {
            (void)noxtls_rsa_key_free(&rsa_tmp);
        }
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: Failed to write encrypted PKCS#8 private key\n");
            print_return_reason(rc, (const uint8_t *)"Encrypted key export failed");
            goto cleanup;
        }
#else
        (void)iterations;
        printf("Error: Encrypted key output (--passout) requires -DNOXTLS_CFG_FEATURE_KEY_WRITE=ON\n");
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
        goto cleanup;
#endif
    } else if(output_format == CERT_FORMAT_PEM) {
        const uint8_t *label = (const uint8_t *)"PRIVATE KEY";
        uint32_t pem_cap;

        if((key.raw_data == NULL) || (key.raw_data_len == 0U)) {
            printf("Error: No raw key data available for conversion\n");
            rc = NOXTLS_RETURN_FAILED;
            goto cleanup;
        }
        if((key.key_type == X509_PRIVATE_KEY_RSA) && (key.format == X509_PRIVATE_KEY_FORMAT_PKCS1)) {
            label = (const uint8_t *)"RSA PRIVATE KEY";
        } else if((key.key_type == X509_PRIVATE_KEY_ECC) && (key.format == X509_PRIVATE_KEY_FORMAT_SEC1)) {
            label = (const uint8_t *)"EC PRIVATE KEY";
        }
        pem_cap = noxtls_pem_buffer_size((uint32_t)noxtls_u8_strlen(label), key.raw_data_len);
        output_data = (pem_cap != 0U) ? (uint8_t *)malloc((size_t)pem_cap) : NULL;
        if(output_data == NULL) {
            rc = NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            goto cleanup;
        }
        output_allocated = 1;
        rc = noxtls_pem_encode(label, key.raw_data, key.raw_data_len, output_data, pem_cap, &output_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: Failed to encode private key PEM\n");
            goto cleanup;
        }
    } else {
        if((key.raw_data == NULL) || (key.raw_data_len == 0U)) {
            printf("Error: No raw key data available\n");
            rc = NOXTLS_RETURN_FAILED;
            goto cleanup;
        }
        output_data = key.raw_data;
        output_len = key.raw_data_len;
    }

    if(output_file != NULL) {
        rc = write_file_bytes(output_file, output_data, output_len, (pubout == 0) ? 1 : 0);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: Failed to write output to %s\n", (const char *)output_file);
            goto cleanup;
        }
        printf("%s written to %s (%u bytes)\n",
               (pubout != 0) ? "Public key" : "Private key",
               (const char *)output_file, output_len);
    } else if(output_format == CERT_FORMAT_PEM) {
        printf("%.*s", (int)output_len, (const char *)output_data);
    } else {
        (void)fwrite(output_data, 1U, (size_t)output_len, stdout);
    }

cleanup:
    noxtls_secure_zero(passout_buf, sizeof(passout_buf));
    if((output_allocated != 0) && (output_data != NULL)) {
        noxtls_secure_zero(output_data, (size_t)output_len);
        free(output_data);
    }
    (void)noxtls_x509_private_key_free(&key);
    return rc;
}

/* ============================================================================
 * crl handler
 * ============================================================================ */

/**
 * @internal
 * @brief Parse hex serial.
 * @param hex_str Parameter.
 * @param out Parameter.
 * @param out_max Parameter.
 * @param out_len Parameter.
 * @return Status code or result value.
 */
static int parse_hex_serial(const uint8_t *hex_str, uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    uint8_t nibbles[X509_MAX_SERIAL_SIZE * 2U];
    uint32_t ncount = 0U;
    uint32_t idx = 0U;
    const char *s = (const char *)hex_str;

    if((hex_str == NULL) || (out == NULL) || (out_len == NULL)) {
        return -1;
    }
    if((s[0] == '0') && ((s[1] == 'x') || (s[1] == 'X'))) {
        s += 2U;
    }
    while(*s != '\0') {
        char ch = *s++;
        uint8_t v;
        if((ch == ':') || (ch == ' ') || (ch == '-')) {
            continue;
        }
        if((ch >= '0') && (ch <= '9')) {
            v = (uint8_t)(ch - '0');
        } else if((ch >= 'a') && (ch <= 'f')) {
            v = (uint8_t)(ch - 'a' + 10);
        } else if((ch >= 'A') && (ch <= 'F')) {
            v = (uint8_t)(ch - 'A' + 10);
        } else {
            return -1;
        }
        if(ncount >= (uint32_t)sizeof(nibbles)) {
            return -1;
        }
        nibbles[ncount++] = v;
    }
    if(ncount == 0U) {
        return -1;
    }
    *out_len = 0U;
    if((ncount & 1U) != 0U) {
        if(*out_len >= out_max) {
            return -1;
        }
        out[(*out_len)++] = nibbles[0];
        idx = 1U;
    }
    while(idx < ncount) {
        if(*out_len >= out_max) {
            return -1;
        }
        out[(*out_len)++] = (uint8_t)((nibbles[idx] << 4U) | nibbles[idx + 1U]);
        idx += 2U;
    }
    return 0;
}

/**
 * @internal
 * @brief Crl handler.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t crl_handler(int argc, uint8_t **argv)
{
    const uint8_t *input_file = NULL;
    const uint8_t *ca_file = NULL;
    const uint8_t *check_serial_str = NULL;
    noxtls_x509_crl_t crl;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
    noxtls_return_t overall_rc = NOXTLS_RETURN_SUCCESS;
    uint8_t dn_buf[512];
    char time_buf[64];
    uint32_t idx;
    int i;

    for(i = 1; i < argc; i++) {
        int m;
        if((m = arg_take_val(argc, argv, &i, "-i", "--in", "-in", &input_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-C", "--CAfile", "-CAfile", &ca_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, NULL, "--issuer", "-issuer", &ca_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, NULL, "--check-serial", "-check-serial", &check_serial_str)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if(arg_eq(argv[i], "-d")) {
            debug_lvl = 1;
        } else {
            printf("Error: Unknown option '%s'\n", (const char *)argv[i]);
            return NOXTLS_RETURN_INVALID_PARAM;
        }
    }

    if(input_file == NULL) {
        printf("Error: CRL input file required (-i)\n");
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    (void)noxtls_x509_crl_init(&crl);
    rc = noxtls_x509_crl_load_file(&crl, input_file);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("Error: Failed to load CRL from %s\n", (const char *)input_file);
        print_return_reason(rc, (const uint8_t *)"Invalid CRL data");
        noxtls_x509_crl_free(&crl);
        return rc;
    }

    printf("\n=== Certificate Revocation List (CRL) ===\n\n");
    printf("Version: v%u\n", (unsigned int)crl.version + 1U);

    dn_buf[0] = 0U;
    if((crl.issuer != NULL) && (crl.issuer_len > 0U)) {
        (void)noxtls_x509_parse_distinguished_name(crl.issuer, crl.issuer_len, dn_buf, (uint32_t)sizeof(dn_buf));
    }
    printf("Issuer: %s\n", (const char *)dn_buf);

    printf("Signature Algorithm: ");
    print_oid_label(crl.signature_algorithm_oid, crl.signature_algorithm_oid_len);
    printf("\n");

    format_unix_time_utc(crl.this_update_time, time_buf, sizeof(time_buf));
    printf("This Update: %s\n", time_buf);
    if(crl.has_next_update != 0U) {
        format_unix_time_utc(crl.next_update_time, time_buf, sizeof(time_buf));
        printf("Next Update: %s\n", time_buf);
    } else {
        printf("Next Update: (none)\n");
    }

    if((crl.authority_key_id != NULL) && (crl.authority_key_id_len > 0U)) {
        printf("Authority Key Identifier: ");
        print_colon_hex_upper(crl.authority_key_id, crl.authority_key_id_len);
        printf("\n");
    }

    printf("Revoked Certificates: %u\n", crl.revoked_count);
    for(idx = 0U; idx < crl.revoked_count; idx++) {
        const uint8_t *ser = NULL;
        uint32_t ser_len = 0U;
        if(noxtls_x509_crl_get_revoked_serial(&crl, idx, &ser, &ser_len) == NOXTLS_RETURN_SUCCESS) {
            printf("  [%u] Serial Number: ", idx);
            print_hex(ser, ser_len);
        }
    }

    if(ca_file != NULL) {
        x509_certificate_t issuer;
        noxtls_x509_verify_flags_t flags = 0U;

        (void)noxtls_x509_certificate_init(&issuer);
        rc = load_certificate_with_format(&issuer, ca_file, CERT_FORMAT_AUTO);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: Failed to load issuer certificate from %s\n", (const char *)ca_file);
            print_return_reason(rc, (const uint8_t *)"Invalid issuer certificate");
            overall_rc = rc;
        } else {
            rc = noxtls_x509_crl_verify_signature(&crl, &issuer, &flags);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                printf("CRL Signature Verification: PASSED\n");
            } else {
                printf("CRL Signature Verification: FAILED\n");
                print_verify_failure_details(rc, flags);
                overall_rc = rc;
            }
        }
        (void)noxtls_x509_certificate_free(&issuer);
    }

    if(check_serial_str != NULL) {
        uint8_t target[X509_MAX_SERIAL_SIZE];
        uint32_t target_len = 0U;
        int found = 0;

        if(parse_hex_serial(check_serial_str, target, (uint32_t)sizeof(target), &target_len) != 0) {
            printf("Error: Invalid hex serial number '%s'\n", (const char *)check_serial_str);
            overall_rc = NOXTLS_RETURN_INVALID_PARAM;
        } else {
            for(idx = 0U; idx < crl.revoked_count; idx++) {
                const uint8_t *ser = NULL;
                uint32_t ser_len = 0U;
                if((noxtls_x509_crl_get_revoked_serial(&crl, idx, &ser, &ser_len) == NOXTLS_RETURN_SUCCESS) &&
                   (keymatch_integer_equal(target, target_len, ser, ser_len) != 0)) {
                    found = 1;
                    break;
                }
            }
            if(found != 0) {
                printf("Serial %s: REVOKED\n", (const char *)check_serial_str);
                if(overall_rc == NOXTLS_RETURN_SUCCESS) {
                    overall_rc = NOXTLS_RETURN_CERT_REVOKED;
                }
            } else {
                printf("Serial %s: NOT REVOKED\n", (const char *)check_serial_str);
            }
        }
    }

    printf("\n");
    noxtls_x509_crl_free(&crl);
    return overall_rc;
}

/* ============================================================================
 * pkcs12 handler
 * ============================================================================ */

/**
 * @internal
 * @brief Pkcs12 handler.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t pkcs12_handler(int argc, uint8_t **argv)
{
#if NOXTLS_FEATURE_PKCS12
    int do_export = 0;
    int opt_info = 0;
    int opt_nocerts = 0;
    int opt_nokeys = 0;
    const uint8_t *input_file = NULL;
    const uint8_t *key_file = NULL;
    const uint8_t *ca_file = NULL;
    const uint8_t *output_file = NULL;
    const uint8_t *passin_spec = NULL;
    const uint8_t *passout_spec = NULL;
    const uint8_t *iter_str = NULL;
    uint32_t iterations = 0U;
    uint8_t passin_buf[256];
    uint32_t passin_len = 0U;
    uint8_t passout_buf[256];
    uint32_t passout_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
    int i;

    memset(passin_buf, 0, sizeof(passin_buf));
    memset(passout_buf, 0, sizeof(passout_buf));

    for(i = 1; i < argc; i++) {
        int m;
        if(arg_is_any(argv[i], "--export", "-export", NULL)) {
            do_export = 1;
        } else if(arg_is_any(argv[i], "--info", "-info", NULL)) {
            opt_info = 1;
        } else if(arg_is_any(argv[i], "--nocerts", "-nocerts", NULL)) {
            opt_nocerts = 1;
        } else if(arg_is_any(argv[i], "--nokeys", "-nokeys", NULL)) {
            opt_nokeys = 1;
        } else if((m = arg_take_val(argc, argv, &i, "-i", "--in", "-in", &input_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-k", "--inkey", "-inkey", &key_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-C", "--CAfile", "-certfile", &ca_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-o", "--out", "-out", &output_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-P", "--passin", "-passin", &passin_spec)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, NULL, "--passout", "-passout", &passout_spec)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, NULL, "--iterations", "-iter", &iter_str)) != 0) {
            int64_t iv = 0;
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            if((parse_int64_str(iter_str, &iv) != 0) || (iv < 0) || (iv > (int64_t)UINT32_MAX)) {
                printf("Error: Invalid iteration count '%s'\n", (const char *)iter_str);
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            iterations = (uint32_t)iv;
        } else if(arg_eq(argv[i], "-d")) {
            debug_lvl = 1;
        } else {
            printf("Error: Unknown option '%s'\n", (const char *)argv[i]);
            return NOXTLS_RETURN_INVALID_PARAM;
        }
    }

    if(passin_spec != NULL) {
        rc = resolve_pass_arg(passin_spec, passin_buf, (uint32_t)sizeof(passin_buf), &passin_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(passin_buf, sizeof(passin_buf));
            return rc;
        }
    }
    if(passout_spec != NULL) {
        rc = resolve_pass_arg(passout_spec, passout_buf, (uint32_t)sizeof(passout_buf), &passout_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(passin_buf, sizeof(passin_buf));
            noxtls_secure_zero(passout_buf, sizeof(passout_buf));
            return rc;
        }
    }

    if(do_export != 0) {
        x509_certificate_t leaf;
        x509_certificate_chain_t extra_chain;
        x509_private_key_t key;
        const x509_certificate_t *cert_ptrs[NOXTLS_PKCS12_MAX_CERTS];
        uint32_t cert_count = 0U;
        const uint8_t *pkcs8_der = NULL;
        uint32_t pkcs8_der_len = 0U;
        uint8_t *pkcs8_tmp = NULL;
        uint8_t *out_buf = NULL;
        uint32_t out_cap = 0U;
        uint32_t out_len = 0U;
        noxtls_pkcs12_create_params_t params;
        int extra_loaded = 0;

        if((input_file == NULL) || (key_file == NULL) || (output_file == NULL)) {
            printf("Error: pkcs12 --export requires -i <cert>, -k <key>, and -o <out.p12>\n");
            noxtls_secure_zero(passin_buf, sizeof(passin_buf));
            noxtls_secure_zero(passout_buf, sizeof(passout_buf));
            return NOXTLS_RETURN_INVALID_PARAM;
        }

        (void)noxtls_x509_certificate_init(&leaf);
        (void)noxtls_x509_certificate_chain_init(&extra_chain);
        (void)noxtls_x509_private_key_init(&key);

        rc = load_certificate_with_format(&leaf, input_file, CERT_FORMAT_AUTO);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: Failed to load certificate from %s\n", (const char *)input_file);
            print_return_reason(rc, (const uint8_t *)"Invalid certificate");
            goto export_cleanup;
        }
        cert_ptrs[cert_count++] = &leaf;

        if(ca_file != NULL) {
            uint32_t k;
            rc = load_cert_chain_file(&extra_chain, ca_file);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                printf("Error: Failed to load CA certificate(s) from %s\n", (const char *)ca_file);
                print_return_reason(rc, (const uint8_t *)"Invalid CA certificate");
                goto export_cleanup;
            }
            extra_loaded = 1;
            for(k = 0U; (k < extra_chain.count) && (cert_count < NOXTLS_PKCS12_MAX_CERTS); k++) {
                cert_ptrs[cert_count++] = &extra_chain.certs[k];
            }
        }

        rc = load_private_key_ex(&key, key_file, CERT_FORMAT_AUTO,
                                 (passin_spec != NULL) ? passin_buf : NULL, passin_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: Failed to load private key from %s\n", (const char *)key_file);
            print_return_reason(rc, (const uint8_t *)"Invalid private key");
            goto export_cleanup;
        }

        if((key.format == X509_PRIVATE_KEY_FORMAT_PKCS8) && (key.encrypted == 0) &&
           (key.raw_data != NULL) && (key.raw_data_len > 0U)) {
            pkcs8_der = key.raw_data;
            pkcs8_der_len = key.raw_data_len;
        } else {
#if NOXTLS_FEATURE_KEY_WRITE
            rsa_key_t rsa_tmp;
            noxtls_key_material_t material;
            memset(&rsa_tmp, 0, sizeof(rsa_tmp));
            memset(&material, 0, sizeof(material));
            pkcs8_tmp = (uint8_t *)malloc(8192U);
            if(pkcs8_tmp == NULL) {
                rc = NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
                goto export_cleanup;
            }
            rc = noxtls_key_material_from_private_key(&key, &rsa_tmp, &material);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                rc = noxtls_key_write_private_der(&material, NOXTLS_KEY_FORMAT_PKCS8,
                                                  pkcs8_tmp, 8192U, &pkcs8_der_len);
            }
            if(material.rsa != NULL) {
                (void)noxtls_rsa_key_free(&rsa_tmp);
            }
            if(rc != NOXTLS_RETURN_SUCCESS) {
                printf("Error: Failed to convert private key to PKCS#8 DER for PKCS#12 export\n");
                print_return_reason(rc, (const uint8_t *)"Key conversion failed");
                goto export_cleanup;
            }
            pkcs8_der = pkcs8_tmp;
#else
            printf("Error: Non-PKCS#8 private keys require -DNOXTLS_CFG_FEATURE_KEY_WRITE=ON for pkcs12 --export\n");
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
            goto export_cleanup;
#endif
        }

        out_cap = pkcs8_der_len + 4096U;
        {
            uint32_t k;
            for(k = 0U; k < cert_count; k++) {
                out_cap += cert_ptrs[k]->raw_data_len + 256U;
            }
        }
        out_buf = (uint8_t *)malloc((size_t)out_cap);
        if(out_buf == NULL) {
            rc = NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            goto export_cleanup;
        }

        memset(&params, 0, sizeof(params));
        params.key = pkcs8_der;
        params.key_len = pkcs8_der_len;
        params.certs = cert_ptrs;
        params.cert_count = cert_count;
        params.password = passout_buf;
        params.password_len = passout_len;
        params.iterations = iterations;

        rc = noxtls_pkcs12_create(&params, out_buf, out_cap, &out_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: Failed to create PKCS#12 bundle\n");
            print_return_reason(rc, (const uint8_t *)"PKCS#12 creation failed");
            goto export_cleanup;
        }

        rc = write_file_bytes(output_file, out_buf, out_len, 1);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: Failed to write PKCS#12 file to %s\n", (const char *)output_file);
            goto export_cleanup;
        }

        printf("PKCS#12 bundle written to %s (%u bytes, %u certificate(s))\n",
               (const char *)output_file, out_len, cert_count);

export_cleanup:
        noxtls_secure_zero(passin_buf, sizeof(passin_buf));
        noxtls_secure_zero(passout_buf, sizeof(passout_buf));
        if(pkcs8_tmp != NULL) {
            noxtls_secure_zero(pkcs8_tmp, 8192U);
            free(pkcs8_tmp);
        }
        if(out_buf != NULL) {
            noxtls_secure_zero(out_buf, (size_t)out_cap);
            free(out_buf);
        }
        if(extra_loaded != 0) {
            (void)noxtls_x509_certificate_chain_free(&extra_chain);
        }
        (void)noxtls_x509_certificate_free(&leaf);
        (void)noxtls_x509_private_key_free(&key);
        return rc;
    } else {
        /* Import / parse / inspect PKCS#12 */
        uint8_t *pfx_data = NULL;
        uint32_t pfx_len = 0U;
        uint8_t *parsed_buf = NULL;
        uint32_t parsed_cap = 0U;
        noxtls_pkcs12_contents_t contents;
        FILE *out_fp = NULL;
        int emit_pem = 0;

        if(input_file == NULL) {
            printf("Error: PKCS#12 input file required (-i)\n");
            noxtls_secure_zero(passin_buf, sizeof(passin_buf));
            noxtls_secure_zero(passout_buf, sizeof(passout_buf));
            return NOXTLS_RETURN_INVALID_PARAM;
        }

        rc = read_file_alloc(input_file, &pfx_data, &pfx_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: Failed to read PKCS#12 file %s\n", (const char *)input_file);
            noxtls_secure_zero(passin_buf, sizeof(passin_buf));
            noxtls_secure_zero(passout_buf, sizeof(passout_buf));
            return rc;
        }

        parsed_cap = pfx_len + 64U;
        parsed_buf = (uint8_t *)malloc((size_t)parsed_cap);
        if(parsed_buf == NULL) {
            free(pfx_data);
            noxtls_secure_zero(passin_buf, sizeof(passin_buf));
            noxtls_secure_zero(passout_buf, sizeof(passout_buf));
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }

        memset(&contents, 0, sizeof(contents));
        rc = noxtls_pkcs12_parse(pfx_data, pfx_len, passin_buf, passin_len,
                                 parsed_buf, parsed_cap, &contents);
        noxtls_secure_zero(passin_buf, sizeof(passin_buf));
        noxtls_secure_zero(passout_buf, sizeof(passout_buf));
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: Failed to parse PKCS#12 file %s\n", (const char *)input_file);
            print_return_reason(rc, (const uint8_t *)"Invalid PKCS#12 file or wrong password");
            noxtls_secure_zero(parsed_buf, (size_t)parsed_cap);
            free(parsed_buf);
            free(pfx_data);
            return rc;
        }

        if((opt_info != 0) || ((output_file == NULL) && (opt_nocerts == 0) && (opt_nokeys == 0))) {
            uint32_t k;
            printf("\n=== PKCS#12 Information ===\n\n");
            printf("MAC Verified: OK\n");
            printf("Certificates: %u\n", contents.cert_count);
            for(k = 0U; k < contents.cert_count; k++) {
                x509_certificate_t c;
                uint8_t subj[256];
                uint8_t iss[256];
                (void)noxtls_x509_certificate_init(&c);
                subj[0] = 0U;
                iss[0] = 0U;
                if(noxtls_x509_certificate_parse_der_nocopy(&c, contents.cert[k], contents.cert_len[k]) == NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_x509_certificate_get_subject_dn(&c, subj, (uint32_t)sizeof(subj));
                    (void)noxtls_x509_certificate_get_issuer_dn(&c, iss, (uint32_t)sizeof(iss));
                }
                printf("  [%u]%s Subject: %s\n", k,
                       ((int32_t)k == contents.key_cert) ? " (key cert)" : "",
                       (const char *)subj);
                printf("      Issuer:  %s\n", (const char *)iss);
                (void)noxtls_x509_certificate_free(&c);
            }
            if((contents.key != NULL) && (contents.key_len > 0U)) {
                x509_private_key_t pk;
                (void)noxtls_x509_private_key_init(&pk);
                if(noxtls_x509_private_key_parse_der(&pk, contents.key, contents.key_len) == NOXTLS_RETURN_SUCCESS) {
                    const char *kname =
                        (pk.key_type == X509_PRIVATE_KEY_RSA)     ? "RSA" :
                        (pk.key_type == X509_PRIVATE_KEY_ECC)     ? "ECC" :
                        (pk.key_type == X509_PRIVATE_KEY_ED25519) ? "Ed25519" :
                        (pk.key_type == X509_PRIVATE_KEY_ED448)   ? "Ed448" :
                        (pk.key_type == X509_PRIVATE_KEY_X25519)  ? "X25519" :
                        (pk.key_type == X509_PRIVATE_KEY_X448)    ? "X448" :
                        (pk.key_type == X509_PRIVATE_KEY_ML_DSA)  ? "ML-DSA" :
                        (pk.key_type == X509_PRIVATE_KEY_SLH_DSA) ? "SLH-DSA" :
                        (pk.key_type == X509_PRIVATE_KEY_FALCON)  ? "Falcon" : "Unknown";
                    printf("Private Key: present (%s, %u bytes)\n", kname, contents.key_len);
                } else {
                    printf("Private Key: present (%u bytes)\n", contents.key_len);
                }
                (void)noxtls_x509_private_key_free(&pk);
            } else {
                printf("Private Key: none\n");
            }
            printf("\n");
        }

        if((output_file != NULL) || ((opt_info == 0) && ((opt_nocerts != 0) || (opt_nokeys != 0)))) {
            emit_pem = 1;
        }

        if(emit_pem != 0) {
            uint32_t k;
            if(output_file != NULL) {
                int writing_key = ((opt_nokeys == 0) && (contents.key != NULL) && (contents.key_len > 0U)) ? 1 : 0;
                out_fp = (writing_key != 0) ? noxtls_fopen_private(output_file)
                                            : noxtls_fopen(output_file, (const uint8_t *)"wb");
                if(out_fp == NULL) {
                    printf("Error: Cannot open output file %s\n", (const char *)output_file);
                    rc = NOXTLS_RETURN_FAILED;
                }
            } else {
                out_fp = stdout;
            }

            if((rc == NOXTLS_RETURN_SUCCESS) && (opt_nocerts == 0)) {
                for(k = 0U; k < contents.cert_count; k++) {
                    uint32_t pem_cap = noxtls_pem_buffer_size(11U, contents.cert_len[k]);
                    uint8_t *pem_buf = (pem_cap != 0U) ? (uint8_t *)malloc((size_t)pem_cap) : NULL;
                    uint32_t pem_len = 0U;
                    if(pem_buf == NULL) {
                        rc = NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
                        break;
                    }
                    rc = noxtls_pem_encode((const uint8_t *)"CERTIFICATE", contents.cert[k], contents.cert_len[k],
                                           pem_buf, pem_cap, &pem_len);
                    if(rc == NOXTLS_RETURN_SUCCESS) {
                        if(fwrite(pem_buf, 1U, (size_t)pem_len, out_fp) != (size_t)pem_len) {
                            rc = NOXTLS_RETURN_FAILED;
                        }
                    }
                    free(pem_buf);
                    if(rc != NOXTLS_RETURN_SUCCESS) {
                        break;
                    }
                }
            }

            if((rc == NOXTLS_RETURN_SUCCESS) && (opt_nokeys == 0) &&
               (contents.key != NULL) && (contents.key_len > 0U)) {
                uint32_t pem_cap = noxtls_pem_buffer_size(11U, contents.key_len);
                uint8_t *pem_buf = (pem_cap != 0U) ? (uint8_t *)malloc((size_t)pem_cap) : NULL;
                uint32_t pem_len = 0U;
                if(pem_buf == NULL) {
                    rc = NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
                } else {
                    rc = noxtls_pem_encode((const uint8_t *)"PRIVATE KEY", contents.key, contents.key_len,
                                           pem_buf, pem_cap, &pem_len);
                    if(rc == NOXTLS_RETURN_SUCCESS) {
                        if(fwrite(pem_buf, 1U, (size_t)pem_len, out_fp) != (size_t)pem_len) {
                            rc = NOXTLS_RETURN_FAILED;
                        }
                    }
                    noxtls_secure_zero(pem_buf, (size_t)pem_cap);
                    free(pem_buf);
                }
            }

            if((output_file != NULL) && (out_fp != NULL)) {
                fclose(out_fp);
                if(rc == NOXTLS_RETURN_SUCCESS) {
                    printf("PKCS#12 PEM contents written to %s\n", (const char *)output_file);
                }
            }
        }

        noxtls_secure_zero(parsed_buf, (size_t)parsed_cap);
        free(parsed_buf);
        free(pfx_data);
        return rc;
    }
#else
    (void)argc;
    (void)argv;
    printf("Error: PKCS#12 support is not enabled in this build. Rebuild with -DNOXTLS_CFG_FEATURE_PKCS12=ON.\n");
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/* ============================================================================
 * ocsp handler
 * ============================================================================ */

/**
 * @internal
 * @brief Ocsp handler.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t ocsp_handler(int argc, uint8_t **argv)
{
#if NOXTLS_FEATURE_OCSP
    const uint8_t *input_file = NULL;
    const uint8_t *issuer_file = NULL;
    const uint8_t *reqout_file = NULL;
    const uint8_t *respin_file = NULL;
    const uint8_t *hash_str = NULL;
    const uint8_t *attime_str = NULL;
    int opt_url = 0;
    int has_attime = 0;
    int64_t attime = 0;
#if NOXTLS_FEATURE_SHA1
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA1;
#else
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
#endif
    x509_certificate_t cert;
    x509_certificate_t issuer;
    int issuer_loaded = 0;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
    int i;

    for(i = 1; i < argc; i++) {
        int m;
        if(arg_is_any(argv[i], "--url", "-url", NULL)) {
            opt_url = 1;
        } else if((m = arg_take_val(argc, argv, &i, "-i", "--in", "-cert", &input_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-C", "--issuer", "-issuer", &issuer_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, NULL, "--reqout", "-reqout", &reqout_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, NULL, "--respin", "-respin", &respin_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, NULL, "--hash", "-hash", &hash_str)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            if(arg_is_any(hash_str, "sha1", "SHA1", NULL)) {
                hash_algo = NOXTLS_HASH_SHA1;
            } else if(arg_is_any(hash_str, "sha256", "SHA256", NULL)) {
                hash_algo = NOXTLS_HASH_SHA_256;
            } else if(arg_is_any(hash_str, "sha384", "SHA384", NULL)) {
                hash_algo = NOXTLS_HASH_SHA_384;
            } else if(arg_is_any(hash_str, "sha512", "SHA512", NULL)) {
                hash_algo = NOXTLS_HASH_SHA_512;
            } else {
                printf("Error: Unsupported OCSP hash '%s' (use sha1|sha256|sha384|sha512)\n", (const char *)hash_str);
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-t", "--attime", "-attime", &attime_str)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            if(parse_int64_str(attime_str, &attime) != 0) {
                printf("Error: Invalid --attime epoch '%s'\n", (const char *)attime_str);
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            has_attime = 1;
        } else if(arg_eq(argv[i], "-d")) {
            debug_lvl = 1;
        } else {
            printf("Error: Unknown option '%s'\n", (const char *)argv[i]);
            return NOXTLS_RETURN_INVALID_PARAM;
        }
    }

    if(input_file == NULL) {
        printf("Error: Certificate file required (-i)\n");
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((opt_url == 0) && (reqout_file == NULL) && (respin_file == NULL)) {
        printf("Error: Specify one of --url, --reqout <file>, or --respin <file>\n");
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    (void)noxtls_x509_certificate_init(&cert);
    (void)noxtls_x509_certificate_init(&issuer);

    rc = load_certificate_with_format(&cert, input_file, CERT_FORMAT_AUTO);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("Error: Failed to load certificate from %s\n", (const char *)input_file);
        print_return_reason(rc, (const uint8_t *)"Invalid certificate");
        goto ocsp_cleanup;
    }

    if(opt_url != 0) {
        uint32_t entry = 0U;
        const uint8_t *uri = NULL;
        uint32_t uri_len = 0U;
        int found = 0;

        while(noxtls_x509_certificate_get_aia_uri(&cert, NOXTLS_X509_AIA_OCSP, entry, &uri, &uri_len) == NOXTLS_RETURN_SUCCESS) {
            printf("%.*s\n", (int)uri_len, (const char *)uri);
            found = 1;
            entry += 1U;
        }
        if(found == 0) {
            printf("No OCSP responder URI found in certificate AIA extension\n");
            if((reqout_file == NULL) && (respin_file == NULL)) {
                rc = NOXTLS_RETURN_FAILED;
            }
        }
    }

    if((reqout_file != NULL) || (respin_file != NULL)) {
        if(issuer_file == NULL) {
            printf("Error: Issuer certificate required (-C / --issuer) for --reqout / --respin\n");
            rc = NOXTLS_RETURN_INVALID_PARAM;
            goto ocsp_cleanup;
        }
        rc = load_certificate_with_format(&issuer, issuer_file, CERT_FORMAT_AUTO);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: Failed to load issuer certificate from %s\n", (const char *)issuer_file);
            print_return_reason(rc, (const uint8_t *)"Invalid issuer certificate");
            goto ocsp_cleanup;
        }
        issuer_loaded = 1;
    }

    if(reqout_file != NULL) {
        uint8_t req_buf[1024];
        uint32_t req_len = 0U;

        rc = noxtls_ocsp_build_request(&cert, &issuer, hash_algo, NULL, 0U,
                                       req_buf, (uint32_t)sizeof(req_buf), &req_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: Failed to build OCSP request\n");
            print_return_reason(rc, (const uint8_t *)"OCSP request build failed");
            goto ocsp_cleanup;
        }
        rc = write_file_bytes(reqout_file, req_buf, req_len, 0);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: Failed to write OCSP request to %s\n", (const char *)reqout_file);
            goto ocsp_cleanup;
        }
        printf("OCSP request written to %s (%u bytes)\n", (const char *)reqout_file, req_len);
    }

    if(respin_file != NULL) {
        uint8_t *resp_data = NULL;
        uint32_t resp_len = 0U;
        noxtls_ocsp_verify_params_t vparams;
        noxtls_ocsp_result_t result;
        char tbuf[64];

        rc = read_file_alloc(respin_file, &resp_data, &resp_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: Failed to read OCSP response from %s\n", (const char *)respin_file);
            goto ocsp_cleanup;
        }
        memset(&vparams, 0, sizeof(vparams));
        if(has_attime != 0) {
            vparams.use_verify_time = 1U;
            vparams.verify_time = attime;
        }
        memset(&result, 0, sizeof(result));
        rc = noxtls_ocsp_verify_response(resp_data, resp_len, &cert, &issuer, &vparams, &result);
        free(resp_data);

        printf("OCSP Response Status: %s\n",
               (result.status == NOXTLS_OCSP_STATUS_GOOD)    ? "GOOD" :
               (result.status == NOXTLS_OCSP_STATUS_REVOKED) ? "REVOKED" :
               (result.status == NOXTLS_OCSP_STATUS_UNKNOWN) ? "UNKNOWN" : "UNVERIFIED");
        if(result.this_update != 0) {
            format_unix_time_utc(result.this_update, tbuf, sizeof(tbuf));
            printf("  This Update: %s\n", tbuf);
        }
        if(result.has_next_update != 0U) {
            format_unix_time_utc(result.next_update, tbuf, sizeof(tbuf));
            printf("  Next Update: %s\n", tbuf);
        }
        if(result.status == NOXTLS_OCSP_STATUS_REVOKED) {
            if(result.revocation_time != 0) {
                format_unix_time_utc(result.revocation_time, tbuf, sizeof(tbuf));
                printf("  Revocation Time: %s\n", tbuf);
            }
            if(result.revocation_reason >= 0) {
                printf("  Revocation Reason: %d\n", (int)result.revocation_reason);
            }
        }
        if(rc != NOXTLS_RETURN_SUCCESS) {
            print_return_reason(rc, (const uint8_t *)"OCSP verification failed");
        }
    }

ocsp_cleanup:
    if(issuer_loaded != 0) {
        (void)noxtls_x509_certificate_free(&issuer);
    }
    (void)noxtls_x509_certificate_free(&cert);
    return rc;
#else
    (void)argc;
    (void)argv;
    printf("Error: OCSP support is not enabled in this build. Rebuild with -DNOXTLS_CFG_FEATURE_OCSP=ON.\n");
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/* ============================================================================
 * cms handler (RFC 5652 SignedData & RFC 5083/5652 AuthEnvelopedData/EnvelopedData)
 * ============================================================================ */

#if NOXTLS_FEATURE_CMS
/**
 * @internal
 * @brief Decode cms input der.
 * @param in_data Parameter.
 * @param in_len Parameter.
 * @param der_out Parameter.
 * @param der_len_out Parameter.
 * @param alloc_out Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t decode_cms_input_der(const uint8_t *in_data, uint32_t in_len,
                                            const uint8_t **der_out, uint32_t *der_len_out,
                                            uint8_t **alloc_out)
{
    *alloc_out = NULL;
    if(buffer_looks_like_pem(in_data, in_len) != 0) {
        uint32_t offset = 0U;
        noxtls_pem_block_t blk;
        uint8_t *buf;
        uint32_t dlen = 0U;
        noxtls_return_t rc;

        rc = noxtls_pem_next(in_data, in_len, &offset, &blk);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        buf = (uint8_t *)malloc((size_t)blk.body_len + 1U);
        if(buf == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        rc = noxtls_pem_decode(&blk, buf, blk.body_len, &dlen);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            free(buf);
            return rc;
        }
        *alloc_out = buf;
        *der_out = buf;
        *der_len_out = dlen;
        return NOXTLS_RETURN_SUCCESS;
    }
    *der_out = in_data;
    *der_len_out = in_len;
    return NOXTLS_RETURN_SUCCESS;
}
#endif

/**
 * @internal
 * @brief Cms handler.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t cms_handler(int argc, uint8_t **argv)
{
#if NOXTLS_FEATURE_CMS
    enum { CMS_MODE_NONE = 0, CMS_MODE_SIGN, CMS_MODE_VERIFY, CMS_MODE_ENCRYPT, CMS_MODE_DECRYPT } mode = CMS_MODE_NONE;
    const uint8_t *input_file = NULL;
    const uint8_t *output_file = NULL;
    const uint8_t *cert_file = NULL;
    const uint8_t *key_file = NULL;
    const uint8_t *ca_file = NULL;
    const uint8_t *content_file = NULL;
    const uint8_t *passin_spec = NULL;
    const uint8_t *fmt_str = NULL;
    const uint8_t *hash_str = NULL;
    const uint8_t *attime_str = NULL;
    cert_format_t output_format = CERT_FORMAT_DER;
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    int detached = 0;
    int noattr = 0;
    int use_cbc = 0;
    int has_attime = 0;
    int64_t attime = 0;
    uint8_t passin_buf[512];
    uint32_t passin_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
    int i;

    for(i = 1; i < argc; i++) {
        int m;
        if(arg_is_any(argv[i], "--sign", "-sign", NULL)) {
            mode = CMS_MODE_SIGN;
        } else if(arg_is_any(argv[i], "--verify", "-verify", NULL)) {
            mode = CMS_MODE_VERIFY;
        } else if(arg_is_any(argv[i], "--encrypt", "-encrypt", NULL)) {
            mode = CMS_MODE_ENCRYPT;
        } else if(arg_is_any(argv[i], "--decrypt", "-decrypt", NULL)) {
            mode = CMS_MODE_DECRYPT;
        } else if(arg_is_any(argv[i], "--detached", "-detached", NULL)) {
            detached = 1;
        } else if(arg_is_any(argv[i], "--noattr", "-noattr", NULL)) {
            noattr = 1;
        } else if(arg_is_any(argv[i], "--cbc", "-cbc", NULL)) {
            use_cbc = 1;
        } else if((m = arg_take_val(argc, argv, &i, "-i", "--in", "-in", &input_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-o", "--out", "-out", &output_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-c", "--signer", "-signer", &cert_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, NULL, "--recip", "-recip", &cert_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, NULL, "--cert", "-cert", &cert_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-k", "--inkey", "-inkey", &key_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-C", "--CAfile", "-CAfile", &ca_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, NULL, "--content", "-content", &content_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-P", "--passin", "-passin", &passin_spec)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-O", "-f", "--outform", &fmt_str)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            if(parse_format(fmt_str, &output_format) != 0 || output_format == CERT_FORMAT_AUTO) {
                printf("Error: Invalid output format. Use 'der' or 'pem'\n");
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, NULL, "--hash", "-md", &hash_str)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            if(arg_is_any(hash_str, "sha256", "SHA256", NULL)) {
                hash_algo = NOXTLS_HASH_SHA_256;
            } else if(arg_is_any(hash_str, "sha384", "SHA384", NULL)) {
                hash_algo = NOXTLS_HASH_SHA_384;
            } else if(arg_is_any(hash_str, "sha512", "SHA512", NULL)) {
                hash_algo = NOXTLS_HASH_SHA_512;
            } else {
                printf("Error: Unsupported CMS digest '%s' (use sha256|sha384|sha512)\n", (const char *)hash_str);
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-t", "--attime", "-attime", &attime_str)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            if(parse_int64_str(attime_str, &attime) != 0) {
                printf("Error: Invalid --attime epoch '%s'\n", (const char *)attime_str);
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            has_attime = 1;
        } else if(arg_eq(argv[i], "-d")) {
            debug_lvl = 1;
        } else {
            printf("Error: Unknown option '%s'\n", (const char *)argv[i]);
            return NOXTLS_RETURN_INVALID_PARAM;
        }
    }

    if(mode == CMS_MODE_NONE) {
        printf("Error: Specify one of --sign, --verify, --encrypt, or --decrypt\n");
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(input_file == NULL) {
        printf("Error: Input file required (-i)\n");
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    if(passin_spec != NULL) {
        rc = resolve_pass_arg(passin_spec, passin_buf, (uint32_t)sizeof(passin_buf), &passin_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(passin_buf, sizeof(passin_buf));
            return rc;
        }
    }

    if(mode == CMS_MODE_SIGN) {
        uint8_t *in_data = NULL;
        uint32_t in_len = 0U;
        x509_certificate_t signer_cert;
        x509_private_key_t key;
        noxtls_x509_signer_t signer;
        noxtls_cms_sign_params_t sparams;
        uint8_t *out_der = NULL;
        uint32_t out_cap = 0U;
        uint32_t out_len = 0U;

        if((cert_file == NULL) || (key_file == NULL) || (output_file == NULL)) {
            printf("Error: cms --sign requires -i <in>, -c/--signer <cert>, -k/--inkey <key>, and -o <out>\n");
            noxtls_secure_zero(passin_buf, sizeof(passin_buf));
            return NOXTLS_RETURN_INVALID_PARAM;
        }

        (void)noxtls_x509_certificate_init(&signer_cert);
        (void)noxtls_x509_private_key_init(&key);

        rc = read_file_alloc(input_file, &in_data, &in_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: Failed to read input file %s\n", (const char *)input_file);
            goto sign_cleanup;
        }
        rc = load_certificate_with_format(&signer_cert, cert_file, CERT_FORMAT_AUTO);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: Failed to load signer certificate %s\n", (const char *)cert_file);
            print_return_reason(rc, (const uint8_t *)"Invalid signer certificate");
            goto sign_cleanup;
        }
        rc = load_private_key_ex(&key, key_file, CERT_FORMAT_AUTO,
                                 (passin_spec != NULL) ? passin_buf : NULL, passin_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: Failed to load signing key %s\n", (const char *)key_file);
            print_return_reason(rc, (const uint8_t *)"Invalid signing key");
            goto sign_cleanup;
        }
        rc = noxtls_x509_signer_init_key(&signer, key.raw_data, key.raw_data_len, hash_algo);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: Failed to initialize CMS signer\n");
            print_return_reason(rc, (const uint8_t *)"Unsupported signing key");
            goto sign_cleanup;
        }

        out_cap = in_len + signer_cert.raw_data_len + 8192U;
        out_der = (uint8_t *)malloc((size_t)out_cap);
        if(out_der == NULL) {
            rc = NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            goto sign_cleanup;
        }

        memset(&sparams, 0, sizeof(sparams));
        sparams.content = in_data;
        sparams.content_len = in_len;
        sparams.detached = (detached != 0) ? 1U : 0U;
        sparams.signer_cert = &signer_cert;

        rc = noxtls_cms_sign(&sparams, &signer, out_der, out_cap, &out_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: CMS signing failed\n");
            print_return_reason(rc, (const uint8_t *)"CMS sign failed");
            goto sign_cleanup;
        }

        if(output_format == CERT_FORMAT_PEM) {
            uint32_t pem_cap = noxtls_pem_buffer_size(3U, out_len);
            uint8_t *pem_buf = (pem_cap != 0U) ? (uint8_t *)malloc((size_t)pem_cap) : NULL;
            uint32_t pem_len = 0U;
            if(pem_buf == NULL) {
                rc = NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            } else {
                rc = noxtls_pem_encode((const uint8_t *)"CMS", out_der, out_len, pem_buf, pem_cap, &pem_len);
                if(rc == NOXTLS_RETURN_SUCCESS) {
                    rc = write_file_bytes(output_file, pem_buf, pem_len, 0);
                    out_len = pem_len;
                }
                free(pem_buf);
            }
        } else {
            rc = write_file_bytes(output_file, out_der, out_len, 0);
        }

        if(rc == NOXTLS_RETURN_SUCCESS) {
            printf("CMS SignedData written to %s (%u bytes)\n", (const char *)output_file, out_len);
        } else {
            printf("Error: Failed to write CMS output to %s\n", (const char *)output_file);
        }

sign_cleanup:
        noxtls_secure_zero(passin_buf, sizeof(passin_buf));
        if(out_der != NULL) {
            free(out_der);
        }
        if(in_data != NULL) {
            free(in_data);
        }
        (void)noxtls_x509_private_key_free(&key);
        (void)noxtls_x509_certificate_free(&signer_cert);
        return rc;
    }

    if(mode == CMS_MODE_VERIFY) {
        uint8_t *in_data = NULL;
        uint32_t in_len = 0U;
        uint8_t *det_data = NULL;
        uint32_t det_len = 0U;
        const uint8_t *cms_der = NULL;
        uint32_t cms_der_len = 0U;
        uint8_t *cms_alloc = NULL;
        x509_certificate_t pinned_cert;
        x509_certificate_chain_t ca_chain;
        int pinned_loaded = 0;
        int ca_loaded = 0;
        noxtls_x509_verify_policy_t policy;
        noxtls_cms_verify_params_t vparams;
        noxtls_cms_result_t result;

        noxtls_secure_zero(passin_buf, sizeof(passin_buf));
        if((cert_file == NULL) && (ca_file == NULL)) {
            printf("Error: cms --verify requires -c/--signer <cert> or -C/--CAfile <ca>\n");
            return NOXTLS_RETURN_INVALID_PARAM;
        }

        (void)noxtls_x509_certificate_init(&pinned_cert);
        (void)noxtls_x509_certificate_chain_init(&ca_chain);

        rc = read_file_alloc(input_file, &in_data, &in_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: Failed to read CMS file %s\n", (const char *)input_file);
            goto verify_cleanup;
        }
        rc = decode_cms_input_der(in_data, in_len, &cms_der, &cms_der_len, &cms_alloc);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: Failed to decode CMS PEM/DER from %s\n", (const char *)input_file);
            print_return_reason(rc, (const uint8_t *)"Invalid CMS encoding");
            goto verify_cleanup;
        }

        if(content_file != NULL) {
            rc = read_file_alloc(content_file, &det_data, &det_len);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                printf("Error: Failed to read detached content file %s\n", (const char *)content_file);
                goto verify_cleanup;
            }
        }

        memset(&vparams, 0, sizeof(vparams));
        vparams.detached_content = det_data;
        vparams.detached_content_len = det_len;
        vparams.allow_missing_signed_attrs = (noattr != 0) ? 1U : 0U;

        if(cert_file != NULL) {
            rc = load_certificate_with_format(&pinned_cert, cert_file, CERT_FORMAT_AUTO);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                printf("Error: Failed to load signer certificate %s\n", (const char *)cert_file);
                print_return_reason(rc, (const uint8_t *)"Invalid signer certificate");
                goto verify_cleanup;
            }
            pinned_loaded = 1;
            vparams.signer_cert = &pinned_cert;
        } else {
            rc = load_cert_chain_file(&ca_chain, ca_file);
            if((rc != NOXTLS_RETURN_SUCCESS) || (ca_chain.count == 0U)) {
                printf("Error: Failed to load CA certificate(s) from %s\n", (const char *)ca_file);
                print_return_reason(rc, (const uint8_t *)"Invalid CA bundle");
                if(rc == NOXTLS_RETURN_SUCCESS) {
                    rc = NOXTLS_RETURN_CERT_PARSE_FAILED;
                }
                goto verify_cleanup;
            }
            ca_loaded = 1;
            memset(&policy, 0, sizeof(policy));
            policy.trust_anchors = &ca_chain;
            if(has_attime != 0) {
                policy.time_mode = NOXTLS_X509_TIME_EXPLICIT;
                policy.verify_time = attime;
            } else {
                policy.time_mode = NOXTLS_X509_TIME_SYSTEM;
            }
            vparams.policy = &policy;
        }

        memset(&result, 0, sizeof(result));
        rc = noxtls_cms_verify(cms_der, cms_der_len, &vparams, &result);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("CMS verification: FAILED\n");
            print_return_reason(rc, (const uint8_t *)"CMS signature or trust verification failed");
            goto verify_cleanup;
        }

        printf("CMS verification: PASSED (%u bytes content)\n", result.content_len);
        if((output_file != NULL) && (result.content != NULL)) {
            rc = write_file_bytes(output_file, result.content, result.content_len, 0);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                printf("Error: Failed to write verified content to %s\n", (const char *)output_file);
            }
        }

verify_cleanup:
        if(cms_alloc != NULL) {
            free(cms_alloc);
        }
        if(det_data != NULL) {
            free(det_data);
        }
        if(in_data != NULL) {
            free(in_data);
        }
        if(ca_loaded != 0) {
            (void)noxtls_x509_certificate_chain_free(&ca_chain);
        }
        if(pinned_loaded != 0) {
            (void)noxtls_x509_certificate_free(&pinned_cert);
        }
        return rc;
    }

    if(mode == CMS_MODE_ENCRYPT) {
        uint8_t *in_data = NULL;
        uint32_t in_len = 0U;
        x509_certificate_t recip_cert;
        const x509_certificate_t *recips[1];
        noxtls_cms_encrypt_params_t eparams;
        uint8_t *out_der = NULL;
        uint32_t out_cap = 0U;
        uint32_t out_len = 0U;

        noxtls_secure_zero(passin_buf, sizeof(passin_buf));
        if((cert_file == NULL) || (output_file == NULL)) {
            printf("Error: cms --encrypt requires -i <in>, -c/--recip <cert>, and -o <out>\n");
            return NOXTLS_RETURN_INVALID_PARAM;
        }

        (void)noxtls_x509_certificate_init(&recip_cert);
        rc = read_file_alloc(input_file, &in_data, &in_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: Failed to read input file %s\n", (const char *)input_file);
            goto enc_cleanup;
        }
        rc = load_certificate_with_format(&recip_cert, cert_file, CERT_FORMAT_AUTO);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: Failed to load recipient certificate %s\n", (const char *)cert_file);
            print_return_reason(rc, (const uint8_t *)"Invalid recipient certificate");
            goto enc_cleanup;
        }

        out_cap = in_len + 4096U;
        out_der = (uint8_t *)malloc((size_t)out_cap);
        if(out_der == NULL) {
            rc = NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            goto enc_cleanup;
        }

        recips[0] = &recip_cert;
        memset(&eparams, 0, sizeof(eparams));
        eparams.content = in_data;
        eparams.content_len = in_len;
        eparams.recipients = recips;
        eparams.recipient_count = 1U;
        eparams.content_key_bits = 256U;

        rc = (use_cbc != 0)
                 ? noxtls_cms_encrypt_cbc(&eparams, out_der, out_cap, &out_len)
                 : noxtls_cms_encrypt(&eparams, out_der, out_cap, &out_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: CMS encryption failed\n");
            print_return_reason(rc, (const uint8_t *)"CMS encrypt failed");
            goto enc_cleanup;
        }

        if(output_format == CERT_FORMAT_PEM) {
            uint32_t pem_cap = noxtls_pem_buffer_size(3U, out_len);
            uint8_t *pem_buf = (pem_cap != 0U) ? (uint8_t *)malloc((size_t)pem_cap) : NULL;
            uint32_t pem_len = 0U;
            if(pem_buf == NULL) {
                rc = NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            } else {
                rc = noxtls_pem_encode((const uint8_t *)"CMS", out_der, out_len, pem_buf, pem_cap, &pem_len);
                if(rc == NOXTLS_RETURN_SUCCESS) {
                    rc = write_file_bytes(output_file, pem_buf, pem_len, 0);
                    out_len = pem_len;
                }
                free(pem_buf);
            }
        } else {
            rc = write_file_bytes(output_file, out_der, out_len, 0);
        }

        if(rc == NOXTLS_RETURN_SUCCESS) {
            printf("CMS encrypted message written to %s (%u bytes)\n", (const char *)output_file, out_len);
        } else {
            printf("Error: Failed to write CMS output to %s\n", (const char *)output_file);
        }

enc_cleanup:
        if(out_der != NULL) {
            free(out_der);
        }
        if(in_data != NULL) {
            free(in_data);
        }
        (void)noxtls_x509_certificate_free(&recip_cert);
        return rc;
    }

    /* CMS_MODE_DECRYPT */
    {
        uint8_t *in_data = NULL;
        uint32_t in_len = 0U;
        const uint8_t *cms_der = NULL;
        uint32_t cms_der_len = 0U;
        uint8_t *cms_alloc = NULL;
        x509_certificate_t recip_cert;
        x509_private_key_t key;
        uint8_t *plain = NULL;
        uint32_t plain_len = 0U;

        if((cert_file == NULL) || (key_file == NULL) || (output_file == NULL)) {
            printf("Error: cms --decrypt requires -i <in>, -c/--recip <cert>, -k/--inkey <key>, and -o <out>\n");
            noxtls_secure_zero(passin_buf, sizeof(passin_buf));
            return NOXTLS_RETURN_INVALID_PARAM;
        }

        (void)noxtls_x509_certificate_init(&recip_cert);
        (void)noxtls_x509_private_key_init(&key);

        rc = read_file_alloc(input_file, &in_data, &in_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: Failed to read CMS file %s\n", (const char *)input_file);
            goto dec_cleanup;
        }
        rc = decode_cms_input_der(in_data, in_len, &cms_der, &cms_der_len, &cms_alloc);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: Failed to decode CMS PEM/DER from %s\n", (const char *)input_file);
            print_return_reason(rc, (const uint8_t *)"Invalid CMS encoding");
            goto dec_cleanup;
        }
        rc = load_certificate_with_format(&recip_cert, cert_file, CERT_FORMAT_AUTO);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: Failed to load recipient certificate %s\n", (const char *)cert_file);
            print_return_reason(rc, (const uint8_t *)"Invalid recipient certificate");
            goto dec_cleanup;
        }
        rc = load_private_key_ex(&key, key_file, CERT_FORMAT_AUTO,
                                 (passin_spec != NULL) ? passin_buf : NULL, passin_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: Failed to load recipient private key %s\n", (const char *)key_file);
            print_return_reason(rc, (const uint8_t *)"Invalid private key");
            goto dec_cleanup;
        }

        plain = (uint8_t *)malloc((size_t)cms_der_len + 64U);
        if(plain == NULL) {
            rc = NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            goto dec_cleanup;
        }

        rc = (use_cbc != 0)
                 ? noxtls_cms_decrypt_unauthenticated_cbc(cms_der, cms_der_len, &recip_cert,
                                                          key.raw_data, key.raw_data_len,
                                                          plain, cms_der_len + 64U, &plain_len)
                 : noxtls_cms_decrypt(cms_der, cms_der_len, &recip_cert,
                                      key.raw_data, key.raw_data_len,
                                      plain, cms_der_len + 64U, &plain_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("Error: CMS decryption failed\n");
            print_return_reason(rc, (const uint8_t *)"CMS decrypt failed");
            goto dec_cleanup;
        }

        rc = write_file_bytes(output_file, plain, plain_len, 1);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            printf("CMS decrypted content written to %s (%u bytes)\n", (const char *)output_file, plain_len);
        } else {
            printf("Error: Failed to write decrypted output to %s\n", (const char *)output_file);
        }

dec_cleanup:
        noxtls_secure_zero(passin_buf, sizeof(passin_buf));
        if(plain != NULL) {
            noxtls_secure_zero(plain, (size_t)cms_der_len + 64U);
            free(plain);
        }
        if(cms_alloc != NULL) {
            free(cms_alloc);
        }
        if(in_data != NULL) {
            free(in_data);
        }
        (void)noxtls_x509_private_key_free(&key);
        (void)noxtls_x509_certificate_free(&recip_cert);
        return rc;
    }
#else
    (void)argc;
    (void)argv;
    printf("Error: CMS support is not enabled in this build. Rebuild with -DNOXTLS_CFG_FEATURE_CMS=ON.\n");
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/* ============================================================================
 * debug & keydebug handlers
 * ============================================================================ */

/**
 * @brief Debug certificate handler.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
noxtls_return_t debug_certificate_handler(int argc, uint8_t **argv)
{
    const uint8_t *input_file = NULL;
    x509_certificate_t cert;
    noxtls_return_t rc;
    uint8_t verbose = 0U;
    int i;

    for(i = 1; i < argc; i++) {
        int m;
        if((m = arg_take_val(argc, argv, &i, "-i", "--in", "-in", &input_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if(arg_is_any(argv[i], "-v", "--verbose", NULL)) {
            verbose = 1U;
        } else if(arg_eq(argv[i], "-d")) {
            debug_lvl = 1;
        } else {
            printf("Error: Unknown option '%s'\n", (const char *)argv[i]);
            return NOXTLS_RETURN_INVALID_PARAM;
        }
    }

    if(input_file == NULL) {
        printf("Error: Input file required (-i)\n");
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    (void)noxtls_x509_certificate_init(&cert);
    rc = load_certificate_with_format(&cert, input_file, CERT_FORMAT_AUTO);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("Error: Failed to load certificate from %s\n", (const char *)input_file);
        print_return_reason(rc, (const uint8_t *)"Invalid certificate data");
        (void)noxtls_x509_certificate_free(&cert);
        return rc;
    }

    rc = noxtls_x509_certificate_debug_print(&cert, verbose);
    (void)noxtls_x509_certificate_free(&cert);
    return rc;
}

/**
 * @brief Debug key handler.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
noxtls_return_t debug_key_handler(int argc, uint8_t **argv)
{
    const uint8_t *input_file = NULL;
    const uint8_t *passin_spec = NULL;
    uint8_t pass_buf[512];
    uint32_t pass_len = 0U;
    x509_private_key_t key;
    noxtls_return_t rc;
    uint8_t verbose = 0U;
    int i;

    for(i = 1; i < argc; i++) {
        int m;
        if((m = arg_take_val(argc, argv, &i, "-i", "--in", "-in", &input_file)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if((m = arg_take_val(argc, argv, &i, "-P", "--passin", "-passin", &passin_spec)) != 0) {
            if(m < 0) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
        } else if(arg_is_any(argv[i], "-v", "--verbose", NULL)) {
            verbose = 1U;
        } else if(arg_eq(argv[i], "-d")) {
            debug_lvl = 1;
        } else {
            printf("Error: Unknown option '%s'\n", (const char *)argv[i]);
            return NOXTLS_RETURN_INVALID_PARAM;
        }
    }

    if(input_file == NULL) {
        printf("Error: Input file required (-i)\n");
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    if(passin_spec != NULL) {
        rc = resolve_pass_arg(passin_spec, pass_buf, (uint32_t)sizeof(pass_buf), &pass_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(pass_buf, sizeof(pass_buf));
            return rc;
        }
    }

    (void)noxtls_x509_private_key_init(&key);
    rc = load_private_key_ex(&key, input_file, CERT_FORMAT_AUTO,
                             (passin_spec != NULL) ? pass_buf : NULL, pass_len);
    noxtls_secure_zero(pass_buf, sizeof(pass_buf));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("Error: Failed to load private key from %s\n", (const char *)input_file);
        print_return_reason(rc, (const uint8_t *)"Invalid private key data");
        (void)noxtls_x509_private_key_free(&key);
        return rc;
    }

    rc = noxtls_x509_private_key_debug_print(&key, verbose);
    (void)noxtls_x509_private_key_free(&key);
    return rc;
}

/* ============================================================================
 * main entry point
 * ============================================================================ */

/**
 * @brief Main.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
int main(int argc, char **argv)
{
    cert_operation_t op = CERT_OP_READ;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
    uint8_t **op_argv = NULL;

    if(argc < 2) {
        print_usage((const uint8_t *)argv[0]);
        return 1;
    }

    if(strcmp(argv[1], "read") == 0) {
        op = CERT_OP_READ;
    } else if(strcmp(argv[1], "write") == 0) {
        op = CERT_OP_WRITE;
    } else if(strcmp(argv[1], "info") == 0) {
        op = CERT_OP_INFO;
    } else if(strcmp(argv[1], "convert") == 0) {
        op = CERT_OP_CONVERT;
    } else if(strcmp(argv[1], "verify") == 0) {
        op = CERT_OP_VERIFY;
    } else if(strcmp(argv[1], "keyinfo") == 0) {
        op = CERT_OP_KEY_INFO;
    } else if(strcmp(argv[1], "keymatch") == 0) {
        op = CERT_OP_KEY_MATCH;
    } else if(strcmp(argv[1], "keywrite") == 0) {
        op = CERT_OP_KEY_WRITE;
    } else if(strcmp(argv[1], "crl") == 0) {
        op = CERT_OP_CRL;
    } else if(strcmp(argv[1], "pkcs12") == 0) {
        op = CERT_OP_PKCS12;
    } else if(strcmp(argv[1], "ocsp") == 0) {
        op = CERT_OP_OCSP;
    } else if(strcmp(argv[1], "cms") == 0) {
        op = CERT_OP_CMS;
    } else if(strcmp(argv[1], "debug") == 0) {
        op = CERT_OP_DEBUG;
    } else if(strcmp(argv[1], "keydebug") == 0) {
        op = CERT_OP_KEY_DEBUG;
    } else if((strcmp(argv[1], "-v") == 0) || (strcmp(argv[1], "--version") == 0)) {
        print_version();
        return 0;
    } else if((strcmp(argv[1], "-h") == 0) || (strcmp(argv[1], "--help") == 0)) {
        print_usage((const uint8_t *)argv[0]);
        return 0;
    } else {
        printf("Error: Unknown operation '%s'\n", argv[1]);
        print_usage((const uint8_t *)argv[0]);
        return 1;
    }

    argc--;
    op_argv = (uint8_t **)&argv[1];

    switch(op) {
        case CERT_OP_READ:
            rc = read_certificate_handler(argc, op_argv);
            break;
        case CERT_OP_WRITE:
            rc = write_certificate_handler(argc, op_argv);
            break;
        case CERT_OP_INFO:
            rc = info_certificate_handler(argc, op_argv);
            break;
        case CERT_OP_CONVERT:
            rc = convert_certificate_handler(argc, op_argv);
            break;
        case CERT_OP_VERIFY:
            rc = verify_certificate_handler(argc, op_argv);
            break;
        case CERT_OP_KEY_INFO:
            rc = keyinfo_handler(argc, op_argv);
            break;
        case CERT_OP_KEY_MATCH:
            rc = keymatch_handler(argc, op_argv);
            break;
        case CERT_OP_KEY_WRITE:
            rc = keywrite_handler(argc, op_argv);
            break;
        case CERT_OP_CRL:
            rc = crl_handler(argc, op_argv);
            break;
        case CERT_OP_PKCS12:
            rc = pkcs12_handler(argc, op_argv);
            break;
        case CERT_OP_OCSP:
            rc = ocsp_handler(argc, op_argv);
            break;
        case CERT_OP_CMS:
            rc = cms_handler(argc, op_argv);
            break;
        case CERT_OP_DEBUG:
            rc = debug_certificate_handler(argc, op_argv);
            break;
        case CERT_OP_KEY_DEBUG:
            rc = debug_key_handler(argc, op_argv);
            break;
        default:
            printf("Error: Unknown operation\n");
            return 1;
    }

    app_workspace_reset();
    return (rc != NOXTLS_RETURN_SUCCESS) ? 1 : 0;
}
