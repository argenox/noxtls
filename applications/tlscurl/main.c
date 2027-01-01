/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* This file is part of the NoxTLS Library.
*
* Alternatively, this file may be used under the terms of a
* commercial license from Argenox Technologies LLC.
*
* See the LICENSE file in the project root for full details.
* CONTACT: info@argenox.com
*
* File:    main.c
* Summary: HTTPS test client with curl-like request options and TLS diagnostics.
*
*****************************************************************************/
#ifdef _MSC_VER
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#endif
/**
 * @file main.c
 * @brief HTTPS test client with curl-like request options and TLS diagnostics.
 * @defgroup noxtls_app_tlscurl tlscurl
 */

/* MUST be the FIRST #include: app-local noxtls_config.h (project policy)
 * MSVC searches the directory of the including header first for "..."
 * style includes; if a library header pulls in "noxtls_config.h" before
 * this app does, the top-level config wins. Hoisting our local one
 * here ensures _NOXTLS_CONFIG_H_ is set from THIS file. */
#include "noxtls_config.h"
#include <stdint.h>

static const uint8_t s_app_cert_pub_key_begin[] = { (uint8_t)'-',(uint8_t)'-',(uint8_t)'-',(uint8_t)'-',(uint8_t)'-',(uint8_t)'B',(uint8_t)'E',(uint8_t)'G',(uint8_t)'I',(uint8_t)'N',(uint8_t)' ',(uint8_t)'P',(uint8_t)'U',(uint8_t)'B',(uint8_t)'L',(uint8_t)'I',(uint8_t)'C',(uint8_t)' ',(uint8_t)'K',(uint8_t)'E',(uint8_t)'Y',(uint8_t)'-',(uint8_t)'-',(uint8_t)'-',(uint8_t)'-',(uint8_t)'-',0 };
static const uint8_t s_app_cert_pub_key_end[] = { (uint8_t)'-',(uint8_t)'-',(uint8_t)'-',(uint8_t)'-',(uint8_t)'-',(uint8_t)'E',(uint8_t)'N',(uint8_t)'D',(uint8_t)' ',(uint8_t)'P',(uint8_t)'U',(uint8_t)'B',(uint8_t)'L',(uint8_t)'I',(uint8_t)'C',(uint8_t)' ',(uint8_t)'K',(uint8_t)'E',(uint8_t)'Y',(uint8_t)'-',(uint8_t)'-',(uint8_t)'-',(uint8_t)'-',(uint8_t)'-',0 };
static const uint8_t s_app_cert_begin[] = { (uint8_t)'-',(uint8_t)'-',(uint8_t)'-',(uint8_t)'-',(uint8_t)'-',(uint8_t)'B',(uint8_t)'E',(uint8_t)'G',(uint8_t)'I',(uint8_t)'N',(uint8_t)' ',(uint8_t)'C',(uint8_t)'E',(uint8_t)'R',(uint8_t)'T',(uint8_t)'I',(uint8_t)'F',(uint8_t)'I',(uint8_t)'C',(uint8_t)'A',(uint8_t)'T',(uint8_t)'E',(uint8_t)'-',(uint8_t)'-',(uint8_t)'-',(uint8_t)'-',(uint8_t)'-',0 };
static const uint8_t s_app_cert_end[] = { (uint8_t)'-',(uint8_t)'-',(uint8_t)'-',(uint8_t)'-',(uint8_t)'-',(uint8_t)'E',(uint8_t)'N',(uint8_t)'D',(uint8_t)' ',(uint8_t)'C',(uint8_t)'E',(uint8_t)'R',(uint8_t)'T',(uint8_t)'I',(uint8_t)'F',(uint8_t)'I',(uint8_t)'C',(uint8_t)'A',(uint8_t)'T',(uint8_t)'E',(uint8_t)'-',(uint8_t)'-',(uint8_t)'-',(uint8_t)'-',(uint8_t)'-',0 };


#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <errno.h>
#endif

#ifdef _WIN32
#define _WINSOCK_DEPRECATED_NO_WARNINGS
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET socket_t;
#define CLOSESOCK closesocket
#define TLSCURL_SOCKERR() ((int)WSAGetLastError())
#define TLSCURL_STR_CASE_EQ(a, b) (_stricmp((const char *)(a), (const char *)(b)) == 0)
#else
#include <netdb.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
typedef int socket_t;
#define INVALID_SOCKET (-1)
#define CLOSESOCK close
#define TLSCURL_SOCKERR() (errno)
#define TLSCURL_STR_CASE_EQ(a, b) (strcasecmp((const char *)(a), (const char *)(b)) == 0)
#endif

#include "noxtls_common.h"
#include "noxtls_memory.h"
#include "noxtls-lib/certs/certificates.h"
#include "noxtls-lib/certs/noxtls_x509.h"
#include "noxtls-lib/certs/noxtls_x509_pin.h"
#include "noxtls-lib/pkc/ecc/noxtls_ecc.h"
#include "noxtls-lib/pkc/rsa/noxtls_rsa.h"
#include "noxtls_ct.h"
#include "noxtls-lib/tls/noxtls_tls12.h"
#include "noxtls-lib/tls/noxtls_tls13.h"
#include "noxtls-lib/tls/noxtls_tls_common.h"
#include "utility/base64.h"

#include "tlscurl_app.h"

/* ============================================================================
 * Application-private static workspace (per project policy)
 * ============================================================================
 *
 * Every application owns a large statically-allocated workspace buffer; all
 * dynamic allocations made by this translation unit are served out of it via
 * a simple bump arena. The buffer's size lives in this app's noxtls_config.h
 * (NOXTLS_APP_STATIC_BUFFER_SIZE) so it can be tuned independently per app.
 *
 * free() is a no-op; the whole arena is released en-masse via
 * app_workspace_reset() (e.g. between commands) which also wipes any
 * transient secret material that may have been allocated.
 */
static uint8_t  g_app_workspace[NOXTLS_APP_STATIC_BUFFER_SIZE];
static size_t   g_app_workspace_off = 0U;
#define APP_WORKSPACE_ALIGN ((size_t)16U)

/**
 * @brief Allocate workspace
 *
 * @param[in] n The size to allocate
 * @return The pointer to the allocated workspace
 */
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
 * @brief Free the workspace
 *
 * @param[in] p The pointer to the workspace to free.
 */
static void app_workspace_free(void *p)
{
    (void)p;
}

/**
 * @internal
 * @brief Reset the workspace
 *
 */
static void app_workspace_reset(void)
{
    if(g_app_workspace_off > 0U) {
        memset(g_app_workspace, 0, g_app_workspace_off);
    }
    g_app_workspace_off = 0U;
}

/* Redirect malloc()/free() in this translation unit to the static workspace.
 * Library and standard headers have already been pulled in above; they
 * declared malloc/free as plain functions and are unaffected. App code below
 * uses these macros transparently. */
#undef malloc
#undef free
#define malloc(n) app_workspace_alloc(n)
#define free(p)   app_workspace_free(p)

typedef struct {
    socket_t sock;
} tlscurl_conn_t;

typedef enum {
    TLS_MODE_1_2 = 0,
    TLS_MODE_1_3,
    TLS_MODE_AUTO
} tls_mode_t;

typedef enum {
    TLSCURL_ACTIVE_NONE = 0,
    TLSCURL_ACTIVE_TLS12,
    TLSCURL_ACTIVE_TLS13
} tlscurl_active_tls_t;

typedef struct {
    uint8_t line[TLSCURL_HEADER_LINE_MAX];
} tlscurl_header_entry_t;

typedef struct {
    tlscurl_header_entry_t entries[TLSCURL_MAX_CUSTOM_HEADERS];
    uint32_t count;
} tlscurl_headers_t;

#define TLSCURL_MAX_ALPN_PROTOCOLS    8U
#define TLSCURL_MAX_ALPN_PROTOCOL_LEN 64U
#define TLSCURL_MAX_GROUPS            24U

typedef struct {
    int loaded;
    x509_certificate_t cert;
    x509_private_key_t key_x509;
#if NOXTLS_FEATURE_RSA
    rsa_key_t rsa_key;
    int rsa_loaded;
#endif
#if NOXTLS_FEATURE_ECC
    ecc_key_t ecc_key;
    int ecc_loaded;
#endif
    uint8_t ed25519_seed[32];
    uint8_t ed448_seed[57];
    int ed25519_loaded;
    int ed448_loaded;
#if NOXTLS_FEATURE_ML_DSA
    const uint8_t *mldsa_sk;
    noxtls_mldsa_param_t mldsa_param;
    int mldsa_loaded;
#endif
} tlscurl_client_identity_t;

typedef struct {
    const uint8_t *url;
    const uint8_t *ca_file;
    const uint8_t *crl_file;
    const uint8_t *cert_file;
    const uint8_t *key_file;
    const uint8_t *sni_override;
    const uint8_t *pin_sha256;
    const uint8_t *alpn;
    const uint8_t *groups_arg;
    const uint8_t *method;
    const uint8_t *data_arg;
    const uint8_t *data_file;
    const uint8_t *output_path;
    const uint8_t *tlsdump_path;
    const uint8_t *keylog_path;
    tlscurl_headers_t headers;
    tls_mode_t tls_mode;
    uint8_t prefer_chacha;
    uint8_t strict_hostname;
    uint8_t show_certs;
    int verbose;
} tlscurl_config_t;

/**
 * @internal
 * @brief Return 1 if the last socket error is transient (retryable).
 * @param err Platform socket error code.
 * @return 1 for retryable conditions, 0 otherwise.
 */
static int tlscurl_sockerr_is_retryable(int err)
{
#ifdef _WIN32
    if(err == WSAEWOULDBLOCK || err == WSAEINTR || err == WSAEINPROGRESS) {
        return 1;
    }
#else
    if(err == EAGAIN || err == EWOULDBLOCK || err == EINTR) {
        return 1;
    }
#endif
    return 0;
}

/**
 * @internal
 * @brief Print usage text for tlscurl.
 * @param prog Program name (argv[0]).
 */
static void tlscurl_print_usage(const uint8_t *prog)
{
    const uint8_t *p;

    p = (prog != NULL) ? prog : (const uint8_t *)"tlscurl";
    printf("Usage: %s <https://host[:port]/path> [options]\n", p);
    printf("Options:\n");
    printf("  -h, --help                 Show this help\n");
    printf("  -v, --verbose              Verbose (repeat for more: -vv)\n");
    printf("  -X, --method <verb>        HTTP method (default GET)\n");
    printf("  -H, --header <line>        Add request header (Name: value). Repeatable.\n");
    printf("  -d, --data <string>        Request body (UTF-8/literal; small payloads)\n");
    printf("      --data-file <path>     Read body from file (max %u bytes)\n",
           (unsigned)TLSCURL_MAX_BODY_FILE_BYTES);
    printf("  -o, --output <path>        Write response body to file (- for stdout)\n");
    printf("      --ca <path>            Trust anchor PEM/DER or multi-cert PEM bundle (required unless localhost default)\n");
    printf("      --cert <path>          Client certificate PEM/DER for mTLS authentication\n");
    printf("      --key <path>           Client private key PEM/DER for mTLS authentication\n");
    printf("      --sni, -servername <h> Override TLS SNI hostname (defaults to URL host)\n");
    printf("      --crl <path>           Optional CRL PEM/DER for revocation checks\n");
    printf("      --pin-sha256 <pin>     Expected SPKI SHA-256 pin (base64 or sha256/base64)\n");
    printf("      --alpn <p1,p2,...>     Offer comma-separated ALPN protocols (for example h2,http/1.1)\n");
    printf("      --groups <g1,g2,...>   Supported key-exchange groups (e.g. x25519,secp256r1,x25519_mlkem768)\n");
    printf("      --showcerts            Print peer server certificate chain after handshake\n");
    printf("      --tls12|--tlsv1.2      Force TLS 1.2\n");
    printf("      --tls13|--tlsv1.3      Force TLS 1.3\n");
    printf("      --auto                 Try TLS 1.3 first, fall back to TLS 1.2 (default)\n");
    printf("      --strict-hostname      Disable wildcard hostname matching (exact SAN/CN only)\n");
    printf("      --keylog <path>        NSS key log file (TLS 1.3; also SSLKEYLOGFILE)\n");
    printf("      --tlsdump <path>       Append TLS record hex dump (see noxtls_tls_set_record_dump_file)\n");
    printf("      --prefer-chacha        Prefer ChaCha20-Poly1305 for TLS 1.3 ClientHello\n");
}

/**
 * @internal
 * @brief Case-insensitive prefix check for header lines.
 * @param line Full header line.
 * @param prefix ASCII prefix (e.g. "host:").
 * @return 1 if line starts with prefix ignoring case, else 0.
 */
static int tlscurl_header_has_prefix_ci(const uint8_t *line, const uint8_t *prefix)
{
    size_t i;

    if(line == NULL || prefix == NULL) {
        return 0;
    }
    for(i = 0; prefix[i] != '\0'; i++) {
        uint8_t a;
        uint8_t b;

        a = line[i];
        b = prefix[i];
        if(a >= 'A' && a <= 'Z') {
            a = (uint8_t)(a - 'A' + 'a');
        }
        if(b >= 'A' && b <= 'Z') {
            b = (uint8_t)(b - 'A' + 'a');
        }
        if(a != b) {
            return 0;
        }
    }
    return 1;
}

/**
 * @brief Return human-readable TLS state name.
 * @param st TLS state enum.
 * @return Static string name.
 */
static const uint8_t *tlscurl_tls_state_name(tls_state_t st)
{
    switch(st) {
    case TLS_STATE_INIT:
        return "INIT";
    case TLS_STATE_HANDSHAKING:
        return "HANDSHAKING";
    case TLS_STATE_CONNECTED:
        return "CONNECTED";
    case TLS_STATE_CLOSING:
        return "CLOSING";
    case TLS_STATE_CLOSED:
        return "CLOSED";
    case TLS_STATE_ERROR:
        return "ERROR";
    default:
        return "UNKNOWN";
    }
}

/**
 * @brief Map common certificate return codes to a short label.
 * @param rc Return code from NoxTLS.
 * @return Static label or NULL if none.
 */
static const uint8_t *tlscurl_cert_rc_label(noxtls_return_t rc)
{
    if(rc == NOXTLS_RETURN_CERT_PARSE_FAILED) {
        return "CERT_PARSE_FAILED";
    }
    if(rc == NOXTLS_RETURN_CERT_VERIFY_FAILED) {
        return "CERT_VERIFY_FAILED";
    }
    if(rc == NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED) {
        return "CERT_VERIFY_SIGNATURE_FAILED";
    }
    if(rc == NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH) {
        return "CERT_VERIFY_HOSTNAME_MISMATCH";
    }
    if(rc == NOXTLS_RETURN_CERT_EXPIRED) {
        return "CERT_EXPIRED";
    }
    if(rc == NOXTLS_RETURN_CERT_NOT_YET_VALID) {
        return "CERT_NOT_YET_VALID";
    }
    if(rc == NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED) {
        return "CERT_VERIFY_CHAIN_FAILED";
    }
    if(rc == NOXTLS_RETURN_CERT_REVOKED) {
        return "CERT_REVOKED";
    }
    if(rc == NOXTLS_RETURN_TLS_WEAK_DHE_PARAMS) {
        return "TLS_WEAK_DHE_PARAMS";
    }
    return NULL;
}

/**
 * @internal
 * @brief Print certificate failure details if the library populated them.
 * @param op Operation label for context.
 * @param rc Return code from the failed operation.
 */
static void tlscurl_print_cert_failure_details(const uint8_t *op, noxtls_return_t rc)
{
    noxtls_cert_verify_failure_info_t info;

    if(op == NULL) {
        return;
    }
    memset(&info, 0, sizeof(info));
    noxtls_cert_verify_failure_get(&info);
    if(info.populated == 0) {
        printf("[tlscurl] cert failure detail: not populated (op=%s rc=%d)\n", op, (int)rc);
        return;
    }
    printf("[tlscurl] cert failure detail (op=%s stored_rc=%d):\n", op, (int)info.return_code);
    if(info.subject_dn[0] != '\0') {
        printf("  subject_dn: %s\n", info.subject_dn);
    }
    if(info.expected_hostname[0] != '\0') {
        printf("  expected_hostname: %s\n", info.expected_hostname);
    }
    if(info.not_before[0] != '\0' || info.not_after[0] != '\0') {
        printf("  validity: not_before=%s not_after=%s\n", info.not_before, info.not_after);
    }
    printf("  cert_index: %u\n", (unsigned)info.cert_index);
}

/**
 * @internal
 * @brief Print a unified TLS error line with optional cert details.
 * @param phase Human-readable phase (e.g. handshake, send).
 * @param rc NoxTLS return code.
 */
static void tlscurl_print_tls_error(const uint8_t *phase, noxtls_return_t rc)
{
    const uint8_t *lab;

    lab = tlscurl_cert_rc_label(rc);
    if(lab != NULL) {
        printf("[tlscurl] TLS error phase=%s rc=%d (%s)\n", phase, (int)rc, lab);
        if(rc == NOXTLS_RETURN_TLS_WEAK_DHE_PARAMS) {
            printf("[tlscurl] detail: server sent weak/unsupported finite-field DH parameters\n");
        } else {
            tlscurl_print_cert_failure_details(phase, rc);
        }
    } else {
        printf("[tlscurl] TLS error phase=%s rc=%d\n", phase, (int)rc);
    }
}

/**
 * @internal
 * @brief Print build-time TLS feature flags (subset).
 */
static void tlscurl_print_build_features(void)
{
    printf("[tlscurl] NoxTLS build flags (subset):\n");
    printf("  NOXTLS_FEATURE_TLS=%d TLS12=%d TLS13=%d DTLS=%d\n",
           NOXTLS_FEATURE_TLS, NOXTLS_FEATURE_TLS12, NOXTLS_FEATURE_TLS13, NOXTLS_FEATURE_DTLS);
    printf("  NOXTLS_FEATURE_CERT=%d ECC=%d X25519=%d CHACHA20_POLY1305=%d ML_KEM=%d ML_DSA=%d\n",
           NOXTLS_FEATURE_CERT, NOXTLS_FEATURE_ECC, NOXTLS_FEATURE_X25519,
           NOXTLS_FEATURE_CHACHA20_POLY1305, NOXTLS_FEATURE_ML_KEM, NOXTLS_FEATURE_ML_DSA);
}

/**
 * @internal
 * @brief Print host OS/compiler hints for test logs.
 */
static void tlscurl_print_platform(void)
{
    printf("[tlscurl] platform: ");
#ifdef _WIN32
    printf("Windows");
#ifdef _MSC_VER
    printf(" MSVC=%d", _MSC_VER);
#endif
#else
    printf("POSIX");
#endif
    printf("\n");
}

/**
 * @internal
 * @brief Read entire CA file into a NUL-terminated buffer (size capped).
 * @param ca_file Path to PEM/DER bundle or single certificate.
 * @param out_buf Receives malloc pointer; caller frees.
 * @param out_len Receives byte length excluding added NUL.
 * @return NOXTLS_RETURN_SUCCESS or error code.
 */
static noxtls_return_t tlscurl_read_ca_file_raw(const uint8_t *ca_file, uint8_t **out_buf, uint32_t *out_len)
{
    FILE *fp;
    long sz;
    uint8_t *buf;
    size_t rd;

    if(ca_file == NULL || out_buf == NULL || out_len == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    *out_buf = NULL;
    *out_len = 0;
#ifdef _MSC_VER
    if(fopen_s(&fp, ca_file, "rb") != 0) {
        fp = NULL;
    }
#else
    fp = fopen(ca_file, "rb");
#endif
    if(fp == NULL) {
        return NOXTLS_RETURN_FAILED;
    }
    if(fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NOXTLS_RETURN_FAILED;
    }
    sz = ftell(fp);
    if(sz < 0) {
        fclose(fp);
        return NOXTLS_RETURN_FAILED;
    }
    if(fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return NOXTLS_RETURN_FAILED;
    }
    if((uint64_t)sz > (uint64_t)TLSCURL_CA_BUNDLE_READ_MAX) {
        fclose(fp);
        return NOXTLS_RETURN_FAILED;
    }
    buf = (uint8_t *)malloc((size_t)sz + 1U);
    if(buf == NULL) {
        fclose(fp);
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    rd = fread(buf, 1U, (size_t)sz, fp);
    fclose(fp);
    if(rd != (size_t)sz) {
        free(buf);
        return NOXTLS_RETURN_FAILED;
    }
    buf[sz] = 0;
    *out_buf = buf;
    *out_len = (uint32_t)sz;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @internal
 * @brief Convert CRLF sequences to LF in place; shortens length and keeps a trailing NUL.
 * @param data Mutable PEM/DER buffer.
 * @param len_io In: byte length; out: new length after compaction.
 */
static void tlscurl_normalize_pem_crlf(uint8_t *data, uint32_t *len_io)
{
    uint32_t w;
    uint32_t r;
    uint32_t len;

    if(data == NULL || len_io == NULL) {
        return;
    }
    len = *len_io;
    w = 0U;
    r = 0U;
    while(r < len) {
        if(r + 1U < len && data[r] == (uint8_t)'\r' && data[r + 1U] == (uint8_t)'\n') {
            data[w] = (uint8_t)'\n';
            w++;
            r += 2U;
        } else {
            data[w] = data[r];
            w++;
            r++;
        }
    }
    data[w] = 0;
    *len_io = w;
}

/**
 * @internal
 * @brief Build trust store from PEM bytes that may contain multiple certificates.
 * @param data PEM (or leading PEM blocks) bytes.
 * @param len Length of data (NUL at data[len] allowed but not required).
 * @return NOXTLS_RETURN_SUCCESS if at least one certificate was added.
 */
static noxtls_return_t tlscurl_trust_store_from_pem_blocks(const uint8_t *data, uint32_t len)
{
    noxtls_return_t rc;
    x509_certificate_chain_t trust_chain;
    const uint8_t *begin_mark;
    const uint8_t *end_mark;
    size_t begin_len;
    size_t end_len;
    uint32_t added;
    uint8_t *scan;
    uint8_t *end_scan;

    if(data == NULL || len == 0U) {
        return NOXTLS_RETURN_NULL;
    }
    begin_mark = s_app_cert_begin;
    end_mark = s_app_cert_end;
    begin_len = noxtls_u8_strlen(begin_mark);
    end_len = noxtls_u8_strlen(end_mark);
    rc = noxtls_x509_certificate_chain_init(&trust_chain);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    added = 0U;
    scan = (uint8_t *)(void *)data;
    if(len >= 3U && (uint8_t)data[0] == 0xEFu && (uint8_t)data[1] == 0xBBu && (uint8_t)data[2] == 0xBFu) {
        scan += 3;
    }
    end_scan = (uint8_t *)(void *)data + (size_t)len;
    while(scan < end_scan) {
        uint8_t *b;
        uint8_t *e;
        uint32_t block_len;
        x509_certificate_t one;

        b = strstr(scan, begin_mark);
        if(b == NULL || b >= end_scan) {
            break;
        }
        e = strstr(b + begin_len, end_mark);
        if(e == NULL) {
            noxtls_x509_certificate_chain_free(&trust_chain);
            return NOXTLS_RETURN_BAD_DATA;
        }
        e += end_len;
        block_len = (uint32_t)(e - b);
        if(block_len > NOXTLS_MAX_CERT_SIZE) {
            scan = e;
            while(scan < end_scan && (*scan == '\r' || *scan == '\n')) {
                scan++;
            }
            continue;
        }
        noxtls_x509_certificate_init(&one);
        rc = noxtls_x509_certificate_parse_pem(&one, (const uint8_t *)b, block_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_x509_certificate_free(&one);
            scan = e;
            while(scan < end_scan && (*scan == '\r' || *scan == '\n')) {
                scan++;
            }
            continue;
        }
        rc = noxtls_x509_certificate_chain_add(&trust_chain, &one);
        noxtls_x509_certificate_free(&one);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_x509_certificate_chain_free(&trust_chain);
            return rc;
        }
        added++;
        scan = e;
        while(scan < end_scan && (*scan == '\r' || *scan == '\n')) {
            scan++;
        }
    }
    if(added == 0U) {
        noxtls_x509_certificate_chain_free(&trust_chain);
        return NOXTLS_RETURN_BAD_DATA;
    }
    rc = noxtls_x509_trust_store_set(&trust_chain);
    noxtls_x509_certificate_chain_free(&trust_chain);
    return rc;
}

/**
 * @internal
 * @brief Load CA PEM/DER file or multi-cert PEM bundle into the global trust store.
 * @param ca_file Path to PEM/DER CA or bundle (e.g. cacert.pem).
 * @return NOXTLS_RETURN_SUCCESS or error code.
 */
static noxtls_return_t tlscurl_configure_trust_store(const uint8_t *ca_file)
{
    noxtls_return_t rc;
    x509_certificate_t ca_cert;
    x509_certificate_chain_t trust_chain;
    uint8_t *raw;
    uint32_t raw_len;

    if(ca_file == NULL || ca_file[0] == '\0') {
        return NOXTLS_RETURN_NULL;
    }
    rc = tlscurl_read_ca_file_raw(ca_file, &raw, &raw_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    tlscurl_normalize_pem_crlf(raw, &raw_len);

    /* Parse all PEM certificate blocks first so multi-cert CA bundles load every root. */
    rc = tlscurl_trust_store_from_pem_blocks(raw, raw_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        free(raw);
        return rc;
    }

    noxtls_x509_certificate_init(&ca_cert);
    rc = noxtls_x509_certificate_parse_der(&ca_cert, raw, raw_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_x509_certificate_chain_init(&trust_chain);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_x509_certificate_free(&ca_cert);
            free(raw);
            return rc;
        }
        rc = noxtls_x509_certificate_chain_add(&trust_chain, &ca_cert);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_x509_trust_store_set(&trust_chain);
        }
        noxtls_x509_certificate_chain_free(&trust_chain);
        noxtls_x509_certificate_free(&ca_cert);
        free(raw);
        return rc;
    }
    noxtls_x509_certificate_free(&ca_cert);
    free(raw);
    return rc;
}

/**
 * @internal
 * @brief Parse URL into host, path, and port (default 443).
 * @param url Full URL with optional scheme.
 * @param host Output host buffer.
 * @param host_len Size of host buffer.
 * @param path Output path buffer.
 * @param path_len Size of path buffer.
 * @param port Output port (network default 443 if omitted).
 * @return 0 on success, -1 on parse error.
 */
static int tlscurl_parse_url(const uint8_t *url, uint8_t *host, size_t host_len,
                                      uint8_t *path, size_t path_len, uint16_t *port)
{
    const uint8_t *p;
    const uint8_t *host_start;
    const uint8_t *host_end;
    const uint8_t *path_start;

    if(url == NULL || host == NULL || path == NULL || port == NULL) {
        return -1;
    }
    p = url;
    if(noxtls_u8_strncmp(p, (const uint8_t *)"https://", 8) == 0) {
        p += 8;
    } else if(noxtls_u8_strncmp(p, (const uint8_t *)"http://", 7) == 0) {
        p += 7;
    }
    if(*p == (uint8_t)'[') {
        p++;
        host_start = p;
        while(*p != '\0' && *p != (uint8_t)']') {
            p++;
        }
        if(*p != (uint8_t)']' || p == host_start) {
            return -1;
        }
        host_end = p;
        p++;
        if(*p != '\0' && *p != (uint8_t)':' && *p != (uint8_t)'/') {
            return -1;
        }
    } else {
        host_start = p;
        while(*p != '\0' && *p != '/' && *p != ':') {
            p++;
        }
        host_end = p;
    }
    if(host_end == host_start) {
        return -1;
    }
    if((size_t)(host_end - host_start) >= host_len) {
        return -1;
    }
    memcpy(host, host_start, (size_t)(host_end - host_start));
    host[host_end - host_start] = '\0';
    *port = (uint16_t)TLSCURL_DEFAULT_HTTPS_PORT;
    if(*p == ':') {
        const uint8_t *colon;

        p++;
        colon = p;
        while(*p != '\0' && *p != '/') {
            if(*p < '0' || *p > '9') {
                return -1;
            }
            p++;
        }
        if(p == colon) {
            return -1;
        }
        *port = (uint16_t)atoi(colon);
    }
    if(*p == '/') {
        path_start = p;
    } else {
        path_start = "/";
    }
    {
        size_t plen;

        plen = noxtls_u8_strlen(path_start);
        if(plen >= path_len) {
            return -1;
        }
        memcpy(path, path_start, plen);
        path[plen] = '\0';
    }
    return 0;
}

/**
 * @brief Return base64 pin value from accepted CLI forms.
 * @param pin_raw User-supplied pin string.
 * @return Base64 segment pointer, or NULL if invalid/empty.
 */
static const uint8_t *tlscurl_pin_value_b64(const uint8_t *pin_raw)
{
    if(pin_raw == NULL || pin_raw[0] == '\0') {
        return NULL;
    }
    if(noxtls_u8_strncmp(pin_raw, TLSCURL_PIN_SHA256_PREFIX, TLSCURL_PIN_SHA256_PREFIX_LEN) == 0) {
        return pin_raw + TLSCURL_PIN_SHA256_PREFIX_LEN;
    }
    return pin_raw;
}

/**
 * @internal
 * @brief Verify peer leaf SPKI SHA-256 pin against expected CLI value.
 * @param active Active TLS mode.
 * @param tls12 TLS 1.2 context pointer.
 * @param tls13 TLS 1.3 context pointer.
 * @param pin_raw User pin string (base64 or sha256/base64).
 * @param verbose Verbosity level.
 * @return NOXTLS_RETURN_SUCCESS on match; NOXTLS_RETURN_CERT_VERIFY_FAILED on mismatch.
 */
static noxtls_return_t tlscurl_verify_spki_pin(tlscurl_active_tls_t active,
                                               const tls12_context_t *tls12,
                                               const tls13_context_t *tls13,
                                               const uint8_t *pin_raw,
                                               int verbose)
{
    const uint8_t *expected_b64;
    const uint8_t *leaf_der;
    uint32_t leaf_der_len;
    uint8_t digest[TLSCURL_PIN_SHA256_LEN];
    uint8_t actual_b64[TLSCURL_PIN_SHA256_B64_BUF_LEN];
    noxtls_return_t rc;
    int encoded_len;

    if(pin_raw == NULL || pin_raw[0] == '\0') {
        return NOXTLS_RETURN_SUCCESS;
    }
    expected_b64 = tlscurl_pin_value_b64(pin_raw);
    if(expected_b64 == NULL) {
        printf("[tlscurl] ERROR: invalid --pin-sha256 (empty)\n");
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(noxtls_u8_strlen(expected_b64) != TLSCURL_PIN_SHA256_B64_LEN) {
        printf("[tlscurl] ERROR: --pin-sha256 must be %u base64 chars (SHA-256)\n",
               (unsigned)TLSCURL_PIN_SHA256_B64_LEN);
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    /* The verified leaf DER stays in the context after the handshake (the parsed view is
     * released unless NOXTLS_TLS_RETAIN_PEER_CERT is set). */
    if(active == TLSCURL_ACTIVE_TLS12 && tls12 != NULL) {
        leaf_der = tls12->server_cert;
        leaf_der_len = tls12->server_cert_len;
    } else if(active == TLSCURL_ACTIVE_TLS13 && tls13 != NULL) {
        leaf_der = tls13->server_cert;
        leaf_der_len = tls13->server_cert_len;
    } else {
        return NOXTLS_RETURN_FAILED;
    }
    if(leaf_der == NULL || leaf_der_len == 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    rc = noxtls_x509_spki_sha256(leaf_der, leaf_der_len, digest);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("[tlscurl] ERROR: unable to hash leaf SPKI rc=%d\n", (int)rc);
        return rc;
    }
    memset(actual_b64, 0, sizeof(actual_b64));
    encoded_len = noxtls_base64_encode(digest, TLSCURL_PIN_SHA256_LEN, actual_b64);
    if(encoded_len != (int)TLSCURL_PIN_SHA256_B64_LEN) {
        return NOXTLS_RETURN_FAILED;
    }
    if(noxtls_u8_strcmp(actual_b64, expected_b64) != 0) {
        printf("[tlscurl] ERROR: SPKI pin mismatch\n");
        printf("  expected: sha256/%s\n", expected_b64);
        printf("  actual:   sha256/%s\n", actual_b64);
        return NOXTLS_RETURN_CERT_VERIFY_FAILED;
    }
    if(verbose >= 1) {
        printf("[tlscurl] pin verify: sha256/%s (match)\n", actual_b64);
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @internal
 * @brief Establish TCP connection to host:port.
 * @param host Hostname or IP string.
 * @param port TCP port.
 * @param out_sock Connected socket on success.
 * @return 0 on success, -1 on failure.
 */
static int tlscurl_connect_tcp(const uint8_t *host, uint16_t port, socket_t *out_sock)
{
    uint8_t port_str[TLSCURL_PORT_STR_MAX];
    struct addrinfo hints;
    struct addrinfo *res;
    struct addrinfo *it;
    socket_t sock;

    if(host == NULL || out_sock == NULL) {
        return -1;
    }
    (void)snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    res = NULL;
    if(getaddrinfo(host, port_str, &hints, &res) != 0) {
        return -1;
    }
    sock = INVALID_SOCKET;
    for(it = res; it != NULL; it = it->ai_next) {
        sock = (socket_t)socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if(sock == INVALID_SOCKET) {
            continue;
        }
        if(connect(sock, it->ai_addr, (int)it->ai_addrlen) == 0) {
            break;
        }
        CLOSESOCK(sock);
        sock = INVALID_SOCKET;
    }
    freeaddrinfo(res);
    if(sock == INVALID_SOCKET) {
        return -1;
    }
    *out_sock = sock;
    return 0;
}

/**
 * @internal
 * @brief TLS send callback over BSD sockets.
 * @param user_data Parameter.
 * @param data Parameter.
 * @param len Parameter.
 * @return Status code or result value.
 */
static int32_t tlscurl_send_cb(void *user_data, const uint8_t *data, uint32_t len)
{
    tlscurl_conn_t *conn;
    uint32_t sent_total;

    conn = (tlscurl_conn_t *)user_data;
    if(conn == NULL || data == NULL) {
        return -1;
    }
    sent_total = 0;
    while(sent_total < len) {
        int chunk;
        int sent;

        chunk = (int)(len - sent_total);
        sent = (int)send(conn->sock, (const uint8_t *)data + sent_total, (size_t)chunk, 0);
        if(sent <= 0) {
            int err = TLSCURL_SOCKERR();
            if(tlscurl_sockerr_is_retryable(err)) {
#ifdef _WIN32
                Sleep(1);
#endif
                continue;
            }
            return -1;
        }
        sent_total += (uint32_t)sent;
    }
    return (int32_t)sent_total;
}

/**
 * @internal
 * @brief TLS recv callback over BSD sockets.
 * @param user_data Parameter.
 * @param data Parameter.
 * @param len Parameter.
 * @return Status code or result value.
 */
static int32_t tlscurl_recv_cb(void *user_data, uint8_t *data, uint32_t len)
{
    tlscurl_conn_t *conn;
    uint32_t recv_total;

    conn = (tlscurl_conn_t *)user_data;
    if(conn == NULL || data == NULL) {
        return -1;
    }
    recv_total = 0;
    while(recv_total < len) {
        int chunk;
        int received;

        chunk = (int)(len - recv_total);
        received = (int)recv(conn->sock, (uint8_t *)data + recv_total, (size_t)chunk, 0);
        if(received <= 0) {
            int err = TLSCURL_SOCKERR();
            if(tlscurl_sockerr_is_retryable(err)) {
#ifdef _WIN32
                Sleep(1);
#endif
                continue;
            }
            return -1;
        }
        recv_total += (uint32_t)received;
    }
    return (int32_t)recv_total;
}

/**
 * @internal
 * @brief Append one custom header if capacity allows.
 * @param hdr Headers collection.
 * @param line Full "Name: value" line.
 * @return 0 on success, -1 if invalid or full.
 */
static int tlscurl_headers_add(tlscurl_headers_t *hdr, const uint8_t *line)
{
    const uint8_t *colon;
    size_t n;

    if(hdr == NULL || line == NULL) {
        return -1;
    }
    colon = strchr(line, ':');
    if(colon == NULL) {
        return -1;
    }
    if(hdr->count >= TLSCURL_MAX_CUSTOM_HEADERS) {
        return -1;
    }
    n = noxtls_u8_strlen(line);
    if(n >= TLSCURL_HEADER_LINE_MAX) {
        return -1;
    }
    memcpy(hdr->entries[hdr->count].line, line, n + 1U);
    hdr->count++;
    return 0;
}

/**
 * @internal
 * @brief Detect if custom headers already include Host.
 * @param hdr Headers collection.
 * @return 1 if Host present (case-insensitive), else 0.
 */
static int tlscurl_headers_has_host(const tlscurl_headers_t *hdr)
{
    uint32_t i;

    if(hdr == NULL) {
        return 0;
    }
    for(i = 0; i < hdr->count; i++) {
        if(tlscurl_header_has_prefix_ci(hdr->entries[i].line, "host:") != 0) {
            return 1;
        }
    }
    return 0;
}

/**
 * @brief Read entire file into malloc'd buffer (size capped).
 * @param path File path.
 * @param out_len Output byte length.
 * @return Allocated buffer or NULL on error.
 */
static uint8_t *tlscurl_read_file_binary(const uint8_t *path, uint32_t *out_len)
{
    FILE *fp;
    long sz;
    uint8_t *buf;
    size_t rd;

    if(path == NULL || out_len == NULL) {
        return NULL;
    }
    *out_len = 0;
#ifdef _MSC_VER
    if(fopen_s(&fp, path, "rb") != 0) {
        fp = NULL;
    }
#else
    fp = fopen(path, "rb");
#endif
    if(fp == NULL) {
        return NULL;
    }
    if(fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    sz = ftell(fp);
    if(sz < 0) {
        fclose(fp);
        return NULL;
    }
    if(fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return NULL;
    }
    if((uint64_t)sz > (uint64_t)TLSCURL_MAX_BODY_FILE_BYTES) {
        fclose(fp);
        return NULL;
    }
    buf = (uint8_t *)malloc((size_t)sz + 1U);
    if(buf == NULL) {
        fclose(fp);
        return NULL;
    }
    rd = fread(buf, 1U, (size_t)sz, fp);
    fclose(fp);
    if(rd != (size_t)sz) {
        free(buf);
        return NULL;
    }
    buf[sz] = 0;
    *out_len = (uint32_t)sz;
    return buf;
}

/**
 * @internal
 * @brief Open output stream for response body.
 * @param output_path Path or "-" for stdout.
 * @param out_fp Receives opened FILE* (caller may fclose except stdout).
 * @return 0 on success, -1 on error.
 */
static int tlscurl_open_output(const uint8_t *output_path, FILE **out_fp)
{
    if(out_fp == NULL) {
        return -1;
    }
    *out_fp = stdout;
    if(output_path == NULL || noxtls_u8_strcmp(output_path, "-") == 0) {
        return 0;
    }
#ifdef _MSC_VER
    if(fopen_s(out_fp, output_path, "wb") != 0) {
        *out_fp = NULL;
    }
#else
    *out_fp = fopen(output_path, "wb");
#endif
    if(*out_fp == NULL) {
        return -1;
    }
    return 0;
}

/**
 * @internal
 * @brief Print negotiated TLS details after handshake.
 * @param active Active TLS stack.
 * @param tls12 TLS 1.2 context if used.
 * @param tls13 TLS 1.3 context if used.
 * @param verbose 0=summary, 1=normal, 2=extra fields.
 */
static void tlscurl_print_negotiated(tlscurl_active_tls_t active, const tls12_context_t *tls12,
                                       const tls13_context_t *tls13, int verbose)
{
    if(active == TLSCURL_ACTIVE_TLS13 && tls13 != NULL) {
        printf("[tlscurl] TLS 1.3 negotiated: cipher_suite=0x%04X selected_kex_group=0x%04X hybrid=%u\n",
               (unsigned)tls13->cipher_suite, (unsigned)tls13->selected_kex_group,
               (unsigned)tls13->selected_kex_is_hybrid);
        printf("[tlscurl] TLS 1.3 base: version=0x%04X state=%s\n",
               (unsigned)tls13->base.base.version, tlscurl_tls_state_name(tls13->base.base.state));
        printf("[tlscurl] TLS 1.3 0-RTT / session: ticket_stored=%u early_data_phase=%u early_data_accepted=%u\n",
               (unsigned)tls13->ticket_stored, (unsigned)tls13->early_data_phase,
               (unsigned)tls13->early_data_accepted);
        printf("[tlscurl] TLS 1.3 0-RTT / session: early_data_sent=%u sent_end_of_early_data=%u max_early_data_size=%u\n",
               (unsigned)tls13->early_data_sent, (unsigned)tls13->sent_end_of_early_data,
               (unsigned)tls13->max_early_data_size);
        printf("[tlscurl] TLS 1.3 PSK: psk_in_use=%u psk_use_ecdhe=%u psk_selected_identity=%u ticket_cipher_suite=0x%04X\n",
               (unsigned)tls13->psk_in_use, (unsigned)tls13->psk_use_ecdhe,
               (unsigned)tls13->psk_selected_identity, (unsigned)tls13->ticket_cipher_suite);
        if(verbose >= 2) {
            printf("[tlscurl] TLS 1.3 record_size_limit_send=%u recv=%u handshake_messages_len=%u\n",
                   (unsigned)tls13->record_size_limit_send, (unsigned)tls13->record_size_limit_recv,
                   (unsigned)tls13->handshake_messages_len);
        }
    } else if(active == TLSCURL_ACTIVE_TLS12 && tls12 != NULL) {
        printf("[tlscurl] TLS 1.2 negotiated: cipher_suite=0x%04X\n", (unsigned)tls12->cipher_suite);
        printf("[tlscurl] TLS 1.2 base: version=0x%04X state=%s\n",
               (unsigned)tls12->base.base.version, tlscurl_tls_state_name(tls12->base.base.state));
        if(verbose >= 2) {
            printf("[tlscurl] TLS 1.2 handshake_messages_len=%u premaster_secret_len=%u\n",
                   (unsigned)tls12->handshake_messages_len, (unsigned)tls12->premaster_secret_len);
        }
    }
}

/**
 * @internal
 * @brief Tlscurl parse alpn list.
 * @param arg Parameter.
 * @param bufs Parameter.
 * @param ptrs Parameter.
 * @param out_count Parameter.
 * @return Status code or result value.
 */
static int tlscurl_parse_alpn_list(const uint8_t *arg,
                                   uint8_t bufs[][TLSCURL_MAX_ALPN_PROTOCOL_LEN],
                                   const uint8_t **ptrs,
                                   uint32_t *out_count)
{
    const uint8_t *p = arg;
    uint32_t count = 0U;

    if(arg == NULL || bufs == NULL || ptrs == NULL || out_count == NULL) {
        return 0;
    }
    while(*p != '\0') {
        const uint8_t *start;
        const uint8_t *end;
        size_t len;

        while(*p == (uint8_t)' ' || *p == (uint8_t)'\t') {
            p++;
        }
        start = p;
        while(*p != '\0' && *p != (uint8_t)',') {
            p++;
        }
        end = p;
        while(end > start && (end[-1] == (uint8_t)' ' || end[-1] == (uint8_t)'\t')) {
            end--;
        }
        len = (size_t)(end - start);
        if(len == 0U || len >= TLSCURL_MAX_ALPN_PROTOCOL_LEN || count >= TLSCURL_MAX_ALPN_PROTOCOLS) {
            return 0;
        }
        memcpy(bufs[count], start, len);
        bufs[count][len] = '\0';
        ptrs[count] = bufs[count];
        count++;
        if(*p == (uint8_t)',') {
            p++;
            if(*p == '\0') {
                return 0;
            }
        }
    }
    *out_count = count;
    return (count > 0U) ? 1 : 0;
}

/**
 * @internal
 * @brief Tlscurl parse group token.
 * @param token Parameter.
 * @param out_group Parameter.
 * @return Status code or result value.
 */
static int tlscurl_parse_group_token(const char *token, uint16_t *out_group)
{
    if(token == NULL || out_group == NULL || token[0] == '\0') {
        return 0;
    }
    if(token[0] == '0' && (token[1] == 'x' || token[1] == 'X')) {
        char *end = NULL;
        unsigned long v = strtoul(token + 2, &end, 16);
        if(end != token + 2 && *end == '\0' && v <= 0xFFFFUL) {
            *out_group = (uint16_t)v;
            return 1;
        }
        return 0;
    }
    if(TLSCURL_STR_CASE_EQ(token, "x25519")) { *out_group = TLS_NAMED_GROUP_X25519; return 1; }
    if(TLSCURL_STR_CASE_EQ(token, "x448")) { *out_group = TLS_NAMED_GROUP_X448; return 1; }
    if(TLSCURL_STR_CASE_EQ(token, "secp256r1") || TLSCURL_STR_CASE_EQ(token, "p-256") ||
       TLSCURL_STR_CASE_EQ(token, "p256") || TLSCURL_STR_CASE_EQ(token, "prime256v1")) {
        *out_group = TLS_NAMED_GROUP_SECP256R1; return 1;
    }
    if(TLSCURL_STR_CASE_EQ(token, "secp384r1") || TLSCURL_STR_CASE_EQ(token, "p-384") ||
       TLSCURL_STR_CASE_EQ(token, "p384")) {
        *out_group = TLS_NAMED_GROUP_SECP384R1; return 1;
    }
    if(TLSCURL_STR_CASE_EQ(token, "secp521r1") || TLSCURL_STR_CASE_EQ(token, "p-521") ||
       TLSCURL_STR_CASE_EQ(token, "p521")) {
        *out_group = TLS_NAMED_GROUP_SECP521R1; return 1;
    }
    if(TLSCURL_STR_CASE_EQ(token, "ffdhe2048")) { *out_group = TLS_NAMED_GROUP_FFDHE2048; return 1; }
    if(TLSCURL_STR_CASE_EQ(token, "ffdhe3072")) { *out_group = TLS_NAMED_GROUP_FFDHE3072; return 1; }
    if(TLSCURL_STR_CASE_EQ(token, "ffdhe4096")) { *out_group = TLS_NAMED_GROUP_FFDHE4096; return 1; }
    if(TLSCURL_STR_CASE_EQ(token, "ffdhe6144")) { *out_group = TLS_NAMED_GROUP_FFDHE6144; return 1; }
    if(TLSCURL_STR_CASE_EQ(token, "ffdhe8192")) { *out_group = TLS_NAMED_GROUP_FFDHE8192; return 1; }
#if NOXTLS_FEATURE_TLS_ECDHE_BRAINPOOL
    if(TLSCURL_STR_CASE_EQ(token, "brainpoolp256r1")) { *out_group = TLS_NAMED_GROUP_BRAINPOOLP256R1_TLS13; return 1; }
    if(TLSCURL_STR_CASE_EQ(token, "brainpoolp384r1")) { *out_group = TLS_NAMED_GROUP_BRAINPOOLP384R1_TLS13; return 1; }
    if(TLSCURL_STR_CASE_EQ(token, "brainpoolp512r1")) { *out_group = TLS_NAMED_GROUP_BRAINPOOLP512R1_TLS13; return 1; }
#endif
#if NOXTLS_FEATURE_ML_KEM
    if(TLSCURL_STR_CASE_EQ(token, "mlkem512") || TLSCURL_STR_CASE_EQ(token, "ml-kem-512")) {
        *out_group = TLS_NAMED_GROUP_MLKEM512; return 1;
    }
    if(TLSCURL_STR_CASE_EQ(token, "mlkem768") || TLSCURL_STR_CASE_EQ(token, "ml-kem-768")) {
        *out_group = TLS_NAMED_GROUP_MLKEM768; return 1;
    }
    if(TLSCURL_STR_CASE_EQ(token, "mlkem1024") || TLSCURL_STR_CASE_EQ(token, "ml-kem-1024")) {
        *out_group = TLS_NAMED_GROUP_MLKEM1024; return 1;
    }
    if(TLSCURL_STR_CASE_EQ(token, "x25519_mlkem512") || TLSCURL_STR_CASE_EQ(token, "x25519mlkem512")) {
        *out_group = TLS_NAMED_GROUP_X25519_MLKEM512; return 1;
    }
    if(TLSCURL_STR_CASE_EQ(token, "x25519_mlkem768") || TLSCURL_STR_CASE_EQ(token, "x25519mlkem768")) {
        *out_group = TLS_NAMED_GROUP_X25519_MLKEM768; return 1;
    }
    if(TLSCURL_STR_CASE_EQ(token, "x25519_mlkem1024") || TLSCURL_STR_CASE_EQ(token, "x25519mlkem1024")) {
        *out_group = TLS_NAMED_GROUP_X25519_MLKEM1024; return 1;
    }
#if NOXTLS_FEATURE_TLS13_ECDHE_MLKEM
    if(TLSCURL_STR_CASE_EQ(token, "secp256r1_mlkem768") || TLSCURL_STR_CASE_EQ(token, "secp256r1mlkem768")) {
        *out_group = TLS_NAMED_GROUP_SECP256R1_MLKEM768; return 1;
    }
    if(TLSCURL_STR_CASE_EQ(token, "secp384r1_mlkem1024") || TLSCURL_STR_CASE_EQ(token, "secp384r1mlkem1024")) {
        *out_group = TLS_NAMED_GROUP_SECP384R1_MLKEM1024; return 1;
    }
#endif
#endif
    return 0;
}

/**
 * @internal
 * @brief Tlscurl parse group list.
 * @param arg Parameter.
 * @param out_groups Parameter.
 * @param out_count Parameter.
 * @return Status code or result value.
 */
static int tlscurl_parse_group_list(const uint8_t *arg, uint16_t *out_groups, uint32_t *out_count)
{
    const char *p = (const char *)arg;
    uint32_t count = 0U;

    if(arg == NULL || out_groups == NULL || out_count == NULL) {
        return 0;
    }
    while(*p != '\0') {
        const char *start;
        const char *end;
        char token[64];
        size_t len;
        uint16_t grp = 0U;

        while(*p == ' ' || *p == '\t') {
            p++;
        }
        start = p;
        while(*p != '\0' && *p != ',' && *p != ':') {
            p++;
        }
        end = p;
        while(end > start && (end[-1] == ' ' || end[-1] == '\t')) {
            end--;
        }
        len = (size_t)(end - start);
        if(len == 0U || len >= sizeof(token) || count >= TLSCURL_MAX_GROUPS) {
            return 0;
        }
        memcpy(token, start, len);
        token[len] = '\0';
        if(!tlscurl_parse_group_token(token, &grp)) {
            printf("[tlscurl] ERROR: unsupported or unknown group '%s'\n", token);
            return 0;
        }
        out_groups[count++] = grp;
        if(*p == ',' || *p == ':') {
            p++;
            if(*p == '\0') {
                return 0;
            }
        }
    }
    *out_count = count;
    return (count > 0U) ? 1 : 0;
}

/**
 * @internal
 * @brief Tlscurl client identity init.
 * @param id Parameter.
 */
static void tlscurl_client_identity_init(tlscurl_client_identity_t *id)
{
    memset(id, 0, sizeof(*id));
    noxtls_x509_certificate_init(&id->cert);
    noxtls_x509_private_key_init(&id->key_x509);
}

/**
 * @internal
 * @brief Tlscurl client identity free.
 * @param id Parameter.
 */
static void tlscurl_client_identity_free(tlscurl_client_identity_t *id)
{
    if(id == NULL) {
        return;
    }
#if NOXTLS_FEATURE_RSA
    if(id->rsa_loaded) {
        noxtls_rsa_key_free(&id->rsa_key);
    }
#endif
#if NOXTLS_FEATURE_ECC
    if(id->ecc_loaded) {
        noxtls_ecc_key_free(&id->ecc_key);
    }
#endif
    memset(id->ed25519_seed, 0, sizeof(id->ed25519_seed));
    memset(id->ed448_seed, 0, sizeof(id->ed448_seed));
    noxtls_x509_private_key_free(&id->key_x509);
    noxtls_x509_certificate_free(&id->cert);
    memset(id, 0, sizeof(*id));
}

#if NOXTLS_FEATURE_ECC
/**
 * @internal
 * @brief Tlscurl sync ecc pub from cert.
 * @param ecc Parameter.
 * @param cert Parameter.
 */
static void tlscurl_sync_ecc_pub_from_cert(ecc_key_t *ecc, const x509_certificate_t *cert)
{
    void *pub = NULL;
    uint32_t kt = 0U;

    if(ecc == NULL || ecc->curve == NULL || cert == NULL) {
        return;
    }
    if(noxtls_x509_certificate_get_public_key(cert, &pub, &kt) == NOXTLS_RETURN_SUCCESS &&
       pub != NULL && kt == 2U) {
        ecc_key_t *ek = (ecc_key_t *)pub;
        if(ek->curve != NULL && ek->curve->size == ecc->curve->size) {
            memcpy(ecc->Q.x, ek->Q.x, ecc->curve->size);
            memcpy(ecc->Q.y, ek->Q.y, ecc->curve->size);
            ecc->Q.size = ecc->curve->size;
        }
        noxtls_ecc_key_free(ek);
        noxtls_free(pub);
    }
}
#endif

/**
 * @internal
 * @brief Tlscurl load client identity.
 * @param id Parameter.
 * @param cert_file Parameter.
 * @param key_file Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t tlscurl_load_client_identity(tlscurl_client_identity_t *id,
                                                    const uint8_t *cert_file,
                                                    const uint8_t *key_file)
{
    noxtls_return_t rc;

    if(id == NULL || cert_file == NULL || key_file == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    rc = noxtls_x509_certificate_load_file(&id->cert, cert_file);
    if(rc != NOXTLS_RETURN_SUCCESS || id->cert.raw_data == NULL || id->cert.raw_data_len == 0U) {
        printf("[tlscurl] ERROR: failed to load client cert '%s' rc=%d\n", (const char *)cert_file, (int)rc);
        return (rc != NOXTLS_RETURN_SUCCESS) ? rc : NOXTLS_RETURN_BAD_DATA;
    }
    rc = noxtls_x509_private_key_load_file(&id->key_x509, key_file);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("[tlscurl] ERROR: failed to load client key '%s' rc=%d\n", (const char *)key_file, (int)rc);
        return rc;
    }

    if(0) {
    }
#if NOXTLS_FEATURE_RSA
    else if(id->key_x509.key_type == X509_PRIVATE_KEY_RSA) {
        rc = noxtls_x509_private_key_to_rsa_key(&id->key_x509, &id->rsa_key);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        id->rsa_loaded = 1;
    }
#endif
#if NOXTLS_FEATURE_ECC
    else if(id->key_x509.key_type == X509_PRIVATE_KEY_ECC) {
        rc = noxtls_x509_private_key_to_ecc_key(&id->key_x509, &id->ecc_key);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        tlscurl_sync_ecc_pub_from_cert(&id->ecc_key, &id->cert);
        id->ecc_loaded = 1;
    }
#endif
#if NOXTLS_FEATURE_ED25519
    else if(id->key_x509.key_type == X509_PRIVATE_KEY_ED25519) {
        uint32_t seed_len = 0U;
        const uint8_t *seed = noxtls_x509_private_key_get_eddsa_seed(&id->key_x509, &seed_len);
        if(seed == NULL || seed_len != sizeof(id->ed25519_seed)) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        memcpy(id->ed25519_seed, seed, sizeof(id->ed25519_seed));
        id->ed25519_loaded = 1;
    }
#endif
#if NOXTLS_FEATURE_ED448
    else if(id->key_x509.key_type == X509_PRIVATE_KEY_ED448) {
        uint32_t seed_len = 0U;
        const uint8_t *seed = noxtls_x509_private_key_get_eddsa_seed(&id->key_x509, &seed_len);
        if(seed == NULL || seed_len != sizeof(id->ed448_seed)) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        memcpy(id->ed448_seed, seed, sizeof(id->ed448_seed));
        id->ed448_loaded = 1;
    }
#endif
#if NOXTLS_FEATURE_ML_DSA
    else if(id->key_x509.key_type == X509_PRIVATE_KEY_ML_DSA) {
        uint32_t sk_len = 0U;
        uint32_t param = 0U;
        const uint8_t *sk = noxtls_x509_private_key_get_pqc_secret(&id->key_x509, &sk_len, &param);
        if(sk == NULL || sk_len == 0U) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        id->mldsa_sk = sk;
        id->mldsa_param = (noxtls_mldsa_param_t)param;
        id->mldsa_loaded = 1;
    }
#endif
    else {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    id->loaded = 1;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @internal
 * @brief Tlscurl apply client identity tls13.
 * @param ctx Parameter.
 * @param id Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t tlscurl_apply_client_identity_tls13(tls13_context_t *ctx,
                                                           tlscurl_client_identity_t *id)
{
    if(ctx == NULL || id == NULL || !id->loaded) {
        return NOXTLS_RETURN_SUCCESS;
    }
#if NOXTLS_FEATURE_RSA
    if(id->rsa_loaded) {
        return noxtls_tls13_set_client_cert(ctx, id->cert.raw_data, id->cert.raw_data_len, &id->rsa_key);
    }
#endif
#if NOXTLS_FEATURE_ECC
    if(id->ecc_loaded) {
        return noxtls_tls13_set_client_cert_ecdsa(ctx, id->cert.raw_data, id->cert.raw_data_len, &id->ecc_key);
    }
#endif
#if NOXTLS_FEATURE_ED25519
    if(id->ed25519_loaded) {
        return noxtls_tls13_set_client_cert_ed25519(ctx, id->cert.raw_data, id->cert.raw_data_len, id->ed25519_seed);
    }
#endif
#if NOXTLS_FEATURE_ED448
    if(id->ed448_loaded) {
        return noxtls_tls13_set_client_cert_ed448(ctx, id->cert.raw_data, id->cert.raw_data_len, id->ed448_seed);
    }
#endif
#if NOXTLS_FEATURE_ML_DSA
    if(id->mldsa_loaded) {
        return tls13_set_client_cert_mldsa(ctx, id->cert.raw_data, id->cert.raw_data_len,
                                           id->mldsa_param, id->mldsa_sk);
    }
#endif
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

/**
 * @internal
 * @brief Tlscurl apply client identity tls12.
 * @param ctx Parameter.
 * @param id Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t tlscurl_apply_client_identity_tls12(tls12_context_t *ctx,
                                                           tlscurl_client_identity_t *id)
{
    if(ctx == NULL || id == NULL || !id->loaded) {
        return NOXTLS_RETURN_SUCCESS;
    }
#if NOXTLS_FEATURE_RSA
    if(id->rsa_loaded) {
        return noxtls_tls12_set_client_cert_rsa(ctx, id->cert.raw_data, id->cert.raw_data_len, &id->rsa_key);
    }
#endif
#if NOXTLS_FEATURE_ECC
    if(id->ecc_loaded) {
        return noxtls_tls12_set_client_cert_ecdsa(ctx, id->cert.raw_data, id->cert.raw_data_len, &id->ecc_key);
    }
#endif
    printf("[tlscurl] WARNING: client key type only supported in TLS 1.3\n");
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @internal
 * @brief Tlscurl format pubkey type.
 * @param cert Parameter.
 * @param out Parameter.
 * @param out_len Parameter.
 */
static void tlscurl_format_pubkey_type(const x509_certificate_t *cert, char *out, size_t out_len)
{
    if(cert == NULL || out == NULL || out_len == 0U) {
        return;
    }
    if(cert->has_ed25519) {
        snprintf(out, out_len, "Ed25519");
    } else if(cert->has_ed448) {
        snprintf(out, out_len, "Ed448");
    } else if(cert->has_mldsa) {
        snprintf(out, out_len, "ML-DSA");
    } else if(cert->has_mlkem) {
        snprintf(out, out_len, "ML-KEM");
    } else if(cert->has_slhdsa) {
        snprintf(out, out_len, "SLH-DSA");
    } else if(cert->has_falcon) {
        snprintf(out, out_len, "FALCON");
    } else if(cert->rsa_modulus != NULL && cert->rsa_modulus_len > 0U) {
        const uint8_t *m = cert->rsa_modulus;
        uint32_t mlen = cert->rsa_modulus_len;
        while(mlen > 0U && *m == 0U) {
            m++;
            mlen--;
        }
        snprintf(out, out_len, "RSA (%u bits)", (unsigned)(mlen * 8U));
    } else if(cert->ecc_public_key != NULL && cert->ecc_public_key_len > 0U) {
        uint32_t bits = 0U;
        if(cert->ecc_public_key_len == 65U) {
            bits = 256U;
        } else if(cert->ecc_public_key_len == 97U) {
            bits = 384U;
        } else if(cert->ecc_public_key_len == 133U) {
            bits = 521U;
        }
        if(bits > 0U) {
            snprintf(out, out_len, "ECDSA (P-%u)", (unsigned)bits);
        } else {
            snprintf(out, out_len, "ECDSA");
        }
    } else {
        snprintf(out, out_len, "Unknown");
    }
}

/**
 * @internal
 * @brief Tlscurl print one cert.
 * @param index Parameter.
 * @param der Parameter.
 * @param der_len Parameter.
 */
static void tlscurl_print_one_cert(uint32_t index, const uint8_t *der, uint32_t der_len)
{
    x509_certificate_t cert;
    uint8_t subject[256];
    uint8_t issuer[256];
    const uint8_t *nb_raw = NULL;
    const uint8_t *na_raw = NULL;
    uint32_t nb_len = 0U;
    uint32_t na_len = 0U;
    uint8_t nb_str[32];
    uint8_t na_str[32];
    char pk_type[64];
    uint32_t b64_cap;
    uint8_t *b64_buf;

    if(der == NULL || der_len == 0U) {
        return;
    }
    noxtls_x509_certificate_init(&cert);
    if(noxtls_x509_certificate_parse_der_nocopy(&cert, der, der_len) == NOXTLS_RETURN_SUCCESS) {
        subject[0] = '\0';
        issuer[0] = '\0';
        nb_str[0] = '\0';
        na_str[0] = '\0';
        (void)noxtls_x509_certificate_get_subject_dn(&cert, subject, (uint32_t)sizeof(subject));
        (void)noxtls_x509_certificate_get_issuer_dn(&cert, issuer, (uint32_t)sizeof(issuer));
        if(noxtls_x509_certificate_get_validity_raw(&cert, &nb_raw, &nb_len, &na_raw, &na_len) == NOXTLS_RETURN_SUCCESS) {
            if(nb_raw != NULL && nb_len > 0U) {
                (void)noxtls_x509_parse_time(nb_raw, nb_len, nb_str, (uint32_t)sizeof(nb_str));
            }
            if(na_raw != NULL && na_len > 0U) {
                (void)noxtls_x509_parse_time(na_raw, na_len, na_str, (uint32_t)sizeof(na_str));
            }
        }
        tlscurl_format_pubkey_type(&cert, pk_type, sizeof(pk_type));
        printf(" %u s:%s\n", (unsigned)index, (const char *)subject);
        printf("   i:%s\n", (const char *)issuer);
        printf("   v:NotBefore: %s; NotAfter: %s\n",
               nb_str[0] ? (const char *)nb_str : "n/a",
               na_str[0] ? (const char *)na_str : "n/a");
        printf("   a:PKEY: %s\n", pk_type);
    } else {
        printf(" %u (unable to parse peer certificate DER, %u bytes)\n", (unsigned)index, (unsigned)der_len);
    }
    noxtls_x509_certificate_free(&cert);

    b64_cap = ((der_len + 2U) / 3U) * 4U + 4U;
    b64_buf = (uint8_t *)malloc((size_t)b64_cap);
    if(b64_buf != NULL) {
        int32_t b64_len = noxtls_base64_encode_ex(der, der_len, b64_buf, b64_cap);
        if(b64_len > 0) {
            int32_t off = 0;
            printf("-----BEGIN CERTIFICATE-----\n");
            while(off < b64_len) {
                int32_t chunk = (b64_len - off > 64) ? 64 : (b64_len - off);
                printf("%.*s\n", (int)chunk, (const char *)(b64_buf + off));
                off += chunk;
            }
            printf("-----END CERTIFICATE-----\n");
        }
        free(b64_buf);
    }
}

/**
 * @internal
 * @brief Tlscurl show peer certs.
 * @param active Parameter.
 * @param tls12 Parameter.
 * @param tls13 Parameter.
 */
static void tlscurl_show_peer_certs(tlscurl_active_tls_t active,
                                    const tls12_context_t *tls12,
                                    const tls13_context_t *tls13)
{
    const uint8_t *leaf = NULL;
    uint32_t leaf_len = 0U;
    const uint8_t **chain = NULL;
    const uint32_t *chain_lens = NULL;
    uint32_t chain_count = 0U;
    uint32_t idx = 0U;

    if(active == TLSCURL_ACTIVE_TLS13 && tls13 != NULL) {
        leaf = tls13->server_cert;
        leaf_len = tls13->server_cert_len;
        chain = tls13->server_cert_chain;
        chain_lens = tls13->server_cert_chain_len;
        chain_count = tls13->server_cert_chain_count;
    } else if(active == TLSCURL_ACTIVE_TLS12 && tls12 != NULL) {
        leaf = tls12->server_cert;
        leaf_len = tls12->server_cert_len;
        chain = tls12->server_cert_chain;
        chain_lens = tls12->server_cert_chain_len;
        chain_count = tls12->server_cert_chain_count;
    }
    printf("---\nCertificate chain\n");
    if(leaf != NULL && leaf_len > 0U) {
        tlscurl_print_one_cert(idx++, leaf, leaf_len);
    }
    if(chain != NULL && chain_lens != NULL) {
        uint32_t i;
        for(i = 0U; i < chain_count; i++) {
            tlscurl_print_one_cert(idx++, chain[i], chain_lens[i]);
        }
    }
    printf("---\n");
}

/**
 * @internal
 * @brief Parse command line into tlscurl_config_t.
 * @param argc argc from main.
 * @param argv argv from main.
 * @param cfg Output configuration.
 * @return 1 on success, 0 on usage error.
 */
static int tlscurl_parse_cli(int argc, uint8_t **argv, tlscurl_config_t *cfg)
{
    int i;

    if(cfg == NULL || argc < 2 || argv == NULL) {
        return 0;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->tls_mode = TLS_MODE_AUTO;
    cfg->method = (const uint8_t *)"GET";
    for(i = 1; i < argc; i++) {
        const uint8_t *a;

        a = argv[i];
        if(noxtls_u8_strcmp(a, "-h") == 0 || noxtls_u8_strcmp(a, "--help") == 0) {
            return 0;
        }
        if(noxtls_u8_strcmp(a, "-v") == 0 || noxtls_u8_strcmp(a, "--verbose") == 0) {
            cfg->verbose++;
            continue;
        }
        if(noxtls_u8_strcmp(a, "-vv") == 0) {
            cfg->verbose += 2;
            continue;
        }
        if((noxtls_u8_strcmp(a, "-X") == 0 || noxtls_u8_strcmp(a, "--method") == 0) && i + 1 < argc) {
            cfg->method = argv[i + 1];
            i++;
            continue;
        }
        if(noxtls_u8_strncmp(a, "--method=", 9) == 0) {
            cfg->method = a + 9;
            continue;
        }
        if((noxtls_u8_strcmp(a, "-H") == 0 || noxtls_u8_strcmp(a, "--header") == 0) && i + 1 < argc) {
            if(tlscurl_headers_add(&cfg->headers, argv[i + 1]) != 0) {
                return 0;
            }
            i++;
            continue;
        }
        if(noxtls_u8_strncmp(a, "--header=", 9) == 0) {
            if(tlscurl_headers_add(&cfg->headers, a + 9) != 0) {
                return 0;
            }
            continue;
        }
        if((noxtls_u8_strcmp(a, "-d") == 0 || noxtls_u8_strcmp(a, "--data") == 0) && i + 1 < argc) {
            cfg->data_arg = argv[i + 1];
            i++;
            continue;
        }
        if(noxtls_u8_strncmp(a, "--data=", 7) == 0) {
            cfg->data_arg = a + 7;
            continue;
        }
        if(noxtls_u8_strcmp(a, "--data-file") == 0 && i + 1 < argc) {
            cfg->data_file = argv[i + 1];
            i++;
            continue;
        }
        if(noxtls_u8_strncmp(a, "--data-file=", 12) == 0) {
            cfg->data_file = a + 12;
            continue;
        }
        if((noxtls_u8_strcmp(a, "-o") == 0 || noxtls_u8_strcmp(a, "--output") == 0) && i + 1 < argc) {
            cfg->output_path = argv[i + 1];
            i++;
            continue;
        }
        if(noxtls_u8_strncmp(a, "--output=", 9) == 0) {
            cfg->output_path = a + 9;
            continue;
        }
        if(noxtls_u8_strcmp(a, "--ca") == 0 && i + 1 < argc) {
            cfg->ca_file = argv[i + 1];
            i++;
            continue;
        }
        if(noxtls_u8_strncmp(a, "--ca=", 5) == 0) {
            cfg->ca_file = a + 5;
            continue;
        }
        if(noxtls_u8_strcmp(a, "--crl") == 0 && i + 1 < argc) {
            cfg->crl_file = argv[i + 1];
            i++;
            continue;
        }
        if(noxtls_u8_strncmp(a, "--crl=", 6) == 0) {
            cfg->crl_file = a + 6;
            continue;
        }
        if(noxtls_u8_strcmp(a, "--pin-sha256") == 0 && i + 1 < argc) {
            cfg->pin_sha256 = argv[i + 1];
            i++;
            continue;
        }
        if(noxtls_u8_strncmp(a, "--pin-sha256=", 13) == 0) {
            cfg->pin_sha256 = a + 13;
            continue;
        }
        if((noxtls_u8_strcmp(a, (const uint8_t *)"--cert") == 0 ||
            noxtls_u8_strcmp(a, (const uint8_t *)"-cert") == 0) && i + 1 < argc) {
            cfg->cert_file = argv[i + 1];
            i++;
            continue;
        }
        if(noxtls_u8_strncmp(a, (const uint8_t *)"--cert=", 7) == 0) {
            cfg->cert_file = a + 7;
            continue;
        }
        if((noxtls_u8_strcmp(a, (const uint8_t *)"--key") == 0 ||
            noxtls_u8_strcmp(a, (const uint8_t *)"-key") == 0) && i + 1 < argc) {
            cfg->key_file = argv[i + 1];
            i++;
            continue;
        }
        if(noxtls_u8_strncmp(a, (const uint8_t *)"--key=", 6) == 0) {
            cfg->key_file = a + 6;
            continue;
        }
        if((noxtls_u8_strcmp(a, (const uint8_t *)"--sni") == 0 ||
            noxtls_u8_strcmp(a, (const uint8_t *)"-servername") == 0) && i + 1 < argc) {
            cfg->sni_override = argv[i + 1];
            i++;
            continue;
        }
        if(noxtls_u8_strncmp(a, (const uint8_t *)"--sni=", 6) == 0) {
            cfg->sni_override = a + 6;
            continue;
        }
        if((noxtls_u8_strcmp(a, (const uint8_t *)"--groups") == 0 ||
            noxtls_u8_strcmp(a, (const uint8_t *)"-groups") == 0) && i + 1 < argc) {
            cfg->groups_arg = argv[i + 1];
            i++;
            continue;
        }
        if(noxtls_u8_strncmp(a, (const uint8_t *)"--groups=", 9) == 0) {
            cfg->groups_arg = a + 9;
            continue;
        }
        if(noxtls_u8_strcmp(a, (const uint8_t *)"--showcerts") == 0 ||
           noxtls_u8_strcmp(a, (const uint8_t *)"-showcerts") == 0) {
            cfg->show_certs = 1U;
            continue;
        }
        if(noxtls_u8_strcmp(a, (const uint8_t *)"--alpn") == 0 && i + 1 < argc) {
            cfg->alpn = argv[i + 1];
            i++;
            continue;
        }
        if(noxtls_u8_strncmp(a, (const uint8_t *)"--alpn=", 7) == 0) {
            cfg->alpn = a + 7;
            continue;
        }
        if(noxtls_u8_strcmp(a, "--keylog") == 0 && i + 1 < argc) {
            cfg->keylog_path = argv[i + 1];
            i++;
            continue;
        }
        if(noxtls_u8_strncmp(a, "--keylog=", 9) == 0) {
            cfg->keylog_path = a + 9;
            continue;
        }
        if(noxtls_u8_strcmp(a, "--tlsdump") == 0 && i + 1 < argc) {
            cfg->tlsdump_path = argv[i + 1];
            i++;
            continue;
        }
        if(noxtls_u8_strncmp(a, "--tlsdump=", 10) == 0) {
            cfg->tlsdump_path = a + 10;
            continue;
        }
        if(noxtls_u8_strcmp(a, (const uint8_t *)"--tls12") == 0 ||
           noxtls_u8_strcmp(a, (const uint8_t *)"--tlsv1.2") == 0) {
            cfg->tls_mode = TLS_MODE_1_2;
            continue;
        }
        if(noxtls_u8_strcmp(a, (const uint8_t *)"--tls13") == 0 ||
           noxtls_u8_strcmp(a, (const uint8_t *)"--tlsv1.3") == 0) {
            cfg->tls_mode = TLS_MODE_1_3;
            continue;
        }
        if(noxtls_u8_strcmp(a, (const uint8_t *)"--auto") == 0) {
            cfg->tls_mode = TLS_MODE_AUTO;
            continue;
        }
        if(noxtls_u8_strcmp(a, "--prefer-chacha") == 0) {
            cfg->prefer_chacha = 1U;
            continue;
        }
        if(noxtls_u8_strcmp(a, "--strict-hostname") == 0) {
            cfg->strict_hostname = 1U;
            continue;
        }
        if(a[0] == '-') {
            return 0;
        }
        if(cfg->url != NULL) {
            return 0;
        }
        cfg->url = a;
    }
    if(cfg->url == NULL) {
        return 0;
    }
    if(cfg->data_arg != NULL && cfg->data_file != NULL) {
        return 0;
    }
    if((cfg->cert_file != NULL && cfg->key_file == NULL) ||
       (cfg->cert_file == NULL && cfg->key_file != NULL)) {
        printf("[tlscurl] ERROR: --cert and --key must be provided together\n");
        return 0;
    }
    return 1;
}

/**
 * @internal
 * @brief Build and send HTTP/1.1 request over active TLS session.
 * @param active Active TLS mode.
 * @param tls12 TLS 1.2 context (if active).
 * @param tls13 TLS 1.3 context (if active).
 * @param method HTTP method string.
 * @param path Request path.
 * @param host Host for Host header.
 * @param port TCP port (for Host header when non-443).
 * @param hdr Custom headers.
 * @param body Optional body bytes.
 * @param body_len Body length (may be 0).
 * @return NOXTLS_RETURN_SUCCESS or error from send.
 */
static noxtls_return_t tlscurl_send_http(tlscurl_active_tls_t active, tls12_context_t *tls12,
                                         tls13_context_t *tls13, const uint8_t *method, const uint8_t *path,
                                         const uint8_t *host, uint16_t port, const tlscurl_headers_t *hdr,
                                         const uint8_t *body, uint32_t body_len)
{
    uint8_t *req;
    size_t cap;
    size_t pos;
    uint32_t hi;
    int n;
    noxtls_return_t rc;

    if(method == NULL || path == NULL || host == NULL || hdr == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    cap = (size_t)TLSCURL_REQUEST_BUILD_MAX;
    if(body_len > (uint32_t)(cap / 2U)) {
        cap = (size_t)body_len + (size_t)TLSCURL_REQUEST_BUILD_MAX;
    }
    req = (uint8_t *)malloc(cap);
    if(req == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    pos = 0;
    n = snprintf(req + pos, cap - pos, "%s %s HTTP/1.1\r\n", method, path);
    if(n < 0 || (size_t)n >= cap - pos) {
        free(req);
        return NOXTLS_RETURN_FAILED;
    }
    pos += (size_t)n;
    if(tlscurl_headers_has_host(hdr) == 0) {
        int is_ipv6 = (strchr((const char *)host, ':') != NULL);
        if(port != (uint16_t)TLSCURL_DEFAULT_HTTPS_PORT) {
            n = snprintf((char *)(req + pos), cap - pos, "Host: %s%s%s:%u\r\n",
                         is_ipv6 ? "[" : "", (const char *)host, is_ipv6 ? "]" : "", (unsigned)port);
        } else {
            n = snprintf((char *)(req + pos), cap - pos, "Host: %s%s%s\r\n",
                         is_ipv6 ? "[" : "", (const char *)host, is_ipv6 ? "]" : "");
        }
        if(n < 0 || (size_t)n >= cap - pos) {
            free(req);
            return NOXTLS_RETURN_FAILED;
        }
        pos += (size_t)n;
    }
    n = snprintf(req + pos, cap - pos,
                   "User-Agent: NoxTLS-tlscurl/0.1\r\n"
                   "Accept: */*\r\n"
                   "Accept-Encoding: identity\r\n"
                   "Connection: close\r\n");
    if(n < 0 || (size_t)n >= cap - pos) {
        free(req);
        return NOXTLS_RETURN_FAILED;
    }
    pos += (size_t)n;
    for(hi = 0; hi < hdr->count; hi++) {
        size_t ln;

        ln = noxtls_u8_strlen(hdr->entries[hi].line);
        if(pos + ln + 2U >= cap) {
            free(req);
            return NOXTLS_RETURN_FAILED;
        }
        memcpy(req + pos, hdr->entries[hi].line, ln);
        pos += ln;
        req[pos++] = '\r';
        req[pos++] = '\n';
    }
    if(body != NULL && body_len > 0U) {
        n = snprintf(req + pos, cap - pos, "Content-Length: %u\r\n", (unsigned)body_len);
        if(n < 0 || (size_t)n >= cap - pos) {
            free(req);
            return NOXTLS_RETURN_FAILED;
        }
        pos += (size_t)n;
    }
    if(pos + 2U >= cap) {
        free(req);
        return NOXTLS_RETURN_FAILED;
    }
    req[pos++] = '\r';
    req[pos++] = '\n';
    if(body != NULL && body_len > 0U) {
        if(pos + (size_t)body_len > cap) {
            free(req);
            return NOXTLS_RETURN_FAILED;
        }
        memcpy(req + pos, body, (size_t)body_len);
        pos += (size_t)body_len;
    }
    if(active == TLSCURL_ACTIVE_TLS13) {
        rc = noxtls_tls13_send(tls13, (const uint8_t *)req, (uint32_t)pos);
    } else if(active == TLSCURL_ACTIVE_TLS12) {
        rc = noxtls_tls12_send(tls12, (const uint8_t *)req, (uint32_t)pos);
    } else {
        rc = NOXTLS_RETURN_FAILED;
    }
    free(req);
    return rc;
}

/**
 * @brief Application entry: HTTPS request with TLS diagnostics.
 * @param argc Argument count.
 * @param argv Argument vector.
 * @return 0 on success, non-zero on error.
 */
int main(int argc, char **argv)
{
    tlscurl_config_t cfg;
    uint8_t host[TLSCURL_HOST_MAX];
    uint8_t path[TLSCURL_PATH_MAX];
    uint16_t port;
    socket_t sock;
    tlscurl_conn_t conn;
    tls12_context_t tls12_ctx;
    uint8_t alpn_bufs[TLSCURL_MAX_ALPN_PROTOCOLS][TLSCURL_MAX_ALPN_PROTOCOL_LEN];
    const uint8_t *alpn_list[TLSCURL_MAX_ALPN_PROTOCOLS];
    uint32_t alpn_count = 0U;
    uint16_t groups[TLSCURL_MAX_GROUPS];
    uint32_t group_count = 0U;
    tlscurl_client_identity_t client_id;
    const uint8_t *sni_use = NULL;
    tls13_context_t tls13_ctx;
    tlscurl_active_tls_t active;
    int trust_configured;
    noxtls_return_t rc;
    FILE *out_fp;
    uint8_t *body_buf;
    uint32_t body_len;
    const uint8_t *ca_use;
    noxtls_x509_crl_t verify_crl;
    int verify_crl_loaded;
    int transfer_failed = 0;

#ifdef _WIN32
    {
        WSADATA wsa;

        if(WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            printf("[tlscurl] ERROR: WSAStartup failed\n");
            return 1;
        }
    }
#endif
    body_buf = NULL;
    body_len = 0;
    trust_configured = 0;
    sock = INVALID_SOCKET;
    active = TLSCURL_ACTIVE_NONE;
    memset(&tls12_ctx, 0, sizeof(tls12_ctx));
    memset(&tls13_ctx, 0, sizeof(tls13_ctx));
    tlscurl_client_identity_init(&client_id);
    out_fp = stdout;
    noxtls_x509_crl_init(&verify_crl);
    verify_crl_loaded = 0;

    if(argc >= 2 && argv[1] != NULL &&
       (noxtls_u8_strcmp(argv[1], "-h") == 0 || noxtls_u8_strcmp(argv[1], "--help") == 0)) {
        tlscurl_print_usage((argc > 0 && argv[0] != NULL) ? argv[0] : "tlscurl");
#ifdef _WIN32
        WSACleanup();
#endif
        return 0;
    }

    /* The C runtime passes char strings; the CLI parser takes uint8_t text
     * like the NoxTLS API (same representation). */
    if(tlscurl_parse_cli(argc, (uint8_t **)argv, &cfg) == 0) {
        tlscurl_print_usage((argc > 0 && argv != NULL) ? argv[0] : "tlscurl");
#ifdef _WIN32
        WSACleanup();
#endif
        return 1;
    }
    if(cfg.verbose >= 1) {
        tlscurl_print_platform();
        tlscurl_print_build_features();
    }
    if(cfg.keylog_path != NULL && cfg.keylog_path[0] != '\0') {
        noxtls_tls13_set_keylog_file(cfg.keylog_path);
    }
    if(getenv("SSLKEYLOGFILE") != NULL && (cfg.keylog_path == NULL || cfg.keylog_path[0] == '\0')) {
        noxtls_tls13_set_keylog_file(getenv("SSLKEYLOGFILE"));
    }
    if(cfg.tlsdump_path != NULL && cfg.tlsdump_path[0] != '\0') {
        noxtls_tls_set_record_dump_file(cfg.tlsdump_path);
    }
    if(cfg.strict_hostname != 0U) {
        noxtls_x509_set_hostname_wildcard_matching(0);
    } else {
        noxtls_x509_set_hostname_wildcard_matching(1);
    }
    if(tlscurl_parse_url(cfg.url, host, sizeof(host), path, sizeof(path), &port) != 0) {
        printf("[tlscurl] ERROR: invalid URL\n");
#ifdef _WIN32
        WSACleanup();
#endif
        return 1;
    }
    if(cfg.alpn != NULL) {
        if(!tlscurl_parse_alpn_list(cfg.alpn, alpn_bufs, alpn_list, &alpn_count)) {
            printf("[tlscurl] ERROR: invalid --alpn list\n");
#ifdef _WIN32
            WSACleanup();
#endif
            return 1;
        }
    }
    if(cfg.groups_arg != NULL) {
        if(!tlscurl_parse_group_list(cfg.groups_arg, groups, &group_count)) {
#ifdef _WIN32
            WSACleanup();
#endif
            return 1;
        }
    }
    if(cfg.cert_file != NULL && cfg.key_file != NULL) {
        rc = tlscurl_load_client_identity(&client_id, cfg.cert_file, cfg.key_file);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            tlscurl_client_identity_free(&client_id);
#ifdef _WIN32
            WSACleanup();
#endif
            return 1;
        }
    }
    sni_use = (cfg.sni_override != NULL && cfg.sni_override[0] != '\0') ? cfg.sni_override : host;
    ca_use = cfg.ca_file;
    if(ca_use == NULL) {
        if(noxtls_u8_strcmp(host, (const uint8_t *)"localhost") == 0 ||
           noxtls_u8_strcmp(host, (const uint8_t *)"127.0.0.1") == 0 ||
           noxtls_u8_strcmp(host, (const uint8_t *)"::1") == 0) {
            ca_use = (const uint8_t *)"server.crt";
        }
    }
    if(ca_use == NULL) {
        printf("[tlscurl] ERROR: no trust anchor; use --ca <pem|der> (or localhost with server.crt)\n");
#ifdef _WIN32
        WSACleanup();
#endif
        return 1;
    }
    noxtls_cert_verify_failure_clear();
    rc = tlscurl_configure_trust_store(ca_use);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("[tlscurl] ERROR: trust store load failed rc=%d path=%s\n", (int)rc, ca_use);
        tlscurl_print_tls_error("trust_store", rc);
#ifdef _WIN32
        WSACleanup();
#endif
        return 1;
    }
    trust_configured = 1;
    /* Trust store snapshot lives in library heap; release CA bundle parse buffers. */
    app_workspace_reset();

    if(cfg.data_file != NULL) {
        body_buf = tlscurl_read_file_binary(cfg.data_file, &body_len);
        if(body_buf == NULL) {
            printf("[tlscurl] ERROR: cannot read --data-file (missing, too large, or read error)\n");
            if(trust_configured != 0) {
                noxtls_x509_trust_store_clear();
            }
#ifdef _WIN32
            WSACleanup();
#endif
            return 1;
        }
    } else if(cfg.data_arg != NULL) {
        size_t dl;

        dl = noxtls_u8_strlen(cfg.data_arg);
        if(dl > (size_t)TLSCURL_DATA_ARG_MAX) {
            printf("[tlscurl] ERROR: --data string too long (max %u)\n", (unsigned)TLSCURL_DATA_ARG_MAX);
            if(trust_configured != 0) {
                noxtls_x509_trust_store_clear();
            }
#ifdef _WIN32
            WSACleanup();
#endif
            return 1;
        }
        body_buf = (uint8_t *)malloc(dl + 1U);
        if(body_buf == NULL) {
            printf("[tlscurl] ERROR: out of memory for body\n");
            if(trust_configured != 0) {
                noxtls_x509_trust_store_clear();
            }
#ifdef _WIN32
            WSACleanup();
#endif
            return 1;
        }
        memcpy(body_buf, cfg.data_arg, dl + 1U);
        body_len = (uint32_t)dl;
    }

    if(tlscurl_open_output(cfg.output_path, &out_fp) != 0) {
        printf("[tlscurl] ERROR: cannot open --output file\n");
        free(body_buf);
        if(trust_configured != 0) {
            noxtls_x509_trust_store_clear();
        }
#ifdef _WIN32
        WSACleanup();
#endif
        return 1;
    }

    printf("[tlscurl] connect %s:%u path=%s tls_mode=%d\n", host, (unsigned)port, path, (int)cfg.tls_mode);
    if(tlscurl_connect_tcp(host, port, &sock) != 0) {
        printf("[tlscurl] ERROR: TCP connect failed sock_err=%d\n", TLSCURL_SOCKERR());
        free(body_buf);
        if(out_fp != stdout) {
            fclose(out_fp);
        }
        if(trust_configured != 0) {
            noxtls_x509_trust_store_clear();
        }
#ifdef _WIN32
        WSACleanup();
#endif
        return 1;
    }
    conn.sock = sock;

    if(cfg.crl_file != NULL && cfg.crl_file[0] != '\0') {
        rc = noxtls_x509_crl_load_file(&verify_crl, cfg.crl_file);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("[tlscurl] ERROR: CRL load failed rc=%d path=%s\n", (int)rc, cfg.crl_file);
            tlscurl_print_tls_error("crl_load", rc);
            CLOSESOCK(sock);
            free(body_buf);
            if(out_fp != stdout) {
                fclose(out_fp);
            }
            if(trust_configured != 0) {
                noxtls_x509_trust_store_clear();
            }
#ifdef _WIN32
            WSACleanup();
#endif
            return 1;
        }
        verify_crl_loaded = 1;
    }

    if(cfg.tls_mode == TLS_MODE_1_3 || cfg.tls_mode == TLS_MODE_AUTO) {
        rc = noxtls_tls13_context_init(&tls13_ctx, TLS_ROLE_CLIENT);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("[tlscurl] ERROR: tls13_context_init rc=%d\n", (int)rc);
            CLOSESOCK(sock);
            free(body_buf);
            if(out_fp != stdout) {
                fclose(out_fp);
            }
            if(verify_crl_loaded != 0) {
                noxtls_x509_crl_free(&verify_crl);
            }
            if(trust_configured != 0) {
                noxtls_x509_trust_store_clear();
            }
#ifdef _WIN32
            WSACleanup();
#endif
            return 1;
        }
        tls13_ctx.server_name = sni_use;
        tls13_ctx.server_name_len = (uint16_t)noxtls_u8_strlen(sni_use);
        noxtls_tls13_set_verify_crl(&tls13_ctx, verify_crl_loaded ? &verify_crl : NULL);
        if(alpn_count > 0U) {
            if(noxtls_tls13_set_client_alpn_protocols(&tls13_ctx, alpn_list, alpn_count) != NOXTLS_RETURN_SUCCESS) {
                printf("[tlscurl] ERROR: invalid --alpn value\n");
            }
        }
        if(group_count > 0U) {
            noxtls_tls13_set_client_supported_groups(&tls13_ctx, groups, group_count);
        }
        if(client_id.loaded) {
            rc = tlscurl_apply_client_identity_tls13(&tls13_ctx, &client_id);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                printf("[tlscurl] ERROR: client cert setup failed (tls13) rc=%d\n", (int)rc);
                noxtls_tls13_context_free(&tls13_ctx);
                CLOSESOCK(sock);
                tlscurl_client_identity_free(&client_id);
                free(body_buf);
                if(out_fp != stdout) {
                    fclose(out_fp);
                }
                if(verify_crl_loaded != 0) {
                    noxtls_x509_crl_free(&verify_crl);
                }
                if(trust_configured != 0) {
                    noxtls_x509_trust_store_clear();
                }
#ifdef _WIN32
                WSACleanup();
#endif
                return 1;
            }
        }
        if(cfg.prefer_chacha != 0U) {
            tls13_ctx.prefer_chacha20 = 1U;
        }
        rc = noxtls_tls_set_io_callbacks(&tls13_ctx.base.base, tlscurl_send_cb, tlscurl_recv_cb, &conn);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("[tlscurl] ERROR: set_io_callbacks tls13 rc=%d\n", (int)rc);
            noxtls_tls13_context_free(&tls13_ctx);
            CLOSESOCK(sock);
            free(body_buf);
            if(out_fp != stdout) {
                fclose(out_fp);
            }
            if(verify_crl_loaded != 0) {
                noxtls_x509_crl_free(&verify_crl);
            }
            if(trust_configured != 0) {
                noxtls_x509_trust_store_clear();
            }
#ifdef _WIN32
            WSACleanup();
#endif
            return 1;
        }
        noxtls_cert_verify_failure_clear();
        rc = noxtls_tls13_connect(&tls13_ctx);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("[tlscurl] WARNING: TLS 1.3 handshake failed rc=%d\n", (int)rc);
            tlscurl_print_tls_error("tls13_connect", rc);
            noxtls_tls13_context_free(&tls13_ctx);
            if(cfg.tls_mode == TLS_MODE_1_3) {
                CLOSESOCK(sock);
                tlscurl_client_identity_free(&client_id);
                free(body_buf);
                if(out_fp != stdout) {
                    fclose(out_fp);
                }
                if(verify_crl_loaded != 0) {
                    noxtls_x509_crl_free(&verify_crl);
                }
                if(trust_configured != 0) {
                    noxtls_x509_trust_store_clear();
                }
#ifdef _WIN32
                WSACleanup();
#endif
                return 1;
            }
            /* Reconnect TCP on a fresh socket before TLS 1.2 fallback. */
            CLOSESOCK(sock);
            sock = INVALID_SOCKET;
            if(tlscurl_connect_tcp(host, port, &sock) != 0) {
                printf("[tlscurl] ERROR: TCP reconnect failed for TLS 1.2 fallback sock_err=%d\n", TLSCURL_SOCKERR());
                tlscurl_client_identity_free(&client_id);
                free(body_buf);
                if(out_fp != stdout) {
                    fclose(out_fp);
                }
                if(verify_crl_loaded != 0) {
                    noxtls_x509_crl_free(&verify_crl);
                }
                if(trust_configured != 0) {
                    noxtls_x509_trust_store_clear();
                }
#ifdef _WIN32
                WSACleanup();
#endif
                return 1;
            }
            conn.sock = sock;
        } else {
            active = TLSCURL_ACTIVE_TLS13;
        }
    }

    if(active == TLSCURL_ACTIVE_NONE) {
        rc = noxtls_tls12_context_init(&tls12_ctx, TLS_ROLE_CLIENT);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("[tlscurl] ERROR: tls12_context_init rc=%d\n", (int)rc);
            CLOSESOCK(sock);
            tlscurl_client_identity_free(&client_id);
            free(body_buf);
            if(out_fp != stdout) {
                fclose(out_fp);
            }
            if(verify_crl_loaded != 0) {
                noxtls_x509_crl_free(&verify_crl);
            }
            if(trust_configured != 0) {
                noxtls_x509_trust_store_clear();
            }
#ifdef _WIN32
            WSACleanup();
#endif
            return 1;
        }
        tls12_ctx.server_name = sni_use;
        tls12_ctx.server_name_len = (uint16_t)noxtls_u8_strlen(sni_use);
        noxtls_tls12_set_verify_crl(&tls12_ctx, verify_crl_loaded ? &verify_crl : NULL);
        if(alpn_count > 0U) {
            if(noxtls_tls12_set_client_alpn_protocols(&tls12_ctx, alpn_list, alpn_count) != NOXTLS_RETURN_SUCCESS) {
                printf("[tlscurl] ERROR: invalid --alpn value\n");
            }
        }
        if(group_count > 0U) {
            noxtls_tls12_set_client_groups(&tls12_ctx, groups, group_count);
        }
        if(client_id.loaded) {
            rc = tlscurl_apply_client_identity_tls12(&tls12_ctx, &client_id);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                printf("[tlscurl] ERROR: client cert setup failed (tls12) rc=%d\n", (int)rc);
                noxtls_tls12_context_free(&tls12_ctx);
                CLOSESOCK(sock);
                tlscurl_client_identity_free(&client_id);
                free(body_buf);
                if(out_fp != stdout) {
                    fclose(out_fp);
                }
                if(verify_crl_loaded != 0) {
                    noxtls_x509_crl_free(&verify_crl);
                }
                if(trust_configured != 0) {
                    noxtls_x509_trust_store_clear();
                }
#ifdef _WIN32
                WSACleanup();
#endif
                return 1;
            }
        }
        rc = noxtls_tls_set_io_callbacks(&tls12_ctx.base.base, tlscurl_send_cb, tlscurl_recv_cb, &conn);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("[tlscurl] ERROR: set_io_callbacks tls12 rc=%d\n", (int)rc);
            noxtls_tls12_context_free(&tls12_ctx);
            CLOSESOCK(sock);
            free(body_buf);
            if(out_fp != stdout) {
                fclose(out_fp);
            }
            if(verify_crl_loaded != 0) {
                noxtls_x509_crl_free(&verify_crl);
            }
            if(trust_configured != 0) {
                noxtls_x509_trust_store_clear();
            }
#ifdef _WIN32
            WSACleanup();
#endif
            return 1;
        }
        noxtls_cert_verify_failure_clear();
        rc = noxtls_tls12_connect(&tls12_ctx);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("[tlscurl] ERROR: TLS 1.2 handshake failed rc=%d\n", (int)rc);
            tlscurl_print_tls_error("tls12_connect", rc);
            noxtls_tls12_context_free(&tls12_ctx);
            CLOSESOCK(sock);
            free(body_buf);
            if(out_fp != stdout) {
                fclose(out_fp);
            }
            if(verify_crl_loaded != 0) {
                noxtls_x509_crl_free(&verify_crl);
            }
            if(trust_configured != 0) {
                noxtls_x509_trust_store_clear();
            }
#ifdef _WIN32
            WSACleanup();
#endif
            return 1;
        }
        active = TLSCURL_ACTIVE_TLS12;
    }

    printf("[tlscurl] handshake complete (active=%s)\n",
           (active == TLSCURL_ACTIVE_TLS13) ? "TLS1.3" : "TLS1.2");
    if(cfg.alpn != NULL) {
        const uint8_t *protocol = NULL;
        uint16_t protocol_len = 0u;
        if(active == TLSCURL_ACTIVE_TLS13) {
            (void)noxtls_tls13_get_alpn_protocol(&tls13_ctx, &protocol, &protocol_len);
        } else {
            (void)noxtls_tls12_get_alpn_protocol(&tls12_ctx, &protocol, &protocol_len);
        }
        printf("[tlscurl] ALPN: %.*s\n", (int)protocol_len, (protocol != NULL) ? (const char *)protocol : "");
    }
    rc = tlscurl_verify_spki_pin(active, &tls12_ctx, &tls13_ctx, cfg.pin_sha256, cfg.verbose);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        tlscurl_print_tls_error("pin_verify", rc);
        if(active == TLSCURL_ACTIVE_TLS13) {
            noxtls_tls13_close(&tls13_ctx);
            noxtls_tls13_context_free(&tls13_ctx);
        } else {
            noxtls_tls12_close(&tls12_ctx);
            noxtls_tls12_context_free(&tls12_ctx);
        }
        CLOSESOCK(sock);
        free(body_buf);
        if(out_fp != stdout) {
            fclose(out_fp);
        }
        if(verify_crl_loaded != 0) {
            noxtls_x509_crl_free(&verify_crl);
        }
        if(trust_configured != 0) {
            noxtls_x509_trust_store_clear();
        }
#ifdef _WIN32
        WSACleanup();
#endif
        return 1;
    }
    tlscurl_print_negotiated(active, &tls12_ctx, &tls13_ctx, cfg.verbose);
    if(cfg.show_certs != 0U) {
        tlscurl_show_peer_certs(active, &tls12_ctx, &tls13_ctx);
    }

    rc = tlscurl_send_http(active, &tls12_ctx, &tls13_ctx, cfg.method, path, host, port, &cfg.headers,
                          body_buf, body_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("[tlscurl] ERROR: HTTP send failed rc=%d\n", (int)rc);
        tlscurl_print_tls_error("http_send", rc);
        if(active == TLSCURL_ACTIVE_TLS13) {
            noxtls_tls13_close(&tls13_ctx);
            noxtls_tls13_context_free(&tls13_ctx);
        } else {
            noxtls_tls12_close(&tls12_ctx);
            noxtls_tls12_context_free(&tls12_ctx);
        }
        CLOSESOCK(sock);
        free(body_buf);
        if(out_fp != stdout) {
            fclose(out_fp);
        }
        if(verify_crl_loaded != 0) {
            noxtls_x509_crl_free(&verify_crl);
        }
        if(trust_configured != 0) {
            noxtls_x509_trust_store_clear();
        }
#ifdef _WIN32
        WSACleanup();
#endif
        return 1;
    }

    if(cfg.verbose >= 1) {
        printf("[tlscurl] ---- response body (TLS app data) ----\n");
    }
    for(;;) {
        uint8_t buf[TLSCURL_TLS_RECV_CHUNK];
        uint32_t len;
        tls_state_t st;

        len = (uint32_t)sizeof(buf) - 1U;
        if(active == TLSCURL_ACTIVE_TLS13) {
            rc = noxtls_tls13_recv(&tls13_ctx, buf, &len);
            st = tls13_ctx.base.base.state;
        } else {
            rc = noxtls_tls12_recv(&tls12_ctx, buf, &len);
            st = tls12_ctx.base.base.state;
        }
        if(rc != NOXTLS_RETURN_SUCCESS) {
            /* Transport EOF, bad_record_mac or a fatal alert: the response
             * may be truncated or forged, so the transfer has failed. */
            transfer_failed = 1;
            fprintf(stderr, "\n[tlscurl] ERROR: response not completed by close_notify (recv rc=%d)\n", (int)rc);
            tlscurl_print_tls_error((const uint8_t *)"recv", rc);
            break;
        }
        if(len == 0U) {
            if(st == TLS_STATE_CLOSING) {
                break; /* authenticated close_notify */
            }
            continue; /* empty application record, not end of stream */
        }
        if(fwrite(buf, 1U, (size_t)len, out_fp) != (size_t)len) {
            transfer_failed = 1;
            fprintf(stderr, "[tlscurl] ERROR: cannot write response output\n");
            break;
        }
    }
    if(cfg.verbose >= 1) {
        printf("[tlscurl] ---- end response ----\n");
    }

    if(active == TLSCURL_ACTIVE_TLS13) {
        noxtls_tls13_close(&tls13_ctx);
        noxtls_tls13_context_free(&tls13_ctx);
    } else {
        noxtls_tls12_close(&tls12_ctx);
        noxtls_tls12_context_free(&tls12_ctx);
    }
    CLOSESOCK(sock);
    tlscurl_client_identity_free(&client_id);
    free(body_buf);
    if(out_fp != stdout) {
        fclose(out_fp);
    }
    if(verify_crl_loaded != 0) {
        noxtls_x509_crl_free(&verify_crl);
    }
    if(trust_configured != 0) {
        noxtls_x509_trust_store_clear();
    }
#ifdef _WIN32
    WSACleanup();
#endif
    return (transfer_failed != 0) ? 1 : 0;
}
