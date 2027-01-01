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
* Summary: Simple HTTPS client using NoxTLS TLS library.
*
*****************************************************************************/
/**
 * @file main.c
 * @brief Simple HTTPS client using the NoxTLS TLS library.
 * @defgroup noxtls_app_https_client HTTPS client
 * @details
 * Parameters: URL (e.g. https://example.com/), optional port, optional tls12|tls13|auto,
 * CA bundle, mTLS client cert/key, SNI override, ALPN, supported groups, showcerts,
 * keylog, and tlsdump paths. Default TLS mode is auto (TLS 1.3 first, fallback to TLS 1.2).
 * @example
 * https_client https://example.com/ --ca cacert.pem
 * https_client https://127.0.0.1:8443/ --ca bundle.pem --cert cli.crt --key cli.key --showcerts
 * https_client https://127.0.0.1:8443/ --ca bundle.pem --sni localhost --alpn h2,http/1.1
 * https_client https://example.com/ 443 tls13 --groups x25519,secp256r1 --prefer-chacha
 */

/* MUST be the FIRST #include: app-local noxtls_config.h (project policy)
 * MSVC searches the directory of the including header first for "..."
 * style includes; if a library header pulls in "noxtls_config.h" before
 * this app does, the top-level config wins. Hoisting our local one
 * here ensures _NOXTLS_CONFIG_H_ is set from THIS file. */
#include "noxtls_config.h"

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define _WINSOCK_DEPRECATED_NO_WARNINGS
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET socket_t;
#define CLOSESOCK closesocket
#define HTTPS_STR_CASE_EQ(a, b) (_stricmp((const char *)(a), (const char *)(b)) == 0)
#else
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
typedef int socket_t;
#define INVALID_SOCKET (-1)
#define CLOSESOCK close
#define HTTPS_STR_CASE_EQ(a, b) (strcasecmp((const char *)(a), (const char *)(b)) == 0)
#endif

#include "noxtls_common.h"
#include "noxtls_memory.h"
#include "noxtls-lib/tls/noxtls_tls_common.h"
#include "noxtls-lib/tls/noxtls_tls12.h"
#include "noxtls-lib/tls/noxtls_tls13.h"
#include "noxtls-lib/certs/noxtls_x509.h"
#include "noxtls-lib/pkc/ecc/noxtls_ecc.h"
#include "noxtls-lib/pkc/rsa/noxtls_rsa.h"
#include "utility/base64.h"
#include "noxtls_ct.h"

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
        memset(g_app_workspace, 0, g_app_workspace_off);
    }
    g_app_workspace_off = 0U;
}

/* Redirect malloc()/free() in this translation unit to the static workspace. */
#undef malloc
#undef free
#define malloc(n) app_workspace_alloc(n)
#define free(p)   app_workspace_free(p)

#define HTTPS_MAX_ALPN_PROTOCOLS    8U
#define HTTPS_MAX_ALPN_PROTOCOL_LEN 64U
#define HTTPS_MAX_GROUPS            24U

typedef struct {
    socket_t sock;
} https_conn_t;

typedef enum {
    TLS_MODE_1_2 = 0,
    TLS_MODE_1_3,
    TLS_MODE_AUTO
} tls_mode_t;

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
} https_client_identity_t;

/**
 * @internal
 * @brief Print usage.
 * @param prog Parameter.
 */
static void print_usage(const char *prog)
{
    printf("Usage: %s <https://host[:port]/path> [port] [tls12|tls13|auto] [options]\n", prog);
    printf("Options:\n");
    printf("  --ca <path>                  CA certificate or multi-cert PEM bundle (cacert.pem)\n");
    printf("  --cert, -cert <path>         Client certificate (PEM/DER) for mTLS\n");
    printf("  --key, -key <path>           Client private key (PEM/DER) for mTLS (RSA/ECDSA/Ed25519/Ed448/ML-DSA)\n");
    printf("  --sni, -servername <host>    Override TLS SNI hostname (defaults to URL host)\n");
    printf("  --alpn <p1,p2,...>           Offer comma-separated ALPN protocols (e.g. h2,http/1.1)\n");
    printf("  --showcerts, -showcerts      Print peer server certificate chain (subject, issuer, validity, pubkey, PEM)\n");
    printf("  --prefer-chacha              Prefer ChaCha20-Poly1305 in TLS 1.3 ClientHello\n");
    printf("  --groups <g1,g2,...>         Supported key-exchange groups (e.g. x25519,secp256r1,x25519_mlkem768)\n");
    printf("  --tls12, --tlsv1.2, tls12    Use TLS 1.2 only\n");
    printf("  --tls13, --tlsv1.3, tls13    Use TLS 1.3 only\n");
    printf("  --auto, auto                 Try TLS 1.3 first, fall back to TLS 1.2 (default)\n");
    printf("  --keylog <path>, keylog=<p>  Write NSS key log file\n");
    printf("  --tlsdump <path>, tlsdump=<p> Write TLS record hex dump\n");
    printf("  -h, --help                   Show this help\n");
    printf("Examples:\n");
    printf("  %s https://example.com/ --ca cacert.pem\n", prog);
    printf("  %s https://127.0.0.1:8443/ --ca bundle.pem --cert cli.crt --key cli.key --showcerts\n", prog);
    printf("  %s https://127.0.0.1:8443/ --ca bundle.pem --sni localhost --alpn http/1.1 --groups x25519,secp256r1\n", prog);
}

/**
 * @internal
 * @brief Load a single CA certificate or multi-cert PEM bundle into the global trust store.
 *
 * Streams PEM blocks line-by-line so large CA bundles (e.g. cacert.pem) do not
 * exhaust the fixed application workspace; falls back to single-file DER/PEM load
 * when no PEM certificate blocks are found.
 * @param ca_file Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t https_configure_trust_store(const char *ca_file)
{
    static const char k_begin_cert[] = "-----BEGIN CERTIFICATE-----";
    static const char k_end_cert[]   = "-----END CERTIFICATE-----";
    FILE *fp = NULL;
    x509_certificate_chain_t trust_chain;
    noxtls_return_t rc;
    uint32_t added = 0U;

    if(ca_file == NULL || ca_file[0] == '\0') {
        return NOXTLS_RETURN_NULL;
    }

    rc = noxtls_x509_certificate_chain_init(&trust_chain);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

#ifdef _MSC_VER
    if(fopen_s(&fp, ca_file, "rb") != 0) {
        fp = NULL;
    }
#else
    fp = fopen(ca_file, "rb");
#endif
    if(fp != NULL) {
        uint8_t *pem_buf = (uint8_t *)malloc((size_t)NOXTLS_MAX_CERT_SIZE + 256U);
        char line[512];
        int in_cert = 0;
        uint32_t pem_len = 0U;

        if(pem_buf != NULL) {
            while(fgets(line, (int)sizeof(line), fp) != NULL) {
                size_t llen = strlen(line);
                if(llen >= 2U && line[llen - 2U] == '\r' && line[llen - 1U] == '\n') {
                    line[llen - 2U] = '\n';
                    line[llen - 1U] = '\0';
                    llen--;
                }
                if(!in_cert) {
                    const char *b = strstr(line, k_begin_cert);
                    if(b != NULL) {
                        size_t blen = strlen(b);
                        in_cert = 1;
                        pem_len = 0U;
                        if(blen <= (size_t)NOXTLS_MAX_CERT_SIZE) {
                            memcpy(pem_buf, b, blen);
                            pem_len = (uint32_t)blen;
                        } else {
                            in_cert = 0;
                        }
                    }
                } else {
                    if((size_t)pem_len + llen <= (size_t)NOXTLS_MAX_CERT_SIZE + 255U) {
                        memcpy(pem_buf + pem_len, line, llen);
                        pem_len += (uint32_t)llen;
                    } else {
                        in_cert = 0;
                        pem_len = 0U;
                        continue;
                    }
                    if(strstr(line, k_end_cert) != NULL) {
                        x509_certificate_t one;
                        noxtls_x509_certificate_init(&one);
                        if(noxtls_x509_certificate_parse_pem(&one, pem_buf, pem_len) == NOXTLS_RETURN_SUCCESS) {
                            if(noxtls_x509_certificate_chain_add(&trust_chain, &one) == NOXTLS_RETURN_SUCCESS) {
                                added++;
                            }
                        }
                        noxtls_x509_certificate_free(&one);
                        in_cert = 0;
                        pem_len = 0U;
                    }
                }
            }
            free(pem_buf);
        }
        fclose(fp);
    }

    if(added > 0U) {
        rc = noxtls_x509_trust_store_set(&trust_chain);
        noxtls_x509_certificate_chain_free(&trust_chain);
        app_workspace_reset();
        return rc;
    }

    /* Fall back to single DER/PEM certificate file load. */
    {
        x509_certificate_t ca_cert;
        noxtls_x509_certificate_init(&ca_cert);
        rc = noxtls_x509_certificate_load_file(&ca_cert, (const uint8_t *)ca_file);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_x509_certificate_chain_add(&trust_chain, &ca_cert);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                rc = noxtls_x509_trust_store_set(&trust_chain);
            }
        }
        noxtls_x509_certificate_free(&ca_cert);
    }

    noxtls_x509_certificate_chain_free(&trust_chain);
    app_workspace_reset();
    return rc;
}

/**
 * @internal
 * @brief Is number.
 * @param s Parameter.
 * @return Status code or result value.
 */
static int is_number(const char *s)
{
    if(s == NULL || *s == '\0') {
        return 0;
    }
    while(*s) {
        if(*s < '0' || *s > '9') {
            return 0;
        }
        s++;
    }
    return 1;
}

/**
 * @internal
 * @brief Parse an http(s) URL into host, path, and port (supports IPv6 brackets).
 * @param url Parameter.
 * @param host Parameter.
 * @param host_len Parameter.
 * @param path Parameter.
 * @param path_len Parameter.
 * @param port Parameter.
 * @return Status code or result value.
 */
static int parse_url(const char *url, char *host, size_t host_len,
                     char *path, size_t path_len, uint16_t *port)
{
    const char *p = url;
    const char *host_start;
    const char *host_end;
    const char *path_start;

    if(url == NULL || host == NULL || path == NULL || port == NULL) {
        return -1;
    }

    if(strncmp(p, "https://", 8) == 0) {
        p += 8;
    } else if(strncmp(p, "http://", 7) == 0) {
        p += 7;
    }

    if(*p == '[') {
        p++;
        host_start = p;
        while(*p != '\0' && *p != ']') {
            p++;
        }
        if(*p != ']' || p == host_start) {
            return -1;
        }
        host_end = p;
        p++; /* skip ']' */
        if(*p != '\0' && *p != ':' && *p != '/') {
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

    *port = 443;
    if(*p == ':') {
        const char *colon;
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
        size_t path_start_len = strlen(path_start);
        if(path_start_len >= path_len) {
            return -1;
        }
        memcpy(path, path_start, path_start_len + 1U);
    }

    return 0;
}

/**
 * @internal
 * @brief Parse alpn list.
 * @param arg Parameter.
 * @param bufs Parameter.
 * @param ptrs Parameter.
 * @param out_count Parameter.
 * @return Status code or result value.
 */
static int parse_alpn_list(const char *arg,
                           char bufs[][HTTPS_MAX_ALPN_PROTOCOL_LEN],
                           const uint8_t **ptrs,
                           uint32_t *out_count)
{
    const char *p = arg;
    uint32_t count = 0U;

    if(arg == NULL || bufs == NULL || ptrs == NULL || out_count == NULL) {
        return 0;
    }

    while(*p != '\0') {
        const char *start;
        const char *end;
        size_t len;

        while(*p == ' ' || *p == '\t') {
            p++;
        }
        start = p;
        while(*p != '\0' && *p != ',') {
            p++;
        }
        end = p;
        while(end > start && (end[-1] == ' ' || end[-1] == '\t')) {
            end--;
        }
        len = (size_t)(end - start);
        if(len == 0U || len >= HTTPS_MAX_ALPN_PROTOCOL_LEN || count >= HTTPS_MAX_ALPN_PROTOCOLS) {
            return 0;
        }
        memcpy(bufs[count], start, len);
        bufs[count][len] = '\0';
        ptrs[count] = (const uint8_t *)bufs[count];
        count++;
        if(*p == ',') {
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
 * @brief Parse group token.
 * @param token Parameter.
 * @param out_group Parameter.
 * @return Status code or result value.
 */
static int parse_group_token(const char *token, uint16_t *out_group)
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
    if(HTTPS_STR_CASE_EQ(token, "x25519")) { *out_group = TLS_NAMED_GROUP_X25519; return 1; }
    if(HTTPS_STR_CASE_EQ(token, "x448")) { *out_group = TLS_NAMED_GROUP_X448; return 1; }
    if(HTTPS_STR_CASE_EQ(token, "secp256r1") || HTTPS_STR_CASE_EQ(token, "p-256") ||
       HTTPS_STR_CASE_EQ(token, "p256") || HTTPS_STR_CASE_EQ(token, "prime256v1")) {
        *out_group = TLS_NAMED_GROUP_SECP256R1; return 1;
    }
    if(HTTPS_STR_CASE_EQ(token, "secp384r1") || HTTPS_STR_CASE_EQ(token, "p-384") ||
       HTTPS_STR_CASE_EQ(token, "p384")) {
        *out_group = TLS_NAMED_GROUP_SECP384R1; return 1;
    }
    if(HTTPS_STR_CASE_EQ(token, "secp521r1") || HTTPS_STR_CASE_EQ(token, "p-521") ||
       HTTPS_STR_CASE_EQ(token, "p521")) {
        *out_group = TLS_NAMED_GROUP_SECP521R1; return 1;
    }
    if(HTTPS_STR_CASE_EQ(token, "ffdhe2048")) { *out_group = TLS_NAMED_GROUP_FFDHE2048; return 1; }
    if(HTTPS_STR_CASE_EQ(token, "ffdhe3072")) { *out_group = TLS_NAMED_GROUP_FFDHE3072; return 1; }
    if(HTTPS_STR_CASE_EQ(token, "ffdhe4096")) { *out_group = TLS_NAMED_GROUP_FFDHE4096; return 1; }
    if(HTTPS_STR_CASE_EQ(token, "ffdhe6144")) { *out_group = TLS_NAMED_GROUP_FFDHE6144; return 1; }
    if(HTTPS_STR_CASE_EQ(token, "ffdhe8192")) { *out_group = TLS_NAMED_GROUP_FFDHE8192; return 1; }
#if NOXTLS_FEATURE_TLS_ECDHE_BRAINPOOL
    if(HTTPS_STR_CASE_EQ(token, "brainpoolp256r1")) { *out_group = TLS_NAMED_GROUP_BRAINPOOLP256R1_TLS13; return 1; }
    if(HTTPS_STR_CASE_EQ(token, "brainpoolp384r1")) { *out_group = TLS_NAMED_GROUP_BRAINPOOLP384R1_TLS13; return 1; }
    if(HTTPS_STR_CASE_EQ(token, "brainpoolp512r1")) { *out_group = TLS_NAMED_GROUP_BRAINPOOLP512R1_TLS13; return 1; }
#endif
#if NOXTLS_FEATURE_ML_KEM
    if(HTTPS_STR_CASE_EQ(token, "mlkem512") || HTTPS_STR_CASE_EQ(token, "ml-kem-512")) {
        *out_group = TLS_NAMED_GROUP_MLKEM512; return 1;
    }
    if(HTTPS_STR_CASE_EQ(token, "mlkem768") || HTTPS_STR_CASE_EQ(token, "ml-kem-768")) {
        *out_group = TLS_NAMED_GROUP_MLKEM768; return 1;
    }
    if(HTTPS_STR_CASE_EQ(token, "mlkem1024") || HTTPS_STR_CASE_EQ(token, "ml-kem-1024")) {
        *out_group = TLS_NAMED_GROUP_MLKEM1024; return 1;
    }
    if(HTTPS_STR_CASE_EQ(token, "x25519_mlkem512") || HTTPS_STR_CASE_EQ(token, "x25519mlkem512")) {
        *out_group = TLS_NAMED_GROUP_X25519_MLKEM512; return 1;
    }
    if(HTTPS_STR_CASE_EQ(token, "x25519_mlkem768") || HTTPS_STR_CASE_EQ(token, "x25519mlkem768")) {
        *out_group = TLS_NAMED_GROUP_X25519_MLKEM768; return 1;
    }
    if(HTTPS_STR_CASE_EQ(token, "x25519_mlkem1024") || HTTPS_STR_CASE_EQ(token, "x25519mlkem1024")) {
        *out_group = TLS_NAMED_GROUP_X25519_MLKEM1024; return 1;
    }
#if NOXTLS_FEATURE_TLS13_ECDHE_MLKEM
    if(HTTPS_STR_CASE_EQ(token, "secp256r1_mlkem768") || HTTPS_STR_CASE_EQ(token, "secp256r1mlkem768")) {
        *out_group = TLS_NAMED_GROUP_SECP256R1_MLKEM768; return 1;
    }
    if(HTTPS_STR_CASE_EQ(token, "secp384r1_mlkem1024") || HTTPS_STR_CASE_EQ(token, "secp384r1mlkem1024")) {
        *out_group = TLS_NAMED_GROUP_SECP384R1_MLKEM1024; return 1;
    }
#endif
#endif
    return 0;
}

/**
 * @internal
 * @brief Parse group list.
 * @param arg Parameter.
 * @param out_groups Parameter.
 * @param out_count Parameter.
 * @return Status code or result value.
 */
static int parse_group_list(const char *arg, uint16_t *out_groups, uint32_t *out_count)
{
    const char *p = arg;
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
        if(len == 0U || len >= sizeof(token) || count >= HTTPS_MAX_GROUPS) {
            return 0;
        }
        memcpy(token, start, len);
        token[len] = '\0';
        if(!parse_group_token(token, &grp)) {
            printf("ERROR: Unsupported or unknown group '%s'\n", token);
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
 * @brief Https client identity init.
 * @param id Parameter.
 */
static void https_client_identity_init(https_client_identity_t *id)
{
    memset(id, 0, sizeof(*id));
    noxtls_x509_certificate_init(&id->cert);
    noxtls_x509_private_key_init(&id->key_x509);
}

/**
 * @internal
 * @brief Https client identity free.
 * @param id Parameter.
 */
static void https_client_identity_free(https_client_identity_t *id)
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
 * @brief Https sync ecc pub from cert.
 * @param ecc Parameter.
 * @param cert Parameter.
 */
static void https_sync_ecc_pub_from_cert(ecc_key_t *ecc, const x509_certificate_t *cert)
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
 * @brief Https load client identity.
 * @param id Parameter.
 * @param cert_file Parameter.
 * @param key_file Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t https_load_client_identity(https_client_identity_t *id,
                                                  const char *cert_file,
                                                  const char *key_file)
{
    noxtls_return_t rc;

    if(id == NULL || cert_file == NULL || key_file == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    rc = noxtls_x509_certificate_load_file(&id->cert, (const uint8_t *)cert_file);
    if(rc != NOXTLS_RETURN_SUCCESS || id->cert.raw_data == NULL || id->cert.raw_data_len == 0U) {
        printf("ERROR: Failed to load client certificate '%s': %d\n", cert_file, (int)rc);
        return (rc != NOXTLS_RETURN_SUCCESS) ? rc : NOXTLS_RETURN_BAD_DATA;
    }
    rc = noxtls_x509_private_key_load_file(&id->key_x509, (const uint8_t *)key_file);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("ERROR: Failed to load client private key '%s': %d\n", key_file, (int)rc);
        return rc;
    }

    if(0) {
    }
#if NOXTLS_FEATURE_RSA
    else if(id->key_x509.key_type == X509_PRIVATE_KEY_RSA) {
        rc = noxtls_x509_private_key_to_rsa_key(&id->key_x509, &id->rsa_key);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("ERROR: Failed to convert client RSA key: %d\n", (int)rc);
            return rc;
        }
        id->rsa_loaded = 1;
    }
#endif
#if NOXTLS_FEATURE_ECC
    else if(id->key_x509.key_type == X509_PRIVATE_KEY_ECC) {
        rc = noxtls_x509_private_key_to_ecc_key(&id->key_x509, &id->ecc_key);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("ERROR: Failed to convert client ECC key: %d\n", (int)rc);
            return rc;
        }
        https_sync_ecc_pub_from_cert(&id->ecc_key, &id->cert);
        id->ecc_loaded = 1;
    }
#endif
#if NOXTLS_FEATURE_ED25519
    else if(id->key_x509.key_type == X509_PRIVATE_KEY_ED25519) {
        uint32_t seed_len = 0U;
        const uint8_t *seed = noxtls_x509_private_key_get_eddsa_seed(&id->key_x509, &seed_len);
        if(seed == NULL || seed_len != sizeof(id->ed25519_seed)) {
            printf("ERROR: Invalid Ed25519 client private key\n");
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
            printf("ERROR: Invalid Ed448 client private key\n");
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
            printf("ERROR: Invalid ML-DSA client private key\n");
            return NOXTLS_RETURN_BAD_DATA;
        }
        id->mldsa_sk = sk;
        id->mldsa_param = (noxtls_mldsa_param_t)param;
        id->mldsa_loaded = 1;
    }
#endif
    else {
        printf("ERROR: Unsupported client private key type (%u)\n", (unsigned)id->key_x509.key_type);
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    id->loaded = 1;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @internal
 * @brief Https apply client identity tls13.
 * @param ctx Parameter.
 * @param id Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t https_apply_client_identity_tls13(tls13_context_t *ctx,
                                                         https_client_identity_t *id)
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
 * @brief Https apply client identity tls12.
 * @param ctx Parameter.
 * @param id Parameter.
 * @return Status code or result value.
 */
static noxtls_return_t https_apply_client_identity_tls12(tls12_context_t *ctx,
                                                         https_client_identity_t *id)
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
    printf("WARNING: Client private key type is only supported in TLS 1.3 (skipping TLS 1.2 client cert)\n");
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @internal
 * @brief Https format pubkey type.
 * @param cert Parameter.
 * @param out Parameter.
 * @param out_len Parameter.
 */
static void https_format_pubkey_type(const x509_certificate_t *cert, char *out, size_t out_len)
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
 * @brief Https print one cert.
 * @param index Parameter.
 * @param der Parameter.
 * @param der_len Parameter.
 */
static void https_print_one_cert(uint32_t index, const uint8_t *der, uint32_t der_len)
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
        https_format_pubkey_type(&cert, pk_type, sizeof(pk_type));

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
 * @brief Https show peer certs.
 * @param active_mode Parameter.
 * @param tls12_ctx Parameter.
 * @param tls13_ctx Parameter.
 */
static void https_show_peer_certs(tls_mode_t active_mode,
                                  const tls12_context_t *tls12_ctx,
                                  const tls13_context_t *tls13_ctx)
{
    const uint8_t *leaf = NULL;
    uint32_t leaf_len = 0U;
    const uint8_t **chain = NULL;
    const uint32_t *chain_lens = NULL;
    uint32_t chain_count = 0U;
    uint32_t idx = 0U;

    if(active_mode == TLS_MODE_1_3 && tls13_ctx != NULL) {
        leaf = tls13_ctx->server_cert;
        leaf_len = tls13_ctx->server_cert_len;
        chain = tls13_ctx->server_cert_chain;
        chain_lens = tls13_ctx->server_cert_chain_len;
        chain_count = tls13_ctx->server_cert_chain_count;
    } else if(tls12_ctx != NULL) {
        leaf = tls12_ctx->server_cert;
        leaf_len = tls12_ctx->server_cert_len;
        chain = tls12_ctx->server_cert_chain;
        chain_lens = tls12_ctx->server_cert_chain_len;
        chain_count = tls12_ctx->server_cert_chain_count;
    }

    printf("---\nCertificate chain\n");
    if(leaf != NULL && leaf_len > 0U) {
        https_print_one_cert(idx++, leaf, leaf_len);
    }
    if(chain != NULL && chain_lens != NULL) {
        uint32_t i;
        for(i = 0U; i < chain_count; i++) {
            https_print_one_cert(idx++, chain[i], chain_lens[i]);
        }
    }
    printf("---\n");
}

/**
 * @internal
 * @brief Connect tcp.
 * @param host Parameter.
 * @param port Parameter.
 * @param out_sock Parameter.
 * @return Status code or result value.
 */
static int connect_tcp(const char *host, uint16_t port, socket_t *out_sock)
{
    char port_str[8];
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    struct addrinfo *it;
    socket_t sock = INVALID_SOCKET;

    if(host == NULL || out_sock == NULL) {
        return -1;
    }

    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    if(getaddrinfo(host, port_str, &hints, &res) != 0) {
        return -1;
    }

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
 * @brief Https send cb.
 * @param user_data Parameter.
 * @param data Parameter.
 * @param len Parameter.
 * @return Status code or result value.
 */
static int32_t https_send_cb(void *user_data, const uint8_t *data, uint32_t len)
{
    https_conn_t *conn = (https_conn_t *)user_data;
    uint32_t sent_total = 0U;

    if(conn == NULL || data == NULL) {
        return -1;
    }

    while(sent_total < len) {
        int chunk = (int)(len - sent_total);
        int sent = (int)send(conn->sock, (const char *)(data + sent_total), chunk, 0);
        if(sent <= 0) {
            return -1;
        }
        sent_total += (uint32_t)sent;
    }

    return (int32_t)sent_total;
}

/**
 * @internal
 * @brief Https recv cb.
 * @param user_data Parameter.
 * @param data Parameter.
 * @param len Parameter.
 * @return Status code or result value.
 */
static int32_t https_recv_cb(void *user_data, uint8_t *data, uint32_t len)
{
    https_conn_t *conn = (https_conn_t *)user_data;
    uint32_t recv_total = 0U;

    if(conn == NULL || data == NULL) {
        return -1;
    }

    while(recv_total < len) {
        int chunk = (int)(len - recv_total);
        int received = (int)recv(conn->sock, (char *)(data + recv_total), chunk, 0);
        if(received <= 0) {
            return -1;
        }
        recv_total += (uint32_t)received;
    }

    return (int32_t)recv_total;
}

/**
 * @brief Main.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
int main(int argc, char **argv)
{
    char host[256];
    char path[512];
    uint16_t port = 443;
    socket_t sock = INVALID_SOCKET;
    https_conn_t conn;
    tls12_context_t tls12_ctx;
    tls13_context_t tls13_ctx;
    tls_mode_t tls_mode = TLS_MODE_AUTO;
    tls_mode_t active_mode = TLS_MODE_1_2;
    const char *ca_file = NULL;
    const char *client_cert_file = NULL;
    const char *client_key_file = NULL;
    const char *sni_override = NULL;
    const char *sni_use = NULL;
    char alpn_bufs[HTTPS_MAX_ALPN_PROTOCOLS][HTTPS_MAX_ALPN_PROTOCOL_LEN];
    const uint8_t *alpn_ptrs[HTTPS_MAX_ALPN_PROTOCOLS];
    uint32_t alpn_count = 0U;
    uint16_t groups[HTTPS_MAX_GROUPS];
    uint32_t group_count = 0U;
    int show_certs = 0;
    int prefer_chacha = 0;
    int trust_store_configured = 0;
    int tls12_active = 0;
    int tls13_active = 0;
    https_client_identity_t client_id;
    noxtls_return_t rc;
    int transfer_failed = 0;
    int exit_code = 1;

    memset(&tls12_ctx, 0, sizeof(tls12_ctx));
    memset(&tls13_ctx, 0, sizeof(tls13_ctx));
    https_client_identity_init(&client_id);

#ifdef _WIN32
    {
        WSADATA wsa;
        if(WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            printf("ERROR: WSAStartup failed\n");
            return 1;
        }
    }
#endif

    if(argc < 2) {
        print_usage(argv[0]);
        goto cleanup;
    }

    if(strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
        print_usage(argv[0]);
        exit_code = 0;
        goto cleanup;
    }

    if(parse_url(argv[1], host, sizeof(host), path, sizeof(path), &port) != 0) {
        printf("ERROR: Invalid URL\n");
        print_usage(argv[0]);
        goto cleanup;
    }

    for(int i = 2; i < argc; i++) {
        const char *a = argv[i];
        if(strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            print_usage(argv[0]);
            exit_code = 0;
            goto cleanup;
        } else if(strcmp(a, "--ca") == 0 && i + 1 < argc) {
            ca_file = argv[++i];
        } else if(strncmp(a, "--ca=", 5) == 0) {
            ca_file = a + 5;
        } else if((strcmp(a, "--cert") == 0 || strcmp(a, "-cert") == 0) && i + 1 < argc) {
            client_cert_file = argv[++i];
        } else if(strncmp(a, "--cert=", 7) == 0) {
            client_cert_file = a + 7;
        } else if((strcmp(a, "--key") == 0 || strcmp(a, "-key") == 0) && i + 1 < argc) {
            client_key_file = argv[++i];
        } else if(strncmp(a, "--key=", 6) == 0) {
            client_key_file = a + 6;
        } else if((strcmp(a, "--sni") == 0 || strcmp(a, "-servername") == 0) && i + 1 < argc) {
            sni_override = argv[++i];
        } else if(strncmp(a, "--sni=", 6) == 0) {
            sni_override = a + 6;
        } else if((strcmp(a, "--alpn") == 0 || strcmp(a, "-alpn") == 0) && i + 1 < argc) {
            if(!parse_alpn_list(argv[++i], alpn_bufs, alpn_ptrs, &alpn_count)) {
                printf("ERROR: Invalid --alpn list\n");
                goto cleanup;
            }
        } else if(strncmp(a, "--alpn=", 7) == 0) {
            if(!parse_alpn_list(a + 7, alpn_bufs, alpn_ptrs, &alpn_count)) {
                printf("ERROR: Invalid --alpn list\n");
                goto cleanup;
            }
        } else if(strcmp(a, "--showcerts") == 0 || strcmp(a, "-showcerts") == 0) {
            show_certs = 1;
        } else if(strcmp(a, "--prefer-chacha") == 0) {
            prefer_chacha = 1;
        } else if((strcmp(a, "--groups") == 0 || strcmp(a, "-groups") == 0) && i + 1 < argc) {
            if(!parse_group_list(argv[++i], groups, &group_count)) {
                goto cleanup;
            }
        } else if(strncmp(a, "--groups=", 9) == 0) {
            if(!parse_group_list(a + 9, groups, &group_count)) {
                goto cleanup;
            }
        } else if(strncmp(a, "keylog=", 7) == 0) {
            noxtls_tls13_set_keylog_file((const uint8_t *)(a + 7));
        } else if(strcmp(a, "--keylog") == 0 && i + 1 < argc) {
            noxtls_tls13_set_keylog_file((const uint8_t *)argv[++i]);
        } else if(strncmp(a, "--keylog=", 9) == 0) {
            noxtls_tls13_set_keylog_file((const uint8_t *)(a + 9));
        } else if(strncmp(a, "tlsdump=", 8) == 0) {
            noxtls_tls_set_record_dump_file((const uint8_t *)(a + 8));
        } else if(strcmp(a, "--tlsdump") == 0 && i + 1 < argc) {
            noxtls_tls_set_record_dump_file((const uint8_t *)argv[++i]);
        } else if(strncmp(a, "--tlsdump=", 10) == 0) {
            noxtls_tls_set_record_dump_file((const uint8_t *)(a + 10));
        } else if(strcmp(a, "tls13") == 0 || strcmp(a, "--tls13") == 0 || strcmp(a, "--tlsv1.3") == 0) {
            tls_mode = TLS_MODE_1_3;
        } else if(strcmp(a, "auto") == 0 || strcmp(a, "--auto") == 0) {
            tls_mode = TLS_MODE_AUTO;
        } else if(strcmp(a, "tls12") == 0 || strcmp(a, "--tls12") == 0 || strcmp(a, "--tlsv1.2") == 0) {
            tls_mode = TLS_MODE_1_2;
        } else if(is_number(a)) {
            uint16_t override_port = (uint16_t)atoi(a);
            if(override_port == 0U) {
                printf("ERROR: Invalid port override\n");
                goto cleanup;
            }
            port = override_port;
        } else {
            printf("ERROR: Unrecognized argument '%s'\n", a);
            print_usage(argv[0]);
            goto cleanup;
        }
    }

    if((client_cert_file != NULL && client_key_file == NULL) ||
       (client_cert_file == NULL && client_key_file != NULL)) {
        printf("ERROR: --cert and --key must be provided together\n");
        goto cleanup;
    }

    if(ca_file == NULL) {
        if(strcmp(host, "localhost") == 0 || strcmp(host, "127.0.0.1") == 0 || strcmp(host, "::1") == 0) {
            ca_file = "server.crt";
        }
    }
    if(ca_file == NULL) {
        printf("ERROR: No trust anchor configured. Use --ca <ca_cert.pem|der>.\n");
        printf("       For localhost demos, place server.crt next to the executable or pass --ca explicitly.\n");
        goto cleanup;
    }
    rc = https_configure_trust_store(ca_file);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        printf("ERROR: Failed to load trust anchor from '%s': %d\n", ca_file, (int)rc);
        goto cleanup;
    }
    trust_store_configured = 1;

    if(client_cert_file != NULL) {
        rc = https_load_client_identity(&client_id, client_cert_file, client_key_file);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            goto cleanup;
        }
    }

    sni_use = (sni_override != NULL && sni_override[0] != '\0') ? sni_override : host;

    printf("Connecting to %s:%u%s\n", host, (unsigned)port, path);
    if(connect_tcp(host, port, &sock) != 0) {
        printf("ERROR: Failed to connect to host\n");
        goto cleanup;
    }
    conn.sock = sock;

    printf("Starting TLS handshake (mode=%s, sni=%s)...\n",
           (tls_mode == TLS_MODE_1_3) ? "tls13" :
           (tls_mode == TLS_MODE_AUTO) ? "auto" : "tls12",
           sni_use);

    if(tls_mode == TLS_MODE_1_3 || tls_mode == TLS_MODE_AUTO) {
        printf("Attempting TLS 1.3...\n");
        rc = noxtls_tls13_context_init(&tls13_ctx, TLS_ROLE_CLIENT);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("ERROR: noxtls_tls13_context_init failed: %d\n", (int)rc);
            goto cleanup;
        }
        tls13_active = 1;

        tls13_ctx.server_name = (const uint8_t *)sni_use;
        tls13_ctx.server_name_len = (uint16_t)strlen(sni_use);
        if(prefer_chacha) {
            noxtls_tls13_set_prefer_chacha20(&tls13_ctx, 1);
        }
        if(group_count > 0U) {
            noxtls_tls13_set_client_supported_groups(&tls13_ctx, groups, group_count);
        }
        if(alpn_count > 0U) {
            rc = noxtls_tls13_set_client_alpn_protocols(&tls13_ctx, alpn_ptrs, alpn_count);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                printf("ERROR: noxtls_tls13_set_client_alpn_protocols failed: %d\n", (int)rc);
                goto cleanup;
            }
        }
        if(client_id.loaded) {
            rc = https_apply_client_identity_tls13(&tls13_ctx, &client_id);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                printf("ERROR: Failed to configure TLS 1.3 client certificate: %d\n", (int)rc);
                goto cleanup;
            }
        }

        rc = noxtls_tls_set_io_callbacks(&tls13_ctx.base.base, https_send_cb, https_recv_cb, &conn);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("ERROR: noxtls_tls_set_io_callbacks failed (tls13): %d\n", (int)rc);
            goto cleanup;
        }

        rc = noxtls_tls13_connect(&tls13_ctx);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("WARNING: TLS 1.3 handshake failed: %d\n", (int)rc);
            noxtls_tls13_context_free(&tls13_ctx);
            tls13_active = 0;
            if(tls_mode == TLS_MODE_1_3) {
                goto cleanup;
            }
            /* Reconnect TCP on a clean socket before falling back to TLS 1.2. */
            printf("Falling back to TLS 1.2...\n");
            CLOSESOCK(sock);
            sock = INVALID_SOCKET;
            if(connect_tcp(host, port, &sock) != 0) {
                printf("ERROR: Failed to reconnect TCP for TLS 1.2 fallback\n");
                goto cleanup;
            }
            conn.sock = sock;
            active_mode = TLS_MODE_1_2;
        } else {
            active_mode = TLS_MODE_1_3;
        }
    }

    if(active_mode == TLS_MODE_1_2) {
        printf("Attempting TLS 1.2...\n");
        rc = noxtls_tls12_context_init(&tls12_ctx, TLS_ROLE_CLIENT);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("ERROR: noxtls_tls12_context_init failed: %d\n", (int)rc);
            goto cleanup;
        }
        tls12_active = 1;

        tls12_ctx.server_name = (const uint8_t *)sni_use;
        tls12_ctx.server_name_len = (uint16_t)strlen(sni_use);
        if(group_count > 0U) {
            noxtls_tls12_set_client_groups(&tls12_ctx, groups, group_count);
        }
        if(alpn_count > 0U) {
            rc = noxtls_tls12_set_client_alpn_protocols(&tls12_ctx, alpn_ptrs, alpn_count);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                printf("ERROR: noxtls_tls12_set_client_alpn_protocols failed: %d\n", (int)rc);
                goto cleanup;
            }
        }
        if(client_id.loaded) {
            rc = https_apply_client_identity_tls12(&tls12_ctx, &client_id);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                printf("ERROR: Failed to configure TLS 1.2 client certificate: %d\n", (int)rc);
                goto cleanup;
            }
        }

        rc = noxtls_tls_set_io_callbacks(&tls12_ctx.base.base, https_send_cb, https_recv_cb, &conn);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("ERROR: noxtls_tls_set_io_callbacks failed (tls12): %d\n", (int)rc);
            goto cleanup;
        }

        rc = noxtls_tls12_connect(&tls12_ctx);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("ERROR: TLS 1.2 handshake failed: %d\n", (int)rc);
            goto cleanup;
        }
    }

    printf("TLS handshake complete (%s, suite=0x%04X)\n",
           (active_mode == TLS_MODE_1_3) ? "TLS 1.3" : "TLS 1.2",
           (active_mode == TLS_MODE_1_3) ? (unsigned)tls13_ctx.cipher_suite
                                         : (unsigned)tls12_ctx.cipher_suite);

    if(alpn_count > 0U) {
        const uint8_t *proto = NULL;
        uint16_t proto_len = 0U;
        if(active_mode == TLS_MODE_1_3) {
            (void)noxtls_tls13_get_alpn_protocol(&tls13_ctx, &proto, &proto_len);
        } else {
            (void)noxtls_tls12_get_alpn_protocol(&tls12_ctx, &proto, &proto_len);
        }
        printf("ALPN protocol: %.*s\n", (int)proto_len, (proto != NULL) ? (const char *)proto : "(none)");
    }

    if(show_certs) {
        https_show_peer_certs(active_mode, &tls12_ctx, &tls13_ctx);
    }

    /* Send HTTP GET */
    {
        char request[1024];
        int is_ipv6 = (strchr(host, ':') != NULL);
        if(port != 443U) {
            snprintf(request, sizeof(request),
                     "GET %s HTTP/1.1\r\n"
                     "Host: %s%s%s:%u\r\n"
                     "User-Agent: NoxTLS-https_client/0.1\r\n"
                     "Accept: */*\r\n"
                     "Accept-Encoding: identity\r\n"
                     "Connection: close\r\n"
                     "\r\n",
                     path, is_ipv6 ? "[" : "", host, is_ipv6 ? "]" : "", (unsigned)port);
        } else {
            snprintf(request, sizeof(request),
                     "GET %s HTTP/1.1\r\n"
                     "Host: %s%s%s\r\n"
                     "User-Agent: NoxTLS-https_client/0.1\r\n"
                     "Accept: */*\r\n"
                     "Accept-Encoding: identity\r\n"
                     "Connection: close\r\n"
                     "\r\n",
                     path, is_ipv6 ? "[" : "", host, is_ipv6 ? "]" : "");
        }

        if(active_mode == TLS_MODE_1_3) {
            rc = noxtls_tls13_send(&tls13_ctx, (const uint8_t *)request, (uint32_t)strlen(request));
        } else {
            rc = noxtls_tls12_send(&tls12_ctx, (const uint8_t *)request, (uint32_t)strlen(request));
        }
        if(rc != NOXTLS_RETURN_SUCCESS) {
            printf("ERROR: Failed to send HTTP request: %d\n", (int)rc);
            goto cleanup;
        }
    }

    printf("---- Response ----\n");
    while(1) {
        uint8_t buf[4096];
        uint32_t len = (uint32_t)sizeof(buf) - 1U;
        if(active_mode == TLS_MODE_1_3) {
            rc = noxtls_tls13_recv(&tls13_ctx, buf, &len);
        } else {
            rc = noxtls_tls12_recv(&tls12_ctx, buf, &len);
        }
        if(rc != NOXTLS_RETURN_SUCCESS) {
            transfer_failed = 1;
            fprintf(stderr, "ERROR: response not completed by close_notify (recv rc=%d)\n", (int)rc);
            break;
        }
        if(len == 0U) {
            tls_state_t st = (active_mode == TLS_MODE_1_3) ? tls13_ctx.base.base.state : tls12_ctx.base.base.state;
            if(st == TLS_STATE_CLOSING) {
                printf("TLS connection closed by peer (close_notify).\n");
                break;
            }
            continue;
        }
        buf[len] = '\0';
        (void)fwrite(buf, 1U, (size_t)len, stdout);
    }
    printf("\n---- End Response ----\n");

    if(tls13_active) {
        noxtls_tls13_close(&tls13_ctx);
    } else if(tls12_active) {
        noxtls_tls12_close(&tls12_ctx);
    }
    exit_code = (transfer_failed != 0) ? 1 : 0;

cleanup:
    if(tls13_active) {
        noxtls_tls13_context_free(&tls13_ctx);
    }
    if(tls12_active) {
        noxtls_tls12_context_free(&tls12_ctx);
    }
    if(sock != INVALID_SOCKET) {
        CLOSESOCK(sock);
    }
    https_client_identity_free(&client_id);
    if(trust_store_configured) {
        noxtls_x509_trust_store_clear();
    }
#ifdef _WIN32
    WSACleanup();
#endif
    return exit_code;
}
