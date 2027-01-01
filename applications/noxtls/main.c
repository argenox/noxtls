/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
*
* This file is part of the NoxTLS Library.
*
* Alternatively, this file may be used under the terms of a
* commercial license from Argenox Technologies LLC.
*
* See the LICENSE file in the project root for full details.
* CONTACT: info@argenox.com
*
*
* File:    main.c
* Summary: NoxTLS Unified CLI Main Application
*
*****************************************************************************/

/**
 * @file main.c
 * @brief Multi-command NoxTLS CLI (dgst, enc, dec, rand, base64, prime, pkc, cert, verify, version, list).
 * @defgroup noxtls_app_noxtls NoxTLS CLI
 */

/* MUST be the FIRST #include: app-local noxtls_config.h (project policy) */
#include "noxtls_config.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "noxtls-lib/common/noxtls_version.h"
#include "noxtls-lib/common/noxtls_ct.h"
#include "encryption_command.h"
#include "message_digest.h"
#include "rand_command.h"

/* Application-private static workspace (per project policy). */
static uint8_t g_app_workspace[NOXTLS_APP_STATIC_BUFFER_SIZE];
static size_t  g_app_workspace_off = 0U;
#define APP_WORKSPACE_ALIGN ((size_t)16U)

static void *app_workspace_alloc(size_t n)
{
    size_t off = (g_app_workspace_off + (APP_WORKSPACE_ALIGN - 1U)) &
                 ~(APP_WORKSPACE_ALIGN - 1U);
    if((n == 0U) || (off > sizeof(g_app_workspace)) ||
       (n > (sizeof(g_app_workspace) - off))) {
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

extern int noxtls_pkc_app_main(int argc, char **argv);
extern int noxtls_cert_app_main(int argc, char **argv);
extern int noxtls_certgen_app_main(int argc, char **argv);
extern int noxtls_base64_app_main(int argc, char **argv);
extern int noxtls_prime_app_main(int argc, char **argv);

static int pkc_command(int argc, uint8_t **argv);
static int cert_command(int argc, uint8_t **argv);
static int certgen_command(int argc, uint8_t **argv);
static int req_command(int argc, uint8_t **argv);
static int ca_command(int argc, uint8_t **argv);
static int genpkey_command(int argc, uint8_t **argv);
static int genrsa_command(int argc, uint8_t **argv);
static int genec_command(int argc, uint8_t **argv);
static int gened25519_command(int argc, uint8_t **argv);
static int gened448_command(int argc, uint8_t **argv);
static int genmldsa_command(int argc, uint8_t **argv);
static int genslhdsa_command(int argc, uint8_t **argv);
static int verify_command(int argc, uint8_t **argv);
static int crl_command(int argc, uint8_t **argv);
static int pkcs12_command(int argc, uint8_t **argv);
static int ocsp_command(int argc, uint8_t **argv);
static int cms_command(int argc, uint8_t **argv);
static int base64_command(int argc, uint8_t **argv);
static int prime_command(int argc, uint8_t **argv);
static int version_command(int argc, uint8_t **argv);
static int list_command(int argc, uint8_t **argv);
static int help_command(int argc, uint8_t **argv);

void print_usage(const uint8_t *name);
void print_version(void);

typedef struct {
    const char *cmd;
    int (*handler)(int argc, uint8_t **argv);
    const char *description;
} command_list_t;

static const command_list_t commands[] = {
    {"dgst",      &message_digest,             "Compute message digests and HMACs"},
    {"enc",       &encryption_encrypt_command, "Symmetric / AEAD encryption (AES, ChaCha20-Poly1305, PBKDF2)"},
    {"dec",       &encryption_decrypt_command, "Symmetric / AEAD decryption"},
    {"rand",      &noxtls_rand_command,        "Generate cryptographically secure random bytes"},
    {"base64",    &base64_command,             "Base64 / Base64url encode and decode"},
    {"prime",     &prime_command,              "Primality testing and CSPRNG prime generation"},
    {"pkc",       &pkc_command,                "Public/private key operations (RSA, ECDSA, ECDH, EdDSA, X25519, ML-DSA)"},
    {"key",       &pkc_command,                "Alias for pkc"},
    {"cert",      &cert_command,               "X.509 certificate, key, CRL, PKCS#12, OCSP, and CMS operations"},
    {"x509",      &cert_command,               "Alias for cert"},
    {"verify",    &verify_command,             "Verify X.509 certificates (RFC 5280 chain, CRL, hostname)"},
    {"req",       &req_command,                "Generate/inspect CSRs and self-signed X.509 certificates (-addext)"},
    {"ca",        &ca_command,                 "Issue X.509 certificates from CSRs"},
    {"genpkey",   &genpkey_command,            "Generate private keys (RSA, EC, EdDSA, X25519/X448, ML-DSA, SLH-DSA)"},
    {"genrsa",    &genrsa_command,             "Generate an RSA private key"},
    {"genec",     &genec_command,              "Generate an EC private key"},
    {"gened25519",&gened25519_command,         "Generate an Ed25519 private key"},
    {"gened448",  &gened448_command,           "Generate an Ed448 private key"},
    {"genmldsa",  &genmldsa_command,           "Generate an ML-DSA post-quantum private key"},
    {"genslhdsa", &genslhdsa_command,          "Generate an SLH-DSA post-quantum private key"},
    {"certgen",   &certgen_command,            "Full key/CSR/CA/CRL generation utility"},
    {"crl",       &crl_command,                "Inspect and verify X.509 CRLs"},
    {"pkcs12",    &pkcs12_command,             "Create and inspect PKCS#12 (.p12/.pfx) bundles"},
    {"ocsp",      &ocsp_command,               "Build OCSP requests, verify responses, and inspect AIA URLs"},
    {"cms",       &cms_command,                "CMS sign, verify, encrypt, and decrypt"},
    {"version",   &version_command,            "Show NoxTLS version and build features"},
    {"list",      &list_command,               "List available commands, digests, and ciphers"},
    {"help",      &help_command,               "Show this help message"}
};

static const char *g_prog_name = "noxtls";

/**
 * @brief Print usage.
 * @param name Parameter.
 */
void print_usage(const uint8_t *name)
{
    size_t i;
    const char *prog = (name != NULL) ? (const char *)name : "noxtls";

    printf("usage: %s <command> [options] [arguments...]\n", prog);
    printf("\nSupported Commands:\n\n");
    for(i = 0U; i < (sizeof(commands) / sizeof(commands[0])); i += 1U) {
        printf("  %-12s %s\n", commands[i].cmd, commands[i].description);
    }

    printf("\nGlobal Options:\n\n");
    printf("  -v, --version    Version information\n");
    printf("  -h, --help       Show this help\n");

    printf("\nRun '%s <command> --help' for command-specific help.\n\n", prog);
}

/**
 * @brief Print version.
 */
void print_version(void)
{
    printf("NoxTLS %s\n", NOXTLS_VERSION_STRING);
    printf("Build %s %s\n", __DATE__, __TIME__);
    printf("Copyright Argenox Technologies LLC. All Rights Reserved.\n");
}

/**
 * @internal
 * @brief Version command.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
static int version_command(int argc, uint8_t **argv)
{
    int show_all = 0;
    int i;

    for(i = 0; i < argc; i++) {
        const char *arg = (const char *)argv[i];
        if(strcmp(arg, "-a") == 0) {
            show_all = 1;
        } else if((strcmp(arg, "-h") == 0) || (strcmp(arg, "--help") == 0)) {
            printf("usage: noxtls version [-a]\n");
            return 0;
        } else {
            fprintf(stderr, "Error: unknown option '%s' for version\n", arg);
            return 1;
        }
    }

    printf("NoxTLS %s\n", NOXTLS_VERSION_STRING);
    if(show_all != 0) {
        printf("built on: %s %s\n", __DATE__, __TIME__);
#if defined(_WIN32)
        printf("platform: Windows\n");
#elif defined(__APPLE__)
        printf("platform: macOS\n");
#elif defined(__linux__)
        printf("platform: Linux\n");
#else
        printf("platform: generic\n");
#endif
        printf("features:");
#if NOXTLS_FEATURE_HASH
        printf(" HASH");
#endif
#if NOXTLS_FEATURE_HMAC
        printf(" HMAC");
#endif
#if NOXTLS_FEATURE_PBKDF2
        printf(" PBKDF2");
#endif
#if NOXTLS_FEATURE_SHA256
        printf(" SHA256");
#endif
#if NOXTLS_FEATURE_SHA512
        printf(" SHA512");
#endif
#if NOXTLS_FEATURE_SHA3
        printf(" SHA3");
#endif
#if NOXTLS_FEATURE_BLAKE2
        printf(" BLAKE2");
#endif
#if NOXTLS_FEATURE_BLAKE3
        printf(" BLAKE3");
#endif
#if NOXTLS_FEATURE_SM3
        printf(" SM3");
#endif
#if NOXTLS_FEATURE_AES
        printf(" AES");
#endif
#if NOXTLS_FEATURE_AES_GCM
        printf(" AES-GCM");
#endif
#if NOXTLS_FEATURE_AES_CBC_PKCS7
        printf(" AES-CBC-PKCS7");
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
        printf(" CHACHA20-POLY1305");
#endif
#if NOXTLS_FEATURE_RSA
        printf(" RSA");
#endif
#if NOXTLS_FEATURE_RSA_OAEP
        printf(" RSA-OAEP");
#endif
#if NOXTLS_FEATURE_ECC
        printf(" ECC");
#endif
#if NOXTLS_FEATURE_ECDSA
        printf(" ECDSA");
#endif
#if NOXTLS_FEATURE_ECDH
        printf(" ECDH");
#endif
#if NOXTLS_FEATURE_X25519
        printf(" X25519");
#endif
#if NOXTLS_FEATURE_X448
        printf(" X448");
#endif
#if NOXTLS_FEATURE_ED25519
        printf(" ED25519");
#endif
#if NOXTLS_FEATURE_ED448
        printf(" ED448");
#endif
#if NOXTLS_FEATURE_ML_DSA
        printf(" ML-DSA");
#endif
#if NOXTLS_FEATURE_ML_KEM
        printf(" ML-KEM");
#endif
#if NOXTLS_FEATURE_CERT
        printf(" X509");
#endif
#if NOXTLS_FEATURE_X509_CA
        printf(" X509-CA");
#endif
#if NOXTLS_FEATURE_KEY_WRITE
        printf(" KEY-WRITE");
#endif
#if NOXTLS_FEATURE_PKCS12
        printf(" PKCS12");
#endif
#if NOXTLS_FEATURE_OCSP
        printf(" OCSP");
#endif
#if NOXTLS_FEATURE_CMS
        printf(" CMS");
#endif
#if NOXTLS_FEATURE_TLS12
        printf(" TLS1.2");
#endif
#if NOXTLS_FEATURE_TLS13
        printf(" TLS1.3");
#endif
        printf("\n");
    }
    return 0;
}

/**
 * @internal
 * @brief List print commands.
 */
static void list_print_commands(void)
{
    size_t i;
    for(i = 0U; i < (sizeof(commands) / sizeof(commands[0])); i += 1U) {
        printf("%-14s", commands[i].cmd);
        if(((i + 1U) % 5U) == 0U) {
            printf("\n");
        }
    }
    if(((sizeof(commands) / sizeof(commands[0])) % 5U) != 0U) {
        printf("\n");
    }
}

/**
 * @internal
 * @brief List print digests.
 */
static void list_print_digests(void)
{
#if NOXTLS_FEATURE_MD4
    printf("md4\n");
#endif
#if NOXTLS_FEATURE_MD5
    printf("md5\n");
#endif
#if NOXTLS_FEATURE_SHA1
    printf("sha1\n");
#endif
#if NOXTLS_FEATURE_SHA224
    printf("sha224\n");
#endif
#if NOXTLS_FEATURE_SHA256
    printf("sha256\n");
#endif
#if NOXTLS_FEATURE_SHA384
    printf("sha384\n");
#endif
#if NOXTLS_FEATURE_SHA512
    printf("sha512\nsha512-224\nsha512-256\n");
#endif
#if NOXTLS_FEATURE_SHA3
    printf("sha3-224\nsha3-256\nsha3-384\nsha3-512\n");
#endif
#if NOXTLS_FEATURE_RIPEMD160
    printf("ripemd160\n");
#endif
#if NOXTLS_FEATURE_BLAKE2
    printf("blake2s-256\nblake2b-512\n");
#endif
#if NOXTLS_FEATURE_BLAKE3
    printf("blake3\n");
#endif
#if NOXTLS_FEATURE_SM3
    printf("sm3\n");
#endif
}

/**
 * @internal
 * @brief List print ciphers.
 */
static void list_print_ciphers(void)
{
#if NOXTLS_FEATURE_AES_128 && NOXTLS_FEATURE_AES_ECB
    printf("aes-128-ecb\n");
#endif
#if NOXTLS_FEATURE_AES_192 && NOXTLS_FEATURE_AES_ECB
    printf("aes-192-ecb\n");
#endif
#if NOXTLS_FEATURE_AES_256 && NOXTLS_FEATURE_AES_ECB
    printf("aes-256-ecb\n");
#endif
#if NOXTLS_FEATURE_AES_128 && NOXTLS_FEATURE_AES_CBC
    printf("aes-128-cbc\n");
#endif
#if NOXTLS_FEATURE_AES_192 && NOXTLS_FEATURE_AES_CBC
    printf("aes-192-cbc\n");
#endif
#if NOXTLS_FEATURE_AES_256 && NOXTLS_FEATURE_AES_CBC
    printf("aes-256-cbc\n");
#endif
#if NOXTLS_FEATURE_AES_128 && NOXTLS_FEATURE_AES_CTR
    printf("aes-128-ctr\n");
#endif
#if NOXTLS_FEATURE_AES_192 && NOXTLS_FEATURE_AES_CTR
    printf("aes-192-ctr\n");
#endif
#if NOXTLS_FEATURE_AES_256 && NOXTLS_FEATURE_AES_CTR
    printf("aes-256-ctr\n");
#endif
#if NOXTLS_FEATURE_AES_128 && NOXTLS_FEATURE_AES_CFB
    printf("aes-128-cfb\n");
#endif
#if NOXTLS_FEATURE_AES_192 && NOXTLS_FEATURE_AES_CFB
    printf("aes-192-cfb\n");
#endif
#if NOXTLS_FEATURE_AES_256 && NOXTLS_FEATURE_AES_CFB
    printf("aes-256-cfb\n");
#endif
#if NOXTLS_FEATURE_AES_128 && NOXTLS_FEATURE_AES_OFB
    printf("aes-128-ofb\n");
#endif
#if NOXTLS_FEATURE_AES_192 && NOXTLS_FEATURE_AES_OFB
    printf("aes-192-ofb\n");
#endif
#if NOXTLS_FEATURE_AES_256 && NOXTLS_FEATURE_AES_OFB
    printf("aes-256-ofb\n");
#endif
#if NOXTLS_FEATURE_AES_128 && NOXTLS_FEATURE_AES_GCM
    printf("aes-128-gcm\n");
#endif
#if NOXTLS_FEATURE_AES_192 && NOXTLS_FEATURE_AES_GCM
    printf("aes-192-gcm\n");
#endif
#if NOXTLS_FEATURE_AES_256 && NOXTLS_FEATURE_AES_GCM
    printf("aes-256-gcm\n");
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
    printf("chacha20-poly1305\n");
#endif
}

/**
 * @internal
 * @brief List command.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
static int list_command(int argc, uint8_t **argv)
{
    int show_cmds = 0;
    int show_digests = 0;
    int show_ciphers = 0;
    int i;

    if(argc <= 0) {
        show_cmds = 1;
    }
    for(i = 0; i < argc; i++) {
        const char *arg = (const char *)argv[i];
        if((strcmp(arg, "-h") == 0) || (strcmp(arg, "--help") == 0)) {
            printf("usage: noxtls list [-commands] [-digest-algorithms] [-cipher-algorithms]\n");
            return 0;
        } else if(strcmp(arg, "-commands") == 0) {
            show_cmds = 1;
        } else if(strcmp(arg, "-digest-algorithms") == 0) {
            show_digests = 1;
        } else if(strcmp(arg, "-cipher-algorithms") == 0) {
            show_ciphers = 1;
        } else {
            fprintf(stderr, "Error: unknown option '%s' for list\n", arg);
            return 1;
        }
    }

    if(show_cmds != 0) {
        list_print_commands();
    }
    if(show_digests != 0) {
        list_print_digests();
    }
    if(show_ciphers != 0) {
        list_print_ciphers();
    }
    return 0;
}

/**
 * @internal
 * @brief Help command.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
static int help_command(int argc, uint8_t **argv)
{
    (void)argc;
    (void)argv;
    print_usage((const uint8_t *)g_prog_name);
    return 0;
}

static int dispatch_embedded_app(
    int (*app_main)(int argc, char **argv),
    const char *app_name,
    const char *prefix_arg,
    int argc,
    uint8_t **argv)
{
    char **forwarded_argv = NULL;
    int extra = (prefix_arg != NULL) ? 2 : 1;
    int i;
    int rc;

    if((app_main == NULL) || (app_name == NULL)) {
        return 1;
    }

    forwarded_argv = (char **)malloc(sizeof(char *) * (size_t)(argc + extra + 1));
    if(forwarded_argv == NULL) {
        fprintf(stderr, "Error: memory allocation failed\n");
        return 1;
    }

    forwarded_argv[0] = (char *)app_name;
    if(prefix_arg != NULL) {
        forwarded_argv[1] = (char *)prefix_arg;
    }
    for(i = 0; i < argc; i++) {
        forwarded_argv[i + extra] = (char *)argv[i];
    }
    forwarded_argv[argc + extra] = NULL;

    rc = app_main(argc + extra, forwarded_argv);
    free(forwarded_argv);
    return rc;
}

/**
 * @internal
 * @brief Pkc command.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
static int pkc_command(int argc, uint8_t **argv)
{
    uint8_t *help_argv[] = {(uint8_t *)"-h"};

    if((argc <= 0) || (argv == NULL) || (argv[0] == NULL) ||
       (strcmp((const char *)argv[0], "--help") == 0) ||
       (strcmp((const char *)argv[0], "help") == 0)) {
        return dispatch_embedded_app(noxtls_pkc_app_main, "noxtls pkc", NULL, 1, help_argv);
    }
    return dispatch_embedded_app(noxtls_pkc_app_main, "noxtls pkc", NULL, argc, argv);
}

/**
 * @internal
 * @brief Cert command.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
static int cert_command(int argc, uint8_t **argv)
{
    uint8_t *help_argv[] = {(uint8_t *)"-h"};

    if((argc <= 0) || (argv == NULL) || (argv[0] == NULL) ||
       (strcmp((const char *)argv[0], "--help") == 0) ||
       (strcmp((const char *)argv[0], "help") == 0)) {
        return dispatch_embedded_app(noxtls_cert_app_main, "noxtls cert", NULL, 1, help_argv);
    }
    return dispatch_embedded_app(noxtls_cert_app_main, "noxtls cert", NULL, argc, argv);
}

/**
 * @internal
 * @brief Verify command.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
static int verify_command(int argc, uint8_t **argv)
{
    return dispatch_embedded_app(noxtls_cert_app_main, "noxtls verify", "verify", argc, argv);
}

/**
 * @internal
 * @brief Crl command.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
static int crl_command(int argc, uint8_t **argv)
{
    return dispatch_embedded_app(noxtls_cert_app_main, "noxtls crl", "crl", argc, argv);
}

/**
 * @internal
 * @brief Pkcs12 command.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
static int pkcs12_command(int argc, uint8_t **argv)
{
    return dispatch_embedded_app(noxtls_cert_app_main, "noxtls pkcs12", "pkcs12", argc, argv);
}

/**
 * @internal
 * @brief Ocsp command.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
static int ocsp_command(int argc, uint8_t **argv)
{
    return dispatch_embedded_app(noxtls_cert_app_main, "noxtls ocsp", "ocsp", argc, argv);
}

/**
 * @internal
 * @brief Cms command.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
static int cms_command(int argc, uint8_t **argv)
{
    return dispatch_embedded_app(noxtls_cert_app_main, "noxtls cms", "cms", argc, argv);
}

/**
 * @internal
 * @brief Certgen command.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
static int certgen_command(int argc, uint8_t **argv)
{
    uint8_t *help_argv[] = {(uint8_t *)"-h"};

    if((argc <= 0) || (argv == NULL) || (argv[0] == NULL) ||
       (strcmp((const char *)argv[0], "--help") == 0) ||
       (strcmp((const char *)argv[0], "help") == 0)) {
        return dispatch_embedded_app(noxtls_certgen_app_main, "noxtls certgen", NULL, 1, help_argv);
    }
    return dispatch_embedded_app(noxtls_certgen_app_main, "noxtls certgen", NULL, argc, argv);
}

/**
 * @internal
 * @brief Req command.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
static int req_command(int argc, uint8_t **argv)
{
    return dispatch_embedded_app(noxtls_certgen_app_main, "noxtls req", "req", argc, argv);
}

/**
 * @internal
 * @brief Ca command.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
static int ca_command(int argc, uint8_t **argv)
{
    return dispatch_embedded_app(noxtls_certgen_app_main, "noxtls ca", "ca", argc, argv);
}

/**
 * @internal
 * @brief Genpkey command.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
static int genpkey_command(int argc, uint8_t **argv)
{
    return dispatch_embedded_app(noxtls_certgen_app_main, "noxtls genpkey", "genpkey", argc, argv);
}

/**
 * @internal
 * @brief Genrsa command.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
static int genrsa_command(int argc, uint8_t **argv)
{
    return dispatch_embedded_app(noxtls_certgen_app_main, "noxtls genrsa", "genrsa", argc, argv);
}

/**
 * @internal
 * @brief Genec command.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
static int genec_command(int argc, uint8_t **argv)
{
    return dispatch_embedded_app(noxtls_certgen_app_main, "noxtls genec", "genec", argc, argv);
}

/**
 * @internal
 * @brief Gened25519 command.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
static int gened25519_command(int argc, uint8_t **argv)
{
    return dispatch_embedded_app(noxtls_certgen_app_main, "noxtls gened25519", "gened25519", argc, argv);
}

/**
 * @internal
 * @brief Gened448 command.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
static int gened448_command(int argc, uint8_t **argv)
{
    return dispatch_embedded_app(noxtls_certgen_app_main, "noxtls gened448", "gened448", argc, argv);
}

/**
 * @internal
 * @brief Genmldsa command.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
static int genmldsa_command(int argc, uint8_t **argv)
{
    return dispatch_embedded_app(noxtls_certgen_app_main, "noxtls genmldsa", "genmldsa", argc, argv);
}

/**
 * @internal
 * @brief Genslhdsa command.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
static int genslhdsa_command(int argc, uint8_t **argv)
{
    return dispatch_embedded_app(noxtls_certgen_app_main, "noxtls genslhdsa", "genslhdsa", argc, argv);
}

/**
 * @internal
 * @brief Base64 command.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
static int base64_command(int argc, uint8_t **argv)
{
    return dispatch_embedded_app(noxtls_base64_app_main, "noxtls base64", NULL, argc, argv);
}

/**
 * @internal
 * @brief Prime command.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
static int prime_command(int argc, uint8_t **argv)
{
    return dispatch_embedded_app(noxtls_prime_app_main, "noxtls prime", NULL, argc, argv);
}

/**
 * @brief Main.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
int main(int argc, char **argv)
{
    size_t i;
    int rc = 1;

    app_workspace_reset();
    if((argc > 0) && (argv[0] != NULL)) {
        g_prog_name = argv[0];
    }

    if(argc < 2) {
        print_usage((const uint8_t *)g_prog_name);
        app_workspace_reset();
        return 1;
    }

    if((strcmp(argv[1], "-h") == 0) || (strcmp(argv[1], "--help") == 0)) {
        print_usage((const uint8_t *)g_prog_name);
        app_workspace_reset();
        return 0;
    }
    if((strcmp(argv[1], "-v") == 0) || (strcmp(argv[1], "--version") == 0)) {
        print_version();
        app_workspace_reset();
        return 0;
    }

    for(i = 0U; i < (sizeof(commands) / sizeof(commands[0])); i += 1U) {
        if(strcmp(argv[1], commands[i].cmd) == 0) {
            rc = commands[i].handler(argc - 2, (uint8_t **)&argv[2]);
            app_workspace_reset();
            return rc;
        }
    }

    fprintf(stderr, "Error: unknown command '%s'\n", argv[1]);
    fprintf(stderr, "Run '%s --help' for usage.\n", g_prog_name);
    app_workspace_reset();
    return 1;
}
