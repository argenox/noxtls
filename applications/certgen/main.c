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
* Summary: Key, CSR, X.509 certificate, CA, and CRL utility using NoxTLS.
*          OpenSSL-compatible drop-in for genpkey, genrsa, genec, req, ca, crl.
*
*****************************************************************************/
/**
 * @file main.c
 * @brief Key, CSR, and certificate generation (genpkey, genrsa, genec, req, ca, crl) using NoxTLS.
 * @defgroup noxtls_app_certgen Certgen utility
 */

/* MUST be the FIRST #include: app-local noxtls_config.h (project policy)
 * MSVC searches the directory of the including header first for "..."
 * style includes; if a library header pulls in "noxtls_config.h" before
 * this app does, the top-level config wins. Hoisting our local one
 * here ensures _NOXTLS_CONFIG_H_ is set from THIS file. */
#include "noxtls_config.h"
#include "noxtls_version.h"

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
#include <time.h>

#include "noxtls_ct.h"
#include "noxtls_common.h"
#include "ca_commands.h"
#include "noxtls-lib/certs/noxtls_x509.h"
#if NOXTLS_FEATURE_X509_CA
#include "noxtls-lib/certs/noxtls_x509_ca.h"
#endif
#include "noxtls-lib/certs/certificates.h"
#include "noxtls-lib/certs/noxtls_keys.h"
#include "noxtls-lib/certs/asn1.h"
#include "utility/base64.h"
#include "noxtls-lib/pkc/rsa/noxtls_rsa.h"
#include "noxtls-lib/pkc/ecc/noxtls_ecc.h"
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
#if NOXTLS_FEATURE_ML_DSA
#include "noxtls-lib/pkc/mldsa/noxtls_mldsa.h"
#endif
#if NOXTLS_FEATURE_SLH_DSA
#include "noxtls-lib/pkc/slhdsa/noxtls_slhdsa.h"
#endif
#include "noxtls-lib/mdigest/noxtls_hash.h"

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
        memset(g_app_workspace, 0, g_app_workspace_off);
    }
    g_app_workspace_off = 0U;
}

#undef malloc
#undef free
#define malloc(n) app_workspace_alloc(n)
#define free(p)   app_workspace_free(p)

#ifdef NOXTLS_VERSION_STRING
#define CERTGEN_VERSION NOXTLS_VERSION_STRING
#else
#define CERTGEN_VERSION "0.5.50"
#endif

#define PKCS1_MAX_BYTES         (16384U)
#define SEC1_ECC_MAX_BYTES      (512U)
#define SPKI_MAX_BYTES          (16384U)
#define PKCS8_MAX_BYTES         (16384U)
#define PKCS8_PEM_MAX_BYTES     (24576U)
#define CERTGEN_PATH_MAX        (512U)
#define CERTGEN_KEYPUB_BASE_MAX ((CERTGEN_PATH_MAX) - 5U)

#if NOXTLS_FEATURE_SLH_DSA
#define CERTGEN_CERT_DER_MAX    (64U * 1024U)
#elif NOXTLS_FEATURE_ML_DSA
#define CERTGEN_CERT_DER_MAX    (16U * 1024U)
#else
#define CERTGEN_CERT_DER_MAX    (8192U)
#endif
#define CERTGEN_PEM_MAX         (CERTGEN_CERT_DER_MAX * 2U)

/* ============================================================================
 * File, string, and PEM helpers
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
 * @brief Cg lower.
 * @param c Parameter.
 * @return Status code or result value.
 */
static uint8_t cg_lower(uint8_t c)
{
    return ((c >= (uint8_t)'A') && (c <= (uint8_t)'Z')) ? (uint8_t)(c + 32U) : c;
}

/**
 * @internal
 * @brief Cg strcasecmp.
 * @param a Parameter.
 * @param b Parameter.
 * @return Status code or result value.
 */
static int cg_strcasecmp(const char *a, const char *b)
{
    while((*a != '\0') && (*b != '\0')) {
        uint8_t ca = cg_lower((uint8_t)*a);
        uint8_t cb = cg_lower((uint8_t)*b);
        if(ca != cb) {
            return (int)ca - (int)cb;
        }
        a++;
        b++;
    }
    return (int)cg_lower((uint8_t)*a) - (int)cg_lower((uint8_t)*b);
}

/**
 * @internal
 * @brief Cg strncasecmp.
 * @param a Parameter.
 * @param b Parameter.
 * @param n Parameter.
 * @return Status code or result value.
 */
static int cg_strncasecmp(const char *a, const char *b, size_t n)
{
    size_t i;

    for(i = 0U; i < n; i++) {
        uint8_t ca = cg_lower((uint8_t)a[i]);
        uint8_t cb = cg_lower((uint8_t)b[i]);
        if((ca != cb) || (ca == 0U)) {
            return (int)ca - (int)cb;
        }
    }
    return 0;
}

/**
 * @internal
 * @brief Parse outform flag.
 * @param outform Parameter.
 * @param is_der Parameter.
 * @return Status code or result value.
 */
static int parse_outform_flag(const uint8_t *outform, int *is_der)
{
    if(cg_strcasecmp((const char *)outform, "DER") == 0) {
        *is_der = 1;
        return 1;
    }
    if(cg_strcasecmp((const char *)outform, "PEM") == 0) {
        *is_der = 0;
        return 1;
    }
    fprintf(stderr, "Error: -outform must be DER or PEM\n");
    return 0;
}

/**
 * @internal
 * @brief Print version.
 */
static void print_version(void)
{
    printf("certgen %s (NoxTLS)\n", CERTGEN_VERSION);
}

/**
 * @internal
 * @brief Print usage.
 * @param prog Parameter.
 */
static void print_usage(const uint8_t *prog)
{
    printf("Usage: %s <command> [options]\n\n", (const char *)prog);
    printf("Commands (OpenSSL-compatible):\n");
    printf("  genpkey     Generate private key (RSA, EC, Ed25519, Ed448, X25519, X448, ML-DSA, SLH-DSA)\n");
    printf("  genrsa      Generate RSA private key (.key + .pub)\n");
    printf("  genec       Generate EC private key (NIST, Brainpool, secp-k1)\n");
#if NOXTLS_FEATURE_ED25519
    printf("  gened25519  Generate Ed25519 key pair (PKCS#8 seed + RFC 8410 SPKI .pub)\n");
#endif
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
    printf("  gened448    Generate Ed448 key pair (PKCS#8 seed + RFC 8410 SPKI .pub)\n");
#endif
#if NOXTLS_FEATURE_ML_DSA
    printf("  genmldsa    Generate ML-DSA (FIPS 204) post-quantum key pair\n");
#endif
#if NOXTLS_FEATURE_SLH_DSA
    printf("  genslhdsa   Generate SLH-DSA (FIPS 205) post-quantum key pair\n");
#endif
    printf("  req         Generate/inspect PKCS#10 CSR or self-signed X.509 certificate\n");
    printf("  ca          Sign a certificate request with a CA key (needs NOXTLS_FEATURE_X509_CA)\n");
    printf("  crl         Write a certificate revocation list (needs NOXTLS_FEATURE_X509_CA)\n\n");
    printf("genpkey options:\n");
    printf("  -algorithm <alg>   RSA|EC|ED25519|ED448|X25519|X448|ML-DSA-44|ML-DSA-65|ML-DSA-87|SLH-DSA-...\n");
    printf("  -pkeyopt <opt:val> rsa_keygen_bits:2048 | ec_paramgen_curve:P-256 (repeatable)\n");
    printf("  -out <file>        Output private key file (default: stdout)\n");
    printf("  -outpubkey <file>  Optional SPKI public key output file (PEM)\n");
    printf("  -outform PEM|DER   Output format (default: PEM)\n");
    printf("  -passout <arg>     Encrypt PKCS#8 key (pass:<pwd>, env:<VAR>, file:<path>)\n\n");
    printf("req options:\n");
    printf("  -new               Create a PKCS#10 CSR (all key types)\n");
    printf("  -x509              Create a self-signed X.509 v3 certificate\n");
    printf("  -newkey <spec>     Generate key inline: rsa:2048, ec:P-256, ec:P-384, ed25519, ed448, mldsa65...\n");
    printf("  -keyout <file>     Output file for -newkey generated private key\n");
    printf("  -nodes / -noenc    Do not encrypt -newkey output key\n");
    printf("  -key <file>        Existing private key (RSA, EC, Ed25519, Ed448, ML-DSA, SLH-DSA)\n");
    printf("  -pub <file>        Companion SPKI .pub for existing ML-DSA/SLH-DSA key\n");
    printf("  -passin <arg>      Passphrase for encrypted -key (pass:<pwd>, env:<VAR>, file:<path>)\n");
    printf("  -passout <arg>     Encrypt -keyout private key (pass:<pwd>, env:<VAR>, file:<path>)\n");
    printf("  -out <file>        Output CSR or certificate file (default: stdout)\n");
    printf("  -outform PEM|DER   Output format (default: PEM)\n");
    printf("  -days <n>          Certificate validity in days (default: 365)\n");
    printf("  -subj <dn>         Subject DN (/C=US/ST=CA/O=Argenox/CN=localhost or C=US, O=...)\n");
    printf("  -set_serial <v>    Explicit serial (hex 0x... or decimal; default: 16 random CSPRNG bytes)\n");
    printf("  -addext <spec>     Repeatable X.509 extension (subjectAltName, basicConstraints,\n");
    printf("                     keyUsage, extendedKeyUsage, subjectKeyIdentifier, authorityKeyIdentifier)\n");
    printf("  --san <list>       Alias for subjectAltName\n");
    printf("  --ca / --pathlen   Aliases for basicConstraints CA:TRUE / pathlen\n");
    printf("  --ku / --eku       Aliases for keyUsage / extendedKeyUsage\n");
    printf("  -sha256|-sha384|-sha512  Signature digest algorithm\n");
    printf("  -in <csr>          Inspect/verify existing CSR [-inform PEM|DER] [-text] [-verify] [-subject] [-noout]\n\n");
    printf("Examples:\n");
    printf("  %s genpkey -algorithm ED25519 -out ed.key\n", (const char *)prog);
    printf("  %s req -x509 -newkey rsa:2048 -keyout server.key -out server.crt -days 365 -nodes \\\n", (const char *)prog);
    printf("         -subj \"/C=US/O=Argenox/CN=localhost\" -addext \"basicConstraints=CA:FALSE\" \\\n");
    printf("         -addext \"subjectAltName=DNS:localhost,IP:127.0.0.1\"\n");
    printf("  %s req -in req.csr -text -verify -noout\n", (const char *)prog);
}

/* ============================================================================
 * Key material DER writers and curve/parameter resolvers
 * ============================================================================ */

/**
 * @internal
 * @brief Certgen write private.
 * @param material Parameter.
 * @param format Parameter.
 * @param out Parameter.
 * @param out_max Parameter.
 * @return Status code or result value.
 */
static uint32_t certgen_write_private(const noxtls_key_material_t *material, noxtls_key_format_t format,
                                      uint8_t *out, uint32_t out_max)
{
    uint32_t len = 0U;

    if(noxtls_key_write_private_der(material, format, out, out_max, &len) != NOXTLS_RETURN_SUCCESS) {
        return 0U;
    }
    return len;
}

/**
 * @internal
 * @brief Certgen write public.
 * @param material Parameter.
 * @param format Parameter.
 * @param out Parameter.
 * @param out_max Parameter.
 * @return Status code or result value.
 */
static uint32_t certgen_write_public(const noxtls_key_material_t *material, noxtls_key_format_t format,
                                     uint8_t *out, uint32_t out_max)
{
    uint32_t len = 0U;

    if(noxtls_key_write_public_der(material, format, out, out_max, &len) != NOXTLS_RETURN_SUCCESS) {
        return 0U;
    }
    return len;
}

/**
 * @internal
 * @brief Encode pkcs1 rsa der.
 * @param key Parameter.
 * @param out Parameter.
 * @param out_max Parameter.
 * @return Status code or result value.
 */
static uint32_t encode_pkcs1_rsa_der(const rsa_key_t *key, uint8_t *out, uint32_t out_max)
{
    noxtls_key_material_t material = {0};

    material.type = NOXTLS_KEY_TYPE_RSA;
    material.rsa = key;
    return certgen_write_private(&material, NOXTLS_KEY_FORMAT_TRADITIONAL, out, out_max);
}

/**
 * @internal
 * @brief Encode rsa public spki der.
 * @param key Parameter.
 * @param out Parameter.
 * @param out_max Parameter.
 * @return Status code or result value.
 */
static uint32_t encode_rsa_public_spki_der(const rsa_key_t *key, uint8_t *out, uint32_t out_max)
{
    noxtls_key_material_t material = {0};

    material.type = NOXTLS_KEY_TYPE_RSA;
    material.rsa = key;
    return certgen_write_public(&material, NOXTLS_KEY_FORMAT_SPKI, out, out_max);
}

/**
 * @internal
 * @brief Certgen ec point.
 * @param key Parameter.
 * @param out Parameter.
 * @param out_max Parameter.
 * @return Status code or result value.
 */
static uint32_t certgen_ec_point(const ecc_key_t *key, uint8_t *out, uint32_t out_max)
{
    uint32_t size;

    if(key == NULL || key->curve == NULL) {
        return 0U;
    }
    size = key->curve->size;
    if(out_max < 1U + 2U * size) {
        return 0U;
    }
    out[0] = 0x04U;
    memcpy(out + 1, key->Q.x, size);
    memcpy(out + 1 + size, key->Q.y, size);
    return 1U + 2U * size;
}

/**
 * @internal
 * @brief Encode sec1 ecc der.
 * @param key Parameter.
 * @param out Parameter.
 * @param out_max Parameter.
 * @return Status code or result value.
 */
static uint32_t encode_sec1_ecc_der(const ecc_key_t *key, uint8_t *out, uint32_t out_max)
{
    noxtls_key_material_t material = {0};
    uint8_t point[1U + 2U * ECC_MAX_KEY_SIZE];

    material.type = NOXTLS_KEY_TYPE_EC;
    material.pub_len = certgen_ec_point(key, point, sizeof(point));
    if(material.pub_len == 0U) {
        return 0U;
    }
    material.param = (uint32_t)key->curve_kind;
    material.priv = key->d;
    material.priv_len = key->d_size;
    material.pub = point;
    return certgen_write_private(&material, NOXTLS_KEY_FORMAT_TRADITIONAL, out, out_max);
}

/**
 * @internal
 * @brief Encode ec public spki der.
 * @param key Parameter.
 * @param out Parameter.
 * @param out_max Parameter.
 * @return Status code or result value.
 */
static uint32_t encode_ec_public_spki_der(const ecc_key_t *key, uint8_t *out, uint32_t out_max)
{
    noxtls_key_material_t material = {0};
    uint8_t point[1U + 2U * ECC_MAX_KEY_SIZE];

    material.type = NOXTLS_KEY_TYPE_EC;
    material.pub_len = certgen_ec_point(key, point, sizeof(point));
    if(material.pub_len == 0U) {
        return 0U;
    }
    material.param = (uint32_t)key->curve_kind;
    material.pub = point;
    return certgen_write_public(&material, NOXTLS_KEY_FORMAT_SPKI, out, out_max);
}

/**
 * @internal
 * @brief Encode pkcs8 raw der.
 * @param type Parameter.
 * @param param Parameter.
 * @param sk Parameter.
 * @param sk_len Parameter.
 * @param out Parameter.
 * @param out_max Parameter.
 * @return Status code or result value.
 */
static uint32_t encode_pkcs8_raw_der(noxtls_key_type_t type, uint32_t param,
                                     const uint8_t *sk, uint32_t sk_len, uint8_t *out, uint32_t out_max)
{
    noxtls_key_material_t material = {0};

    material.type = type;
    material.param = param;
    material.priv = sk;
    material.priv_len = sk_len;
    return certgen_write_private(&material, NOXTLS_KEY_FORMAT_PKCS8, out, out_max);
}

/**
 * @internal
 * @brief Encode raw spki der.
 * @param type Parameter.
 * @param param Parameter.
 * @param pk Parameter.
 * @param pk_len Parameter.
 * @param out Parameter.
 * @param out_max Parameter.
 * @return Status code or result value.
 */
static uint32_t encode_raw_spki_der(noxtls_key_type_t type, uint32_t param,
                                    const uint8_t *pk, uint32_t pk_len, uint8_t *out, uint32_t out_max)
{
    noxtls_key_material_t material = {0};

    material.type = type;
    material.param = param;
    material.pub = pk;
    material.pub_len = pk_len;
    return certgen_write_public(&material, NOXTLS_KEY_FORMAT_SPKI, out, out_max);
}

/**
 * @internal
 * @brief Parse ec curve name.
 * @param curve Parameter.
 * @param out_curve Parameter.
 * @return Status code or result value.
 */
static int parse_ec_curve_name(const char *curve, ecc_curve_t *out_curve)
{
    if(curve == NULL || out_curve == NULL) {
        return 0;
    }
    if(cg_strcasecmp(curve, "secp192r1") == 0 || cg_strcasecmp(curve, "prime192v1") == 0 || cg_strcasecmp(curve, "P-192") == 0) {
        *out_curve = NOXTLS_ECC_SECP192R1;
        return 1;
    }
    if(cg_strcasecmp(curve, "secp224r1") == 0 || cg_strcasecmp(curve, "P-224") == 0) {
        *out_curve = NOXTLS_ECC_SECP224R1;
        return 1;
    }
    if(cg_strcasecmp(curve, "prime256v1") == 0 || cg_strcasecmp(curve, "secp256r1") == 0 || cg_strcasecmp(curve, "P-256") == 0) {
        *out_curve = NOXTLS_ECC_SECP256R1;
        return 1;
    }
    if(cg_strcasecmp(curve, "secp384r1") == 0 || cg_strcasecmp(curve, "P-384") == 0) {
        *out_curve = NOXTLS_ECC_SECP384R1;
        return 1;
    }
    if(cg_strcasecmp(curve, "secp521r1") == 0 || cg_strcasecmp(curve, "P-521") == 0) {
        *out_curve = NOXTLS_ECC_SECP521R1;
        return 1;
    }
    if(cg_strcasecmp(curve, "brainpoolP256r1") == 0 || cg_strcasecmp(curve, "bp256r1") == 0) {
        *out_curve = NOXTLS_ECC_BP256R1;
        return 1;
    }
    if(cg_strcasecmp(curve, "brainpoolP384r1") == 0 || cg_strcasecmp(curve, "bp384r1") == 0) {
        *out_curve = NOXTLS_ECC_BP384R1;
        return 1;
    }
    if(cg_strcasecmp(curve, "brainpoolP512r1") == 0 || cg_strcasecmp(curve, "bp512r1") == 0) {
        *out_curve = NOXTLS_ECC_BP512R1;
        return 1;
    }
    if(cg_strcasecmp(curve, "secp192k1") == 0) {
        *out_curve = NOXTLS_ECC_SECP192K1;
        return 1;
    }
    if(cg_strcasecmp(curve, "secp224k1") == 0) {
        *out_curve = NOXTLS_ECC_SECP224K1;
        return 1;
    }
    if(cg_strcasecmp(curve, "secp256k1") == 0) {
        *out_curve = NOXTLS_ECC_SECP256K1;
        return 1;
    }
    return 0;
}

static const char *ec_curve_display_name(ecc_curve_t curve)
{
    switch(curve) {
        case NOXTLS_ECC_SECP192R1: return "secp192r1";
        case NOXTLS_ECC_SECP224R1: return "secp224r1";
        case NOXTLS_ECC_SECP256R1: return "prime256v1";
        case NOXTLS_ECC_SECP384R1: return "secp384r1";
        case NOXTLS_ECC_SECP521R1: return "secp521r1";
        case NOXTLS_ECC_BP256R1:   return "brainpoolP256r1";
        case NOXTLS_ECC_BP384R1:   return "brainpoolP384r1";
        case NOXTLS_ECC_BP512R1:   return "brainpoolP512r1";
        case NOXTLS_ECC_SECP192K1: return "secp192k1";
        case NOXTLS_ECC_SECP224K1: return "secp224k1";
        case NOXTLS_ECC_SECP256K1: return "secp256k1";
        default:                   return "unknown";
    }
}

/**
 * @internal
 * @brief Parse rsa bits int.
 * @param b Parameter.
 * @param out_bits Parameter.
 * @return Status code or result value.
 */
static int parse_rsa_bits_int(int b, rsa_key_size_t *out_bits)
{
    if(b == 1024) { *out_bits = RSA_1024_BIT; return 1; }
    if(b == 2048) { *out_bits = RSA_2048_BIT; return 1; }
    if(b == 3072) { *out_bits = RSA_3072_BIT; return 1; }
    if(b == 4096) { *out_bits = RSA_4096_BIT; return 1; }
    return 0;
}

#if NOXTLS_FEATURE_ML_DSA
/**
 * @internal
 * @brief Mldsa param from name.
 * @param name Parameter.
 * @param out_param Parameter.
 * @return Status code or result value.
 */
static int mldsa_param_from_name(const uint8_t *name, noxtls_mldsa_param_t *out_param)
{
    const char *s = (const char *)name;
    if(cg_strcasecmp(s, "ml-dsa-44") == 0 || cg_strcasecmp(s, "mldsa44") == 0) {
        *out_param = NOXTLS_MLDSA_44;
        return 0;
    }
    if(cg_strcasecmp(s, "ml-dsa-65") == 0 || cg_strcasecmp(s, "mldsa65") == 0) {
        *out_param = NOXTLS_MLDSA_65;
        return 0;
    }
    if(cg_strcasecmp(s, "ml-dsa-87") == 0 || cg_strcasecmp(s, "mldsa87") == 0) {
        *out_param = NOXTLS_MLDSA_87;
        return 0;
    }
    return -1;
}
#endif

#if NOXTLS_FEATURE_SLH_DSA
/**
 * @internal
 * @brief Slhdsa param from name.
 * @param name Parameter.
 * @param out_param Parameter.
 * @return Status code or result value.
 */
static int slhdsa_param_from_name(const uint8_t *name, noxtls_slhdsa_param_t *out_param)
{
    const char *s = (const char *)name;
#define MATCH_SLH(n, e) \
    if(cg_strcasecmp(s, (n)) == 0) { *out_param = (e); return 0; }
    MATCH_SLH("slh-dsa-sha2-128s", NOXTLS_SLHDSA_SHA2_128S)
    MATCH_SLH("slh-dsa-sha2-128f", NOXTLS_SLHDSA_SHA2_128F)
    MATCH_SLH("slh-dsa-sha2-192s", NOXTLS_SLHDSA_SHA2_192S)
    MATCH_SLH("slh-dsa-sha2-192f", NOXTLS_SLHDSA_SHA2_192F)
    MATCH_SLH("slh-dsa-sha2-256s", NOXTLS_SLHDSA_SHA2_256S)
    MATCH_SLH("slh-dsa-sha2-256f", NOXTLS_SLHDSA_SHA2_256F)
    MATCH_SLH("slh-dsa-shake-128s", NOXTLS_SLHDSA_SHAKE_128S)
    MATCH_SLH("slh-dsa-shake-128f", NOXTLS_SLHDSA_SHAKE_128F)
    MATCH_SLH("slh-dsa-shake-192s", NOXTLS_SLHDSA_SHAKE_192S)
    MATCH_SLH("slh-dsa-shake-192f", NOXTLS_SLHDSA_SHAKE_192F)
    MATCH_SLH("slh-dsa-shake-256s", NOXTLS_SLHDSA_SHAKE_256S)
    MATCH_SLH("slh-dsa-shake-256f", NOXTLS_SLHDSA_SHAKE_256F)
#undef MATCH_SLH
    return -1;
}
#endif

/**
 * @internal
 * @brief Parse OpenSSL passarg (`pass:<pw>`, `env:<VAR>`, or `file:<path>`).
 * @param arg Passphrase argument string.
 * @param out Output buffer for the resolved passphrase.
 * @param out_max Capacity of @p out in bytes.
 * @return Resolved password length in bytes, or 0 on error.
 */
static uint32_t parse_pass_arg(const char *arg, uint8_t *out, uint32_t out_max)
{
    if(arg == NULL || out == NULL || out_max < 2U) {
        return 0U;
    }
    if(strncmp(arg, "pass:", 5U) == 0) {
        const char *pw = arg + 5;
        size_t len = strlen(pw);
        if(len == 0U || len >= (size_t)out_max) {
            fprintf(stderr, "Error: invalid pass: argument length\n");
            return 0U;
        }
        memcpy(out, pw, len);
        out[len] = 0U;
        return (uint32_t)len;
    }
    if(strncmp(arg, "env:", 4U) == 0) {
        const char *envv = getenv(arg + 4);
        size_t len;
        if(envv == NULL || envv[0] == '\0') {
            fprintf(stderr, "Error: environment variable '%s' not set or empty\n", arg + 4);
            return 0U;
        }
        len = strlen(envv);
        if(len >= (size_t)out_max) {
            fprintf(stderr, "Error: passphrase from env:%s too long\n", arg + 4);
            return 0U;
        }
        memcpy(out, envv, len);
        out[len] = 0U;
        return (uint32_t)len;
    }
    if(strncmp(arg, "file:", 5U) == 0) {
        FILE *fp = noxtls_fopen((const uint8_t *)(arg + 5), (const uint8_t *)"rb");
        size_t len;
        if(fp == NULL) {
            fprintf(stderr, "Error: cannot open passphrase file '%s'\n", arg + 5);
            return 0U;
        }
        len = fread(out, 1U, (size_t)out_max - 1U, fp);
        fclose(fp);
        out[len] = 0U;
        while(len > 0U && (out[len - 1U] == '\n' || out[len - 1U] == '\r')) {
            out[--len] = 0U;
        }
        if(len == 0U) {
            fprintf(stderr, "Error: passphrase file '%s' is empty\n", arg + 5);
            return 0U;
        }
        return (uint32_t)len;
    }
    fprintf(stderr, "Error: unsupported pass argument '%s' (expected pass:..., env:..., or file:...)\n", arg);
    return 0U;
}

/**
 * @internal
 * @brief Is known ext.
 * @param s Parameter.
 * @return Status code or result value.
 */
static int is_known_ext(const uint8_t *s)
{
    if(s[0] == 'k' && s[1] == 'e' && s[2] == 'y' && s[3] == '\0') {
        return 1;
    }
    if(s[0] == 'p' && s[1] == 'u' && s[2] == 'b' && s[3] == '\0') {
        return 1;
    }
    if(s[0] == 'p' && s[1] == 'e' && s[2] == 'm' && s[3] == '\0') {
        return 1;
    }
    if(s[0] == 'd' && s[1] == 'e' && s[2] == 'r' && s[3] == '\0') {
        return 1;
    }
    return 0;
}

/**
 * @internal
 * @brief Build key pub paths.
 * @param out_file Parameter.
 * @param key_path Parameter.
 * @param pub_path Parameter.
 * @param path_max Parameter.
 */
static void build_key_pub_paths(const uint8_t *out_file, uint8_t *key_path, uint8_t *pub_path, size_t path_max)
{
    if(out_file == NULL || key_path == NULL || pub_path == NULL || path_max == 0U) {
        return;
    }
    size_t max_base = path_max > 5U ? (size_t)path_max - 5U : 0U;
    if(max_base > CERTGEN_KEYPUB_BASE_MAX) {
        max_base = CERTGEN_KEYPUB_BASE_MAX;
    }
    if(max_base == 0U) {
        key_path[0] = '\0';
        pub_path[0] = '\0';
        return;
    }
    const char *out_s = (const char *)out_file;
    const char *last_slash = strrchr(out_s, '/');
#ifdef _WIN32
    const char *last_back = strrchr(out_s, '\\');
    if(last_back != NULL && (last_slash == NULL || last_back > last_slash)) {
        last_slash = last_back;
    }
#endif
    const char *last_dot = strrchr(out_s, '.');
    uint8_t base_buf[CERTGEN_KEYPUB_BASE_MAX + 1U];
    if(last_dot != NULL && last_dot > last_slash && last_dot[1] != '\0') {
        const char *suf = last_dot + 1;
        uint8_t suf_lower[8];
        size_t j = 0U;
        while(j < sizeof(suf_lower) - 1U && suf[j] != '\0') {
            suf_lower[j] = cg_lower((uint8_t)suf[j]);
            j++;
        }
        suf_lower[j] = '\0';
        if(is_known_ext(suf_lower)) {
            size_t base_len = (size_t)(last_dot - out_s);
            if(base_len >= sizeof(base_buf)) {
                base_len = sizeof(base_buf) - 1U;
            }
            if(base_len > max_base) {
                base_len = max_base;
            }
            memcpy(base_buf, out_s, base_len);
            base_buf[base_len] = '\0';
            snprintf((char *)key_path, path_max, "%s.key", (const char *)base_buf);
            snprintf((char *)pub_path, path_max, "%s.pub", (const char *)base_buf);
            return;
        }
    }
    {
        size_t ol = strlen(out_s);
        if(ol > max_base) {
            ol = max_base;
        }
        if(ol >= sizeof(base_buf)) {
            ol = sizeof(base_buf) - 1U;
        }
        memcpy(base_buf, out_s, ol);
        base_buf[ol] = '\0';
        snprintf((char *)key_path, path_max, "%s.key", (const char *)base_buf);
        snprintf((char *)pub_path, path_max, "%s.pub", (const char *)base_buf);
    }
}

/**
 * @internal
 * @brief Write der as pem.
 * @param fp Parameter.
 * @param der_buf Parameter.
 * @param der_len Parameter.
 * @param label Parameter.
 * @return Status code or result value.
 */
static int write_der_as_pem(FILE *fp, const uint8_t *der_buf, uint32_t der_len, const uint8_t *label)
{
    uint8_t *pem;
    uint32_t pem_max;
    uint32_t pem_len = 0U;
    int result = -1;

    if(fp == NULL || der_buf == NULL || label == NULL) {
        return -1;
    }
    pem_max = noxtls_pem_buffer_size((uint32_t)strlen((const char *)label), der_len);
    if(pem_max == 0U) {
        return -1;
    }
    pem = (uint8_t *)malloc(pem_max);
    if(pem == NULL) {
        return -1;
    }
    if(noxtls_pem_encode(label, der_buf, der_len, pem, pem_max, &pem_len) == NOXTLS_RETURN_SUCCESS &&
       fwrite(pem, 1U, pem_len, fp) == pem_len) {
        result = 0;
    }
    noxtls_secure_zero(pem, pem_max);
    free(pem);
    return result;
}

/**
 * @internal
 * @brief Write key material in PKCS#8 (or encrypted PKCS#8 when password_len > 0) to fp.
 * @param fp Parameter.
 * @param material Parameter.
 * @param is_der Parameter.
 * @param password Parameter.
 * @param password_len Parameter.
 * @return Status code or result value.
 */
static int write_pkcs8_material(FILE *fp, const noxtls_key_material_t *material, int is_der,
                                const uint8_t *password, uint32_t password_len)
{
    uint8_t *out = NULL;
    uint32_t out_len = 0U;
    noxtls_return_t rc;
    int ok = 0;

    if(fp == NULL || material == NULL) {
        return 0;
    }
    out = (uint8_t *)malloc(PKCS8_PEM_MAX_BYTES);
    if(out == NULL) {
        fprintf(stderr, "Error: out of memory\n");
        return 0;
    }

    if(password != NULL && password_len > 0U) {
#if NOXTLS_FEATURE_KEY_WRITE
        if(is_der != 0) {
            rc = noxtls_key_write_encrypted_pkcs8_der(material, password, password_len, 0U,
                                                      out, PKCS8_PEM_MAX_BYTES, &out_len);
        } else {
            rc = noxtls_key_write_encrypted_pkcs8_pem(material, password, password_len, 0U,
                                                      out, PKCS8_PEM_MAX_BYTES, &out_len);
        }
#else
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
#endif
        if(rc == NOXTLS_RETURN_NOT_SUPPORTED) {
            fprintf(stderr, "Error: encrypted PKCS#8 output requires NOXTLS_FEATURE_KEY_WRITE, NOXTLS_FEATURE_PBKDF2, and NOXTLS_FEATURE_AES_CBC\n");
            goto done;
        }
        if(rc != NOXTLS_RETURN_SUCCESS) {
            fprintf(stderr, "Error: encrypted PKCS#8 output failed (%d)\n", (int)rc);
            goto done;
        }
    } else {
        if(is_der != 0) {
            rc = noxtls_key_write_private_der(material, NOXTLS_KEY_FORMAT_PKCS8,
                                              out, PKCS8_PEM_MAX_BYTES, &out_len);
        } else {
            rc = noxtls_key_write_private_pem(material, NOXTLS_KEY_FORMAT_PKCS8,
                                              out, PKCS8_PEM_MAX_BYTES, &out_len);
        }
        if(rc != NOXTLS_RETURN_SUCCESS) {
            fprintf(stderr, "Error: PKCS#8 key encoding failed (%d)\n", (int)rc);
            goto done;
        }
    }

    if(fwrite(out, 1U, out_len, fp) != (size_t)out_len) {
        fprintf(stderr, "Error: write failed\n");
        goto done;
    }
    ok = 1;

done:
    noxtls_secure_zero(out, PKCS8_PEM_MAX_BYTES);
    free(out);
    return ok;
}

/* ============================================================================
 * genec / genrsa / gened25519 / gened448 / genmldsa / genslhdsa commands
 * ============================================================================ */

/**
 * @internal
 * @brief Certgen hex nibble.
 * @param c Parameter.
 * @return Status code or result value.
 */
static int certgen_hex_nibble(uint8_t c)
{
    if((c >= (uint8_t)'0') && (c <= (uint8_t)'9')) {
        return (int)(c - (uint8_t)'0');
    }
    if((c >= (uint8_t)'a') && (c <= (uint8_t)'f')) {
        return 10 + (int)(c - (uint8_t)'a');
    }
    if((c >= (uint8_t)'A') && (c <= (uint8_t)'F')) {
        return 10 + (int)(c - (uint8_t)'A');
    }
    return -1;
}

/**
 * @internal
 * @brief Certgen parse scalar hex.
 * @param text Parameter.
 * @param out Parameter.
 * @param out_max Parameter.
 * @param out_len Parameter.
 * @return Status code or result value.
 */
static int certgen_parse_scalar_hex(const uint8_t *text, uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    size_t text_len;
    size_t i;
    size_t out_pos = 0U;

    if((text == NULL) || (out == NULL) || (out_len == NULL)) {
        return 0;
    }
    *out_len = 0U;
    text_len = strlen((const char *)text);
    if((text_len >= 2U) && (text[0] == (uint8_t)'0') &&
       ((text[1] == (uint8_t)'x') || (text[1] == (uint8_t)'X'))) {
        text += 2;
        text_len -= 2U;
    }
    if((text_len == 0U) || (((text_len + 1U) / 2U) > (size_t)out_max)) {
        return 0;
    }

    if((text_len & 1U) != 0U) {
        int nibble = certgen_hex_nibble(text[0]);
        if(nibble < 0) {
            return 0;
        }
        out[out_pos] = (uint8_t)nibble;
        out_pos += 1U;
        i = 1U;
    } else {
        i = 0U;
    }
    for(; i < text_len; i += 2U) {
        int hi = certgen_hex_nibble(text[i]);
        int lo = certgen_hex_nibble(text[i + 1U]);
        if((hi < 0) || (lo < 0)) {
            noxtls_secure_zero(out, (size_t)out_max);
            return 0;
        }
        out[out_pos] = (uint8_t)(((uint32_t)hi << 4U) | (uint32_t)lo);
        out_pos += 1U;
    }
    *out_len = (uint32_t)out_pos;
    return 1;
}

/**
 * @internal
 * @brief Certgen scalar bit length.
 * @param value Parameter.
 * @param value_len Parameter.
 * @return Status code or result value.
 */
static uint32_t certgen_scalar_bit_length(const uint8_t *value, uint32_t value_len)
{
    uint32_t bits;
    uint8_t first;

    if(value == NULL) {
        return 0U;
    }
    while((value_len > 0U) && (value[0] == 0U)) {
        value++;
        value_len--;
    }
    if(value_len == 0U) {
        return 0U;
    }

    bits = value_len * 8U;
    first = value[0];
    while((first & 0x80U) == 0U) {
        first = (uint8_t)(first << 1U);
        bits--;
    }
    return bits;
}

/**
 * @internal
 * @brief Cmd genec.
 * @param argc Parameter.
 * @param argv Parameter.
 * @param prog Parameter.
 * @return Status code or result value.
 */
static int cmd_genec(int argc, uint8_t **argv, const uint8_t *prog)
{
    (void)prog;
    const uint8_t *out_file = NULL;
    const uint8_t *outform = (const uint8_t *)"PEM";
    const uint8_t *scalar_hex = NULL;
    ecc_curve_t curve_type = NOXTLS_ECC_SECP256R1;
    int is_der = 0;
    int i;

    for(i = 1; i < argc; i++) {
        if(noxtls_u8_strcmp(argv[i], (const uint8_t *)"-out") == 0 && i + 1 < argc) {
            out_file = argv[++i];
        } else if(noxtls_u8_strcmp(argv[i], (const uint8_t *)"-outform") == 0 && i + 1 < argc) {
            outform = argv[++i];
        } else if(noxtls_u8_strcmp(argv[i], (const uint8_t *)"-curve") == 0 && i + 1 < argc) {
            const uint8_t *curve = argv[++i];
            if(!parse_ec_curve_name((const char *)curve, &curve_type)) {
                fprintf(stderr, "Error: unsupported -curve value '%s'\n", (const char *)curve);
                return 1;
            }
        } else if(noxtls_u8_strcmp(argv[i], (const uint8_t *)"-scalar") == 0 && i + 1 < argc) {
            scalar_hex = argv[++i];
        }
    }
    if(!parse_outform_flag(outform, &is_der)) {
        return 1;
    }

    ecc_key_t key;
    printf("%s EC private key (%s)\n", (scalar_hex != NULL) ? "Importing" : "Generating",
           ec_curve_display_name(curve_type));

    uint8_t scalar[ECC_MAX_KEY_SIZE];
    uint32_t scalar_len = 0U;
    noxtls_return_t key_rc;
    if(scalar_hex != NULL) {
        if(!certgen_parse_scalar_hex(scalar_hex, scalar, sizeof(scalar), &scalar_len)) {
            fprintf(stderr, "Error: -scalar must be non-empty hexadecimal (optionally prefixed with 0x)\n");
            noxtls_secure_zero(scalar, sizeof(scalar));
            return 1;
        }
        key_rc = noxtls_ecc_key_import_private(&key, curve_type, scalar, scalar_len);
        noxtls_secure_zero(scalar, sizeof(scalar));
    } else {
        key_rc = noxtls_ecc_key_generate(&key, curve_type);
    }
    if(key_rc != NOXTLS_RETURN_SUCCESS) {
        if((scalar_hex != NULL) && (key_rc == NOXTLS_RETURN_INVALID_KEY_SIZE)) {
            fprintf(stderr, "Error: scalar is too large for the selected curve\n");
        } else if((scalar_hex != NULL) && (key_rc == NOXTLS_RETURN_INVALID_PARAM)) {
            fprintf(stderr, "Error: scalar must be in the range 1..n-1 for the selected curve\n");
        } else {
            fprintf(stderr, "Error: EC private key import/generation failed (code %u)\n", (unsigned)key_rc);
        }
        noxtls_ecc_key_free(&key);
        return 1;
    }

    if(scalar_hex != NULL) {
        uint32_t scalar_bits = certgen_scalar_bit_length(key.d, key.d_size);
        uint32_t order_bits = 0U;
        if((key.curve != NULL) && (key.curve->n != NULL)) {
            order_bits = certgen_scalar_bit_length(key.curve->n,
                                                   noxtls_ecc_curve_order_size(key.curve));
        }
        fprintf(stderr, "WARNING: Imported EC scalar is %u bit%s for a %u-bit curve order.\n",
                (unsigned)scalar_bits, (scalar_bits == 1U) ? "" : "s", (unsigned)order_bits);
        fprintf(stderr, "NoxTLS uses the supplied value as-is. Small or predictable scalars can be brute-forced.\n");
        fprintf(stderr, "Use NoxTLS-generated keys for production.\n");
    }

    uint8_t der_buf[SEC1_ECC_MAX_BYTES];
    uint32_t der_len = encode_sec1_ecc_der(&key, der_buf, sizeof(der_buf));
    uint8_t pub_der_buf[512];
    uint32_t pub_der_len = encode_ec_public_spki_der(&key, pub_der_buf, sizeof(pub_der_buf));
    noxtls_ecc_key_free(&key);
    if(der_len == 0U) {
        fprintf(stderr, "Error: Failed to encode EC key\n");
        return 1;
    }

    if(out_file == NULL) {
        FILE *fp = stdout;
        if(is_der) {
            if(fwrite(der_buf, 1U, der_len, fp) != der_len) {
                noxtls_secure_zero(der_buf, sizeof(der_buf));
                fprintf(stderr, "Error: Write failed\n");
                return 1;
            }
        } else {
            if(write_der_as_pem(fp, der_buf, der_len, (const uint8_t *)"EC PRIVATE KEY") != 0) {
                noxtls_secure_zero(der_buf, sizeof(der_buf));
                return 1;
            }
        }
        noxtls_secure_zero(der_buf, sizeof(der_buf));
        printf("Wrote stdout\n");
        return 0;
    }

    uint8_t key_path[CERTGEN_PATH_MAX];
    uint8_t pub_path[CERTGEN_PATH_MAX];
    build_key_pub_paths(out_file, key_path, pub_path, sizeof(key_path));

    FILE *fp_key = noxtls_fopen_private(key_path);
    if(fp_key == NULL) {
        noxtls_secure_zero(der_buf, sizeof(der_buf));
        fprintf(stderr, "Error: Cannot open %s for writing\n", (const char *)key_path);
        return 1;
    }
    if(is_der) {
        if(fwrite(der_buf, 1U, der_len, fp_key) != der_len) {
            fprintf(stderr, "Error: Write failed for %s\n", (const char *)key_path);
            fclose(fp_key);
            noxtls_secure_zero(der_buf, sizeof(der_buf));
            return 1;
        }
        printf("Wrote %s (%u bytes)\n", (const char *)key_path, (unsigned)der_len);
    } else {
        if(write_der_as_pem(fp_key, der_buf, der_len, (const uint8_t *)"EC PRIVATE KEY") != 0) {
            fclose(fp_key);
            noxtls_secure_zero(der_buf, sizeof(der_buf));
            return 1;
        }
        printf("Wrote %s (PEM)\n", (const char *)key_path);
    }
    fclose(fp_key);
    noxtls_secure_zero(der_buf, sizeof(der_buf));

    if(pub_der_len > 0U) {
        FILE *fp_pub = noxtls_fopen(pub_path, (const uint8_t *)"wb");
        if(fp_pub == NULL) {
            fprintf(stderr, "Error: Cannot open %s for writing\n", (const char *)pub_path);
            return 1;
        }
        if(write_der_as_pem(fp_pub, pub_der_buf, pub_der_len, (const uint8_t *)"PUBLIC KEY") != 0) {
            fclose(fp_pub);
            return 1;
        }
        fclose(fp_pub);
        printf("Wrote %s (PEM)\n", (const char *)pub_path);
    }
    return 0;
}

#if NOXTLS_FEATURE_ED25519
/**
 * @internal
 * @brief Cmd gened25519.
 * @param argc Parameter.
 * @param argv Parameter.
 * @param prog Parameter.
 * @return Status code or result value.
 */
static int cmd_gened25519(int argc, uint8_t **argv, const uint8_t *prog)
{
    (void)prog;
    const uint8_t *out_file = NULL;
    const uint8_t *outform = (const uint8_t *)"PEM";
    int is_der = 0;
    int i;

    for(i = 1; i < argc; i++) {
        if(noxtls_u8_strcmp(argv[i], (const uint8_t *)"-out") == 0 && i + 1 < argc) {
            out_file = argv[++i];
        } else if(noxtls_u8_strcmp(argv[i], (const uint8_t *)"-outform") == 0 && i + 1 < argc) {
            outform = argv[++i];
        }
    }
    if(!parse_outform_flag(outform, &is_der)) {
        return 1;
    }

    uint8_t sk[32];
    uint8_t pk[32];
    if(noxtls_ed25519_generate_key(sk, pk) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "Error: Ed25519 key generation failed\n");
        return 1;
    }
    uint8_t pkcs8[128];
    uint32_t pkcs8_len = encode_pkcs8_raw_der(NOXTLS_KEY_TYPE_ED25519, 0U, sk, 32U, pkcs8, sizeof(pkcs8));
    noxtls_secure_zero(sk, sizeof(sk));
    uint8_t spki[128];
    uint32_t spki_len = encode_raw_spki_der(NOXTLS_KEY_TYPE_ED25519, 0U, pk, 32U, spki, sizeof(spki));
    if(pkcs8_len == 0U || spki_len == 0U) {
        noxtls_secure_zero(pkcs8, sizeof(pkcs8));
        fprintf(stderr, "Error: DER encode failed\n");
        return 1;
    }
    printf("Generating Ed25519 key pair\n");
    if(out_file == NULL) {
        FILE *fp = stdout;
        if(is_der) {
            if(fwrite(pkcs8, 1U, pkcs8_len, fp) != pkcs8_len) {
                noxtls_secure_zero(pkcs8, sizeof(pkcs8));
                return 1;
            }
        } else if(write_der_as_pem(fp, pkcs8, pkcs8_len, (const uint8_t *)"PRIVATE KEY") != 0) {
            noxtls_secure_zero(pkcs8, sizeof(pkcs8));
            return 1;
        }
        noxtls_secure_zero(pkcs8, sizeof(pkcs8));
        printf("Wrote Ed25519 private key to stdout\n");
        return 0;
    }
    uint8_t key_path[CERTGEN_PATH_MAX];
    uint8_t pub_path[CERTGEN_PATH_MAX];
    build_key_pub_paths(out_file, key_path, pub_path, sizeof(key_path));
    FILE *fp_key = noxtls_fopen_private(key_path);
    if(fp_key == NULL) {
        noxtls_secure_zero(pkcs8, sizeof(pkcs8));
        fprintf(stderr, "Error: Cannot open %s for writing\n", (const char *)key_path);
        return 1;
    }
    if(is_der) {
        if(fwrite(pkcs8, 1U, pkcs8_len, fp_key) != pkcs8_len) {
            fclose(fp_key);
            noxtls_secure_zero(pkcs8, sizeof(pkcs8));
            return 1;
        }
        printf("Wrote %s (%u bytes)\n", (const char *)key_path, (unsigned)pkcs8_len);
    } else {
        if(write_der_as_pem(fp_key, pkcs8, pkcs8_len, (const uint8_t *)"PRIVATE KEY") != 0) {
            fclose(fp_key);
            noxtls_secure_zero(pkcs8, sizeof(pkcs8));
            return 1;
        }
        printf("Wrote %s (PEM PKCS#8)\n", (const char *)key_path);
    }
    fclose(fp_key);
    noxtls_secure_zero(pkcs8, sizeof(pkcs8));
    FILE *fp_pub = noxtls_fopen(pub_path, (const uint8_t *)"wb");
    if(fp_pub == NULL) {
        fprintf(stderr, "Error: Cannot open %s for writing\n", (const char *)pub_path);
        return 1;
    }
    if(write_der_as_pem(fp_pub, spki, spki_len, (const uint8_t *)"PUBLIC KEY") != 0) {
        fclose(fp_pub);
        return 1;
    }
    fclose(fp_pub);
    printf("Wrote %s (PEM SPKI)\n", (const char *)pub_path);
    return 0;
}
#endif

#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
/**
 * @internal
 * @brief Cmd gened448.
 * @param argc Parameter.
 * @param argv Parameter.
 * @param prog Parameter.
 * @return Status code or result value.
 */
static int cmd_gened448(int argc, uint8_t **argv, const uint8_t *prog)
{
    (void)prog;
    const uint8_t *out_file = NULL;
    const uint8_t *outform = (const uint8_t *)"PEM";
    int is_der = 0;
    int i;

    for(i = 1; i < argc; i++) {
        if(noxtls_u8_strcmp(argv[i], (const uint8_t *)"-out") == 0 && i + 1 < argc) {
            out_file = argv[++i];
        } else if(noxtls_u8_strcmp(argv[i], (const uint8_t *)"-outform") == 0 && i + 1 < argc) {
            outform = argv[++i];
        }
    }
    if(!parse_outform_flag(outform, &is_der)) {
        return 1;
    }

    uint8_t sk[57];
    uint8_t pk[57];
    if(noxtls_ed448_generate_key(sk, pk) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "Error: Ed448 key generation failed\n");
        return 1;
    }
    uint8_t pkcs8[160];
    uint32_t pkcs8_len = encode_pkcs8_raw_der(NOXTLS_KEY_TYPE_ED448, 0U, sk, 57U, pkcs8, sizeof(pkcs8));
    noxtls_secure_zero(sk, sizeof(sk));
    uint8_t spki[200];
    uint32_t spki_len = encode_raw_spki_der(NOXTLS_KEY_TYPE_ED448, 0U, pk, 57U, spki, sizeof(spki));
    if(pkcs8_len == 0U || spki_len == 0U) {
        noxtls_secure_zero(pkcs8, sizeof(pkcs8));
        fprintf(stderr, "Error: DER encode failed\n");
        return 1;
    }
    printf("Generating Ed448 key pair\n");
    if(out_file == NULL) {
        FILE *fp = stdout;
        if(is_der) {
            if(fwrite(pkcs8, 1U, pkcs8_len, fp) != pkcs8_len) {
                noxtls_secure_zero(pkcs8, sizeof(pkcs8));
                return 1;
            }
        } else if(write_der_as_pem(fp, pkcs8, pkcs8_len, (const uint8_t *)"PRIVATE KEY") != 0) {
            noxtls_secure_zero(pkcs8, sizeof(pkcs8));
            return 1;
        }
        noxtls_secure_zero(pkcs8, sizeof(pkcs8));
        printf("Wrote Ed448 private key to stdout\n");
        return 0;
    }
    uint8_t key_path[CERTGEN_PATH_MAX];
    uint8_t pub_path[CERTGEN_PATH_MAX];
    build_key_pub_paths(out_file, key_path, pub_path, sizeof(key_path));
    FILE *fp_key = noxtls_fopen_private(key_path);
    if(fp_key == NULL) {
        noxtls_secure_zero(pkcs8, sizeof(pkcs8));
        fprintf(stderr, "Error: Cannot open %s for writing\n", (const char *)key_path);
        return 1;
    }
    if(is_der) {
        if(fwrite(pkcs8, 1U, pkcs8_len, fp_key) != pkcs8_len) {
            fclose(fp_key);
            noxtls_secure_zero(pkcs8, sizeof(pkcs8));
            return 1;
        }
        printf("Wrote %s (%u bytes)\n", (const char *)key_path, (unsigned)pkcs8_len);
    } else {
        if(write_der_as_pem(fp_key, pkcs8, pkcs8_len, (const uint8_t *)"PRIVATE KEY") != 0) {
            fclose(fp_key);
            noxtls_secure_zero(pkcs8, sizeof(pkcs8));
            return 1;
        }
        printf("Wrote %s (PEM PKCS#8)\n", (const char *)key_path);
    }
    fclose(fp_key);
    noxtls_secure_zero(pkcs8, sizeof(pkcs8));
    FILE *fp_pub = noxtls_fopen(pub_path, (const uint8_t *)"wb");
    if(fp_pub == NULL) {
        fprintf(stderr, "Error: Cannot open %s for writing\n", (const char *)pub_path);
        return 1;
    }
    if(write_der_as_pem(fp_pub, spki, spki_len, (const uint8_t *)"PUBLIC KEY") != 0) {
        fclose(fp_pub);
        return 1;
    }
    fclose(fp_pub);
    printf("Wrote %s (PEM SPKI)\n", (const char *)pub_path);
    return 0;
}
#endif

#if NOXTLS_FEATURE_ML_DSA
/**
 * @internal
 * @brief Cmd genmldsa.
 * @param argc Parameter.
 * @param argv Parameter.
 * @param prog Parameter.
 * @return Status code or result value.
 */
static int cmd_genmldsa(int argc, uint8_t **argv, const uint8_t *prog)
{
    (void)prog;
    const uint8_t *out_file = NULL;
    const uint8_t *outform = (const uint8_t *)"PEM";
    noxtls_mldsa_param_t param = NOXTLS_MLDSA_65;
    int is_der = 0;
    uint32_t sk_len;
    uint32_t pk_len;
    uint8_t *sk = NULL;
    uint8_t *pk = NULL;
    uint8_t *pkcs8 = NULL;
    uint32_t pkcs8_len = 0U;
    uint32_t pkcs8_max;
    uint8_t *spki = NULL;
    uint32_t spki_len = 0U;
    uint32_t spki_max;
    int rc = 1;
    int i;

    for(i = 1; i < argc; i++) {
        if(noxtls_u8_strcmp(argv[i], (const uint8_t *)"-out") == 0 && i + 1 < argc) {
            out_file = argv[++i];
        } else if(noxtls_u8_strcmp(argv[i], (const uint8_t *)"-outform") == 0 && i + 1 < argc) {
            outform = argv[++i];
        } else if(noxtls_u8_strcmp(argv[i], (const uint8_t *)"-param") == 0 && i + 1 < argc) {
            if(mldsa_param_from_name(argv[++i], &param) != 0) {
                fprintf(stderr, "Error: unsupported -param value '%s'\n", (const char *)argv[i]);
                return 1;
            }
        }
    }
    if(!parse_outform_flag(outform, &is_der)) {
        return 1;
    }

    sk_len = noxtls_mldsa_secret_key_len(param);
    pk_len = noxtls_mldsa_public_key_len(param);
    if(sk_len == 0U || pk_len == 0U) {
        fprintf(stderr, "Error: unsupported ML-DSA parameter set\n");
        return 1;
    }
    pkcs8_max = sk_len + 64U;
    spki_max = pk_len + 80U;
    sk = (uint8_t *)malloc(sk_len);
    pk = (uint8_t *)malloc(pk_len);
    pkcs8 = (uint8_t *)malloc(pkcs8_max);
    spki = (uint8_t *)malloc(spki_max);
    if(sk == NULL || pk == NULL || pkcs8 == NULL || spki == NULL) {
        fprintf(stderr, "Error: out of memory\n");
        goto done;
    }

    printf("Generating ML-DSA key pair (param=%d)\n", (int)param);
    if(noxtls_mldsa_keygen(param, pk, sk) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "Error: ML-DSA key generation failed\n");
        goto done;
    }

    pkcs8_len = encode_pkcs8_raw_der(NOXTLS_KEY_TYPE_ML_DSA, (uint32_t)param, sk, sk_len, pkcs8, pkcs8_max);
    spki_len = encode_raw_spki_der(NOXTLS_KEY_TYPE_ML_DSA, (uint32_t)param, pk, pk_len, spki, spki_max);
    if(pkcs8_len == 0U || spki_len == 0U) {
        fprintf(stderr, "Error: DER encode failed\n");
        goto done;
    }

    if(out_file == NULL) {
        FILE *fp = stdout;
        if(is_der) {
            if(fwrite(pkcs8, 1U, pkcs8_len, fp) != pkcs8_len) {
                goto done;
            }
        } else if(write_der_as_pem(fp, pkcs8, pkcs8_len, (const uint8_t *)"PRIVATE KEY") != 0) {
            goto done;
        }
        printf("Wrote ML-DSA private key to stdout\n");
        rc = 0;
        goto done;
    }

    {
        uint8_t key_path[CERTGEN_PATH_MAX];
        uint8_t pub_path[CERTGEN_PATH_MAX];
        FILE *fp_key;
        FILE *fp_pub;
        build_key_pub_paths(out_file, key_path, pub_path, sizeof(key_path));
        fp_key = noxtls_fopen_private(key_path);
        if(fp_key == NULL) {
            fprintf(stderr, "Error: Cannot open %s for writing\n", (const char *)key_path);
            goto done;
        }
        if(is_der) {
            if(fwrite(pkcs8, 1U, pkcs8_len, fp_key) != pkcs8_len) {
                fclose(fp_key);
                goto done;
            }
            printf("Wrote %s (%u bytes DER PKCS#8)\n", (const char *)key_path, (unsigned)pkcs8_len);
        } else if(write_der_as_pem(fp_key, pkcs8, pkcs8_len, (const uint8_t *)"PRIVATE KEY") != 0) {
            fclose(fp_key);
            goto done;
        } else {
            printf("Wrote %s (PEM PKCS#8)\n", (const char *)key_path);
        }
        fclose(fp_key);
        fp_pub = noxtls_fopen(pub_path, (const uint8_t *)"wb");
        if(fp_pub == NULL) {
            fprintf(stderr, "Error: Cannot open %s for writing\n", (const char *)pub_path);
            goto done;
        }
        if(write_der_as_pem(fp_pub, spki, spki_len, (const uint8_t *)"PUBLIC KEY") != 0) {
            fclose(fp_pub);
            goto done;
        }
        fclose(fp_pub);
        printf("Wrote %s (PEM SPKI)\n", (const char *)pub_path);
    }
    rc = 0;

done:
    if(sk != NULL) { noxtls_secure_zero(sk, sk_len); free(sk); }
    if(pk != NULL) {
        free(pk);
    }
    if(pkcs8 != NULL) { noxtls_secure_zero(pkcs8, pkcs8_max); free(pkcs8); }
    if(spki != NULL) {
        free(spki);
    }
    return rc;
}
#endif

#if NOXTLS_FEATURE_SLH_DSA
/**
 * @internal
 * @brief Cmd genslhdsa.
 * @param argc Parameter.
 * @param argv Parameter.
 * @param prog Parameter.
 * @return Status code or result value.
 */
static int cmd_genslhdsa(int argc, uint8_t **argv, const uint8_t *prog)
{
    (void)prog;
    const uint8_t *out_file = NULL;
    const uint8_t *outform = (const uint8_t *)"PEM";
    noxtls_slhdsa_param_t param = NOXTLS_SLHDSA_SHA2_128S;
    int is_der = 0;
    uint32_t sk_len;
    uint32_t pk_len;
    uint8_t *sk = NULL;
    uint8_t *pk = NULL;
    uint8_t *pkcs8 = NULL;
    uint32_t pkcs8_len = 0U;
    uint32_t pkcs8_max;
    uint8_t *spki = NULL;
    uint32_t spki_len = 0U;
    uint32_t spki_max;
    int rc = 1;
    int i;

    for(i = 1; i < argc; i++) {
        if(noxtls_u8_strcmp(argv[i], (const uint8_t *)"-out") == 0 && i + 1 < argc) {
            out_file = argv[++i];
        } else if(noxtls_u8_strcmp(argv[i], (const uint8_t *)"-outform") == 0 && i + 1 < argc) {
            outform = argv[++i];
        } else if(noxtls_u8_strcmp(argv[i], (const uint8_t *)"-param") == 0 && i + 1 < argc) {
            if(slhdsa_param_from_name(argv[++i], &param) != 0) {
                fprintf(stderr, "Error: unsupported -param value '%s'\n", (const char *)argv[i]);
                return 1;
            }
        }
    }
    if(!parse_outform_flag(outform, &is_der)) {
        return 1;
    }

    sk_len = noxtls_slhdsa_secret_key_len(param);
    pk_len = noxtls_slhdsa_public_key_len(param);
    if(sk_len == 0U || pk_len == 0U) {
        fprintf(stderr, "Error: unsupported SLH-DSA parameter set\n");
        return 1;
    }
    pkcs8_max = sk_len + 64U;
    spki_max = pk_len + 80U;
    sk = (uint8_t *)malloc(sk_len);
    pk = (uint8_t *)malloc(pk_len);
    pkcs8 = (uint8_t *)malloc(pkcs8_max);
    spki = (uint8_t *)malloc(spki_max);
    if(sk == NULL || pk == NULL || pkcs8 == NULL || spki == NULL) {
        fprintf(stderr, "Error: out of memory\n");
        goto done;
    }

    printf("Generating SLH-DSA key pair (param=%d)\n", (int)param);
    if(noxtls_slhdsa_keygen(param, pk, sk) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "Error: SLH-DSA key generation failed\n");
        goto done;
    }

    pkcs8_len = encode_pkcs8_raw_der(NOXTLS_KEY_TYPE_SLH_DSA, (uint32_t)param, sk, sk_len, pkcs8, pkcs8_max);
    spki_len = encode_raw_spki_der(NOXTLS_KEY_TYPE_SLH_DSA, (uint32_t)param, pk, pk_len, spki, spki_max);
    if(pkcs8_len == 0U || spki_len == 0U) {
        fprintf(stderr, "Error: DER encode failed\n");
        goto done;
    }

    if(out_file == NULL) {
        FILE *fp = stdout;
        if(is_der) {
            if(fwrite(pkcs8, 1U, pkcs8_len, fp) != pkcs8_len) {
                goto done;
            }
        } else if(write_der_as_pem(fp, pkcs8, pkcs8_len, (const uint8_t *)"PRIVATE KEY") != 0) {
            goto done;
        }
        printf("Wrote SLH-DSA private key to stdout\n");
        rc = 0;
        goto done;
    }

    {
        uint8_t key_path[CERTGEN_PATH_MAX];
        uint8_t pub_path[CERTGEN_PATH_MAX];
        FILE *fp_key;
        FILE *fp_pub;
        build_key_pub_paths(out_file, key_path, pub_path, sizeof(key_path));
        fp_key = noxtls_fopen_private(key_path);
        if(fp_key == NULL) {
            fprintf(stderr, "Error: Cannot open %s for writing\n", (const char *)key_path);
            goto done;
        }
        if(is_der) {
            if(fwrite(pkcs8, 1U, pkcs8_len, fp_key) != pkcs8_len) {
                fclose(fp_key);
                goto done;
            }
            printf("Wrote %s (%u bytes DER PKCS#8)\n", (const char *)key_path, (unsigned)pkcs8_len);
        } else if(write_der_as_pem(fp_key, pkcs8, pkcs8_len, (const uint8_t *)"PRIVATE KEY") != 0) {
            fclose(fp_key);
            goto done;
        } else {
            printf("Wrote %s (PEM PKCS#8)\n", (const char *)key_path);
        }
        fclose(fp_key);
        fp_pub = noxtls_fopen(pub_path, (const uint8_t *)"wb");
        if(fp_pub == NULL) {
            fprintf(stderr, "Error: Cannot open %s for writing\n", (const char *)pub_path);
            goto done;
        }
        if(write_der_as_pem(fp_pub, spki, spki_len, (const uint8_t *)"PUBLIC KEY") != 0) {
            fclose(fp_pub);
            goto done;
        }
        fclose(fp_pub);
        printf("Wrote %s (PEM SPKI)\n", (const char *)pub_path);
    }
    rc = 0;

done:
    if(sk != NULL) { noxtls_secure_zero(sk, sk_len); free(sk); }
    if(pk != NULL) {
        free(pk);
    }
    if(pkcs8 != NULL) { noxtls_secure_zero(pkcs8, pkcs8_max); free(pkcs8); }
    if(spki != NULL) {
        free(spki);
    }
    return rc;
}
#endif

/**
 * @internal
 * @brief Cmd genrsa.
 * @param argc Parameter.
 * @param argv Parameter.
 * @param prog Parameter.
 * @return Status code or result value.
 */
static int cmd_genrsa(int argc, uint8_t **argv, const uint8_t *prog)
{
    (void)prog;
    const uint8_t *out_file = NULL;
    const uint8_t *outform = (const uint8_t *)"PEM";
    rsa_key_size_t bits = RSA_2048_BIT;
    int is_der = 0;
    int i;

    for(i = 1; i < argc; i++) {
        if(noxtls_u8_strcmp(argv[i], (const uint8_t *)"-out") == 0 && i + 1 < argc) {
            out_file = argv[++i];
        } else if(noxtls_u8_strcmp(argv[i], (const uint8_t *)"-outform") == 0 && i + 1 < argc) {
            outform = argv[++i];
        } else if(noxtls_u8_strcmp(argv[i], (const uint8_t *)"-bits") == 0 && i + 1 < argc) {
            int b = atoi((const char *)argv[++i]);
            if(!parse_rsa_bits_int(b, &bits)) {
                fprintf(stderr, "Error: -bits must be 1024, 2048, 3072, or 4096\n");
                return 1;
            }
        }
    }
    if(!parse_outform_flag(outform, &is_der)) {
        return 1;
    }

    rsa_key_t key;
    if(noxtls_rsa_key_init(&key, bits) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "Error: Failed to init RSA key\n");
        return 1;
    }
    printf("Generating RSA private key, %u bit\n", (unsigned)bits);
    if(noxtls_rsa_key_generate(&key, bits) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "Error: Key generation failed\n");
        noxtls_rsa_key_free(&key);
        return 1;
    }

    uint8_t der_buf[PKCS1_MAX_BYTES];
    uint32_t der_len = encode_pkcs1_rsa_der(&key, der_buf, sizeof(der_buf));
    uint8_t pub_der_buf[SPKI_MAX_BYTES];
    uint32_t pub_der_len = encode_rsa_public_spki_der(&key, pub_der_buf, sizeof(pub_der_buf));
    noxtls_rsa_key_free(&key);
    if(der_len == 0U) {
        fprintf(stderr, "Error: Failed to encode key\n");
        return 1;
    }

    if(out_file == NULL) {
        FILE *fp = stdout;
        if(is_der) {
            if(fwrite(der_buf, 1U, der_len, fp) != der_len) {
                noxtls_secure_zero(der_buf, sizeof(der_buf));
                fprintf(stderr, "Error: Write failed\n");
                return 1;
            }
        } else {
            if(write_der_as_pem(fp, der_buf, der_len, (const uint8_t *)"RSA PRIVATE KEY") != 0) {
                noxtls_secure_zero(der_buf, sizeof(der_buf));
                return 1;
            }
        }
        noxtls_secure_zero(der_buf, sizeof(der_buf));
        printf("Wrote stdout\n");
        return 0;
    }

    uint8_t key_path[CERTGEN_PATH_MAX];
    uint8_t pub_path[CERTGEN_PATH_MAX];
    build_key_pub_paths(out_file, key_path, pub_path, sizeof(key_path));

    FILE *fp_key = noxtls_fopen_private(key_path);
    if(fp_key == NULL) {
        noxtls_secure_zero(der_buf, sizeof(der_buf));
        fprintf(stderr, "Error: Cannot open %s for writing\n", (const char *)key_path);
        return 1;
    }
    if(is_der) {
        if(fwrite(der_buf, 1U, der_len, fp_key) != der_len) {
            fprintf(stderr, "Error: Write failed for %s\n", (const char *)key_path);
            fclose(fp_key);
            noxtls_secure_zero(der_buf, sizeof(der_buf));
            return 1;
        }
        printf("Wrote %s (%u bytes)\n", (const char *)key_path, (unsigned)der_len);
    } else {
        if(write_der_as_pem(fp_key, der_buf, der_len, (const uint8_t *)"RSA PRIVATE KEY") != 0) {
            fclose(fp_key);
            noxtls_secure_zero(der_buf, sizeof(der_buf));
            return 1;
        }
        printf("Wrote %s (PEM)\n", (const char *)key_path);
    }
    fclose(fp_key);
    noxtls_secure_zero(der_buf, sizeof(der_buf));

    if(pub_der_len > 0U) {
        FILE *fp_pub = noxtls_fopen(pub_path, (const uint8_t *)"wb");
        if(fp_pub == NULL) {
            fprintf(stderr, "Error: Cannot open %s for writing\n", (const char *)pub_path);
            return 1;
        }
        if(write_der_as_pem(fp_pub, pub_der_buf, pub_der_len, (const uint8_t *)"PUBLIC KEY") != 0) {
            fclose(fp_pub);
            return 1;
        }
        fclose(fp_pub);
        printf("Wrote %s (PEM)\n", (const char *)pub_path);
    }
    return 0;
}

/* ============================================================================
 * genpkey subcommand (OpenSSL-compatible PKCS#8 private key generation)
 * ============================================================================ */

/**
 * @internal
 * @brief Cmd genpkey.
 * @param argc Parameter.
 * @param argv Parameter.
 * @param prog Parameter.
 * @return Status code or result value.
 */
static int cmd_genpkey(int argc, uint8_t **argv, const uint8_t *prog)
{
    (void)prog;
    const char *alg = NULL;
    const uint8_t *out_file = NULL;
    const uint8_t *out_pub_file = NULL;
    const uint8_t *outform = (const uint8_t *)"PEM";
    const char *passout_arg = NULL;
    rsa_key_size_t rsa_bits = RSA_2048_BIT;
    ecc_curve_t ec_curve = NOXTLS_ECC_SECP256R1;
    int is_der = 0;
    uint8_t password[256];
    uint32_t password_len = 0U;
    FILE *fp_out = NULL;
    int rc = 1;
    int i;

    for(i = 1; i < argc; i++) {
        const char *a = (const char *)argv[i];
        if(strcmp(a, "-algorithm") == 0 && i + 1 < argc) {
            alg = (const char *)argv[++i];
        } else if(strcmp(a, "-pkeyopt") == 0 && i + 1 < argc) {
            const char *opt = (const char *)argv[++i];
            if(cg_strncasecmp(opt, "rsa_keygen_bits:", 16U) == 0) {
                int b = atoi(opt + 16);
                if(!parse_rsa_bits_int(b, &rsa_bits)) {
                    fprintf(stderr, "Error: rsa_keygen_bits must be 1024, 2048, 3072, or 4096\n");
                    return 1;
                }
            } else if(cg_strncasecmp(opt, "ec_paramgen_curve:", 18U) == 0) {
                if(!parse_ec_curve_name(opt + 18, &ec_curve)) {
                    fprintf(stderr, "Error: unsupported ec_paramgen_curve '%s'\n", opt + 18);
                    return 1;
                }
            } else if(cg_strncasecmp(opt, "ec_param_enc:", 13U) == 0) {
                if(cg_strcasecmp(opt + 13, "named_curve") != 0) {
                    fprintf(stderr, "Error: only ec_param_enc:named_curve is supported\n");
                    return 1;
                }
            } else {
                fprintf(stderr, "Error: unsupported -pkeyopt '%s'\n", opt);
                return 1;
            }
        } else if(strcmp(a, "-out") == 0 && i + 1 < argc) {
            out_file = argv[++i];
        } else if(strcmp(a, "-outpubkey") == 0 && i + 1 < argc) {
            out_pub_file = argv[++i];
        } else if(strcmp(a, "-outform") == 0 && i + 1 < argc) {
            outform = argv[++i];
        } else if((strcmp(a, "-passout") == 0 || strcmp(a, "-pass") == 0) && i + 1 < argc) {
            passout_arg = (const char *)argv[++i];
        } else if(strcmp(a, "-aes-256-cbc") == 0 || strcmp(a, "-aes256") == 0) {
            /* Default cipher for encrypted PKCS#8 in NoxTLS is AES-256-CBC. */
        } else {
            fprintf(stderr, "Error: unknown genpkey option '%s'\n", a);
            return 1;
        }
    }

    if(alg == NULL) {
        fprintf(stderr, "Error: genpkey requires -algorithm <RSA|EC|ED25519|ED448|X25519|X448|ML-DSA-...|SLH-DSA-...>\n");
        return 1;
    }
    if(!parse_outform_flag(outform, &is_der)) {
        return 1;
    }
    if(passout_arg != NULL) {
        password_len = parse_pass_arg(passout_arg, password, (uint32_t)sizeof(password));
        if(password_len == 0U) {
            return 1;
        }
    }

    /* Generate key material, serialize PKCS#8 (+ optional SPKI), and wipe secrets. */
    {
        noxtls_key_material_t material;
        rsa_key_t rsa_key;
        ecc_key_t ecc_key;
        int has_rsa = 0;
        int has_ecc = 0;
        uint8_t ec_point[1U + 2U * ECC_MAX_KEY_SIZE];
        uint8_t raw_sk[64];
        uint8_t raw_pk[64];
        uint8_t *pqc_sk = NULL;
        uint8_t *pqc_pk = NULL;
        uint32_t pqc_sk_len = 0U;
#if NOXTLS_FEATURE_ML_DSA || NOXTLS_FEATURE_SLH_DSA
        uint32_t pqc_pk_len = 0U;
#endif

        memset(&material, 0, sizeof(material));
        memset(&rsa_key, 0, sizeof(rsa_key));
        memset(&ecc_key, 0, sizeof(ecc_key));

        if(cg_strcasecmp(alg, "RSA") == 0) {
            if(noxtls_rsa_key_init(&rsa_key, rsa_bits) != NOXTLS_RETURN_SUCCESS ||
               noxtls_rsa_key_generate(&rsa_key, rsa_bits) != NOXTLS_RETURN_SUCCESS) {
                fprintf(stderr, "Error: RSA key generation failed\n");
                noxtls_rsa_key_free(&rsa_key);
                goto cleanup;
            }
            has_rsa = 1;
            material.type = NOXTLS_KEY_TYPE_RSA;
            material.rsa = &rsa_key;
        } else if(cg_strcasecmp(alg, "EC") == 0) {
            if(noxtls_ecc_key_generate(&ecc_key, ec_curve) != NOXTLS_RETURN_SUCCESS) {
                fprintf(stderr, "Error: EC key generation failed\n");
                noxtls_ecc_key_free(&ecc_key);
                goto cleanup;
            }
            has_ecc = 1;
            material.type = NOXTLS_KEY_TYPE_EC;
            material.param = (uint32_t)ecc_key.curve_kind;
            material.priv = ecc_key.d;
            material.priv_len = ecc_key.d_size;
            material.pub_len = certgen_ec_point(&ecc_key, ec_point, sizeof(ec_point));
            material.pub = ec_point;
        }
#if NOXTLS_FEATURE_ED25519
        else if(cg_strcasecmp(alg, "ED25519") == 0) {
            if(noxtls_ed25519_generate_key(raw_sk, raw_pk) != NOXTLS_RETURN_SUCCESS) {
                fprintf(stderr, "Error: Ed25519 key generation failed\n");
                goto cleanup;
            }
            material.type = NOXTLS_KEY_TYPE_ED25519;
            material.priv = raw_sk;
            material.priv_len = 32U;
            material.pub = raw_pk;
            material.pub_len = 32U;
        }
#endif
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
        else if(cg_strcasecmp(alg, "ED448") == 0) {
            if(noxtls_ed448_generate_key(raw_sk, raw_pk) != NOXTLS_RETURN_SUCCESS) {
                fprintf(stderr, "Error: Ed448 key generation failed\n");
                goto cleanup;
            }
            material.type = NOXTLS_KEY_TYPE_ED448;
            material.priv = raw_sk;
            material.priv_len = 57U;
            material.pub = raw_pk;
            material.pub_len = 57U;
        }
#endif
#if NOXTLS_FEATURE_X25519
        else if(cg_strcasecmp(alg, "X25519") == 0) {
            if(noxtls_x25519_generate_key(raw_sk, raw_pk) != NOXTLS_RETURN_SUCCESS) {
                fprintf(stderr, "Error: X25519 key generation failed\n");
                goto cleanup;
            }
            material.type = NOXTLS_KEY_TYPE_X25519;
            material.priv = raw_sk;
            material.priv_len = 32U;
            material.pub = raw_pk;
            material.pub_len = 32U;
        }
#endif
#if NOXTLS_FEATURE_X448
        else if(cg_strcasecmp(alg, "X448") == 0) {
            if(noxtls_x448_generate_key(raw_sk, raw_pk) != NOXTLS_RETURN_SUCCESS) {
                fprintf(stderr, "Error: X448 key generation failed\n");
                goto cleanup;
            }
            material.type = NOXTLS_KEY_TYPE_X448;
            material.priv = raw_sk;
            material.priv_len = 56U;
            material.pub = raw_pk;
            material.pub_len = 56U;
        }
#endif
        else {
            int matched_pqc = 0;
#if NOXTLS_FEATURE_ML_DSA
            {
                noxtls_mldsa_param_t mp;
                if(mldsa_param_from_name((const uint8_t *)alg, &mp) == 0) {
                    matched_pqc = 1;
                    pqc_sk_len = noxtls_mldsa_secret_key_len(mp);
                    pqc_pk_len = noxtls_mldsa_public_key_len(mp);
                    pqc_sk = (uint8_t *)malloc(pqc_sk_len);
                    pqc_pk = (uint8_t *)malloc(pqc_pk_len);
                    if(pqc_sk == NULL || pqc_pk == NULL) {
                        fprintf(stderr, "Error: out of memory\n");
                        goto cleanup;
                    }
                    if(noxtls_mldsa_keygen(mp, pqc_pk, pqc_sk) != NOXTLS_RETURN_SUCCESS) {
                        fprintf(stderr, "Error: ML-DSA key generation failed\n");
                        goto cleanup;
                    }
                    material.type = NOXTLS_KEY_TYPE_ML_DSA;
                    material.param = (uint32_t)mp;
                    material.priv = pqc_sk;
                    material.priv_len = pqc_sk_len;
                    material.pub = pqc_pk;
                    material.pub_len = pqc_pk_len;
                }
            }
#endif
#if NOXTLS_FEATURE_SLH_DSA
            if(!matched_pqc) {
                noxtls_slhdsa_param_t sp;
                if(slhdsa_param_from_name((const uint8_t *)alg, &sp) == 0) {
                    matched_pqc = 1;
                    pqc_sk_len = noxtls_slhdsa_secret_key_len(sp);
                    pqc_pk_len = noxtls_slhdsa_public_key_len(sp);
                    pqc_sk = (uint8_t *)malloc(pqc_sk_len);
                    pqc_pk = (uint8_t *)malloc(pqc_pk_len);
                    if(pqc_sk == NULL || pqc_pk == NULL) {
                        fprintf(stderr, "Error: out of memory\n");
                        goto cleanup;
                    }
                    if(noxtls_slhdsa_keygen(sp, pqc_pk, pqc_sk) != NOXTLS_RETURN_SUCCESS) {
                        fprintf(stderr, "Error: SLH-DSA key generation failed\n");
                        goto cleanup;
                    }
                    material.type = NOXTLS_KEY_TYPE_SLH_DSA;
                    material.param = (uint32_t)sp;
                    material.priv = pqc_sk;
                    material.priv_len = pqc_sk_len;
                    material.pub = pqc_pk;
                    material.pub_len = pqc_pk_len;
                }
            }
#endif
            if(!matched_pqc) {
                fprintf(stderr, "Error: unsupported or disabled genpkey algorithm '%s'\n", alg);
                goto cleanup;
            }
        }

        if(out_file != NULL) {
            fp_out = noxtls_fopen_private(out_file);
            if(fp_out == NULL) {
                fprintf(stderr, "Error: Cannot open %s for writing\n", (const char *)out_file);
                goto cleanup;
            }
        } else {
            fp_out = stdout;
        }

        if(!write_pkcs8_material(fp_out, &material, is_der,
                                 password_len > 0U ? password : NULL, password_len)) {
            goto cleanup;
        }
        if(out_file != NULL) {
            fclose(fp_out);
            fp_out = NULL;
        }

        if(out_pub_file != NULL) {
            uint8_t *spki = (uint8_t *)malloc(SPKI_MAX_BYTES);
            uint32_t spki_len = 0U;
            FILE *fp_pub;
            if(spki == NULL) {
                fprintf(stderr, "Error: out of memory\n");
                goto cleanup;
            }
            spki_len = certgen_write_public(&material, NOXTLS_KEY_FORMAT_SPKI, spki, SPKI_MAX_BYTES);
            if(spki_len == 0U) {
                free(spki);
                fprintf(stderr, "Error: failed to encode SPKI public key\n");
                goto cleanup;
            }
            fp_pub = noxtls_fopen(out_pub_file, (const uint8_t *)"wb");
            if(fp_pub == NULL ||
               write_der_as_pem(fp_pub, spki, spki_len, (const uint8_t *)"PUBLIC KEY") != 0) {
                if(fp_pub != NULL) {
                    fclose(fp_pub);
                }
                free(spki);
                fprintf(stderr, "Error: cannot write public key to %s\n", (const char *)out_pub_file);
                goto cleanup;
            }
            fclose(fp_pub);
            free(spki);
        }

        rc = 0;

cleanup:
        if(fp_out != NULL && fp_out != stdout) {
            fclose(fp_out);
        }
        if(has_rsa) {
            noxtls_rsa_key_free(&rsa_key);
        }
        if(has_ecc) {
            noxtls_ecc_key_free(&ecc_key);
        }
        noxtls_secure_zero(raw_sk, sizeof(raw_sk));
        noxtls_secure_zero(password, sizeof(password));
        if(pqc_sk != NULL) { noxtls_secure_zero(pqc_sk, pqc_sk_len); free(pqc_sk); }
        if(pqc_pk != NULL) {
            free(pqc_pk);
        }
    }

    return rc;
}

/* ============================================================================
 * ASN.1 / DN / SPKI / CSR inspection helpers for `certgen req`
 * ============================================================================ */

#if NOXTLS_HAVE_CERT_WRITE || NOXTLS_FEATURE_X509_CA

/**
 * @internal
 * @brief Load raw file.
 * @param path Parameter.
 * @param out Parameter.
 * @param out_len Parameter.
 * @return Status code or result value.
 */
static int load_raw_file(const uint8_t *path, uint8_t **out, uint32_t *out_len)
{
    FILE *fp;
    long flen;
    uint8_t *raw;
    size_t got;

    *out = NULL;
    *out_len = 0U;
    fp = noxtls_fopen(path, (const uint8_t *)"rb");
    if(fp == NULL) {
        return -1;
    }
    if(fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return -1; }
    flen = ftell(fp);
    if(flen <= 0 || flen > (long)(1024U * 1024U)) {
        fclose(fp);
        return -1;
    }
    if(fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return -1; }
    raw = (uint8_t *)malloc((size_t)flen + 1U);
    if(raw == NULL) { fclose(fp); return -1; }
    got = fread(raw, 1U, (size_t)flen, fp);
    fclose(fp);
    if(got != (size_t)flen) {
        free(raw);
        return -1;
    }
    raw[flen] = 0U;
    *out = raw;
    *out_len = (uint32_t)flen;
    return 0;
}

#if NOXTLS_FEATURE_X509_CA
/**
 * @internal
 * @brief Certgen asn1 read len.
 * @param p Parameter.
 * @param end Parameter.
 * @param out_len Parameter.
 * @return Status code or result value.
 */
static int certgen_asn1_read_len(const uint8_t **p, const uint8_t *end, uint32_t *out_len)
{
    uint32_t v;
    uint8_t first;
    if(*p >= end) {
        return -1;
    }
    first = *(*p)++;
    if((first & 0x80U) == 0U) {
        *out_len = first;
        return 0;
    }
    {
        uint32_t n = (uint32_t)(first & 0x7FU);
        uint32_t i;
        if(n == 0U || n > 4U || (uint32_t)(end - *p) < n) {
            return -1;
        }
        v = 0U;
        for(i = 0U; i < n; i++) {
            v = (v << 8) | (uint32_t)(*(*p)++);
        }
        *out_len = v;
        return 0;
    }
}

/**
 * @internal
 * @brief Certgen asn1 read tlv.
 * @param p Parameter.
 * @param end Parameter.
 * @param expected_tag Parameter.
 * @param body_out Parameter.
 * @param body_len_out Parameter.
 * @return Status code or result value.
 */
static int certgen_asn1_read_tlv(const uint8_t **p, const uint8_t *end,
                                 uint8_t expected_tag,
                                 const uint8_t **body_out, uint32_t *body_len_out)
{
    uint32_t len;
    if(*p >= end || *(*p)++ != expected_tag) {
        return -1;
    }
    if(certgen_asn1_read_len(p, end, &len) != 0) {
        return -1;
    }
    if((uint32_t)(end - *p) < len) {
        return -1;
    }
    *body_out = *p;
    *body_len_out = len;
    *p += len;
    return 0;
}
#endif

#endif /* NOXTLS_HAVE_CERT_WRITE || NOXTLS_FEATURE_X509_CA */

#if NOXTLS_HAVE_CERT_WRITE && (NOXTLS_FEATURE_ML_DSA || NOXTLS_FEATURE_SLH_DSA)
/**
 * @internal
 * @brief Load der or pem file.
 * @param path Parameter.
 * @param out Parameter.
 * @param out_len Parameter.
 * @return Status code or result value.
 */
static int load_der_or_pem_file(const uint8_t *path, uint8_t **out, uint32_t *out_len)
{
    uint8_t *raw = NULL;
    uint32_t flen = 0U;
    int rc = -1;

    *out = NULL;
    *out_len = 0U;
    if(load_raw_file(path, &raw, &flen) != 0) {
        return -1;
    }

    {
        char *begin = strstr((char *)raw, "-----BEGIN");
        if(begin != NULL) {
            char *body = strchr(begin, '\n');
            char *end = strstr(body != NULL ? body : begin, "-----END");
            if(body == NULL || end == NULL) {
                free(raw);
                return -1;
            }
            body++;
            *end = '\0';
            {
                size_t b64_in_len = (size_t)(end - body);
                uint8_t *dec = (uint8_t *)malloc(b64_in_len + 1U);
                int dec_len;
                if(dec == NULL) { free(raw); return -1; }
                dec_len = noxtls_base64_decode((const uint8_t *)body, (int)b64_in_len, dec);
                if(dec_len <= 0) {
                    free(dec);
                    free(raw);
                    return -1;
                }
                *out = dec;
                *out_len = (uint32_t)dec_len;
                rc = 0;
            }
        } else {
            *out = raw;
            *out_len = flen;
            return 0;
        }
    }
    free(raw);
    return rc;
}

/**
 * @internal
 * @brief Derive pub path.
 * @param key_path Parameter.
 * @param out Parameter.
 * @param out_max Parameter.
 */
static void derive_pub_path(const uint8_t *key_path, uint8_t *out, size_t out_max)
{
    const char *kp = (const char *)key_path;
    const char *dot;
    size_t base_len;
    if(out_max == 0U) {
        return;
    }
    out[0] = '\0';
    dot = strrchr(kp, '.');
    base_len = (dot != NULL) ? (size_t)(dot - kp) : strlen(kp);
    if(base_len + 5U >= out_max) {
        base_len = (out_max > 5U) ? out_max - 5U : 0U;
    }
    memcpy(out, kp, base_len);
    out[base_len] = '\0';
    if(out_max - base_len >= 5U) {
        memcpy(out + base_len, ".pub", 5U);
    }
}
#endif

#if NOXTLS_FEATURE_X509_CA

static const char *sig_oid_name(const uint8_t *oid, uint32_t len)
{
    static const uint8_t rsa256[]   = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B };
    static const uint8_t rsa384[]   = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C };
    static const uint8_t rsa512[]   = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D };
    static const uint8_t rsapss[]   = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A };
    static const uint8_t ecdsa256[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };
    static const uint8_t ecdsa384[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03 };
    static const uint8_t ecdsa512[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04 };
    static const uint8_t ed25519[]  = { 0x2B, 0x65, 0x70 };
    static const uint8_t ed448[]    = { 0x2B, 0x65, 0x71 };
    static const uint8_t mldsa44[]  = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11 };
    static const uint8_t mldsa65[]  = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12 };
    static const uint8_t mldsa87[]  = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13 };

#define OID_EQ(arr) ((len == (uint32_t)sizeof(arr)) && (memcmp(oid, (arr), sizeof(arr)) == 0))
    if(OID_EQ(rsa256)) {
        return "sha256WithRSAEncryption";
    }
    if(OID_EQ(rsa384)) {
        return "sha384WithRSAEncryption";
    }
    if(OID_EQ(rsa512)) {
        return "sha512WithRSAEncryption";
    }
    if(OID_EQ(rsapss)) {
        return "rsassaPss";
    }
    if(OID_EQ(ecdsa256)) {
        return "ecdsa-with-SHA256";
    }
    if(OID_EQ(ecdsa384)) {
        return "ecdsa-with-SHA384";
    }
    if(OID_EQ(ecdsa512)) {
        return "ecdsa-with-SHA512";
    }
    if(OID_EQ(ed25519)) {
        return "ED25519";
    }
    if(OID_EQ(ed448)) {
        return "ED448";
    }
    if(OID_EQ(mldsa44)) {
        return "ML-DSA-44";
    }
    if(OID_EQ(mldsa65)) {
        return "ML-DSA-65";
    }
    if(OID_EQ(mldsa87)) {
        return "ML-DSA-87";
    }
#undef OID_EQ
    if(len == 9U && oid[0] == 0x60U && oid[1] == 0x86U && oid[2] == 0x48U &&
       oid[7] == 0x03U && oid[8] >= 0x14U && oid[8] <= 0x1FU) {
        return "SLH-DSA";
    }
    return "unknown";
}

/**
 * @internal
 * @brief Format ipv6 str.
 * @param ip Parameter.
 * @param out Parameter.
 * @param out_sz Parameter.
 */
static void format_ipv6_str(const uint8_t ip[16], char *out, size_t out_sz)
{
    snprintf(out, out_sz, "%x:%x:%x:%x:%x:%x:%x:%x",
             ((unsigned)ip[0] << 8) | ip[1], ((unsigned)ip[2] << 8) | ip[3],
             ((unsigned)ip[4] << 8) | ip[5], ((unsigned)ip[6] << 8) | ip[7],
             ((unsigned)ip[8] << 8) | ip[9], ((unsigned)ip[10] << 8) | ip[11],
             ((unsigned)ip[12] << 8) | ip[13], ((unsigned)ip[14] << 8) | ip[15]);
}

/**
 * @internal
 * @brief Csr print text.
 * @param csr Parameter.
 * @param subject_str Parameter.
 */
static void csr_print_text(const noxtls_x509_csr_t *csr, const char *subject_str)
{
    noxtls_public_key_t pub;

    printf("Certificate Request:\n");
    printf("    Data:\n");
    printf("        Version: 1 (0x0)\n");
    printf("        Subject: %s\n", subject_str);
    printf("        Subject Public Key Info:\n");

    memset(&pub, 0, sizeof(pub));
    if(noxtls_public_key_parse_der(&pub, csr->spki, csr->spki_len) == NOXTLS_RETURN_SUCCESS) {
        if(pub.type == NOXTLS_KEY_TYPE_RSA || pub.type == NOXTLS_KEY_TYPE_RSA_PSS) {
            uint32_t bits = certgen_scalar_bit_length(pub.rsa_n, pub.rsa_n_len);
            printf("            Public Key Algorithm: %s\n",
                   (pub.type == NOXTLS_KEY_TYPE_RSA_PSS) ? "rsassaPss" : "rsaEncryption");
            printf("                Public-Key: (%u bit)\n", (unsigned)bits);
        } else if(pub.type == NOXTLS_KEY_TYPE_EC) {
            printf("            Public Key Algorithm: id-ecPublicKey\n");
            printf("                ASN1 OID: %s\n", ec_curve_display_name((ecc_curve_t)pub.param));
        } else if(pub.type == NOXTLS_KEY_TYPE_ED25519) {
            printf("            Public Key Algorithm: ED25519\n");
        } else if(pub.type == NOXTLS_KEY_TYPE_ED448) {
            printf("            Public Key Algorithm: ED448\n");
        } else if(pub.type == NOXTLS_KEY_TYPE_ML_DSA) {
            const char *pname = (pub.param == 44U) ? "ML-DSA-44" : ((pub.param == 65U) ? "ML-DSA-65" : "ML-DSA-87");
#if NOXTLS_FEATURE_ML_DSA
            if(pub.param == (uint32_t)NOXTLS_MLDSA_44) {
                pname = "ML-DSA-44";
            }
            else if(pub.param == (uint32_t)NOXTLS_MLDSA_65) {
                pname = "ML-DSA-65";
            }
            else if(pub.param == (uint32_t)NOXTLS_MLDSA_87) {
                pname = "ML-DSA-87";
            }
#endif
            printf("            Public Key Algorithm: %s\n", pname);
        } else if(pub.type == NOXTLS_KEY_TYPE_SLH_DSA) {
            printf("            Public Key Algorithm: SLH-DSA (param=%u)\n", (unsigned)pub.param);
        } else {
            printf("            Public Key Algorithm: type=%u\n", (unsigned)pub.type);
        }
        noxtls_public_key_free(&pub);
    } else {
        printf("            Public Key Algorithm: (unparsed, %u bytes SPKI)\n", (unsigned)csr->spki_len);
    }

    printf("        Attributes:\n");
    if(csr->extensions != NULL && csr->extensions_len > 0U) {
        static const uint8_t oid_bc[]  = { 0x55U, 0x1DU, 0x13U };
        static const uint8_t oid_ku[]  = { 0x55U, 0x1DU, 0x0FU };
        static const uint8_t oid_eku[] = { 0x55U, 0x1DU, 0x25U };
        const uint8_t *val = NULL;
        uint32_t val_len = 0U;
        int critical = 0;

        printf("            Requested Extensions:\n");
        if(noxtls_x509_csr_get_extension(csr, oid_bc, sizeof(oid_bc), &critical, &val, &val_len) == NOXTLS_RETURN_SUCCESS) {
            int is_ca = 0;
            const uint8_t *p = val;
            const uint8_t *seq = NULL;
            uint32_t seq_len = 0U;
            if(certgen_asn1_read_tlv(&p, val + val_len, 0x30U, &seq, &seq_len) == 0 && seq_len >= 3U && seq[0] == 0x01U && seq[2] != 0U) {
                is_ca = 1;
            }
            printf("                X509v3 Basic Constraints:%s\n                    CA:%s\n",
                   critical ? " critical" : "", is_ca ? "TRUE" : "FALSE");
        }
        if(noxtls_x509_csr_get_extension(csr, oid_ku, sizeof(oid_ku), &critical, &val, &val_len) == NOXTLS_RETURN_SUCCESS) {
            printf("                X509v3 Key Usage:%s\n                    (present, %u bytes)\n",
                   critical ? " critical" : "", (unsigned)val_len);
        }
        if(noxtls_x509_csr_get_extension(csr, oid_eku, sizeof(oid_eku), &critical, &val, &val_len) == NOXTLS_RETURN_SUCCESS) {
            printf("                X509v3 Extended Key Usage:%s\n                    (present, %u bytes)\n",
                   critical ? " critical" : "", (unsigned)val_len);
        }
        {
            uint32_t idx = 0U;
            uint8_t stype = 0U;
            const uint8_t *sval = NULL;
            uint32_t slen = 0U;
            if(noxtls_x509_csr_get_san(csr, 0U, &stype, &sval, &slen) == NOXTLS_RETURN_SUCCESS) {
                printf("                X509v3 Subject Alternative Name:\n                    ");
                while(noxtls_x509_csr_get_san(csr, idx, &stype, &sval, &slen) == NOXTLS_RETURN_SUCCESS) {
                    if(idx > 0U) {
                        printf(", ");
                    }
                    if(stype == NOXTLS_X509_SAN_DNS) {
                        printf("DNS:%.*s", (int)slen, (const char *)sval);
                    } else if(stype == NOXTLS_X509_SAN_EMAIL) {
                        printf("email:%.*s", (int)slen, (const char *)sval);
                    } else if(stype == NOXTLS_X509_SAN_URI) {
                        printf("URI:%.*s", (int)slen, (const char *)sval);
                    } else if(stype == NOXTLS_X509_SAN_IP && slen == 4U) {
                        printf("IP Address:%u.%u.%u.%u", sval[0], sval[1], sval[2], sval[3]);
                    } else if(stype == NOXTLS_X509_SAN_IP && slen == 16U) {
                        char ip6[64];
                        format_ipv6_str(sval, ip6, sizeof(ip6));
                        printf("IP Address:%s", ip6);
                    } else {
                        printf("other(%u)", (unsigned)stype);
                    }
                    idx++;
                }
                printf("\n");
            }
        }
    } else {
        printf("            (none)\n");
    }

    printf("    Signature Algorithm: %s\n", sig_oid_name(csr->signature_oid, csr->signature_oid_len));
}

/**
 * @internal
 * @brief Cmd req inspect.
 * @param in_file Parameter.
 * @param inform Parameter.
 * @param do_text Parameter.
 * @param do_verify Parameter.
 * @param do_subject Parameter.
 * @param do_noout Parameter.
 * @param out_file Parameter.
 * @param out_is_der Parameter.
 * @return Status code or result value.
 */
static int cmd_req_inspect(const uint8_t *in_file, const uint8_t *inform,
                           int do_text, int do_verify, int do_subject, int do_noout,
                           const uint8_t *out_file, int out_is_der)
{
    uint8_t *raw = NULL;
    uint32_t raw_len = 0U;
    uint8_t *der_buf = NULL;
    noxtls_x509_csr_t csr;
    noxtls_return_t rc;
    int is_pem;
    uint8_t dn_text[512];
    int ret = 1;

    if(load_raw_file(in_file, &raw, &raw_len) != 0) {
        fprintf(stderr, "Error: cannot read CSR file %s\n", (const char *)in_file);
        return 1;
    }

    if(inform != NULL) {
        if(cg_strcasecmp((const char *)inform, "DER") == 0) {
            is_pem = 0;
        } else if(cg_strcasecmp((const char *)inform, "PEM") == 0) {
            is_pem = 1;
        } else {
            fprintf(stderr, "Error: -inform must be PEM or DER\n");
            free(raw);
            return 1;
        }
    } else {
        is_pem = (strstr((const char *)raw, "-----BEGIN") != NULL) ? 1 : 0;
    }

    if(is_pem) {
        der_buf = (uint8_t *)malloc(CERTGEN_CERT_DER_MAX);
        if(der_buf == NULL) {
            fprintf(stderr, "Error: out of memory\n");
            free(raw);
            return 1;
        }
        rc = noxtls_x509_csr_parse_pem(&csr, raw, raw_len, der_buf, CERTGEN_CERT_DER_MAX);
    } else {
        rc = noxtls_x509_csr_parse_der(&csr, raw, raw_len);
    }

    if(rc != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "Error: failed to parse CSR %s (%d)\n", (const char *)in_file, (int)rc);
        goto done;
    }

    /* Decode subject DN (strip outer 0x30 SEQUENCE TLV first). */
    dn_text[0] = '\0';
    {
        const uint8_t *p = csr.subject;
        const uint8_t *rdns = NULL;
        uint32_t rdns_len = 0U;
        if(certgen_asn1_read_tlv(&p, csr.subject + csr.subject_len, 0x30U, &rdns, &rdns_len) == 0) {
            (void)noxtls_x509_parse_distinguished_name(rdns, rdns_len, dn_text, (uint32_t)sizeof(dn_text));
        }
    }

    if(do_verify) {
        rc = noxtls_x509_csr_verify_signature(&csr);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            fprintf(stderr, "Certificate request self-signature verify failure (%d)\n", (int)rc);
            goto done;
        }
        printf("Certificate request self-signature verify OK\n");
    }

    if(do_subject) {
        printf("subject=%s\n", (const char *)dn_text);
    }

    if(do_text) {
        csr_print_text(&csr, (const char *)dn_text);
    }

    if(!do_noout) {
        FILE *fp = (out_file != NULL) ? noxtls_fopen(out_file, (const uint8_t *)"wb") : stdout;
        if(fp == NULL) {
            fprintf(stderr, "Error: cannot open %s for writing\n", (const char *)out_file);
            goto done;
        }
        if(out_is_der) {
            if(fwrite(csr.der, 1U, csr.der_len, fp) != (size_t)csr.der_len) {
                if(fp != stdout) {
                    fclose(fp);
                }
                fprintf(stderr, "Error: write failed\n");
                goto done;
            }
        } else {
            if(write_der_as_pem(fp, csr.der, csr.der_len, (const uint8_t *)"CERTIFICATE REQUEST") != 0) {
                if(fp != stdout) {
                    fclose(fp);
                }
                fprintf(stderr, "Error: PEM write failed\n");
                goto done;
            }
        }
        if(fp != stdout) {
            fclose(fp);
        }
    }

    ret = 0;

done:
    free(der_buf);
    free(raw);
    return ret;
}
#endif /* NOXTLS_FEATURE_X509_CA */

/* ============================================================================
 * `certgen req` generation: DN parsing, -newkey inline keygen, cert & CSR write
 * ============================================================================ */

#if NOXTLS_HAVE_CERT_WRITE

static const char *normalize_dn_key(const char *k, size_t len)
{
    if(len == 1U && (k[0] == 'C' || k[0] == 'c')) {
        return "C";
    }
    if(len == 2U && cg_strncasecmp(k, "ST", 2U) == 0) {
        return "ST";
    }
    if(len == 1U && (k[0] == 'L' || k[0] == 'l')) {
        return "L";
    }
    if(len == 1U && (k[0] == 'O' || k[0] == 'o')) {
        return "O";
    }
    if(len == 2U && cg_strncasecmp(k, "OU", 2U) == 0) {
        return "OU";
    }
    if(len == 2U && cg_strncasecmp(k, "CN", 2U) == 0) {
        return "CN";
    }
    if(len == 2U && cg_strncasecmp(k, "DC", 2U) == 0) {
        return "DC";
    }
    if(len == 12U && cg_strncasecmp(k, "serialNumber", 12U) == 0) {
        return "serialNumber";
    }
    if((len == 12U && cg_strncasecmp(k, "emailAddress", 12U) == 0) ||
       (len == 5U && cg_strncasecmp(k, "email", 5U) == 0) ||
       (len == 1U && (k[0] == 'E' || k[0] == 'e'))) return "emailAddress";
    return NULL;
}

/**
 * @internal
 * @brief Parse OpenSSL-style "/C=US/ST=CA/O=Argenox/CN=localhost" or comma-separated
 * "C=US, O=Argenox, CN=localhost" (or bare CN) into DER Name TLV via
 * noxtls_x509_dn_from_string(), and extract CN into @p cn_out (if present).
 * @param subj Parameter.
 * @param der_out Parameter.
 * @param der_max Parameter.
 * @param der_len Parameter.
 * @param cn_out Parameter.
 * @param cn_size Parameter.
 * @return Status code or result value.
 */
static int certgen_parse_subj_dn(const uint8_t *subj,
                                 uint8_t *der_out, uint32_t der_max, uint32_t *der_len,
                                 uint8_t *cn_out, size_t cn_size)
{
    uint8_t norm[1024];
    size_t norm_pos = 0U;
    const char *s = (const char *)subj;

    if(cn_out != NULL && cn_size > 0U) {
        cn_out[0] = '\0';
    }
    if(subj == NULL || s[0] == '\0') {
        fprintf(stderr, "Error: empty -subj\n");
        return 0;
    }

    while(*s == ' ' || *s == '\t') {
        s++;
    }

    if(strchr(s, '=') == NULL) {
        /* Legacy bare CN fallback (strip leading '/') */
        while(*s == '/') s++;
        if(*s == '\0') {
            fprintf(stderr, "Error: empty -subj\n");
            return 0;
        }
        snprintf((char *)norm, sizeof(norm), "/CN=%s", s);
        if(cn_out != NULL && cn_size > 0U) {
            snprintf((char *)cn_out, cn_size, "%s", s);
        }
    } else if(s[0] == '/') {
        /* OpenSSL slash-delimited format: /K=V/K=V... */
        const char *p = s;
        while(*p != '\0') {
            const char *k_start;
            size_t k_len;
            const char *nk;
            size_t nk_len;
            int is_cn;
            size_t cn_pos = 0U;

            if(*p != '/') {
                fprintf(stderr, "Error: malformed -subj '%s'\n", (const char *)subj);
                return 0;
            }
            p++;
            if(*p == '\0') {
                break;
            }
            k_start = p;
            while(*p != '\0' && *p != '=' && *p != '/') {
                p++;
            }
            if(*p != '=') {
                fprintf(stderr, "Error: malformed -subj segment in '%s'\n", (const char *)subj);
                return 0;
            }
            k_len = (size_t)(p - k_start);
            p++; /* skip '=' */
            nk = normalize_dn_key(k_start, k_len);
            if(nk == NULL) {
                fprintf(stderr, "Error: unsupported DN attribute '%.*s' in -subj\n", (int)k_len, k_start);
                return 0;
            }
            nk_len = strlen(nk);
            is_cn = (strcmp(nk, "CN") == 0) ? 1 : 0;
            if(norm_pos + 2U + nk_len >= sizeof(norm)) {
                fprintf(stderr, "Error: -subj too long\n");
                return 0;
            }
            norm[norm_pos++] = (uint8_t)'/';
            memcpy(&norm[norm_pos], nk, nk_len);
            norm_pos += nk_len;
            norm[norm_pos++] = (uint8_t)'=';

            while(*p != '\0' && *p != '/') {
                if(*p == '\\' && p[1] != '\0') {
                    if(norm_pos + 2U >= sizeof(norm)) {
                        return 0;
                    }
                    norm[norm_pos++] = (uint8_t)'\\';
                    norm[norm_pos++] = (uint8_t)p[1];
                    if(is_cn && cn_out != NULL && cn_pos + 1U < cn_size) {
                        cn_out[cn_pos++] = (uint8_t)p[1];
                    }
                    p += 2;
                } else {
                    if(norm_pos + 1U >= sizeof(norm)) {
                        return 0;
                    }
                    norm[norm_pos++] = (uint8_t)*p;
                    if(is_cn && cn_out != NULL && cn_pos + 1U < cn_size) {
                        cn_out[cn_pos++] = (uint8_t)*p;
                    }
                    p++;
                }
            }
            if(is_cn && cn_out != NULL && cn_size > 0U) {
                cn_out[cn_pos] = '\0';
            }
        }
        norm[norm_pos] = 0U;
    } else {
        /* Comma-separated format: C=US, ST=CA, O=Argenox, CN=localhost */
        const char *p = s;
        while(*p != '\0') {
            const char *k_start;
            const char *k_end;
            size_t k_len;
            const char *nk;
            size_t nk_len;
            const char *v_start;
            const char *v_end;
            int is_cn;
            size_t cn_pos = 0U;

            while(*p == ' ' || *p == '\t' || *p == ',') p++;
            if(*p == '\0') {
                break;
            }

            k_start = p;
            while(*p != '\0' && *p != '=' && *p != ',') p++;
            if(*p != '=') {
                fprintf(stderr, "Error: malformed comma-separated -subj '%s'\n", (const char *)subj);
                return 0;
            }
            k_end = p;
            while(k_end > k_start && (k_end[-1] == ' ' || k_end[-1] == '\t')) k_end--;
            k_len = (size_t)(k_end - k_start);
            nk = normalize_dn_key(k_start, k_len);
            if(nk == NULL) {
                fprintf(stderr, "Error: unsupported DN attribute '%.*s' in -subj\n", (int)k_len, k_start);
                return 0;
            }
            nk_len = strlen(nk);
            is_cn = (strcmp(nk, "CN") == 0) ? 1 : 0;

            p++; /* skip '=' */
            while(*p == ' ' || *p == '\t') p++;
            v_start = p;
            while(*p != '\0' && *p != ',') {
                if(*p == '\\' && p[1] != '\0') {
                    p += 2;
                } else {
                    p++;
                }
            }
            v_end = p;
            while(v_end > v_start && (v_end[-1] == ' ' || v_end[-1] == '\t')) v_end--;

            if(norm_pos + 2U + nk_len >= sizeof(norm)) {
                fprintf(stderr, "Error: -subj too long\n");
                return 0;
            }
            norm[norm_pos++] = (uint8_t)'/';
            memcpy(&norm[norm_pos], nk, nk_len);
            norm_pos += nk_len;
            norm[norm_pos++] = (uint8_t)'=';

            {
                const char *q = v_start;
                while(q < v_end) {
                    uint8_t ch;
                    if(*q == '\\' && (q + 1) < v_end) {
                        ch = (uint8_t)q[1];
                        q += 2;
                    } else {
                        ch = (uint8_t)*q++;
                    }
                    if(ch == (uint8_t)'/' || ch == (uint8_t)'\\') {
                        if(norm_pos + 2U >= sizeof(norm)) {
                            return 0;
                        }
                        norm[norm_pos++] = (uint8_t)'\\';
                    }
                    if(norm_pos + 1U >= sizeof(norm)) {
                        return 0;
                    }
                    norm[norm_pos++] = ch;
                    if(is_cn && cn_out != NULL && cn_pos + 1U < cn_size) {
                        cn_out[cn_pos++] = ch;
                    }
                }
            }
            if(is_cn && cn_out != NULL && cn_size > 0U) {
                cn_out[cn_pos] = '\0';
            }
            if(*p == ',') p++;
        }
        norm[norm_pos] = 0U;
    }

    if(noxtls_x509_dn_from_string(norm, der_out, der_max, der_len) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "Error: failed to encode subject DN '%s'\n", (const char *)subj);
        return 0;
    }
    return 1;
}

/**
 * @internal
 * @brief Certgen cn is dns name.
 * @param cn Parameter.
 * @return Status code or result value.
 */
static int certgen_cn_is_dns_name(const uint8_t *cn)
{
    size_t i = 0U;
    int has_alpha = 0;
    size_t len = strlen((const char *)cn);
    if((len == 0U) || (len > 253U)) {
        return 0;
    }
    if((len > 2U) && (cn[0] == '*') && (cn[1] == '.')) {
        i = 2U;
    }
    for(; i < len; i++) {
        uint8_t c = cn[i];
        if(((c >= 'a') && (c <= 'z')) || ((c >= 'A') && (c <= 'Z'))) {
            has_alpha = 1;
        } else if(((c >= '0') && (c <= '9')) || (c == '-') || (c == '.')) {
            /* host name character */
        } else {
            return 0;
        }
    }
    return has_alpha;
}

/**
 * @internal
 * @brief Select rsa sig alg.
 * @param pss_restricted Parameter.
 * @param hash_algo Parameter.
 * @return Status code or result value.
 */
static noxtls_x509_sig_alg_t select_rsa_sig_alg(int pss_restricted, noxtls_hash_algos_t hash_algo)
{
    if(pss_restricted) {
        if(hash_algo == NOXTLS_HASH_SHA_384) {
            return NOXTLS_X509_SIG_RSA_PSS_SHA384;
        }
        if(hash_algo == NOXTLS_HASH_SHA_512) {
            return NOXTLS_X509_SIG_RSA_PSS_SHA512;
        }
        return NOXTLS_X509_SIG_RSA_PSS_SHA256;
    }
    if(hash_algo == NOXTLS_HASH_SHA_384) {
        return NOXTLS_X509_SIG_RSA_PKCS1_SHA384;
    }
    if(hash_algo == NOXTLS_HASH_SHA_512) {
        return NOXTLS_X509_SIG_RSA_PKCS1_SHA512;
    }
    return NOXTLS_X509_SIG_RSA_PKCS1_SHA256;
}

/**
 * @internal
 * @brief Select ec sig alg.
 * @param curve_size Parameter.
 * @param hash_explicit Parameter.
 * @param hash_algo Parameter.
 * @return Status code or result value.
 */
static noxtls_x509_sig_alg_t select_ec_sig_alg(uint32_t curve_size, int hash_explicit, noxtls_hash_algos_t hash_algo)
{
    noxtls_hash_algos_t h = hash_algo;
    if(!hash_explicit) {
        if(curve_size <= 32U) {
            h = NOXTLS_HASH_SHA_256;
        }
        else if(curve_size <= 48U) {
            h = NOXTLS_HASH_SHA_384;
        }
        else h = NOXTLS_HASH_SHA_512;
    }
    if(h == NOXTLS_HASH_SHA_384) {
        return NOXTLS_X509_SIG_ECDSA_SHA384;
    }
    if(h == NOXTLS_HASH_SHA_512) {
        return NOXTLS_X509_SIG_ECDSA_SHA512;
    }
    return NOXTLS_X509_SIG_ECDSA_SHA256;
}

/**
 * @internal
 * @brief Generate a key pair inline for `req -newkey <spec> -keyout <path>`.
 * Writes the private key to @p keyout_path (optionally encrypted via @p passout),
 * and fills @p key_der_out (unencrypted PKCS#8 DER for signing), @p spki_out, and @p sig_alg_out.
 * @param spec Parameter.
 * @param keyout_path Parameter.
 * @param passout Parameter.
 * @param passout_len Parameter.
 * @param hash_explicit Parameter.
 * @param hash_algo Parameter.
 * @param key_der_out Parameter.
 * @param key_der_max Parameter.
 * @param key_der_len Parameter.
 * @param spki_out Parameter.
 * @param spki_max Parameter.
 * @param spki_len Parameter.
 * @param sig_alg_out Parameter.
 * @return Status code or result value.
 */
static int certgen_req_generate_newkey(const char *spec, const uint8_t *keyout_path,
                                       const uint8_t *passout, uint32_t passout_len,
                                       int hash_explicit, noxtls_hash_algos_t hash_algo,
                                       uint8_t *key_der_out, uint32_t key_der_max, uint32_t *key_der_len,
                                       uint8_t *spki_out, uint32_t spki_max, uint32_t *spki_len,
                                       noxtls_x509_sig_alg_t *sig_alg_out)
{
    noxtls_key_material_t material;
    rsa_key_t rsa_key;
    ecc_key_t ecc_key;
    int has_rsa = 0;
    int has_ecc = 0;
    uint8_t ec_point[1U + 2U * ECC_MAX_KEY_SIZE];
    uint8_t raw_sk[64];
    uint8_t raw_pk[64];
    uint8_t *pqc_sk = NULL;
    uint8_t *pqc_pk = NULL;
    uint32_t pqc_sk_len = 0U;
#if NOXTLS_FEATURE_ML_DSA || NOXTLS_FEATURE_SLH_DSA
    uint32_t pqc_pk_len = 0U;
#endif
    FILE *fp_key = NULL;
    int ok = 0;

    memset(&material, 0, sizeof(material));
    memset(&rsa_key, 0, sizeof(rsa_key));
    memset(&ecc_key, 0, sizeof(ecc_key));
    *key_der_len = 0U;
    *spki_len = 0U;

    if(cg_strcasecmp(spec, "rsa") == 0 || cg_strncasecmp(spec, "rsa:", 4U) == 0) {
        rsa_key_size_t bits = RSA_2048_BIT;
        if(spec[3] == ':') {
            if(!parse_rsa_bits_int(atoi(spec + 4), &bits)) {
                fprintf(stderr, "Error: -newkey RSA bits must be 1024, 2048, 3072, or 4096\n");
                return 0;
            }
        }
        if(noxtls_rsa_key_init(&rsa_key, bits) != NOXTLS_RETURN_SUCCESS ||
           noxtls_rsa_key_generate(&rsa_key, bits) != NOXTLS_RETURN_SUCCESS) {
            fprintf(stderr, "Error: RSA key generation failed\n");
            noxtls_rsa_key_free(&rsa_key);
            return 0;
        }
        has_rsa = 1;
        material.type = NOXTLS_KEY_TYPE_RSA;
        material.rsa = &rsa_key;
        *sig_alg_out = select_rsa_sig_alg(0, hash_algo);
    } else if(cg_strcasecmp(spec, "ec") == 0 || cg_strncasecmp(spec, "ec:", 3U) == 0) {
        ecc_curve_t curve = NOXTLS_ECC_SECP256R1;
        uint32_t csize;
        if(spec[2] == ':') {
            if(!parse_ec_curve_name(spec + 3, &curve)) {
                fprintf(stderr, "Error: unsupported -newkey EC curve '%s'\n", spec + 3);
                return 0;
            }
        }
        if(noxtls_ecc_key_generate(&ecc_key, curve) != NOXTLS_RETURN_SUCCESS) {
            fprintf(stderr, "Error: EC key generation failed\n");
            noxtls_ecc_key_free(&ecc_key);
            return 0;
        }
        has_ecc = 1;
        material.type = NOXTLS_KEY_TYPE_EC;
        material.param = (uint32_t)ecc_key.curve_kind;
        material.priv = ecc_key.d;
        material.priv_len = ecc_key.d_size;
        material.pub_len = certgen_ec_point(&ecc_key, ec_point, sizeof(ec_point));
        material.pub = ec_point;
        csize = (ecc_key.curve != NULL) ? ecc_key.curve->size : 32U;
        *sig_alg_out = select_ec_sig_alg(csize, hash_explicit, hash_algo);
    }
#if NOXTLS_FEATURE_ED25519
    else if(cg_strcasecmp(spec, "ed25519") == 0) {
        if(noxtls_ed25519_generate_key(raw_sk, raw_pk) != NOXTLS_RETURN_SUCCESS) {
            fprintf(stderr, "Error: Ed25519 key generation failed\n");
            return 0;
        }
        material.type = NOXTLS_KEY_TYPE_ED25519;
        material.priv = raw_sk;
        material.priv_len = 32U;
        material.pub = raw_pk;
        material.pub_len = 32U;
        *sig_alg_out = NOXTLS_X509_SIG_ED25519;
    }
#endif
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
    else if(cg_strcasecmp(spec, "ed448") == 0) {
        if(noxtls_ed448_generate_key(raw_sk, raw_pk) != NOXTLS_RETURN_SUCCESS) {
            fprintf(stderr, "Error: Ed448 key generation failed\n");
            return 0;
        }
        material.type = NOXTLS_KEY_TYPE_ED448;
        material.priv = raw_sk;
        material.priv_len = 57U;
        material.pub = raw_pk;
        material.pub_len = 57U;
        *sig_alg_out = NOXTLS_X509_SIG_ED448;
    }
#endif
    else {
        int matched = 0;
#if NOXTLS_FEATURE_ML_DSA
        {
            noxtls_mldsa_param_t mp;
            if(mldsa_param_from_name((const uint8_t *)spec, &mp) == 0) {
                matched = 1;
                pqc_sk_len = noxtls_mldsa_secret_key_len(mp);
                pqc_pk_len = noxtls_mldsa_public_key_len(mp);
                pqc_sk = (uint8_t *)malloc(pqc_sk_len);
                pqc_pk = (uint8_t *)malloc(pqc_pk_len);
                if(pqc_sk == NULL || pqc_pk == NULL ||
                   noxtls_mldsa_keygen(mp, pqc_pk, pqc_sk) != NOXTLS_RETURN_SUCCESS) {
                    fprintf(stderr, "Error: ML-DSA key generation failed\n");
                    goto done;
                }
                material.type = NOXTLS_KEY_TYPE_ML_DSA;
                material.param = (uint32_t)mp;
                material.priv = pqc_sk;
                material.priv_len = pqc_sk_len;
                material.pub = pqc_pk;
                material.pub_len = pqc_pk_len;
                *sig_alg_out = (mp == NOXTLS_MLDSA_44) ? NOXTLS_X509_SIG_ML_DSA_44 :
                               ((mp == NOXTLS_MLDSA_65) ? NOXTLS_X509_SIG_ML_DSA_65 : NOXTLS_X509_SIG_ML_DSA_87);
            }
        }
#endif
#if NOXTLS_FEATURE_SLH_DSA
        if(!matched) {
            noxtls_slhdsa_param_t sp;
            if(slhdsa_param_from_name((const uint8_t *)spec, &sp) == 0) {
                matched = 1;
                pqc_sk_len = noxtls_slhdsa_secret_key_len(sp);
                pqc_pk_len = noxtls_slhdsa_public_key_len(sp);
                pqc_sk = (uint8_t *)malloc(pqc_sk_len);
                pqc_pk = (uint8_t *)malloc(pqc_pk_len);
                if(pqc_sk == NULL || pqc_pk == NULL ||
                   noxtls_slhdsa_keygen(sp, pqc_pk, pqc_sk) != NOXTLS_RETURN_SUCCESS) {
                    fprintf(stderr, "Error: SLH-DSA key generation failed\n");
                    goto done;
                }
                material.type = NOXTLS_KEY_TYPE_SLH_DSA;
                material.param = (uint32_t)sp;
                material.priv = pqc_sk;
                material.priv_len = pqc_sk_len;
                material.pub = pqc_pk;
                material.pub_len = pqc_pk_len;
                *sig_alg_out = (noxtls_x509_sig_alg_t)(NOXTLS_X509_SIG_SLH_DSA_BASE +
                               ((uint32_t)sp - (uint32_t)NOXTLS_SLHDSA_SHA2_128S));
            }
        }
#endif
        if(!matched) {
            fprintf(stderr, "Error: unsupported -newkey '%s'\n", spec);
            goto done;
        }
    }

    *key_der_len = certgen_write_private(&material, NOXTLS_KEY_FORMAT_PKCS8, key_der_out, key_der_max);
    *spki_len = certgen_write_public(&material, NOXTLS_KEY_FORMAT_SPKI, spki_out, spki_max);
    if(*key_der_len == 0U || *spki_len == 0U) {
        fprintf(stderr, "Error: failed to encode generated key\n");
        goto done;
    }

    fp_key = noxtls_fopen_private(keyout_path);
    if(fp_key == NULL) {
        fprintf(stderr, "Error: Cannot open %s for writing\n", (const char *)keyout_path);
        goto done;
    }
    if(!write_pkcs8_material(fp_key, &material, 0, passout, passout_len)) {
        fclose(fp_key);
        goto done;
    }
    fclose(fp_key);
    printf("Wrote private key to %s\n", (const char *)keyout_path);
    ok = 1;

done:
    if(has_rsa) {
        noxtls_rsa_key_free(&rsa_key);
    }
    if(has_ecc) {
        noxtls_ecc_key_free(&ecc_key);
    }
    noxtls_secure_zero(raw_sk, sizeof(raw_sk));
    if(pqc_sk != NULL) { noxtls_secure_zero(pqc_sk, pqc_sk_len); free(pqc_sk); }
    if(pqc_pk != NULL) {
        free(pqc_pk);
    }
    return ok;
}

/**
 * @internal
 * @brief Load an existing private key (with optional passphrase), extract its unencrypted DER for
 * signing, its SubjectPublicKeyInfo DER, and its X.509 signature algorithm.
 * @param key_file Parameter.
 * @param pub_file Parameter.
 * @param passin Parameter.
 * @param passin_len Parameter.
 * @param hash_explicit Parameter.
 * @param hash_algo Parameter.
 * @param key_der_out Parameter.
 * @param key_der_max Parameter.
 * @param key_der_len Parameter.
 * @param spki_out Parameter.
 * @param spki_max Parameter.
 * @param spki_len Parameter.
 * @param sig_alg_out Parameter.
 * @return Status code or result value.
 */
static int certgen_req_load_key(const uint8_t *key_file, const uint8_t *pub_file,
                                const uint8_t *passin, uint32_t passin_len,
                                int hash_explicit, noxtls_hash_algos_t hash_algo,
                                uint8_t *key_der_out, uint32_t key_der_max, uint32_t *key_der_len,
                                uint8_t *spki_out, uint32_t spki_max, uint32_t *spki_len,
                                noxtls_x509_sig_alg_t *sig_alg_out)
{
    x509_private_key_t priv;
    noxtls_return_t rc;
    int ok = 0;

    (void)pub_file;
    *key_der_len = 0U;
    *spki_len = 0U;
    noxtls_x509_private_key_init(&priv);

    if(passin != NULL && passin_len > 0U) {
        uint8_t *raw = NULL;
        uint32_t raw_len = 0U;
        if(load_raw_file(key_file, &raw, &raw_len) != 0) {
            fprintf(stderr, "Error: Cannot open private key %s\n", (const char *)key_file);
            return 0;
        }
        rc = noxtls_x509_private_key_parse_der_with_password(&priv, raw, raw_len, passin, passin_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_x509_private_key_free(&priv);
            noxtls_x509_private_key_init(&priv);
            rc = noxtls_x509_private_key_parse_pem_with_password(&priv, raw, raw_len, passin, passin_len);
        }
        noxtls_secure_zero(raw, raw_len);
        free(raw);
    } else {
        rc = noxtls_x509_private_key_load_file(&priv, key_file);
    }

    if(rc != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "Error: Cannot load private key from %s\n", (const char *)key_file);
        noxtls_x509_private_key_free(&priv);
        return 0;
    }

    /* Obtain unencrypted signing key DER (re-encode decrypted encrypted keys to PKCS#8). */
    if(priv.encrypted != 0) {
#if NOXTLS_FEATURE_KEY_WRITE
        rsa_key_t tmp_rsa;
        noxtls_key_material_t mat;
        memset(&tmp_rsa, 0, sizeof(tmp_rsa));
        memset(&mat, 0, sizeof(mat));
        if(noxtls_key_material_from_private_key(&priv, &tmp_rsa, &mat) != NOXTLS_RETURN_SUCCESS) {
            fprintf(stderr, "Error: Cannot extract decrypted key material\n");
            goto done;
        }
        *key_der_len = certgen_write_private(&mat, NOXTLS_KEY_FORMAT_PKCS8, key_der_out, key_der_max);
        if(mat.rsa != NULL) {
            noxtls_rsa_key_free(&tmp_rsa);
        }
        if(*key_der_len == 0U) {
            fprintf(stderr, "Error: Failed to encode decrypted private key\n");
            goto done;
        }
#else
        fprintf(stderr, "Error: encrypted -key requires NOXTLS_FEATURE_KEY_WRITE\n");
        goto done;
#endif
    } else {
        if(priv.raw_data == NULL || priv.raw_data_len == 0U || priv.raw_data_len > key_der_max) {
            fprintf(stderr, "Error: No usable private key data\n");
            goto done;
        }
        memcpy(key_der_out, priv.raw_data, priv.raw_data_len);
        *key_der_len = priv.raw_data_len;
    }

    /* Build SubjectPublicKeyInfo and pick signature algorithm for every supported key type. */
    if(priv.key_type == X509_PRIVATE_KEY_RSA) {
        rsa_key_t rsa_key;
        if(noxtls_x509_private_key_to_rsa_key(&priv, &rsa_key) != NOXTLS_RETURN_SUCCESS) {
            fprintf(stderr, "Error: Failed to convert RSA private key\n");
            goto done;
        }
        *spki_len = encode_rsa_public_spki_der(&rsa_key, spki_out, spki_max);
        noxtls_rsa_key_free(&rsa_key);
        if(*spki_len == 0U) {
            fprintf(stderr, "Error: Failed to encode RSA SPKI\n");
            goto done;
        }
        *sig_alg_out = select_rsa_sig_alg(priv.rsa_pss_restricted != 0U ? 1 : 0, hash_algo);
        ok = 1;
    } else if(priv.key_type == X509_PRIVATE_KEY_ECC) {
        ecc_key_t ecc_key;
        uint32_t curve_size;
        if(noxtls_x509_private_key_to_ecc_key(&priv, &ecc_key) != NOXTLS_RETURN_SUCCESS) {
            fprintf(stderr, "Error: Failed to convert ECC private key\n");
            goto done;
        }
        curve_size = (ecc_key.curve != NULL) ? ecc_key.curve->size : 32U;
        *spki_len = encode_ec_public_spki_der(&ecc_key, spki_out, spki_max);
        noxtls_ecc_key_free(&ecc_key);
        if(*spki_len == 0U) {
            fprintf(stderr, "Error: Failed to encode EC SPKI\n");
            goto done;
        }
        *sig_alg_out = select_ec_sig_alg(curve_size, hash_explicit, hash_algo);
        ok = 1;
    }
#if NOXTLS_FEATURE_ED25519
    else if(priv.key_type == X509_PRIVATE_KEY_ED25519) {
        uint32_t slen = 0U;
        const uint8_t *seed = noxtls_x509_private_key_get_eddsa_seed(&priv, &slen);
        uint8_t pub_raw[32];
        if(seed == NULL || slen != 32U ||
           noxtls_ed25519_public_key(seed, pub_raw) != NOXTLS_RETURN_SUCCESS) {
            fprintf(stderr, "Error: Invalid Ed25519 private key material\n");
            goto done;
        }
        *spki_len = encode_raw_spki_der(NOXTLS_KEY_TYPE_ED25519, 0U, pub_raw, 32U, spki_out, spki_max);
        if(*spki_len == 0U) {
            fprintf(stderr, "Error: Failed to encode Ed25519 SPKI\n");
            goto done;
        }
        *sig_alg_out = NOXTLS_X509_SIG_ED25519;
        ok = 1;
    }
#endif
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
    else if(priv.key_type == X509_PRIVATE_KEY_ED448) {
        uint32_t slen = 0U;
        const uint8_t *seed = noxtls_x509_private_key_get_eddsa_seed(&priv, &slen);
        uint8_t pub_raw[57];
        if(seed == NULL || slen != 57U ||
           noxtls_ed448_public_key(seed, pub_raw) != NOXTLS_RETURN_SUCCESS) {
            fprintf(stderr, "Error: Invalid Ed448 private key material\n");
            goto done;
        }
        *spki_len = encode_raw_spki_der(NOXTLS_KEY_TYPE_ED448, 0U, pub_raw, 57U, spki_out, spki_max);
        if(*spki_len == 0U) {
            fprintf(stderr, "Error: Failed to encode Ed448 SPKI\n");
            goto done;
        }
        *sig_alg_out = NOXTLS_X509_SIG_ED448;
        ok = 1;
    }
#endif
#if NOXTLS_FEATURE_ML_DSA
    else if(priv.key_type == X509_PRIVATE_KEY_ML_DSA) {
        uint8_t auto_pub[CERTGEN_PATH_MAX];
        const uint8_t *pub_path = pub_file;
        uint8_t *pub_der = NULL;
        uint32_t pub_der_len = 0U;
        noxtls_mldsa_param_t mp = (noxtls_mldsa_param_t)priv.pqc_param;

        if(pub_path == NULL) {
            derive_pub_path(key_file, auto_pub, sizeof(auto_pub));
            pub_path = auto_pub;
        }
        if(load_der_or_pem_file(pub_path, &pub_der, &pub_der_len) != 0 ||
           pub_der_len == 0U || pub_der_len > spki_max) {
            fprintf(stderr, "Error: Cannot load ML-DSA public key SPKI from %s\n", (const char *)pub_path);
            fprintf(stderr, "Hint: pass -pub <file>, or place the SPKI .pub next to the .key file.\n");
            free(pub_der);
            goto done;
        }
        memcpy(spki_out, pub_der, pub_der_len);
        *spki_len = pub_der_len;
        free(pub_der);
        *sig_alg_out = (mp == NOXTLS_MLDSA_44) ? NOXTLS_X509_SIG_ML_DSA_44 :
                       ((mp == NOXTLS_MLDSA_65) ? NOXTLS_X509_SIG_ML_DSA_65 : NOXTLS_X509_SIG_ML_DSA_87);
        ok = 1;
    }
#endif
#if NOXTLS_FEATURE_SLH_DSA
    else if(priv.key_type == X509_PRIVATE_KEY_SLH_DSA) {
        uint8_t auto_pub[CERTGEN_PATH_MAX];
        const uint8_t *pub_path = pub_file;
        uint8_t *pub_der = NULL;
        uint32_t pub_der_len = 0U;

        if(pub_path == NULL) {
            derive_pub_path(key_file, auto_pub, sizeof(auto_pub));
            pub_path = auto_pub;
        }
        if(load_der_or_pem_file(pub_path, &pub_der, &pub_der_len) != 0 ||
           pub_der_len == 0U || pub_der_len > spki_max) {
            fprintf(stderr, "Error: Cannot load SLH-DSA public key SPKI from %s\n", (const char *)pub_path);
            fprintf(stderr, "Hint: pass -pub <file>, or place the SPKI .pub next to the .key file.\n");
            free(pub_der);
            goto done;
        }
        memcpy(spki_out, pub_der, pub_der_len);
        *spki_len = pub_der_len;
        free(pub_der);
        *sig_alg_out = (noxtls_x509_sig_alg_t)(NOXTLS_X509_SIG_SLH_DSA_BASE +
                       (priv.pqc_param - (uint32_t)NOXTLS_SLHDSA_SHA2_128S));
        ok = 1;
    }
#endif
    else {
        fprintf(stderr, "Error: unsupported key type for req (%u)\n", (unsigned)priv.key_type);
    }

done:
    noxtls_x509_private_key_free(&priv);
    return ok;
}

#endif /* NOXTLS_HAVE_CERT_WRITE */

/**
 * @internal
 * @brief Cmd req.
 * @param argc Parameter.
 * @param argv Parameter.
 * @param prog Parameter.
 * @return Status code or result value.
 */
static int cmd_req(int argc, uint8_t **argv, const uint8_t *prog)
{
    (void)prog;
    const uint8_t *in_file = NULL;
    const uint8_t *inform = NULL;
    const uint8_t *key_file = NULL;
    const uint8_t *keyout_file = NULL;
    const char *newkey_spec = NULL;
    const uint8_t *pub_file = NULL;
    const uint8_t *out_file = NULL;
    const uint8_t *outform = (const uint8_t *)"PEM";
    const uint8_t *subj = (const uint8_t *)"/CN=localhost";
    const char *serial_arg = NULL;
    const char *passin_arg = NULL;
    const char *passout_arg = NULL;
    int days = 365;
    int new_x509 = 0;
    int new_request = 0;
    int nodes = 0;
    int do_text = 0;
    int do_verify = 0;
    int do_subject = 0;
    int do_noout = 0;
    int out_is_der = 0;
    int hash_explicit = 0;
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
#if NOXTLS_HAVE_CERT_WRITE
    certgen_ext_builder_t ext_builder;
#endif
    int i;

#if NOXTLS_HAVE_CERT_WRITE
    certgen_ext_builder_init(&ext_builder);
#endif

    for(i = 1; i < argc; i++) {
        const char *a = (const char *)argv[i];
        if(strcmp(a, "-in") == 0 && i + 1 < argc) {
            in_file = argv[++i];
        } else if(strcmp(a, "-inform") == 0 && i + 1 < argc) {
            inform = argv[++i];
        } else if(strcmp(a, "-key") == 0 && i + 1 < argc) {
            key_file = argv[++i];
        } else if(strcmp(a, "-keyout") == 0 && i + 1 < argc) {
            keyout_file = argv[++i];
        } else if(strcmp(a, "-newkey") == 0 && i + 1 < argc) {
            newkey_spec = (const char *)argv[++i];
            new_request = 1;
        } else if(strcmp(a, "-pub") == 0 && i + 1 < argc) {
            pub_file = argv[++i];
        } else if(strcmp(a, "-out") == 0 && i + 1 < argc) {
            out_file = argv[++i];
        } else if(strcmp(a, "-outform") == 0 && i + 1 < argc) {
            outform = argv[++i];
        } else if(strcmp(a, "-days") == 0 && i + 1 < argc) {
            days = atoi((const char *)argv[++i]);
        } else if(strcmp(a, "-subj") == 0 && i + 1 < argc) {
            subj = argv[++i];
        } else if(strcmp(a, "-set_serial") == 0 && i + 1 < argc) {
            serial_arg = (const char *)argv[++i];
        } else if(strcmp(a, "-passin") == 0 && i + 1 < argc) {
            passin_arg = (const char *)argv[++i];
        } else if(strcmp(a, "-passout") == 0 && i + 1 < argc) {
            passout_arg = (const char *)argv[++i];
        } else if(strcmp(a, "-new") == 0) {
            new_request = 1;
        } else if(strcmp(a, "-x509") == 0) {
            new_x509 = 1;
        } else if(strcmp(a, "-nodes") == 0 || strcmp(a, "-noenc") == 0) {
            nodes = 1;
        } else if(strcmp(a, "-text") == 0) {
            do_text = 1;
        } else if(strcmp(a, "-verify") == 0) {
            do_verify = 1;
        } else if(strcmp(a, "-subject") == 0) {
            do_subject = 1;
        } else if(strcmp(a, "-noout") == 0) {
            do_noout = 1;
        } else if(strcmp(a, "-sha256") == 0) {
            hash_algo = NOXTLS_HASH_SHA_256;
            hash_explicit = 1;
        } else if(strcmp(a, "-sha384") == 0) {
            hash_algo = NOXTLS_HASH_SHA_384;
            hash_explicit = 1;
        } else if(strcmp(a, "-sha512") == 0) {
            hash_algo = NOXTLS_HASH_SHA_512;
            hash_explicit = 1;
#if NOXTLS_HAVE_CERT_WRITE
        } else if(strcmp(a, "-addext") == 0 && i + 1 < argc) {
            if(!certgen_ext_add_addext(&ext_builder, (const char *)argv[++i])) {
                return 1;
            }
        } else if(strcmp(a, "--san") == 0 && i + 1 < argc) {
            if(!certgen_ext_add_san(&ext_builder, (const char *)argv[++i], 1)) {
                return 1;
            }
        } else if(strcmp(a, "--ca") == 0) {
            (void)certgen_ext_set_ca(&ext_builder, 1);
        } else if(strcmp(a, "--pathlen") == 0 && i + 1 < argc) {
            char *end = NULL;
            long pl = strtol((const char *)argv[++i], &end, 10);
            if(end == (const char *)argv[i] || *end != '\0' || !certgen_ext_set_pathlen(&ext_builder, pl)) {
                fprintf(stderr, "Error: invalid --pathlen value '%s'\n", (const char *)argv[i]);
                return 1;
            }
        } else if(strcmp(a, "--ku") == 0 && i + 1 < argc) {
            if(!certgen_ext_add_ku(&ext_builder, (const char *)argv[++i])) {
                return 1;
            }
        } else if(strcmp(a, "--eku") == 0 && i + 1 < argc) {
            if(!certgen_ext_add_eku(&ext_builder, (const char *)argv[++i])) {
                return 1;
            }
#endif
        } else {
            fprintf(stderr, "Error: unknown or incomplete req option '%s'\n", a);
            return 1;
        }
    }

    if(!parse_outform_flag(outform, &out_is_der)) {
        return 1;
    }

    /* Mode 1: Inspect / verify an existing CSR (-in <file>). */
    if(in_file != NULL && !new_x509 && !new_request) {
#if NOXTLS_FEATURE_X509_CA
        return cmd_req_inspect(in_file, inform, do_text, do_verify, do_subject, do_noout, out_file, out_is_der);
#else
        (void)inform;
        (void)do_text;
        (void)do_verify;
        (void)do_subject;
        (void)do_noout;
        fprintf(stderr, "Error: CSR inspection (-in) requires a build with NOXTLS_FEATURE_X509_CA=ON\n");
        return 1;
#endif
    }

    if(!new_x509 && !new_request) {
        fprintf(stderr, "Error: req requires -new (CSR), -x509 (self-signed cert), -newkey, or -in <csr>\n");
        return 1;
    }

#if !NOXTLS_HAVE_CERT_WRITE
    (void)key_file;
    (void)keyout_file;
    (void)newkey_spec;
    (void)pub_file;
    (void)subj;
    (void)serial_arg;
    (void)passin_arg;
    (void)passout_arg;
    (void)days;
    (void)nodes;
    (void)hash_explicit;
    (void)hash_algo;
    fprintf(stderr, "Certificate/CSR generation is not available in this build.\n");
    fprintf(stderr, "Reconfigure with -DNOXTLS_CFG_HAVE_CERT_WRITE=ON to enable it.\n");
    return 1;
#else
    if(newkey_spec != NULL) {
        if(keyout_file == NULL) {
            fprintf(stderr, "Error: -keyout <file> is required when using -newkey\n");
            return 1;
        }
    } else if(key_file == NULL) {
        fprintf(stderr, "Error: -key <file> or -newkey <spec> is required for req\n");
        return 1;
    }
    if(new_x509 && (days <= 0 || days > 36500)) {
        fprintf(stderr, "Error: -days must be in 1..36500\n");
        return 1;
    }

    {
        uint8_t *key_der = NULL;
        uint32_t key_der_len = 0U;
        uint8_t *spki_der = NULL;
        uint32_t spki_len = 0U;
        uint8_t *output = NULL;
        uint32_t output_len = 0U;
        uint8_t subject_der[1024];
        uint32_t subject_len = 0U;
        uint8_t cn_buf[256];
        uint8_t passin[256];
        uint32_t passin_len = 0U;
        uint8_t passout[256];
        uint32_t passout_len = 0U;
        noxtls_x509_sig_alg_t sig_alg = NOXTLS_X509_SIG_RSA_PKCS1_SHA256;
        noxtls_x509_signer_t signer;
        noxtls_return_t rc;
        FILE *fp = NULL;
        int ret = 1;

        if(!certgen_parse_subj_dn(subj, subject_der, (uint32_t)sizeof(subject_der), &subject_len,
                                  cn_buf, sizeof(cn_buf))) {
            return 1;
        }

        if(passin_arg != NULL) {
            passin_len = parse_pass_arg(passin_arg, passin, (uint32_t)sizeof(passin));
            if(passin_len == 0U) {
                return 1;
            }
        }
        if(passout_arg != NULL && !nodes) {
            passout_len = parse_pass_arg(passout_arg, passout, (uint32_t)sizeof(passout));
            if(passout_len == 0U) {
                noxtls_secure_zero(passin, sizeof(passin));
                return 1;
            }
        }

        key_der = (uint8_t *)malloc(PKCS8_MAX_BYTES);
        spki_der = (uint8_t *)malloc(SPKI_MAX_BYTES);
        output = (uint8_t *)malloc(CERTGEN_PEM_MAX);
        if(key_der == NULL || spki_der == NULL || output == NULL) {
            fprintf(stderr, "Error: out of memory\n");
            goto cleanup;
        }

        if(newkey_spec != NULL) {
            if(!certgen_req_generate_newkey(newkey_spec, keyout_file,
                                            passout_len > 0U ? passout : NULL, passout_len,
                                            hash_explicit, hash_algo,
                                            key_der, PKCS8_MAX_BYTES, &key_der_len,
                                            spki_der, SPKI_MAX_BYTES, &spki_len,
                                            &sig_alg)) {
                goto cleanup;
            }
        } else {
            if(!certgen_req_load_key(key_file, pub_file,
                                     passin_len > 0U ? passin : NULL, passin_len,
                                     hash_explicit, hash_algo,
                                     key_der, PKCS8_MAX_BYTES, &key_der_len,
                                     spki_der, SPKI_MAX_BYTES, &spki_len,
                                     &sig_alg)) {
                goto cleanup;
            }
        }

        rc = noxtls_x509_signer_init_key_alg(&signer, key_der, key_der_len, sig_alg);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            fprintf(stderr, "Error: failed to initialize signer (%d)\n", (int)rc);
            goto cleanup;
        }

        if(new_x509) {
            uint8_t serial[20];
            uint32_t serial_len;
            noxtls_x509_cert_params_t cp;
            time_t now_t = time(NULL);

            if(now_t == (time_t)-1) {
                fprintf(stderr, "Error: time() failed\n");
                goto cleanup;
            }
            if(serial_arg != NULL) {
                serial_len = certgen_serial_parse(serial_arg, 0, serial);
            } else {
                serial_len = certgen_serial_random(serial);
            }
            if(serial_len == 0U) {
                fprintf(stderr, "Error: invalid or unavailable serial number\n");
                goto cleanup;
            }

            /* Preserve backward compatibility: for non-CA self-signed certs without explicit SAN,
             * copy a DNS-like CN into SAN dNSName so TLS clients match the hostname. */
            if(!ext_builder.has_san &&
               ext_builder.ext.basic_constraints != NOXTLS_X509_BC_CA &&
               certgen_cn_is_dns_name(cn_buf)) {
                (void)certgen_ext_add_dns_san(&ext_builder, cn_buf, (uint32_t)strlen((const char *)cn_buf));
            }
            ext_builder.ext.add_subject_key_id = 1U;
            ext_builder.ext.add_authority_key_id = 1U;

            memset(&cp, 0, sizeof(cp));
            cp.serial = serial;
            cp.serial_len = serial_len;
            cp.issuer_der = subject_der;
            cp.issuer_len = subject_len;
            cp.subject_der = subject_der;
            cp.subject_len = subject_len;
            cp.not_before = (int64_t)now_t;
            cp.not_after = cp.not_before + ((int64_t)days * 86400);
            cp.spki = spki_der;
            cp.spki_len = spki_len;
            cp.extensions = &ext_builder.ext;

            rc = noxtls_x509_write_certificate(&cp, &signer, output, CERTGEN_CERT_DER_MAX, &output_len);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                fprintf(stderr, "Error: Certificate generation failed (%d)\n", (int)rc);
                goto cleanup;
            }

            fp = (out_file != NULL) ? noxtls_fopen(out_file, (const uint8_t *)"wb") : stdout;
            if(fp == NULL) {
                fprintf(stderr, "Error: Cannot open %s for writing\n", (const char *)out_file);
                goto cleanup;
            }
            if(out_is_der) {
                if(fwrite(output, 1U, output_len, fp) != (size_t)output_len) {
                    fprintf(stderr, "Error: Write failed\n");
                    goto cleanup;
                }
                if(out_file != NULL) {
                    printf("Wrote %s (%u bytes DER)\n", (const char *)out_file, (unsigned)output_len);
                }
            } else {
                if(write_der_as_pem(fp, output, output_len, (const uint8_t *)"CERTIFICATE") != 0) {
                    fprintf(stderr, "Error: PEM encode/write failed\n");
                    goto cleanup;
                }
                if(out_file != NULL) {
                    printf("Wrote %s (PEM)\n", (const char *)out_file);
                }
            }
            ret = 0;
        } else {
            noxtls_x509_csr_params_t csr_params;
            memset(&csr_params, 0, sizeof(csr_params));
            csr_params.subject_der = subject_der;
            csr_params.subject_len = subject_len;
            csr_params.spki = spki_der;
            csr_params.spki_len = spki_len;
            csr_params.extensions = ext_builder.has_any ? &ext_builder.ext : NULL;

            if(out_is_der) {
                rc = noxtls_x509_write_csr(&csr_params, &signer, output, CERTGEN_PEM_MAX, &output_len);
            } else {
                rc = noxtls_x509_write_csr_pem(&csr_params, &signer, output, CERTGEN_PEM_MAX, &output_len);
            }
            if(rc != NOXTLS_RETURN_SUCCESS) {
                fprintf(stderr, "Error: CSR generation failed (%d)\n", (int)rc);
                goto cleanup;
            }

            fp = (out_file != NULL) ? noxtls_fopen(out_file, (const uint8_t *)"wb") : stdout;
            if(fp == NULL) {
                fprintf(stderr, "Error: Cannot open %s for writing\n", (const char *)out_file);
                goto cleanup;
            }
            if(fwrite(output, 1U, output_len, fp) != (size_t)output_len) {
                fprintf(stderr, "Error: Cannot write CSR\n");
                goto cleanup;
            }
            if(out_file != NULL) {
                printf("Wrote %s (%u bytes %s CSR)\n", (const char *)out_file,
                       (unsigned)output_len, out_is_der ? "DER" : "PEM");
            }
            ret = 0;
        }

cleanup:
        if(fp != NULL && fp != stdout && fclose(fp) != 0) {
            ret = 1;
        }
        noxtls_secure_zero(passin, sizeof(passin));
        noxtls_secure_zero(passout, sizeof(passout));
        if(key_der != NULL) { noxtls_secure_zero(key_der, PKCS8_MAX_BYTES); free(key_der); }
        free(spki_der);
        free(output);
        return ret;
    }
#endif
}

/* ============================================================================
 * Entry point
 * ============================================================================ */

/**
 * @brief Main.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
int main(int argc, char **argv)
{
    uint8_t **u8_argv = (uint8_t **)argv;
    const uint8_t *prog = u8_argv[0];
    int rc = 1;

    if(argc < 2) {
        print_usage(prog);
        return 1;
    }
    if(noxtls_u8_strcmp(u8_argv[1], (const uint8_t *)"-h") == 0 ||
       noxtls_u8_strcmp(u8_argv[1], (const uint8_t *)"--help") == 0 ||
       noxtls_u8_strcmp(u8_argv[1], (const uint8_t *)"help") == 0) {
        print_usage(prog);
        return 0;
    }
    if(noxtls_u8_strcmp(u8_argv[1], (const uint8_t *)"-version") == 0 ||
       noxtls_u8_strcmp(u8_argv[1], (const uint8_t *)"--version") == 0 ||
       noxtls_u8_strcmp(u8_argv[1], (const uint8_t *)"-v") == 0 ||
       noxtls_u8_strcmp(u8_argv[1], (const uint8_t *)"version") == 0) {
        print_version();
        return 0;
    }

    if(noxtls_u8_strcmp(u8_argv[1], (const uint8_t *)"genpkey") == 0) {
        rc = cmd_genpkey(argc - 1, u8_argv + 1, prog);
    } else if(noxtls_u8_strcmp(u8_argv[1], (const uint8_t *)"genrsa") == 0) {
        rc = cmd_genrsa(argc - 1, u8_argv + 1, prog);
    } else if(noxtls_u8_strcmp(u8_argv[1], (const uint8_t *)"genec") == 0) {
        rc = cmd_genec(argc - 1, u8_argv + 1, prog);
#if NOXTLS_FEATURE_ED25519
    } else if(noxtls_u8_strcmp(u8_argv[1], (const uint8_t *)"gened25519") == 0) {
        rc = cmd_gened25519(argc - 1, u8_argv + 1, prog);
#endif
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
    } else if(noxtls_u8_strcmp(u8_argv[1], (const uint8_t *)"gened448") == 0) {
        rc = cmd_gened448(argc - 1, u8_argv + 1, prog);
#endif
#if NOXTLS_FEATURE_ML_DSA
    } else if(noxtls_u8_strcmp(u8_argv[1], (const uint8_t *)"genmldsa") == 0) {
        rc = cmd_genmldsa(argc - 1, u8_argv + 1, prog);
#endif
#if NOXTLS_FEATURE_SLH_DSA
    } else if(noxtls_u8_strcmp(u8_argv[1], (const uint8_t *)"genslhdsa") == 0) {
        rc = cmd_genslhdsa(argc - 1, u8_argv + 1, prog);
#endif
    } else if(noxtls_u8_strcmp(u8_argv[1], (const uint8_t *)"ca") == 0) {
        rc = certgen_cmd_ca(argc, u8_argv);
    } else if(noxtls_u8_strcmp(u8_argv[1], (const uint8_t *)"crl") == 0) {
        rc = certgen_cmd_crl(argc, u8_argv);
    } else if(noxtls_u8_strcmp(u8_argv[1], (const uint8_t *)"req") == 0) {
        rc = cmd_req(argc - 1, u8_argv + 1, prog);
    } else {
        fprintf(stderr, "Unknown command: %s\n", argv[1]);
        print_usage(prog);
        rc = 1;
    }

    app_workspace_reset();
    return rc;
}
