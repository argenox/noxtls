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
* Summary: Public Key Cryptography Utility Application
*
*****************************************************************************/

/**
 * @file main.c
 * @brief Public key cryptography CLI (RSA, ECDSA, ECDH, Ed25519, Ed448, X25519, X448, ML-DSA).
 * @defgroup noxtls_app_pkc PKC utility
 */

/* MUST be the FIRST #include: app-local noxtls_config.h (project policy) */
#include "noxtls_config.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

#ifdef _WIN32
#define strcasecmp _stricmp
#endif

#include "noxtls-lib/common/noxtls_version.h"
#include "noxtls-lib/common/noxtls_ct.h"
#include "noxtls_common.h"
#include "string_common.h"
#include "noxtls-lib/mdigest/noxtls_hash.h"
#include "noxtls-lib/certs/noxtls_x509.h"
#include "noxtls-lib/certs/noxtls_keys.h"
#include "noxtls-lib/certs/certificates.h"
#include "noxtls-lib/pkc/rsa/noxtls_rsa.h"
#if NOXTLS_FEATURE_ECC
#include "noxtls-lib/pkc/ecc/noxtls_ecc.h"
#endif
#if NOXTLS_FEATURE_ECDSA
#include "noxtls-lib/pkc/ecdsa/noxtls_ecdsa.h"
#endif
#if NOXTLS_FEATURE_ECDH
#include "noxtls-lib/pkc/ecdh/noxtls_ecdh.h"
#endif
#if NOXTLS_FEATURE_X25519
#include "noxtls-lib/pkc/x25519/noxtls_x25519.h"
#endif
#if NOXTLS_FEATURE_X448
#include "noxtls-lib/pkc/x448/noxtls_x448.h"
#endif
#if NOXTLS_FEATURE_ED25519
#include "noxtls-lib/pkc/ed25519/noxtls_ed25519.h"
#endif
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
#include "noxtls-lib/pkc/ed448/noxtls_ed448.h"
#endif
#if NOXTLS_FEATURE_ML_DSA
#include "noxtls-lib/pkc/mldsa/noxtls_mldsa.h"
#endif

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
static NOXTLS_UNUSED_ATTR void app_workspace_free(void *p)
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

typedef enum {
    PKC_OP_ENCRYPT = 0,
    PKC_OP_DECRYPT,
    PKC_OP_SIGN,
    PKC_OP_VERIFY,
    PKC_OP_DERIVE,
    PKC_OP_GENKEY
} pkc_operation_t;

typedef enum {
    PKC_ALG_RSA = 0,
    PKC_ALG_ECDSA,
    PKC_ALG_ECDH,
    PKC_ALG_X25519,
    PKC_ALG_X448,
    PKC_ALG_ED25519,
    PKC_ALG_ED25519CTX,
    PKC_ALG_ED25519PH,
    PKC_ALG_ED448,
    PKC_ALG_ED448CTX,
    PKC_ALG_ED448PH,
    PKC_ALG_MLDSA44,
    PKC_ALG_MLDSA65,
    PKC_ALG_MLDSA87
} pkc_alg_t;

uint8_t debug_lvl = 0U;

void print_usage(const uint8_t *name);
void print_version(void);
void print_hex(const uint8_t *data, uint32_t len);

/**
 * @brief Print usage.
 * @param name Parameter.
 */
void print_usage(const uint8_t *name)
{
    const char *prog = (name != NULL) ? (const char *)name : "pkc";
    printf("usage: %s <operation> <algorithm> [options] [data...]\n", prog);
    printf("\nSupported Operations:\n\n");
    printf("  encrypt    - Encrypt data with public key (RSA: PKCS#1 v1.5 or --oaep)\n");
    printf("  decrypt    - Decrypt data with private key (RSA: PKCS#1 v1.5 or --oaep)\n");
    printf("  sign       - Sign data with private key\n");
    printf("  verify     - Verify signature with public key or certificate\n");
    printf("  derive     - Key agreement shared secret (x25519, x448, ecdh)\n");
    printf("  genkey     - Generate key pair (prints hex, or writes PEM/DER with -o)\n");

    printf("\nSupported Algorithms:\n\n");
    printf("  rsa        - RSA (1024, 2048, 3072, 4096 bits)\n");
#if NOXTLS_FEATURE_ECDSA
    printf("  ecdsa      - ECDSA (use -curve p256|p384|p521)\n");
#endif
#if NOXTLS_FEATURE_ECDH
    printf("  ecdh       - ECDH key agreement (use -curve p256|p384|p521)\n");
#endif
#if NOXTLS_FEATURE_X25519
    printf("  x25519     - X25519 key agreement (RFC 7748)\n");
#endif
#if NOXTLS_FEATURE_X448
    printf("  x448       - X448 key agreement (RFC 7748)\n");
#endif
#if NOXTLS_FEATURE_ED25519
    printf("  ed25519    - Ed25519 (PureEdDSA)\n");
    printf("  ed25519ctx - Ed25519ctx (requires -C <hex> context, 1..255 bytes)\n");
    printf("  ed25519ph  - Ed25519ph (pre-hash)\n");
#endif
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
    printf("  ed448      - Ed448 (PureEdDSA)\n");
    printf("  ed448ctx   - Ed448ctx (requires -C <hex> context)\n");
    printf("  ed448ph    - Ed448ph (pre-hash)\n");
#endif
#if NOXTLS_FEATURE_ML_DSA
    printf("  mldsa44    - ML-DSA-44 (FIPS 204)\n");
    printf("  mldsa65    - ML-DSA-65 (FIPS 204)\n");
    printf("  mldsa87    - ML-DSA-87 (FIPS 204)\n");
#endif

    printf("\nCommandline Switches:\n\n");
    printf("  -k <bits>        RSA key size (1024, 2048, 3072, 4096; default: 2048)\n");
    printf("  -curve <name>    ECC curve (p256, p384, p521; default: p256)\n");
    printf("  -K <file|hex>    Private or public key PEM/DER/cert file (or raw hex for X25519/X448)\n");
    printf("  -P <file|hex>    Peer/public key PEM/DER file or raw hex\n");
    printf("  -C <hex>         Context hex for *ctx / ML-DSA\n");
    printf("  -h <algo>        Hash algorithm (md5, sha1, sha224, sha256, sha384, sha512)\n");
    printf("  --pss            Use RSA-PSS for RSA sign/verify\n");
    printf("  --oaep           Use RSA-OAEP for RSA encrypt/decrypt\n");
    printf("  -o, -out <file>  Write generated private key to file (genkey)\n");
    printf("  -outform PEM|DER Output format for -o (default: PEM)\n");
    printf("  -x               Interpret message/ciphertext input as hexadecimal\n");
    printf("  -d               Enable debug output\n");
    printf("  -v, --version    Version information\n");
    printf("  --help           Show this help\n\n");

    printf("Examples:\n");
    printf("  %s genkey rsa -k 2048 -o rsa.pem\n", prog);
    printf("  %s sign rsa -K rsa.pem \"Hello World\"\n", prog);
    printf("  %s verify rsa -K rsa.pem \"Hello World\" <sig_hex>\n", prog);
    printf("  %s encrypt rsa -K rsa.pem --oaep \"Secret\"\n", prog);
    printf("  %s decrypt rsa -K rsa.pem --oaep -x <ct_hex>\n", prog);
    printf("  %s derive x25519 -K <priv_hex_or_pem> -P <peer_pub_hex_or_pem>\n\n", prog);
}

/**
 * @brief Print version.
 */
void print_version(void)
{
    printf("NoxTLS PKC Utility v%s\n", NOXTLS_VERSION_STRING);
    printf("Build %s %s\n", __DATE__, __TIME__);
    printf("Copyright Argenox Technologies LLC. All Rights Reserved.\n");
}

/**
 * @brief Print hex.
 * @param data Parameter.
 * @param len Parameter.
 */
void print_hex(const uint8_t *data, uint32_t len)
{
    uint32_t i;
    for(i = 0U; i < len; i += 1U) {
        printf("%02x", (unsigned int)data[i]);
    }
    printf("\n");
}

/**
 * @internal
 * @brief Pkc hex to bytes.
 * @param hex Parameter.
 * @param out Parameter.
 * @param out_max Parameter.
 * @param out_len Parameter.
 * @return Status code or result value.
 */
static int pkc_hex_to_bytes(const char *hex, uint8_t *out, uint32_t out_max, uint32_t *out_len)
{
    size_t hl;
    int parsed;

    if((hex == NULL) || (out == NULL) || (out_len == NULL)) {
        return -1;
    }
    hl = strlen(hex);
    if(((hl % 2U) != 0U) || ((hl / 2U) > (size_t)out_max)) {
        return -1;
    }
    if(hl == 0U) {
        *out_len = 0U;
        return 0;
    }
    parsed = noxtls_hex_string_to_bytes((const uint8_t *)hex, out, hl / 2U);
    if((parsed < 0) || ((size_t)parsed != (hl / 2U))) {
        return -1;
    }
    *out_len = (uint32_t)parsed;
    return 0;
}

/**
 * @internal
 * @brief Pkc read file alloc.
 * @param path Parameter.
 * @param out Parameter.
 * @param out_len Parameter.
 * @return Status code or result value.
 */
static int pkc_read_file_alloc(const char *path, uint8_t **out, uint32_t *out_len)
{
    FILE *fp = fopen(path, "rb");
    long sz;
    uint8_t *buf;

    if(fp == NULL) {
        return -1;
    }
    if(fseek(fp, 0L, SEEK_END) != 0) {
        (void)fclose(fp);
        return -1;
    }
    sz = ftell(fp);
    if((sz <= 0L) || (sz > (long)(NOXTLS_APP_STATIC_BUFFER_SIZE / 2U))) {
        (void)fclose(fp);
        return -1;
    }
    if(fseek(fp, 0L, SEEK_SET) != 0) {
        (void)fclose(fp);
        return -1;
    }
    buf = (uint8_t *)malloc((size_t)sz + 1U);
    if(buf == NULL) {
        (void)fclose(fp);
        return -1;
    }
    if(fread(buf, 1U, (size_t)sz, fp) != (size_t)sz) {
        (void)fclose(fp);
        return -1;
    }
    (void)fclose(fp);
    buf[(size_t)sz] = 0U;
    *out = buf;
    *out_len = (uint32_t)sz;
    return 0;
}

/**
 * @internal
 * @brief Pkc write file.
 * @param path Parameter.
 * @param data Parameter.
 * @param len Parameter.
 * @return Status code or result value.
 */
static int pkc_write_file(const char *path, const uint8_t *data, uint32_t len)
{
    FILE *fp = fopen(path, "wb");
    if(fp == NULL) {
        return -1;
    }
    if((len > 0U) && (fwrite(data, 1U, (size_t)len, fp) != (size_t)len)) {
        (void)fclose(fp);
        return -1;
    }
    (void)fclose(fp);
    return 0;
}

/**
 * @internal
 * @brief Pkc load x509 private key.
 * @param path Parameter.
 * @param key Parameter.
 * @return Status code or result value.
 */
static int pkc_load_x509_private_key(const char *path, x509_private_key_t *key)
{
    uint8_t *buf = NULL;
    uint32_t blen = 0U;
    noxtls_return_t rc;

    if(pkc_read_file_alloc(path, &buf, &blen) != 0) {
        return -1;
    }
    (void)noxtls_x509_private_key_init(key);
    rc = noxtls_x509_private_key_parse_pem(key, buf, blen);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_x509_private_key_free(key);
        (void)noxtls_x509_private_key_init(key);
        rc = noxtls_x509_private_key_parse_der(key, buf, blen);
    }
    noxtls_secure_zero(buf, (size_t)blen);
    return (rc == NOXTLS_RETURN_SUCCESS) ? 0 : -1;
}

/**
 * @internal
 * @brief Pkc load rsa private.
 * @param path Parameter.
 * @param rsa Parameter.
 * @return Status code or result value.
 */
static int pkc_load_rsa_private(const char *path, rsa_key_t *rsa)
{
    x509_private_key_t pk;
    noxtls_return_t rc;

    if(pkc_load_x509_private_key(path, &pk) != 0) {
        return -1;
    }
    if(pk.key_type != X509_PRIVATE_KEY_RSA) {
        (void)noxtls_x509_private_key_free(&pk);
        return -1;
    }
    memset(rsa, 0, sizeof(*rsa));
    rc = noxtls_x509_private_key_to_rsa_key(&pk, rsa);
    (void)noxtls_x509_private_key_free(&pk);
    return (rc == NOXTLS_RETURN_SUCCESS) ? 0 : -1;
}

/**
 * @internal
 * @brief Pkc load rsa public or private.
 * @param path Parameter.
 * @param rsa Parameter.
 * @return Status code or result value.
 */
static int pkc_load_rsa_public_or_private(const char *path, rsa_key_t *rsa)
{
    uint8_t *buf = NULL;
    uint32_t blen = 0U;
    noxtls_public_key_t pub;
    x509_certificate_t cert;
    x509_private_key_t pk;

    if(pkc_read_file_alloc(path, &buf, &blen) != 0) {
        return -1;
    }

    /* 1. Try standalone public key (SPKI or PKCS#1 RSAPublicKey, PEM or DER). */
    memset(&pub, 0, sizeof(pub));
    if((noxtls_public_key_parse_pem(&pub, buf, blen) == NOXTLS_RETURN_SUCCESS) ||
       (noxtls_public_key_parse_der(&pub, buf, blen) == NOXTLS_RETURN_SUCCESS)) {
        noxtls_return_t rc = noxtls_public_key_to_rsa_key(&pub, rsa);
        noxtls_public_key_free(&pub);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            return 0;
        }
    }

    /* 2. Try X.509 certificate (PEM or DER). */
    (void)noxtls_x509_certificate_init(&cert);
    if((noxtls_x509_certificate_parse_pem(&cert, buf, blen) == NOXTLS_RETURN_SUCCESS) ||
       (noxtls_x509_certificate_parse_der(&cert, buf, blen) == NOXTLS_RETURN_SUCCESS)) {
        if((cert.rsa_modulus != NULL) && (cert.rsa_exponent != NULL)) {
            const uint8_t *n = cert.rsa_modulus;
            uint32_t nlen = cert.rsa_modulus_len;
            while((nlen > 0U) && (n[0] == 0U)) {
                n++;
                nlen--;
            }
            if(nlen > 0U) {
                rsa_key_size_t kbits = (rsa_key_size_t)(nlen * 8U);
                noxtls_return_t rc = noxtls_rsa_key_init_public(
                    rsa, kbits, cert.rsa_modulus, cert.rsa_modulus_len,
                    cert.rsa_exponent, cert.rsa_exponent_len);
                (void)noxtls_x509_certificate_free(&cert);
                if(rc == NOXTLS_RETURN_SUCCESS) {
                    return 0;
                }
            }
        }
        (void)noxtls_x509_certificate_free(&cert);
    }

    /* 3. Try private key file (PEM or DER) — extract RSA key (contains public n, e). */
    (void)noxtls_x509_private_key_init(&pk);
    if((noxtls_x509_private_key_parse_pem(&pk, buf, blen) == NOXTLS_RETURN_SUCCESS) ||
       (noxtls_x509_private_key_parse_der(&pk, buf, blen) == NOXTLS_RETURN_SUCCESS)) {
        if(pk.key_type == X509_PRIVATE_KEY_RSA) {
            noxtls_return_t rc = noxtls_x509_private_key_to_rsa_key(&pk, rsa);
            (void)noxtls_x509_private_key_free(&pk);
            noxtls_secure_zero(buf, (size_t)blen);
            return (rc == NOXTLS_RETURN_SUCCESS) ? 0 : -1;
        }
        (void)noxtls_x509_private_key_free(&pk);
    }

    noxtls_secure_zero(buf, (size_t)blen);
    return -1;
}

/* Minimal DER encoder helpers for key export when NOXTLS_FEATURE_KEY_WRITE is 0. */
/**
 * @internal
 * @brief Der len size.
 * @param len Parameter.
 * @return Status code or result value.
 */
static uint32_t der_len_size(uint32_t len)
{
    if(len < 128U) {
        return 1U;
    }
    if(len < 256U) {
        return 2U;
    }
    return 3U;
}

/**
 * @internal
 * @brief Der write len.
 * @param dst Parameter.
 * @param len Parameter.
 * @return Status code or result value.
 */
static uint32_t der_write_len(uint8_t *dst, uint32_t len)
{
    if(len < 128U) {
        dst[0] = (uint8_t)len;
        return 1U;
    }
    if(len < 256U) {
        dst[0] = 0x81U;
        dst[1] = (uint8_t)len;
        return 2U;
    }
    dst[0] = 0x82U;
    dst[1] = (uint8_t)((len >> 8U) & 0xFFU);
    dst[2] = (uint8_t)(len & 0xFFU);
    return 3U;
}

#if !NOXTLS_FEATURE_KEY_WRITE
/**
 * @internal
 * @brief Der uint encoded len.
 * @param val Parameter.
 * @param len Parameter.
 * @return Status code or result value.
 */
static uint32_t der_uint_encoded_len(const uint8_t *val, uint32_t len)
{
    uint32_t off = 0U;
    uint32_t sig;
    uint32_t content_len;

    while((off < len) && (val[off] == 0U)) {
        off += 1U;
    }
    if(off == len) {
        return 3U; /* 02 01 00 */
    }
    sig = len - off;
    content_len = sig + (((val[off] & 0x80U) != 0U) ? 1U : 0U);
    return 1U + der_len_size(content_len) + content_len;
}

/**
 * @internal
 * @brief Der write uint.
 * @param dst Parameter.
 * @param val Parameter.
 * @param len Parameter.
 * @return Status code or result value.
 */
static uint32_t der_write_uint(uint8_t *dst, const uint8_t *val, uint32_t len)
{
    uint32_t off = 0U;
    uint32_t sig;
    uint32_t pad;
    uint32_t pos = 0U;

    while((off < len) && (val[off] == 0U)) {
        off += 1U;
    }
    if(off == len) {
        dst[0] = 0x02U;
        dst[1] = 0x01U;
        dst[2] = 0x00U;
        return 3U;
    }
    sig = len - off;
    pad = ((val[off] & 0x80U) != 0U) ? 1U : 0U;
    dst[pos++] = 0x02U;
    pos += der_write_len(dst + pos, sig + pad);
    if(pad != 0U) {
        dst[pos++] = 0x00U;
    }
    memcpy(dst + pos, val + off, (size_t)sig);
    pos += sig;
    return pos;
}
#endif /* !NOXTLS_FEATURE_KEY_WRITE */

/**
 * @internal
 * @brief Pkc write der or pem.
 * @param path Parameter.
 * @param pem_label Parameter.
 * @param der Parameter.
 * @param der_len Parameter.
 * @param der_mode Parameter.
 * @return Status code or result value.
 */
static int pkc_write_der_or_pem(const char *path, const char *pem_label,
                                const uint8_t *der, uint32_t der_len, int der_mode)
{
    if(der_mode != 0) {
        return pkc_write_file(path, der, der_len);
    }
    {
        uint32_t pem_cap = noxtls_pem_buffer_size((uint32_t)strlen(pem_label), der_len);
        uint8_t *pem;
        uint32_t pem_len = 0U;
        int ok;

        if(pem_cap == 0U) {
            return -1;
        }
        pem = (uint8_t *)malloc((size_t)pem_cap);
        if(pem == NULL) {
            return -1;
        }
        if(noxtls_pem_encode((const uint8_t *)pem_label, der, der_len,
                             pem, pem_cap, &pem_len) != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(pem, (size_t)pem_cap);
            return -1;
        }
        ok = pkc_write_file(path, pem, pem_len);
        noxtls_secure_zero(pem, (size_t)pem_cap);
        return ok;
    }
}

/**
 * @internal
 * @brief Pkc write rsa private file.
 * @param path Parameter.
 * @param rsa Parameter.
 * @param der_mode Parameter.
 * @return Status code or result value.
 */
static int pkc_write_rsa_private_file(const char *path, const rsa_key_t *rsa, int der_mode)
{
#if NOXTLS_FEATURE_KEY_WRITE
    noxtls_key_material_t mat;
    uint8_t out_buf[8192];
    uint32_t out_len = 0U;
    noxtls_return_t rc;

    memset(&mat, 0, sizeof(mat));
    mat.type = NOXTLS_KEY_TYPE_RSA;
    mat.rsa = rsa;
    if(der_mode != 0) {
        rc = noxtls_key_write_private_der(&mat, NOXTLS_KEY_FORMAT_PKCS8, out_buf, (uint32_t)sizeof(out_buf), &out_len);
    } else {
        rc = noxtls_key_write_private_pem(&mat, NOXTLS_KEY_FORMAT_PKCS8, out_buf, (uint32_t)sizeof(out_buf), &out_len);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(out_buf, sizeof(out_buf));
        return -1;
    }
    {
        int wrc = pkc_write_file(path, out_buf, out_len);
        noxtls_secure_zero(out_buf, sizeof(out_buf));
        return wrc;
    }
#else
    /* Encode PKCS#1 RSAPrivateKey DER: SEQUENCE { 0, n, e, d, p, q, dp, dq, qi }. */
    static const uint8_t zero_byte[1] = {0U};
    uint32_t half = rsa->key_bytes / 2U;
    uint32_t e_len = (rsa->e_len != 0U) ? rsa->e_len : rsa->key_bytes;
    uint32_t body_len = 0U;
    uint32_t total_len;
    uint8_t *der;
    uint32_t pos = 0U;
    int wrc;

    if((rsa->n == NULL) || (rsa->e == NULL) || (rsa->d == NULL) ||
       (rsa->p == NULL) || (rsa->q == NULL) || (rsa->dp == NULL) ||
       (rsa->dq == NULL) || (rsa->qi == NULL)) {
        return -1;
    }

    body_len += der_uint_encoded_len(zero_byte, 1U);
    body_len += der_uint_encoded_len(rsa->n, rsa->key_bytes);
    body_len += der_uint_encoded_len(rsa->e, e_len);
    body_len += der_uint_encoded_len(rsa->d, rsa->key_bytes);
    body_len += der_uint_encoded_len(rsa->p, half);
    body_len += der_uint_encoded_len(rsa->q, half);
    body_len += der_uint_encoded_len(rsa->dp, half);
    body_len += der_uint_encoded_len(rsa->dq, half);
    body_len += der_uint_encoded_len(rsa->qi, half);

    total_len = 1U + der_len_size(body_len) + body_len;
    der = (uint8_t *)malloc((size_t)total_len);
    if(der == NULL) {
        return -1;
    }
    der[pos++] = 0x30U;
    pos += der_write_len(der + pos, body_len);
    pos += der_write_uint(der + pos, zero_byte, 1U);
    pos += der_write_uint(der + pos, rsa->n, rsa->key_bytes);
    pos += der_write_uint(der + pos, rsa->e, e_len);
    pos += der_write_uint(der + pos, rsa->d, rsa->key_bytes);
    pos += der_write_uint(der + pos, rsa->p, half);
    pos += der_write_uint(der + pos, rsa->q, half);
    pos += der_write_uint(der + pos, rsa->dp, half);
    pos += der_write_uint(der + pos, rsa->dq, half);
    pos += der_write_uint(der + pos, rsa->qi, half);

    wrc = pkc_write_der_or_pem(path, "RSA PRIVATE KEY", der, pos, der_mode);
    noxtls_secure_zero(der, (size_t)total_len);
    return wrc;
#endif
}

/**
 * @internal
 * @brief Pkc write rfc8410 pkcs8 file.
 * @param path Parameter.
 * @param oid_last_byte Parameter.
 * @param raw_key Parameter.
 * @param raw_len Parameter.
 * @param der_mode Parameter.
 * @return Status code or result value.
 */
static int pkc_write_rfc8410_pkcs8_file(const char *path, uint8_t oid_last_byte,
                                        const uint8_t *raw_key, uint32_t raw_len, int der_mode)
{
    uint8_t der[128];
    uint32_t pos = 0U;
    uint32_t inner_oct_len = 2U + raw_len;
    uint32_t body_len = 3U + 7U + 2U + inner_oct_len;

    if(raw_len > 64U) {
        return -1;
    }
    der[pos++] = 0x30U;
    der[pos++] = (uint8_t)body_len;
    der[pos++] = 0x02U; der[pos++] = 0x01U; der[pos++] = 0x00U;
    der[pos++] = 0x30U; der[pos++] = 0x05U;
    der[pos++] = 0x06U; der[pos++] = 0x03U; der[pos++] = 0x2BU; der[pos++] = 0x65U; der[pos++] = oid_last_byte;
    der[pos++] = 0x04U; der[pos++] = (uint8_t)inner_oct_len;
    der[pos++] = 0x04U; der[pos++] = (uint8_t)raw_len;
    memcpy(der + pos, raw_key, (size_t)raw_len);
    pos += raw_len;

    {
        int wrc = pkc_write_der_or_pem(path, "PRIVATE KEY", der, pos, der_mode);
        noxtls_secure_zero(der, sizeof(der));
        return wrc;
    }
}

#if NOXTLS_FEATURE_ECC
/**
 * @internal
 * @brief Pkc parse curve name.
 * @param name Parameter.
 * @param curve Parameter.
 * @return Status code or result value.
 */
static int pkc_parse_curve_name(const char *name, ecc_curve_t *curve)
{
    if((name == NULL) || (curve == NULL)) {
        return -1;
    }
    if((strcasecmp(name, "p256") == 0) || (strcasecmp(name, "secp256r1") == 0) || (strcasecmp(name, "prime256v1") == 0)) {
        *curve = NOXTLS_ECC_SECP256R1;
        return 0;
    }
    if((strcasecmp(name, "p384") == 0) || (strcasecmp(name, "secp384r1") == 0)) {
        *curve = NOXTLS_ECC_SECP384R1;
        return 0;
    }
    if((strcasecmp(name, "p521") == 0) || (strcasecmp(name, "secp521r1") == 0)) {
        *curve = NOXTLS_ECC_SECP521R1;
        return 0;
    }
    return -1;
}

/**
 * @internal
 * @brief Pkc curve oid bytes.
 * @param curve Parameter.
 * @param oid Parameter.
 * @param oid_len Parameter.
 * @return Status code or result value.
 */
static int pkc_curve_oid_bytes(ecc_curve_t curve, const uint8_t **oid, uint32_t *oid_len)
{
    static const uint8_t oid_p256[] = {0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x03U, 0x01U, 0x07U};
    static const uint8_t oid_p384[] = {0x2BU, 0x81U, 0x04U, 0x00U, 0x22U};
    static const uint8_t oid_p521[] = {0x2BU, 0x81U, 0x04U, 0x00U, 0x23U};

    if(curve == NOXTLS_ECC_SECP256R1) {
        *oid = oid_p256;
        *oid_len = (uint32_t)sizeof(oid_p256);
        return 0;
    }
    if(curve == NOXTLS_ECC_SECP384R1) {
        *oid = oid_p384;
        *oid_len = (uint32_t)sizeof(oid_p384);
        return 0;
    }
    if(curve == NOXTLS_ECC_SECP521R1) {
        *oid = oid_p521;
        *oid_len = (uint32_t)sizeof(oid_p521);
        return 0;
    }
    return -1;
}

/**
 * @internal
 * @brief Pkc write ecc private file.
 * @param path Parameter.
 * @param ecc Parameter.
 * @param der_mode Parameter.
 * @return Status code or result value.
 */
static int pkc_write_ecc_private_file(const char *path, const ecc_key_t *ecc, int der_mode)
{
    const uint8_t *oid = NULL;
    uint32_t oid_len = 0U;
    uint8_t pub_point[1U + (2U * ECC_MAX_KEY_SIZE)];
    uint32_t pub_len = (uint32_t)sizeof(pub_point);
    uint8_t der[512];
    uint32_t pos = 0U;
    uint32_t coord_sz;
    uint32_t tag0_len;
    uint32_t bitstr_len;
    uint32_t tag1_len;
    uint32_t body_len;

    if((ecc == NULL) || (ecc->curve == NULL) || (ecc->d == NULL)) {
        return -1;
    }
    if(pkc_curve_oid_bytes(ecc->curve_kind, &oid, &oid_len) != 0) {
        return -1;
    }
    if(noxtls_ecc_point_encode(&ecc->Q, ecc->curve, 0U, pub_point, &pub_len) != NOXTLS_RETURN_SUCCESS) {
        return -1;
    }
    coord_sz = ecc->curve->size;
    tag0_len = 2U + oid_len;
    bitstr_len = 1U + pub_len;
    tag1_len = 1U + der_len_size(bitstr_len) + bitstr_len;
    body_len = 3U + (2U + coord_sz) + (1U + der_len_size(tag0_len) + tag0_len) +
               (1U + der_len_size(tag1_len) + tag1_len);

    if((1U + der_len_size(body_len) + body_len) > (uint32_t)sizeof(der)) {
        return -1;
    }
    der[pos++] = 0x30U;
    pos += der_write_len(der + pos, body_len);
    der[pos++] = 0x02U; der[pos++] = 0x01U; der[pos++] = 0x01U;
    der[pos++] = 0x04U; der[pos++] = (uint8_t)coord_sz;
    memcpy(der + pos, ecc->d, (size_t)coord_sz);
    pos += coord_sz;
    der[pos++] = 0xA0U;
    pos += der_write_len(der + pos, tag0_len);
    der[pos++] = 0x06U; der[pos++] = (uint8_t)oid_len;
    memcpy(der + pos, oid, (size_t)oid_len);
    pos += oid_len;
    der[pos++] = 0xA1U;
    pos += der_write_len(der + pos, tag1_len);
    der[pos++] = 0x03U;
    pos += der_write_len(der + pos, bitstr_len);
    der[pos++] = 0x00U;
    memcpy(der + pos, pub_point, (size_t)pub_len);
    pos += pub_len;

    {
        int wrc = pkc_write_der_or_pem(path, "EC PRIVATE KEY", der, pos, der_mode);
        noxtls_secure_zero(der, sizeof(der));
        return wrc;
    }
}

/**
 * @internal
 * @brief Pkc load ecc private.
 * @param path Parameter.
 * @param ecc Parameter.
 * @return Status code or result value.
 */
static int pkc_load_ecc_private(const char *path, ecc_key_t *ecc)
{
    x509_private_key_t pk;
    noxtls_return_t rc;

    if(pkc_load_x509_private_key(path, &pk) != 0) {
        return -1;
    }
    if(pk.key_type != X509_PRIVATE_KEY_ECC) {
        (void)noxtls_x509_private_key_free(&pk);
        return -1;
    }
    memset(ecc, 0, sizeof(*ecc));
    rc = noxtls_x509_private_key_to_ecc_key(&pk, ecc);
    (void)noxtls_x509_private_key_free(&pk);
    return (rc == NOXTLS_RETURN_SUCCESS) ? 0 : -1;
}

/**
 * @internal
 * @brief Pkc load ecc public or private.
 * @param path Parameter.
 * @param ecc Parameter.
 * @return Status code or result value.
 */
static int pkc_load_ecc_public_or_private(const char *path, ecc_key_t *ecc)
{
    uint8_t *buf = NULL;
    uint32_t blen = 0U;
    noxtls_public_key_t pub;
    x509_certificate_t cert;
    x509_private_key_t pk;

    if(pkc_read_file_alloc(path, &buf, &blen) != 0) {
        return -1;
    }

    memset(&pub, 0, sizeof(pub));
    if((noxtls_public_key_parse_pem(&pub, buf, blen) == NOXTLS_RETURN_SUCCESS) ||
       (noxtls_public_key_parse_der(&pub, buf, blen) == NOXTLS_RETURN_SUCCESS)) {
        noxtls_return_t rc = noxtls_public_key_to_ecc_key(&pub, ecc);
        noxtls_public_key_free(&pub);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            return 0;
        }
    }

    (void)noxtls_x509_certificate_init(&cert);
    if((noxtls_x509_certificate_parse_pem(&cert, buf, blen) == NOXTLS_RETURN_SUCCESS) ||
       (noxtls_x509_certificate_parse_der(&cert, buf, blen) == NOXTLS_RETURN_SUCCESS)) {
        void *cert_key = NULL;
        uint32_t cert_key_type = 0U;
        if((noxtls_x509_certificate_get_public_key(&cert, &cert_key, &cert_key_type) == NOXTLS_RETURN_SUCCESS) &&
           (cert_key != NULL)) {
            if(cert.ecc_public_key != NULL) {
                ecc_key_t *ek = (ecc_key_t *)cert_key;
                uint8_t enc_pt[1U + (2U * ECC_MAX_KEY_SIZE)];
                uint32_t enc_len = (uint32_t)sizeof(enc_pt);
                noxtls_return_t rc = NOXTLS_RETURN_FAILED;
                if(noxtls_ecc_point_encode(&ek->Q, ek->curve, 0U, enc_pt, &enc_len) == NOXTLS_RETURN_SUCCESS) {
                    rc = noxtls_ecc_key_import_public(ecc, ek->curve_kind, enc_pt, enc_len);
                }
                (void)noxtls_ecc_key_free(ek);
                (void)noxtls_x509_certificate_free(&cert);
                if(rc == NOXTLS_RETURN_SUCCESS) {
                    return 0;
                }
            }
        }
        (void)noxtls_x509_certificate_free(&cert);
    }

    (void)noxtls_x509_private_key_init(&pk);
    if((noxtls_x509_private_key_parse_pem(&pk, buf, blen) == NOXTLS_RETURN_SUCCESS) ||
       (noxtls_x509_private_key_parse_der(&pk, buf, blen) == NOXTLS_RETURN_SUCCESS)) {
        if(pk.key_type == X509_PRIVATE_KEY_ECC) {
            noxtls_return_t rc = noxtls_x509_private_key_to_ecc_key(&pk, ecc);
            (void)noxtls_x509_private_key_free(&pk);
            noxtls_secure_zero(buf, (size_t)blen);
            return (rc == NOXTLS_RETURN_SUCCESS) ? 0 : -1;
        }
        (void)noxtls_x509_private_key_free(&pk);
    }

    noxtls_secure_zero(buf, (size_t)blen);
    return -1;
}
#endif

/**
 * @internal
 * @brief Pkc rsa encrypt cmd.
 * @param data Parameter.
 * @param data_len Parameter.
 * @param key_size Parameter.
 * @param key_path Parameter.
 * @param use_oaep Parameter.
 * @param hash_algo Parameter.
 * @return Status code or result value.
 */
static int pkc_rsa_encrypt_cmd(const uint8_t *data, uint32_t data_len,
                               rsa_key_size_t key_size, const char *key_path,
                               int use_oaep, noxtls_hash_algos_t hash_algo)
{
    rsa_key_t key;
    noxtls_return_t rc;
    uint8_t *ciphertext = NULL;
    uint32_t ciphertext_len = 0U;
    int ephemeral = 0;

    memset(&key, 0, sizeof(key));
    if(key_path != NULL) {
        if(pkc_load_rsa_public_or_private(key_path, &key) != 0) {
            fprintf(stderr, "Error: failed to load RSA key from '%s'\n", key_path);
            return 1;
        }
    } else {
        ephemeral = 1;
        if((noxtls_rsa_key_init(&key, key_size) != NOXTLS_RETURN_SUCCESS) ||
           (noxtls_rsa_key_generate(&key, key_size) != NOXTLS_RETURN_SUCCESS)) {
            fprintf(stderr, "Error: failed to generate ephemeral RSA key\n");
            (void)noxtls_rsa_key_free(&key);
            return 1;
        }
    }

    ciphertext_len = key.key_bytes;
    ciphertext = (uint8_t *)malloc((size_t)ciphertext_len);
    if(ciphertext == NULL) {
        fprintf(stderr, "Error: memory allocation failed\n");
        (void)noxtls_rsa_key_free(&key);
        return 1;
    }

    if(use_oaep != 0) {
#if NOXTLS_FEATURE_RSA_OAEP
        rc = noxtls_rsa_oaep_encrypt(&key, hash_algo, hash_algo, NULL, 0U,
                                     data, data_len, ciphertext, &ciphertext_len);
#else
        (void)hash_algo;
        fprintf(stderr, "Error: RSA-OAEP is not enabled in this build\n");
        (void)noxtls_rsa_key_free(&key);
        return 1;
#endif
    } else {
        rc = noxtls_rsa_encrypt(&key, data, data_len, ciphertext, &ciphertext_len);
    }

    if(rc != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "Error: RSA encryption failed (rc=%u)\n", (unsigned int)rc);
        (void)noxtls_rsa_key_free(&key);
        return 1;
    }

    printf("Ciphertext: ");
    print_hex(ciphertext, ciphertext_len);
    if(ephemeral != 0) {
        printf("\nPublic Key (n): ");
        print_hex(key.n, key.key_bytes);
        printf("Public Key (e): ");
        print_hex(key.e, (key.e_len != 0U) ? key.e_len : key.key_bytes);
    }

    (void)noxtls_rsa_key_free(&key);
    return 0;
}

/**
 * @internal
 * @brief Pkc rsa decrypt cmd.
 * @param ciphertext Parameter.
 * @param ciphertext_len Parameter.
 * @param key_path Parameter.
 * @param use_oaep Parameter.
 * @param hash_algo Parameter.
 * @return Status code or result value.
 */
static int pkc_rsa_decrypt_cmd(const uint8_t *ciphertext, uint32_t ciphertext_len,
                               const char *key_path, int use_oaep, noxtls_hash_algos_t hash_algo)
{
    rsa_key_t key;
    noxtls_return_t rc;
    uint8_t *plaintext = NULL;
    uint32_t plaintext_len = 0U;

    if(key_path == NULL) {
        fprintf(stderr, "Error: RSA decrypt requires -K <private_key_file>\n");
        return 1;
    }
    if(pkc_load_rsa_private(key_path, &key) != 0) {
        fprintf(stderr, "Error: failed to load RSA private key from '%s'\n", key_path);
        return 1;
    }

    plaintext_len = key.key_bytes;
    plaintext = (uint8_t *)malloc((size_t)plaintext_len + 1U);
    if(plaintext == NULL) {
        fprintf(stderr, "Error: memory allocation failed\n");
        (void)noxtls_rsa_key_free(&key);
        return 1;
    }

    if(use_oaep != 0) {
#if NOXTLS_FEATURE_RSA_OAEP
        rc = noxtls_rsa_oaep_decrypt(&key, hash_algo, hash_algo, NULL, 0U,
                                     ciphertext, ciphertext_len, plaintext, &plaintext_len);
#else
        (void)hash_algo;
        fprintf(stderr, "Error: RSA-OAEP is not enabled in this build\n");
        (void)noxtls_rsa_key_free(&key);
        return 1;
#endif
    } else {
        rc = noxtls_rsa_decrypt(&key, ciphertext, ciphertext_len, plaintext, &plaintext_len);
    }

    if(rc != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "Error: RSA decryption failed (rc=%u)\n", (unsigned int)rc);
        noxtls_secure_zero(plaintext, (size_t)key.key_bytes);
        (void)noxtls_rsa_key_free(&key);
        return 1;
    }

    printf("Plaintext: ");
    print_hex(plaintext, plaintext_len);
    printf("Plaintext (ASCII): ");
    (void)fwrite(plaintext, 1U, (size_t)plaintext_len, stdout);
    printf("\n");

    noxtls_secure_zero(plaintext, (size_t)key.key_bytes);
    (void)noxtls_rsa_key_free(&key);
    return 0;
}

/**
 * @internal
 * @brief Pkc rsa sign cmd.
 * @param data Parameter.
 * @param data_len Parameter.
 * @param key_size Parameter.
 * @param key_path Parameter.
 * @param use_pss Parameter.
 * @param hash_algo Parameter.
 * @return Status code or result value.
 */
static int pkc_rsa_sign_cmd(const uint8_t *data, uint32_t data_len,
                            rsa_key_size_t key_size, const char *key_path,
                            int use_pss, noxtls_hash_algos_t hash_algo)
{
    rsa_key_t key;
    noxtls_return_t rc;
    uint8_t *signature = NULL;
    uint32_t signature_len = 0U;
    int ephemeral = 0;

    memset(&key, 0, sizeof(key));
    if(key_path != NULL) {
        if(pkc_load_rsa_private(key_path, &key) != 0) {
            fprintf(stderr, "Error: failed to load RSA private key from '%s'\n", key_path);
            return 1;
        }
    } else {
        ephemeral = 1;
        if((noxtls_rsa_key_init(&key, key_size) != NOXTLS_RETURN_SUCCESS) ||
           (noxtls_rsa_key_generate(&key, key_size) != NOXTLS_RETURN_SUCCESS)) {
            fprintf(stderr, "Error: failed to generate ephemeral RSA key\n");
            (void)noxtls_rsa_key_free(&key);
            return 1;
        }
    }

    signature_len = key.key_bytes;
    signature = (uint8_t *)malloc((size_t)signature_len);
    if(signature == NULL) {
        fprintf(stderr, "Error: memory allocation failed\n");
        (void)noxtls_rsa_key_free(&key);
        return 1;
    }

    if(use_pss != 0) {
        rc = noxtls_rsa_sign_pss(&key, data, data_len, signature, &signature_len, hash_algo);
    } else {
        rc = noxtls_rsa_sign(&key, data, data_len, signature, &signature_len, hash_algo);
    }

    if(rc != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "Error: RSA signature generation failed (rc=%u)\n", (unsigned int)rc);
        (void)noxtls_rsa_key_free(&key);
        return 1;
    }

    printf("Signature: ");
    print_hex(signature, signature_len);
    if(ephemeral != 0) {
        printf("\nPublic Key (n): ");
        print_hex(key.n, key.key_bytes);
        printf("Public Key (e): ");
        print_hex(key.e, (key.e_len != 0U) ? key.e_len : key.key_bytes);
    }

    (void)noxtls_rsa_key_free(&key);
    return 0;
}

/**
 * @internal
 * @brief Pkc rsa verify cmd.
 * @param data Parameter.
 * @param data_len Parameter.
 * @param sig Parameter.
 * @param sig_len Parameter.
 * @param key_path Parameter.
 * @param use_pss Parameter.
 * @param hash_algo Parameter.
 * @return Status code or result value.
 */
static int pkc_rsa_verify_cmd(const uint8_t *data, uint32_t data_len,
                              const uint8_t *sig, uint32_t sig_len,
                              const char *key_path, int use_pss, noxtls_hash_algos_t hash_algo)
{
    rsa_key_t key;
    noxtls_return_t rc;

    if(key_path == NULL) {
        fprintf(stderr, "Error: RSA verify requires -K <public_key_or_cert_or_privkey_file>\n");
        return 1;
    }
    if(pkc_load_rsa_public_or_private(key_path, &key) != 0) {
        fprintf(stderr, "Error: failed to load RSA key from '%s'\n", key_path);
        return 1;
    }

    if(use_pss != 0) {
        rc = noxtls_rsa_verify_pss(&key, data, data_len, sig, sig_len, hash_algo);
    } else {
        rc = noxtls_rsa_verify(&key, data, data_len, sig, sig_len, hash_algo);
    }
    (void)noxtls_rsa_key_free(&key);

    if(rc == NOXTLS_RETURN_SUCCESS) {
        printf("Signature verification: SUCCESS\n");
        return 0;
    }
    printf("Signature verification: FAILED\n");
    return 1;
}

/**
 * @internal
 * @brief Pkc rsa genkey cmd.
 * @param key_size Parameter.
 * @param out_path Parameter.
 * @param der_mode Parameter.
 * @return Status code or result value.
 */
static int pkc_rsa_genkey_cmd(rsa_key_size_t key_size, const char *out_path, int der_mode)
{
    rsa_key_t key;
    noxtls_return_t rc;

    if(noxtls_rsa_key_init(&key, key_size) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "Error: failed to initialize RSA key structure\n");
        return 1;
    }
    rc = noxtls_rsa_key_generate(&key, key_size);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "Error: failed to generate RSA key pair\n");
        (void)noxtls_rsa_key_free(&key);
        return 1;
    }

    if(out_path != NULL) {
        if(pkc_write_rsa_private_file(out_path, &key, der_mode) != 0) {
            fprintf(stderr, "Error: failed to write RSA private key to '%s'\n", out_path);
            (void)noxtls_rsa_key_free(&key);
            return 1;
        }
        printf("RSA-%u private key written to %s (%s)\n",
               (unsigned int)key_size, out_path, (der_mode != 0) ? "DER" : "PEM");
        (void)noxtls_rsa_key_free(&key);
        return 0;
    }

    printf("Key pair generated successfully!\n\n");
    printf("Public Key:\n");
    printf("  Modulus (n): ");
    print_hex(key.n, key.key_bytes);
    printf("  Exponent (e): ");
    print_hex(key.e, (key.e_len != 0U) ? key.e_len : key.key_bytes);
    printf("\nPrivate Key:\n");
    printf("  Modulus (n): ");
    print_hex(key.n, key.key_bytes);
    printf("  Private Exponent (d): ");
    print_hex(key.d, key.key_bytes);
    printf("\nPrime Components:\n");
    if(key.p != NULL) {
        printf("  Prime p (hex): ");
        print_hex(key.p, key.key_bytes / 2U);
    }
    if(key.q != NULL) {
        printf("  Prime q (hex): ");
        print_hex(key.q, key.key_bytes / 2U);
    }
    (void)noxtls_rsa_key_free(&key);
    return 0;
}

#if NOXTLS_FEATURE_ED25519 || (NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3)
/**
 * @internal
 * @brief Pkc alg is eddsa.
 * @param a Parameter.
 * @return Status code or result value.
 */
static int pkc_alg_is_eddsa(pkc_alg_t a)
{
    return ((int)a >= (int)PKC_ALG_ED25519) && ((int)a <= (int)PKC_ALG_ED448PH);
}

/**
 * @internal
 * @brief Pkc eddsa sign cmd.
 * @param alg Parameter.
 * @param key_path Parameter.
 * @param ctx_hex Parameter.
 * @param msg Parameter.
 * @param msg_len Parameter.
 * @return Status code or result value.
 */
static int pkc_eddsa_sign_cmd(pkc_alg_t alg, const char *key_path, const char *ctx_hex,
                              const uint8_t *msg, uint32_t msg_len)
{
    x509_private_key_t pk;
    uint8_t ctx_buf[255];
    uint32_t ctx_len = 0U;
    uint32_t sl = 0U;
    const uint8_t *seed;
    int ret = 1;

    if(key_path == NULL) {
        fprintf(stderr, "Error: EdDSA sign requires -K <private_key_file>\n");
        return 1;
    }
    if(pkc_load_x509_private_key(key_path, &pk) != 0) {
        fprintf(stderr, "Error: cannot load private key from '%s'\n", key_path);
        return 1;
    }
    if((ctx_hex != NULL) && (ctx_hex[0] != '\0')) {
        if(pkc_hex_to_bytes(ctx_hex, ctx_buf, (uint32_t)sizeof(ctx_buf), &ctx_len) != 0) {
            fprintf(stderr, "Error: invalid context hex\n");
            (void)noxtls_x509_private_key_free(&pk);
            return 1;
        }
    }
    seed = noxtls_x509_private_key_get_eddsa_seed(&pk, &sl);

#if NOXTLS_FEATURE_ED25519
    if((alg >= PKC_ALG_ED25519) && (alg <= PKC_ALG_ED25519PH)) {
        uint8_t sig[64];
        noxtls_return_t rc = NOXTLS_RETURN_FAILED;
        if((seed == NULL) || (sl != 32U)) {
            fprintf(stderr, "Error: key is not an Ed25519 PKCS#8 private key\n");
            (void)noxtls_x509_private_key_free(&pk);
            return 1;
        }
        if(alg == PKC_ALG_ED25519) {
            rc = noxtls_ed25519_sign(seed, msg, msg_len, sig);
        } else if(alg == PKC_ALG_ED25519CTX) {
            if((ctx_len < 1U) || (ctx_len > NOXTLS_ED25519_CONTEXT_MAX)) {
                fprintf(stderr, "Error: ed25519ctx requires -C with 1..255 byte context\n");
                (void)noxtls_x509_private_key_free(&pk);
                return 1;
            }
            rc = noxtls_ed25519ctx_sign(seed, ctx_buf, ctx_len, msg, msg_len, sig);
        } else {
            rc = noxtls_ed25519ph_sign(seed, msg, msg_len, sig);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            printf("Signature: ");
            print_hex(sig, 64U);
            ret = 0;
        } else {
            fprintf(stderr, "Error: Ed25519 sign failed\n");
        }
        (void)noxtls_x509_private_key_free(&pk);
        return ret;
    }
#endif
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
    if((alg >= PKC_ALG_ED448) && (alg <= PKC_ALG_ED448PH)) {
        uint8_t sig[114];
        noxtls_return_t rc = NOXTLS_RETURN_FAILED;
        if((seed == NULL) || (sl != 57U)) {
            fprintf(stderr, "Error: key is not an Ed448 PKCS#8 private key\n");
            (void)noxtls_x509_private_key_free(&pk);
            return 1;
        }
        if(alg == PKC_ALG_ED448) {
            rc = noxtls_ed448_sign(seed, msg, msg_len, sig);
        } else if(alg == PKC_ALG_ED448CTX) {
            if((ctx_len < 1U) || (ctx_len > NOXTLS_ED448_CONTEXT_MAX)) {
                fprintf(stderr, "Error: ed448ctx requires -C with 1..255 byte context\n");
                (void)noxtls_x509_private_key_free(&pk);
                return 1;
            }
            rc = noxtls_ed448ctx_sign(seed, ctx_buf, ctx_len, msg, msg_len, sig);
        } else {
            rc = noxtls_ed448ph_sign(seed, msg, msg_len, sig);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            printf("Signature: ");
            print_hex(sig, 114U);
            ret = 0;
        } else {
            fprintf(stderr, "Error: Ed448 sign failed\n");
        }
        (void)noxtls_x509_private_key_free(&pk);
        return ret;
    }
#endif
    (void)msg;
    (void)msg_len;
    (void)noxtls_x509_private_key_free(&pk);
    return 1;
}

/**
 * @internal
 * @brief Pkc eddsa load pub.
 * @param alg Parameter.
 * @param pub_hex Parameter.
 * @param key_path Parameter.
 * @param pub_out Parameter.
 * @param pub_len_out Parameter.
 * @return Status code or result value.
 */
static int pkc_eddsa_load_pub(pkc_alg_t alg, const char *pub_hex, const char *key_path,
                              uint8_t *pub_out, uint32_t *pub_len_out)
{
    uint32_t expected = ((alg >= PKC_ALG_ED25519) && (alg <= PKC_ALG_ED25519PH)) ? 32U : 57U;

    if(pub_hex != NULL) {
        if((pkc_hex_to_bytes(pub_hex, pub_out, 57U, pub_len_out) == 0) && (*pub_len_out == expected)) {
            return 0;
        }
        return -1;
    }
    if(key_path != NULL) {
        uint8_t *buf = NULL;
        uint32_t blen = 0U;
        noxtls_public_key_t pub;
        x509_private_key_t pk;
        if(pkc_read_file_alloc(key_path, &buf, &blen) != 0) {
            return -1;
        }
        memset(&pub, 0, sizeof(pub));
        if((noxtls_public_key_parse_pem(&pub, buf, blen) == NOXTLS_RETURN_SUCCESS) ||
           (noxtls_public_key_parse_der(&pub, buf, blen) == NOXTLS_RETURN_SUCCESS)) {
            if((pub.key != NULL) && (pub.key_len == expected)) {
                memcpy(pub_out, pub.key, (size_t)expected);
                *pub_len_out = expected;
                noxtls_public_key_free(&pub);
                return 0;
            }
            noxtls_public_key_free(&pub);
        }
        (void)noxtls_x509_private_key_init(&pk);
        if((noxtls_x509_private_key_parse_pem(&pk, buf, blen) == NOXTLS_RETURN_SUCCESS) ||
           (noxtls_x509_private_key_parse_der(&pk, buf, blen) == NOXTLS_RETURN_SUCCESS)) {
            uint32_t sl = 0U;
            const uint8_t *seed = noxtls_x509_private_key_get_eddsa_seed(&pk, &sl);
            if((seed != NULL) && (sl == expected)) {
#if NOXTLS_FEATURE_ED25519
                if(expected == 32U) {
                    noxtls_return_t rc = noxtls_ed25519_public_key(seed, pub_out);
                    (void)noxtls_x509_private_key_free(&pk);
                    if(rc == NOXTLS_RETURN_SUCCESS) {
                        *pub_len_out = 32U;
                        return 0;
                    }
                    return -1;
                }
#endif
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
                if(expected == 57U) {
                    noxtls_return_t rc = noxtls_ed448_public_key(seed, pub_out);
                    (void)noxtls_x509_private_key_free(&pk);
                    if(rc == NOXTLS_RETURN_SUCCESS) {
                        *pub_len_out = 57U;
                        return 0;
                    }
                    return -1;
                }
#endif
            }
            (void)noxtls_x509_private_key_free(&pk);
        }
    }
    return -1;
}

/**
 * @internal
 * @brief Pkc eddsa verify cmd.
 * @param alg Parameter.
 * @param pub_hex Parameter.
 * @param key_path Parameter.
 * @param ctx_hex Parameter.
 * @param msg Parameter.
 * @param msg_len Parameter.
 * @param sig Parameter.
 * @param sig_len Parameter.
 * @return Status code or result value.
 */
static int pkc_eddsa_verify_cmd(pkc_alg_t alg, const char *pub_hex, const char *key_path,
                                const char *ctx_hex, const uint8_t *msg, uint32_t msg_len,
                                const uint8_t *sig, uint32_t sig_len)
{
    uint8_t pub[57];
    uint32_t pub_len = 0U;
    uint8_t ctx_buf[255];
    uint32_t ctx_len = 0U;

    if(pkc_eddsa_load_pub(alg, pub_hex, key_path, pub, &pub_len) != 0) {
        fprintf(stderr, "Error: EdDSA verify requires valid -P <hex_pub> or -K <key_file>\n");
        return 1;
    }
    if((ctx_hex != NULL) && (ctx_hex[0] != '\0')) {
        if(pkc_hex_to_bytes(ctx_hex, ctx_buf, (uint32_t)sizeof(ctx_buf), &ctx_len) != 0) {
            fprintf(stderr, "Error: invalid context hex\n");
            return 1;
        }
    }

#if NOXTLS_FEATURE_ED25519
    if((alg >= PKC_ALG_ED25519) && (alg <= PKC_ALG_ED25519PH)) {
        noxtls_return_t rc;
        if((pub_len != 32U) || (sig_len != 64U)) {
            fprintf(stderr, "Error: Ed25519 expects 32-byte public key and 64-byte signature\n");
            return 1;
        }
        if(alg == PKC_ALG_ED25519) {
            rc = noxtls_ed25519_verify(pub, msg, msg_len, sig);
        } else if(alg == PKC_ALG_ED25519CTX) {
            rc = noxtls_ed25519ctx_verify(pub, ctx_buf, ctx_len, msg, msg_len, sig);
        } else {
            rc = noxtls_ed25519ph_verify(pub, msg, msg_len, sig);
        }
        printf("Signature verification: %s\n", (rc == NOXTLS_RETURN_SUCCESS) ? "SUCCESS" : "FAILED");
        return (rc == NOXTLS_RETURN_SUCCESS) ? 0 : 1;
    }
#endif
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
    if((alg >= PKC_ALG_ED448) && (alg <= PKC_ALG_ED448PH)) {
        noxtls_return_t rc;
        if((pub_len != 57U) || (sig_len != 114U)) {
            fprintf(stderr, "Error: Ed448 expects 57-byte public key and 114-byte signature\n");
            return 1;
        }
        if(alg == PKC_ALG_ED448) {
            rc = noxtls_ed448_verify(pub, msg, msg_len, sig);
        } else if(alg == PKC_ALG_ED448CTX) {
            rc = noxtls_ed448ctx_verify(pub, ctx_buf, ctx_len, msg, msg_len, sig);
        } else {
            rc = noxtls_ed448ph_verify(pub, msg, msg_len, sig);
        }
        printf("Signature verification: %s\n", (rc == NOXTLS_RETURN_SUCCESS) ? "SUCCESS" : "FAILED");
        return (rc == NOXTLS_RETURN_SUCCESS) ? 0 : 1;
    }
#endif
    return 1;
}

/**
 * @internal
 * @brief Pkc eddsa genkey cmd.
 * @param alg Parameter.
 * @param out_path Parameter.
 * @param der_mode Parameter.
 * @return Status code or result value.
 */
static int pkc_eddsa_genkey_cmd(pkc_alg_t alg, const char *out_path, int der_mode)
{
#if NOXTLS_FEATURE_ED25519
    if(alg == PKC_ALG_ED25519) {
        uint8_t sk[32];
        uint8_t pk[32];
        if(noxtls_ed25519_generate_key(sk, pk) != NOXTLS_RETURN_SUCCESS) {
            return 1;
        }
        if(out_path != NULL) {
            int wrc = pkc_write_rfc8410_pkcs8_file(out_path, 0x70U, sk, 32U, der_mode);
            noxtls_secure_zero(sk, sizeof(sk));
            if(wrc != 0) {
                fprintf(stderr, "Error: failed writing Ed25519 key to '%s'\n", out_path);
                return 1;
            }
            printf("Ed25519 private key written to %s (%s)\n", out_path, (der_mode != 0) ? "DER" : "PEM");
            printf("public key (hex): ");
            print_hex(pk, 32U);
            return 0;
        }
        printf("private seed (hex): ");
        print_hex(sk, 32U);
        printf("public key (hex): ");
        print_hex(pk, 32U);
        noxtls_secure_zero(sk, sizeof(sk));
        return 0;
    }
#endif
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
    if(alg == PKC_ALG_ED448) {
        uint8_t sk[57];
        uint8_t pk[57];
        if(noxtls_ed448_generate_key(sk, pk) != NOXTLS_RETURN_SUCCESS) {
            return 1;
        }
        if(out_path != NULL) {
            int wrc = pkc_write_rfc8410_pkcs8_file(out_path, 0x71U, sk, 57U, der_mode);
            noxtls_secure_zero(sk, sizeof(sk));
            if(wrc != 0) {
                fprintf(stderr, "Error: failed writing Ed448 key to '%s'\n", out_path);
                return 1;
            }
            printf("Ed448 private key written to %s (%s)\n", out_path, (der_mode != 0) ? "DER" : "PEM");
            printf("public key (hex): ");
            print_hex(pk, 57U);
            return 0;
        }
        printf("private seed (hex): ");
        print_hex(sk, 57U);
        printf("public key (hex): ");
        print_hex(pk, 57U);
        noxtls_secure_zero(sk, sizeof(sk));
        return 0;
    }
#endif
    fprintf(stderr, "Error: genkey not supported for this EdDSA variant\n");
    return 1;
}
#endif

#if NOXTLS_FEATURE_ECDSA
/**
 * @internal
 * @brief Pkc ecdsa sign cmd.
 * @param key_path Parameter.
 * @param hash_algo Parameter.
 * @param msg Parameter.
 * @param msg_len Parameter.
 * @return Status code or result value.
 */
static int pkc_ecdsa_sign_cmd(const char *key_path, noxtls_hash_algos_t hash_algo,
                              const uint8_t *msg, uint32_t msg_len)
{
    ecc_key_t key;
    ecdsa_signature_t sig;
    uint8_t raw[2U * ECC_MAX_KEY_SIZE];

    if(key_path == NULL) {
        fprintf(stderr, "Error: ECDSA sign requires -K <private_key_file>\n");
        return 1;
    }
    if(pkc_load_ecc_private(key_path, &key) != 0) {
        fprintf(stderr, "Error: failed to load ECC private key from '%s'\n", key_path);
        return 1;
    }
    memset(&sig, 0, sizeof(sig));
    (void)noxtls_ecdsa_signature_init(&sig, key.curve->size);
    if(noxtls_ecdsa_sign(&key, msg, msg_len, &sig, hash_algo) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "Error: ECDSA sign failed\n");
        (void)noxtls_ecc_key_free(&key);
        return 1;
    }
    if(sig.size == 0U) {
        sig.size = key.curve->size;
    }
    memcpy(raw, sig.r, (size_t)sig.size);
    memcpy(raw + sig.size, sig.s, (size_t)sig.size);
    printf("Signature: ");
    print_hex(raw, sig.size * 2U);
    (void)noxtls_ecc_key_free(&key);
    return 0;
}

/**
 * @internal
 * @brief Pkc ecdsa verify cmd.
 * @param key_path Parameter.
 * @param hash_algo Parameter.
 * @param msg Parameter.
 * @param msg_len Parameter.
 * @param sig_bytes Parameter.
 * @param sig_len Parameter.
 * @return Status code or result value.
 */
static int pkc_ecdsa_verify_cmd(const char *key_path, noxtls_hash_algos_t hash_algo,
                                const uint8_t *msg, uint32_t msg_len,
                                const uint8_t *sig_bytes, uint32_t sig_len)
{
    ecc_key_t key;
    ecdsa_signature_t sig;
    uint32_t coord_sz;
    noxtls_return_t rc;

    if(key_path == NULL) {
        fprintf(stderr, "Error: ECDSA verify requires -K <public_or_private_key_file>\n");
        return 1;
    }
    if(pkc_load_ecc_public_or_private(key_path, &key) != 0) {
        fprintf(stderr, "Error: failed to load ECC key from '%s'\n", key_path);
        return 1;
    }
    coord_sz = key.curve->size;
    memset(&sig, 0, sizeof(sig));
    if(sig_len == (coord_sz * 2U)) {
        sig.size = coord_sz;
        memcpy(sig.r, sig_bytes, (size_t)coord_sz);
        memcpy(sig.s, sig_bytes + coord_sz, (size_t)coord_sz);
    } else {
        if(noxtls_ecdsa_signature_parse_der(sig_bytes, sig_len, &sig, coord_sz) != NOXTLS_RETURN_SUCCESS) {
            fprintf(stderr, "Error: invalid ECDSA signature (expected %u-byte raw r||s or DER)\n",
                    (unsigned int)(coord_sz * 2U));
            (void)noxtls_ecc_key_free(&key);
            return 1;
        }
    }
    rc = noxtls_ecdsa_verify(&key, msg, msg_len, &sig, hash_algo);
    (void)noxtls_ecc_key_free(&key);
    printf("Signature verification: %s\n", (rc == NOXTLS_RETURN_SUCCESS) ? "SUCCESS" : "FAILED");
    return (rc == NOXTLS_RETURN_SUCCESS) ? 0 : 1;
}
#endif

#if NOXTLS_FEATURE_X25519 || NOXTLS_FEATURE_X448
/**
 * @internal
 * @brief Pkc load raw or file key.
 * @param arg Parameter.
 * @param expected_len Parameter.
 * @param is_private Parameter.
 * @param out Parameter.
 * @return Status code or result value.
 */
static int pkc_load_raw_or_file_key(const char *arg, uint32_t expected_len, int is_private, uint8_t *out)
{
    uint32_t len = 0U;
    if(arg == NULL) {
        return -1;
    }
    if((strlen(arg) == (size_t)(expected_len * 2U)) &&
       (pkc_hex_to_bytes(arg, out, expected_len, &len) == 0) &&
       (len == expected_len)) {
        return 0;
    }
    if(is_private != 0) {
        x509_private_key_t pk;
        if(pkc_load_x509_private_key(arg, &pk) != 0) {
            return -1;
        }
        if((pk.eddsa_seed != NULL) && (pk.eddsa_seed_len == expected_len)) {
            memcpy(out, pk.eddsa_seed, (size_t)expected_len);
            (void)noxtls_x509_private_key_free(&pk);
            return 0;
        }
        (void)noxtls_x509_private_key_free(&pk);
        return -1;
    } else {
        uint8_t *buf = NULL;
        uint32_t blen = 0U;
        noxtls_public_key_t pub;
        if(pkc_read_file_alloc(arg, &buf, &blen) != 0) {
            return -1;
        }
        memset(&pub, 0, sizeof(pub));
        if((noxtls_public_key_parse_pem(&pub, buf, blen) == NOXTLS_RETURN_SUCCESS) ||
           (noxtls_public_key_parse_der(&pub, buf, blen) == NOXTLS_RETURN_SUCCESS)) {
            if((pub.key != NULL) && (pub.key_len == expected_len)) {
                memcpy(out, pub.key, (size_t)expected_len);
                noxtls_public_key_free(&pub);
                return 0;
            }
            noxtls_public_key_free(&pub);
        }
        return -1;
    }
}
#endif

/**
 * @internal
 * @brief Pkc derive cmd.
 * @param alg Parameter.
 * @param priv_arg Parameter.
 * @param peer_arg Parameter.
 * @return Status code or result value.
 */
static int pkc_derive_cmd(pkc_alg_t alg, const char *priv_arg, const char *peer_arg)
{
    if((priv_arg == NULL) || (peer_arg == NULL)) {
        fprintf(stderr, "Error: derive requires -K <private_key> and -P <peer_public_key>\n");
        return 1;
    }

#if NOXTLS_FEATURE_X25519
    if(alg == PKC_ALG_X25519) {
        uint8_t sk[NOXTLS_X25519_KEY_SIZE];
        uint8_t peer[NOXTLS_X25519_KEY_SIZE];
        uint8_t secret[NOXTLS_X25519_KEY_SIZE];
        if(pkc_load_raw_or_file_key(priv_arg, NOXTLS_X25519_KEY_SIZE, 1, sk) != 0) {
            fprintf(stderr, "Error: failed loading X25519 private key '%s'\n", priv_arg);
            return 1;
        }
        if(pkc_load_raw_or_file_key(peer_arg, NOXTLS_X25519_KEY_SIZE, 0, peer) != 0) {
            noxtls_secure_zero(sk, sizeof(sk));
            fprintf(stderr, "Error: failed loading X25519 peer public key '%s'\n", peer_arg);
            return 1;
        }
        if(noxtls_x25519_shared_secret(sk, peer, secret) != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(sk, sizeof(sk));
            fprintf(stderr, "Error: X25519 shared secret derivation failed\n");
            return 1;
        }
        printf("Shared secret: ");
        print_hex(secret, NOXTLS_X25519_KEY_SIZE);
        noxtls_secure_zero(sk, sizeof(sk));
        noxtls_secure_zero(secret, sizeof(secret));
        return 0;
    }
#endif

#if NOXTLS_FEATURE_X448
    if(alg == PKC_ALG_X448) {
        uint8_t sk[NOXTLS_X448_KEY_SIZE];
        uint8_t peer[NOXTLS_X448_KEY_SIZE];
        uint8_t secret[NOXTLS_X448_KEY_SIZE];
        if(pkc_load_raw_or_file_key(priv_arg, NOXTLS_X448_KEY_SIZE, 1, sk) != 0) {
            fprintf(stderr, "Error: failed loading X448 private key '%s'\n", priv_arg);
            return 1;
        }
        if(pkc_load_raw_or_file_key(peer_arg, NOXTLS_X448_KEY_SIZE, 0, peer) != 0) {
            noxtls_secure_zero(sk, sizeof(sk));
            fprintf(stderr, "Error: failed loading X448 peer public key '%s'\n", peer_arg);
            return 1;
        }
        if(noxtls_x448_shared_secret(sk, peer, secret) != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(sk, sizeof(sk));
            fprintf(stderr, "Error: X448 shared secret derivation failed\n");
            return 1;
        }
        printf("Shared secret: ");
        print_hex(secret, NOXTLS_X448_KEY_SIZE);
        noxtls_secure_zero(sk, sizeof(sk));
        noxtls_secure_zero(secret, sizeof(secret));
        return 0;
    }
#endif

#if NOXTLS_FEATURE_ECDH && NOXTLS_FEATURE_ECC
    if(alg == PKC_ALG_ECDH) {
        ecc_key_t priv;
        ecc_key_t peer_key;
        ecc_point_t peer_pt;
        const ecc_point_t *use_pt = NULL;
        uint8_t secret[ECC_MAX_KEY_SIZE];
        uint32_t secret_len = (uint32_t)sizeof(secret);

        if(pkc_load_ecc_private(priv_arg, &priv) != 0) {
            fprintf(stderr, "Error: failed loading ECC private key '%s'\n", priv_arg);
            return 1;
        }
        memset(&peer_key, 0, sizeof(peer_key));
        memset(&peer_pt, 0, sizeof(peer_pt));
        if(pkc_load_ecc_public_or_private(peer_arg, &peer_key) == 0) {
            use_pt = &peer_key.Q;
        } else {
            uint8_t pt_bytes[1U + (2U * ECC_MAX_KEY_SIZE)];
            uint32_t pt_len = 0U;
            if((pkc_hex_to_bytes(peer_arg, pt_bytes, (uint32_t)sizeof(pt_bytes), &pt_len) != 0) ||
               (noxtls_ecc_point_decode(&peer_pt, priv.curve, pt_bytes, pt_len) != NOXTLS_RETURN_SUCCESS)) {
                fprintf(stderr, "Error: failed loading ECC peer public key '%s'\n", peer_arg);
                (void)noxtls_ecc_key_free(&priv);
                return 1;
            }
            use_pt = &peer_pt;
        }

        if(noxtls_ecdh_compute_shared_secret(&priv, use_pt, secret, &secret_len) != NOXTLS_RETURN_SUCCESS) {
            fprintf(stderr, "Error: ECDH shared secret derivation failed\n");
            (void)noxtls_ecc_key_free(&priv);
            (void)noxtls_ecc_key_free(&peer_key);
            return 1;
        }
        printf("Shared secret: ");
        print_hex(secret, secret_len);
        noxtls_secure_zero(secret, sizeof(secret));
        (void)noxtls_ecc_key_free(&priv);
        (void)noxtls_ecc_key_free(&peer_key);
        return 0;
    }
#endif

    fprintf(stderr, "Error: derive is only supported for x25519, x448, and ecdh\n");
    return 1;
}

#if NOXTLS_FEATURE_ML_DSA
/**
 * @internal
 * @brief Pkc mldsa param for.
 * @param alg Parameter.
 * @return Status code or result value.
 */
static noxtls_mldsa_param_t pkc_mldsa_param_for(pkc_alg_t alg)
{
    if(alg == PKC_ALG_MLDSA44) {
        return NOXTLS_MLDSA_44;
    }
    if(alg == PKC_ALG_MLDSA65) {
        return NOXTLS_MLDSA_65;
    }
    if(alg == PKC_ALG_MLDSA87) {
        return NOXTLS_MLDSA_87;
    }
    return NOXTLS_MLDSA_NONE;
}

/**
 * @internal
 * @brief Pkc mldsa genkey cmd.
 * @param alg Parameter.
 * @return Status code or result value.
 */
static int pkc_mldsa_genkey_cmd(pkc_alg_t alg)
{
    noxtls_mldsa_param_t param = pkc_mldsa_param_for(alg);
    uint8_t pk[NOXTLS_MLDSA_MAX_PUBLIC_KEY_LEN];
    uint8_t sk[NOXTLS_MLDSA_MAX_SECRET_KEY_LEN];
    uint32_t pk_len = noxtls_mldsa_public_key_len(param);
    uint32_t sk_len = noxtls_mldsa_secret_key_len(param);

    if(noxtls_mldsa_keygen(param, pk, sk) != NOXTLS_RETURN_SUCCESS) {
        fprintf(stderr, "Error: ML-DSA keygen failed\n");
        return 1;
    }
    printf("public key (hex): ");
    print_hex(pk, pk_len);
    printf("secret key (hex): ");
    print_hex(sk, sk_len);
    noxtls_secure_zero(sk, sizeof(sk));
    return 0;
}

/**
 * @internal
 * @brief Pkc mldsa sign cmd.
 * @param alg Parameter.
 * @param key_arg Parameter.
 * @param msg Parameter.
 * @param msg_len Parameter.
 * @return Status code or result value.
 */
static int pkc_mldsa_sign_cmd(pkc_alg_t alg, const char *key_arg,
                              const uint8_t *msg, uint32_t msg_len)
{
    noxtls_mldsa_param_t param = pkc_mldsa_param_for(alg);
    uint32_t expected_sk = noxtls_mldsa_secret_key_len(param);
    uint8_t sk[NOXTLS_MLDSA_MAX_SECRET_KEY_LEN];
    uint8_t sig[NOXTLS_MLDSA_MAX_SIGNATURE_LEN];
    uint32_t sig_len = (uint32_t)sizeof(sig);
    uint32_t parsed = 0U;
    x509_private_key_t pk;

    if(key_arg == NULL) {
        fprintf(stderr, "Error: ML-DSA sign requires -K <secret_key_file_or_hex>\n");
        return 1;
    }
    if((pkc_hex_to_bytes(key_arg, sk, (uint32_t)sizeof(sk), &parsed) == 0) && (parsed == expected_sk)) {
        /* Raw hex secret key loaded. */
    } else if(pkc_load_x509_private_key(key_arg, &pk) == 0) {
        uint32_t sl = 0U;
        uint32_t kp = 0U;
        const uint8_t *sptr = noxtls_x509_private_key_get_pqc_secret(&pk, &sl, &kp);
        if((sptr == NULL) || (sl != expected_sk)) {
            (void)noxtls_x509_private_key_free(&pk);
            fprintf(stderr, "Error: key file does not contain matching ML-DSA secret key\n");
            return 1;
        }
        memcpy(sk, sptr, (size_t)sl);
        (void)noxtls_x509_private_key_free(&pk);
    } else {
        fprintf(stderr, "Error: failed loading ML-DSA secret key '%s'\n", key_arg);
        return 1;
    }

    if(noxtls_mldsa_sign(param, sk, msg, msg_len, sig, &sig_len) != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(sk, sizeof(sk));
        fprintf(stderr, "Error: ML-DSA sign failed\n");
        return 1;
    }
    printf("Signature: ");
    print_hex(sig, sig_len);
    noxtls_secure_zero(sk, sizeof(sk));
    return 0;
}

/**
 * @internal
 * @brief Pkc mldsa verify cmd.
 * @param alg Parameter.
 * @param pub_arg Parameter.
 * @param key_arg Parameter.
 * @param msg Parameter.
 * @param msg_len Parameter.
 * @param sig Parameter.
 * @param sig_len Parameter.
 * @return Status code or result value.
 */
static int pkc_mldsa_verify_cmd(pkc_alg_t alg, const char *pub_arg, const char *key_arg,
                                const uint8_t *msg, uint32_t msg_len,
                                const uint8_t *sig, uint32_t sig_len)
{
    noxtls_mldsa_param_t param = pkc_mldsa_param_for(alg);
    uint32_t expected_pk = noxtls_mldsa_public_key_len(param);
    uint8_t pub[NOXTLS_MLDSA_MAX_PUBLIC_KEY_LEN];
    uint32_t parsed = 0U;
    const char *src = (pub_arg != NULL) ? pub_arg : key_arg;
    noxtls_return_t rc;

    if(src == NULL) {
        fprintf(stderr, "Error: ML-DSA verify requires -P <hex_pub> or -K <pub_file>\n");
        return 1;
    }
    if((pkc_hex_to_bytes(src, pub, (uint32_t)sizeof(pub), &parsed) == 0) && (parsed == expected_pk)) {
        /* Loaded from hex. */
    } else {
        uint8_t *buf = NULL;
        uint32_t blen = 0U;
        noxtls_public_key_t pko;
        if(pkc_read_file_alloc(src, &buf, &blen) != 0) {
            fprintf(stderr, "Error: cannot load ML-DSA public key '%s'\n", src);
            return 1;
        }
        memset(&pko, 0, sizeof(pko));
        if(((noxtls_public_key_parse_pem(&pko, buf, blen) != NOXTLS_RETURN_SUCCESS) &&
            (noxtls_public_key_parse_der(&pko, buf, blen) != NOXTLS_RETURN_SUCCESS)) ||
           (pko.key == NULL) || (pko.key_len != expected_pk)) {
            noxtls_public_key_free(&pko);
            fprintf(stderr, "Error: invalid ML-DSA public key file '%s'\n", src);
            return 1;
        }
        memcpy(pub, pko.key, (size_t)expected_pk);
        noxtls_public_key_free(&pko);
    }

    rc = noxtls_mldsa_verify(param, pub, msg, msg_len, sig, sig_len);
    printf("Signature verification: %s\n", (rc == NOXTLS_RETURN_SUCCESS) ? "SUCCESS" : "FAILED");
    return (rc == NOXTLS_RETURN_SUCCESS) ? 0 : 1;
}
#endif

/**
 * @brief Main.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
int main(int argc, char **argv)
{
    pkc_operation_t operation = PKC_OP_ENCRYPT;
    pkc_alg_t alg = PKC_ALG_RSA;
    rsa_key_size_t key_size = RSA_2048_BIT;
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
#if NOXTLS_FEATURE_ECC
    ecc_curve_t curve = NOXTLS_ECC_SECP256R1;
#endif
    int input_is_hex = 0;
    int use_pss = 0;
    int use_oaep = 0;
    int der_mode = 0;
    const char *opt_key_file = NULL;
    const char *opt_pub_arg = NULL;
    const char *opt_ctx_hex = NULL;
    const char *opt_out_file = NULL;
    int arg_idx = 1;
    int rc = 1;

    app_workspace_reset();

    if(argc < 2) {
        print_usage((const uint8_t *)argv[0]);
        goto done;
    }

    if((strcmp(argv[1], "-v") == 0) || (strcmp(argv[1], "--version") == 0)) {
        print_version();
        rc = 0;
        goto done;
    }
    if((strcmp(argv[1], "-h") == 0) || (strcmp(argv[1], "--help") == 0) || (strcmp(argv[1], "help") == 0)) {
        print_usage((const uint8_t *)argv[0]);
        rc = 0;
        goto done;
    }

    if(strcmp(argv[arg_idx], "encrypt") == 0) {
        operation = PKC_OP_ENCRYPT;
    } else if(strcmp(argv[arg_idx], "decrypt") == 0) {
        operation = PKC_OP_DECRYPT;
    } else if(strcmp(argv[arg_idx], "sign") == 0) {
        operation = PKC_OP_SIGN;
    } else if(strcmp(argv[arg_idx], "verify") == 0) {
        operation = PKC_OP_VERIFY;
    } else if(strcmp(argv[arg_idx], "derive") == 0) {
        operation = PKC_OP_DERIVE;
    } else if(strcmp(argv[arg_idx], "genkey") == 0) {
        operation = PKC_OP_GENKEY;
    } else {
        fprintf(stderr, "Error: unknown operation '%s'\n", argv[arg_idx]);
        print_usage((const uint8_t *)argv[0]);
        goto done;
    }
    arg_idx++;

    if(arg_idx >= argc) {
        fprintf(stderr, "Error: algorithm not specified\n");
        print_usage((const uint8_t *)argv[0]);
        goto done;
    }

    if(strcasecmp(argv[arg_idx], "rsa") == 0) {
        alg = PKC_ALG_RSA;
#if NOXTLS_FEATURE_ECDSA
    } else if(strcasecmp(argv[arg_idx], "ecdsa") == 0) {
        alg = PKC_ALG_ECDSA;
#endif
#if NOXTLS_FEATURE_ECDH
    } else if(strcasecmp(argv[arg_idx], "ecdh") == 0) {
        alg = PKC_ALG_ECDH;
#endif
#if NOXTLS_FEATURE_X25519
    } else if(strcasecmp(argv[arg_idx], "x25519") == 0) {
        alg = PKC_ALG_X25519;
#endif
#if NOXTLS_FEATURE_X448
    } else if(strcasecmp(argv[arg_idx], "x448") == 0) {
        alg = PKC_ALG_X448;
#endif
#if NOXTLS_FEATURE_ED25519
    } else if(strcasecmp(argv[arg_idx], "ed25519") == 0) {
        alg = PKC_ALG_ED25519;
    } else if(strcasecmp(argv[arg_idx], "ed25519ctx") == 0) {
        alg = PKC_ALG_ED25519CTX;
    } else if(strcasecmp(argv[arg_idx], "ed25519ph") == 0) {
        alg = PKC_ALG_ED25519PH;
#endif
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
    } else if(strcasecmp(argv[arg_idx], "ed448") == 0) {
        alg = PKC_ALG_ED448;
    } else if(strcasecmp(argv[arg_idx], "ed448ctx") == 0) {
        alg = PKC_ALG_ED448CTX;
    } else if(strcasecmp(argv[arg_idx], "ed448ph") == 0) {
        alg = PKC_ALG_ED448PH;
#endif
#if NOXTLS_FEATURE_ML_DSA
    } else if(strcasecmp(argv[arg_idx], "mldsa44") == 0) {
        alg = PKC_ALG_MLDSA44;
    } else if((strcasecmp(argv[arg_idx], "mldsa65") == 0) || (strcasecmp(argv[arg_idx], "mldsa") == 0)) {
        alg = PKC_ALG_MLDSA65;
    } else if(strcasecmp(argv[arg_idx], "mldsa87") == 0) {
        alg = PKC_ALG_MLDSA87;
#endif
    } else {
        fprintf(stderr, "Error: unknown or disabled algorithm '%s'\n", argv[arg_idx]);
        goto done;
    }
    arg_idx++;

    while((arg_idx < argc) && (argv[arg_idx][0] == '-')) {
        const char *arg = argv[arg_idx];
        if(strcmp(arg, "--help") == 0) {
            print_usage((const uint8_t *)argv[0]);
            rc = 0;
            goto done;
        } else if(strcmp(arg, "-k") == 0) {
            int size;
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: -k requires a key size\n");
                goto done;
            }
            size = atoi(argv[++arg_idx]);
            if(size == 1024) {
                key_size = RSA_1024_BIT;
            }
            else if(size == 2048) {
                key_size = RSA_2048_BIT;
            }
            else if(size == 3072) {
                key_size = RSA_3072_BIT;
            }
            else if(size == 4096) {
                key_size = RSA_4096_BIT;
            }
            else {
                fprintf(stderr, "Error: invalid RSA key size (1024, 2048, 3072, 4096)\n");
                goto done;
            }
            arg_idx++;
        } else if(strcmp(arg, "-curve") == 0) {
#if NOXTLS_FEATURE_ECC
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: -curve requires a curve name\n");
                goto done;
            }
            if(pkc_parse_curve_name(argv[++arg_idx], &curve) != 0) {
                fprintf(stderr, "Error: unsupported curve '%s' (use p256, p384, p521)\n", argv[arg_idx]);
                goto done;
            }
            arg_idx++;
#else
            fprintf(stderr, "Error: ECC is disabled in this build\n");
            goto done;
#endif
        } else if(strcmp(arg, "-K") == 0) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: -K requires a key file path or hex key\n");
                goto done;
            }
            opt_key_file = argv[++arg_idx];
            arg_idx++;
        } else if(strcmp(arg, "-P") == 0) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: -P requires a public key file or hex\n");
                goto done;
            }
            opt_pub_arg = argv[++arg_idx];
            arg_idx++;
        } else if(strcmp(arg, "-C") == 0) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: -C requires hex context\n");
                goto done;
            }
            opt_ctx_hex = argv[++arg_idx];
            arg_idx++;
        } else if((strcmp(arg, "-o") == 0) || (strcmp(arg, "-out") == 0)) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: %s requires an output file path\n", arg);
                goto done;
            }
            opt_out_file = argv[++arg_idx];
            arg_idx++;
        } else if(strcmp(arg, "-outform") == 0) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: -outform requires PEM or DER\n");
                goto done;
            }
            arg_idx++;
            if(strcasecmp(argv[arg_idx], "der") == 0) {
                der_mode = 1;
            } else if(strcasecmp(argv[arg_idx], "pem") == 0) {
                der_mode = 0;
            } else {
                fprintf(stderr, "Error: invalid -outform '%s' (use PEM or DER)\n", argv[arg_idx]);
                goto done;
            }
            arg_idx++;
        } else if(strcmp(arg, "-h") == 0) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: -h requires a hash algorithm\n");
                goto done;
            }
            arg_idx++;
            if(strcasecmp(argv[arg_idx], "md5") == 0) {
                hash_algo = NOXTLS_HASH_MD5;
            }
            else if(strcasecmp(argv[arg_idx], "sha1") == 0) {
                hash_algo = NOXTLS_HASH_SHA1;
            }
            else if(strcasecmp(argv[arg_idx], "sha224") == 0) {
                hash_algo = NOXTLS_HASH_SHA_224;
            }
            else if(strcasecmp(argv[arg_idx], "sha256") == 0) {
                hash_algo = NOXTLS_HASH_SHA_256;
            }
            else if(strcasecmp(argv[arg_idx], "sha384") == 0) {
                hash_algo = NOXTLS_HASH_SHA_384;
            }
            else if(strcasecmp(argv[arg_idx], "sha512") == 0) {
                hash_algo = NOXTLS_HASH_SHA_512;
            }
            else {
                fprintf(stderr, "Error: unsupported hash algorithm '%s'\n", argv[arg_idx]);
                goto done;
            }
            arg_idx++;
        } else if(strcmp(arg, "--pss") == 0) {
            use_pss = 1;
            arg_idx++;
        } else if(strcmp(arg, "--oaep") == 0) {
            use_oaep = 1;
            arg_idx++;
        } else if(strcmp(arg, "-x") == 0) {
            input_is_hex = 1;
            arg_idx++;
        } else if(strcmp(arg, "-d") == 0) {
            debug_lvl = 1U;
            arg_idx++;
        } else if(strcmp(arg, "--") == 0) {
            arg_idx++;
            break;
        } else {
            fprintf(stderr, "Error: unknown option '%s'\n", arg);
            goto done;
        }
    }

    if(operation == PKC_OP_GENKEY) {
        if(alg == PKC_ALG_RSA) {
            rc = pkc_rsa_genkey_cmd(key_size, opt_out_file, der_mode);
            goto done;
        }
#if NOXTLS_FEATURE_ECC
        if((alg == PKC_ALG_ECDSA) || (alg == PKC_ALG_ECDH)) {
            ecc_key_t key;
            uint8_t pub_enc[1U + (2U * ECC_MAX_KEY_SIZE)];
            uint32_t pub_len = (uint32_t)sizeof(pub_enc);
            if(noxtls_ecc_key_generate(&key, curve) != NOXTLS_RETURN_SUCCESS) {
                fprintf(stderr, "Error: ECC key generation failed\n");
                goto done;
            }
            if(opt_out_file != NULL) {
                if(pkc_write_ecc_private_file(opt_out_file, &key, der_mode) != 0) {
                    fprintf(stderr, "Error: failed writing ECC key to '%s'\n", opt_out_file);
                    (void)noxtls_ecc_key_free(&key);
                    goto done;
                }
                printf("ECC private key written to %s (%s)\n", opt_out_file, (der_mode != 0) ? "DER" : "PEM");
            } else {
                printf("private scalar (hex): ");
                print_hex(key.d, key.curve->size);
            }
            if(noxtls_ecc_point_encode(&key.Q, key.curve, 0U, pub_enc, &pub_len) == NOXTLS_RETURN_SUCCESS) {
                printf("public key (hex): ");
                print_hex(pub_enc, pub_len);
            }
            (void)noxtls_ecc_key_free(&key);
            rc = 0;
            goto done;
        }
#endif
#if NOXTLS_FEATURE_X25519
        if(alg == PKC_ALG_X25519) {
            uint8_t sk[NOXTLS_X25519_KEY_SIZE];
            uint8_t pk[NOXTLS_X25519_KEY_SIZE];
            if(noxtls_x25519_generate_key(sk, pk) != NOXTLS_RETURN_SUCCESS) {
                fprintf(stderr, "Error: X25519 keygen failed\n");
                goto done;
            }
            if(opt_out_file != NULL) {
                if(pkc_write_rfc8410_pkcs8_file(opt_out_file, 0x6EU, sk, NOXTLS_X25519_KEY_SIZE, der_mode) != 0) {
                    noxtls_secure_zero(sk, sizeof(sk));
                    fprintf(stderr, "Error: failed writing X25519 key to '%s'\n", opt_out_file);
                    goto done;
                }
                printf("X25519 private key written to %s (%s)\n", opt_out_file, (der_mode != 0) ? "DER" : "PEM");
            } else {
                printf("private key (hex): ");
                print_hex(sk, NOXTLS_X25519_KEY_SIZE);
            }
            printf("public key (hex): ");
            print_hex(pk, NOXTLS_X25519_KEY_SIZE);
            noxtls_secure_zero(sk, sizeof(sk));
            rc = 0;
            goto done;
        }
#endif
#if NOXTLS_FEATURE_X448
        if(alg == PKC_ALG_X448) {
            uint8_t sk[NOXTLS_X448_KEY_SIZE];
            uint8_t pk[NOXTLS_X448_KEY_SIZE];
            if(noxtls_x448_generate_key(sk, pk) != NOXTLS_RETURN_SUCCESS) {
                fprintf(stderr, "Error: X448 keygen failed\n");
                goto done;
            }
            if(opt_out_file != NULL) {
                if(pkc_write_rfc8410_pkcs8_file(opt_out_file, 0x6FU, sk, NOXTLS_X448_KEY_SIZE, der_mode) != 0) {
                    noxtls_secure_zero(sk, sizeof(sk));
                    fprintf(stderr, "Error: failed writing X448 key to '%s'\n", opt_out_file);
                    goto done;
                }
                printf("X448 private key written to %s (%s)\n", opt_out_file, (der_mode != 0) ? "DER" : "PEM");
            } else {
                printf("private key (hex): ");
                print_hex(sk, NOXTLS_X448_KEY_SIZE);
            }
            printf("public key (hex): ");
            print_hex(pk, NOXTLS_X448_KEY_SIZE);
            noxtls_secure_zero(sk, sizeof(sk));
            rc = 0;
            goto done;
        }
#endif
#if NOXTLS_FEATURE_ED25519 || (NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3)
        if(pkc_alg_is_eddsa(alg)) {
            rc = pkc_eddsa_genkey_cmd(alg, opt_out_file, der_mode);
            goto done;
        }
#endif
#if NOXTLS_FEATURE_ML_DSA
        if((alg == PKC_ALG_MLDSA44) || (alg == PKC_ALG_MLDSA65) || (alg == PKC_ALG_MLDSA87)) {
            rc = pkc_mldsa_genkey_cmd(alg);
            goto done;
        }
#endif
        fprintf(stderr, "Error: genkey not supported for this algorithm\n");
        goto done;
    }

    if(operation == PKC_OP_DERIVE) {
        rc = pkc_derive_cmd(alg, opt_key_file, opt_pub_arg);
        goto done;
    }

    if((alg != PKC_ALG_RSA) && ((operation == PKC_OP_ENCRYPT) || (operation == PKC_OP_DECRYPT))) {
        fprintf(stderr, "Error: encrypt/decrypt are only supported with rsa\n");
        goto done;
    }

    if(arg_idx >= argc) {
        fprintf(stderr, "Error: no input data provided\n");
        goto done;
    }

    if(operation == PKC_OP_VERIFY) {
        size_t msg_len;
        uint8_t *msg_buf;
        uint32_t msg_bin_len = 0U;
        size_t sig_hex_len;
        uint8_t *sig_buf;
        uint32_t sig_bin_len = 0U;

        if(arg_idx + 1 >= argc) {
            fprintf(stderr, "Error: verify requires <message> and <hex_signature>\n");
            goto done;
        }
        msg_len = strlen(argv[arg_idx]);
        msg_buf = (uint8_t *)malloc(msg_len + 1U);
        if(msg_buf == NULL) {
            fprintf(stderr, "Error: memory allocation failed\n");
            goto done;
        }
        if(input_is_hex != 0) {
            if(pkc_hex_to_bytes(argv[arg_idx], msg_buf, (uint32_t)(msg_len + 1U), &msg_bin_len) != 0) {
                fprintf(stderr, "Error: invalid hex message\n");
                goto done;
            }
        } else {
            memcpy(msg_buf, argv[arg_idx], msg_len);
            msg_bin_len = (uint32_t)msg_len;
        }

        arg_idx++;
        sig_hex_len = strlen(argv[arg_idx]);
        sig_buf = (uint8_t *)malloc((sig_hex_len / 2U) + 1U);
        if(sig_buf == NULL) {
            fprintf(stderr, "Error: memory allocation failed\n");
            goto done;
        }
        if(pkc_hex_to_bytes(argv[arg_idx], sig_buf, (uint32_t)((sig_hex_len / 2U) + 1U), &sig_bin_len) != 0) {
            fprintf(stderr, "Error: invalid signature hex\n");
            goto done;
        }

        if(alg == PKC_ALG_RSA) {
            rc = pkc_rsa_verify_cmd(msg_buf, msg_bin_len, sig_buf, sig_bin_len,
                                    opt_key_file, use_pss, hash_algo);
            goto done;
        }
#if NOXTLS_FEATURE_ECDSA
        if(alg == PKC_ALG_ECDSA) {
            rc = pkc_ecdsa_verify_cmd(opt_key_file, hash_algo, msg_buf, msg_bin_len, sig_buf, sig_bin_len);
            goto done;
        }
#endif
#if NOXTLS_FEATURE_ED25519 || (NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3)
        if(pkc_alg_is_eddsa(alg)) {
            rc = pkc_eddsa_verify_cmd(alg, opt_pub_arg, opt_key_file, opt_ctx_hex,
                                      msg_buf, msg_bin_len, sig_buf, sig_bin_len);
            goto done;
        }
#endif
#if NOXTLS_FEATURE_ML_DSA
        if((alg == PKC_ALG_MLDSA44) || (alg == PKC_ALG_MLDSA65) || (alg == PKC_ALG_MLDSA87)) {
            rc = pkc_mldsa_verify_cmd(alg, opt_pub_arg, opt_key_file, msg_buf, msg_bin_len, sig_buf, sig_bin_len);
            goto done;
        }
#endif
        fprintf(stderr, "Error: verify not supported for this algorithm\n");
        goto done;
    }

    /* Prepare message/ciphertext buffer for encrypt, decrypt, or sign. */
    {
        size_t total_len = 0U;
        int i;
        uint8_t *data_buf;
        uint32_t data_len = 0U;

        for(i = arg_idx; i < argc; i++) {
            total_len += strlen(argv[i]) + 1U;
        }
        data_buf = (uint8_t *)malloc(total_len + 1U);
        if(data_buf == NULL) {
            fprintf(stderr, "Error: memory allocation failed\n");
            goto done;
        }

        for(i = arg_idx; i < argc; i++) {
            if(input_is_hex != 0) {
                uint32_t parsed = 0U;
                if(pkc_hex_to_bytes(argv[i], data_buf + data_len,
                                    (uint32_t)(total_len - (size_t)data_len), &parsed) != 0) {
                    fprintf(stderr, "Error: invalid hex input\n");
                    goto done;
                }
                data_len += parsed;
            } else {
                size_t alen = strlen(argv[i]);
                memcpy(data_buf + data_len, argv[i], alen);
                data_len += (uint32_t)alen;
                if(i < (argc - 1)) {
                    data_buf[data_len++] = (uint8_t)' ';
                }
            }
        }

        if(operation == PKC_OP_ENCRYPT) {
            rc = pkc_rsa_encrypt_cmd(data_buf, data_len, key_size, opt_key_file, use_oaep, hash_algo);
        } else if(operation == PKC_OP_DECRYPT) {
            rc = pkc_rsa_decrypt_cmd(data_buf, data_len, opt_key_file, use_oaep, hash_algo);
        } else if(operation == PKC_OP_SIGN) {
            if(alg == PKC_ALG_RSA) {
                rc = pkc_rsa_sign_cmd(data_buf, data_len, key_size, opt_key_file, use_pss, hash_algo);
#if NOXTLS_FEATURE_ECDSA
            } else if(alg == PKC_ALG_ECDSA) {
                rc = pkc_ecdsa_sign_cmd(opt_key_file, hash_algo, data_buf, data_len);
#endif
#if NOXTLS_FEATURE_ED25519 || (NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3)
            } else if(pkc_alg_is_eddsa(alg)) {
                rc = pkc_eddsa_sign_cmd(alg, opt_key_file, opt_ctx_hex, data_buf, data_len);
#endif
#if NOXTLS_FEATURE_ML_DSA
            } else if((alg == PKC_ALG_MLDSA44) || (alg == PKC_ALG_MLDSA65) || (alg == PKC_ALG_MLDSA87)) {
                rc = pkc_mldsa_sign_cmd(alg, opt_key_file, data_buf, data_len);
#endif
            } else {
                fprintf(stderr, "Error: sign not supported for this algorithm\n");
            }
        }
    }

done:
    app_workspace_reset();
    return rc;
}
