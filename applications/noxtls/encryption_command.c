/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
* This file is part of the NoxTLS Library.
*
* File:    encryption_command.c
* Summary: Handles noxtls enc/dec commands (AES, AEAD, PBKDF2, Base64, streaming)
*
*****************************************************************************/

#include "noxtls_config.h"

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#define strcasecmp  _stricmp
#define strncasecmp _strnicmp
#endif

#include "encryption_command.h"
#include "noxtls_common.h"
#include "noxtls-lib/common/noxtls_ct.h"
#include "noxtls-lib/common/string_common.h"
#include "noxtls-lib/encryption/aes/noxtls_aes.h"
#if NOXTLS_FEATURE_AES_GCM
#include "noxtls-lib/encryption/aes/noxtls_aes_gcm.h"
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
#include "noxtls-lib/encryption/chacha20/noxtls_chacha20_poly1305.h"
#endif
#if NOXTLS_FEATURE_PBKDF2
#include "noxtls-lib/kdf/noxtls_pbkdf2.h"
#include "noxtls-lib/drbg/noxtls_drbg.h"
#endif
#include "utility/base64.h"

#define ENC_GCM_NONCE_LEN     12U
#define ENC_AEAD_TAG_LEN      16U
#define ENC_SALT_MAGIC        "Salted__"
#define ENC_SALT_MAGIC_LEN    8U
#define ENC_SALT_LEN          8U
#define ENC_SALT_HEADER_LEN   16U
#define ENC_PBKDF2_DEF_ITER   10000U
#define ENC_B64_WRAP          64U

typedef enum {
    ENC_KIND_AES_BLOCK = 0,
    ENC_KIND_AES_STREAM,
    ENC_KIND_AES_GCM,
    ENC_KIND_CHACHA20_POLY1305
} enc_kind_t;

typedef struct {
    const char *name;
    enc_kind_t kind;
    noxtls_aes_type_t aes_type;
    noxtls_aes_mode_t aes_mode;
    uint32_t key_len;
    uint32_t iv_len;
} cipher_spec_t;

static const cipher_spec_t k_ciphers[] = {
#if NOXTLS_FEATURE_AES_128 && NOXTLS_FEATURE_AES_ECB
    {"aes-128-ecb", ENC_KIND_AES_BLOCK, NOXTLS_AES_128_BIT, NOXTLS_AES_ECB, 16U, 0U},
#endif
#if NOXTLS_FEATURE_AES_192 && NOXTLS_FEATURE_AES_ECB
    {"aes-192-ecb", ENC_KIND_AES_BLOCK, NOXTLS_AES_192_BIT, NOXTLS_AES_ECB, 24U, 0U},
#endif
#if NOXTLS_FEATURE_AES_256 && NOXTLS_FEATURE_AES_ECB
    {"aes-256-ecb", ENC_KIND_AES_BLOCK, NOXTLS_AES_256_BIT, NOXTLS_AES_ECB, 32U, 0U},
#endif
#if NOXTLS_FEATURE_AES_128 && NOXTLS_FEATURE_AES_CBC
    {"aes-128-cbc", ENC_KIND_AES_BLOCK, NOXTLS_AES_128_BIT, NOXTLS_AES_CBC, 16U, 16U},
#endif
#if NOXTLS_FEATURE_AES_192 && NOXTLS_FEATURE_AES_CBC
    {"aes-192-cbc", ENC_KIND_AES_BLOCK, NOXTLS_AES_192_BIT, NOXTLS_AES_CBC, 24U, 16U},
#endif
#if NOXTLS_FEATURE_AES_256 && NOXTLS_FEATURE_AES_CBC
    {"aes-256-cbc", ENC_KIND_AES_BLOCK, NOXTLS_AES_256_BIT, NOXTLS_AES_CBC, 32U, 16U},
#endif
#if NOXTLS_FEATURE_AES_128 && NOXTLS_FEATURE_AES_CTR
    {"aes-128-ctr", ENC_KIND_AES_STREAM, NOXTLS_AES_128_BIT, NOXTLS_AES_CTR, 16U, 16U},
#endif
#if NOXTLS_FEATURE_AES_192 && NOXTLS_FEATURE_AES_CTR
    {"aes-192-ctr", ENC_KIND_AES_STREAM, NOXTLS_AES_192_BIT, NOXTLS_AES_CTR, 24U, 16U},
#endif
#if NOXTLS_FEATURE_AES_256 && NOXTLS_FEATURE_AES_CTR
    {"aes-256-ctr", ENC_KIND_AES_STREAM, NOXTLS_AES_256_BIT, NOXTLS_AES_CTR, 32U, 16U},
#endif
#if NOXTLS_FEATURE_AES_128 && NOXTLS_FEATURE_AES_CFB
    {"aes-128-cfb", ENC_KIND_AES_STREAM, NOXTLS_AES_128_BIT, NOXTLS_AES_CFB, 16U, 16U},
#endif
#if NOXTLS_FEATURE_AES_192 && NOXTLS_FEATURE_AES_CFB
    {"aes-192-cfb", ENC_KIND_AES_STREAM, NOXTLS_AES_192_BIT, NOXTLS_AES_CFB, 24U, 16U},
#endif
#if NOXTLS_FEATURE_AES_256 && NOXTLS_FEATURE_AES_CFB
    {"aes-256-cfb", ENC_KIND_AES_STREAM, NOXTLS_AES_256_BIT, NOXTLS_AES_CFB, 32U, 16U},
#endif
#if NOXTLS_FEATURE_AES_128 && NOXTLS_FEATURE_AES_OFB
    {"aes-128-ofb", ENC_KIND_AES_STREAM, NOXTLS_AES_128_BIT, NOXTLS_AES_OFB, 16U, 16U},
#endif
#if NOXTLS_FEATURE_AES_192 && NOXTLS_FEATURE_AES_OFB
    {"aes-192-ofb", ENC_KIND_AES_STREAM, NOXTLS_AES_192_BIT, NOXTLS_AES_OFB, 24U, 16U},
#endif
#if NOXTLS_FEATURE_AES_256 && NOXTLS_FEATURE_AES_OFB
    {"aes-256-ofb", ENC_KIND_AES_STREAM, NOXTLS_AES_256_BIT, NOXTLS_AES_OFB, 32U, 16U},
#endif
#if NOXTLS_FEATURE_AES_128 && NOXTLS_FEATURE_AES_GCM
    {"aes-128-gcm", ENC_KIND_AES_GCM, NOXTLS_AES_128_BIT, NOXTLS_AES_GCM, 16U, ENC_GCM_NONCE_LEN},
#endif
#if NOXTLS_FEATURE_AES_192 && NOXTLS_FEATURE_AES_GCM
    {"aes-192-gcm", ENC_KIND_AES_GCM, NOXTLS_AES_192_BIT, NOXTLS_AES_GCM, 24U, ENC_GCM_NONCE_LEN},
#endif
#if NOXTLS_FEATURE_AES_256 && NOXTLS_FEATURE_AES_GCM
    {"aes-256-gcm", ENC_KIND_AES_GCM, NOXTLS_AES_256_BIT, NOXTLS_AES_GCM, 32U, ENC_GCM_NONCE_LEN},
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
    {"chacha20-poly1305", ENC_KIND_CHACHA20_POLY1305, NOXTLS_AES_256_BIT, NOXTLS_AES_GCM, 32U, ENC_GCM_NONCE_LEN},
#endif
};

static const cipher_spec_t *find_cipher_by_name(const char *name)
{
    size_t i;
    const char *p = name;

    if((name == NULL) || (name[0] == '\0')) {
        return NULL;
    }
    if((p[0] == '-') && (p[1] != '\0')) {
        p++;
    }
    for(i = 0U; i < (sizeof(k_ciphers) / sizeof(k_ciphers[0])); i += 1U) {
        if(strcasecmp(p, k_ciphers[i].name) == 0) {
            return &k_ciphers[i];
        }
    }
    return NULL;
}

static const cipher_spec_t *find_legacy_cipher(const char *bits_str, const char *mode_str)
{
    char full[32];
    const char *m = mode_str;

    if(bits_str == NULL) {
        return NULL;
    }
    if((strcmp(bits_str, "128") != 0) &&
       (strcmp(bits_str, "192") != 0) &&
       (strcmp(bits_str, "256") != 0)) {
        return NULL;
    }
    if(m == NULL) {
        /* Pick first available mode for this key size without assuming ECB is enabled. */
        static const char *const fallback_modes[] = {"ecb", "cbc", "ctr", "gcm", "cfb", "ofb"};
        size_t i;
        for(i = 0U; i < (sizeof(fallback_modes) / sizeof(fallback_modes[0])); i += 1U) {
            const cipher_spec_t *c;
            (void)snprintf(full, sizeof(full), "aes-%s-%s", bits_str, fallback_modes[i]);
            c = find_cipher_by_name(full);
            if(c != NULL) {
                return c;
            }
        }
        return NULL;
    }

    (void)snprintf(full, sizeof(full), "aes-%s-%s", bits_str, m);
    return find_cipher_by_name(full);
}

/**
 * @internal
 * @brief Parse u32 strict.
 * @param s Parameter.
 * @param out Parameter.
 * @return Status code or result value.
 */
static int parse_u32_strict(const char *s, uint32_t *out)
{
    char *end = NULL;
    unsigned long v;
    if((s == NULL) || (s[0] == '\0') || (s[0] == '-') || (out == NULL)) {
        return -1;
    }
    errno = 0;
    v = strtoul(s, &end, 0);
    if((errno != 0) || (end == s) || (*end != '\0') || (v > (unsigned long)UINT32_MAX)) {
        return -1;
    }
    *out = (uint32_t)v;
    return 0;
}

/**
 * @internal
 * @brief Parse offset value.
 * @param value Parameter.
 * @param offset Parameter.
 * @return Status code or result value.
 */
static int parse_offset_value(const char *value, size_t *offset)
{
    char *endptr = NULL;
    unsigned long long parsed;
    if((value == NULL) || (offset == NULL) || (value[0] == '\0') || (value[0] == '-')) {
        return -1;
    }
    errno = 0;
    parsed = strtoull(value, &endptr, 0);
    if((errno != 0) || (endptr == value) || (*endptr != '\0')) {
        return -1;
    }
    *offset = (size_t)parsed;
    return 0;
}

/**
 * @internal
 * @brief Parse hex alloc.
 * @param hex Parameter.
 * @param out Parameter.
 * @param out_len Parameter.
 * @return Status code or result value.
 */
static int parse_hex_alloc(const char *hex, uint8_t **out, uint32_t *out_len)
{
    size_t hex_len;
    uint8_t *buf;
    int parsed;

    if((hex == NULL) || (out == NULL) || (out_len == NULL)) {
        return -1;
    }
    hex_len = strlen(hex);
    if(((hex_len % 2U) != 0U) || ((hex_len / 2U) > (size_t)UINT32_MAX)) {
        return -1;
    }
    buf = (uint8_t *)malloc((hex_len / 2U == 0U) ? 1U : (hex_len / 2U));
    if(buf == NULL) {
        return -1;
    }
    if(hex_len == 0U) {
        *out = buf;
        *out_len = 0U;
        return 0;
    }
    parsed = noxtls_hex_string_to_bytes((const uint8_t *)hex, buf, hex_len / 2U);
    if((parsed < 0) || ((size_t)parsed != (hex_len / 2U))) {
        free(buf);
        return -1;
    }
    *out = buf;
    *out_len = (uint32_t)parsed;
    return 0;
}

/**
 * @internal
 * @brief Read stream all.
 * @param fp Parameter.
 * @param out Parameter.
 * @param out_len Parameter.
 * @return Status code or result value.
 */
static int read_stream_all(FILE *fp, uint8_t **out, uint32_t *out_len)
{
    size_t cap = 4096U;
    size_t len = 0U;
    uint8_t *buf = (uint8_t *)malloc(cap);

    if(buf == NULL) {
        return -1;
    }
    for(;;) {
        size_t got;
        if((cap - len) < 4096U) {
            size_t new_cap = cap * 2U;
            uint8_t *tmp;
            if((new_cap < cap) || (new_cap > (size_t)UINT32_MAX)) {
                noxtls_secure_zero(buf, len);
                free(buf);
                return -1;
            }
            tmp = (uint8_t *)realloc(buf, new_cap);
            if(tmp == NULL) {
                noxtls_secure_zero(buf, len);
                free(buf);
                return -1;
            }
            buf = tmp;
            cap = new_cap;
        }
        got = fread(buf + len, 1U, 4096U, fp);
        len += got;
        if(got < 4096U) {
            if(ferror(fp) != 0) {
                noxtls_secure_zero(buf, len);
                free(buf);
                return -1;
            }
            break;
        }
    }
    *out = buf;
    *out_len = (uint32_t)len;
    return 0;
}

/**
 * @internal
 * @brief Write all or b64.
 * @param fp Parameter.
 * @param data Parameter.
 * @param len Parameter.
 * @param use_b64 Parameter.
 * @param single_line Parameter.
 * @return Status code or result value.
 */
static int write_all_or_b64(FILE *fp, const uint8_t *data, uint32_t len, int use_b64, int single_line)
{
    if(use_b64 == 0) {
        if((len > 0U) && (fwrite(data, 1U, (size_t)len, fp) != (size_t)len)) {
            return -1;
        }
        return 0;
    }
    if(len == 0U) {
        return 0;
    }
    if(len > BASE64_MAX_ENCODE_INPUT_LEN) {
        return -1;
    }
    {
        uint32_t b64_cap = (((len + 2U) / 3U) * 4U) + 1U;
        uint8_t *b64 = (uint8_t *)malloc((size_t)b64_cap);
        int32_t b64_len;
        uint32_t pos = 0U;

        if(b64 == NULL) {
            return -1;
        }
        b64_len = noxtls_base64_encode_ex(data, len, b64, b64_cap);
        if(b64_len < 0) {
            free(b64);
            return -1;
        }
        if(single_line != 0) {
            if((fwrite(b64, 1U, (size_t)b64_len, fp) != (size_t)b64_len) ||
               (fputc('\n', fp) == EOF)) {
                free(b64);
                return -1;
            }
        } else {
            while(pos < (uint32_t)b64_len) {
                uint32_t chunk = (uint32_t)b64_len - pos;
                if(chunk > ENC_B64_WRAP) {
                    chunk = ENC_B64_WRAP;
                }
                if((fwrite(b64 + pos, 1U, (size_t)chunk, fp) != (size_t)chunk) ||
                   (fputc('\n', fp) == EOF)) {
                    free(b64);
                    return -1;
                }
                pos += chunk;
            }
        }
        free(b64);
    }
    return 0;
}

/**
 * @internal
 * @brief Decode b64 buffer.
 * @param in Parameter.
 * @param in_len Parameter.
 * @param out Parameter.
 * @param out_len Parameter.
 * @return Status code or result value.
 */
static int decode_b64_buffer(const uint8_t *in, uint32_t in_len, uint8_t **out, uint32_t *out_len)
{
    uint32_t cap = (((in_len + 3U) / 4U) * 3U) + 4U;
    uint8_t *buf = (uint8_t *)malloc((size_t)cap);
    int32_t dec_len;

    if(buf == NULL) {
        return -1;
    }
    dec_len = noxtls_base64_decode_ex(in, in_len, buf, cap);
    if(dec_len < 0) {
        free(buf);
        return -1;
    }
    *out = buf;
    *out_len = (uint32_t)dec_len;
    return 0;
}

/**
 * @internal
 * @brief Print hex output.
 * @param bytes Parameter.
 * @param len Parameter.
 * @return Status code or result value.
 */
static int print_hex_output(const uint8_t *bytes, uint32_t len)
{
    static const char hex_chars[] = "0123456789abcdef";
    uint32_t i;
    for(i = 0U; i < len; i += 1U) {
        (void)fputc(hex_chars[(bytes[i] >> 4U) & 0x0FU], stdout);
        (void)fputc(hex_chars[bytes[i] & 0x0FU], stdout);
    }
    (void)fputc('\n', stdout);
    return 0;
}

/**
 * @internal
 * @brief Join text args.
 * @param start_idx Parameter.
 * @param argc Parameter.
 * @param argv Parameter.
 * @param out Parameter.
 * @param out_len Parameter.
 * @return Status code or result value.
 */
static int join_text_args(int start_idx, int argc, uint8_t **argv, uint8_t **out, uint32_t *out_len)
{
    size_t total_len = 0U;
    uint8_t *buf;
    int i;

    for(i = start_idx; i < argc; i++) {
        total_len += strlen((const char *)argv[i]);
        if(i < (argc - 1)) {
            total_len += 1U;
        }
    }
    if(total_len > (size_t)UINT32_MAX) {
        return -1;
    }
    buf = (uint8_t *)malloc((total_len == 0U) ? 1U : total_len);
    if(buf == NULL) {
        return -1;
    }
    total_len = 0U;
    for(i = start_idx; i < argc; i++) {
        size_t alen = strlen((const char *)argv[i]);
        memcpy(buf + total_len, argv[i], alen);
        total_len += alen;
        if(i < (argc - 1)) {
            buf[total_len++] = (uint8_t)' ';
        }
    }
    *out = buf;
    *out_len = (uint32_t)total_len;
    return 0;
}

#if NOXTLS_FEATURE_PBKDF2
/**
 * @internal
 * @brief Parse pbkdf2 md.
 * @param name Parameter.
 * @param algo Parameter.
 * @return Status code or result value.
 */
static int parse_pbkdf2_md(const char *name, noxtls_hash_algos_t *algo)
{
    if((name == NULL) || (algo == NULL)) {
        return -1;
    }
#if NOXTLS_FEATURE_SHA256
    if((strcasecmp(name, "sha256") == 0) || (strcasecmp(name, "sha-256") == 0)) {
        *algo = NOXTLS_HASH_SHA_256;
        return 0;
    }
#endif
#if NOXTLS_FEATURE_SHA224
    if((strcasecmp(name, "sha224") == 0) || (strcasecmp(name, "sha-224") == 0)) {
        *algo = NOXTLS_HASH_SHA_224;
        return 0;
    }
#endif
#if NOXTLS_FEATURE_SHA384
    if((strcasecmp(name, "sha384") == 0) || (strcasecmp(name, "sha-384") == 0)) {
        *algo = NOXTLS_HASH_SHA_384;
        return 0;
    }
#endif
#if NOXTLS_FEATURE_SHA512
    if((strcasecmp(name, "sha512") == 0) || (strcasecmp(name, "sha-512") == 0)) {
        *algo = NOXTLS_HASH_SHA_512;
        return 0;
    }
#endif
#if NOXTLS_FEATURE_SHA1
    if((strcasecmp(name, "sha1") == 0) || (strcasecmp(name, "sha-1") == 0)) {
        *algo = NOXTLS_HASH_SHA1;
        return 0;
    }
#endif
    return -1;
}

/**
 * @internal
 * @brief Resolve passphrase.
 * @param pass_spec Parameter.
 * @param pass_out Parameter.
 * @param pass_len Parameter.
 * @return Status code or result value.
 */
static int resolve_passphrase(const char *pass_spec, uint8_t **pass_out, uint32_t *pass_len)
{
    if((pass_spec == NULL) || (pass_out == NULL) || (pass_len == NULL)) {
        return -1;
    }
    if(strncmp(pass_spec, "pass:", 5U) == 0) {
        const char *pw = pass_spec + 5U;
        size_t len = strlen(pw);
        uint8_t *buf = (uint8_t *)malloc((len == 0U) ? 1U : len);
        if(buf == NULL) {
            return -1;
        }
        if(len > 0U) {
            memcpy(buf, pw, len);
        }
        *pass_out = buf;
        *pass_len = (uint32_t)len;
        return 0;
    }
    if(strncmp(pass_spec, "env:", 4U) == 0) {
        const char *val = getenv(pass_spec + 4U);
        size_t len;
        uint8_t *buf;
        if(val == NULL) {
            fprintf(stderr, "Error: environment variable '%s' not set\n", pass_spec + 4U);
            return -1;
        }
        len = strlen(val);
        buf = (uint8_t *)malloc((len == 0U) ? 1U : len);
        if(buf == NULL) {
            return -1;
        }
        if(len > 0U) {
            memcpy(buf, val, len);
        }
        *pass_out = buf;
        *pass_len = (uint32_t)len;
        return 0;
    }
    if(strncmp(pass_spec, "file:", 5U) == 0) {
        FILE *fp = fopen(pass_spec + 5U, "rb");
        char line[1024];
        size_t len;
        uint8_t *buf;
        if(fp == NULL) {
            fprintf(stderr, "Error: cannot open password file '%s'\n", pass_spec + 5U);
            return -1;
        }
        if(fgets(line, (int)sizeof(line), fp) == NULL) {
            line[0] = '\0';
        }
        (void)fclose(fp);
        len = strlen(line);
        while((len > 0U) && ((line[len - 1U] == '\n') || (line[len - 1U] == '\r'))) {
            len -= 1U;
        }
        buf = (uint8_t *)malloc((len == 0U) ? 1U : len);
        if(buf == NULL) {
            noxtls_secure_zero(line, sizeof(line));
            return -1;
        }
        if(len > 0U) {
            memcpy(buf, line, len);
        }
        noxtls_secure_zero(line, sizeof(line));
        *pass_out = buf;
        *pass_len = (uint32_t)len;
        return 0;
    }
    fprintf(stderr, "Error: unsupported -pass format '%s' (use pass:<pw>, env:<VAR>, or file:<path>)\n", pass_spec);
    return -1;
}
#endif

/**
 * @internal
 * @brief Pkcs7 unpad ct.
 * @param buf Parameter.
 * @param len Parameter.
 * @param out_len Parameter.
 * @return Status code or result value.
 */
static int pkcs7_unpad_ct(uint8_t *buf, uint32_t len, uint32_t *out_len)
{
    uint8_t pad;
    uint32_t i;
    uint32_t bad = 0U;

    if((buf == NULL) || (out_len == NULL) || (len < NOXTLS_AES_BLOCK_LENGTH) ||
       ((len % NOXTLS_AES_BLOCK_LENGTH) != 0U)) {
        return -1;
    }
    pad = buf[len - 1U];
    bad |= (uint32_t)(pad == 0U);
    bad |= (uint32_t)(pad > NOXTLS_AES_BLOCK_LENGTH);
    for(i = 0U; i < NOXTLS_AES_BLOCK_LENGTH; i += 1U) {
        uint8_t expected_mask = (i < (uint32_t)pad) ? 0xFFU : 0x00U;
        uint8_t diff = (uint8_t)(buf[len - 1U - i] ^ pad) & expected_mask;
        bad |= (uint32_t)diff;
    }
    if(bad != 0U) {
        noxtls_secure_zero(buf, (size_t)len);
        *out_len = 0U;
        return -1;
    }
    *out_len = len - (uint32_t)pad;
    return 0;
}

static int run_cipher_op(
    noxtls_aes_operation_t operation,
    const cipher_spec_t *cipher,
    const uint8_t *key,
    const uint8_t *iv,
    const uint8_t *aad,
    uint32_t aad_len,
    const uint8_t *explicit_tag,
    int has_explicit_tag,
    int nopad,
    const uint8_t *input,
    uint32_t input_len,
    uint8_t **output,
    uint32_t *output_len)
{
    noxtls_return_t rc;

#if NOXTLS_FEATURE_AES_GCM
    if(cipher->kind == ENC_KIND_AES_GCM) {
        if(operation == NOXTLS_AES_OP_ENCRYPT) {
            uint8_t *out_buf;
            if(input_len > (UINT32_MAX - ENC_AEAD_TAG_LEN)) {
                return -1;
            }
            out_buf = (uint8_t *)malloc((size_t)input_len + ENC_AEAD_TAG_LEN);
            if(out_buf == NULL) {
                return -1;
            }
            rc = noxtls_aes_gcm_encrypt(key, cipher->aes_type, iv, aad, aad_len,
                                        input, input_len, out_buf, out_buf + input_len);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                noxtls_secure_zero(out_buf, (size_t)input_len + ENC_AEAD_TAG_LEN);
                free(out_buf);
                return -1;
            }
            *output = out_buf;
            *output_len = input_len + ENC_AEAD_TAG_LEN;
            return 0;
        } else {
            const uint8_t *tag_ptr;
            uint32_t ct_len;
            uint8_t *pt_buf;
            if(has_explicit_tag != 0) {
                tag_ptr = explicit_tag;
                ct_len = input_len;
            } else {
                if(input_len < ENC_AEAD_TAG_LEN) {
                    fprintf(stderr, "Error: GCM ciphertext shorter than 16-byte tag\n");
                    return -1;
                }
                ct_len = input_len - ENC_AEAD_TAG_LEN;
                tag_ptr = input + ct_len;
            }
            pt_buf = (uint8_t *)malloc((ct_len == 0U) ? 1U : (size_t)ct_len);
            if(pt_buf == NULL) {
                return -1;
            }
            rc = noxtls_aes_gcm_decrypt(key, cipher->aes_type, iv, aad, aad_len,
                                        input, ct_len, tag_ptr, pt_buf);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                fprintf(stderr, "Error: AES-GCM authentication failed\n");
                noxtls_secure_zero(pt_buf, (ct_len == 0U) ? 1U : (size_t)ct_len);
                free(pt_buf);
                return -1;
            }
            *output = pt_buf;
            *output_len = ct_len;
            return 0;
        }
    }
#endif

#if NOXTLS_FEATURE_CHACHA20_POLY1305
    if(cipher->kind == ENC_KIND_CHACHA20_POLY1305) {
        if(operation == NOXTLS_AES_OP_ENCRYPT) {
            uint8_t *out_buf;
            if(input_len > (UINT32_MAX - ENC_AEAD_TAG_LEN)) {
                return -1;
            }
            out_buf = (uint8_t *)malloc((size_t)input_len + ENC_AEAD_TAG_LEN);
            if(out_buf == NULL) {
                return -1;
            }
            rc = noxtls_chacha20_poly1305_encrypt(key, iv, aad, aad_len,
                                                  input, input_len, out_buf, out_buf + input_len);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                noxtls_secure_zero(out_buf, (size_t)input_len + ENC_AEAD_TAG_LEN);
                free(out_buf);
                return -1;
            }
            *output = out_buf;
            *output_len = input_len + ENC_AEAD_TAG_LEN;
            return 0;
        } else {
            const uint8_t *tag_ptr;
            uint32_t ct_len;
            uint8_t *pt_buf;
            if(has_explicit_tag != 0) {
                tag_ptr = explicit_tag;
                ct_len = input_len;
            } else {
                if(input_len < ENC_AEAD_TAG_LEN) {
                    fprintf(stderr, "Error: ChaCha20-Poly1305 ciphertext shorter than 16-byte tag\n");
                    return -1;
                }
                ct_len = input_len - ENC_AEAD_TAG_LEN;
                tag_ptr = input + ct_len;
            }
            pt_buf = (uint8_t *)malloc((ct_len == 0U) ? 1U : (size_t)ct_len);
            if(pt_buf == NULL) {
                return -1;
            }
            rc = noxtls_chacha20_poly1305_decrypt(key, iv, aad, aad_len,
                                                  input, ct_len, tag_ptr, pt_buf);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                fprintf(stderr, "Error: ChaCha20-Poly1305 authentication failed\n");
                noxtls_secure_zero(pt_buf, (ct_len == 0U) ? 1U : (size_t)ct_len);
                free(pt_buf);
                return -1;
            }
            *output = pt_buf;
            *output_len = ct_len;
            return 0;
        }
    }
#endif

    /* Block modes (CBC / ECB) with optional PKCS#7 padding. */
    if((cipher->kind == ENC_KIND_AES_BLOCK) && (nopad == 0)) {
        if(operation == NOXTLS_AES_OP_ENCRYPT) {
            uint32_t pad_len = NOXTLS_AES_BLOCK_LENGTH - (input_len % NOXTLS_AES_BLOCK_LENGTH);
            uint32_t padded_len;
            uint8_t *out_buf;

            if(input_len > (UINT32_MAX - NOXTLS_AES_BLOCK_LENGTH)) {
                return -1;
            }
            padded_len = input_len + pad_len;
            out_buf = (uint8_t *)malloc((size_t)padded_len);
            if(out_buf == NULL) {
                return -1;
            }

#if NOXTLS_FEATURE_AES_CBC && NOXTLS_FEATURE_AES_CBC_PKCS7
            if(cipher->aes_mode == NOXTLS_AES_CBC) {
                uint32_t written = 0U;
                rc = noxtls_aes_encrypt_cbc_pkcs7(key, cipher->aes_type, iv,
                                                  input, input_len,
                                                  out_buf, padded_len, &written);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    noxtls_secure_zero(out_buf, (size_t)padded_len);
                    free(out_buf);
                    return -1;
                }
                *output = out_buf;
                *output_len = written;
                return 0;
            }
#endif
            {
                uint8_t *padded = (uint8_t *)malloc((size_t)padded_len);
                if(padded == NULL) {
                    free(out_buf);
                    return -1;
                }
                if(input_len > 0U) {
                    memcpy(padded, input, (size_t)input_len);
                }
                memset(padded + input_len, (int)pad_len, (size_t)pad_len);
                if(cipher->aes_mode == NOXTLS_AES_CBC) {
                    rc = noxtls_aes_encrypt_cbc(key, padded, padded_len, iv, out_buf, cipher->aes_type);
                } else {
                    rc = noxtls_aes_encrypt_ecb(key, padded, padded_len, NULL, out_buf, cipher->aes_type);
                }
                noxtls_secure_zero(padded, (size_t)padded_len);
                free(padded);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    noxtls_secure_zero(out_buf, (size_t)padded_len);
                    free(out_buf);
                    return -1;
                }
                *output = out_buf;
                *output_len = padded_len;
                return 0;
            }
        } else {
            uint8_t *out_buf;
            uint32_t pt_len = 0U;

            if((input_len == 0U) || ((input_len % NOXTLS_AES_BLOCK_LENGTH) != 0U)) {
                fprintf(stderr, "Error: ciphertext length must be a non-zero multiple of 16 bytes\n");
                return -1;
            }
            out_buf = (uint8_t *)malloc((size_t)input_len);
            if(out_buf == NULL) {
                return -1;
            }

#if NOXTLS_FEATURE_AES_CBC && NOXTLS_FEATURE_AES_CBC_PKCS7
            if(cipher->aes_mode == NOXTLS_AES_CBC) {
                rc = noxtls_aes_decrypt_cbc_pkcs7(key, cipher->aes_type, iv,
                                                  input, input_len,
                                                  out_buf, input_len, &pt_len);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    fprintf(stderr, "Error: bad decrypt (invalid PKCS#7 padding or wrong key)\n");
                    noxtls_secure_zero(out_buf, (size_t)input_len);
                    free(out_buf);
                    return -1;
                }
                *output = out_buf;
                *output_len = pt_len;
                return 0;
            }
#endif
            if(cipher->aes_mode == NOXTLS_AES_CBC) {
                rc = noxtls_aes_decrypt_cbc(key, input, input_len, iv, out_buf, cipher->aes_type);
            } else {
                rc = noxtls_aes_decrypt_ecb(key, input, input_len, NULL, out_buf, cipher->aes_type);
            }
            if(rc != NOXTLS_RETURN_SUCCESS) {
                noxtls_secure_zero(out_buf, (size_t)input_len);
                free(out_buf);
                return -1;
            }
            if(pkcs7_unpad_ct(out_buf, input_len, &pt_len) != 0) {
                fprintf(stderr, "Error: bad decrypt (invalid PKCS#7 padding or wrong key)\n");
                free(out_buf);
                return -1;
            }
            *output = out_buf;
            *output_len = pt_len;
            return 0;
        }
    }

    /* Stream modes (CTR/CFB/OFB) or -nopad block modes via streaming AES context. */
    {
        noxtls_aes_context_t ctx;
        uint8_t *result;
        uint32_t update_len = 0U;
        uint32_t final_len = 0U;

        if((cipher->kind == ENC_KIND_AES_BLOCK) && ((input_len % NOXTLS_AES_BLOCK_LENGTH) != 0U)) {
            fprintf(stderr, "Error: -nopad requires input length to be a multiple of 16 bytes\n");
            return -1;
        }
        if(input_len > (UINT32_MAX - NOXTLS_AES_BLOCK_LENGTH)) {
            return -1;
        }
        result = (uint8_t *)malloc((size_t)input_len + NOXTLS_AES_BLOCK_LENGTH);
        if(result == NULL) {
            return -1;
        }
        rc = noxtls_aes_init(&ctx, key, iv, cipher->aes_type, cipher->aes_mode, operation);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_aes_update(&ctx, input, input_len, result, &update_len);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_aes_final(&ctx, result + update_len, &final_len);
        } else {
            noxtls_aes_free(&ctx);
        }
        if(rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(result, (size_t)input_len + NOXTLS_AES_BLOCK_LENGTH);
            free(result);
            return -1;
        }
        *output = result;
        *output_len = update_len + final_len;
        return 0;
    }
}

/**
 * @brief Print encryption usage.
 * @param command Parameter.
 */
void print_encryption_usage(const uint8_t *command)
{
    size_t i;
    size_t displayed = 0U;
    const char *cmd = (command != NULL) ? (const char *)command : "enc";

    printf("usage: noxtls %s -<cipher> [options]\n", cmd);
    printf("       noxtls %s <128|192|256> -m <mode> [options] [text...]\n\n", cmd);
    printf("Options:\n");
    printf("  -e                 Encrypt (default for 'enc')\n");
    printf("  -d                 Decrypt (default for 'dec')\n");
    printf("  -k, -K <hex>       Cipher key in hexadecimal\n");
    printf("  -i, -iv <hex>      IV (16B) or AEAD nonce (12B) in hexadecimal\n");
    printf("  -m <mode>          Mode when using 128/192/256: ecb, cbc, ctr, cfb, ofb, gcm\n");
    printf("  -in, -f <file>     Input file (use '-' or omit for stdin)\n");
    printf("  -out, -o <file>    Output file (use '-' or omit for stdout)\n");
    printf("  -s <offset>        Start reading input file at byte offset\n");
    printf("  -a, -base64        Base64 encode output (enc) / decode input (dec)\n");
    printf("  -A                 Single-line Base64 output when used with -a\n");
    printf("  -nopad             Disable PKCS#7 padding for CBC/ECB modes\n");
    printf("  --aad <text|hex:H> AEAD associated data (or --aad-hex <hex>)\n");
    printf("  --tag <hex>        Explicit 16-byte AEAD tag on decrypt (default: last 16B)\n");
    printf("  -pbkdf2            OpenSSL PBKDF2 key+IV derivation with Salted__ header\n");
    printf("  -pass <arg>        Password source: pass:<pw>, env:<VAR>, file:<path>\n");
    printf("  -iter <N>          PBKDF2 iteration count (default: 10000)\n");
    printf("  -md <hash>         PBKDF2 digest: sha256 (default), sha1, sha224, sha384, sha512\n");
    printf("  -S <hex>           Explicit 8-byte salt in hex for -pbkdf2\n");
    printf("  -nosalt            Disable Salted__ header with -pbkdf2\n");
    printf("  -h, -hex           After cipher: interpret positional input as hex\n");
    printf("  --help             Show this help\n\n");

    printf("Supported ciphers:\n");
    for(i = 0U; i < (sizeof(k_ciphers) / sizeof(k_ciphers[0])); i += 1U) {
        printf("  %-20s%s", k_ciphers[i].name, (((displayed + 1U) % 3U) == 0U) ? "\n" : "");
        displayed += 1U;
    }
    if((displayed % 3U) != 0U) {
        printf("\n");
    }

    printf("\nExamples:\n");
    printf("  noxtls enc -aes-256-cbc -pbkdf2 -pass pass:secret -in plain.txt -out cipher.bin\n");
    printf("  noxtls dec -aes-256-cbc -pbkdf2 -pass pass:secret -in cipher.bin\n");
    printf("  noxtls enc aes-256-gcm -k <64-hex> -i <24-hex> --aad header \"hello\"\n");
    printf("  noxtls enc chacha20-poly1305 -k <64-hex> -i <24-hex> -in a.bin -out a.enc\n\n");
}

/**
 * @internal
 * @brief Run cipher command.
 * @param default_op Parameter.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
static int run_cipher_command(noxtls_aes_operation_t default_op, int argc, uint8_t **argv)
{
    noxtls_aes_operation_t operation = default_op;
    const char *cmd_name = (default_op == NOXTLS_AES_OP_ENCRYPT) ? "enc" : "dec";
    const cipher_spec_t *cipher = NULL;
    const char *legacy_bits = NULL;
    const char *legacy_mode = NULL;
    const char *input_file_path = NULL;
    const char *output_file_path = NULL;
    size_t file_offset = 0U;
    int offset_set = 0;
    int use_base64 = 0;
    int single_line_b64 = 0;
    int nopad = 0;
    int input_is_hex = 0;
    int use_pbkdf2 = 0;
    int nosalt = 0;
    const char *pass_spec = NULL;
    const char *md_name = "sha256";
    uint32_t pbkdf2_iter = ENC_PBKDF2_DEF_ITER;
    uint8_t *explicit_salt = NULL;
    uint32_t explicit_salt_len = 0U;
    uint8_t *key = NULL;
    uint32_t key_len = 0U;
    uint8_t *iv = NULL;
    uint32_t iv_len = 0U;
    uint8_t *aad = NULL;
    uint32_t aad_len = 0U;
    uint8_t *explicit_tag = NULL;
    uint32_t explicit_tag_len = 0U;
    uint8_t *raw_input = NULL;
    uint32_t raw_input_len = 0U;
    uint8_t *work_input = NULL;
    uint32_t work_input_len = 0U;
    uint8_t *cipher_out = NULL;
    uint32_t cipher_out_len = 0U;
    uint8_t *final_out = NULL;
    uint32_t final_out_len = 0U;
    int data_start_idx = -1;
    int arg_idx = 0;
    int binary_stdout_mode = 0;
    int rc = 1;

    if((argc <= 0) || (argv == NULL) || (argv[0] == NULL) ||
       (strcmp((const char *)argv[0], "-h") == 0) ||
       (strcmp((const char *)argv[0], "--help") == 0) ||
       (strcmp((const char *)argv[0], "help") == 0)) {
        print_encryption_usage((const uint8_t *)cmd_name);
        return 0;
    }

    while(arg_idx < argc) {
        const char *arg = (const char *)argv[arg_idx];

        if(strcmp(arg, "--help") == 0) {
            print_encryption_usage((const uint8_t *)cmd_name);
            rc = 0;
            goto cleanup;
        }
        if((cipher == NULL) && (legacy_bits == NULL)) {
            const cipher_spec_t *found = find_cipher_by_name(arg);
            if(found != NULL) {
                cipher = found;
                arg_idx++;
                continue;
            }
            if((strcmp(arg, "128") == 0) || (strcmp(arg, "192") == 0) || (strcmp(arg, "256") == 0)) {
                legacy_bits = arg;
                arg_idx++;
                continue;
            }
        }

        if(arg[0] != '-') {
            data_start_idx = arg_idx;
            break;
        }

        if(strcmp(arg, "-e") == 0) {
            operation = NOXTLS_AES_OP_ENCRYPT;
            arg_idx++;
        } else if(strcmp(arg, "-d") == 0) {
            operation = NOXTLS_AES_OP_DECRYPT;
            arg_idx++;
        } else if((strcmp(arg, "-h") == 0) || (strcmp(arg, "-hex") == 0)) {
            input_is_hex = 1;
            arg_idx++;
        } else if((strcmp(arg, "-a") == 0) || (strcmp(arg, "-base64") == 0)) {
            use_base64 = 1;
            arg_idx++;
        } else if(strcmp(arg, "-A") == 0) {
            single_line_b64 = 1;
            arg_idx++;
        } else if(strcmp(arg, "-nopad") == 0) {
            nopad = 1;
            arg_idx++;
        } else if(strcmp(arg, "-pbkdf2") == 0) {
            use_pbkdf2 = 1;
            arg_idx++;
        } else if(strcmp(arg, "-nosalt") == 0) {
            nosalt = 1;
            arg_idx++;
        } else if(strcmp(arg, "-salt") == 0) {
            nosalt = 0;
            arg_idx++;
        } else if((strcmp(arg, "-k") == 0) || (strcmp(arg, "-K") == 0)) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: %s requires a hex key\n", arg);
                goto cleanup;
            }
            if(key != NULL) {
                noxtls_secure_zero(key, (size_t)key_len);
                free(key);
                key = NULL;
            }
            if(parse_hex_alloc((const char *)argv[arg_idx + 1], &key, &key_len) != 0) {
                fprintf(stderr, "Error: invalid hex key\n");
                goto cleanup;
            }
            arg_idx += 2;
        } else if((strcmp(arg, "-i") == 0) || (strcmp(arg, "-iv") == 0)) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: %s requires a hex IV/nonce\n", arg);
                goto cleanup;
            }
            if(iv != NULL) {
                noxtls_secure_zero(iv, (size_t)iv_len);
                free(iv);
                iv = NULL;
            }
            if(parse_hex_alloc((const char *)argv[arg_idx + 1], &iv, &iv_len) != 0) {
                fprintf(stderr, "Error: invalid hex IV/nonce\n");
                goto cleanup;
            }
            arg_idx += 2;
        } else if(strcmp(arg, "-m") == 0) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: -m requires a cipher mode\n");
                goto cleanup;
            }
            legacy_mode = (const char *)argv[arg_idx + 1];
            arg_idx += 2;
        } else if((strcmp(arg, "-f") == 0) || (strcmp(arg, "-in") == 0)) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: %s requires an input file path\n", arg);
                goto cleanup;
            }
            input_file_path = (const char *)argv[arg_idx + 1];
            arg_idx += 2;
        } else if((strcmp(arg, "-o") == 0) || (strcmp(arg, "-out") == 0)) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: %s requires an output file path\n", arg);
                goto cleanup;
            }
            output_file_path = (const char *)argv[arg_idx + 1];
            arg_idx += 2;
        } else if(strcmp(arg, "-s") == 0) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: -s requires an offset value\n");
                goto cleanup;
            }
            if(parse_offset_value((const char *)argv[arg_idx + 1], &file_offset) != 0) {
                fprintf(stderr, "Error: invalid offset '%s'\n", (const char *)argv[arg_idx + 1]);
                goto cleanup;
            }
            offset_set = 1;
            arg_idx += 2;
        } else if(strcmp(arg, "--aad") == 0) {
            const char *val;
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: --aad requires a value\n");
                goto cleanup;
            }
            val = (const char *)argv[arg_idx + 1];
            free(aad);
            aad = NULL;
            aad_len = 0U;
            if(strncmp(val, "hex:", 4U) == 0) {
                if(parse_hex_alloc(val + 4U, &aad, &aad_len) != 0) {
                    fprintf(stderr, "Error: invalid hex AAD\n");
                    goto cleanup;
                }
            } else {
                size_t alen = strlen(val);
                aad = (uint8_t *)malloc((alen == 0U) ? 1U : alen);
                if(aad == NULL) {
                    goto cleanup;
                }
                if(alen > 0U) {
                    memcpy(aad, val, alen);
                }
                aad_len = (uint32_t)alen;
            }
            arg_idx += 2;
        } else if(strcmp(arg, "--aad-hex") == 0) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: --aad-hex requires a hex value\n");
                goto cleanup;
            }
            free(aad);
            aad = NULL;
            aad_len = 0U;
            if(parse_hex_alloc((const char *)argv[arg_idx + 1], &aad, &aad_len) != 0) {
                fprintf(stderr, "Error: invalid hex AAD\n");
                goto cleanup;
            }
            arg_idx += 2;
        } else if(strcmp(arg, "--tag") == 0) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: --tag requires a 16-byte hex tag\n");
                goto cleanup;
            }
            free(explicit_tag);
            explicit_tag = NULL;
            explicit_tag_len = 0U;
            if((parse_hex_alloc((const char *)argv[arg_idx + 1], &explicit_tag, &explicit_tag_len) != 0) ||
               (explicit_tag_len != ENC_AEAD_TAG_LEN)) {
                fprintf(stderr, "Error: --tag must be 16 bytes (32 hex chars)\n");
                goto cleanup;
            }
            arg_idx += 2;
        } else if(strcmp(arg, "-pass") == 0) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: -pass requires a password argument\n");
                goto cleanup;
            }
            pass_spec = (const char *)argv[arg_idx + 1];
            arg_idx += 2;
        } else if(strcmp(arg, "-iter") == 0) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: -iter requires a positive integer\n");
                goto cleanup;
            }
            if((parse_u32_strict((const char *)argv[arg_idx + 1], &pbkdf2_iter) != 0) || (pbkdf2_iter == 0U)) {
                fprintf(stderr, "Error: invalid -iter value '%s'\n", (const char *)argv[arg_idx + 1]);
                goto cleanup;
            }
            arg_idx += 2;
        } else if(strcmp(arg, "-md") == 0) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: -md requires a digest algorithm\n");
                goto cleanup;
            }
            md_name = (const char *)argv[arg_idx + 1];
            arg_idx += 2;
        } else if(strcmp(arg, "-S") == 0) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: -S requires a hex salt\n");
                goto cleanup;
            }
            free(explicit_salt);
            explicit_salt = NULL;
            explicit_salt_len = 0U;
            if(parse_hex_alloc((const char *)argv[arg_idx + 1], &explicit_salt, &explicit_salt_len) != 0) {
                fprintf(stderr, "Error: invalid hex salt\n");
                goto cleanup;
            }
            arg_idx += 2;
        } else if(strcmp(arg, "--") == 0) {
            arg_idx++;
            if(arg_idx < argc) {
                data_start_idx = arg_idx;
            }
            break;
        } else {
            fprintf(stderr, "Error: unknown option or unsupported cipher '%s'\n", arg);
            goto cleanup;
        }
    }

    if((cipher == NULL) && (legacy_bits != NULL)) {
        cipher = find_legacy_cipher(legacy_bits, legacy_mode);
        if(cipher == NULL) {
            fprintf(stderr, "Error: unsupported AES-%s mode '%s'\n",
                    legacy_bits, (legacy_mode != NULL) ? legacy_mode : "(default)");
            goto cleanup;
        }
    }
    if(cipher == NULL) {
        fprintf(stderr, "Error: missing or unsupported cipher\n");
        print_encryption_usage((const uint8_t *)cmd_name);
        goto cleanup;
    }

    /* Read input from file, positional args, or stdin. */
    if((input_file_path != NULL) && (strcmp(input_file_path, "-") != 0)) {
        FILE *ifp = fopen(input_file_path, "rb");
        if(ifp == NULL) {
            fprintf(stderr, "Error: failed to open input file '%s'\n", input_file_path);
            goto cleanup;
        }
        if(offset_set != 0) {
            if(fseek(ifp, 0L, SEEK_END) != 0) {
                (void)fclose(ifp);
                goto cleanup;
            }
            {
                long sz = ftell(ifp);
                if((sz < 0L) || (file_offset > (size_t)sz)) {
                    (void)fclose(ifp);
                    fprintf(stderr, "Error: offset %zu beyond end of file\n", file_offset);
                    goto cleanup;
                }
            }
            if(fseek(ifp, (long)file_offset, SEEK_SET) != 0) {
                (void)fclose(ifp);
                goto cleanup;
            }
        }
        if(read_stream_all(ifp, &raw_input, &raw_input_len) != 0) {
            (void)fclose(ifp);
            fprintf(stderr, "Error: failed reading input file '%s'\n", input_file_path);
            goto cleanup;
        }
        (void)fclose(ifp);
        binary_stdout_mode = 1;
    } else if((input_file_path != NULL) || (data_start_idx < 0)) {
#ifdef _WIN32
        (void)_setmode(_fileno(stdin), _O_BINARY);
#endif
        if(read_stream_all(stdin, &raw_input, &raw_input_len) != 0) {
            fprintf(stderr, "Error: failed reading from stdin\n");
            goto cleanup;
        }
        binary_stdout_mode = 1;
    } else if(input_is_hex != 0) {
        if(parse_hex_alloc((const char *)argv[data_start_idx], &raw_input, &raw_input_len) != 0) {
            fprintf(stderr, "Error: invalid hex input\n");
            goto cleanup;
        }
    } else {
        if(join_text_args(data_start_idx, argc, argv, &raw_input, &raw_input_len) != 0) {
            fprintf(stderr, "Error: failed preparing input text\n");
            goto cleanup;
        }
    }

    if((use_base64 != 0) || (use_pbkdf2 != 0) || (output_file_path != NULL)) {
        binary_stdout_mode = 1;
    }

    /* On decrypt with -a/-base64, decode Base64 input first. */
    if((operation == NOXTLS_AES_OP_DECRYPT) && (use_base64 != 0)) {
        if(decode_b64_buffer(raw_input, raw_input_len, &work_input, &work_input_len) != 0) {
            fprintf(stderr, "Error: invalid Base64 input\n");
            goto cleanup;
        }
    } else {
        work_input = raw_input;
        work_input_len = raw_input_len;
        raw_input = NULL;
        raw_input_len = 0U;
    }

    /* Handle PBKDF2 password-based key/IV derivation + Salted__ header. */
    if((use_pbkdf2 != 0) || (pass_spec != NULL)) {
#if !NOXTLS_FEATURE_PBKDF2
        (void)nosalt;
        (void)md_name;
        (void)pbkdf2_iter;
        (void)explicit_salt;
        fprintf(stderr, "Error: -pbkdf2 is not enabled in this build (rebuild with -DNOXTLS_CFG_FEATURE_PBKDF2=ON)\n");
        goto cleanup;
#else
        noxtls_hash_algos_t md_algo = NOXTLS_HASH_SHA_256;
        uint8_t *pass_bytes = NULL;
        uint32_t pass_len = 0U;
        uint8_t salt[ENC_SALT_LEN];
        uint8_t dk[64];
        uint32_t dk_len = cipher->key_len + cipher->iv_len;

        if(pass_spec == NULL) {
            fprintf(stderr, "Error: -pbkdf2 requires -pass <pass:pw|env:VAR|file:path>\n");
            goto cleanup;
        }
        if(parse_pbkdf2_md(md_name, &md_algo) != 0) {
            fprintf(stderr, "Error: unsupported PBKDF2 digest '%s'\n", md_name);
            goto cleanup;
        }
        if(dk_len > (uint32_t)sizeof(dk)) {
            fprintf(stderr, "Error: derived key/IV size exceeds limit\n");
            goto cleanup;
        }
        if(resolve_passphrase(pass_spec, &pass_bytes, &pass_len) != 0) {
            goto cleanup;
        }

        memset(salt, 0, sizeof(salt));
        if(nosalt == 0) {
            if(operation == NOXTLS_AES_OP_ENCRYPT) {
                if(explicit_salt != NULL) {
                    uint32_t copy_n = (explicit_salt_len > ENC_SALT_LEN) ? ENC_SALT_LEN : explicit_salt_len;
                    memcpy(salt, explicit_salt, (size_t)copy_n);
                } else {
                    drbg_state_t drbg;
                    static const uint8_t pers[] = "noxtls-enc-salt";
                    memset(&drbg, 0, sizeof(drbg));
                    if((drbg_instantiate(&drbg, DRBG_AES256, NULL, 0U, NULL, 0U,
                                         pers, (uint32_t)(sizeof(pers) - 1U)) != NOXTLS_RETURN_SUCCESS) ||
                       (drbg_generate(&drbg, salt, ENC_SALT_LEN * 8U, NULL, 0U) != NOXTLS_RETURN_SUCCESS)) {
                        (void)noxtls_drbg_uninstantiate(&drbg);
                        noxtls_secure_zero(pass_bytes, (size_t)pass_len);
                        free(pass_bytes);
                        fprintf(stderr, "Error: CSPRNG salt generation failed\n");
                        goto cleanup;
                    }
                    (void)noxtls_drbg_uninstantiate(&drbg);
                }
            } else {
                if((work_input_len < ENC_SALT_HEADER_LEN) ||
                   (memcmp(work_input, ENC_SALT_MAGIC, ENC_SALT_MAGIC_LEN) != 0)) {
                    noxtls_secure_zero(pass_bytes, (size_t)pass_len);
                    free(pass_bytes);
                    fprintf(stderr, "Error: missing OpenSSL 'Salted__' header\n");
                    goto cleanup;
                }
                memcpy(salt, work_input + ENC_SALT_MAGIC_LEN, ENC_SALT_LEN);
                memmove(work_input, work_input + ENC_SALT_HEADER_LEN,
                        (size_t)(work_input_len - ENC_SALT_HEADER_LEN));
                work_input_len -= ENC_SALT_HEADER_LEN;
            }
        }

        if(noxtls_pbkdf2_hmac(md_algo, pass_bytes, pass_len,
                              (nosalt != 0) ? NULL : salt,
                              (nosalt != 0) ? 0U : ENC_SALT_LEN,
                              pbkdf2_iter, dk, dk_len) != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(pass_bytes, (size_t)pass_len);
            free(pass_bytes);
            noxtls_secure_zero(dk, sizeof(dk));
            fprintf(stderr, "Error: PBKDF2 key derivation failed\n");
            goto cleanup;
        }
        noxtls_secure_zero(pass_bytes, (size_t)pass_len);
        free(pass_bytes);

        if(key != NULL) {
            noxtls_secure_zero(key, (size_t)key_len);
            free(key);
        }
        key = (uint8_t *)malloc((size_t)cipher->key_len);
        if(key == NULL) {
            noxtls_secure_zero(dk, sizeof(dk));
            goto cleanup;
        }
        memcpy(key, dk, (size_t)cipher->key_len);
        key_len = cipher->key_len;

        if((cipher->iv_len > 0U) && (iv == NULL)) {
            iv = (uint8_t *)malloc((size_t)cipher->iv_len);
            if(iv == NULL) {
                noxtls_secure_zero(dk, sizeof(dk));
                goto cleanup;
            }
            memcpy(iv, dk + cipher->key_len, (size_t)cipher->iv_len);
            iv_len = cipher->iv_len;
        }
        noxtls_secure_zero(dk, sizeof(dk));

        /* Execute cipher and prepend Salted__<salt> on encrypt. */
        if(run_cipher_op(operation, cipher, key, iv, aad, aad_len,
                         explicit_tag, (explicit_tag != NULL) ? 1 : 0, nopad,
                         work_input, work_input_len,
                         &cipher_out, &cipher_out_len) != 0) {
            goto cleanup;
        }

        if((operation == NOXTLS_AES_OP_ENCRYPT) && (nosalt == 0)) {
            final_out_len = ENC_SALT_HEADER_LEN + cipher_out_len;
            final_out = (uint8_t *)malloc((size_t)final_out_len);
            if(final_out == NULL) {
                goto cleanup;
            }
            memcpy(final_out, ENC_SALT_MAGIC, ENC_SALT_MAGIC_LEN);
            memcpy(final_out + ENC_SALT_MAGIC_LEN, salt, ENC_SALT_LEN);
            if(cipher_out_len > 0U) {
                memcpy(final_out + ENC_SALT_HEADER_LEN, cipher_out, (size_t)cipher_out_len);
            }
        } else {
            final_out = cipher_out;
            final_out_len = cipher_out_len;
            cipher_out = NULL;
            cipher_out_len = 0U;
        }
#endif
    } else {
        /* Raw key + IV mode. */
        if(key == NULL) {
            fprintf(stderr, "Error: key not specified (use -k <hex_key> or -pbkdf2 -pass pass:<pw>)\n");
            goto cleanup;
        }
        if(key_len != cipher->key_len) {
            fprintf(stderr, "Error: key length mismatch for %s (expected %u bytes, got %u)\n",
                    cipher->name, (unsigned int)cipher->key_len, (unsigned int)key_len);
            goto cleanup;
        }
        if(cipher->iv_len > 0U) {
            if(iv == NULL) {
                fprintf(stderr, "Error: IV/nonce required for %s (use -i <hex_iv>)\n", cipher->name);
                goto cleanup;
            }
            if(iv_len != cipher->iv_len) {
                fprintf(stderr, "Error: IV/nonce for %s must be %u bytes (%u hex chars), got %u bytes\n",
                        cipher->name, (unsigned int)cipher->iv_len,
                        (unsigned int)(cipher->iv_len * 2U), (unsigned int)iv_len);
                goto cleanup;
            }
        }

        if(run_cipher_op(operation, cipher, key, iv, aad, aad_len,
                         explicit_tag, (explicit_tag != NULL) ? 1 : 0, nopad,
                         work_input, work_input_len,
                         &final_out, &final_out_len) != 0) {
            goto cleanup;
        }
    }

    /* Write output to file or stdout. */
    if((output_file_path != NULL) && (strcmp(output_file_path, "-") != 0)) {
        FILE *ofp = fopen(output_file_path, "wb");
        if(ofp == NULL) {
            fprintf(stderr, "Error: failed to open output file '%s'\n", output_file_path);
            goto cleanup;
        }
        if(write_all_or_b64(ofp, final_out, final_out_len,
                            (operation == NOXTLS_AES_OP_ENCRYPT) ? use_base64 : 0,
                            single_line_b64) != 0) {
            (void)fclose(ofp);
            fprintf(stderr, "Error: failed writing output file '%s'\n", output_file_path);
            goto cleanup;
        }
        (void)fclose(ofp);
    } else if(binary_stdout_mode != 0) {
#ifdef _WIN32
        (void)_setmode(_fileno(stdout), _O_BINARY);
#endif
        if(write_all_or_b64(stdout, final_out, final_out_len,
                            (operation == NOXTLS_AES_OP_ENCRYPT) ? use_base64 : 0,
                            single_line_b64) != 0) {
            fprintf(stderr, "Error: failed writing output to stdout\n");
            goto cleanup;
        }
        (void)fflush(stdout);
    } else {
        (void)print_hex_output(final_out, final_out_len);
    }

    rc = 0;

cleanup:
    if(key != NULL) {
        noxtls_secure_zero(key, (size_t)key_len);
        free(key);
    }
    if(iv != NULL) {
        noxtls_secure_zero(iv, (size_t)iv_len);
        free(iv);
    }
    free(aad);
    free(explicit_tag);
    free(explicit_salt);
    if(raw_input != NULL) {
        noxtls_secure_zero(raw_input, (size_t)raw_input_len);
        free(raw_input);
    }
    if(work_input != NULL) {
        noxtls_secure_zero(work_input, (size_t)work_input_len);
        free(work_input);
    }
    if(cipher_out != NULL) {
        noxtls_secure_zero(cipher_out, (size_t)cipher_out_len);
        free(cipher_out);
    }
    if(final_out != NULL) {
        noxtls_secure_zero(final_out, (size_t)final_out_len);
        free(final_out);
    }
    return rc;
}

/**
 * @brief Encryption encrypt command.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
int encryption_encrypt_command(int argc, uint8_t **argv)
{
    return run_cipher_command(NOXTLS_AES_OP_ENCRYPT, argc, argv);
}

/**
 * @brief Encryption decrypt command.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
int encryption_decrypt_command(int argc, uint8_t **argv)
{
    return run_cipher_command(NOXTLS_AES_OP_DECRYPT, argc, argv);
}
