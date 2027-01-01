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
* File:    message_digest.c
* Summary: Handles all message digest (dgst / sha) commands
*
*****************************************************************************/

/**
 * @file message_digest.c
 * @brief Message digest (dgst) subcommand for the NoxTLS CLI and standalone sha tool.
 */

#ifdef __cplusplus
extern "C"
{
#endif

#include "noxtls_config.h"

#include <ctype.h>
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

#ifdef _MSC_VER
#pragma warning(disable: 4710)  /* printf/stdio not inlined - CRT, harmless */
#endif

#include "noxtls_config.h"
#include "noxtls-lib/common/noxtls_ct.h"
#include "noxtls-lib/common/string_common.h"
#include "noxtls-lib/mdigest/noxtls_hash.h"
#include "noxtls-lib/mdigest/noxtls_sha.h"
#include "message_digest.h"
#if NOXTLS_FEATURE_MD4
#include "noxtls-lib/mdigest/md4/noxtls_md4.h"
#endif
#if NOXTLS_FEATURE_MD5
#include "noxtls-lib/mdigest/md5/noxtls_md5.h"
#endif
#if NOXTLS_FEATURE_SHA1
#include "noxtls-lib/mdigest/sha1/noxtls_sha1.h"
#endif
#if NOXTLS_FEATURE_SHA224 || NOXTLS_FEATURE_SHA256
#include "noxtls-lib/mdigest/sha256/noxtls_sha256.h"
#endif
#if NOXTLS_FEATURE_SHA384 || NOXTLS_FEATURE_SHA512
#include "noxtls-lib/mdigest/sha512/noxtls_sha512.h"
#endif
#if NOXTLS_FEATURE_SHA3
#include "noxtls-lib/mdigest/sha3/noxtls_sha3.h"
#endif
#if NOXTLS_FEATURE_RIPEMD160
#include "noxtls-lib/mdigest/ripemd160/noxtls_ripemd160.h"
#endif
#if NOXTLS_FEATURE_BLAKE2
#include "noxtls-lib/mdigest/blake2/noxtls_blake2.h"
#endif
#if NOXTLS_FEATURE_BLAKE3
#include "noxtls-lib/mdigest/blake3/noxtls_blake3.h"
#endif
#if NOXTLS_FEATURE_SM3
#include "noxtls-lib/mdigest/sm3/noxtls_sm3.h"
#endif
#if defined(NOXTLS_CLI_HAVE_LIB_HMAC) && NOXTLS_FEATURE_HMAC
#include "noxtls-lib/mac/noxtls_hmac.h"
#endif

#define DGST_CHUNK_SIZE 4096U
#define DGST_MAX_LEN    64U
#define DGST_MAX_BLOCK  144U

typedef enum {
    DGST_BACKEND_SHA = 0,
    DGST_BACKEND_BLAKE3,
    DGST_BACKEND_SM3
} dgst_backend_t;

typedef struct {
    const char *name;
    const char *display_name;
    dgst_backend_t backend;
    noxtls_hash_algos_t algo;
    uint32_t digest_len;
    uint32_t block_len;
    int hmac_supported;
} digest_algorithm_t;

uint8_t debug_lvl = 0U;

static const digest_algorithm_t digest_algorithms[] = {
#if NOXTLS_FEATURE_MD4
    {"MD4", "md4", DGST_BACKEND_SHA, NOXTLS_HASH_MD4, HASH_MD4_OUT_LEN, 64U, 0},
#endif
#if NOXTLS_FEATURE_MD5
    {"MD5", "md5", DGST_BACKEND_SHA, NOXTLS_HASH_MD5, HASH_MD5_OUT_LEN, 64U, 1},
#endif
#if NOXTLS_FEATURE_SHA1
    {"SHA1", "sha1", DGST_BACKEND_SHA, NOXTLS_HASH_SHA1, HASH_SHA1_OUT_LEN, 64U, 1},
    {"SHA-1", NULL, DGST_BACKEND_SHA, NOXTLS_HASH_SHA1, HASH_SHA1_OUT_LEN, 64U, 1},
#endif
#if NOXTLS_FEATURE_SHA224
    {"SHA224", "sha224", DGST_BACKEND_SHA, NOXTLS_HASH_SHA_224, 28U, 64U, 1},
    {"SHA-224", NULL, DGST_BACKEND_SHA, NOXTLS_HASH_SHA_224, 28U, 64U, 1},
#endif
#if NOXTLS_FEATURE_SHA256
    {"SHA256", "sha256", DGST_BACKEND_SHA, NOXTLS_HASH_SHA_256, HASH_SHA256_OUT_LEN, 64U, 1},
    {"SHA-256", NULL, DGST_BACKEND_SHA, NOXTLS_HASH_SHA_256, HASH_SHA256_OUT_LEN, 64U, 1},
#endif
#if NOXTLS_FEATURE_SHA384
    {"SHA384", "sha384", DGST_BACKEND_SHA, NOXTLS_HASH_SHA_384, 48U, 128U, 1},
    {"SHA-384", NULL, DGST_BACKEND_SHA, NOXTLS_HASH_SHA_384, 48U, 128U, 1},
#endif
#if NOXTLS_FEATURE_SHA512
    {"SHA512", "sha512", DGST_BACKEND_SHA, NOXTLS_HASH_SHA_512, HASH_SHA512_OUT_LEN, 128U, 1},
    {"SHA-512", NULL, DGST_BACKEND_SHA, NOXTLS_HASH_SHA_512, HASH_SHA512_OUT_LEN, 128U, 1},
    {"SHA512-224", "sha512-224", DGST_BACKEND_SHA, NOXTLS_HASH_SHA_512_224, HASH_SHA512_224_OUT_LEN, 128U, 1},
    {"SHA512_224", NULL, DGST_BACKEND_SHA, NOXTLS_HASH_SHA_512_224, HASH_SHA512_224_OUT_LEN, 128U, 1},
    {"SHA-512/224", NULL, DGST_BACKEND_SHA, NOXTLS_HASH_SHA_512_224, HASH_SHA512_224_OUT_LEN, 128U, 1},
    {"SHA512-256", "sha512-256", DGST_BACKEND_SHA, NOXTLS_HASH_SHA_512_256, HASH_SHA512_256_OUT_LEN, 128U, 1},
    {"SHA512_256", NULL, DGST_BACKEND_SHA, NOXTLS_HASH_SHA_512_256, HASH_SHA512_256_OUT_LEN, 128U, 1},
    {"SHA-512/256", NULL, DGST_BACKEND_SHA, NOXTLS_HASH_SHA_512_256, HASH_SHA512_256_OUT_LEN, 128U, 1},
#endif
#if NOXTLS_FEATURE_SHA3
    {"SHA3", "sha3", DGST_BACKEND_SHA, NOXTLS_HASH_SHA3_256, HASH_SHA3_256_OUT_LEN, 136U, 1},
    {"SHA3-224", "sha3-224", DGST_BACKEND_SHA, NOXTLS_HASH_SHA3_224, HASH_SHA3_224_OUT_LEN, 144U, 1},
    {"SHA3_224", NULL, DGST_BACKEND_SHA, NOXTLS_HASH_SHA3_224, HASH_SHA3_224_OUT_LEN, 144U, 1},
    {"SHA3-256", "sha3-256", DGST_BACKEND_SHA, NOXTLS_HASH_SHA3_256, HASH_SHA3_256_OUT_LEN, 136U, 1},
    {"SHA3_256", NULL, DGST_BACKEND_SHA, NOXTLS_HASH_SHA3_256, HASH_SHA3_256_OUT_LEN, 136U, 1},
    {"SHA3-384", "sha3-384", DGST_BACKEND_SHA, NOXTLS_HASH_SHA3_384, HASH_SHA3_384_OUT_LEN, 104U, 1},
    {"SHA3_384", NULL, DGST_BACKEND_SHA, NOXTLS_HASH_SHA3_384, HASH_SHA3_384_OUT_LEN, 104U, 1},
    {"SHA3-512", "sha3-512", DGST_BACKEND_SHA, NOXTLS_HASH_SHA3_512, HASH_SHA3_512_OUT_LEN, 72U, 1},
    {"SHA3_512", NULL, DGST_BACKEND_SHA, NOXTLS_HASH_SHA3_512, HASH_SHA3_512_OUT_LEN, 72U, 1},
#endif
#if NOXTLS_FEATURE_RIPEMD160
    {"RIPEMD160", "ripemd160", DGST_BACKEND_SHA, NOXTLS_HASH_RIPEMD160, HASH_RIPEMD160_OUT_LEN, 64U, 0},
    {"RIPEMD-160", NULL, DGST_BACKEND_SHA, NOXTLS_HASH_RIPEMD160, HASH_RIPEMD160_OUT_LEN, 64U, 0},
#endif
#if NOXTLS_FEATURE_BLAKE2
    {"BLAKE2S-256", "blake2s-256", DGST_BACKEND_SHA, NOXTLS_HASH_BLAKE2S_256, HASH_BLAKE2S_256_OUT_LEN, 64U, 0},
    {"BLAKE2S_256", NULL, DGST_BACKEND_SHA, NOXTLS_HASH_BLAKE2S_256, HASH_BLAKE2S_256_OUT_LEN, 64U, 0},
    {"BLAKE2S256", NULL, DGST_BACKEND_SHA, NOXTLS_HASH_BLAKE2S_256, HASH_BLAKE2S_256_OUT_LEN, 64U, 0},
    {"BLAKE2B-512", "blake2b-512", DGST_BACKEND_SHA, NOXTLS_HASH_BLAKE2B_512, HASH_BLAKE2B_512_OUT_LEN, 128U, 0},
    {"BLAKE2B_512", NULL, DGST_BACKEND_SHA, NOXTLS_HASH_BLAKE2B_512, HASH_BLAKE2B_512_OUT_LEN, 128U, 0},
    {"BLAKE2B512", NULL, DGST_BACKEND_SHA, NOXTLS_HASH_BLAKE2B_512, HASH_BLAKE2B_512_OUT_LEN, 128U, 0},
#endif
#if NOXTLS_FEATURE_BLAKE3
    {"BLAKE3", "blake3", DGST_BACKEND_BLAKE3, NOXTLS_HASH_SHA_256, NOXTLS_BLAKE3_OUT_LEN, NOXTLS_BLAKE3_BLOCK_LEN, 0},
#endif
#if NOXTLS_FEATURE_SM3
    {"SM3", "sm3", DGST_BACKEND_SM3, NOXTLS_HASH_SHA_256, NOXTLS_SM3_DIGEST_SIZE, NOXTLS_SM3_BLOCK_SIZE, 0},
#endif
};

typedef struct {
    const digest_algorithm_t *spec;
    int is_hmac;
#if defined(NOXTLS_CLI_HAVE_LIB_HMAC) && NOXTLS_FEATURE_HMAC
    noxtls_hmac_context_t hmac_ctx;
#else
    noxtls_sha_ctx_t hmac_inner;
    uint8_t hmac_opad[DGST_MAX_BLOCK];
#endif
    noxtls_sha_ctx_t sha_ctx;
#if NOXTLS_FEATURE_BLAKE3
    noxtls_blake3_ctx_t blake3_ctx;
#endif
#if NOXTLS_FEATURE_SM3
    noxtls_sm3_ctx_t sm3_ctx;
#endif
} dgst_stream_ctx_t;

/**
 * @internal
 * @brief Find digest algorithm.
 * @param algorithm Parameter.
 * @param spec Parameter.
 * @return Status code or result value.
 */
static int find_digest_algorithm(const char *algorithm, const digest_algorithm_t **spec)
{
    size_t i;
    const char *lookup = algorithm;

    if((algorithm == NULL) || (spec == NULL) || (algorithm[0] == '\0')) {
        return -1;
    }
    if((lookup[0] == '-') && (lookup[1] != '\0')) {
        lookup++;
    }

    for(i = 0U; i < (sizeof(digest_algorithms) / sizeof(digest_algorithms[0])); i += 1U) {
        if(strcasecmp(lookup, digest_algorithms[i].name) == 0) {
            *spec = &digest_algorithms[i];
            return 0;
        }
    }
    return -1;
}

static const char *canonical_digest_name(const digest_algorithm_t *spec)
{
    size_t i;
    if(spec == NULL) {
        return "digest";
    }
    if(spec->display_name != NULL) {
        return spec->display_name;
    }
    for(i = 0U; i < (sizeof(digest_algorithms) / sizeof(digest_algorithms[0])); i += 1U) {
        if((digest_algorithms[i].display_name != NULL) &&
           (digest_algorithms[i].backend == spec->backend) &&
           (digest_algorithms[i].algo == spec->algo) &&
           (digest_algorithms[i].digest_len == spec->digest_len)) {
            return digest_algorithms[i].display_name;
        }
    }
    return spec->name;
}

/**
 * @internal
 * @brief Apply hash debug.
 */
static void apply_hash_debug(void)
{
#if NOXTLS_FEATURE_MD4
    noxtls_md4_set_debug(debug_lvl);
#endif
#if NOXTLS_FEATURE_MD5
    noxtls_md5_set_debug(debug_lvl);
#endif
#if NOXTLS_FEATURE_SHA1
    noxtls_sha1_set_debug(debug_lvl);
#endif
#if NOXTLS_FEATURE_SHA224 || NOXTLS_FEATURE_SHA256
    noxtls_sha256_set_debug(debug_lvl);
#endif
#if NOXTLS_FEATURE_SHA384 || NOXTLS_FEATURE_SHA512
    noxtls_sha512_set_debug(debug_lvl);
#endif
#if NOXTLS_FEATURE_SHA3
    noxtls_sha3_set_debug(debug_lvl);
#endif
}

/**
 * @internal
 * @brief Dgst stream init.
 * @param ctx Parameter.
 * @param spec Parameter.
 * @param hmac_key Parameter.
 * @param hmac_key_len Parameter.
 * @param use_hmac Parameter.
 * @return Status code or result value.
 */
static int dgst_stream_init(dgst_stream_ctx_t *ctx,
                            const digest_algorithm_t *spec,
                            const uint8_t *hmac_key,
                            uint32_t hmac_key_len,
                            int use_hmac)
{
    noxtls_return_t rc;

    memset(ctx, 0, sizeof(*ctx));
    ctx->spec = spec;
    ctx->is_hmac = use_hmac;
    apply_hash_debug();

    if(use_hmac != 0) {
        if((spec->backend != DGST_BACKEND_SHA) || (spec->hmac_supported == 0)) {
            fprintf(stderr, "Error: HMAC is not supported for algorithm '%s'\n",
                    canonical_digest_name(spec));
            return -1;
        }
#if defined(NOXTLS_CLI_HAVE_LIB_HMAC) && NOXTLS_FEATURE_HMAC
        rc = noxtls_hmac_init(&ctx->hmac_ctx, spec->algo,
                              (hmac_key != NULL) ? hmac_key : (const uint8_t *)"",
                              hmac_key_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            fprintf(stderr, "Error: HMAC initialization failed for '%s' (rc=%u)\n",
                    canonical_digest_name(spec), (unsigned int)rc);
            return -1;
        }
        return 0;
#else
        /* Standalone sha tool fallback (RFC 2104 over noxtls_sha_*). */
        uint8_t key_block[DGST_MAX_BLOCK];
        uint8_t ipad[DGST_MAX_BLOCK];
        uint32_t i;

        memset(key_block, 0, sizeof(key_block));
        if(hmac_key_len > spec->block_len) {
            noxtls_sha_ctx_t kctx;
            if((noxtls_sha_init(&kctx, spec->algo) != NOXTLS_RETURN_SUCCESS) ||
               (noxtls_sha_update(&kctx, hmac_key, hmac_key_len) != NOXTLS_RETURN_SUCCESS) ||
               (noxtls_sha_finish(&kctx, key_block) != NOXTLS_RETURN_SUCCESS)) {
                noxtls_secure_zero(key_block, sizeof(key_block));
                return -1;
            }
        } else if(hmac_key_len > 0U) {
            memcpy(key_block, hmac_key, (size_t)hmac_key_len);
        }

        for(i = 0U; i < spec->block_len; i += 1U) {
            ipad[i] = (uint8_t)(key_block[i] ^ 0x36U);
            ctx->hmac_opad[i] = (uint8_t)(key_block[i] ^ 0x5CU);
        }
        noxtls_secure_zero(key_block, sizeof(key_block));

        rc = noxtls_sha_init(&ctx->hmac_inner, spec->algo);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_sha_update(&ctx->hmac_inner, ipad, spec->block_len);
        }
        noxtls_secure_zero(ipad, sizeof(ipad));
        return (rc == NOXTLS_RETURN_SUCCESS) ? 0 : -1;
#endif
    }

#if NOXTLS_FEATURE_BLAKE3
    if(spec->backend == DGST_BACKEND_BLAKE3) {
        return (noxtls_blake3_init(&ctx->blake3_ctx) == NOXTLS_RETURN_SUCCESS) ? 0 : -1;
    }
#endif
#if NOXTLS_FEATURE_SM3
    if(spec->backend == DGST_BACKEND_SM3) {
        return (noxtls_sm3_init(&ctx->sm3_ctx) == NOXTLS_RETURN_SUCCESS) ? 0 : -1;
    }
#endif
    rc = noxtls_sha_init(&ctx->sha_ctx, spec->algo);
    return (rc == NOXTLS_RETURN_SUCCESS) ? 0 : -1;
}

/**
 * @internal
 * @brief Dgst stream update.
 * @param ctx Parameter.
 * @param data Parameter.
 * @param len Parameter.
 * @return Status code or result value.
 */
static int dgst_stream_update(dgst_stream_ctx_t *ctx, const uint8_t *data, uint32_t len)
{
    noxtls_return_t rc;
    if(len == 0U) {
        return 0;
    }
    if(ctx->is_hmac != 0) {
#if defined(NOXTLS_CLI_HAVE_LIB_HMAC) && NOXTLS_FEATURE_HMAC
        rc = noxtls_hmac_update(&ctx->hmac_ctx, data, len);
#else
        rc = noxtls_sha_update(&ctx->hmac_inner, data, len);
#endif
        return (rc == NOXTLS_RETURN_SUCCESS) ? 0 : -1;
    }
#if NOXTLS_FEATURE_BLAKE3
    if(ctx->spec->backend == DGST_BACKEND_BLAKE3) {
        return (noxtls_blake3_update(&ctx->blake3_ctx, data, len) == NOXTLS_RETURN_SUCCESS) ? 0 : -1;
    }
#endif
#if NOXTLS_FEATURE_SM3
    if(ctx->spec->backend == DGST_BACKEND_SM3) {
        return (noxtls_sm3_update(&ctx->sm3_ctx, data, len) == NOXTLS_RETURN_SUCCESS) ? 0 : -1;
    }
#endif
    rc = noxtls_sha_update(&ctx->sha_ctx, data, len);
    return (rc == NOXTLS_RETURN_SUCCESS) ? 0 : -1;
}

/**
 * @internal
 * @brief Dgst stream finish.
 * @param ctx Parameter.
 * @param out Parameter.
 * @param out_len Parameter.
 * @return Status code or result value.
 */
static int dgst_stream_finish(dgst_stream_ctx_t *ctx, uint8_t *out, uint32_t *out_len)
{
    noxtls_return_t rc;

    if(ctx->is_hmac != 0) {
#if defined(NOXTLS_CLI_HAVE_LIB_HMAC) && NOXTLS_FEATURE_HMAC
        uint32_t mac_len = DGST_MAX_LEN;
        rc = noxtls_hmac_final(&ctx->hmac_ctx, out, &mac_len);
        (void)noxtls_hmac_free(&ctx->hmac_ctx);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return -1;
        }
        *out_len = mac_len;
        return 0;
#else
        uint8_t inner_digest[DGST_MAX_LEN];
        noxtls_sha_ctx_t outer;
        rc = noxtls_sha_finish(&ctx->hmac_inner, inner_digest);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_sha_init(&outer, ctx->spec->algo);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_sha_update(&outer, ctx->hmac_opad, ctx->spec->block_len);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_sha_update(&outer, inner_digest, ctx->spec->digest_len);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_sha_finish(&outer, out);
        }
        noxtls_secure_zero(inner_digest, sizeof(inner_digest));
        noxtls_secure_zero(ctx->hmac_opad, sizeof(ctx->hmac_opad));
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return -1;
        }
        *out_len = ctx->spec->digest_len;
        return 0;
#endif
    }

#if NOXTLS_FEATURE_BLAKE3
    if(ctx->spec->backend == DGST_BACKEND_BLAKE3) {
        rc = noxtls_blake3_finish(&ctx->blake3_ctx, out, ctx->spec->digest_len);
        noxtls_secure_zero(&ctx->blake3_ctx, sizeof(ctx->blake3_ctx));
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return -1;
        }
        *out_len = ctx->spec->digest_len;
        return 0;
    }
#endif
#if NOXTLS_FEATURE_SM3
    if(ctx->spec->backend == DGST_BACKEND_SM3) {
        rc = noxtls_sm3_finish(&ctx->sm3_ctx, out);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return -1;
        }
        *out_len = ctx->spec->digest_len;
        return 0;
    }
#endif
    rc = noxtls_sha_finish(&ctx->sha_ctx, out);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return -1;
    }
    *out_len = ctx->spec->digest_len;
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
    unsigned long long parsed = 0ULL;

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
 * @brief Format hex lower.
 * @param bytes Parameter.
 * @param len Parameter.
 * @param hex_out Parameter.
 */
static void format_hex_lower(const uint8_t *bytes, uint32_t len, char *hex_out)
{
    static const char hex_chars[] = "0123456789abcdef";
    uint32_t i;
    for(i = 0U; i < len; i += 1U) {
        hex_out[i * 2U] = hex_chars[(bytes[i] >> 4U) & 0x0FU];
        hex_out[(i * 2U) + 1U] = hex_chars[bytes[i] & 0x0FU];
    }
    hex_out[len * 2U] = '\0';
}

/**
 * @internal
 * @brief Stream file to ctx.
 * @param fp Parameter.
 * @param ctx Parameter.
 * @return Status code or result value.
 */
static int stream_file_to_ctx(FILE *fp, dgst_stream_ctx_t *ctx)
{
    uint8_t chunk[DGST_CHUNK_SIZE];
    for(;;) {
        size_t got = fread(chunk, 1U, sizeof(chunk), fp);
        if(got > 0U) {
            if(dgst_stream_update(ctx, chunk, (uint32_t)got) != 0) {
                noxtls_secure_zero(chunk, sizeof(chunk));
                return -1;
            }
        }
        if(got < sizeof(chunk)) {
            if(ferror(fp) != 0) {
                noxtls_secure_zero(chunk, sizeof(chunk));
                return -1;
            }
            break;
        }
    }
    noxtls_secure_zero(chunk, sizeof(chunk));
    return 0;
}

/**
 * @brief Print digest usage.
 */
void print_digest_usage(void)
{
    size_t i;
    size_t displayed = 0U;

    printf("usage: noxtls dgst <algorithm> [options] [text...]\n");
    printf("       noxtls dgst -<algorithm> [options] [-f <file> | -]\n");
    printf("       sha <algorithm> [options] [text...]\n\n");
    printf("Options:\n");
    printf("  -f, -in <file>         Read input from file (use '-' for stdin; default when no text given)\n");
    printf("  -o, -out <file>        Write digest output to file (works for all input modes)\n");
    printf("  -s <offset>            Start hashing file input at byte offset\n");
    printf("  -hmac <key>            Compute HMAC using UTF-8 key string\n");
    printf("  -macopt hexkey:<hex>   Compute HMAC using hexadecimal key\n");
    printf("  -binary                Output raw binary digest bytes\n");
    printf("  -r                     Coreutils output format (<hex>  <source>)\n");
    printf("  -h, -hex               After algorithm: treat text input as hexadecimal bytes\n");
    printf("  -d                     Enable hash debug output\n");
    printf("  --help                 Show this help\n\n");
    printf("Supported algorithms:\n");

    for(i = 0U; i < (sizeof(digest_algorithms) / sizeof(digest_algorithms[0])); i += 1U) {
        if(digest_algorithms[i].display_name == NULL) {
            continue;
        }
        printf("  %-14s%s",
               digest_algorithms[i].display_name,
               (((displayed + 1U) % 3U) == 0U) ? "\n" : "");
        displayed += 1U;
    }
    if((displayed % 3U) != 0U) {
        printf("\n");
    }

    printf("\nExamples:\n");
    printf("  echo -n \"abc\" | noxtls dgst sha256\n");
    printf("  echo -n \"abc\" | noxtls dgst -sha256 -hmac secret -r\n");
    printf("  noxtls dgst sha256 -f firmware.bin -o firmware.sha256\n");
    printf("  noxtls dgst sha256 -binary -o digest.bin hello\n");
    printf("  noxtls dgst sha256 -hex 68656c6c6f\n\n");
}

/**
 * @brief Message digest.
 * @param argc Parameter.
 * @param argv Parameter.
 * @return Status code or result value.
 */
int message_digest(int argc, uint8_t **argv)
{
    const digest_algorithm_t *algorithm_spec = NULL;
    const char *input_file_path = NULL;
    const char *output_file_path = NULL;
    size_t file_offset = 0U;
    int offset_set = 0;
    int input_is_hex = 0;
    int output_binary = 0;
    int output_reverse = 0;
    int use_stdin = 0;
    int use_hmac = 0;
    uint8_t *hmac_key = NULL;
    uint32_t hmac_key_len = 0U;
    int data_start_idx = -1;
    int arg_idx = 0;
    dgst_stream_ctx_t ctx;
    uint8_t digest[DGST_MAX_LEN];
    uint32_t digest_len = 0U;
    char digest_hex[(DGST_MAX_LEN * 2U) + 1U];
    const char *source_label = "-";
    int rc = 1;

    if((argc <= 0) || (argv == NULL) || (argv[0] == NULL)) {
        print_digest_usage();
        return 0;
    }

    if((strcmp((const char *)argv[0], "-h") == 0) ||
       (strcmp((const char *)argv[0], "--help") == 0) ||
       (strcmp((const char *)argv[0], "help") == 0)) {
        print_digest_usage();
        return 0;
    }

    /* Parse algorithm and options (OpenSSL style allows options before or after -<algo>). */
    while(arg_idx < argc) {
        const char *arg = (const char *)argv[arg_idx];

        if(strcmp(arg, "--help") == 0) {
            print_digest_usage();
            rc = 0;
            goto cleanup;
        }
        if((algorithm_spec == NULL) && (find_digest_algorithm(arg, &algorithm_spec) == 0)) {
            arg_idx++;
            continue;
        }
        if(strcmp(arg, "-") == 0) {
            use_stdin = 1;
            arg_idx++;
            break;
        }
        if(arg[0] != '-') {
            if(algorithm_spec == NULL) {
                fprintf(stderr, "Error: unknown digest algorithm '%s'\n", arg);
                goto cleanup;
            }
            data_start_idx = arg_idx;
            break;
        }

        if(strcmp(arg, "-d") == 0) {
            debug_lvl = 1U;
            arg_idx++;
        } else if((strcmp(arg, "-h") == 0) || (strcmp(arg, "-hex") == 0)) {
            if((algorithm_spec == NULL) && (strcmp(arg, "-h") == 0)) {
                print_digest_usage();
                rc = 0;
                goto cleanup;
            }
            input_is_hex = 1;
            arg_idx++;
        } else if(strcmp(arg, "-binary") == 0) {
            output_binary = 1;
            arg_idx++;
        } else if(strcmp(arg, "-r") == 0) {
            output_reverse = 1;
            arg_idx++;
        } else if((strcmp(arg, "-f") == 0) || (strcmp(arg, "-in") == 0)) {
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: %s requires an input file path\n", arg);
                goto cleanup;
            }
            input_file_path = (const char *)argv[arg_idx + 1];
            if(strcmp(input_file_path, "-") == 0) {
                input_file_path = NULL;
                use_stdin = 1;
            }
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
        } else if(strcmp(arg, "-hmac") == 0) {
            size_t klen;
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: -hmac requires a key string\n");
                goto cleanup;
            }
            if(hmac_key != NULL) {
                noxtls_secure_zero(hmac_key, (size_t)hmac_key_len);
                free(hmac_key);
                hmac_key = NULL;
            }
            klen = strlen((const char *)argv[arg_idx + 1]);
            if(klen > (size_t)UINT32_MAX) {
                fprintf(stderr, "Error: HMAC key too large\n");
                goto cleanup;
            }
            hmac_key = (uint8_t *)malloc((klen == 0U) ? 1U : klen);
            if(hmac_key == NULL) {
                fprintf(stderr, "Error: memory allocation failed\n");
                goto cleanup;
            }
            if(klen > 0U) {
                memcpy(hmac_key, argv[arg_idx + 1], klen);
            }
            hmac_key_len = (uint32_t)klen;
            use_hmac = 1;
            arg_idx += 2;
        } else if(strcmp(arg, "-macopt") == 0) {
            const char *optval;
            if(arg_idx + 1 >= argc) {
                fprintf(stderr, "Error: -macopt requires a parameter (e.g. hexkey:<hex>)\n");
                goto cleanup;
            }
            optval = (const char *)argv[arg_idx + 1];
            if(strncmp(optval, "hexkey:", 7U) == 0) {
                const char *hex = optval + 7U;
                size_t hex_len = strlen(hex);
                int parsed;
                if((hex_len % 2U) != 0U) {
                    fprintf(stderr, "Error: hexkey must have even length\n");
                    goto cleanup;
                }
                if(hmac_key != NULL) {
                    noxtls_secure_zero(hmac_key, (size_t)hmac_key_len);
                    free(hmac_key);
                    hmac_key = NULL;
                }
                hmac_key_len = (uint32_t)(hex_len / 2U);
                hmac_key = (uint8_t *)malloc((hmac_key_len == 0U) ? 1U : (size_t)hmac_key_len);
                if(hmac_key == NULL) {
                    fprintf(stderr, "Error: memory allocation failed\n");
                    goto cleanup;
                }
                if(hmac_key_len > 0U) {
                    parsed = noxtls_hex_string_to_bytes((const uint8_t *)hex, hmac_key, (size_t)hmac_key_len);
                    if((parsed < 0) || ((uint32_t)parsed != hmac_key_len)) {
                        fprintf(stderr, "Error: invalid hexkey value\n");
                        goto cleanup;
                    }
                }
                use_hmac = 1;
            } else if(strncmp(optval, "key:", 4U) == 0) {
                const char *kstr = optval + 4U;
                size_t klen = strlen(kstr);
                if(hmac_key != NULL) {
                    noxtls_secure_zero(hmac_key, (size_t)hmac_key_len);
                    free(hmac_key);
                    hmac_key = NULL;
                }
                hmac_key = (uint8_t *)malloc((klen == 0U) ? 1U : klen);
                if(hmac_key == NULL) {
                    fprintf(stderr, "Error: memory allocation failed\n");
                    goto cleanup;
                }
                if(klen > 0U) {
                    memcpy(hmac_key, kstr, klen);
                }
                hmac_key_len = (uint32_t)klen;
                use_hmac = 1;
            } else {
                fprintf(stderr, "Error: unsupported -macopt '%s' (expected hexkey:<hex> or key:<str>)\n", optval);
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
            fprintf(stderr, "Error: unknown option '%s'\n", arg);
            goto cleanup;
        }
    }

    if(algorithm_spec == NULL) {
        fprintf(stderr, "Error: missing digest algorithm\n");
        print_digest_usage();
        goto cleanup;
    }

    if(dgst_stream_init(&ctx, algorithm_spec, hmac_key, hmac_key_len, use_hmac) != 0) {
        goto cleanup;
    }

    if(input_file_path != NULL) {
        FILE *fp = fopen(input_file_path, "rb");
        if(fp == NULL) {
            fprintf(stderr, "Error: failed to open input file '%s'\n", input_file_path);
            goto cleanup;
        }
        if(offset_set != 0) {
            if(fseek(fp, 0L, SEEK_END) != 0) {
                (void)fclose(fp);
                fprintf(stderr, "Error: failed to seek input file '%s'\n", input_file_path);
                goto cleanup;
            }
            {
                long sz = ftell(fp);
                if((sz < 0L) || (file_offset > (size_t)sz)) {
                    (void)fclose(fp);
                    fprintf(stderr, "Error: offset %zu is beyond end of file\n", file_offset);
                    goto cleanup;
                }
            }
            if(fseek(fp, (long)file_offset, SEEK_SET) != 0) {
                (void)fclose(fp);
                fprintf(stderr, "Error: failed to seek to offset %zu\n", file_offset);
                goto cleanup;
            }
        }
        if(stream_file_to_ctx(fp, &ctx) != 0) {
            (void)fclose(fp);
            fprintf(stderr, "Error: failed while reading '%s'\n", input_file_path);
            goto cleanup;
        }
        (void)fclose(fp);
        source_label = input_file_path;
    } else if((use_stdin != 0) || (data_start_idx < 0)) {
#ifdef _WIN32
        (void)_setmode(_fileno(stdin), _O_BINARY);
#endif
        if(stream_file_to_ctx(stdin, &ctx) != 0) {
            fprintf(stderr, "Error: failed reading from stdin\n");
            goto cleanup;
        }
        source_label = "-";
    } else if(input_is_hex != 0) {
        const char *hex = (const char *)argv[data_start_idx];
        size_t hex_len = strlen(hex);
        uint8_t *buf;
        int parsed;
        if((hex_len % 2U) != 0U) {
            fprintf(stderr, "Error: hex input must have even length\n");
            goto cleanup;
        }
        buf = (uint8_t *)malloc((hex_len / 2U == 0U) ? 1U : (hex_len / 2U));
        if(buf == NULL) {
            fprintf(stderr, "Error: memory allocation failed\n");
            goto cleanup;
        }
        parsed = (hex_len == 0U)
            ? 0
            : noxtls_hex_string_to_bytes((const uint8_t *)hex, buf, hex_len / 2U);
        if((parsed < 0) || ((size_t)parsed != (hex_len / 2U))) {
            free(buf);
            fprintf(stderr, "Error: invalid hex input\n");
            goto cleanup;
        }
        if(dgst_stream_update(&ctx, buf, (uint32_t)parsed) != 0) {
            free(buf);
            fprintf(stderr, "Error: digest update failed\n");
            goto cleanup;
        }
        free(buf);
        source_label = "-";
    } else {
        int j;
        static const uint8_t space = (uint8_t)' ';
        for(j = data_start_idx; j < argc; j++) {
            size_t len = strlen((const char *)argv[j]);
            if(len > (size_t)UINT32_MAX) {
                fprintf(stderr, "Error: input too long\n");
                goto cleanup;
            }
            if((len > 0U) && (dgst_stream_update(&ctx, argv[j], (uint32_t)len) != 0)) {
                fprintf(stderr, "Error: digest update failed\n");
                goto cleanup;
            }
            if((j < (argc - 1)) && (dgst_stream_update(&ctx, &space, 1U) != 0)) {
                fprintf(stderr, "Error: digest update failed\n");
                goto cleanup;
            }
        }
        source_label = "-";
    }

    if(dgst_stream_finish(&ctx, digest, &digest_len) != 0) {
        fprintf(stderr, "Error: failed to finalize digest\n");
        goto cleanup;
    }

    format_hex_lower(digest, digest_len, digest_hex);

    if((output_file_path != NULL) && (strcmp(output_file_path, "-") != 0)) {
        FILE *ofp = fopen(output_file_path, "wb");
        if(ofp == NULL) {
            fprintf(stderr, "Error: failed to open output file '%s'\n", output_file_path);
            goto cleanup;
        }
        if(output_binary != 0) {
            if(fwrite(digest, 1U, (size_t)digest_len, ofp) != (size_t)digest_len) {
                (void)fclose(ofp);
                fprintf(stderr, "Error: failed writing binary digest\n");
                goto cleanup;
            }
        } else if(output_reverse != 0) {
            if(fprintf(ofp, "%s  %s\n", digest_hex, source_label) < 0) {
                (void)fclose(ofp);
                goto cleanup;
            }
        } else {
            if(fprintf(ofp, "%s\n", digest_hex) < 0) {
                (void)fclose(ofp);
                goto cleanup;
            }
        }
        (void)fclose(ofp);
    } else {
        if(output_binary != 0) {
#ifdef _WIN32
            (void)_setmode(_fileno(stdout), _O_BINARY);
#endif
            if(fwrite(digest, 1U, (size_t)digest_len, stdout) != (size_t)digest_len) {
                fprintf(stderr, "Error: failed writing binary digest to stdout\n");
                goto cleanup;
            }
            (void)fflush(stdout);
        } else if(output_reverse != 0) {
            printf("%s  %s\n", digest_hex, source_label);
        } else if(use_hmac != 0) {
            printf("hmac-%s 0x%s\n", canonical_digest_name(algorithm_spec), digest_hex);
        } else {
            printf("%s 0x%s\n", canonical_digest_name(algorithm_spec), digest_hex);
        }
    }

    rc = 0;

cleanup:
    if(hmac_key != NULL) {
        noxtls_secure_zero(hmac_key, (size_t)hmac_key_len);
        free(hmac_key);
    }
    noxtls_secure_zero(digest, sizeof(digest));
    return rc;
}

#ifdef __cplusplus
}
#endif
