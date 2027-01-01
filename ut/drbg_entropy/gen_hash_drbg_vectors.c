/* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
 *
 * Generates drbg_hash_vectors.h and noxtls_drbg_kat.h with OpenSSL 3 as an
 * independent SP 800-90A implementation (EVP_RAND with a TEST-RAND parent).
 * Not part of the build.
 *
 *   gcc gen_hash_drbg_vectors.c -lcrypto -o gen && ./gen vectors > drbg_hash_vectors.h
 *   ./gen kat > ../../noxtls-lib/drbg/noxtls_drbg_kat.h
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/err.h>

static void die(const char *what) { fprintf(stderr, "failed: %s\n", what); exit(1); }

/* Deterministic, non-repeating test input bytes. */
static void fill(unsigned char *p, size_t n, unsigned int tag)
{
    unsigned char d[64];
    unsigned char in[3];
    size_t done = 0;
    unsigned int block = 0;
    while (done < n) {
        size_t m = (n - done) < 32 ? (n - done) : 32;
        in[0] = (unsigned char)(tag >> 8); in[1] = (unsigned char)tag; in[2] = (unsigned char)block++;
        if (!EVP_Digest(in, sizeof(in), d, NULL, EVP_sha256(), NULL)) die("digest");
        memcpy(p + done, d, m);
        done += m;
    }
}

static void set_entropy(EVP_RAND_CTX *parent, unsigned char *ent, size_t ent_len, unsigned char *nonce, size_t nonce_len)
{
    OSSL_PARAM p[4], *q = p;
    unsigned int strength = 256;
    *q++ = OSSL_PARAM_construct_uint(OSSL_RAND_PARAM_STRENGTH, &strength);
    *q++ = OSSL_PARAM_construct_octet_string(OSSL_RAND_PARAM_TEST_ENTROPY, ent, ent_len);
    if (nonce != NULL) *q++ = OSSL_PARAM_construct_octet_string(OSSL_RAND_PARAM_TEST_NONCE, nonce, nonce_len);
    *q = OSSL_PARAM_construct_end();
    if (!EVP_RAND_CTX_set_params(parent, p)) die("set entropy");
}

typedef struct {
    unsigned char ent[48], nonce[16], pers[32], reseed[32], radd[32], add1[32], add2[32], pr1[32], pr2[32];
    unsigned char out[256];
} vec_t;

static void run(const char *alg, const char *digest, int pr, int do_reseed, int use_inputs,
                vec_t *v, size_t out_len)
{
    EVP_RAND *test = EVP_RAND_fetch(NULL, "TEST-RAND", NULL);
    EVP_RAND *drbg = EVP_RAND_fetch(NULL, alg, NULL);
    EVP_RAND_CTX *parent = EVP_RAND_CTX_new(test, NULL);
    EVP_RAND_CTX *ctx = EVP_RAND_CTX_new(drbg, parent);
    OSSL_PARAM p[4], *q = p;
    int use_df = 1;
    size_t pl = use_inputs ? sizeof(v->pers) : 0, al = use_inputs ? 32 : 0;

    set_entropy(parent, v->ent, sizeof(v->ent), v->nonce, sizeof(v->nonce));
    if (!EVP_RAND_instantiate(parent, 256, 0, NULL, 0, NULL)) die("parent");
    if (strcmp(alg, "CTR-DRBG") == 0) {
        *q++ = OSSL_PARAM_construct_utf8_string(OSSL_DRBG_PARAM_CIPHER, (char *)digest, 0);
        *q++ = OSSL_PARAM_construct_int(OSSL_DRBG_PARAM_USE_DF, &use_df);
    } else {
        *q++ = OSSL_PARAM_construct_utf8_string(OSSL_DRBG_PARAM_DIGEST, (char *)digest, 0);
        *q++ = OSSL_PARAM_construct_utf8_string(OSSL_DRBG_PARAM_MAC, (char *)"HMAC", 0);
    }
    *q = OSSL_PARAM_construct_end();
    if (!EVP_RAND_CTX_set_params(ctx, p)) die("params");
    if (!EVP_RAND_instantiate(ctx, 0, 0, use_inputs ? v->pers : (const unsigned char *)"", pl, NULL)) die("inst");
    if (do_reseed != 0) {
        set_entropy(parent, v->reseed, sizeof(v->reseed), NULL, 0);
        if (!EVP_RAND_reseed(ctx, 0, NULL, 0, use_inputs ? v->radd : NULL, al)) die("reseed");
    }
    if (pr) set_entropy(parent, v->pr1, sizeof(v->pr1), NULL, 0);
    if (!EVP_RAND_generate(ctx, v->out, out_len, 0, pr, use_inputs ? v->add1 : NULL, al)) die("gen1");
    if (pr) set_entropy(parent, v->pr2, sizeof(v->pr2), NULL, 0);
    if (do_reseed >= 0) {
        if (!EVP_RAND_generate(ctx, v->out, out_len, 0, pr, use_inputs ? v->add2 : NULL, al)) die("gen2");
    }
    EVP_RAND_CTX_free(ctx);
    EVP_RAND_CTX_free(parent);
    EVP_RAND_free(drbg);
    EVP_RAND_free(test);
}

static void arr(const char *indent, const unsigned char *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if ((i % 12) == 0) printf("%s%s", i ? "\n" : "", indent);
        else printf(" ");
        printf("0x%02XU%s", p[i], (i + 1 < n) ? "," : "");
    }
    printf("\n");
}

static void field(const unsigned char *p, size_t n) { printf("      {\n"); arr("        ", p, n); printf("      },\n"); }

static void license(const char *file, const char *summary)
{
    printf("/*****************************************************************************\n"
           "* Copyright (c) [2019] - [2026], Argenox Technologies LLC\n"
           "* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial\n"
           "*\n* File:    %s\n* Summary: %s\n"
           "*****************************************************************************/\n", file, summary);
}

static const char *const hashes[3] = { "SHA256", "SHA384", "SHA512" };
static const char *const ids[3] = { "NOXTLS_HASH_SHA_256", "NOXTLS_HASH_SHA_384", "NOXTLS_HASH_SHA_512" };

static void vectors(void)
{
    int h, mode, inputs;
    unsigned int tag = 100;
    license("drbg_hash_vectors.h", "Hash_DRBG vectors generated with OpenSSL (gen_hash_drbg_vectors.c); do not edit");
    printf("#ifndef DRBG_HASH_VECTORS_H_\n#define DRBG_HASH_VECTORS_H_\n\n");
    printf("/* mode: 0 = no reseed, 1 = reseed, 2 = prediction resistance. */\n");
    printf("typedef struct\n{\n    noxtls_hash_algos_t hash;\n    uint8_t mode;\n    uint8_t use_inputs;\n"
           "    uint8_t ent[48];\n    uint8_t nonce[16];\n    uint8_t pers[32];\n    uint8_t reseed[32];\n"
           "    uint8_t radd[32];\n    uint8_t add1[32];\n    uint8_t add2[32];\n    uint8_t pr1[32];\n"
           "    uint8_t pr2[32];\n    uint8_t out[128];\n} drbg_hash_vector_t;\n\n");
    printf("static const drbg_hash_vector_t k_drbg_hash_vectors[] = {\n");
    for (h = 0; h < 3; h++) for (mode = 0; mode < 3; mode++) for (inputs = 0; inputs < 2; inputs++) {
        vec_t v;
        fill((unsigned char *)&v, sizeof(v), tag++);
        run("HASH-DRBG", hashes[h], mode == 2, mode == 1, inputs, &v, 128);
        printf("    { %s, %dU, %dU,\n", ids[h], mode, inputs);
        field(v.ent, 48); field(v.nonce, 16); field(v.pers, 32); field(v.reseed, 32); field(v.radd, 32);
        field(v.add1, 32); field(v.add2, 32); field(v.pr1, 32); field(v.pr2, 32); field(v.out, 128);
        printf("    },\n");
    }
    printf("};\n\n#endif /* DRBG_HASH_VECTORS_H_ */\n");
}

static void kat(void)
{
    vec_t v;
    int h, m;
    license("noxtls_drbg_kat.h", "DRBG known-answer test values (instantiate, reseed, generate 512 bits), "
            "computed with OpenSSL by ut/drbg_entropy/gen_hash_drbg_vectors.c");
    printf("\n#ifndef NOXTLS_DRBG_KAT_H_\n#define NOXTLS_DRBG_KAT_H_\n\n#include <stdint.h>\n"
           "#include \"noxtls_config.h\"\n#include \"mdigest/noxtls_hash.h\"\n\n"
           "#define NOXTLS_DRBG_KAT_OUTPUT_LEN   64U\n#define NOXTLS_DRBG_KAT_HASH_COUNT   3U\n\n");
    fill((unsigned char *)&v, sizeof(v), 7);
    printf("static const uint8_t k_noxtls_drbg_kat_entropy[48] = {\n"); arr("    ", v.ent, 48);
    printf("};\nstatic const uint8_t k_noxtls_drbg_kat_nonce[16] = {\n"); arr("    ", v.nonce, 16);
    printf("};\nstatic const uint8_t k_noxtls_drbg_kat_reseed[32] = {\n"); arr("    ", v.reseed, 32);
    printf("};\n\n#if NOXTLS_FEATURE_HMAC_DRBG || NOXTLS_FEATURE_HASH_DRBG\n"
           "static const noxtls_hash_algos_t k_noxtls_drbg_kat_hashes[NOXTLS_DRBG_KAT_HASH_COUNT] = {\n"
           "    NOXTLS_HASH_SHA_256, NOXTLS_HASH_SHA_384, NOXTLS_HASH_SHA_512\n};\n#endif\n");
    for (m = 0; m < 2; m++) {
        printf("\n#if NOXTLS_FEATURE_%s_DRBG\nstatic const uint8_t k_noxtls_%s_drbg_kat_expected[NOXTLS_DRBG_KAT_HASH_COUNT]"
               "[NOXTLS_DRBG_KAT_OUTPUT_LEN] = {\n", m ? "HASH" : "HMAC", m ? "hash" : "hmac");
        for (h = 0; h < 3; h++) {
            vec_t w = v;
            /* One generate after reseed: do_reseed = -2 skips the second request. */
            run(m ? "HASH-DRBG" : "HMAC-DRBG", hashes[h], 0, -2, 0, &w, 64);
            printf("    {\n"); arr("        ", w.out, 64); printf("    }%s\n", h < 2 ? "," : "");
        }
        printf("};\n#endif\n");
    }
    printf("\n#if NOXTLS_FEATURE_CTR_DRBG\n");
    for (m = 0; m < 2; m++) {
        vec_t w = v;
        run("CTR-DRBG", m ? "AES-128-CTR" : "AES-256-CTR", 0, -2, 0, &w, 64);
        printf("static const uint8_t k_noxtls_ctr_drbg_kat_expected_%s[NOXTLS_DRBG_KAT_OUTPUT_LEN] = {\n", m ? "128" : "256");
        arr("    ", w.out, 64);
        printf("};\n");
    }
    printf("#endif\n\n#endif /* NOXTLS_DRBG_KAT_H_ */\n");
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "kat") == 0) kat(); else vectors();
    return 0;
}
