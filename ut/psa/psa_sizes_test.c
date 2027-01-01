/*
 * SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
 *
 * The PSA size macros follow NOXTLS_RSA_MAX_KEY_SIZE (issues 229 and 230).
 * Built with NOXTLS_RSA_MAX_KEY_SIZE=8192. psa_generate_key() encodes a new RSA key
 * into a PSA_I_MAX_KEY_DATA buffer, so that encoding is run on a full-size key
 * here without the slow key generation.
 */
#include <stdio.h>
#include <string.h>

#include "psa/crypto.h"
#include "noxtls_psa.h"
#include "psa/noxtls_psa_internal.h"

#define MODULUS_BYTES 1024U
/* Longest DER RSAPrivateKey with e = 65537: n and d full size, five half-size
 * integers, each with a sign octet and a 4 octet header. */
#define PRIVATE_DER_MAX ((2U * (MODULUS_BYTES + 5U)) + (5U * ((MODULUS_BYTES / 2U) + 5U)) + 3U + 5U + 4U)
/* SubjectPublicKeyInfo of the same key. */
#define PUBLIC_DER_MAX (MODULUS_BYTES + 28U)

static int s_failures;

#define CHECK(cond) do { if(!(cond)) { \
    fprintf(stderr, "%s:%d: FAIL: %s\n", __FILE__, __LINE__, #cond); s_failures += 1; } } while(0)

#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_RSA
/* The longest private key of an 8192 bit build fits a key slot (issue 229). */
static void test_private_key_fits_slot(void)
{
    static uint8_t full[MODULUS_BYTES];
    static uint8_t e[3] = { 0x01U, 0x00U, 0x01U };
    static uint8_t der[PSA_I_MAX_KEY_DATA];
    rsa_key_t key;
    size_t der_length = 0U;

    memset(full, 0xFF, sizeof(full));
    memset(&key, 0, sizeof(key));
    key.n = full;
    key.d = full;
    key.p = full;
    key.q = full;
    key.dp = full;
    key.dq = full;
    key.qi = full;
    key.e = e;
    key.e_len = (uint32_t)sizeof(e);
    key.key_bytes = MODULUS_BYTES;
    CHECK(psa_i_rsa_write_private(&key, der, sizeof(der), &der_length) == PSA_SUCCESS);
}
#endif

int main(void)
{
#if NOXTLS_FEATURE_PKC && NOXTLS_FEATURE_RSA
    test_private_key_fits_slot();
#endif
    CHECK(PSA_VENDOR_RSA_MAX_KEY_BITS == 8192U);
    CHECK(PSA_SIGNATURE_MAX_SIZE >= MODULUS_BYTES);
    CHECK(PSA_ASYMMETRIC_ENCRYPT_OUTPUT_MAX_SIZE >= MODULUS_BYTES);
    CHECK(PSA_EXPORT_KEY_PAIR_MAX_SIZE >= PRIVATE_DER_MAX);
    CHECK(PSA_EXPORT_PUBLIC_KEY_MAX_SIZE >= PUBLIC_DER_MAX);
    CHECK(NOXTLS_PSA_STORAGE_RECORD_MAX_SIZE >= PRIVATE_DER_MAX);
    printf("psa_sizes_test: %d failure(s)\n", s_failures);
    return (s_failures == 0) ? 0 : 1;
}
