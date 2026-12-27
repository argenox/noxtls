/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
*
* This file is part of the NoxTLS Library.
*
* Licensed under the GNU General Public License v2.0 or later,
* or alternatively under a commercial license from
* Argenox Technologies LLC.
*
* See the LICENSE file in the project root for full details.
* CONTACT: info@argenox.com
*
*
* File:    noxtls_tls13.c
* Summary: TLS 1.3 Implementation
*
*****************************************************************************/

// cppcheck-suppress-file unusedFunction
// cppcheck-suppress-file variableScope
// cppcheck-suppress-file constParameterPointer

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "noxtls_config.h"

static const uint8_t s_u8txt_noxtls_tls13_2910[] = { (uint8_t)'T', (uint8_t)'L', (uint8_t)'S', (uint8_t)' ', (uint8_t)'1', (uint8_t)'.', (uint8_t)'3', (uint8_t)',', (uint8_t)' ', (uint8_t)'s', (uint8_t)'e', (uint8_t)'r', (uint8_t)'v', (uint8_t)'e', (uint8_t)'r', (uint8_t)' ', (uint8_t)'C', (uint8_t)'e', (uint8_t)'r', (uint8_t)'t', (uint8_t)'i', (uint8_t)'f', (uint8_t)'i', (uint8_t)'c', (uint8_t)'a', (uint8_t)'t', (uint8_t)'e', (uint8_t)'V', (uint8_t)'e', (uint8_t)'r', (uint8_t)'i', (uint8_t)'f', (uint8_t)'y', 0 };
static const uint8_t s_u8txt_noxtls_tls13_2912[] = { (uint8_t)'T', (uint8_t)'L', (uint8_t)'S', (uint8_t)' ', (uint8_t)'1', (uint8_t)'.', (uint8_t)'3', (uint8_t)',', (uint8_t)' ', (uint8_t)'c', (uint8_t)'l', (uint8_t)'i', (uint8_t)'e', (uint8_t)'n', (uint8_t)'t', (uint8_t)' ', (uint8_t)'C', (uint8_t)'e', (uint8_t)'r', (uint8_t)'t', (uint8_t)'i', (uint8_t)'f', (uint8_t)'i', (uint8_t)'c', (uint8_t)'a', (uint8_t)'t', (uint8_t)'e', (uint8_t)'V', (uint8_t)'e', (uint8_t)'r', (uint8_t)'i', (uint8_t)'f', (uint8_t)'y', 0 };

#if NOXTLS_HAVE_FILE_IO
#include <stdio.h>
#endif

typedef uint32_t tls13_client_handshake_step_t;
#define TLS13_CLIENT_HS_STEP_NONE ((tls13_client_handshake_step_t)0U)
#define TLS13_CLIENT_HS_STEP_SEND_CH ((tls13_client_handshake_step_t)1U)
#define TLS13_CLIENT_HS_STEP_RECV_SH ((tls13_client_handshake_step_t)2U)
#define TLS13_CLIENT_HS_STEP_RECV_ENC_EXT ((tls13_client_handshake_step_t)3U)
#define TLS13_CLIENT_HS_STEP_RECV_CERT_REQ ((tls13_client_handshake_step_t)4U)
#define TLS13_CLIENT_HS_STEP_RECV_CERT ((tls13_client_handshake_step_t)5U)
#define TLS13_CLIENT_HS_STEP_RECV_CERT_VERIFY ((tls13_client_handshake_step_t)6U)
#define TLS13_CLIENT_HS_STEP_RECV_FINISHED ((tls13_client_handshake_step_t)7U)
#define TLS13_CLIENT_HS_STEP_DERIVE_APP_SECRETS ((tls13_client_handshake_step_t)8U)
#define TLS13_CLIENT_HS_STEP_SEND_CLIENT_AUTH ((tls13_client_handshake_step_t)9U)
#define TLS13_CLIENT_HS_STEP_SEND_EOED ((tls13_client_handshake_step_t)10U)
#define TLS13_CLIENT_HS_STEP_SEND_FINISHED ((tls13_client_handshake_step_t)11U)
#define TLS13_CLIENT_HS_STEP_INSTALL_APP_KEYS ((tls13_client_handshake_step_t)12U)

typedef uint32_t tls13_server_handshake_step_t;
#define TLS13_SERVER_HS_STEP_NONE ((tls13_server_handshake_step_t)0U)
#define TLS13_SERVER_HS_STEP_RECV_CH ((tls13_server_handshake_step_t)1U)
#define TLS13_SERVER_HS_STEP_PICK_SERVER_IDENTITY ((tls13_server_handshake_step_t)2U)
#define TLS13_SERVER_HS_STEP_SELECT_CERT_SIG_SCHEME ((tls13_server_handshake_step_t)3U)
#define TLS13_SERVER_HS_STEP_SNI_CHECK ((tls13_server_handshake_step_t)4U)
#define TLS13_SERVER_HS_STEP_SEND_SH ((tls13_server_handshake_step_t)5U)
#define TLS13_SERVER_HS_STEP_SEND_MIDDLEBOX_CCS ((tls13_server_handshake_step_t)6U)
#define TLS13_SERVER_HS_STEP_PROCESS_CLIENT_SHARE ((tls13_server_handshake_step_t)7U)
#define TLS13_SERVER_HS_STEP_SEND_ENCRYPTED_EXTENSIONS ((tls13_server_handshake_step_t)8U)
#define TLS13_SERVER_HS_STEP_SEND_CERTIFICATE_REQUEST ((tls13_server_handshake_step_t)9U)
#define TLS13_SERVER_HS_STEP_SEND_CERTIFICATE ((tls13_server_handshake_step_t)10U)
#define TLS13_SERVER_HS_STEP_SEND_CERTIFICATE_VERIFY ((tls13_server_handshake_step_t)11U)
#define TLS13_SERVER_HS_STEP_SEND_FINISHED ((tls13_server_handshake_step_t)12U)
#define TLS13_SERVER_HS_STEP_DERIVE_APP_SECRETS ((tls13_server_handshake_step_t)13U)
#define TLS13_SERVER_HS_STEP_INSTALL_SERVER_APP_WRITE_KEYS ((tls13_server_handshake_step_t)14U)
#define TLS13_SERVER_HS_STEP_RECV_CLIENT_CERTIFICATE ((tls13_server_handshake_step_t)15U)
#define TLS13_SERVER_HS_STEP_RECV_CLIENT_CERTIFICATE_VERIFY ((tls13_server_handshake_step_t)16U)
#define TLS13_SERVER_HS_STEP_RECV_FINISHED ((tls13_server_handshake_step_t)17U)
#define TLS13_SERVER_HS_STEP_FLUSH_ACK ((tls13_server_handshake_step_t)18U)
#define TLS13_SERVER_HS_STEP_INSTALL_CLIENT_APP_READ_KEYS ((tls13_server_handshake_step_t)19U)
#define TLS13_SERVER_HS_STEP_SEND_NEW_SESSION_TICKET ((tls13_server_handshake_step_t)20U)
#include <limits.h>
#include "common/noxtls_time.h"
#ifdef __has_include
#if defined(ESP_PLATFORM) && __has_include("esp_timer.h")
#include "esp_timer.h"
#endif
#endif
#include "common/noxtls_memory.h"
#include "common/noxtls_debug_printf.h"
#include "common/noxtls_ct.h"
#include "noxtls_tls13.h"
#include "noxtls_tls13_config.h"
#include "noxtls_tls13_psk.h"
#if NOXTLS_FEATURE_HQC
#include "noxtls_tls13_hqc.h"
#endif
#include "noxtls_dtls13_epoch_policy.h"
#include "noxtls_dtls13_stateless.h"
#include "drbg/noxtls_drbg.h"
#include "certs/noxtls_x509.h"
#include "noxtls_tls_kdf.h"
#include "mac/noxtls_hmac.h"
#include "kdf/noxtls_hkdf.h"
#include "noxtls_tls_key_exchange.h"
#include "noxtls_tls_common.h"
#include "noxtls_tls_noxsight.h"
#include "noxtls_connection_memory.h"
#if NOXTLS_FEATURE_TLS12
#include "noxtls_tls12.h"
#endif
#include "pkc/rsa/noxtls_rsa.h"
#include "pkc/ecdsa/noxtls_ecdsa.h"
#include "pkc/ecc/noxtls_ecc.h"
#include "pkc/dh/noxtls_dh.h"
#include "pkc/x25519/noxtls_x25519.h"
#include "pkc/x448/noxtls_x448.h"
#include "pkc/ed25519/noxtls_ed25519.h"
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
#include "pkc/ed448/noxtls_ed448.h"
#endif
#if NOXTLS_FEATURE_ML_KEM
#include "pkc/mlkem/noxtls_mlkem.h"
#endif
#if NOXTLS_FEATURE_ML_DSA
#include "pkc/mldsa/noxtls_mldsa.h"
#endif
#if NOXTLS_FEATURE_SLH_DSA
#include "pkc/slhdsa/noxtls_slhdsa.h"
#endif
#if NOXTLS_FEATURE_FALCON
#include "pkc/falcon/noxtls_falcon.h"
#endif
#include "mdigest/noxtls_hash.h"
#include "mdigest/sha256/noxtls_sha256.h"
#include "mdigest/sha512/noxtls_sha512.h"
#include "noxtls_ct.h"

/* TLS 1.3 HKDF/Derive-Secret labels (const arrays for MISRA Rule 7.4). */
static const uint8_t s_tls13_label_traffic_upd[] = "traffic upd";
static const uint8_t s_tls13_label_key[] = "key";
static const uint8_t s_tls13_label_iv[] = "iv";
static const uint8_t s_tls13_label_sn[] = "sn";
static const uint8_t s_tls13_label_c_e_traffic[12] = "c e traffic";
static const uint8_t s_tls13_label_derived[] = "derived";
static const uint8_t s_tls13_label_finished[] = "finished";

#define TLS13_DTLS_HRR_COOKIE_MAX_LEN (TLS_CLIENT_HELLO_DEFAULT_SIZE - 512U)

static int tls13_is_dtls(const tls13_context_t *ctx);

static uint16_t tls13_configured_hqc_group(const tls13_context_t *ctx)
{
#if NOXTLS_FEATURE_HQC
    return ctx->hqc_group;
#else
    (void)ctx;
    return 0U;
#endif
}

/** RFC 8449 section 4: smallest record_size_limit a peer may advertise. */
#define TLS13_RECORD_SIZE_LIMIT_MIN (64U)

/** Consecutive post-handshake handshake messages (KeyUpdate, NewSessionTicket, ...) accepted without application data. */
#define TLS13_MAX_POST_HS_MESSAGES (32U)

/**
 * @brief Check that a peer certificate may sign the TLS 1.3 handshake (CertificateVerify)
 *
 * When the Key Usage extension is present it must assert digitalSignature (RFC 8446 4.4.2.2,
 * RFC 5280 4.2.1.3); keyEncipherment or keyAgreement alone does not authorise signing.
 *
 * @param[in] cert Parsed peer leaf certificate.
 * @return 1 if signing is allowed, 0 otherwise.
 */
static NOXTLS_UNUSED_ATTR int tls13_cert_allows_handshake_signature(const x509_certificate_t *cert)
{
    int allowed = 0;

    if(cert != NULL) {
        if(((cert->ext_flags & X509_EXT_FLAG_KEY_USAGE) == 0U) ||
           ((((uint32_t)cert->key_usage_bits) & X509_KEY_USAGE_DIGITAL_SIGNATURE) != 0U)) {
            allowed = 1;
        }
    }
    return allowed;
}

#if NOXTLS_FEATURE_ML_DSA
static noxtls_return_t tls13_cnsa2_check_local_chain(const uint8_t *der, uint32_t der_len,
                                                     const uint8_t **chain_der, const uint32_t *chain_lens,
                                                     uint32_t chain_count, uint32_t required_eku)
{
    x509_certificate_t cert;
    x509_certificate_chain_t chain;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((der == NULL) || (der_len == 0U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    (void)noxtls_x509_certificate_init(&cert);
    (void)noxtls_x509_certificate_chain_init(&chain);
    rc = noxtls_x509_certificate_parse_der_nocopy(&cert, der, der_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        if((chain_count > 0U) && ((chain_der == NULL) || (chain_lens == NULL))) {
            rc = NOXTLS_RETURN_INVALID_PARAM;
        }
        for(uint32_t i = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (i < chain_count); i += 1U) {
            if((chain_der[i] == NULL) || (chain_lens[i] == 0U)) {
                rc = NOXTLS_RETURN_INVALID_PARAM;
            } else {
                rc = noxtls_x509_certificate_chain_add_der_nocopy(&chain, chain_der[i], chain_lens[i]);
            }
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_x509_cnsa2_tls_auth_chain_is_compliant(&cert, &chain, required_eku);
        }
    }
    (void)noxtls_x509_certificate_chain_free(&chain);
    (void)noxtls_x509_certificate_free(&cert);
    return rc;
}
#endif

/**
 * @brief Free the parsed peer certificate view (server_cert_parsed or client_cert_parsed).
 *
 * The parsed certificate borrows ctx->server_cert / ctx->client_cert (DER), so it must be
 * released before that DER is freed or replaced. The DER itself is kept.
 * Used by both roles, so it is defined outside the client/server blocks.
 *
 * @param[in,out] ctx TLS 1.3 context.
 * @param[in] client_cert Nonzero for client_cert_parsed (server role), zero for server_cert_parsed.
 */
static void tls13_release_peer_cert_parsed(tls13_context_t *ctx, int client_cert)
{
    void **slot = (client_cert != 0) ? &ctx->client_cert_parsed : &ctx->server_cert_parsed;

    if(*slot != NULL) {
        (void)noxtls_x509_certificate_free((x509_certificate_t*)(*slot));
        (void)noxtls_free(*slot);
        *slot = NULL;
    }
}

/**
 * @brief Keep the identity of the PSK the handshake selected (noxtls_tls13_selected_psk_identity()).
 *
 * The copy lives in the context, so it survives the release of the handshake state.
 *
 * @param[in,out] ctx TLS 1.3 context.
 * @param[in] identity Selected identity, or NULL to forget the previous one.
 * @param[in] identity_len Its length.
 */
static void tls13_keep_selected_psk_identity(tls13_context_t *ctx, const uint8_t *identity, uint16_t identity_len)
{
    noxtls_secure_zero(ctx->selected_psk_identity, sizeof(ctx->selected_psk_identity));
    ctx->selected_psk_identity_len = 0U;
    ctx->selected_psk_identity_state = 0U;
    if((identity == NULL) || (identity_len == 0U)) {
        return;
    }
    if((size_t)identity_len > sizeof(ctx->selected_psk_identity)) {
        ctx->selected_psk_identity_state = 2U;
        return;
    }
    noxtls_copy_u8(ctx->selected_psk_identity, sizeof(ctx->selected_psk_identity), identity, (size_t)identity_len);
    ctx->selected_psk_identity_len = identity_len;
    ctx->selected_psk_identity_state = 1U;
}

#if NOXTLS_FEATURE_TLS_CLIENT
static noxtls_return_t tls13_store_hrr_cookie(tls13_context_t *ctx, const uint8_t *cookie, uint16_t cookie_len)
{
    uint8_t *copy = NULL;

    if((ctx == NULL) || (ctx->hs == NULL) || (cookie == NULL) || (cookie_len == 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    if((uint32_t)cookie_len > TLS13_DTLS_HRR_COOKIE_MAX_LEN) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    copy = (uint8_t*)NOXTLS_MALLOC(cookie_len);
    if(copy == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    noxtls_copy_u8(copy, (size_t)cookie_len, cookie, (size_t)cookie_len);

    if(ctx->hs->hrr_cookie != NULL) {
        (void)noxtls_free(ctx->hs->hrr_cookie);
    }
    ctx->hs->hrr_cookie = copy;
    ctx->hs->hrr_cookie_len = cookie_len;
#if NOXTLS_FEATURE_DTLS
    if(tls13_is_dtls(ctx) != 0) {
        uint8_t *dcopy = (uint8_t*)NOXTLS_MALLOC(cookie_len);
        if(dcopy == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        noxtls_copy_u8(dcopy, (size_t)cookie_len, cookie, (size_t)cookie_len);
        if(ctx->base.hrr_cookie != NULL) {
            (void)noxtls_free(ctx->base.hrr_cookie);
        }
        ctx->base.hrr_cookie = dcopy;
        ctx->base.hrr_cookie_len = cookie_len;
    }
#endif
    return NOXTLS_RETURN_SUCCESS;
}
#endif /* NOXTLS_FEATURE_TLS_CLIENT */

static uint8_t s_tls13_last_accept_fail_step[48];
static uint8_t s_tls13_last_connect_fail_step[48];
/** Sizes of the last TLS (stream) client handshake (noxtls_tls13_last_handshake_diag()). */
static noxtls_tls13_handshake_diag_t s_tls13_handshake_diag;
#if NOXTLS_FEATURE_KEYLOG && NOXTLS_HAVE_FILE_IO
static uint8_t tls13_keylog_path[512] = {0};
#endif

static int tls13_cnsa2_enabled(const tls13_context_t *ctx)
{
    return (((ctx != NULL) &&
             ((ctx->cnsa2_mode == NOXTLS_TLS13_CNSA2_PREFER) ||
              (ctx->cnsa2_mode == NOXTLS_TLS13_CNSA2_STRICT))) ? 1 : 0);
}

static int tls13_cnsa2_strict(const tls13_context_t *ctx)
{
    return (((ctx != NULL) && (ctx->cnsa2_mode == NOXTLS_TLS13_CNSA2_STRICT)) ? 1 : 0);
}

static int tls13_cnsa2_crypto_available(void)
{
    /* Compile-time feature set, decided by the preprocessor (MISRA 2.1 / 14.3). */
#if (NOXTLS_FEATURE_ML_KEM != 0) && (NOXTLS_FEATURE_ML_DSA != 0) && \
    (NOXTLS_FEATURE_AES_GCM != 0) && (NOXTLS_FEATURE_AES_256 != 0) && \
    (NOXTLS_FEATURE_SHA384 != 0) && (NOXTLS_FEATURE_SHA3 != 0) && \
    (NOXTLS_HAVE_TIME != 0) && (NOXTLS_TLS13_PEER_CERTIFICATES != 0)
    return 1;
#else
    return 0;
#endif
}

static int tls13_cnsa2_signature_algorithms_cert_first(const tls_extensions_t *extensions)
{
    uint32_t i = 0U;
    int compliant = 1;
    if((extensions == NULL) || (extensions->extensions == NULL)) {
        return 1;
    }
    for(i = 0U; i < extensions->count; i += 1U) {
        const tls_extension_t *ext = &extensions->extensions[i];
        if(ext->type == TLS_EXTENSION_SIGNATURE_ALGORITHMS_CERT) {
            if((ext->data == NULL) || (ext->length < 4U) ||
               ((((uint16_t)ext->data[0U] << 8U) | (uint16_t)ext->data[1U]) != (ext->length - 2U)) ||
               ((((uint16_t)ext->data[2U] << 8U) | (uint16_t)ext->data[3U]) != TLS_SIGSCHEME_MLDSA87)) {
                compliant = 0;
            }
            break;
        }
    }
    return compliant;
}

static noxtls_return_t tls13_cnsa2_verify_peer_policy(const x509_certificate_t *leaf,
                                                      const x509_certificate_chain_t *chain,
                                                      const noxtls_x509_verify_policy_t *policy,
                                                      const noxtls_x509_crl_t *fallback_crl,
                                                      uint32_t required_eku)
{
    noxtls_x509_verify_policy_t effective;
    if((leaf == NULL) || (chain == NULL) || (policy == NULL)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    effective = *policy;
    if((effective.required_eku != 0U) && (effective.required_eku != required_eku)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((fallback_crl != NULL) && (effective.crl != NULL) && (fallback_crl != effective.crl)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(effective.crl == NULL) {
        effective.crl = fallback_crl;
    }
    effective.required_eku = required_eku;
    return noxtls_x509_verify_cnsa2_tls_peer_cert_with_policy(leaf, chain, &effective, NULL);
}

static NOXTLS_UNUSED_ATTR int tls13_cnsa2_clienthello_offer_valid(const tls13_context_t *ctx, uint16_t first_suite)
{
    const tls_extensions_t *extensions = NULL;
    uint16_t want_version = TLS_VERSION_1_3;
    uint32_t i = 0U;
    uint8_t early_data_seen = 0U;
    uint8_t psk_seen = 0U;
    if((ctx == NULL) || (ctx->hs == NULL)) {
        return 0;
    }
    extensions = &ctx->hs->client_extensions;
#if NOXTLS_FEATURE_DTLS
    if(tls13_is_dtls(ctx) != 0) {
        want_version = DTLS_VERSION_1_3;
    }
#endif
    if((first_suite != TLS_CIPHER_SUITE_AES_256_GCM_SHA384) ||
       (extensions->supported_versions == NULL) || (extensions->supported_versions->count == 0U) ||
       (extensions->supported_versions->versions == NULL) ||
       (extensions->supported_versions->versions[0U] != want_version) ||
       (extensions->supported_groups == NULL) || (extensions->supported_groups->count == 0U) ||
       (extensions->supported_groups->groups == NULL) ||
       (extensions->supported_groups->groups[0U] != TLS_NAMED_GROUP_MLKEM1024) ||
       (extensions->key_share == NULL) || (extensions->key_share->count == 0U) ||
       (extensions->key_share->entries == NULL) ||
       (extensions->key_share->entries[0U].group != TLS_NAMED_GROUP_MLKEM1024) ||
       (extensions->signature_algorithms == NULL) || (extensions->signature_algorithms->count == 0U) ||
       (extensions->signature_algorithms->algorithms == NULL) ||
       (extensions->signature_algorithms->algorithms[0U] != TLS_SIGSCHEME_MLDSA87) ||
       (tls13_cnsa2_signature_algorithms_cert_first(extensions) == 0)) {
        return 0;
    }
    for(i = 0U; (extensions->extensions != NULL) && (i < extensions->count); i += 1U) {
        if(extensions->extensions[i].type == TLS_EXTENSION_EARLY_DATA) {
            early_data_seen = 1U;
        } else if(extensions->extensions[i].type == TLS_EXTENSION_PRE_SHARED_KEY) {
            psk_seen = 1U;
        } else {
            /* MISRA 15.7: other extensions do not affect the profile check */
        }
    }
    if((early_data_seen != 0U) || (psk_seen != 0U)) {
        return 0;
    }
    return 1;
}

static void tls13_cnsa2_mark_handshake_result(tls13_context_t *ctx)
{
    uint8_t auth_complete = 0U;

    if(ctx == NULL) {
        return;
    }
    ctx->cnsa2_established = 0U;
    if((tls13_cnsa2_enabled(ctx) == 0) ||
       (ctx->cnsa2_offer_valid == 0U) ||
       (ctx->cipher_suite != TLS_CIPHER_SUITE_AES_256_GCM_SHA384) ||
       (ctx->selected_kex_group != TLS_NAMED_GROUP_MLKEM1024) ||
       (ctx->selected_kex_is_hybrid != 0U) ||
       (ctx->psk_in_use != 0U) || (ctx->early_data_accepted != 0U) ||
       (ctx->early_data_sent != 0U)) {
        return;
    }
    if(ctx->base.base.role == TLS_ROLE_CLIENT) {
        auth_complete = ((ctx->cnsa2_peer_cert_valid != 0U) && (ctx->cnsa2_peer_cv_valid != 0U) &&
                         ((ctx->client_auth_requested == 0U) ||
                          ((ctx->cnsa2_local_cert_valid != 0U) && (ctx->cnsa2_local_cv_valid != 0U)))) ? 1U : 0U;
    } else if(ctx->base.base.role == TLS_ROLE_SERVER) {
        auth_complete = ((ctx->cnsa2_local_cert_valid != 0U) && (ctx->cnsa2_local_cv_valid != 0U) &&
                         (((ctx->request_client_auth == 0U) && (ctx->require_client_auth == 0U)) ||
                          ((ctx->cnsa2_peer_cert_valid != 0U) && (ctx->cnsa2_peer_cv_valid != 0U)))) ? 1U : 0U;
    } else {
        auth_complete = 0U;
    }
    ctx->cnsa2_established = auth_complete;
}

/* Forward declarations for local helpers used before definition */
static noxtls_return_t tls13_hash_messages(noxtls_hash_algos_t hash_algo,
                                           const uint8_t *messages,
                                           uint32_t messages_len,
                                           uint8_t *out_hash,
                                           uint32_t *out_hash_len);
static noxtls_return_t tls13_get_cipher_params(uint16_t cipher_suite,
                                                noxtls_hash_algos_t *hash_algo,
                                                uint32_t *hash_len,
                                                uint32_t *key_len);
static noxtls_return_t tls13_send_encrypted_handshake(tls13_context_t *ctx,
                                                      const uint8_t *msg,
                                                      uint32_t msg_len);
#if NOXTLS_FEATURE_TLS_CLIENT
static void tls13_connect_log_fail(const tls13_context_t *ctx, const uint8_t *step, noxtls_return_t rc);
#endif /* NOXTLS_FEATURE_TLS_CLIENT */
#if NOXTLS_FEATURE_TLS_SERVER
static void tls13_accept_log_fail(const tls13_context_t *ctx, const uint8_t *step, noxtls_return_t rc);
#endif /* NOXTLS_FEATURE_TLS_SERVER */
/** Static memory: where a context's memory comes from (unused in heap builds). */
typedef struct
{
    uint32_t profile;       /* NOXTLS_CONN_PROFILE_* */
    void *memory;           /* Caller block, or NULL for a library pool block */
    size_t memory_len;
    void *handshake;        /* Separate handshake block (_split init), or NULL */
    size_t handshake_len;
    uint8_t is_dtls;
} tls13_memory_bind_t;
static noxtls_return_t tls13_context_init_internal(tls13_context_t *ctx,
                                                   tls_role_t role,
                                                   uint8_t *record_workspace,
                                                   uint32_t record_workspace_len,
                                                   uint8_t *handshake_workspace,
                                                   uint32_t handshake_workspace_len,
                                                   const tls13_memory_bind_t *bind);
static noxtls_return_t tls13_context_init_bound(tls13_context_t *ctx, tls_role_t role,
                                                uint8_t *record_workspace, uint32_t record_workspace_len,
                                                uint8_t *handshake_workspace, uint32_t handshake_workspace_len,
                                                uint8_t is_dtls, uint32_t profile, void *memory, size_t memory_len);
static noxtls_return_t tls13_derive_handshake_keys_from_secret(tls13_context_t *ctx,
                                                               const uint8_t *shared_secret,
                                                               uint32_t shared_secret_len);
static noxtls_return_t tls13_derive_handshake_keys(tls13_context_t *ctx,
                                                   const uint8_t *shared_secret,
                                                   uint32_t shared_secret_len);
static int tls13_is_dtls(const tls13_context_t *ctx);
/* 1 when the PSK binders and resumption secrets of the context use the DTLS 1.3 HKDF label
 * prefix "dtls13" (RFC 9147 Section 5.9); 0 for TLS 1.3 and for a DTLS 1.3 context set to
 * the legacy labels (noxtls_dtls13_set_legacy_psk_labels()). */
#if NOXTLS_FEATURE_DTLS
#define TLS13_LABEL_DTLS(ctx) \
    (((tls13_is_dtls(ctx) != 0) && ((ctx)->dtls_legacy_psk_labels == 0U)) ? 1U : 0U)
#else
#define TLS13_LABEL_DTLS(ctx) 0U
#endif
static uint32_t tls13_rx_inner_limit(const tls13_context_t *ctx);
static uint8_t tls13_diag_applies(const tls13_context_t *ctx);
static void tls13_diag_note_record(const tls13_context_t *ctx, noxtls_return_t rc, const tls_record_t *record);
#if NOXTLS_TLS13_PEER_CERTIFICATES
static void tls13_diag_note_certificate(const tls13_context_t *ctx, const uint8_t *msg, uint32_t msg_len);
#endif
static void tls13_diag_note_failure(const tls13_context_t *ctx, noxtls_return_t rc);

/* The right-sized ServerHello builder buffers hold the largest key share entry and
 * ServerHello of the build (other builds use the default sizes). */
#if NOXTLS_CONFIG_STATIC_MEMORY && defined(NOXTLS_TLS13_SERVER_KEY_SHARE_MIN)
NOXTLS_STATIC_ASSERT((uint32_t)NOXTLS_TLS13_SERVER_KEY_SHARE_ALLOC >= (uint32_t)NOXTLS_TLS13_SERVER_KEY_SHARE_MIN,
                     tls13_server_key_share_alloc);
NOXTLS_STATIC_ASSERT((uint32_t)NOXTLS_TLS13_SERVER_HELLO_ALLOC >=
                     ((uint32_t)NOXTLS_TLS13_SERVER_HELLO_FIXED_MAX + (uint32_t)NOXTLS_TLS13_SERVER_KEY_SHARE_MIN),
                     tls13_server_hello_alloc);
#endif

/* Handshake workspace for a builder that may write up to @p need bytes, or NULL when
 * NOXTLS_TLS_HANDSHAKE_WORKSPACE_SIZE is configured smaller (the builder then allocates). */
#define TLS13_WORKSPACE_FOR(ctx, need) \
    (((uint32_t)TLS_HANDSHAKE_WORKSPACE_SIZE >= (uint32_t)(need)) ? (ctx)->handshake_workspace : NULL)

static noxtls_return_t tls13_connect_body(tls13_context_t *ctx);
static noxtls_return_t tls13_accept_body(tls13_context_t *ctx);
static noxtls_return_t tls13_send_early_data_body(tls13_context_t *ctx, const uint8_t *data, uint32_t len);
static noxtls_return_t tls13_send_body(tls13_context_t *ctx, const uint8_t *data, uint32_t len);
static noxtls_return_t tls13_send_key_update_body(tls13_context_t *ctx, uint8_t request_update);
static noxtls_return_t tls13_recv_body(tls13_context_t *ctx, uint8_t *data, uint32_t *len);
static noxtls_return_t tls13_close_body(tls13_context_t *ctx);

/* Static memory: 1 when a presented chain already holds the most intermediates
 * that NOXTLS_STATIC_CERT_CHAIN_DEPTH_MAX (leaf included) allows. */
#if NOXTLS_CONFIG_STATIC_MEMORY
NOXTLS_STATIC_ASSERT(NOXTLS_STATIC_CERT_CHAIN_DEPTH_MAX >= 1U, tls13_chain_depth);
#define TLS13_STATIC_CHAIN_FULL(chain) \
    (((chain)->count >= (uint32_t)(NOXTLS_STATIC_CERT_CHAIN_DEPTH_MAX - 1U)) ? 1 : 0)
#endif

/*
 * Public entry points. Static memory builds run each call in the connection's
 * allocation scope; at the end of the outermost call the handshake part of the
 * connection memory is released once the handshake no longer needs it. Every entry
 * point that can allocate for a connection uses them, so a call on one connection made
 * while another connection's call is running (an I/O callback that drives a second
 * connection) never allocates in the other connection's memory.
 */
#if NOXTLS_CONN_MEMORY
#define TLS13_SCOPE_BEGIN(ctx) \
    noxtls_mem_scope_t *scope_previous = noxtls_conn_mem_enter(((ctx) != NULL) ? &(ctx)->base.base : NULL)
#define TLS13_SCOPE_END(ctx) noxtls_conn_mem_leave((ctx), scope_previous)
#else
#define TLS13_SCOPE_BEGIN(ctx) (void)(ctx)
#define TLS13_SCOPE_END(ctx) (void)(ctx)
#endif

/**
 * @brief Allocate configuration storage of a context (for example its own certificate).
 *
 * Static memory: setters run outside the connection's API calls, so the allocation
 * is made in the connection's scope (handshake storage) instead of the global arena.
 *
 * @param[in] ctx Context being configured.
 * @param[in] size Bytes.
 * @return Storage or NULL.
 */
static uint8_t *tls13_conn_malloc(tls13_context_t *ctx, size_t size)
{
#if NOXTLS_CONN_MEMORY
    noxtls_mem_scope_t *previous = noxtls_conn_mem_enter(&ctx->base.base);
    uint8_t *ptr = (uint8_t *)NOXTLS_MALLOC(size);
    noxtls_conn_mem_leave(ctx, previous);
    return ptr;
#else
    (void)ctx;
    return (uint8_t *)NOXTLS_MALLOC(size);
#endif
}

#if NOXTLS_FEATURE_TLS_SERVER
static int tls13_group_is_ffdhe(uint16_t group);
#endif /* NOXTLS_FEATURE_TLS_SERVER */

static noxtls_return_t tls13_send_middlebox_compat_ccs(tls13_context_t *ctx);
static noxtls_return_t tls13_try_store_nst_from_handshake(tls13_context_t *ctx, const uint8_t *decrypted, uint32_t decrypted_len);
#if NOXTLS_FEATURE_TLS_SERVER
static int tls13_client_supports_signature_scheme(const tls13_context_t *ctx, uint16_t sig_scheme);
#endif /* NOXTLS_FEATURE_TLS_SERVER */
static void tls13_send_handshake_alert_for_error(tls13_context_t *ctx, noxtls_return_t rc);
#if NOXTLS_FEATURE_TLS_SERVER
static int tls13_ecdsa_scheme_matches_curve(ecc_curve_t curve_kind, uint16_t scheme);
#endif /* NOXTLS_FEATURE_TLS_SERVER */
#if !NOXTLS_CFG_TLS13_ALLOW_RSA_PKCS1_CERTVERIFY
#if NOXTLS_FEATURE_TLS_SERVER
static int tls13_sig_scheme_is_deprecated_rsa_pkcs1_tls13(uint16_t scheme);
#endif /* NOXTLS_FEATURE_TLS_SERVER */
#endif
#if NOXTLS_FEATURE_TLS_SERVER
static int tls13_server_can_sign_scheme(const tls13_context_t *ctx, uint16_t scheme);
static uint16_t tls13_select_server_certificate_sig_scheme_legacy(const tls13_context_t *ctx);
static void tls13_pick_server_ecdsa_identity_from_matrix(tls13_context_t *ctx);
#endif /* NOXTLS_FEATURE_TLS_SERVER */
static int tls13_ecdsa_sig_scheme_to_hash(uint16_t scheme, noxtls_hash_algos_t *out_hash);
#if NOXTLS_FEATURE_SLH_DSA
static uint16_t tls13_slhdsa_param_to_sig_scheme(noxtls_slhdsa_param_t param);
static noxtls_return_t tls13_slhdsa_sig_scheme_to_param(uint16_t scheme, noxtls_slhdsa_param_t *param);
#endif
#if NOXTLS_FEATURE_ML_DSA
static uint16_t tls13_mldsa_param_to_sig_scheme(noxtls_mldsa_param_t param);
static noxtls_mldsa_param_t tls13_mldsa_sig_scheme_to_param(uint16_t scheme);
#endif
static noxtls_return_t tls13_build_inner_plaintext(const uint8_t *content, uint32_t content_len,
                                                   uint8_t content_type, uint8_t *out_plaintext,
                                                   uint32_t *out_len);
static void tls13_release_handshake_cert_buffer(tls13_context_t *ctx, uint8_t *certificate);
static void tls13_free_client_key_shares(tls13_context_t *ctx);
static void tls13_free_server_key_share(tls13_context_t *ctx);
static void tls13_release_ecdhe_ctx(tls13_context_t *ctx);
#if NOXTLS_FEATURE_TLS_CLIENT
static void tls13_connect_log_fail_detail(const tls13_context_t *ctx,
                                          const uint8_t *prefix,
                                          const uint8_t *detail,
                                          noxtls_return_t rc);
#endif /* NOXTLS_FEATURE_TLS_CLIENT */
#if NOXTLS_FEATURE_TLS_SERVER
static void tls13_accept_log_fail_detail(const tls13_context_t *ctx,
                                         const uint8_t *prefix,
                                         const uint8_t *detail,
                                         noxtls_return_t rc);
#endif /* NOXTLS_FEATURE_TLS_SERVER */







/**
 * @brief Get the current time in microseconds
 *
 * @return The current time in microseconds
 */
#if NOXTLS_FEATURE_TLS_SERVER
static noxtls_return_t tls13_recv_client_certificate(tls13_context_t *ctx);
static noxtls_return_t tls13_recv_client_certificate_verify(tls13_context_t *ctx);
#endif /* NOXTLS_FEATURE_TLS_SERVER */

#if NOXTLS_TLS13_ACCEPT_TIMING
#define TLS13_ACCEPT_TIMING(ctx, field, value) ((ctx)->last_accept_timing.field = (value))
#else
#define TLS13_ACCEPT_TIMING(ctx, field, value) ((void)(value))
#endif

#if NOXTLS_FEATURE_TLS_SERVER
static uint64_t tls13_profile_now_us(void)
{
#if NOXTLS_TLS13_ACCEPT_TIMING
    return noxtls_time_mono_us();
#else
    return 0U;
#endif
}

/**
 * @brief Get the elapsed time in microseconds
 *
 * @param[in] start_us The start time in microseconds
 * @return The elapsed time in microseconds
 */
static uint64_t tls13_profile_elapsed_us(uint64_t start_us)
{
    uint64_t now_us = tls13_profile_now_us();

    if(now_us < start_us) {
        return 0U;
    }
    return now_us - start_us;
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */

static size_t tls13_join_step(uint8_t *step, size_t step_size, const uint8_t *prefix, const uint8_t *detail)
{
    size_t pos = 0U;
    if((step == NULL) || (step_size == 0U) || (prefix == NULL) || (detail == NULL)) {
        return 0U;
    }
    while((prefix[pos] != 0U) && (pos + 2U < step_size)) {
        step[pos] = prefix[pos];
        pos += 1U;
    }
    if((pos + 1U) < step_size) {
        step[pos] = (uint8_t)'/';
        pos += 1U;
    }
    {
        size_t d = 0U;
        while((detail[d] != 0U) && (pos + 1U < step_size)) {
            step[pos] = detail[d];
            pos += 1U;
            d += 1U;
        }
    }
    step[pos] = 0U;
    return pos;
}

#if NOXTLS_FEATURE_TLS_CLIENT
static void tls13_connect_log_fail_detail(const tls13_context_t *ctx,
                                          const uint8_t *prefix,
                                          const uint8_t *detail,
                                          noxtls_return_t rc)
{
    uint8_t step[48];

    if((detail == NULL) || (detail[0] == 0U)) {
        tls13_connect_log_fail(ctx, prefix, rc);
        return;
    }

    {
        size_t joined_len = tls13_join_step(step, sizeof(step), prefix, detail);
        if((joined_len == 0U) || (joined_len >= sizeof(step))) {
            tls13_connect_log_fail(ctx, prefix, rc);
            return;
        }
    }

    tls13_connect_log_fail(ctx, step, rc);
}
#endif /* NOXTLS_FEATURE_TLS_CLIENT */

/**
 * @brief Check if a named group is a ML-KEM group
 *
 * @param[in] group The named group to check
 * @return 1 if the group is a ML-KEM group, 0 otherwise
 */
static int tls13_group_is_mlkem(uint16_t group)
{
    return ((group == TLS_NAMED_GROUP_MLKEM512) ||
           (group == TLS_NAMED_GROUP_MLKEM768) ||
           (group == TLS_NAMED_GROUP_MLKEM1024)) ? 1 : 0;
}

/**
 * @brief Check if a named group is a hybrid group
 *
 * @param[in] group The named group to check
 * @return 1 if the group is a hybrid group, 0 otherwise
 */
static int tls13_group_is_hybrid(uint16_t group)
{
    return ((group == TLS_NAMED_GROUP_X25519_MLKEM512) ||
           (group == TLS_NAMED_GROUP_X25519_MLKEM768) ||
           (group == TLS_NAMED_GROUP_X25519_MLKEM768_LEGACY) ||
           (group == TLS_NAMED_GROUP_X25519_MLKEM1024)) ? 1 : 0;
}

#if NOXTLS_FEATURE_TLS_SERVER
/**
 * @brief Check if a named group is supported by the server
 *
 * @param[in] group The named group to check
 * @return 1 if the group is supported by the server, 0 otherwise
 */
static int tls13_server_supports_group(uint16_t group)
{
#if NOXTLS_TLS_ALGORITHM_FILTER
    if(noxtls_tls_named_group_is_available(group) == 0) {
        return 0;
    }
#endif
#if NOXTLS_FEATURE_ML_KEM
    {
        int is_mlkem = tls13_group_is_mlkem(group);
        int is_hybrid = tls13_group_is_hybrid(group);
        if((is_mlkem != 0) || (is_hybrid != 0)) {
            return 1;
        }
    }
#endif
    {
        int is_ffdhe = tls13_group_is_ffdhe(group);
        return (((group == TLS_NAMED_GROUP_X25519) ||
               (group == TLS_NAMED_GROUP_X448) ||
               (group == TLS_NAMED_GROUP_SECP256R1) ||
               (group == TLS_NAMED_GROUP_SECP384R1) ||
               (group == TLS_NAMED_GROUP_SECP521R1) || (is_ffdhe != 0)) ? 1 :  0);
    }
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */

/**
 * @brief Get the ML-KEM parameter for a named group
 *
 * @param[in] group The named group to get the ML-KEM parameter for
 * @return The ML-KEM parameter
 */
static noxtls_mlkem_param_t tls13_group_mlkem_param(uint16_t group)
{
    switch(group) {
        case TLS_NAMED_GROUP_MLKEM512:
        case TLS_NAMED_GROUP_X25519_MLKEM512:
            return NOXTLS_MLKEM_512;
        case TLS_NAMED_GROUP_MLKEM768:
        case TLS_NAMED_GROUP_X25519_MLKEM768:
        case TLS_NAMED_GROUP_X25519_MLKEM768_LEGACY:
            return NOXTLS_MLKEM_768;
        case TLS_NAMED_GROUP_MLKEM1024:
        case TLS_NAMED_GROUP_X25519_MLKEM1024:
            return NOXTLS_MLKEM_1024;
        default:
            return NOXTLS_MLKEM_NONE;
    }
}

#if NOXTLS_FEATURE_TLS_CLIENT
/**
 * @brief Build the supported groups list
 *
 * @param[in] groups The groups to build the supported groups list from
 * @param[in] max_groups The maximum number of groups to build the supported groups list from
 * @return The number of groups in the supported groups list
 */
static uint32_t tls13_build_supported_groups(uint16_t *groups, uint32_t max_groups)
{
    uint32_t count = 0U;
    if((groups == NULL) || (max_groups == 0U)) {
        return 0U;
    }

#if NOXTLS_CFG_TLS13_PREFER_SECP256R1_OVER_X25519
    groups[count] = TLS_NAMED_GROUP_SECP256R1;
    count += 1U;
    if(count < max_groups) {
        groups[count] = TLS_NAMED_GROUP_X25519;
        count += 1U;
    }
#else
    groups[count] = TLS_NAMED_GROUP_X25519;
    count += 1U;
    if(count < max_groups) {
        groups[count] = TLS_NAMED_GROUP_SECP256R1;
        count += 1U;
    }
#endif
    if(count < max_groups) {
        groups[count] = TLS_NAMED_GROUP_SECP384R1;
        count += 1U;
    }
#if NOXTLS_FEATURE_ML_KEM
    if(count < max_groups) {
        groups[count] = TLS_NAMED_GROUP_MLKEM512;
        count += 1U;
    }
    if(count < max_groups) {
        groups[count] = TLS_NAMED_GROUP_MLKEM768;
        count += 1U;
    }
    if(count < max_groups) {
        groups[count] = TLS_NAMED_GROUP_MLKEM1024;
        count += 1U;
    }
    if(count < max_groups) {
        groups[count] = TLS_NAMED_GROUP_X25519_MLKEM512;
        count += 1U;
    }
    if(count < max_groups) {
        groups[count] = TLS_NAMED_GROUP_X25519_MLKEM768;
        count += 1U;
    }
    if(count < max_groups) {
        groups[count] = TLS_NAMED_GROUP_X25519_MLKEM1024;
        count += 1U;
    }
#endif
    return count;
}

/**
 * @brief Build the signature algorithms list
 *
 * @param[in] algorithms The algorithms to build the signature algorithms list from
 * @param[in] max_algorithms The maximum number of algorithms to build the signature algorithms list from
 * @return The number of algorithms in the signature algorithms list
 */
static uint32_t tls13_build_signature_algorithms(uint16_t *algorithms, uint32_t max_algorithms)
{
    uint32_t count = 0U;
    if((algorithms == NULL) || (max_algorithms == 0U)) {
        return 0U;
    }
    algorithms[count] = TLS_SIGSCHEME_ECDSA_SECP256R1_SHA256;
    count += 1U;
    if(count < max_algorithms) {
        algorithms[count] = TLS_SIGSCHEME_RSA_PSS_RSAE_SHA256;
        count += 1U;
    }
    if(count < max_algorithms) {
        algorithms[count] = TLS_SIGSCHEME_ED25519;
        count += 1U;
    }
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
    if(count < max_algorithms) {
        algorithms[count] = TLS_SIGSCHEME_ED448;
        count += 1U;
    }
#endif
    if(count < max_algorithms) {
        algorithms[count] = 0x0401U; /* rsa_pkcs1_sha256 */
        count += 1U;
    }
    if(count < max_algorithms) {
        algorithms[count] = TLS_SIGSCHEME_ECDSA_SECP384R1_SHA384;
        count += 1U;
    }
    if(count < max_algorithms) {
        algorithms[count] = 0x0805U; /* rsa_pss_rsae_sha384 */
        count += 1U;
    }
#if NOXTLS_FEATURE_ML_DSA
    if(count < max_algorithms) {
        algorithms[count] = TLS_SIGSCHEME_MLDSA44;
        count += 1U;
    }
    if(count < max_algorithms) {
        algorithms[count] = TLS_SIGSCHEME_MLDSA65;
        count += 1U;
    }
    if(count < max_algorithms) {
        algorithms[count] = TLS_SIGSCHEME_MLDSA87;
        count += 1U;
    }
    if(count < max_algorithms) {
        algorithms[count] = TLS_SIGSCHEME_RSA_PSS_SHA256_MLDSA44;
        count += 1U;
    }
    if(count < max_algorithms) {
        algorithms[count] = TLS_SIGSCHEME_RSA_PSS_SHA256_MLDSA65;
        count += 1U;
    }
    if(count < max_algorithms) {
        algorithms[count] = TLS_SIGSCHEME_RSA_PSS_SHA384_MLDSA87;
        count += 1U;
    }
#endif
#if NOXTLS_FEATURE_SLH_DSA
    if(count < max_algorithms) {
        algorithms[count] = TLS_SIGSCHEME_SLHDSA_SHA2_128S;
        count += 1U;
    }
    if(count < max_algorithms) {
        algorithms[count] = TLS_SIGSCHEME_SLHDSA_SHA2_128F;
        count += 1U;
    }
    if(count < max_algorithms) {
        algorithms[count] = TLS_SIGSCHEME_SLHDSA_SHA2_192S;
        count += 1U;
    }
    if(count < max_algorithms) {
        algorithms[count] = TLS_SIGSCHEME_SLHDSA_SHA2_192F;
        count += 1U;
    }
    if(count < max_algorithms) {
        algorithms[count] = TLS_SIGSCHEME_SLHDSA_SHA2_256S;
        count += 1U;
    }
    if(count < max_algorithms) {
        algorithms[count] = TLS_SIGSCHEME_SLHDSA_SHA2_256F;
        count += 1U;
    }
    if(count < max_algorithms) {
        algorithms[count] = TLS_SIGSCHEME_SLHDSA_SHAKE_128S;
        count += 1U;
    }
    if(count < max_algorithms) {
        algorithms[count] = TLS_SIGSCHEME_SLHDSA_SHAKE_128F;
        count += 1U;
    }
    if(count < max_algorithms) {
        algorithms[count] = TLS_SIGSCHEME_SLHDSA_SHAKE_192S;
        count += 1U;
    }
    if(count < max_algorithms) {
        algorithms[count] = TLS_SIGSCHEME_SLHDSA_SHAKE_192F;
        count += 1U;
    }
    if(count < max_algorithms) {
        algorithms[count] = TLS_SIGSCHEME_SLHDSA_SHAKE_256S;
        count += 1U;
    }
    if(count < max_algorithms) {
        algorithms[count] = TLS_SIGSCHEME_SLHDSA_SHAKE_256F;
        count += 1U;
    }
#endif
#if NOXTLS_FEATURE_FALCON
    if(count < max_algorithms) {
        algorithms[count] = TLS_SIGSCHEME_FALCON512;
        count += 1U;
    }
    if(count < max_algorithms) {
        algorithms[count] = TLS_SIGSCHEME_FALCON1024;
        count += 1U;
    }
#endif
    return count;
}

/**
 * @brief Check that a server-chosen CertificateVerify scheme was offered in our ClientHello
 *
 * Rebuilds the same list send_client_hello serialised (integrator list or the 16-entry
 * default, filtered by availability) and looks the scheme up in it (RFC 8446 section 4.4.3).
 *
 * @param[in] ctx Client context.
 * @param[in] sig_scheme Scheme from the server CertificateVerify.
 * @return 1 if the scheme was offered, 0 otherwise.
 */
static NOXTLS_UNUSED_ATTR int tls13_client_offered_signature_scheme(const tls13_context_t *ctx, uint16_t sig_scheme)
{
    uint16_t defaults[16];
    const uint16_t *list = defaults;
    uint32_t count = 0U;
    uint32_t i = 0U;
    int found = 0;

    if(tls13_cnsa2_enabled(ctx) != 0) {
        if(sig_scheme == TLS_SIGSCHEME_MLDSA87) {
            return tls13_cnsa2_crypto_available();
        }
        if(tls13_cnsa2_strict(ctx) != 0) {
            return 0;
        }
    }

#if NOXTLS_TLS_ALGORITHM_FILTER
    if(noxtls_tls_signature_scheme_is_available(sig_scheme) == 0) {
        return 0;
    }
#endif
    if((ctx->client_signature_algorithms != NULL) && (ctx->client_signature_algorithms_count > 0U)) {
        list = ctx->client_signature_algorithms;
        count = ctx->client_signature_algorithms_count;
    } else {
        count = tls13_build_signature_algorithms(defaults, (uint32_t)(sizeof(defaults) / sizeof(defaults[0])));
    }
    for(i = 0U; i < count; i += 1U) {
        if(list[i] == sig_scheme) {
            found = 1;
        }
    }
    return found;
}
#endif /* NOXTLS_FEATURE_TLS_CLIENT */

#if NOXTLS_FEATURE_ML_KEM

/**
 * @brief Combine the classical and PQ secrets
 *
 * @param[in] ctx The context to combine the classical and PQ secrets from
 * @param[in] classical_secret The classical secret
 * @param[in] classical_secret_len The length of the classical secret
 * @param[in] pq_secret The PQ secret
 * @param[in] pq_secret_len The length of the PQ secret
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context is NULL, or NOXTLS_RETURN_INVALID_PARAM 
 *         if the classical or PQ secret is invalid or the combination fails
 */
static noxtls_return_t tls13_combine_hybrid_secrets(tls13_context_t *ctx,
                                                    const uint8_t *classical_secret,
                                                    uint32_t classical_secret_len,
                                                    const uint8_t *pq_secret,
                                                    uint32_t pq_secret_len)
{
    noxtls_sha_ctx_t sha_ctx;
    uint8_t digest[32];
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL || classical_secret == NULL || pq_secret == NULL ||
       classical_secret_len == 0U || pq_secret_len == 0U) {
        return NOXTLS_RETURN_NULL;
    }

    rc = noxtls_sha256_init(&sha_ctx, NOXTLS_HASH_SHA_256);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha256_update(&sha_ctx, (uint8_t *)classical_secret, classical_secret_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha256_update(&sha_ctx, (uint8_t *)pq_secret, pq_secret_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha256_finish(&sha_ctx, digest);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_copy_u8((uint8_t *)(ctx->hs->hybrid_shared_secret), sizeof(digest), (const uint8_t *)(digest), sizeof(digest));
        ctx->hs->hybrid_shared_secret_len = (uint32_t)sizeof(digest);
    }
    /* The hash state and digest hold the combined shared secret: wipe on every exit. */
    noxtls_secure_zero(&sha_ctx, sizeof(sha_ctx));
    noxtls_secure_zero(digest, sizeof(digest));
    return rc;
}
#endif /* NOXTLS_FEATURE_ML_KEM */

#if NOXTLS_FEATURE_TLS_SERVER
/**
 * @brief Check if the client supports a named group
 *
 * @param[in] ctx The context to check if the client supports the named group from
 * @param[in] group The named group to check if the client supports
 * @return 1 if the client supports the named group, 0 otherwise
 */
static int tls13_client_supports_group(const tls13_context_t *ctx, uint16_t group)
{
    uint32_t i = 0U;
    if((ctx == NULL) || (ctx->hs->client_extensions.supported_groups == NULL)) {
        return 0;
    }
    for(i = 0U; i < ctx->hs->client_extensions.supported_groups->count; i += 1U) {
        if(ctx->hs->client_extensions.supported_groups->groups[i] == group) {
            return 1;
        }
    }
    return 0;
}

/**
 * @brief Check if the client has a key share for a named group
 *
 * @param[in] ctx The context to check if the client has a key share for the named group from
 * @param[in] group The named group to check if the client has a key share for
 * @return 1 if the client has a key share for the named group, 0 otherwise
 */
static int tls13_client_has_key_share_for_group(const tls13_context_t *ctx, uint16_t group)
{
    uint32_t i = 0U;
    if((ctx == NULL) || (ctx->hs->client_key_shares == NULL)) {
        return 0;
    }
    for(i = 0U; i < ctx->hs->client_key_shares_count; i += 1U) {
        if(ctx->hs->client_key_shares[i].group == group) {
            return 1;
        }
    }
    return 0;
}

/**
 * @brief Check if a named group is a FFDHE group
 *
 * @param[in] group The named group to check
 * @return 1 if the group is a FFDHE group, 0 otherwise
 */
static int tls13_group_is_ffdhe(uint16_t group)
{
    return ((group == TLS_NAMED_GROUP_FFDHE2048) ||
           (group == TLS_NAMED_GROUP_FFDHE3072) ||
           (group == TLS_NAMED_GROUP_FFDHE4096) ||
           (group == TLS_NAMED_GROUP_FFDHE6144) ||
           (group == TLS_NAMED_GROUP_FFDHE8192)) ? 1 : 0;
}

/**
 * RFC 8446 appendix B.3.1.4 reserved/obsolete NamedGroup codepoints for TLS 1.3.
 * Matches tlsfuzzer test_tls13_obsolete_curves.py (client MUST NOT advertise these).
 */
/**
 * @brief Check if a named group is obsolete for TLS 1.3
 *
 * @param[in] group The named group to check
 * @return 1 if the group is obsolete, 0 otherwise
 */
static int tls13_named_group_obsolete_tls13(uint16_t group)
{
    if((group >= 0x0001U) && (group <= 0x0016U)) {
        return 1;
    }
    if((group >= 0x001AU) && (group <= 0x001CU)) {
        return 1;
    }
    if((group == 0xFF01U) || (group == 0xFF02U)) {
        return 1;
    }
    return 0;
}

/**
 * @brief Reject obsolete groups offered in key_share (not merely advertised).
 *
 * Advertising obsolete NamedGroups in supported_groups is ignored (treated like
 * unknown groups) so long unknown-only lists yield handshake_failure when none
 * are mutually supported (tlsfuzzer test_tls13_no_unknown_groups). A key_share
 * entry for an obsolete group is still illegal_parameter.
 *
 * @param[in] ctx The context to reject the obsolete client named groups from
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context is NULL, or NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER if a key_share uses an obsolete group
 */
static noxtls_return_t tls13_reject_obsolete_client_named_groups(const tls13_context_t *ctx)
{
    uint32_t i = 0U;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->hs->client_extensions.key_share != NULL) {
        for(i = 0U; i < ctx->hs->client_extensions.key_share->count; i += 1U) {
            if(tls13_named_group_obsolete_tls13(ctx->hs->client_extensions.key_share->entries[i].group) != 0) {
                return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
            }
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * RFC 8446 key_share: reject duplicate NamedGroup entries and shares for groups
 * not listed in supported_groups (tlsfuzzer test_tls13_ffdhe_groups).
 */
/**
 * @brief Validate the client key share list
 *
 * @param[in] ctx The context to validate the client key share list from
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context is NULL, or NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER if the client key share list is invalid
 */
static noxtls_return_t tls13_validate_client_key_share_list(const tls13_context_t *ctx)
{
    const tls_key_share_list_extension_t *ks;
    uint32_t i = 0U;
    uint32_t j = 0U;

    if((ctx == NULL) || (ctx->hs->client_extensions.key_share == NULL)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    ks = ctx->hs->client_extensions.key_share;
    for(i = 0U; i < ks->count; i += 1U) {
        for(j = i + 1U; j < ks->count; j += 1U) {
            if(ks->entries[i].group == ks->entries[j].group) {
                return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
            }
        }
    }
    if((ctx->hs->client_extensions.supported_groups != NULL) && (ctx->hs->client_extensions.supported_groups->groups != NULL)) {
        for(i = 0U; i < ks->count; i += 1U) {
            uint16_t g = (uint16_t)(ks->entries[i].group);
            uint8_t found = 0U;
            for(j = 0U; j < ctx->hs->client_extensions.supported_groups->count; j += 1U) {
                if(ctx->hs->client_extensions.supported_groups->groups[j] == g) {
                    found = 1U;
                    break;
                }
            }
            if(found == 0U) {
                return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
            }
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Validate the client key share
 *
 * @param[in] entry The client key share to validate
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the entry is NULL, or NOXTLS_RETURN_INVALID_PARAM if the client key share is invalid
 */
static noxtls_return_t tls13_validate_client_key_share(const tls_key_share_extension_t *entry)
{
    static const uint8_t x25519_all_zero[NOXTLS_X25519_KEY_SIZE] = { 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U };
    static const uint8_t x25519_one[NOXTLS_X25519_KEY_SIZE] = { 1U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U };
    static const uint8_t x448_all_zero[NOXTLS_X448_KEY_SIZE] = { 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U };
    static const uint8_t x448_one[NOXTLS_X448_KEY_SIZE] = { 1U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U };
    ecc_curve_t curve_type = NOXTLS_ECC_SECP256R1;
    ecc_point_t point;
    ecc_key_t curve_key;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint32_t j = 0U;
    uint8_t all_zero_x = 1U;
    uint8_t all_zero_y = 1U;

    if(entry == NULL) {
        return NOXTLS_RETURN_NULL;
    }
#if NOXTLS_FEATURE_HQC
    const tls13_hqc_group_t *hqc = tls13_hqc_group(entry->group);
    if(hqc != NULL) {
        return ((entry->key_exchange != NULL) &&
                (entry->key_exchange_len == tls13_hqc_client_share_len(hqc))) ?
                NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }
#endif
    if(entry->group == TLS_NAMED_GROUP_X25519) {
        if((entry->key_exchange_len != NOXTLS_X25519_KEY_SIZE) || (entry->key_exchange == NULL)) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        int weak_share = (noxtls_secret_memcmp(entry->key_exchange, x25519_all_zero, (size_t)(NOXTLS_X25519_KEY_SIZE)) == 0) ? 1 : 0;
        if(weak_share == 0) {
            weak_share = (noxtls_secret_memcmp(entry->key_exchange, x25519_one, (size_t)(NOXTLS_X25519_KEY_SIZE)) == 0) ? 1 : 0;
        }
        if(weak_share != 0) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
    } else if(entry->group == TLS_NAMED_GROUP_X448) {
        if((entry->key_exchange_len != NOXTLS_X448_KEY_SIZE) || (entry->key_exchange == NULL)) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        int weak_share = (noxtls_secret_memcmp(entry->key_exchange, x448_all_zero, (size_t)(NOXTLS_X448_KEY_SIZE)) == 0) ? 1 : 0;
        if(weak_share == 0) {
            weak_share = (noxtls_secret_memcmp(entry->key_exchange, x448_one, (size_t)(NOXTLS_X448_KEY_SIZE)) == 0) ? 1 : 0;
        }
        if(weak_share != 0) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
    } else if((entry->group == TLS_NAMED_GROUP_SECP256R1) ||
              (entry->group == TLS_NAMED_GROUP_SECP384R1) ||
              (entry->group == TLS_NAMED_GROUP_SECP521R1)) {
        if(entry->key_exchange == NULL) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        rc = noxtls_tls_named_group_to_ecc_curve(entry->group, &curve_type);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        rc = noxtls_tls_decode_ecc_point_uncompressed(entry->key_exchange, entry->key_exchange_len, &point, curve_type);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        for(j = 0U; j < point.size; j += 1U) {
            if(point.x[j] != 0U) {
                all_zero_x = 0U;
            }
            if(point.y[j] != 0U) {
                all_zero_y = 0U;
            }
        }
        if((all_zero_x != 0U) && (all_zero_y != 0U)) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        rc = noxtls_ecc_key_init(&curve_key, curve_type);
        if((rc != NOXTLS_RETURN_SUCCESS) || (curve_key.curve == NULL)) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        rc = noxtls_ecc_point_is_on_curve(&point, curve_key.curve);
        (void)noxtls_ecc_key_free(&curve_key);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
#if NOXTLS_FEATURE_DH
    } else if(tls13_group_is_ffdhe(entry->group) != 0) {
        rc = noxtls_dh_ffdhe_validate_client_key_share(entry->group, entry->key_exchange, entry->key_exchange_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
#endif
#if NOXTLS_FEATURE_ML_KEM
    } else if(tls13_group_mlkem_param(entry->group) != NOXTLS_MLKEM_NONE) {
        /* ML-KEM and hybrid shares must have exactly the encapsulation-key size of their
         * parameter set (plus the X25519 share and, for the length-prefixed hybrid
         * encodings, both 2-byte length fields), checked before the share is stored. */
        uint32_t pk_len = noxtls_mlkem_public_key_len(tls13_group_mlkem_param(entry->group));
        uint32_t want = 0U;
        if((entry->key_exchange == NULL) || (pk_len == 0U)) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        if(tls13_group_is_mlkem(entry->group) != 0) {
            want = pk_len;
        } else if(entry->group == TLS_NAMED_GROUP_X25519_MLKEM768) {
            want = (uint32_t)NOXTLS_X25519_KEY_SIZE + pk_len;
        } else {
            want = 2U + (uint32_t)NOXTLS_X25519_KEY_SIZE + 2U + pk_len;
        }
        if((uint32_t)entry->key_exchange_len != want) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        if((want == (2U + (uint32_t)NOXTLS_X25519_KEY_SIZE + 2U + pk_len)) &&
           (((((uint32_t)entry->key_exchange[0] << 8U) | (uint32_t)entry->key_exchange[1]) != (uint32_t)NOXTLS_X25519_KEY_SIZE) ||
            ((((uint32_t)entry->key_exchange[2U + NOXTLS_X25519_KEY_SIZE] << 8U) |
              (uint32_t)entry->key_exchange[3U + NOXTLS_X25519_KEY_SIZE]) != pk_len))) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
#endif
    }
     else {
         /* MISRA 15.7: no remaining alternative */
     }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Select the server group
 *
 * @param[in] ctx The context to select the server group from
 * @return The selected server group
 */
static uint16_t tls13_select_server_group(const tls13_context_t *ctx)
{
    static const uint16_t preferred_groups[] = {
#if NOXTLS_FEATURE_ML_KEM
        TLS_NAMED_GROUP_X25519_MLKEM768,
        TLS_NAMED_GROUP_X25519_MLKEM768_LEGACY,
        TLS_NAMED_GROUP_MLKEM768,
        TLS_NAMED_GROUP_X25519_MLKEM512,
        TLS_NAMED_GROUP_MLKEM512,
        TLS_NAMED_GROUP_X25519_MLKEM1024,
        TLS_NAMED_GROUP_MLKEM1024,
#endif
#if NOXTLS_CFG_TLS13_PREFER_SECP256R1_OVER_X25519
        TLS_NAMED_GROUP_SECP256R1,
        TLS_NAMED_GROUP_X25519,
#else
        TLS_NAMED_GROUP_X25519,
        TLS_NAMED_GROUP_SECP256R1,
#endif
        TLS_NAMED_GROUP_X448,
        TLS_NAMED_GROUP_SECP384R1,
        TLS_NAMED_GROUP_SECP521R1,
        /* Prefer smaller FFDHE groups first when the client offers several (cost + interop). */
        TLS_NAMED_GROUP_FFDHE2048,
        TLS_NAMED_GROUP_FFDHE3072,
        TLS_NAMED_GROUP_FFDHE4096,
        TLS_NAMED_GROUP_FFDHE6144,
        TLS_NAMED_GROUP_FFDHE8192
    };
    uint32_t i = 0U;
#if NOXTLS_FEATURE_HQC
    const uint16_t hqc_group = tls13_configured_hqc_group(ctx);
    if(hqc_group != 0U) {
        return ((tls13_client_supports_group(ctx, hqc_group) != 0) &&
                (tls13_client_has_key_share_for_group(ctx, hqc_group) != 0)) ? hqc_group : 0U;
    }
#endif
    if(tls13_cnsa2_strict(ctx) != 0) {
        return ((tls13_client_supports_group(ctx, TLS_NAMED_GROUP_MLKEM1024) != 0) &&
                (tls13_client_has_key_share_for_group(ctx, TLS_NAMED_GROUP_MLKEM1024) != 0)) ?
                TLS_NAMED_GROUP_MLKEM1024 : 0U;
    }
    for(i = 0U; i < (uint32_t)(sizeof(preferred_groups) / sizeof(preferred_groups[0])); i += 1U) {
        uint16_t g = preferred_groups[i];
#if NOXTLS_TLS_ALGORITHM_FILTER
        if(noxtls_tls_named_group_is_available(g) == 0) {
            continue;
        }
#endif
        {
            int supports = tls13_client_supports_group(ctx, g);
            int has_share = tls13_client_has_key_share_for_group(ctx, g);
            if((supports != 0) && (has_share != 0)) {
                return g;
            }
        }
    }
    /* Fallback: choose first client key share we can process with current build. */
    if((ctx != NULL) && (ctx->hs->client_key_shares != NULL)) {
        for(i = 0U; i < ctx->hs->client_key_shares_count; i += 1U) {
            uint16_t g = (uint16_t)(ctx->hs->client_key_shares[i].group);
#if NOXTLS_FEATURE_ML_KEM
            {
                int is_mlkem = tls13_group_is_mlkem(g);
                int is_hybrid = tls13_group_is_hybrid(g);
                if((is_mlkem != 0) || (is_hybrid != 0)) {
                    return g;
                }
            }
#endif
            if(tls13_server_supports_group(g) != 0) {
                return g;
            }
        }
    }

    return 0U;
}

/**
 * @brief Select the HRR group
 *
 * @param[in] ctx The context to select the HRR group from
 * @return The selected HRR group
 */
static uint16_t tls13_select_hrr_group(const tls13_context_t *ctx)
{
    uint32_t i = 0U;
    if((ctx == NULL) || (ctx->hs == NULL) || (ctx->hs->client_extensions.supported_groups == NULL) ||
       (ctx->hs->client_extensions.supported_groups->groups == NULL)) {
        return 0U;
    }
    /* SECURITY (NX-B43): CNSA 2.0 strict mode permits only pure ML-KEM-1024. */
    if(tls13_cnsa2_strict(ctx) != 0) {
        return ((tls13_server_supports_group(TLS_NAMED_GROUP_MLKEM1024) != 0) &&
                (tls13_client_supports_group(ctx, TLS_NAMED_GROUP_MLKEM1024) != 0)) ?
               TLS_NAMED_GROUP_MLKEM1024 : 0U;
    }
#if NOXTLS_FEATURE_HQC
    const uint16_t hqc_group = tls13_configured_hqc_group(ctx);
    if(hqc_group != 0U) {
        return (tls13_client_supports_group(ctx, hqc_group) != 0) ? hqc_group : 0U;
    }
#endif
    /*
     * For HRR, select the first server-supported group from the client's
     * supported_groups list so behavior follows client-advertised preference.
     */
    for(i = 0U; i < ctx->hs->client_extensions.supported_groups->count; i += 1U) {
        uint16_t group = (uint16_t)(ctx->hs->client_extensions.supported_groups->groups[i]);
        if(tls13_server_supports_group(group) != 0) {
            return group;
        }
    }
    return 0U;
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */

#if NOXTLS_FEATURE_TLS_CLIENT
/**
 * @brief Whether @p group is a classical (EC)DHE group the client can generate a share for.
 *
 * @param[in] group NamedGroup code point
 * @return 1 for X25519, X448, secp256r1, secp384r1 and secp521r1; 0 otherwise
 */
static int tls13_group_is_classical_ecdhe(uint16_t group)
{
    int is_ecdhe = 0;
#if NOXTLS_TLS_ALGORITHM_FILTER
    if(noxtls_tls_named_group_is_available(group) == 0) {
        return 0;
    }
#endif
    if((group == TLS_NAMED_GROUP_X25519) || (group == TLS_NAMED_GROUP_X448) ||
       (group == TLS_NAMED_GROUP_SECP256R1) || (group == TLS_NAMED_GROUP_SECP384R1) ||
       (group == TLS_NAMED_GROUP_SECP521R1)) {
        is_ecdhe = 1;
    }
    return is_ecdhe;
}

/**
 * @brief Whether the client can build a key share for @p group (after HelloRetryRequest).
 *
 * @param[in] group NamedGroup code point
 * @return 1 if supported by this build's client key share generation, 0 otherwise
 */
static int tls13_client_can_generate_share(uint16_t group)
{
    int ok = tls13_group_is_classical_ecdhe(group);
#if NOXTLS_FEATURE_HQC
    if(tls13_hqc_group(group) != NULL) {
        return 1;
    }
#endif
#if NOXTLS_FEATURE_ML_KEM
    if((group == TLS_NAMED_GROUP_MLKEM768) || (group == TLS_NAMED_GROUP_MLKEM1024) ||
       (group == TLS_NAMED_GROUP_X25519_MLKEM768)) {
        ok = 1;
    }
#endif
    return ok;
}

/**
 * @brief Whether the client advertised @p group in its supported_groups extension.
 *
 * @param[in] ctx Client context
 * @param[in] group NamedGroup code point
 * @return 1 if offered, 0 otherwise
 */
static int tls13_client_offers_group(const tls13_context_t *ctx, uint16_t group)
{
    uint16_t defaults[12];
    const uint16_t *list = defaults;
    uint32_t count = 0U;
    uint32_t i = 0U;
    int found = 0;

    if(ctx == NULL) {
        return 0;
    }
    if(tls13_configured_hqc_group(ctx) != 0U) {
        return (tls13_configured_hqc_group(ctx) == group) ? 1 : 0;
    }
    if(tls13_cnsa2_enabled(ctx) != 0) {
        if(group == TLS_NAMED_GROUP_MLKEM1024) {
            return tls13_cnsa2_crypto_available();
        }
        if(tls13_cnsa2_strict(ctx) != 0) {
            return 0;
        }
    }
    if((ctx->client_supported_groups != NULL) && (ctx->client_supported_groups_count > 0U)) {
        list = ctx->client_supported_groups;
        count = ctx->client_supported_groups_count;
    } else {
        count = tls13_build_supported_groups(defaults, 12U);
    }
    for(i = 0U; i < count; i += 1U) {
        if(list[i] == group) {
            found = 1;
            break;
        }
    }
#if NOXTLS_TLS_ALGORITHM_FILTER
    /* Groups whose key exchange is compiled out are never offered. */
    if((found != 0) && (noxtls_tls_named_group_is_available(group) == 0)) {
        found = 0;
    }
#endif
    return found;
}
#endif /* NOXTLS_FEATURE_TLS_CLIENT */

#if NOXTLS_FEATURE_DTLS || NOXTLS_FEATURE_TLS_SERVER || NOXTLS_FEATURE_TLS_CLIENT
/**
 * @brief Write a uint16 to a buffer
 *
 * @param[in] buf The buffer to write to
 * @param[in] value The value to write
 */
static void tls13_write_uint16(uint8_t *buf, uint16_t u16_val)
{
    buf[0] = (uint8_t)(((uint32_t)(uint32_t)u16_val >> 8U) & 0xFFU);
    buf[1] = (uint8_t)(u16_val & 0xFFU);
}
#endif /* NOXTLS_FEATURE_DTLS || NOXTLS_FEATURE_TLS_SERVER || NOXTLS_FEATURE_TLS_CLIENT */

#if NOXTLS_FEATURE_DTLS
/**
 * @brief Write a uint48 to a buffer
 *
 * @param[in] buf The buffer to write to
 * @param[in] value The value to write
 */
static void tls13_write_uint48(uint8_t *buf, uint64_t u48_val)
{
    buf[0] = (uint8_t)(((uint64_t)u48_val >> 40U) & 0xFFU);
    buf[1] = (uint8_t)(((uint64_t)u48_val >> 32U) & 0xFFU);
    buf[2] = (uint8_t)(((uint64_t)u48_val >> 24U) & 0xFFU);
    buf[3] = (uint8_t)(((uint64_t)u48_val >> 16U) & 0xFFU);
    buf[4] = (uint8_t)(((uint64_t)u48_val >> 8U) & 0xFFU);
    buf[5] = (uint8_t)((uint64_t)u48_val & 0xFFU);
}
#endif /* NOXTLS_FEATURE_DTLS */

#if NOXTLS_FEATURE_DTLS || NOXTLS_FEATURE_TLS_CLIENT
/**
 * @brief Read a uint16 from a buffer
 *
 * @param[in] buf The buffer to read from
 * @return The value read
 */
static uint16_t tls13_read_uint16(const uint8_t *buf)
{
    return (uint16_t)((uint16_t)(((uint16_t)buf[0] << 8U) | (uint16_t)buf[1]));
}
#endif /* NOXTLS_FEATURE_DTLS || NOXTLS_FEATURE_TLS_CLIENT */

#if NOXTLS_FEATURE_DTLS
/**
 * @brief Read a uint48 from a buffer
 *
 * @param[in] buf The buffer to read from
 * @return The value read
 */
static uint64_t tls13_read_uint48(const uint8_t *buf)
{
    return ((uint64_t)buf[0] << 40U) |
           ((uint64_t)buf[1] << 32U) |
           ((uint64_t)buf[2] << 24U) |
           ((uint64_t)buf[3] << 16U) |
           ((uint64_t)buf[4] << 8U) |
           (uint64_t)buf[5];
}

/**
 * @brief Add an ACK range to the context
 *
 * @param[in] ctx The context to add the ACK range to
 * @param[in] epoch The epoch of the ACK range
 * @param[in] seq The sequence number of the ACK range
 */
static void tls13_dtls_ack_range_add(dtls_context_t *ctx, uint16_t epoch, /* NOLINT(bugprone-easily-swappable-parameters): ACK tuple is (epoch,sequence). */
                                     uint64_t seq)
{
    if(ctx == NULL) {
        return;
    }

    if((ctx->ack_ranges_min == NULL) || (ctx->ack_ranges_max == NULL) || (ctx->ack_range_capacity == 0U)) {
        uint8_t limit = (uint8_t)((ctx->ack_range_limit == 0U) ? DTLS_MAX_ACK_RANGES : ctx->ack_range_limit);
        ctx->ack_range_capacity = (limit < 4U) ? limit : 4U;
        ctx->ack_ranges_min = (uint64_t*)NOXTLS_MALLOC(sizeof(uint64_t) * ctx->ack_range_capacity);
        ctx->ack_ranges_max = (uint64_t*)NOXTLS_MALLOC(sizeof(uint64_t) * ctx->ack_range_capacity);
        if((ctx->ack_ranges_min == NULL) || (ctx->ack_ranges_max == NULL)) {
            if(ctx->ack_ranges_min != NULL) {
                (void)noxtls_free(ctx->ack_ranges_min);
            }
            if(ctx->ack_ranges_max != NULL) {
                (void)noxtls_free(ctx->ack_ranges_max);
            }
            ctx->ack_ranges_min = NULL;
            ctx->ack_ranges_max = NULL;
            ctx->ack_range_capacity = 0U;
            ctx->ack_range_count = 0U;
            ctx->ack_range_valid = 0U;
            return;
        }
    }

    if((ctx->ack_pending == 0U) || (ctx->ack_range_valid == 0U) || ((uint16_t)ctx->ack_epoch != epoch) ||
       (ctx->ack_range_count == 0U)) {
        ctx->ack_epoch = epoch;
        ctx->ack_ranges_min[0] = seq;
        ctx->ack_ranges_max[0] = seq;
        ctx->ack_range_count = 1U;
        ctx->ack_range_valid = 1U;
    } else {
        uint8_t merged = 0U;
        for(uint8_t i = 0U; i < ctx->ack_range_count; i += 1U) {
            uint64_t minv = (uint64_t)(ctx->ack_ranges_min[i]);
            uint64_t maxv = (uint64_t)(ctx->ack_ranges_max[i]);
            if(((seq + 1U) >= minv) && (seq <= (maxv + 1U))) {
                if(seq < minv) {
                    ctx->ack_ranges_min[i] = seq;
                }
                if(seq > maxv) {
                    ctx->ack_ranges_max[i] = seq;
                }
                merged = 1U;
                break;
            }
        }
        if(merged == 0U) {
            if(ctx->ack_range_count >= ctx->ack_range_capacity) {
                uint8_t limit = (uint8_t)((ctx->ack_range_limit == 0U) ? DTLS_MAX_ACK_RANGES : ctx->ack_range_limit);
                if(ctx->ack_range_capacity >= limit) {
                    for(uint8_t k = 0U; (k + 1U) < ctx->ack_range_count; k += 1U) {
                        ctx->ack_ranges_min[k] = ctx->ack_ranges_min[k + 1U];
                        ctx->ack_ranges_max[k] = ctx->ack_ranges_max[k + 1U];
                    }
                    if(ctx->ack_range_count > 0U) {
                        ctx->ack_range_count--;
                    }
                } else {
                    uint8_t new_capacity = (uint8_t)(ctx->ack_range_capacity << 1U);
                    if(new_capacity > limit) {
                        new_capacity = limit;
                    }
                    {
                        size_t new_bytes = sizeof(uint64_t) * new_capacity;
                        size_t copy_bytes = sizeof(uint64_t) * ctx->ack_range_count;
                        uint64_t *new_min = (uint64_t*)NOXTLS_MALLOC(new_bytes);
                        uint64_t *new_max = (uint64_t*)NOXTLS_MALLOC(new_bytes);
                        if((new_min == NULL) || (new_max == NULL)) {
                            if(new_min != NULL) { (void)noxtls_free(new_min); }
                            if(new_max != NULL) { (void)noxtls_free(new_max); }
                            return;
                        }
                        noxtls_copy_u8((uint8_t *)(void *)new_min, (size_t)copy_bytes, (const uint8_t *)(const void *)ctx->ack_ranges_min, (size_t)copy_bytes);
                        noxtls_copy_u8((uint8_t *)(void *)new_max, (size_t)copy_bytes, (const uint8_t *)(const void *)ctx->ack_ranges_max, (size_t)copy_bytes);
                        (void)noxtls_free(ctx->ack_ranges_min);
                        (void)noxtls_free(ctx->ack_ranges_max);
                        ctx->ack_ranges_min = new_min;
                        ctx->ack_ranges_max = new_max;
                        ctx->ack_range_capacity = new_capacity;
                    }
                }
            }
            if(ctx->ack_range_count < ctx->ack_range_capacity) {
                uint8_t idx = (uint8_t)(ctx->ack_range_count);
                ctx->ack_ranges_min[idx] = seq;
                ctx->ack_ranges_max[idx] = seq;
                ctx->ack_range_count += 1U;
                merged = 1U;
                (void)merged;
            } else {
                /* MISRA 15.7: final else path */
                return;
            }
        }

        for(uint8_t i = 0U; i < ctx->ack_range_count; i += 1U) {
            for(uint8_t j = (uint8_t)(i + 1U); j < ctx->ack_range_count; ) {
                uint64_t imin = (uint64_t)(ctx->ack_ranges_min[i]);
                uint64_t imax = (uint64_t)(ctx->ack_ranges_max[i]);
                uint64_t jmin = (uint64_t)(ctx->ack_ranges_min[j]);
                uint64_t jmax = (uint64_t)(ctx->ack_ranges_max[j]);
                if((jmin <= (imax + 1U)) && ((jmax + 1U) >= imin)) {
                    if(jmin < imin) {
                        ctx->ack_ranges_min[i] = jmin;
                    }
                    if(jmax > imax) {
                        ctx->ack_ranges_max[i] = jmax;
                    }
                    for(uint8_t k = j; (k + 1U) < ctx->ack_range_count; k += 1U) {
                        ctx->ack_ranges_min[k] = ctx->ack_ranges_min[k + 1U];
                        ctx->ack_ranges_max[k] = ctx->ack_ranges_max[k + 1U];
                    }
                    ctx->ack_range_count--;
                } else {
                    j += 1U;
                }
            }
        }
    }

    ctx->ack_range_min = ctx->ack_ranges_min[0];
    ctx->ack_range_max = ctx->ack_ranges_max[0];
    for(uint8_t i = 1U; i < ctx->ack_range_count; i += 1U) {
        if(ctx->ack_ranges_min[i] < ctx->ack_range_min) {
            ctx->ack_range_min = ctx->ack_ranges_min[i];
        }
        if(ctx->ack_ranges_max[i] > ctx->ack_range_max) {
            ctx->ack_range_max = ctx->ack_ranges_max[i];
        }
    }
    ctx->ack_seq = ctx->ack_range_max;
}
#endif /* NOXTLS_FEATURE_DTLS */



#if NOXTLS_FEATURE_DTLS
/**
 * @brief Check if the final ACK window is active
 *
 * @param[in] dctx The DTLS context to check if the final ACK window is active from
 * @return 1 if the final ACK window is active, 0 otherwise
 */
static int tls13_dtls_final_ack_window_active(dtls_context_t *dctx)
{
    uint64_t now = 0U;

    if((dctx == NULL) || (dctx->final_ack_active == 0U) || (dctx->final_ack_len == 0U)) {
        return 0;
    }
    if((dctx->base.time_callback == NULL) || (dctx->final_ack_until_ms == 0U)) {
        return 1;
    }
    now = dctx->base.time_callback(dctx->base.user_data);
    if(now <= dctx->final_ack_until_ms) {
        return 1;
    }
    dctx->final_ack_active = 0U;
    dctx->final_ack_len = 0U;
    dctx->final_ack_until_ms = 0U;
    return 0;
}

/**
 * @brief Send one ACK record, protected once write keys exist.
 *
 * RFC 9147 7: ACKs are sent in an epoch at least as high as the records they acknowledge, so
 * after the handshake keys are installed they are DTLSCiphertext. Receivers discard plaintext
 * ACKs at that point (a forged plaintext ACK must not cancel retransmission).
 *
 * @param[in] ctx DTLS 1.3 context.
 * @param[in] ack ACK body.
 * @param[in] ack_len Length of @p ack.
 * @return The return code
 */
static noxtls_return_t tls13_dtls_send_ack_record(tls13_context_t *ctx, const uint8_t *ack, uint32_t ack_len)
{
    dtls_context_t *dctx = &ctx->base;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(dctx->epoch >= (uint16_t)DTLS13_EPOCH_HANDSHAKE) {
        uint8_t inner[DTLS_MAX_ACK_WIRE_LEN + 1U];
        uint32_t inner_len = (uint32_t)sizeof(inner);
        int32_t use_hs_keys = (dctx->epoch < (uint16_t)DTLS13_EPOCH_APPLICATION) ? 1 : 0;

        rc = tls13_build_inner_plaintext(ack, ack_len, TLS_RECORD_ACK, inner, &inner_len);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_tls13_send_dtls13_encrypted_record(ctx, use_hs_keys, TLS_RECORD_ACK, inner, inner_len, 1);
        }
    } else {
        rc = noxtls_tls_send_record(&dctx->base, TLS_RECORD_ACK, ack, ack_len);
    }
    return rc;
}

/**
 * @brief Resend the retained final ACK
 *
 * @param[in] ctx The context to resend the retained final ACK from
 * @return The return code
 */
static noxtls_return_t tls13_dtls_resend_retained_final_ack(tls13_context_t *ctx)
{
    dtls_context_t *dctx;

    if(ctx == NULL) {
        return NOXTLS_RETURN_FAILED;
    }
    if(tls13_is_dtls(ctx) == 0) {
        return NOXTLS_RETURN_FAILED;
    }
    dctx = &ctx->base;
    if((tls13_dtls_final_ack_window_active(dctx) == 0)) {
        return NOXTLS_RETURN_FAILED;
    }
    return tls13_dtls_send_ack_record(ctx, dctx->final_ack, dctx->final_ack_len);
}

/**
 * @brief Flush the ACK
 *
 * @param[in] ctx The context to flush the ACK from
 * @param[in] retain_final Whether to retain the final ACK
 * @return The return code
 */
static noxtls_return_t tls13_dtls_flush_ack(tls13_context_t *ctx, uint8_t retain_final)
{
    dtls_context_t *dctx;
    uint32_t body_len = 0U;
    uint32_t total_len = 0U;
    uint8_t *ack_msg = NULL;
    uint32_t offset = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(tls13_is_dtls(ctx) == 0) {
        return NOXTLS_RETURN_SUCCESS;
    }
    dctx = &ctx->base;
    if((dctx->ack_pending == 0U) || (dctx->ack_range_valid == 0U) || (dctx->ack_range_count == 0U)) {
        return NOXTLS_RETURN_SUCCESS;
    }

    body_len = 2U + 2U + (12U * (uint32_t)dctx->ack_range_count) + 2U;
    total_len = body_len + 4U;
    if(total_len > DTLS_MAX_ACK_WIRE_LEN) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    ack_msg = (uint8_t*)NOXTLS_MALLOC(total_len);
    if(ack_msg == NULL) {
        return NOXTLS_RETURN_FAILED;
    }

    ack_msg[offset] = TLS_HANDSHAKE_ACK;
    offset += 1U;
    ack_msg[offset] = (uint8_t)((((uint32_t)body_len) >> 16U) & 0xFFU);
    offset += 1U;
    ack_msg[offset] = (uint8_t)((((uint32_t)body_len) >> 8U) & 0xFFU);
    offset += 1U;
    ack_msg[offset] = (uint8_t)(body_len & 0xFFU);
    offset += 1U;
    tls13_write_uint16(&ack_msg[offset], (uint16_t)dctx->ack_epoch);
    offset += 2U;
    tls13_write_uint16(&ack_msg[offset], dctx->ack_range_count);
    offset += 2U;
    for(uint8_t i = 0U; i < dctx->ack_range_count; i += 1U) {
        tls13_write_uint48(&ack_msg[offset], dctx->ack_ranges_min[i]);
        offset += 6U;
        tls13_write_uint48(&ack_msg[offset], dctx->ack_ranges_max[i]);
        offset += 6U;
    }
    ack_msg[offset] = 0x00U;
    offset += 1U;
    ack_msg[offset] = 0x00U;
    offset += 1U;

    rc = tls13_dtls_send_ack_record(ctx, ack_msg, offset);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        if(retain_final != 0U) {
            noxtls_copy_u8(dctx->final_ack, sizeof(dctx->final_ack), ack_msg, (size_t)offset);
            dctx->final_ack_len = offset;
            dctx->final_ack_active = 1U;
            if(dctx->base.time_callback != NULL) {
                dctx->final_ack_until_ms = dctx->base.time_callback(dctx->base.user_data) + DTLS_FINAL_ACK_RETENTION_MS;
            } else {
                dctx->final_ack_until_ms = 0U;
            }
        }
        dctx->ack_pending = 0U;
        dctx->ack_range_valid = 0U;
        dctx->ack_range_count = 0U;
    }

    (void)noxtls_free(ack_msg);
    return rc;
}

/**
 * @brief Note the flight acked
 *
 * @param[in] dctx The DTLS context to note the flight acked from
 * @return void
 */
static void tls13_dtls_note_flight_acked(dtls_context_t *dctx)
{
    uint64_t now = 0U;
    uint32_t sample = 0U;
    uint32_t rto = 0U;

    /* An exhausted flight's timer is parked (RFC 9147 5.8): it holds no send time to sample. */
    if((dctx == NULL) || (dctx->base.time_callback == NULL) || (dctx->last_flight_sent_ms == 0U) ||
       (dctx->retransmit_exhausted != 0U)) {
        return;
    }

    now = dctx->base.time_callback(dctx->base.user_data);
    if(now <= dctx->last_flight_sent_ms) {
        return;
    }

    sample = (uint32_t)(now - dctx->last_flight_sent_ms);

    if(dctx->rtt_estimator_valid == 0U) {
        dctx->smoothed_rtt_ms = sample;
        dctx->rttvar_ms = sample / 2U;
        if(dctx->rttvar_ms == 0U) {
            dctx->rttvar_ms = 1U;
        }
        dctx->rtt_estimator_valid = 1U;
    } else {
        uint32_t srtt = (uint32_t)(dctx->smoothed_rtt_ms);
        uint32_t rttvar = (uint32_t)(dctx->rttvar_ms);
        uint32_t err = (uint32_t)((srtt > sample) ? (srtt - sample) : (sample - srtt));
        dctx->rttvar_ms = (uint32_t)((((uint64_t)3U * rttvar) + err) / 4U);
        dctx->smoothed_rtt_ms = (uint32_t)((((uint64_t)7U * srtt) + sample) / 8U);
        if(dctx->rttvar_ms == 0U) {
            dctx->rttvar_ms = 1U;
        }
    }

    rto = dctx->smoothed_rtt_ms + (4U * dctx->rttvar_ms);
    if(rto < 1000U) {
        rto = 1000U;
    }
    if(rto > 60000U) {
        rto = 60000U;
    }
    dctx->retransmit_base_timeout_ms = rto;
    dctx->retransmit_timeout_ms = rto;
}
#endif /* NOXTLS_FEATURE_DTLS */


/**
 * @brief Check if the context is a DTLS context
 *
 * @param[in] ctx The context to check if the context is a DTLS context from
 * @return 1 if the context is a DTLS context, 0 otherwise
 */
static int tls13_is_dtls(const tls13_context_t *ctx)
{
#if NOXTLS_FEATURE_DTLS
    return (((ctx != NULL) && (ctx->base.base.version == DTLS_VERSION_1_3)) ? 1 : 0);
#else
    (void)ctx;
    return 0;
#endif
}

#if NOXTLS_FEATURE_TLS_CLIENT
/**
 * @brief Parse the raw extension list
 *
 * @param[in] data The data to parse the raw extension list from
 * @param[in] data_len The length of the data to parse the raw extension list from
 * @param[out] extensions The extensions to parse the raw extension list into
 * @return The return code
 */
static noxtls_return_t tls13_parse_raw_extension_list(const uint8_t *data, uint32_t data_len,
                                                       tls_extensions_t *extensions)
{
    uint32_t offset = 0U;
    uint32_t extensions_len = 0U;
    uint32_t max_extensions = 16U;

    if((data == NULL) || (extensions == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    noxtls_secure_zero((extensions), sizeof(*(extensions)));
    if(data_len < 2U) {
        return NOXTLS_RETURN_BAD_DATA;
    }

    extensions_len = ((uint32_t)data[0] << 8U) | (uint32_t)data[1];
    offset = 2U;
    if(extensions_len != (data_len - 2U)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(extensions_len == 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }

    extensions->extensions = (tls_extension_t*)NOXTLS_CALLOC(max_extensions, sizeof(tls_extension_t));
    if(extensions->extensions == NULL) {
        return NOXTLS_RETURN_FAILED;
    }

    while(offset < data_len) {
        tls_extension_t *ext;
        uint16_t ext_len = 0U;
        if((offset + 4U) > data_len) {
            (void)noxtls_tls_extensions_free(extensions);
            return NOXTLS_RETURN_BAD_DATA;
        }
        if(extensions->count >= max_extensions) {
            uint32_t new_max = (uint32_t)(max_extensions * 2U);
            tls_extension_t *new_exts = (tls_extension_t*)NOXTLS_REALLOC(extensions->extensions,
                                                                  new_max * sizeof(tls_extension_t));
            if(new_exts == NULL) {
                (void)noxtls_tls_extensions_free(extensions);
                return NOXTLS_RETURN_FAILED;
            }
            noxtls_secure_zero((&new_exts[max_extensions]), ((size_t)((new_max - max_extensions) * sizeof(tls_extension_t))));
            extensions->extensions = new_exts;
            max_extensions = new_max;
        }

        ext = &extensions->extensions[extensions->count];
        ext->type = ((uint16_t)data[offset] << 8U) | (uint16_t)data[offset + 1U];
        ext_len = ((uint16_t)data[offset + 2U] << 8U) | (uint16_t)data[offset + 3U];
        ext->length = ext_len;
        offset += 4U;
        {
            /* RFC 8446 4.2: at most one extension of each type (illegal_parameter otherwise). */
            uint32_t prev = 0U;
            for(prev = 0U; prev < extensions->count; prev += 1U) {
                if(extensions->extensions[prev].type == ext->type) {
                    ext->type = 0U;
                    ext->length = 0U;
                    (void)noxtls_tls_extensions_free(extensions);
                    return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
                }
            }
        }
        if((offset + ext_len) > data_len) {
            (void)noxtls_tls_extensions_free(extensions);
            return NOXTLS_RETURN_BAD_DATA;
        }
        if(ext_len > 0U) {
            ext->data = (uint8_t*)NOXTLS_MALLOC(ext_len);
            if(ext->data == NULL) {
                (void)noxtls_tls_extensions_free(extensions);
                return NOXTLS_RETURN_FAILED;
            }
            noxtls_copy_u8(ext->data, (size_t)ext_len, &data[offset], (size_t)ext_len);
        }
        offset += ext_len;
        extensions->count += 1U;
    }

    return NOXTLS_RETURN_SUCCESS;
}
#endif /* NOXTLS_FEATURE_TLS_CLIENT */

/**
 * @brief HKDF expand label
 *
 * @param[in] ctx The context to HKDF expand the label from
 * @param[in] hash_algo The hash algorithm to use for the HKDF expand label
 * @param[in] secret The secret to use for the HKDF expand label
 * @param[in] secret_len The length of the secret to use for the HKDF expand label
 * @param[in] label The label to use for the HKDF expand label
 * @param[in] context The context to use for the HKDF expand label
 * @param[in] context_len The length of the context to use for the HKDF expand label
 * @param[out] output The output to use for the HKDF expand label
 * @param[in] output_len The length of the output to use for the HKDF expand label
 * @return The return code
 */
static noxtls_return_t tls13_ctx_hkdf_expand_label(const tls13_context_t *ctx,
                                          noxtls_hash_algos_t hash_algo,
                                          const uint8_t *secret, uint32_t secret_len,
                                          const uint8_t *label, uint32_t label_len,
                                          const uint8_t *context, uint32_t context_len,
                                          uint8_t *output, uint32_t output_len)
{
    if(tls13_is_dtls(ctx) != 0) {
        return dtls13_hkdf_expand_label(hash_algo, secret, secret_len, label, label_len, context, context_len, output, output_len);
    }
    return tls13_hkdf_expand_label(hash_algo, secret, secret_len, label, label_len, context, context_len, output, output_len);
}

/**
 * @brief Derive the secret
 *
 * @param[in] ctx The context to derive the secret from
 * @param[in] hash_algo The hash algorithm to use for the derive secret
 * @param[in] secret The secret to use for the derive secret
 * @param[in] secret_len The length of the secret to use for the derive secret
 * @param[in] label The label to use for the derive secret
 * @param[in] label_len The length of the label to use for the derive secret
 * @param[in] messages The messages to use for the derive secret
 * @param[in] messages_len The length of the messages to use for the derive secret
 * @param[out] output The output to use for the derive secret
 * @param[in] output_len The length of the output to use for the derive secret
 * @return The return code
 */
static noxtls_return_t tls13_ctx_derive_secret(const tls13_context_t *ctx,
                                      noxtls_hash_algos_t hash_algo,
                                      const uint8_t *secret, uint32_t secret_len,
                                      const uint8_t *label, uint32_t label_len,
                                      const uint8_t *messages, uint32_t messages_len,
                                      uint8_t *output, uint32_t output_len)
{
    if(tls13_is_dtls(ctx) != 0) {
        return dtls13_derive_secret(hash_algo, secret, secret_len, label, label_len, messages, messages_len, output, output_len);
    }
    return tls13_derive_secret(hash_algo, secret, secret_len, label, label_len, messages, messages_len, output, output_len);
}

/**
 * @brief Derive a DTLS 1.3 record-number encryption key
 *
 * RFC 9147 4.2.3: sn_key = HKDF-Expand-Label(Secret, "sn", "", key_length), where
 * key_length is the AEAD key length of the negotiated suite (16 for AES-128,
 * 32 for AES-256 and ChaCha20-Poly1305).
 *
 * @param[in] ctx The context
 * @param[in] hash_algo The suite hash algorithm
 * @param[in] secret The traffic secret of the epoch
 * @param[in] secret_len The length of the traffic secret
 * @param[out] sn_key The record-number key storage (TLS13_DTLS_SN_KEY_MAX_LEN bytes)
 * @param[in] key_len The AEAD key length of the suite
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_INVALID_PARAM if @p key_len does not fit
 */
static noxtls_return_t tls13_derive_sn_key(const tls13_context_t *ctx,
                                           noxtls_hash_algos_t hash_algo,
                                           const uint8_t *secret, uint32_t secret_len,
                                           uint8_t *sn_key, uint32_t key_len)
{
    if((key_len == 0U) || (key_len > TLS13_DTLS_SN_KEY_MAX_LEN)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    return tls13_ctx_hkdf_expand_label(ctx, hash_algo, secret, secret_len,
                                       s_tls13_label_sn, (uint32_t)(sizeof(s_tls13_label_sn) - 1U), NULL, 0U,
                                       sn_key, key_len);
}

#if NOXTLS_FEATURE_DTLS
#if NOXTLS_FEATURE_TLS_SERVER
/**
 * @brief Check if the client has a key share (DTLS 1.3 HelloRetryRequest path)
 *
 * @param[in] ctx The context to check if the client has a key share from
 * @param[in] group The group to check if the client has a key share from
 * @return 1 if the client has a key share, 0 otherwise
 */
static int tls13_client_has_key_share(const tls13_context_t *ctx, uint16_t group)
{
    if((ctx == NULL) || (ctx->hs->client_key_shares == NULL)) {
        return 0;
    }
    for(uint32_t i = 0U; i < ctx->hs->client_key_shares_count; i += 1U) {
        if(ctx->hs->client_key_shares[i].group == group) {
            return 1;
        }
    }
    return 0;
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */
#endif /* NOXTLS_FEATURE_DTLS */

#if NOXTLS_FEATURE_TLS_SERVER
/**
 * @brief Send the hello retry request
 *
 * @param[in] ctx The context to send the hello retry request from
 * @param[in] cookie The cookie to send the hello retry request from
 * @param[in] cookie_len The length of the cookie to send the hello retry request from
 * @param[in] selected_group The selected group to send the hello retry request from
 * @param[out] hrr_out The output to send the hello retry request from
 * @param[in] hrr_out_len The length of the output to send the hello retry request from
 * @return The return code
 *
 * NOLINTBEGIN(bugprone-easily-swappable-parameters) 
 */
static noxtls_return_t tls13_send_hello_retry_request_dtls(tls13_context_t *ctx,
                                                           const uint8_t *cookie,
                                                           uint16_t cookie_len,
                                                           uint16_t selected_group, /* NOLINT(bugprone-easily-swappable-parameters): HRR carries (cookie_len,selected_group) per extension layout. */
                                                           uint8_t *hrr_out,
                                                           uint32_t *hrr_out_len)
/* NOLINTEND(bugprone-easily-swappable-parameters) */
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    uint8_t *hrr = ctx->handshake_workspace;
    if(hrr == NULL) {
        hrr = (uint8_t*)NOXTLS_MALLOC(TLS_HELLO_RETRY_REQUEST_MAX_SIZE);
        if(hrr == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
    }
    uint32_t offset = 0U;
    static const uint8_t hrr_random[TLS_RANDOM_SIZE] = {
        0xCFU, 0x21U, 0xADU, 0x74U, 0xE5U, 0x9AU, 0x61U, 0x11U,
        0xBEU, 0x1DU, 0x8CU, 0x02U, 0x1EU, 0x65U, 0xB8U, 0x91U,
        0xC2U, 0xA2U, 0x11U, 0x16U, 0x7AU, 0xBBU, 0x8CU, 0x5EU,
        0x07U, 0x9EU, 0x09U, 0xE2U, 0xC8U, 0xA8U, 0x33U, 0x9CU
    };

    hrr[offset] = TLS_HANDSHAKE_SERVER_HELLO;
    offset += 1U;
    hrr[offset] = 0x00U;
    offset += 1U;
    hrr[offset] = 0x00U;
    offset += 1U;
    hrr[offset] = 0x00U;
    offset += 1U;
    if(tls13_is_dtls(ctx) != 0) {
        hrr[offset] = (uint8_t)(((uint32_t)(uint32_t)DTLS_VERSION_1_2 >> 8U) & 0xFFU);
        offset += 1U;
        hrr[offset] = (uint8_t)(DTLS_VERSION_1_2 & 0xFFU);
        offset += 1U;
    } else {
        hrr[offset] = (uint8_t)(((uint32_t)(uint32_t)TLS_VERSION_1_2 >> 8U) & 0xFFU);
        offset += 1U;
        hrr[offset] = (uint8_t)(TLS_VERSION_1_2 & 0xFFU);
        offset += 1U;
    }
    noxtls_copy_u8((uint8_t *)(&hrr[offset]), sizeof(hrr_random), (const uint8_t *)(hrr_random), sizeof(hrr_random));
    offset += sizeof(hrr_random);
    /* RFC 8446: HelloRetryRequest must echo ClientHello.legacy_session_id. */
    hrr[offset] = ctx->hs->client_legacy_session_id_len;
    offset += 1U;
    if(ctx->hs->client_legacy_session_id_len > 0U) {
        noxtls_copy_u8(&hrr[offset], (size_t)(TLS_HELLO_RETRY_REQUEST_MAX_SIZE), ctx->hs->client_legacy_session_id, (size_t)(ctx->hs->client_legacy_session_id_len));
        offset += ctx->hs->client_legacy_session_id_len;
    }
    hrr[offset] = (uint8_t)(((uint32_t)ctx->cipher_suite >> 8U) & 0xFFU);
    offset += 1U;
    hrr[offset] = (uint8_t)(ctx->cipher_suite & 0xFFU);
    offset += 1U;
    hrr[offset] = 0x00U; /* legacy compression */
    offset += 1U;

    /* Extensions length placeholder */
    uint32_t ext_start = offset;
    hrr[offset] = 0x00U;
    offset += 1U;
    hrr[offset] = 0x00U;
    offset += 1U;

    /* Supported Versions extension */
    hrr[offset] = (uint8_t)(((uint32_t)(uint32_t)TLS_EXTENSION_SUPPORTED_VERSIONS >> 8U) & 0xFFU);
    offset += 1U;
    hrr[offset] = (uint8_t)(TLS_EXTENSION_SUPPORTED_VERSIONS & 0xFFU);
    offset += 1U;
    hrr[offset] = 0x00U;
    offset += 1U;
    hrr[offset] = 0x02U;
    offset += 1U;
    if(tls13_is_dtls(ctx) != 0) {
        hrr[offset] = (uint8_t)(((uint32_t)(uint32_t)DTLS_VERSION_1_3 >> 8U) & 0xFFU);
        offset += 1U;
        hrr[offset] = (uint8_t)(DTLS_VERSION_1_3 & 0xFFU);
        offset += 1U;
    } else {
        hrr[offset] = (uint8_t)(((uint32_t)(uint32_t)TLS_VERSION_1_3 >> 8U) & 0xFFU);
        offset += 1U;
        hrr[offset] = (uint8_t)(TLS_VERSION_1_3 & 0xFFU);
        offset += 1U;
    }

    if(selected_group != 0U) {
        hrr[offset] = (uint8_t)(((uint32_t)(uint32_t)TLS_EXTENSION_KEY_SHARE >> 8U) & 0xFFU);
        offset += 1U;
        hrr[offset] = (uint8_t)(TLS_EXTENSION_KEY_SHARE & 0xFFU);
        offset += 1U;
        hrr[offset] = 0x00U;
        offset += 1U;
        hrr[offset] = 0x02U;
        offset += 1U;
        hrr[offset] = (uint8_t)(((uint32_t)(uint32_t)selected_group >> 8U) & 0xFFU);
        offset += 1U;
        hrr[offset] = (uint8_t)(selected_group & 0xFFU);
        offset += 1U;
    }

    /* Cookie extension */
    if((tls13_is_dtls(ctx) != 0) && (cookie != NULL) && (cookie_len > 0U)) {
        uint16_t cookie_ext_len = (uint16_t)(2U + cookie_len);
        hrr[offset] = (uint8_t)(((uint32_t)(uint32_t)TLS_EXTENSION_COOKIE >> 8U) & 0xFFU);
        offset += 1U;
        hrr[offset] = (uint8_t)(TLS_EXTENSION_COOKIE & 0xFFU);
        offset += 1U;
        hrr[offset] = (uint8_t)((((uint32_t)(cookie_ext_len) >> 8U)) & 0xFFU);
        offset += 1U;
        hrr[offset] = (uint8_t)(cookie_ext_len & 0xFFU);
        offset += 1U;
        hrr[offset] = (uint8_t)((((uint32_t)(cookie_len) >> 8U)) & 0xFFU);
        offset += 1U;
        hrr[offset] = (uint8_t)(cookie_len & 0xFFU);
        offset += 1U;
        noxtls_copy_u8(&hrr[offset], (size_t)(TLS_HELLO_RETRY_REQUEST_MAX_SIZE), cookie, (size_t)(cookie_len));
        offset += cookie_len;
    }

    uint32_t ext_len = (uint32_t)(offset - ext_start - 2U);
    hrr[ext_start] = (uint8_t)((((uint32_t)ext_len) >> 8U) & 0xFFU);
    hrr[ext_start + 1U] = (uint8_t)(ext_len & 0xFFU);

    uint32_t hs_len = (uint32_t)(offset - 4U);
    hrr[1] = (uint8_t)((((uint32_t)hs_len) >> 16U) & 0xFFU);
    hrr[2] = (uint8_t)((((uint32_t)hs_len) >> 8U) & 0xFFU);
    hrr[3] = (uint8_t)(hs_len & 0xFFU);

    if((hrr_out != NULL) && (hrr_out_len != NULL)) {
        if(*hrr_out_len < offset) {
            if(hrr != ctx->handshake_workspace) { NOXTLS_SECURE_FREE(hrr, TLS_HELLO_RETRY_REQUEST_MAX_SIZE); }
            else if(ctx->handshake_workspace != NULL) { noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE)); }
            else {
                /* MISRA 15.7: no remaining alternative */
            }
            *hrr_out_len = offset;
            return NOXTLS_RETURN_FAILED;
        }
        noxtls_copy_u8(hrr_out, (size_t)offset, hrr, (size_t)offset);
        *hrr_out_len = offset;
    }

    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] send_hrr hex:\n");
    for(uint32_t i = 0U; i < offset; i += 1U) {
        (void)noxtls_debug_printf((const uint8_t *)"%02X", hrr[i]);
        if(((i + 1U) & 31U) == 0U) {
            (void)noxtls_debug_printf((const uint8_t *)"\n");
        }
    }
    if((offset & 31U) != 0U) {
        (void)noxtls_debug_printf((const uint8_t *)"\n");
    }

    noxtls_return_t rc = noxtls_tls_send_record(&ctx->base.base, TLS_RECORD_HANDSHAKE, hrr, offset);
    if(hrr != ctx->handshake_workspace) { NOXTLS_SECURE_FREE(hrr, TLS_HELLO_RETRY_REQUEST_MAX_SIZE); }
    else if(ctx->handshake_workspace != NULL) { noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE)); }
    else {
        /* MISRA 15.7: no remaining alternative */
    }
    return rc;
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */

/* ---- Handshake transcript ---------------------------------------------------------------
 * Raw mode (handshake_messages) until tls13_transcript_start_hash() at handshake-key
 * derivation; hash mode (transcript_ctx) afterwards. */

/**
 * @brief Hash mode: absorb bytes into the running transcript hash.
 */
static noxtls_return_t tls13_transcript_ctx_update(tls13_context_t *ctx, const uint8_t *data, uint32_t len)
{
    if(len == 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }
#if NOXTLS_FEATURE_SHA384
    if(ctx->hs->transcript_algo == NOXTLS_HASH_SHA_384) {
        return noxtls_sha512_update(&ctx->hs->transcript_ctx.sha384, data, len);
    }
#endif
    return noxtls_sha256_update(&ctx->hs->transcript_ctx.sha256, data, len);
}

/**
 * @brief Transcript-Hash of all messages appended so far (RFC 8446 4.4.1).
 *
 * In raw mode any suite hash can be computed; in hash mode only the transcript's own
 * algorithm (a copy of the running state is finalized, the state itself continues).
 *
 * @param[in] ctx       The context.
 * @param[in] hash_algo Hash algorithm.
 * @param[out] out      Digest (>= TLS_MAX_SECRET_LEN bytes).
 * @param[out] out_len  Digest length.
 * @return SUCCESS or an algorithm/hash error.
 */
static noxtls_return_t tls13_transcript_hash(const tls13_context_t *ctx, noxtls_hash_algos_t hash_algo,
                                             uint8_t *out, uint32_t *out_len)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    tls13_transcript_hash_ctx_t fork;

    if(ctx->hs == NULL) {
        return NOXTLS_RETURN_FAILED;
    }
    if(ctx->hs->transcript_hashing == 0U) {
        return tls13_hash_messages(hash_algo, ctx->hs->handshake_messages, ctx->handshake_messages_len,
                                   out, out_len);
    }
    if(hash_algo != ctx->hs->transcript_algo) {
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    fork = ctx->hs->transcript_ctx;
#if NOXTLS_FEATURE_SHA384
    if(hash_algo == NOXTLS_HASH_SHA_384) {
        *out_len = 48U;
        rc = noxtls_sha512_finish(&fork.sha384, out);
    } else
#endif
    {
        *out_len = 32U;
        rc = noxtls_sha256_finish(&fork.sha256, out);
    }
    noxtls_secure_zero(&fork, sizeof(fork));
    return rc;
}

/**
 * @brief Switch the transcript to a running hash of @p hash_algo and free the raw bytes.
 *
 * Called once the handshake hash is fixed (ServerHello sent/received). Idempotent.
 */
static noxtls_return_t tls13_transcript_start_hash(tls13_context_t *ctx, noxtls_hash_algos_t hash_algo)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx->hs->transcript_hashing != 0U) {
        return (hash_algo == ctx->hs->transcript_algo) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    noxtls_secure_zero(&ctx->hs->transcript_ctx, sizeof(ctx->hs->transcript_ctx));
#if NOXTLS_FEATURE_SHA384
    if(hash_algo == NOXTLS_HASH_SHA_384) {
        rc = noxtls_sha512_init(&ctx->hs->transcript_ctx.sha384, hash_algo);
    } else
#endif
    if(hash_algo == NOXTLS_HASH_SHA_256) {
        rc = noxtls_sha256_init(&ctx->hs->transcript_ctx.sha256, hash_algo);
    } else {
        rc = NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    ctx->hs->transcript_algo = hash_algo;
    ctx->hs->transcript_hashing = 1U;
    if((ctx->hs->handshake_messages != NULL) && (ctx->handshake_messages_len > 0U)) {
        rc = tls13_transcript_ctx_update(ctx, ctx->hs->handshake_messages, ctx->handshake_messages_len);
    }
    if(ctx->hs->handshake_messages != NULL) {
        noxtls_secure_zero(ctx->hs->handshake_messages, (size_t)ctx->handshake_messages_len);
        (void)noxtls_free(ctx->hs->handshake_messages);
        ctx->hs->handshake_messages = NULL;
    }
    return rc;
}

/**
 * @brief Release the transcript (raw bytes and hash state).
 */
static void tls13_transcript_free(tls13_context_t *ctx)
{
    if(ctx->hs == NULL) {
        return;
    }
    if(ctx->hs->handshake_messages != NULL) {
        noxtls_secure_zero(ctx->hs->handshake_messages, (size_t)ctx->handshake_messages_len);
        (void)noxtls_free(ctx->hs->handshake_messages);
        ctx->hs->handshake_messages = NULL;
    }
    noxtls_secure_zero(&ctx->hs->transcript_ctx, sizeof(ctx->hs->transcript_ctx));
    ctx->hs->transcript_hashing = 0U;
}

/**
 * @brief Capture Transcript-Hash(ClientHello..server Finished) for the application secrets
 *        and the exporter (call right after the server Finished is appended).
 */
static noxtls_return_t tls13_transcript_capture_app_hash(tls13_context_t *ctx)
{
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    uint32_t hash_len = 0U;
    uint32_t key_len = 0U;
    uint32_t len = (uint32_t)sizeof(ctx->hs->app_transcript_hash);
    noxtls_return_t rc = tls13_get_cipher_params(ctx->cipher_suite, &hash_algo, &hash_len, &key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = tls13_transcript_hash(ctx, hash_algo, ctx->hs->app_transcript_hash, &len);
    ctx->hs->app_transcript_hash_len = (rc == NOXTLS_RETURN_SUCCESS) ? (uint8_t)len : 0U;
    return rc;
}

/**
 * @brief Derive resumption_master_secret = Derive-Secret(master_secret, "res master",
 *        ClientHello..client Finished) and wipe master_secret (no longer needed).
 *
 * Call right after the client Finished is appended to the transcript.
 */
static noxtls_return_t tls13_transcript_capture_resumption_secret(tls13_context_t *ctx)
{
    static const uint8_t s_tls13_label_res_master[] = "res master";
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    uint32_t hash_len = 0U;
    uint32_t key_len = 0U;
    uint8_t transcript_hash[TLS_MAX_SECRET_LEN];
    uint32_t transcript_len = (uint32_t)sizeof(transcript_hash);
    noxtls_return_t rc = tls13_get_cipher_params(ctx->cipher_suite, &hash_algo, &hash_len, &key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = tls13_transcript_hash(ctx, hash_algo, transcript_hash, &transcript_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        /* RFC 8446 7.1 resumption_master_secret; DTLS 1.3 uses the "dtls13" prefix (RFC 9147 5.9)
         * unless the context keeps the legacy PSK labels. */
        if(TLS13_LABEL_DTLS(ctx) != 0U) {
            rc = dtls13_hkdf_expand_label(hash_algo, ctx->hs->master_secret, hash_len,
                                          s_tls13_label_res_master, (uint32_t)(sizeof(s_tls13_label_res_master) - 1U),
                                          transcript_hash, transcript_len,
                                          ctx->resumption_master_secret, hash_len);
        } else {
            rc = tls13_hkdf_expand_label(hash_algo, ctx->hs->master_secret, hash_len,
                                         s_tls13_label_res_master, (uint32_t)(sizeof(s_tls13_label_res_master) - 1U),
                                         transcript_hash, transcript_len,
                                         ctx->resumption_master_secret, hash_len);
        }
    }
    ctx->resumption_master_secret_len = (rc == NOXTLS_RETURN_SUCCESS) ? (uint8_t)hash_len : 0U;
    noxtls_secure_zero(transcript_hash, sizeof(transcript_hash));
    if(rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(ctx->hs->master_secret, sizeof(ctx->hs->master_secret));
    }
    return rc;
}

/**
 * @brief Reset the transcript for the hello retry request
 *
 * @param[in] ctx The context to reset the transcript for the hello retry request from
 * @param[in] hash_algo The hash algorithm to use for the reset transcript for the hello retry request
 * @param[in] hash_len The length of the hash to use for the reset transcript for the hello retry request
 * @return The return code
 */
static noxtls_return_t tls13_reset_transcript_for_hrr(tls13_context_t *ctx,
                                                      noxtls_hash_algos_t hash_algo, /* NOLINT(bugprone-easily-swappable-parameters): transcript reset uses explicit (algo,hash_len). */
                                                      uint32_t hash_len)
{
    uint8_t hash[TLS_MAX_SECRET_LEN];
    uint32_t out_len = (uint32_t)sizeof(hash);
    uint8_t *msg = NULL;
    uint32_t msg_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((ctx == NULL) || (ctx->handshake_messages_len == 0U) || (ctx->hs->transcript_hashing != 0U)) {
        return NOXTLS_RETURN_FAILED;
    }

    rc = tls13_hash_messages(hash_algo, ctx->hs->handshake_messages, ctx->handshake_messages_len,
                             hash, &out_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    if(out_len != hash_len) {
        return NOXTLS_RETURN_FAILED;
    }
    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] reset_transcript_for_hrr: hash=");
    for(uint32_t i = 0U; i < out_len; i += 1U) {
        (void)noxtls_debug_printf((const uint8_t *)"%02X", hash[i]);
    }
    (void)noxtls_debug_printf((const uint8_t *)" len=%u\n", (uint32_t)out_len);

    msg_len = 4U + out_len;
    msg = (uint8_t*)NOXTLS_MALLOC(msg_len);
    if(msg == NULL) {
        return NOXTLS_RETURN_FAILED;
    }

    msg[0] = TLS_HANDSHAKE_MESSAGE_HASH;
    msg[1] = (uint8_t)((((uint32_t)out_len) >> 16U) & 0xFFU);
    msg[2] = (uint8_t)((((uint32_t)out_len) >> 8U) & 0xFFU);
    msg[3] = (uint8_t)(out_len & 0xFFU);
    noxtls_copy_u8(&msg[4], (size_t)msg_len - (size_t)(4), hash, (size_t)(out_len));

    if(ctx->hs->handshake_messages != NULL) {
        (void)noxtls_free(ctx->hs->handshake_messages);
    }
    ctx->hs->handshake_messages = msg;
    ctx->handshake_messages_len = msg_len;

    return NOXTLS_RETURN_SUCCESS;
}

#if NOXTLS_FEATURE_TLS_SERVER
/**
 * @brief Send the handshake message
 *
 * @param[in] ctx The context to send the handshake message from
 * @param[in] msg The message to send the handshake message from
 * @param[in] msg_len The length of the message to send the handshake message from
 * @return The return code
 */
static noxtls_return_t tls13_send_handshake_message(tls13_context_t *ctx, const uint8_t *msg, uint32_t msg_len)
{
    if((ctx == NULL) || (msg == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->handshake_encrypted != 0U) {
        return tls13_send_encrypted_handshake(ctx, msg, msg_len);
    }
    return noxtls_tls_send_record(&ctx->base.base, TLS_RECORD_HANDSHAKE, msg, msg_len);
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */

#if NOXTLS_FEATURE_DTLS
/**
 * @brief Check if the message is an ack message
 *
 * @param[in] msg The message to check if it is an ack message from
 * @param[in] len The length of the message to check if it is an ack message from
 * @return 1 if the message is an ack message, 0 otherwise
 */
static int tls13_is_ack_message(const uint8_t *msg, uint32_t len)
{
    if((msg == NULL) || (len == 0U)) {
        return 0;
    }
    return ((msg[0] == TLS_HANDSHAKE_ACK) ? 1 : 0);
}

/**
 * @brief Handle the ack message
 *
 * @param[in] ctx The context to handle the ack message from
 * @param[in] msg The message to handle the ack message from
 * @param[in] len The length of the message to handle the ack message from
 * @return void
 */
static void tls13_dtls_handle_ack(tls13_context_t *ctx, const uint8_t *msg, uint32_t len)
{
    uint32_t body_len = 0U;
    uint32_t offset = 4U;
    uint16_t epoch = 0U;
    uint16_t range_count = 0U;
    uint64_t min_seq = UINT64_MAX;
    uint64_t max_seq = 0U;
    uint64_t ranges_min_stack[DTLS_MAX_ACK_RANGES];
    uint64_t ranges_max_stack[DTLS_MAX_ACK_RANGES];
    uint16_t stored_ranges = 0U;

    if((ctx == NULL) || (msg == NULL) || (len < 8U) || (msg[0] != TLS_HANDSHAKE_ACK)) {
        return;
    }

    body_len = ((uint32_t)msg[1] << 16U) | ((uint32_t)msg[2] << 8U) | (uint32_t)msg[3];
    if(len < (body_len + 4U)) {
        return;
    }

    epoch = tls13_read_uint16(&msg[offset]);
    offset += 2U;
    range_count = tls13_read_uint16(&msg[offset]);
    offset += 2U;
    if(range_count == 0U) {
        return;
    }
    if(range_count > DTLS_MAX_ACK_RANGES) {
        range_count = DTLS_MAX_ACK_RANGES;
    }

    for(uint16_t i = 0U; i < range_count; i += 1U) {
        uint64_t start = 0U;
        uint64_t end = 0U;
        if((offset + 12U) > len) {
            return;
        }
        start = tls13_read_uint48(&msg[offset]);
        offset += 6U;
        end = tls13_read_uint48(&msg[offset]);
        offset += 6U;
        if(start > end) {
            uint64_t tmp = start;
            start = end;
            end = tmp;
        }
        if(start < min_seq) {
            min_seq = start;
        }
        if(end > max_seq) {
            max_seq = end;
        }
        ranges_min_stack[stored_ranges] = start;
        ranges_max_stack[stored_ranges] = end;
        stored_ranges += 1U;
    }

    if((offset + 2U) > len) {
        return;
    }

    /* Merge incoming ACK ranges with any existing ranges for the same epoch so
     * partial/disjoint ACKs across multiple packets accumulate accurately (NX-B45). */
    if((ctx->base.last_ack_valid != 0U) && (ctx->base.last_ack_epoch == epoch) &&
       (ctx->base.last_ack_ranges_min != NULL) && (ctx->base.last_ack_ranges_max != NULL) &&
       (ctx->base.last_ack_range_count > 0U)) {
        for(uint8_t prev = 0U; prev < ctx->base.last_ack_range_count; prev += 1U) {
            uint64_t pmin = ctx->base.last_ack_ranges_min[prev];
            uint64_t pmax = ctx->base.last_ack_ranges_max[prev];
            uint8_t dup = 0U;
            for(uint16_t cur = 0U; cur < stored_ranges; cur += 1U) {
                if((pmin >= ranges_min_stack[cur]) && (pmax <= ranges_max_stack[cur])) {
                    dup = 1U;
                    break;
                }
            }
            if((dup == 0U) && (stored_ranges < DTLS_MAX_ACK_RANGES)) {
                ranges_min_stack[stored_ranges] = pmin;
                ranges_max_stack[stored_ranges] = pmax;
                stored_ranges += 1U;
                if(pmin < min_seq) { min_seq = pmin; }
                if(pmax > max_seq) { max_seq = pmax; }
            }
        }
    }

    ctx->base.last_ack_epoch = epoch;
    ctx->base.last_ack_valid = 1U;
    ctx->base.last_ack_seq = max_seq;
    ctx->base.last_ack_range_min = min_seq;
    ctx->base.last_ack_range_max = max_seq;
    ctx->base.last_ack_range_count = (uint8_t)stored_ranges;
#if NOXTLS_CONN_MEMORY
    if(stored_ranges > 0U) {
        /* Static memory: the last ACK ranges are fixed slots of DTLS_MAX_ACK_RANGES. */
        uint64_t *slot_max = NULL;
        uint64_t *slot_min = noxtls_conn_mem_last_ack_ranges(&ctx->base.base, &slot_max);
        if(slot_min != NULL) {
            size_t range_bytes = sizeof(uint64_t) * stored_ranges;
            ctx->base.last_ack_ranges_min = slot_min;
            ctx->base.last_ack_ranges_max = slot_max;
            noxtls_copy_u8((uint8_t *)(void *)slot_min, sizeof(uint64_t) * DTLS_MAX_ACK_RANGES,
                           (const uint8_t *)(const void *)ranges_min_stack, range_bytes);
            noxtls_copy_u8((uint8_t *)(void *)slot_max, sizeof(uint64_t) * DTLS_MAX_ACK_RANGES,
                           (const uint8_t *)(const void *)ranges_max_stack, range_bytes);
            stored_ranges = 0U;
        }
    }
#endif
    if(stored_ranges > 0U) {
        size_t range_bytes = sizeof(uint64_t) * stored_ranges;
        uint64_t *new_min = (uint64_t*)NOXTLS_REALLOC(ctx->base.last_ack_ranges_min, range_bytes);
        uint64_t *new_max = (uint64_t*)NOXTLS_REALLOC(ctx->base.last_ack_ranges_max, range_bytes);
        if((new_min != NULL) && (new_max != NULL)) {
            ctx->base.last_ack_ranges_min = new_min;
            ctx->base.last_ack_ranges_max = new_max;
            noxtls_copy_u8((uint8_t *)(void *)ctx->base.last_ack_ranges_min, (size_t)range_bytes, (const uint8_t *)(const void *)ranges_min_stack, (size_t)range_bytes);
            noxtls_copy_u8((uint8_t *)(void *)ctx->base.last_ack_ranges_max, (size_t)range_bytes, (const uint8_t *)(const void *)ranges_max_stack, (size_t)range_bytes);
        } else {
            if(new_min != NULL) {
                ctx->base.last_ack_ranges_min = new_min;
            }
            if(new_max != NULL) {
                ctx->base.last_ack_ranges_max = new_max;
            }
            ctx->base.last_ack_range_count = 0U;
        }
    }
    /* SECURITY (NX-B45): only retire the flight when EVERY buffered record is ACKed. */
    if(noxtls_dtls_flight_acked(&ctx->base) != 0U) {
        tls13_dtls_note_flight_acked(&ctx->base);
        ctx->base.flight_buffer_len = 0U;
        ctx->base.flight_has_range = 0U;
        ctx->cid_request_outstanding = 0U;
        ctx->cid_new_outstanding = 0U;
    }
}
#endif /* NOXTLS_FEATURE_DTLS */

#if NOXTLS_FEATURE_TLS_SERVER
/**
 * @brief Process the client key share internally
 *
 * @param[in] ctx The context to process the client key share internally from
 * @return The return code
 */
static noxtls_return_t tls13_process_client_key_share_internal(tls13_context_t *ctx)
{
    const tls13_key_share_entry_t *share = NULL;
    tls_ecdhe_context_t *ecdhe_ctx;
    ecc_point_t peer_public_key;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint32_t i = 0U;
    uint64_t step_t0 = 0U;

    if((ctx == NULL) || (ctx->hs->client_key_shares == NULL) || (ctx->hs->client_key_shares_count == 0U)) {
        return NOXTLS_RETURN_FAILED;
    }

    {
        int is_mlkem = tls13_group_is_mlkem(ctx->selected_kex_group);
        int is_hybrid = tls13_group_is_hybrid(ctx->selected_kex_group);
        if((is_mlkem != 0) || (is_hybrid != 0) || (tls13_configured_hqc_group(ctx) != 0U)) {
            if(ctx->hs->hybrid_shared_secret_len == 0U) {
                return NOXTLS_RETURN_FAILED;
            }
            step_t0 = tls13_profile_now_us();
            TLS13_ACCEPT_TIMING(ctx, process_client_key_share_compute_secret_us, 0U);
            rc = tls13_derive_handshake_keys(ctx, ctx->hs->hybrid_shared_secret, ctx->hs->hybrid_shared_secret_len);
            TLS13_ACCEPT_TIMING(ctx, process_client_key_share_derive_keys_us, tls13_profile_elapsed_us(step_t0));
            return rc;
        }
    }
    if(tls13_group_is_ffdhe(ctx->selected_kex_group) != 0) {
#if NOXTLS_FEATURE_DH
        if(ctx->hs->ffdhe_shared_secret_len == 0U) {
            return NOXTLS_RETURN_FAILED;
        }
        step_t0 = tls13_profile_now_us();
        TLS13_ACCEPT_TIMING(ctx, process_client_key_share_compute_secret_us, 0U);
        rc = tls13_derive_handshake_keys(ctx, ctx->hs->ffdhe_shared_secret, ctx->hs->ffdhe_shared_secret_len);
        TLS13_ACCEPT_TIMING(ctx, process_client_key_share_derive_keys_us, tls13_profile_elapsed_us(step_t0));
        return rc;
#else
        return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    }

    for(i = 0U; i < ctx->hs->client_key_shares_count; i += 1U) {
        if(ctx->hs->client_key_shares[i].group == ctx->selected_kex_group) {
            share = &ctx->hs->client_key_shares[i];
            break;
        }
    }
    if(share == NULL) {
        return NOXTLS_RETURN_FAILED;
    }
    ecdhe_ctx = (tls_ecdhe_context_t*)ctx->hs->ecdhe_ctx;
    if((ecdhe_ctx == NULL) || (ecdhe_ctx->named_group != share->group)) {
        if(ecdhe_ctx != NULL) {
            /* May be the inline context: never pass it to noxtls_free(). */
            tls13_release_ecdhe_ctx(ctx);
        }
        ecdhe_ctx = (tls_ecdhe_context_t*)NOXTLS_MALLOC(sizeof(tls_ecdhe_context_t));
        if(ecdhe_ctx == NULL) {
            return NOXTLS_RETURN_FAILED;
        }
        {
            noxtls_return_t ecdhe_setup_rc = noxtls_tls_ecdhe_context_init(ecdhe_ctx, share->group);
            if(ecdhe_setup_rc == NOXTLS_RETURN_SUCCESS) {
                ecdhe_setup_rc = noxtls_tls_ecdhe_generate_ephemeral_key(ecdhe_ctx);
            }
            if(ecdhe_setup_rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_tls_ecdhe_context_free(ecdhe_ctx);
                (void)noxtls_free(ecdhe_ctx);
                return NOXTLS_RETURN_FAILED;
            }
        }
        ctx->hs->ecdhe_ctx = ecdhe_ctx;
    }

    if(share->group == TLS_NAMED_GROUP_X25519) {
        (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] server key_share: group=0x%04X key_exchange_len=%u expected=%u\n",
                            share->group, share->key_exchange_len, NOXTLS_X25519_KEY_SIZE);
        if(share->key_exchange_len != NOXTLS_X25519_KEY_SIZE) {
            return NOXTLS_RETURN_FAILED;
        }
        step_t0 = tls13_profile_now_us();
        rc = noxtls_tls_ecdhe_compute_shared_secret_x25519(ecdhe_ctx, share->key_exchange);
        TLS13_ACCEPT_TIMING(ctx, process_client_key_share_compute_secret_us, tls13_profile_elapsed_us(step_t0));
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    } else if(share->group == TLS_NAMED_GROUP_X448) {
        (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] server key_share: group=0x%04X key_exchange_len=%u expected=%u\n",
                            share->group, share->key_exchange_len, NOXTLS_X448_KEY_SIZE);
        if(share->key_exchange_len != NOXTLS_X448_KEY_SIZE) {
            return NOXTLS_RETURN_FAILED;
        }
        step_t0 = tls13_profile_now_us();
        rc = noxtls_tls_ecdhe_compute_shared_secret_x448(ecdhe_ctx, share->key_exchange);
        TLS13_ACCEPT_TIMING(ctx, process_client_key_share_compute_secret_us, tls13_profile_elapsed_us(step_t0));
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    } else {
        /* MISRA 15.7: final else path */
        rc = noxtls_tls_decode_ecc_point_uncompressed(share->key_exchange, share->key_exchange_len,
                                               &peer_public_key, ecdhe_ctx->curve_type);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        step_t0 = tls13_profile_now_us();
        rc = noxtls_tls_ecdhe_compute_shared_secret(ecdhe_ctx, &peer_public_key);
        TLS13_ACCEPT_TIMING(ctx, process_client_key_share_compute_secret_us, tls13_profile_elapsed_us(step_t0));
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }

    if((ecdhe_ctx->shared_secret == NULL) || (ecdhe_ctx->shared_secret_len == 0U)) {
        return NOXTLS_RETURN_FAILED;
    }

    step_t0 = tls13_profile_now_us();
    rc = tls13_derive_handshake_keys(ctx, ecdhe_ctx->shared_secret, ecdhe_ctx->shared_secret_len);
    TLS13_ACCEPT_TIMING(ctx, process_client_key_share_derive_keys_us, tls13_profile_elapsed_us(step_t0));
    return rc;
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */



/**
 * @brief Set the NSS key log file path for Wireshark decryption (SSLKEYLOGFILE format).
 * @param[in] path Filesystem path, or NULL/empty to clear the explicit path.
 */
void noxtls_tls13_set_keylog_file(const uint8_t *path)
{
#if NOXTLS_FEATURE_KEYLOG && NOXTLS_HAVE_FILE_IO
    if((path == NULL) || (*path == 0U)) {
        tls13_keylog_path[0] = (uint8_t)'\0';
        return;
    }
    {
        size_t path_len = noxtls_u8_strlen(path);
        size_t copy_len = (path_len < (sizeof(tls13_keylog_path) - 1U))
            ? path_len
            : ((sizeof(tls13_keylog_path)) - 1U);
        noxtls_copy_u8((uint8_t *)(void *)tls13_keylog_path,
                       sizeof(tls13_keylog_path),
                       (const uint8_t *)(const void *)path,
                       copy_len);
        tls13_keylog_path[copy_len] = (uint8_t)'\0';
    }
#else
    /* NOXTLS_FEATURE_KEYLOG=0: key logging is compiled out. */
    (void)path;
#endif
}

#if NOXTLS_FEATURE_KEYLOG && NOXTLS_HAVE_FILE_IO
/**
 * @brief Open the TLS 1.3 NSS key log file for append.
 */
static FILE *tls13_keylog_fopen(const uint8_t *path)
{
#ifdef _MSC_VER
    FILE *fp = NULL;
    if(fopen_s(&fp, (const char *)path, "a") != 0U) {
        return NULL;
    }
    return fp;
#else
    return fopen((const char *)path, "a");
#endif
}

/**
 * @brief Write the key log to the file
 */
static void tls13_keylog_write(const uint8_t *label, const uint8_t *client_random,
                               const uint8_t *secret, uint32_t secret_len)
{
    const uint8_t *path = tls13_keylog_path;
    if(tls13_keylog_path[0] == 0U) {
        path = (const uint8_t *)getenv("SSLKEYLOGFILE");
    }
    if((path == NULL) || (client_random == NULL) || (secret == NULL)) {
        return;
    }

    {
        FILE *fp = tls13_keylog_fopen(path);
        if(fp == NULL) {
            return;
        }
        (void)fprintf(fp, "%s ", label);
        for(uint32_t i = 0U; i < 32U; i += 1U) {
            (void)fprintf(fp, "%02X", client_random[i]);
        }
        (void)fprintf(fp, " ");
        for(uint32_t i = 0U; i < secret_len; i += 1U) {
            (void)fprintf(fp, "%02X", secret[i]);
        }
        (void)fprintf(fp, "\n");
        (void)fclose(fp);
    }
}
#endif /* NOXTLS_FEATURE_KEYLOG && NOXTLS_HAVE_FILE_IO */

/**
 * @brief Append a handshake message to the handshake message buffer
 *
 * @param[in] ctx The context to append the handshake message to the handshake message buffer from
 * @param[in] data The data to append the handshake message to the handshake message buffer from
 * @param[in] len The length of the data to append the handshake message to the handshake message buffer from
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context or data is NULL, or NOXTLS_RETURN_FAILED if the handshake message cannot be appended
 */
static noxtls_return_t tls13_append_handshake_message(tls13_context_t *ctx, const uint8_t *data, uint32_t len)
{
    if((ctx == NULL) || (data == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->hs == NULL) {
        /* Post-handshake messages are not part of the handshake transcript. */
        return NOXTLS_RETURN_SUCCESS;
    }

#if NOXTLS_DEBUG_PRINTF_ENABLED
    if(len >= 4U) {
        uint32_t hs_len = ((uint32_t)data[1] << 16U) | ((uint32_t)data[2] << 8U) | (uint32_t)data[3];
        (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] append_handshake: type=0x%02X hs_len=%u total_len=%u\n",
                              data[0], hs_len, len);
    } else {
        (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] append_handshake: len=%u\n", len);
    }
#endif

    if(len > (UINT32_MAX - ctx->handshake_messages_len)) {
        return NOXTLS_RETURN_FAILED;
    }
    if(len == 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(ctx->hs->transcript_hashing != 0U) {
        noxtls_return_t hrc = tls13_transcript_ctx_update(ctx, data, len);
        if(hrc == NOXTLS_RETURN_SUCCESS) {
            ctx->handshake_messages_len += len;
        }
        return hrc;
    }
    uint32_t new_len = (uint32_t)(ctx->handshake_messages_len + len);
    uint8_t *new_buffer = (uint8_t*)NOXTLS_REALLOC(ctx->hs->handshake_messages, new_len);
    if(new_buffer == NULL) {
        return NOXTLS_RETURN_FAILED;
    }

    ctx->hs->handshake_messages = new_buffer;
    noxtls_copy_u8(&ctx->hs->handshake_messages[ctx->handshake_messages_len], (size_t)len, data, (size_t)len);
    ctx->handshake_messages_len = new_len;
    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] handshake_messages_len=%u\n", ctx->handshake_messages_len);
#if NOXTLS_DEBUG_PRINTF_ENABLED
    if(ctx->handshake_messages_len >= 16U) {
        uint8_t *buf = ctx->hs->handshake_messages;
        uint32_t total = (uint32_t)(ctx->handshake_messages_len);
        (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] transcript head: %02X %02X %02X %02X %02X %02X %02X %02X\n",
                              buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7]);
        (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] transcript tail: %02X %02X %02X %02X %02X %02X %02X %02X\n",
                              buf[total - 8U], buf[total - 7U], buf[total - 6U], buf[total - 5U],
                              buf[total - 4U], buf[total - 3U], buf[total - 2U], buf[total - 1U]);
    }
#endif

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Release the handshake certificate buffer
 *
 * @param[in] ctx The context to release the handshake certificate buffer from
 * @param[in] certificate The certificate to release the handshake certificate buffer from
 */
static void tls13_release_handshake_cert_buffer(tls13_context_t *ctx, uint8_t *certificate)
{
    uint8_t *buf = certificate;

    if(buf == NULL) {
        return;
    }
    if((ctx != NULL) && (buf == ctx->handshake_workspace)) {
        noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE));
        return;
    }
    NOXTLS_SECURE_FREE(buf, TLS_HANDSHAKE_WORKSPACE_SIZE);
}

static void tls13_release_handshake_buffer_sized(tls13_context_t *ctx, uint8_t *certificate, uint32_t capacity)
{
    if((ctx != NULL) && (certificate == ctx->handshake_workspace)) {
        noxtls_secure_zero(ctx->handshake_workspace, (size_t)TLS_HANDSHAKE_WORKSPACE_SIZE);
    } else if(certificate != NULL) {
        NOXTLS_SECURE_FREE(certificate, capacity);
    } else {
        /* MISRA 15.7: no buffer to release. */
    }
}

static noxtls_return_t tls13_reserve_handshake_cert_buffer(tls13_context_t *ctx,
                                                           uint8_t **certificate,
                                                           uint32_t *capacity,
                                                           uint32_t required)
{
    uint8_t *new_certificate = NULL;
    if((ctx == NULL) || (certificate == NULL) || (capacity == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(required <= *capacity) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(*certificate != ctx->handshake_workspace) {
        tls13_release_handshake_buffer_sized(ctx, *certificate, *capacity);
    }
    new_certificate = (uint8_t *)NOXTLS_MALLOC(required);
    if(new_certificate == NULL) {
        *certificate = (ctx->handshake_workspace != NULL) ? ctx->handshake_workspace : NULL;
        *capacity = (ctx->handshake_workspace != NULL) ? (uint32_t)TLS_HANDSHAKE_WORKSPACE_SIZE : 0U;
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    *certificate = new_certificate;
    *capacity = required;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Send the middlebox compatibility CCS
 *
 * @param[in] ctx The context to send the middlebox compatibility CCS from
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context is NULL, or 
 *         NOXTLS_RETURN_TLS_ERROR if the middlebox compatibility CCS cannot be sent
 */
static noxtls_return_t tls13_send_middlebox_compat_ccs(tls13_context_t *ctx)
{
    uint8_t ccs = TLS_RECORD_CCS_PAYLOAD;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    /* RFC 8446 Appendix D.4: optional dummy CCS for middlebox compatibility. */
    return noxtls_tls_send_record(&ctx->base.base, TLS_RECORD_CHANGE_CIPHER_SPEC, &ccs, 1);
}

/**
 * @brief Handle the peer compatibility CCS
 *
 * @param[in] ctx The context to handle the peer compatibility CCS from
 * @param[in] record The record to handle the peer compatibility CCS from
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context or record is NULL, or 
 *         NOXTLS_RETURN_TLS_ERROR if the peer compatibility CCS cannot be handled
 */
static noxtls_return_t tls13_handle_peer_compat_ccs(tls13_context_t *ctx, const tls_record_t *record)
{
    if((ctx == NULL) || (record == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    /* RFC 8446 middlebox CCS compatibility only allows a single-byte payload 0x01. */
    if((record->length != 1U) || (record->data == NULL) || (record->data[0] != TLS_RECORD_CCS_PAYLOAD)) {
        return NOXTLS_RETURN_TLS_ERROR;
    }
    /* Reject more than two middlebox CCS records (CH→HRR→CCS→CH2→SH→CCS→flight). */
    if(ctx->hs->peer_compat_ccs_seen >= 2U) {
        return NOXTLS_RETURN_TLS_ERROR;
    }
    ctx->hs->peer_compat_ccs_seen += 1U;
    return NOXTLS_RETURN_SUCCESS;
}

#if NOXTLS_FEATURE_TLS_SERVER
/**
 * @brief Check if the client supports a signature scheme
 *
 * @param[in] ctx The context to check if the client supports a signature scheme from
 * @param[in] sig_scheme The signature scheme to check if the client supports
 * @return 1 if the client supports the signature scheme, 0 otherwise
 */
static int tls13_client_supports_signature_scheme(const tls13_context_t *ctx, uint16_t sig_scheme)
{
    uint32_t i = 0U;
    const tls_signature_algorithms_extension_t *sigalgs;

    if(ctx == NULL) {
        return 0;
    }
#if NOXTLS_TLS_ALGORITHM_FILTER
    if(noxtls_tls_signature_scheme_is_available(sig_scheme) == 0) {
        return 0;
    }
#endif

    sigalgs = ctx->hs->client_extensions.signature_algorithms;
    if((sigalgs == NULL) || (sigalgs->algorithms == NULL) || (sigalgs->count == 0U)) {
        /*
         * If client did not advertise signature_algorithms, keep prior behavior
         * and let CertificateVerify proceed with local defaults.
         */
        return 1;
    }

    for(i = 0U; i < sigalgs->count; i += 1U) {
        if(sigalgs->algorithms[i] == sig_scheme) {
            return 1;
        }
    }
    return 0;
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */

#if !NOXTLS_CFG_TLS13_ALLOW_RSA_PKCS1_CERTVERIFY
#if NOXTLS_FEATURE_TLS_SERVER
/**
 * RFC 8446: rsa_pkcs1_* schemes MUST NOT be used with TLS 1.3 CertificateVerify.
 * tlsfuzzer test_tls13_pkcs_signature.py expects handshake_failure when the client
 * offers only these legacy PKCS#1 v1.5 RSA combinations.
 */
/**
 * @brief Check if the RSA PKCS#1 v1.5 signature scheme is deprecated for TLS 1.3 CertificateVerify
 *
 * @param[in] scheme The signature scheme to check if the RSA PKCS#1 v1.5 signature scheme is deprecated for TLS 1.3 CertificateVerify
 * @return 1 if the RSA PKCS#1 v1.5 signature scheme is deprecated for TLS 1.3 CertificateVerify, 0 otherwise
 */
static int tls13_sig_scheme_is_deprecated_rsa_pkcs1_tls13(uint16_t scheme)
{
    switch(scheme) {
        case 0x0101U: /* rsa_md5 */
        case 0x0201U: /* rsa_pkcs1_sha1 */
        case 0x0301U: /* rsa_pkcs1_sha224 */
        case 0x0401U: /* rsa_pkcs1_sha256 */
        case 0x0501U: /* rsa_pkcs1_sha384 */
        case 0x0601U: /* rsa_pkcs1_sha512 */
            return 1;
        default:
            return 0;
    }
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */
#endif

#if NOXTLS_FEATURE_TLS_SERVER
/**
 * @brief Whether the configured server leaf uses id-RSASSA-PSS in the SPKI.
 *
 * Runs for every ClientHello: reads the SubjectPublicKeyInfo algorithm OID with a small ASN.1
 * walk over the DER (no certificate parse, no heap, constant small stack).
 */
static int tls13_server_leaf_is_rsassa_pss(const tls13_context_t *ctx)
{
    static const uint8_t rsassa_pss_oid[] = { 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x0AU };
    const uint8_t *oid = NULL;
    uint32_t oid_len = 0U;

    if(ctx == NULL) {
        return 0;
    }
    if(ctx->server_cert_parsed != NULL) {
        const x509_certificate_t *cert = (const x509_certificate_t *)ctx->server_cert_parsed;
        oid = cert->public_key_algorithm_oid;
        oid_len = cert->public_key_algorithm_oid_len;
    } else if((ctx->server_cert == NULL) || (ctx->server_cert_len == 0U)) {
        return 0;
    } else if(noxtls_x509_der_get_spki_algorithm(ctx->server_cert, ctx->server_cert_len, &oid, &oid_len) !=
              NOXTLS_RETURN_SUCCESS) {
        return 0;
    } else {
        /* MISRA 15.7: OID read from the configured DER */
    }
    if((oid != NULL) && (oid_len == (uint32_t)(sizeof(rsassa_pss_oid)))) {
        if(noxtls_ct_equal(oid, rsassa_pss_oid, sizeof(rsassa_pss_oid)) != 0) {
            return 1;
        }
    }
    return 0;
}

/**
 * @brief Check if the ECDSA signature scheme matches the curve
 *
 * @param[in] curve_kind The curve kind to check if the ECDSA signature scheme matches
 * @param[in] scheme The signature scheme to check if the ECDSA signature scheme matches the curve
 * @return 1 if the ECDSA signature scheme matches the curve, 0 otherwise
 */
static int tls13_ecdsa_scheme_matches_curve(ecc_curve_t curve_kind, uint16_t scheme)
{
    switch(curve_kind) {
        case NOXTLS_ECC_SECP256R1:
            return (scheme == TLS_SIGSCHEME_ECDSA_SECP256R1_SHA256) ? 1 : 0;
        case NOXTLS_ECC_SECP384R1:
            return (scheme == TLS_SIGSCHEME_ECDSA_SECP384R1_SHA384) ? 1 : 0;
        case NOXTLS_ECC_SECP521R1:
            return (scheme == TLS_SIGSCHEME_ECDSA_SECP521R1_SHA512) ? 1 : 0;
        case NOXTLS_ECC_BP256R1:
            return (scheme == TLS_SIGSCHEME_ECDSA_BRAINPOOLP256R1_TLS13_SHA256) ? 1 : 0;
        case NOXTLS_ECC_BP384R1:
            return (scheme == TLS_SIGSCHEME_ECDSA_BRAINPOOLP384R1_TLS13_SHA384) ? 1 : 0;
        case NOXTLS_ECC_BP512R1:
            return (scheme == TLS_SIGSCHEME_ECDSA_BRAINPOOLP512R1_TLS13_SHA512) ? 1 : 0;
        default:
            return 0;
    }
}

/**
 * @brief True when a crypto provider key handle is registered for server signing.
 *
 * A registered handle owns the server RSA key: CertificateVerify then signs through the
 * provider's rsa_sign_pss operation and never falls back to a software key that may also be
 * loaded. A provider without rsa_sign_pss therefore cannot sign RSA (fail closed).
 */
static int tls13_server_provider_key_registered(const tls13_context_t *ctx)
{
    return ((ctx->crypto_provider != NULL) && (ctx->server_private_key_handle != NULL)) ? 1 : 0;
}

/**
 * @brief True when the server has an RSA-PSS signer: the provider (when registered) or the software key.
 */
static int tls13_server_has_rsa_signer(const tls13_context_t *ctx)
{
    if(tls13_server_provider_key_registered(ctx) != 0) {
        return ((ctx->crypto_provider->ops != NULL) && (ctx->crypto_provider->ops->rsa_sign_pss != NULL)) ? 1 : 0;
    }
    return (ctx->server_private_rsa != NULL) ? 1 : 0;
}

/**
 * @brief Check if the server can sign a signature scheme
 *
 * @param[in] ctx The context to check if the server can sign a signature scheme from
 * @param[in] scheme The signature scheme to check if the server can sign
 * @return 1 if the server can sign the signature scheme, 0 otherwise
 */
static int tls13_server_can_sign_scheme(const tls13_context_t *ctx, uint16_t scheme)
{
    const ecc_key_t *eckey;

    if(ctx == NULL) {
        return 0;
    }
#if NOXTLS_TLS_ALGORITHM_FILTER
    if(noxtls_tls_signature_scheme_is_available(scheme) == 0) {
        return 0;
    }
#endif
#if !NOXTLS_CFG_TLS13_ALLOW_RSA_PKCS1_CERTVERIFY
    if(tls13_sig_scheme_is_deprecated_rsa_pkcs1_tls13(scheme) != 0) {
        return 0;
    }
#endif
    /*
     * ECDSA-capable schemes must be checked before RSA: tls13_pick_server_ecdsa_identity_from_matrix()
     * may install an ECDSA identity (cert + private key) while RSA material remains loaded for TLS 1.2
     * fallback. tlsfuzzer test_tls13_minerva.py advertises ECDSA-only signature_algorithms; if RSA is
     * consulted first, no scheme matches and the server aborts with handshake_failure before ServerHello.
     */
    eckey = (const ecc_key_t *)ctx->server_private_ecdsa;
    if((eckey != NULL) && (eckey->curve != NULL)) {
        if(tls13_ecdsa_scheme_matches_curve(eckey->curve_kind, scheme) != 0) {
            return 1;
        }
    }
    if(tls13_server_has_rsa_signer(ctx) != 0) {
        int pss_leaf = tls13_server_leaf_is_rsassa_pss(ctx);
        if(pss_leaf != 0) {
            /* RSASSA-PSS SPKI → rsa_pss_pss_sha{256,384,512} only. */
            if((scheme == 0x0809u) || (scheme == 0x080Au) || (scheme == 0x080Bu)) {
                return 1;
            }
        } else {
            /* rsaEncryption SPKI → rsa_pss_rsae_sha{256,384,512}. */
            if((scheme == TLS_SIGSCHEME_RSA_PSS_RSAE_SHA256) ||
               (scheme == 0x0805u) ||
               (scheme == 0x0806u)) {
                return 1;
            }
        }
    }
    if((ctx->server_cert_use_ed25519 != 0U) && (scheme == TLS_SIGSCHEME_ED25519)) {
        return 1;
    }
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
    if((ctx->server_cert_use_ed448 != 0U) && (scheme == TLS_SIGSCHEME_ED448)) {
        return 1;
    }
#endif
    if(ctx->server_cert_use_mldsa != 0U) {
#if NOXTLS_FEATURE_ML_DSA
        uint16_t mldsa_scheme = (uint16_t)(tls13_mldsa_param_to_sig_scheme(ctx->hs->server_private_mldsa_param));
        return (scheme == mldsa_scheme) ? 1 : 0;
#else
        return 0;
#endif
    }
    if(ctx->server_cert_use_slhdsa != 0U) {
#if NOXTLS_FEATURE_SLH_DSA
        return (scheme == tls13_slhdsa_param_to_sig_scheme(ctx->hs->server_private_slhdsa_param)) ? 1 : 0;
#else
        return 0;
#endif
    }
    if(ctx->server_cert_use_falcon != 0U) {
#if NOXTLS_FEATURE_FALCON
        uint16_t falcon_scheme = (uint16_t)((ctx->hs->server_private_falcon_param == NOXTLS_FALCON_512)
                                     ? TLS_SIGSCHEME_FALCON512
                                     : TLS_SIGSCHEME_FALCON1024);
        return (scheme == falcon_scheme) ? 1 : 0;
#else
        return 0;
#endif
    }
    return 0;
}

/**
 * @brief Select the server certificate signature scheme for legacy support
 *
 * @param[in] ctx The context to select the server certificate signature scheme for legacy support from
 * @return The server certificate signature scheme for legacy support
 */
static uint16_t tls13_select_server_certificate_sig_scheme_legacy(const tls13_context_t *ctx)
{
    if(ctx == NULL) {
        return 0U;
    }
    if(tls13_server_has_rsa_signer(ctx) != 0) {
        if(tls13_client_supports_signature_scheme(ctx, TLS_SIGSCHEME_RSA_PSS_RSAE_SHA256) != 0) {
            return TLS_SIGSCHEME_RSA_PSS_RSAE_SHA256;
        }
        if(tls13_client_supports_signature_scheme(ctx, 0x0805U) != 0) { /* rsa_pss_rsae_sha384 */
            return 0x0805U;
        }
        if(tls13_client_supports_signature_scheme(ctx, 0x0806U) != 0) { /* rsa_pss_rsae_sha512 */
            return 0x0806U;
        }
        return 0U;
    }
    if(ctx->server_private_ecdsa != NULL) {
        const ecc_key_t *eckey = (const ecc_key_t *)ctx->server_private_ecdsa;
        uint32_t coord_size = (uint32_t)((eckey->curve != NULL) ? eckey->curve->size : 32U);
        if(tls13_ecdsa_scheme_matches_curve(eckey->curve_kind, TLS_SIGSCHEME_ECDSA_SECP256R1_SHA256) != 0) {
            if(coord_size == 32U) {
                if(tls13_client_supports_signature_scheme(ctx, TLS_SIGSCHEME_ECDSA_SECP256R1_SHA256) != 0) {
                    return TLS_SIGSCHEME_ECDSA_SECP256R1_SHA256;
                }
            }
        }
        if(tls13_ecdsa_scheme_matches_curve(eckey->curve_kind, TLS_SIGSCHEME_ECDSA_SECP384R1_SHA384) != 0) {
            if(coord_size == 48U) {
                if(tls13_client_supports_signature_scheme(ctx, TLS_SIGSCHEME_ECDSA_SECP384R1_SHA384) != 0) {
                    return TLS_SIGSCHEME_ECDSA_SECP384R1_SHA384;
                }
            }
        }
        if(tls13_ecdsa_scheme_matches_curve(eckey->curve_kind, TLS_SIGSCHEME_ECDSA_SECP521R1_SHA512) != 0) {
            if(coord_size == 66U) {
                if(tls13_client_supports_signature_scheme(ctx, TLS_SIGSCHEME_ECDSA_SECP521R1_SHA512) != 0) {
                    return TLS_SIGSCHEME_ECDSA_SECP521R1_SHA512;
                }
            }
        }
        if(tls13_ecdsa_scheme_matches_curve(eckey->curve_kind, TLS_SIGSCHEME_ECDSA_BRAINPOOLP256R1_TLS13_SHA256) != 0) {
            if(coord_size == 32U) {
                if(tls13_client_supports_signature_scheme(ctx, TLS_SIGSCHEME_ECDSA_BRAINPOOLP256R1_TLS13_SHA256) != 0) {
                    return TLS_SIGSCHEME_ECDSA_BRAINPOOLP256R1_TLS13_SHA256;
                }
            }
        }
        if(tls13_ecdsa_scheme_matches_curve(eckey->curve_kind, TLS_SIGSCHEME_ECDSA_BRAINPOOLP384R1_TLS13_SHA384) != 0) {
            if(coord_size == 48U) {
                if(tls13_client_supports_signature_scheme(ctx, TLS_SIGSCHEME_ECDSA_BRAINPOOLP384R1_TLS13_SHA384) != 0) {
                    return TLS_SIGSCHEME_ECDSA_BRAINPOOLP384R1_TLS13_SHA384;
                }
            }
        }
        if(tls13_ecdsa_scheme_matches_curve(eckey->curve_kind, TLS_SIGSCHEME_ECDSA_BRAINPOOLP512R1_TLS13_SHA512) != 0) {
            if(coord_size == 64U) {
                if(tls13_client_supports_signature_scheme(ctx, TLS_SIGSCHEME_ECDSA_BRAINPOOLP512R1_TLS13_SHA512) != 0) {
                    return TLS_SIGSCHEME_ECDSA_BRAINPOOLP512R1_TLS13_SHA512;
                }
            }
        }
        return 0U;
    }
    if(ctx->server_cert_use_ed25519 != 0U) {
        return (tls13_client_supports_signature_scheme(ctx, TLS_SIGSCHEME_ED25519) != 0) ? TLS_SIGSCHEME_ED25519
                   : 0U;
    }
    if(ctx->server_cert_use_ed448 != 0U) {
        return (tls13_client_supports_signature_scheme(ctx, TLS_SIGSCHEME_ED448) != 0) ? TLS_SIGSCHEME_ED448
                   : 0U;
    }
    if(ctx->server_cert_use_mldsa != 0U) {
#if NOXTLS_FEATURE_ML_DSA
        uint16_t sig_scheme = (uint16_t)(tls13_mldsa_param_to_sig_scheme(ctx->hs->server_private_mldsa_param));
        return (tls13_client_supports_signature_scheme(ctx, sig_scheme) != 0) ? sig_scheme : 0U;
#else
        return 0U;
#endif
    }
    if(ctx->server_cert_use_slhdsa != 0U) {
#if NOXTLS_FEATURE_SLH_DSA
        uint16_t sig_scheme = (uint16_t)(tls13_slhdsa_param_to_sig_scheme(ctx->hs->server_private_slhdsa_param));
        return (tls13_client_supports_signature_scheme(ctx, sig_scheme) != 0) ? sig_scheme : 0U;
#else
        return 0U;
#endif
    }
    if(ctx->server_cert_use_falcon != 0U) {
#if NOXTLS_FEATURE_FALCON
        uint16_t sig_scheme = (uint16_t)((ctx->hs->server_private_falcon_param == NOXTLS_FALCON_512)
                                  ? TLS_SIGSCHEME_FALCON512
                                  : TLS_SIGSCHEME_FALCON1024);
        return (tls13_client_supports_signature_scheme(ctx, sig_scheme) != 0) ? sig_scheme : 0U;
#else
        return 0U;
#endif
    }
    return 0U;
}

/**
 * @brief Pick the server ECDSA identity from the matrix
 *
 * @param[in] ctx The context to pick the server ECDSA identity from
 */
static void tls13_pick_server_ecdsa_identity_from_matrix(tls13_context_t *ctx)
{
    uint32_t ai = 0U;
    uint32_t mi = 0U;
    const tls_signature_algorithms_extension_t *sigalgs;

    if((ctx == NULL) || (ctx->server_ecdsa_matrix_count == 0U)) {
        return;
    }

    sigalgs = ctx->hs->client_extensions.signature_algorithms;
    if((sigalgs != NULL) && (sigalgs->algorithms != NULL) && (sigalgs->count > 0U)) {
        /*
         * Matrix-major: prefer identities in stable load order (e.g. P-256 before P-521),
         * then the earliest client signature_algorithms entry compatible with that identity.
         * Client-first ordering would bind tlsfuzzer "sanity" to ecdsa_secp521r1_sha512 when
         * it appears first in the client's list even when a weaker curve is acceptable.
         */
        for(mi = 0U; mi < ctx->server_ecdsa_matrix_count; mi += 1U) {
            ecc_key_t *ek = (ecc_key_t *)ctx->server_ecdsa_matrix_keys[mi];
            if(ek == NULL) {
                continue;
            }
            for(ai = 0U; ai < sigalgs->count; ai += 1U) {
                uint16_t s = (uint16_t)(sigalgs->algorithms[ai]);
                if(tls13_ecdsa_scheme_matches_curve(ek->curve_kind, s) != 0) {
                    /* Non-owning pointer into caller-managed matrix cert (const storage, mutable API slot). */
                    ctx->server_cert = (uint8_t *)(uintptr_t)ctx->server_ecdsa_matrix_certs[mi]; /* NOLINT(performance-no-int-to-ptr) */
                    ctx->server_cert_len = ctx->server_ecdsa_matrix_cert_lens[mi];
                    ctx->server_private_ecdsa = ek;
                    return;
                }
            }
        }
        return;
    }

    ctx->server_cert = (uint8_t *)(uintptr_t)ctx->server_ecdsa_matrix_certs[0]; /* NOLINT(performance-no-int-to-ptr) */
    ctx->server_cert_len = ctx->server_ecdsa_matrix_cert_lens[0];
    ctx->server_private_ecdsa = ctx->server_ecdsa_matrix_keys[0];
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */

/**
 * @brief Convert an ECDSA signature scheme to a hash algorithm
 *
 * @param[in] scheme The signature scheme to convert
 * @param[out] out_hash The hash algorithm to convert to
 * @return 1 on success, 0 on failure
 *         NOXTLS_RETURN_NULL if the hash algorithm is NULL, or NOXTLS_RETURN_INVALID_ALGORITHM if the signature scheme is invalid
 */
static int tls13_ecdsa_sig_scheme_to_hash(uint16_t scheme, noxtls_hash_algos_t *out_hash)
{
    if(out_hash == NULL) {
        return 0;
    }
    switch(scheme) {
        case TLS_SIGSCHEME_ECDSA_SECP256R1_SHA256:
        case TLS_SIGSCHEME_ECDSA_BRAINPOOLP256R1_TLS13_SHA256:
            *out_hash = NOXTLS_HASH_SHA_256;
            return 1;
        case TLS_SIGSCHEME_ECDSA_SECP384R1_SHA384:
        case TLS_SIGSCHEME_ECDSA_BRAINPOOLP384R1_TLS13_SHA384:
            *out_hash = NOXTLS_HASH_SHA_384;
            return 1;
        case TLS_SIGSCHEME_ECDSA_SECP521R1_SHA512:
        case TLS_SIGSCHEME_ECDSA_BRAINPOOLP512R1_TLS13_SHA512:
            *out_hash = NOXTLS_HASH_SHA_512;
            return 1;
        default:
            return 0;
    }
}

/* RFC 8446 §4.4.3: CertificateVerify Transcript-Hash uses SignatureScheme hash, not cipher suite. */
/**
 * @brief Get the hash algorithm for the certificate verify hash
 *
 * @param[in] scheme The signature scheme to get the hash algorithm for the certificate verify hash from
 * @param[out] out_hash The hash algorithm to get the hash algorithm for the certificate verify hash into
 * @return 1 on success, 0 on failure
 */
static int tls13_sig_scheme_certificate_verify_hash(uint16_t scheme, noxtls_hash_algos_t *out_hash)
{
    if(out_hash == NULL) {
        return 0;
    }
    if((tls13_ecdsa_sig_scheme_to_hash(scheme, out_hash) != 0)) {
        return 1;
    }
    switch(scheme) {
        case TLS_SIGSCHEME_RSA_PSS_RSAE_SHA256:
        case TLS_SIGSCHEME_LMS_HSS_SHA256:
        case TLS_SIGSCHEME_XMSS_SHA256:
        case TLS_SIGSCHEME_XMSSMT_SHA256:
            *out_hash = NOXTLS_HASH_SHA_256;
            return 1;
        case 0x0805U: /* rsa_pss_rsae_sha384 */
            *out_hash = NOXTLS_HASH_SHA_384;
            return 1;
        case 0x0806U: /* rsa_pss_rsae_sha512 */
        case TLS_SIGSCHEME_ED25519:
        case TLS_SIGSCHEME_ED448:
            *out_hash = NOXTLS_HASH_SHA_512;
            return 1;
#if NOXTLS_FEATURE_ML_DSA
        case TLS_SIGSCHEME_MLDSA44:
        case TLS_SIGSCHEME_MLDSA65:
        case TLS_SIGSCHEME_MLDSA87:
        case TLS_SIGSCHEME_RSA_PSS_SHA256_MLDSA44:
        case TLS_SIGSCHEME_RSA_PSS_SHA256_MLDSA65:
        case TLS_SIGSCHEME_RSA_PSS_SHA384_MLDSA87:
            *out_hash = NOXTLS_HASH_SHA_512;
            return 1;
#endif
        default:
            /* Intentional: no additional handling. */
            (void)0;
            break;
    }
#if NOXTLS_FEATURE_SLH_DSA
    if((scheme >= TLS_SIGSCHEME_SLHDSA_SHA2_128S) && (scheme <= TLS_SIGSCHEME_SLHDSA_SHAKE_256F)) {
        *out_hash = NOXTLS_HASH_SHA_512;
        return 1;
    }
#endif
    return 0;
}



/**
 * @brief Max signature octets for a TLS SignatureScheme (for CV message sizing).
 * @param sig_scheme Wire SignatureScheme value.
 * @return Signature capacity in bytes (at least 64 for unknown classical schemes).
 */
static uint32_t tls13_certificate_verify_signature_capacity(uint16_t sig_scheme)
{
#if NOXTLS_FEATURE_SLH_DSA
    if((sig_scheme >= TLS_SIGSCHEME_SLHDSA_SHA2_128S) && (sig_scheme <= TLS_SIGSCHEME_SLHDSA_SHAKE_256F)) {
        noxtls_slhdsa_param_t param = NOXTLS_SLHDSA_NONE;
        if(tls13_slhdsa_sig_scheme_to_param(sig_scheme, &param) == NOXTLS_RETURN_SUCCESS) {
            return noxtls_slhdsa_signature_len(param);
        }
    }
#endif
#if NOXTLS_FEATURE_ML_DSA
    switch(sig_scheme) {
        case TLS_SIGSCHEME_MLDSA44:
        case TLS_SIGSCHEME_RSA_PSS_SHA256_MLDSA44:
            return noxtls_mldsa_signature_len(NOXTLS_MLDSA_44);
        case TLS_SIGSCHEME_MLDSA65:
        case TLS_SIGSCHEME_RSA_PSS_SHA256_MLDSA65:
            return noxtls_mldsa_signature_len(NOXTLS_MLDSA_65);
        case TLS_SIGSCHEME_MLDSA87:
        case TLS_SIGSCHEME_RSA_PSS_SHA384_MLDSA87:
            return noxtls_mldsa_signature_len(NOXTLS_MLDSA_87);
        default:
            /* Intentional: no additional handling. */
            (void)0;
            break;
    }
#endif
    switch(sig_scheme) {
        case TLS_SIGSCHEME_ED25519:
            return 64U;
        case TLS_SIGSCHEME_ED448:
            return 114U;
        case TLS_SIGSCHEME_ECDSA_SECP256R1_SHA256:
        case TLS_SIGSCHEME_ECDSA_SECP384R1_SHA384:
        case TLS_SIGSCHEME_ECDSA_SECP521R1_SHA512:
            return 160u;
        case TLS_SIGSCHEME_RSA_PSS_RSAE_SHA256:
        case 0x0805U:
        case 0x0806U:
            return 512U;
        default:
            /* Intentional: no additional handling. */
            (void)0;
            break;
    }
    return TLS13_CV_STACK_SIGNATURE_MAX;
}



/**
 * @brief Allocate storage for a CertificateVerify handshake message body.
 * @param out Output buffer descriptor.
 * @param sig_scheme Selected SignatureScheme.
 * @return `NOXTLS_RETURN_SUCCESS` or `NOXTLS_RETURN_NOT_ENOUGH_MEMORY`.
 */
static noxtls_return_t tls13_cv_msg_buf_init(tls13_cv_msg_buf_t *out, uint16_t sig_scheme)
{
    uint32_t sig_cap = 0U;
    uint32_t total = 0U;

    if(out == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    sig_cap = tls13_certificate_verify_signature_capacity(sig_scheme);
    total = 8U + sig_cap;
    out->buf = out->stack_storage;
    out->cap = (uint32_t)sizeof(out->stack_storage);
    if(total > out->cap) {
        out->buf = (uint8_t *)NOXTLS_MALLOC(total);
        if(out->buf == NULL) {
            out->cap = 0U;
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        out->cap = total;
    }
    noxtls_secure_zero((out->buf), ((size_t)out->cap));
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Release a CertificateVerify message buffer from tls13_cv_msg_buf_init().
 * @param buf Buffer descriptor.
 */
static void tls13_cv_msg_buf_free(tls13_cv_msg_buf_t *buf)
{
    if(buf == NULL) {
        return;
    }
    if((buf->buf != NULL) && (buf->buf != buf->stack_storage)) {
        (void)noxtls_free(buf->buf);
    }
    buf->buf = NULL;
    buf->cap = 0U;
}

/**
 * @brief Build the TLS 1.3 CertificateVerify to sign content
 *
 * @param[in] ctx The context to build the CertificateVerify to sign content from
 * @param[in] sig_scheme The signature scheme to use for the CertificateVerify
 * @param[in] ctx_str The context string to use for the CertificateVerify
 * @param[in] ctx_str_len The length of the context string
 * @param[out] to_sign The output buffer for the CertificateVerify to sign content
 * @param[in,out] to_sign_len On input, capacity of @p to_sign in bytes; on success, bytes written.
 *                            When the capacity is too small it is set to the required length.
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context or context string or output buffer
 *         or output length is NULL, or NOXTLS_RETURN_INVALID_ALGORITHM if the signature scheme is invalid, or
 *         NOXTLS_RETURN_INVALID_PARAM if @p to_sign is too small or the context string is too long, or
 *         NOXTLS_RETURN_FAILED if the CertificateVerify to sign content cannot be built
 */
static noxtls_return_t tls13_cv_build_tosign_from_hash(const uint8_t *transcript_hash,
                                                       uint32_t transcript_len,
                                                       const uint8_t *ctx_str,
                                                       uint32_t ctx_str_len,
                                                       uint8_t *to_sign,
                                                       uint32_t *to_sign_len);
static noxtls_return_t tls13_build_certificate_verify_tosign(tls13_context_t *ctx,
                                                           uint16_t sig_scheme,
                                                           const uint8_t *ctx_str,
                                                           uint32_t ctx_str_len,
                                                           uint8_t *to_sign,
                                                           uint32_t *to_sign_len)
{
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    uint8_t transcript_hash[64];
    uint32_t transcript_len = (uint32_t)sizeof(transcript_hash);
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    uint32_t hash_len = 0U;
    uint32_t key_len = 0U;
    uint32_t capacity = 0U;
    uint32_t required = 0U;
    uint32_t pos = 0U;
    if((ctx == NULL) || (ctx_str == NULL) || (to_sign == NULL) || (to_sign_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    /* RFC 8446 4.4.3 context strings are short ASCII labels; bound them so the sum cannot wrap. */
    if(ctx_str_len > TLS13_CV_CONTEXT_STRING_MAX_LEN) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    capacity = *to_sign_len;

    /*
     * RFC 8446 §4.4.3: Transcript-Hash uses the negotiated cipher-suite hash.
     * When no suite is known (cipher_suite == 0), fall back to SignatureScheme hash.
     */
    rc = tls13_get_cipher_params(ctx->cipher_suite, &hash_algo, &hash_len, &key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        if((tls13_sig_scheme_certificate_verify_hash(sig_scheme, &hash_algo) == 0)) {
            return NOXTLS_RETURN_INVALID_ALGORITHM;
        }
    }
    rc = tls13_transcript_hash(ctx, hash_algo, transcript_hash, &transcript_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = tls13_cv_build_tosign_from_hash(transcript_hash, transcript_len, ctx_str, ctx_str_len,
                                         to_sign, to_sign_len);
    noxtls_secure_zero((transcript_hash), sizeof(transcript_hash));
    (void)capacity;
    (void)required;
    (void)pos;
    return rc;
}

/**
 * @brief Build "64 x 0x20 || context string || 0x00 || Transcript-Hash" (RFC 8446 4.4.3).
 *
 * @param[in] transcript_hash     Transcript-Hash of the messages covered by the signature.
 * @param[in] transcript_len      Its length.
 * @param[in] ctx_str             Context string.
 * @param[in] ctx_str_len         Context string length (<= TLS13_CV_CONTEXT_STRING_MAX_LEN).
 * @param[out] to_sign            Output.
 * @param[in,out] to_sign_len     Capacity in; bytes written out (required length when too small).
 * @return SUCCESS, or INVALID_PARAM when @p to_sign is too small.
 */
static noxtls_return_t tls13_cv_build_tosign_from_hash(const uint8_t *transcript_hash,
                                                       uint32_t transcript_len,
                                                       const uint8_t *ctx_str,
                                                       uint32_t ctx_str_len,
                                                       uint8_t *to_sign,
                                                       uint32_t *to_sign_len)
{
    uint32_t capacity = *to_sign_len;
    uint32_t required = 0U;
    uint32_t pos = 0U;

    if((transcript_len > TLS13_CV_TRANSCRIPT_HASH_MAX_LEN) || (ctx_str_len > TLS13_CV_CONTEXT_STRING_MAX_LEN)) {
        return NOXTLS_RETURN_FAILED;
    }
    /* 64 x 0x20 || context string || 0x00 || Transcript-Hash */
    required = TLS13_CV_PAD_LEN + ctx_str_len + 1U + transcript_len;
    if(capacity < required) {
        *to_sign_len = required;
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    {
        uint32_t zi = 0U;
        for(zi = 0U; zi < TLS13_CV_PAD_LEN; zi += 1U) {
            to_sign[zi] = (uint8_t)0x20U;
        }
    }
    pos = TLS13_CV_PAD_LEN;
    {
        uint32_t si = 0U;
        for(si = 0U; si < ctx_str_len; si += 1U) {
            to_sign[pos + si] = (uint8_t)ctx_str[si];
        }
    }
    pos += ctx_str_len;
    to_sign[pos] = 0x00U;
    pos += 1U;
    noxtls_copy_u8(&to_sign[pos], (size_t)(capacity - pos), transcript_hash, (size_t)transcript_len);
    pos += transcript_len;
    *to_sign_len = pos;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Get the transcript hash length for a signature scheme
 *
 * @param[in] signature_scheme The signature scheme to get the transcript hash length for
 * @param[out] hash_len_out The length of the transcript hash
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the hash length is NULL, or 
 *         NOXTLS_RETURN_INVALID_ALGORITHM if the signature scheme is invalid
 */
noxtls_return_t noxtls_tls13_certificate_verify_transcript_hash_length(uint16_t signature_scheme,
                                                                        uint32_t *hash_len_out)
{
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    if(hash_len_out == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if((tls13_sig_scheme_certificate_verify_hash(signature_scheme, &hash_algo) == 0)) {
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    if(hash_algo == NOXTLS_HASH_SHA_256) {
        *hash_len_out = 32U;
    } else if(hash_algo == NOXTLS_HASH_SHA_384) {
        *hash_len_out = 48U;
    } else if(hash_algo == NOXTLS_HASH_SHA_512) {
        *hash_len_out = 64U;
    } else {
        /* MISRA 15.7: final else path */
        return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Build the TLS 1.3 CertificateVerify signed content
 *
 * @param[in] handshake_messages The handshake messages to build the CertificateVerify signed content from
 * @param[in] handshake_messages_len The length of the handshake messages
 * @param[in] signature_scheme The signature scheme to use for the CertificateVerify
 * @param[in] role The role to use for the CertificateVerify
 * @param[out] out The output buffer for the CertificateVerify signed content
 * @param[in,out] out_len On input, capacity of @p out; on success, bytes written. When the capacity is
 *                        too small nothing is written and it is set to the required length.
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the handshake messages or output buffer or output length is NULL, or 
 *         NOXTLS_RETURN_INVALID_PARAM if the role is invalid or @p out is too small, or 
 *         NOXTLS_RETURN_NOT_ENOUGH_MEMORY if the transcript copy cannot be allocated
 */
noxtls_return_t noxtls_tls13_certificate_verify_build_signed_content(const uint8_t *handshake_messages,
                                                                     uint32_t handshake_messages_len,
                                                                     uint16_t signature_scheme,
                                                                     tls_role_t role,
                                                                     uint8_t *out,
                                                                     uint32_t *out_len)
{
    return noxtls_tls13_certificate_verify_build_signed_content_ex(handshake_messages,
                                                                   handshake_messages_len,
                                                                   signature_scheme,
                                                                   0U,
                                                                   role,
                                                                   out,
                                                                   out_len);
}

noxtls_return_t noxtls_tls13_certificate_verify_build_signed_content_ex(const uint8_t *handshake_messages,
                                                                          uint32_t handshake_messages_len,
                                                                          uint16_t signature_scheme,
                                                                          uint16_t cipher_suite,
                                                                          tls_role_t role,
                                                                          uint8_t *out,
                                                                          uint32_t *out_len)
{
    const uint8_t *ctx_str = NULL;
    uint32_t ctx_str_len = 0U;
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    uint32_t hash_len = 0U;
    uint32_t key_len = 0U;
    uint8_t transcript_hash[TLS13_CV_TRANSCRIPT_HASH_MAX_LEN];
    uint32_t transcript_len = (uint32_t)sizeof(transcript_hash);
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((handshake_messages == NULL) || (out == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(role == TLS_ROLE_SERVER) {
        ctx_str = s_u8txt_noxtls_tls13_2910;
    } else if(role == TLS_ROLE_CLIENT) {
        ctx_str = s_u8txt_noxtls_tls13_2912;
    } else {
        /* MISRA 15.7: final else path */
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    ctx_str_len = (uint32_t)noxtls_u8_strlen(ctx_str);
    /*
     * RFC 8446 4.4.3: Transcript-Hash uses the negotiated cipher-suite hash.
     * When no suite is known (cipher_suite == 0), fall back to SignatureScheme hash.
     */
    if(tls13_get_cipher_params(cipher_suite, &hash_algo, &hash_len, &key_len) != NOXTLS_RETURN_SUCCESS) {
        if(tls13_sig_scheme_certificate_verify_hash(signature_scheme, &hash_algo) == 0) {
            return NOXTLS_RETURN_INVALID_ALGORITHM;
        }
    }
    rc = tls13_hash_messages(hash_algo, handshake_messages, handshake_messages_len,
                             transcript_hash, &transcript_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = tls13_cv_build_tosign_from_hash(transcript_hash, transcript_len, ctx_str, ctx_str_len,
                                             out, out_len);
    }
    noxtls_secure_zero(transcript_hash, sizeof(transcript_hash));
    (void)hash_len;
    (void)key_len;
    return rc;
}

#if NOXTLS_FEATURE_SLH_DSA
/**
 * @brief Convert a SLHDSA parameter to a signature scheme
 *
 * @param[in] param The SLHDSA parameter to convert
 * @return The signature scheme
 */
static uint16_t tls13_slhdsa_param_to_sig_scheme(noxtls_slhdsa_param_t param)
{
    switch(param) {
        case NOXTLS_SLHDSA_SHA2_128S:
            return TLS_SIGSCHEME_SLHDSA_SHA2_128S;
        case NOXTLS_SLHDSA_SHA2_128F:
            return TLS_SIGSCHEME_SLHDSA_SHA2_128F;
        case NOXTLS_SLHDSA_SHA2_192S:
            return TLS_SIGSCHEME_SLHDSA_SHA2_192S;
        case NOXTLS_SLHDSA_SHA2_192F:
            return TLS_SIGSCHEME_SLHDSA_SHA2_192F;
        case NOXTLS_SLHDSA_SHA2_256S:
            return TLS_SIGSCHEME_SLHDSA_SHA2_256S;
        case NOXTLS_SLHDSA_SHA2_256F:
            return TLS_SIGSCHEME_SLHDSA_SHA2_256F;
        case NOXTLS_SLHDSA_SHAKE_128S:
            return TLS_SIGSCHEME_SLHDSA_SHAKE_128S;
        case NOXTLS_SLHDSA_SHAKE_128F:
            return TLS_SIGSCHEME_SLHDSA_SHAKE_128F;
        case NOXTLS_SLHDSA_SHAKE_192S:
            return TLS_SIGSCHEME_SLHDSA_SHAKE_192S;
        case NOXTLS_SLHDSA_SHAKE_192F:
            return TLS_SIGSCHEME_SLHDSA_SHAKE_192F;
        case NOXTLS_SLHDSA_SHAKE_256S:
            return TLS_SIGSCHEME_SLHDSA_SHAKE_256S;
        case NOXTLS_SLHDSA_SHAKE_256F:
            return TLS_SIGSCHEME_SLHDSA_SHAKE_256F;
        default:
            return 0U;
    }
}
#endif /* NOXTLS_FEATURE_SLH_DSA */

#if NOXTLS_FEATURE_ML_DSA
/**
 * @brief Convert an ML-DSA parameter to a TLS 1.3 signature scheme
 *
 * @param[in] param The ML-DSA parameter to convert
 * @return The signature scheme
 */
static uint16_t tls13_mldsa_param_to_sig_scheme(noxtls_mldsa_param_t param)
{
    if(param == NOXTLS_MLDSA_44) {
        return TLS_SIGSCHEME_MLDSA44;
    }
    if(param == NOXTLS_MLDSA_65) {
        return TLS_SIGSCHEME_MLDSA65;
    }
    return TLS_SIGSCHEME_MLDSA87;
}

/**
 * @brief Convert a TLS 1.3 ML-DSA signature scheme to an ML-DSA parameter
 *
 * @param[in] scheme The signature scheme to convert
 * @return The ML-DSA parameter
 */
static noxtls_mldsa_param_t tls13_mldsa_sig_scheme_to_param(uint16_t scheme)
{
    if(scheme == TLS_SIGSCHEME_MLDSA44) {
        return NOXTLS_MLDSA_44;
    }
    if(scheme == TLS_SIGSCHEME_MLDSA65) {
        return NOXTLS_MLDSA_65;
    }
    return NOXTLS_MLDSA_87;
}
#endif /* NOXTLS_FEATURE_ML_DSA */

#if NOXTLS_FEATURE_SLH_DSA
/**
 * @brief Convert a signature scheme to a SLHDSA parameter
 *
 * @param[in] scheme The signature scheme to convert
 * @param[out] param The SLHDSA parameter to convert to
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the parameter is NULL, or NOXTLS_RETURN_INVALID_PARAM if the signature scheme is invalid
 */
static noxtls_return_t tls13_slhdsa_sig_scheme_to_param(uint16_t scheme, noxtls_slhdsa_param_t *param)
{
    if(param == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if((scheme < TLS_SIGSCHEME_SLHDSA_SHA2_128S) || (scheme > TLS_SIGSCHEME_SLHDSA_SHAKE_256F)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    *param = (noxtls_slhdsa_param_t)((uint32_t)NOXTLS_SLHDSA_SHA2_128S +
                                     ((uint32_t)scheme - (uint32_t)TLS_SIGSCHEME_SLHDSA_SHA2_128S));
    return NOXTLS_RETURN_SUCCESS;
}
#endif /* NOXTLS_FEATURE_SLH_DSA */

#if NOXTLS_FEATURE_TLS_SERVER
/**
 * @brief Select the server certificate signature scheme
 *
 * @param[in] ctx The context to select the server certificate signature scheme from
 * @return The server certificate signature scheme
 */
static uint16_t tls13_select_server_certificate_sig_scheme(const tls13_context_t *ctx)
{
    uint32_t i = 0U;
    const tls_signature_algorithms_extension_t *sigalgs;

    if(ctx == NULL) {
        return 0U;
    }

    sigalgs = ctx->hs->client_extensions.signature_algorithms;
    if((sigalgs == NULL) || (sigalgs->algorithms == NULL) || (sigalgs->count == 0U)) {
        return tls13_select_server_certificate_sig_scheme_legacy(ctx);
    }

    for(i = 0U; i < sigalgs->count; i += 1U) {
        uint16_t s = (uint16_t)(sigalgs->algorithms[i]);
        if(tls13_server_can_sign_scheme(ctx, s) != 0) {
            return s;
        }
    }
    return 0U;
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */

/**
 * @brief DTLS 1.3 record workspace, allocated on first use.
 *
 * TLS 1.3 never needs it (records are protected in the record TX buffer and opened in the
 * received record buffer); DTLS 1.3 builds DTLSInnerPlaintext here.
 *
 * @param[in,out] ctx The context.
 * @return The workspace (TLS13_RECORD_WORKSPACE_SIZE bytes) or NULL on allocation failure.
 */
/**
 * @brief Capacity of one half of the record workspace: the context's largest record plus
 *        the inner content type and padding headroom (TLS13_RECORD_WORKSPACE_HALF without a
 *        record budget).
 */
static uint32_t tls13_record_workspace_half(const tls13_context_t *ctx)
{
    return noxtls_tls_record_max(&ctx->base.base) + 32U;
}

/**
 * @brief record_size_limit this endpoint advertises (RFC 8449 Section 4: TLS 1.3 counts the
 *        content type octet): the configured limit, at most the record budget plus one.
 */
static uint16_t tls13_record_size_limit_advertised(const tls13_context_t *ctx)
{
    uint32_t limit = noxtls_tls_record_max(&ctx->base.base) + 1U;

    if((ctx->record_size_limit_recv > 0U) && ((uint32_t)ctx->record_size_limit_recv < limit)) {
        limit = (uint32_t)ctx->record_size_limit_recv;
    }
    return (uint16_t)limit;
}

static uint8_t *tls13_dtls_record_workspace(tls13_context_t *ctx)
{
    if(ctx->record_workspace == NULL) {
        ctx->record_workspace = (uint8_t *)NOXTLS_MALLOC((size_t)TLS13_RECORD_WORKSPACE_SIZE);
        if(ctx->record_workspace != NULL) {
            ctx->record_workspace_owned = 1U;
        }
    }
    return ctx->record_workspace;
}

/**
 * @brief TLS 1.3 (stream): protect one record in place in the record TX buffer and send it.
 *
 * The TLSInnerPlaintext (content || content_type) is built directly behind the 5-byte record
 * header, AEAD-sealed in place and handed to the record layer without another copy.
 *
 * @param[in,out] ctx          Context with the write keys of the current epoch installed.
 * @param[in] content_type     Inner content type (handshake, alert, application data).
 * @param[in] content          Record content (may already point at the TX payload area).
 * @param[in] content_len      Content length (<= TLS_MAX_RECORD_SIZE).
 * @param[in] early            Non-zero: protect with the client early traffic keys (0-RTT).
 * @return SUCCESS, or an allocation, encryption or transport error.
 */
static noxtls_return_t tls13_seal_and_send(tls13_context_t *ctx, uint8_t content_type,
                                           const uint8_t *content, uint32_t content_len,
                                           uint8_t early)
{
    uint32_t capacity = 0U;
    uint32_t enc_len = 0U;
    uint8_t *tx = NULL;
    uint8_t *payload = NULL;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((content == NULL) && (content_len > 0U)) {
        return NOXTLS_RETURN_NULL;
    }
    tx = noxtls_tls_record_tx_buffer(&ctx->base.base, &capacity);
    if(tx == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    if((content_len > (uint32_t)TLS_MAX_RECORD_SIZE) || ((content_len + 17U) > capacity)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    payload = &tx[TLS_RECORD_HEADER_LEN];
    if(content_len > 0U) {
        noxtls_move_u8(payload, (size_t)capacity, content, (size_t)content_len);
    }
    payload[content_len] = content_type;
    enc_len = capacity;
    if(early != 0U) {
        rc = noxtls_tls13_encrypt_record_early(ctx, ctx->ticket_cipher_suite, TLS_RECORD_APPLICATION_DATA,
                                               payload, content_len + 1U, payload, &enc_len);
    } else {
        rc = noxtls_tls13_encrypt_record(ctx, TLS_RECORD_APPLICATION_DATA,
                                         payload, content_len + 1U, payload, &enc_len);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(payload, (size_t)(content_len + 1U));
        return rc;
    }
    return noxtls_tls_send_record(&ctx->base.base, TLS_RECORD_APPLICATION_DATA, payload, enc_len);
}

/**
 * @brief Release the pending application data buffer.
 *
 * @param[in,out] ctx The context.
 */
static void tls13_pending_app_data_clear(tls13_context_t *ctx)
{
    if(ctx->pending_app_data != NULL) {
        noxtls_secure_zero(ctx->pending_app_data, (size_t)(ctx->pending_app_data_off + ctx->pending_app_data_len));
        (void)noxtls_free(ctx->pending_app_data);
    }
    ctx->pending_app_data = NULL;
    ctx->pending_app_data_off = 0U;
    ctx->pending_app_data_len = 0U;
}

/**
 * @brief Keep decrypted application data for a later noxtls_tls13_recv().
 *
 * When nothing is pending, @p buf (a heap buffer holding the plaintext at @p off) is adopted
 * without a copy and must not be used or freed by the caller afterwards. Otherwise the data
 * is appended to the pending bytes (server 0-RTT: several early-data records) and @p buf is
 * freed.
 *
 * @param[in,out] ctx  The context.
 * @param[in] buf      Owned heap buffer (consumed in every case).
 * @param[in] off      Offset of the plaintext in @p buf.
 * @param[in] len      Plaintext length.
 * @return SUCCESS or NOT_ENOUGH_MEMORY.
 */
static noxtls_return_t tls13_pending_app_data_put(tls13_context_t *ctx, uint8_t *buf,
                                                  uint32_t off, uint32_t len)
{
    uint8_t *grown = NULL;
    uint32_t keep = 0U;

    if(len == 0U) {
        noxtls_secure_zero(buf, (size_t)off);
        (void)noxtls_free(buf);
        return NOXTLS_RETURN_SUCCESS;
    }
    if((ctx->pending_app_data == NULL) || (ctx->pending_app_data_len == 0U)) {
        tls13_pending_app_data_clear(ctx);
        ctx->pending_app_data = buf;
        ctx->pending_app_data_off = off;
        ctx->pending_app_data_len = len;
        return NOXTLS_RETURN_SUCCESS;
    }
    keep = ctx->pending_app_data_len;
    if(len > (UINT32_MAX - keep)) {
        noxtls_secure_zero(&buf[off], (size_t)len);
        (void)noxtls_free(buf);
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    /* Grow by copy, not realloc: realloc may free the old block with plaintext still in it. */
    grown = (uint8_t *)NOXTLS_MALLOC((size_t)(keep + len));
    if(grown == NULL) {
        noxtls_secure_zero(&buf[off], (size_t)len);
        (void)noxtls_free(buf);
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    noxtls_copy_u8(grown, (size_t)keep, &ctx->pending_app_data[ctx->pending_app_data_off], (size_t)keep);
    /* Everything up to the end of the pending bytes has held plaintext (delivered or pending). */
    noxtls_secure_zero(ctx->pending_app_data, (size_t)ctx->pending_app_data_off + (size_t)keep);
    (void)noxtls_free(ctx->pending_app_data);
    ctx->pending_app_data = NULL;
    ctx->pending_app_data_off = 0U;
    noxtls_copy_u8(&grown[keep], (size_t)len, &buf[off], (size_t)len);
    noxtls_secure_zero(&buf[off], (size_t)len);
    (void)noxtls_free(buf);
    ctx->pending_app_data = grown;
    ctx->pending_app_data_len = keep + len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Record an Alert message received from the peer for the application.
 * @internal
 *
 * RFC 8446 Section 6: the first two bytes are AlertLevel and AlertDescription. A shorter
 * message is not an alert and is not recorded (it is answered with unexpected_message).
 *
 * @param[in,out] ctx The context that received the alert
 * @param[in] alert The alert message bytes
 * @param[in] alert_len The number of bytes in @p alert
 */
static void tls13_note_peer_alert(tls13_context_t *ctx, const uint8_t *alert, uint32_t alert_len)
{
    if((ctx != NULL) && (alert != NULL) && (alert_len >= TLS_ALERT_MESSAGE_LEN)) {
        noxtls_tls_note_alert_received(&ctx->base.base, alert[0], alert[1]);
    }
}

/**
 * @brief Send a fatal alert
 *
 * @param[in] ctx The context to send the fatal alert from
 * @param[in] alert_desc The description of the fatal alert
 */
static void tls13_send_fatal_alert(tls13_context_t *ctx, uint8_t alert_desc)
{
    uint8_t alert_bytes[2];
    noxtls_return_t send_rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return;
    }
    if(ctx->peer_alert_received != 0U) {
        return;
    }

    alert_bytes[0] = TLS_ALERT_LEVEL_FATAL;
    alert_bytes[1] = alert_desc;
    noxtls_tls_note_alert_sent(&ctx->base.base, TLS_ALERT_LEVEL_FATAL, alert_desc);

    /*
     * In TLS 1.3 once handshake traffic keys are active, alerts must be sent
     * encrypted as TLSInnerPlaintext(content_type=alert) inside an
     * ApplicationData record.
     */
    if(ctx->handshake_encrypted != 0U) {
        uint8_t inner[3];
        uint32_t inner_len = (uint32_t)sizeof(inner);

        send_rc = tls13_build_inner_plaintext(alert_bytes, sizeof(alert_bytes),
                                              TLS_RECORD_ALERT, inner, &inner_len);
        if(send_rc == NOXTLS_RETURN_SUCCESS) {
#if NOXTLS_FEATURE_DTLS
            if(tls13_is_dtls(ctx) != 0) {
                /*
                 * RFC 9147 4.2.3: protect the alert with the keys and record-number key of
                 * the epoch it is sent in (handshake epoch 2, or the application epoch >= 3).
                 */
                int32_t use_hs_keys = (ctx->base.epoch < (uint16_t)DTLS13_EPOCH_APPLICATION) ? 1 : 0;
                send_rc = noxtls_tls13_send_dtls13_encrypted_record(
                    ctx, use_hs_keys, TLS_RECORD_ALERT, inner, inner_len, 1);
            } else
#endif
            {
                send_rc = tls13_seal_and_send(ctx, TLS_RECORD_ALERT, alert_bytes,
                                              (uint32_t)sizeof(alert_bytes), 0U);
            }
            if(send_rc == NOXTLS_RETURN_SUCCESS) {
                return;
            }
        }
    }

    (void)noxtls_tls_send_alert(&ctx->base.base, TLS_ALERT_LEVEL_FATAL, alert_desc);
}

static NOXTLS_UNUSED_ATTR int tls13_is_certificate_validation_error(noxtls_return_t rc)
{
    return (((rc == NOXTLS_RETURN_CERT_VERIFY_FAILED) ||
            (rc == NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED) ||
            (rc == NOXTLS_RETURN_CERT_VERIFY_HOSTNAME_MISMATCH) ||
            (rc == NOXTLS_RETURN_CERT_EXPIRED) ||
            (rc == NOXTLS_RETURN_CERT_NOT_YET_VALID) ||
            (rc == NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED) ||
            (rc == NOXTLS_RETURN_CERT_REVOKED) ||
            (rc == NOXTLS_RETURN_INVALID_ALGORITHM)) ? 1 :  0);
}

/**
 * @brief Send a handshake alert for an error
 *
 * @param[in] ctx The context to send the handshake alert for the error from
 * @param[in] rc The error code to send the handshake alert for
 */
static void tls13_send_handshake_alert_for_error(tls13_context_t *ctx, noxtls_return_t rc)
{
    uint8_t alert_desc = TLS_ALERT_HANDSHAKE_FAILURE;

    if(ctx == NULL) {
        return;
    }
    if((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE)) {
        return;
    }
    if(ctx->peer_alert_received != 0U) {
        return;
    }

    switch(rc) {
        case NOXTLS_RETURN_TLS_ERROR:
            alert_desc = TLS_ALERT_UNEXPECTED_MESSAGE;
            break;
        case NOXTLS_RETURN_NOT_INITIALIZED:
            alert_desc = TLS_ALERT_MISSING_EXTENSION;
            break;
        case NOXTLS_RETURN_BAD_DATA:
        case NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR:
            alert_desc = TLS_ALERT_DECODE_ERROR;
            break;
        case NOXTLS_RETURN_RECORD_OVERFLOW:
            alert_desc = TLS_ALERT_RECORD_OVERFLOW;
            break;
        case NOXTLS_RETURN_TLS_RECORD_AUTH_FAILED:
            alert_desc = TLS_ALERT_BAD_RECORD_MAC;
            break;
        case NOXTLS_RETURN_INVALID_PARAM:
        case NOXTLS_RETURN_INVALID_ALGORITHM:
        case NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER:
            alert_desc = TLS_ALERT_ILLEGAL_PARAMETER;
            break;
        case NOXTLS_RETURN_CERT_VERIFY_FAILED:
        case NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED:
        case NOXTLS_RETURN_CERT_REVOKED:
        case NOXTLS_RETURN_CERT_EXPIRED:
        case NOXTLS_RETURN_CERT_NOT_YET_VALID:
            alert_desc = TLS_ALERT_HANDSHAKE_FAILURE;
            break;
        case NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED:
            alert_desc = TLS_ALERT_DECRYPT_ERROR;
            break;
        case NOXTLS_RETURN_CERT_REQUIRED:
            alert_desc = TLS_ALERT_CERTIFICATE_REQUIRED;
            break;
        default:
            /* Intentional: no additional handling. */
            (void)0;
            break;
    }

    tls13_send_fatal_alert(ctx, alert_desc);
    ctx->base.base.state = TLS_STATE_CLOSED;
}

/**
 * @brief Initialize a DTLS 1.3 context (TLS 1.3 init plus DTLS version).
 * @param[in,out] ctx  Context structure to initialize.
 * @param[in] role     `TLS_ROLE_CLIENT` or `TLS_ROLE_SERVER`.
 * @return `NOXTLS_RETURN_SUCCESS` on success; error code from `noxtls_tls13_context_init` on failure.
 */
noxtls_return_t noxtls_dtls13_context_init(tls13_context_t *ctx, tls_role_t role)
{
#if NOXTLS_CONN_MEMORY
    return tls13_context_init_bound(ctx, role, NULL, 0U, NULL, 0U, 1U, NOXTLS_CONN_PROFILE_DTLS13_CERT, NULL, 0U);
#else
    noxtls_return_t rc = noxtls_tls13_context_init(ctx, role);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    ctx->base.base.version = DTLS_VERSION_1_3;
    return NOXTLS_RETURN_SUCCESS;
#endif
}

static void tls13_free_client_key_shares(tls13_context_t *ctx)
{
    if((ctx == NULL) || (ctx->hs == NULL) || (ctx->hs->client_key_shares == NULL)) {
        return;
    }
#if NOXTLS_FEATURE_HQC
    noxtls_secure_zero(ctx->hs->hqc_client_secret_key, sizeof(ctx->hs->hqc_client_secret_key));
    noxtls_secure_zero(ctx->hs->hqc_client_ecdh_private, sizeof(ctx->hs->hqc_client_ecdh_private));
#endif

    if(ctx->hs->client_key_shares != &ctx->hs->client_key_share_inline) {
        for(uint32_t i = 0U; i < ctx->hs->client_key_shares_count; i += 1U) {
            /* The client's ECDHE share may point at the inline buffer from a heap array. */
            if((ctx->hs->client_key_shares[i].key_exchange != NULL) &&
               (ctx->hs->client_key_shares[i].key_exchange != ctx->hs->client_key_share_inline_buf)) {
                (void)noxtls_free(ctx->hs->client_key_shares[i].key_exchange);
            }
            ctx->hs->client_key_shares[i].key_exchange = NULL;
        }
        (void)noxtls_free(ctx->hs->client_key_shares);
    }

    noxtls_secure_zero((&ctx->hs->client_key_share_inline), (sizeof(ctx->hs->client_key_share_inline)));
    noxtls_secure_zero((ctx->hs->client_key_share_inline_buf), sizeof(ctx->hs->client_key_share_inline_buf));
    ctx->hs->client_key_shares = NULL;
    ctx->hs->client_key_shares_count = 0U;
}

#if NOXTLS_FEATURE_TLS_SERVER
/**
 * @brief Server: copy the parsed ClientHello key_share entries into ctx->hs->client_key_shares.
 *
 * The caller must have released any previous shares. On failure nothing is left allocated and
 * client_key_shares / client_key_shares_count stay NULL / 0.
 *
 * @param[in,out] ctx Server context whose client_extensions.key_share has been parsed.
 * @return `NOXTLS_RETURN_SUCCESS` (also for an absent or empty list); a key-share validation error;
 *         `NOXTLS_RETURN_BAD_DATA` for an inconsistent parsed list; or
 *         `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` when an allocation fails.
 */
static noxtls_return_t tls13_copy_client_key_shares(tls13_context_t *ctx)
{
    const tls_key_share_list_extension_t *ks = NULL;
    tls13_key_share_entry_t *shares = NULL;
    uint32_t count = 0U;
    uint32_t i = 0U;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    ctx->hs->client_key_shares = NULL;
    ctx->hs->client_key_shares_count = 0U;
    ks = ctx->hs->client_extensions.key_share;
    if((ks == NULL) || (ks->count == 0U)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    count = ks->count;
    /* A 16-bit extension body holds at most 65535 / 4 KeyShareEntry headers. */
    if((ks->entries == NULL) || (count > (0xFFFFU / 4U))) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    for(i = 0U; i < count; i += 1U) {
        noxtls_return_t share_rc = tls13_validate_client_key_share(&ks->entries[i]);
        if(share_rc != NOXTLS_RETURN_SUCCESS) {
            return share_rc;
        }
        if((ks->entries[i].key_exchange_len > 0U) && (ks->entries[i].key_exchange == NULL)) {
            return NOXTLS_RETURN_BAD_DATA;
        }
    }
    shares = (tls13_key_share_entry_t*)NOXTLS_CALLOC((size_t)count, sizeof(tls13_key_share_entry_t));
    if(shares == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    for(i = 0U; i < count; i += 1U) {
        shares[i].group = ks->entries[i].group;
        shares[i].key_exchange_len = ks->entries[i].key_exchange_len;
        shares[i].key_exchange = NULL;
        if(shares[i].key_exchange_len > 0U) {
            shares[i].key_exchange = (uint8_t*)NOXTLS_MALLOC((size_t)shares[i].key_exchange_len);
            if(shares[i].key_exchange == NULL) {
                uint32_t fi = 0U;
                for(fi = 0U; fi < i; fi += 1U) {
                    if(shares[fi].key_exchange != NULL) {
                        (void)noxtls_free(shares[fi].key_exchange);
                    }
                }
                (void)noxtls_free(shares);
                return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            }
            noxtls_copy_u8(shares[i].key_exchange, (size_t)shares[i].key_exchange_len,
                           ks->entries[i].key_exchange, (size_t)shares[i].key_exchange_len);
        }
    }
    ctx->hs->client_key_shares = shares;
    ctx->hs->client_key_shares_count = count;
    return NOXTLS_RETURN_SUCCESS;
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */

static void tls13_free_server_key_share(tls13_context_t *ctx)
{
    if((ctx == NULL) || (ctx->hs == NULL) || (ctx->hs->server_key_share == NULL)) {
        return;
    }

    if(ctx->hs->server_key_share != &ctx->hs->server_key_share_inline) {
        if(ctx->hs->server_key_share->key_exchange != NULL) {
            (void)noxtls_free(ctx->hs->server_key_share->key_exchange);
        }
        (void)noxtls_free(ctx->hs->server_key_share);
    }

    noxtls_secure_zero((&ctx->hs->server_key_share_inline), (sizeof(ctx->hs->server_key_share_inline)));
    noxtls_secure_zero((ctx->hs->server_key_share_inline_buf), sizeof(ctx->hs->server_key_share_inline_buf));
    ctx->hs->server_key_share = NULL;
}

static void tls13_release_ecdhe_ctx(tls13_context_t *ctx)
{
    tls_ecdhe_context_t *ecdhe_ctx;

    if((ctx == NULL) || (ctx->hs == NULL) || (ctx->hs->ecdhe_ctx == NULL)) {
        return;
    }

    ecdhe_ctx = (tls_ecdhe_context_t*)ctx->hs->ecdhe_ctx;
    (void)noxtls_tls_ecdhe_context_free(ecdhe_ctx);
    if(ecdhe_ctx != &ctx->hs->ecdhe_ctx_inline) {
        (void)noxtls_free(ecdhe_ctx);
    } else {
        noxtls_secure_zero((&ctx->hs->ecdhe_ctx_inline), (sizeof(ctx->hs->ecdhe_ctx_inline)));
    }
    ctx->hs->ecdhe_ctx = NULL;
}

noxtls_return_t noxtls_dtls13_context_init_with_workspaces(tls13_context_t *ctx,
                                                           tls_role_t role,
                                                           uint8_t *record_workspace,
                                                           uint32_t record_workspace_len,
                                                           uint8_t *handshake_workspace,
                                                           uint32_t handshake_workspace_len)
{
#if NOXTLS_CONN_MEMORY
    return tls13_context_init_bound(ctx, role, record_workspace, record_workspace_len,
                                    handshake_workspace, handshake_workspace_len,
                                    1U, NOXTLS_CONN_PROFILE_DTLS13_CERT, NULL, 0U);
#else
    noxtls_return_t rc = noxtls_tls13_context_init_with_workspaces(
        ctx,
        role,
        record_workspace,
        record_workspace_len,
        handshake_workspace,
        handshake_workspace_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    ctx->base.base.version = DTLS_VERSION_1_3;
    return NOXTLS_RETURN_SUCCESS;
#endif
}

/**
 * @brief Get the cipher parameters
 *
 * @param[in] cipher_suite The cipher suite to get the parameters from
 * @param[out] hash_algo The hash algorithm to use
 * @param[out] hash_len The length of the hash
 * @param[out] key_len The length of the key
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the hash algorithm or hash length or key length is NULL, or 
 *         NOXTLS_RETURN_INVALID_PARAM if the cipher suite is invalid, or 
 *         NOXTLS_RETURN_NOT_ENOUGH_MEMORY if the hash or key is too long
 */
static noxtls_return_t tls13_get_cipher_params(uint16_t cipher_suite,
                                                 noxtls_hash_algos_t *hash_algo,
                                                 uint32_t *hash_len,
                                                 uint32_t *key_len)
{
    if((hash_algo == NULL) || (hash_len == NULL) || (key_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    switch(cipher_suite) {
#if NOXTLS_FEATURE_AES_GCM
        case TLS_CIPHER_SUITE_AES_128_GCM_SHA256:
#endif
#if NOXTLS_FEATURE_AES_CCM
        case TLS_CIPHER_SUITE_AES_128_CCM_SHA256:
        case TLS_CIPHER_SUITE_AES_128_CCM_8_SHA256:
#endif
#if NOXTLS_FEATURE_AES_GCM || NOXTLS_FEATURE_AES_CCM
            *hash_algo = NOXTLS_HASH_SHA_256;
            *hash_len = 32U;
            *key_len = 16U;
            return NOXTLS_RETURN_SUCCESS;
#endif
#if NOXTLS_FEATURE_AES_GCM && NOXTLS_FEATURE_SHA384
        case TLS_CIPHER_SUITE_AES_256_GCM_SHA384:
            *hash_algo = NOXTLS_HASH_SHA_384;
            *hash_len = 48U;
            *key_len = 32U;
            return NOXTLS_RETURN_SUCCESS;
#endif
#if NOXTLS_FEATURE_CHACHA20_POLY1305
        case TLS_CIPHER_SUITE_CHACHA20_POLY1305_SHA256:
            *hash_algo = NOXTLS_HASH_SHA_256;
            *hash_len = 32U;
            *key_len = 32U;
            return NOXTLS_RETURN_SUCCESS;
#endif
        default:
            return NOXTLS_RETURN_INVALID_PARAM;
    }
}

/**
 * @brief Hash the messages
 *
 * @param[in] hash_algo The hash algorithm to use
 * @param[in] messages The messages to hash
 * @param[in] messages_len The length of the messages
 * @param[out] out_hash The output hash
 * @param[out] out_hash_len The length of the output hash
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the output hash or output hash length is NULL, or 
 *         NOXTLS_RETURN_INVALID_ALGORITHM if the hash algorithm is invalid, or 
 *         NOXTLS_RETURN_NOT_ENOUGH_MEMORY if the output hash is too long
 */
static noxtls_return_t tls13_hash_messages(noxtls_hash_algos_t hash_algo,
                                             const uint8_t *messages, uint32_t messages_len,
                                             uint8_t *out_hash, uint32_t *out_hash_len)
{
    if((out_hash == NULL) || (out_hash_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    if(hash_algo == NOXTLS_HASH_SHA_256) {
        noxtls_sha_ctx_t sha_ctx;
        (void)noxtls_sha256_init(&sha_ctx, hash_algo);
        if((messages != NULL) && (messages_len > 0U)) {
            (void)noxtls_sha256_update(&sha_ctx, messages, messages_len);
        }
        *out_hash_len = 32U;
        return noxtls_sha256_finish(&sha_ctx, out_hash);
    }

#if NOXTLS_FEATURE_SHA384
    if(hash_algo == NOXTLS_HASH_SHA_384) {
        noxtls_sha512_ctx_t sha_ctx;
        (void)noxtls_sha512_init(&sha_ctx, hash_algo);
        if((messages != NULL) && (messages_len > 0U)) {
            (void)noxtls_sha512_update(&sha_ctx, messages, messages_len);
        }
        *out_hash_len = 48U;
        return noxtls_sha512_finish(&sha_ctx, out_hash);
    }
#endif

    return NOXTLS_RETURN_INVALID_ALGORITHM;
}

#if NOXTLS_FEATURE_TLS_CLIENT
/**
 * Derive 0-RTT (early data) keys on client after sending ClientHello with early_data.
 * Uses ticket_cipher_suite and resumption_psk; transcript is only ClientHello.
 */
/**
 * @brief Derive the 0-RTT (early data) keys
 *
 * @param[in] ctx The context to derive the 0-RTT (early data) keys from
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context is NULL, or 
 *         NOXTLS_RETURN_FAILED if the 0-RTT (early data) keys cannot be derived, or 
 *         NOXTLS_RETURN_NOT_ENOUGH_MEMORY if the 0-RTT (early data) keys are too long
 */
static noxtls_return_t tls13_derive_early_data_keys(tls13_context_t *ctx)
{
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    uint32_t hash_len = 0U;
    uint32_t key_len = 0U;
    uint32_t prk_len = 0U;
    uint8_t early_secret_buf[64];
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((ctx == NULL) || (ctx->ticket_stored == 0U) || (ctx->resumption_psk_len == 0U) ||
       (ctx->hs->transcript_hashing != 0U) ||
       (ctx->hs->handshake_messages == NULL) || (ctx->handshake_messages_len == 0U)) {
        return NOXTLS_RETURN_FAILED;
    }

    rc = tls13_get_cipher_params(ctx->ticket_cipher_suite, &hash_algo, &hash_len, &key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    prk_len = hash_len;
    rc = noxtls_hkdf_extract(hash_algo, NULL, 0, ctx->resumption_psk, (uint32_t)ctx->resumption_psk_len,
                      early_secret_buf, &prk_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        /* client_early_traffic_secret = Derive-Secret(early_secret, "c e traffic", Hash(ClientHello)) */
        rc = tls13_ctx_derive_secret(ctx, hash_algo, early_secret_buf, hash_len,
                                 s_tls13_label_c_e_traffic, (uint32_t)sizeof(s_tls13_label_c_e_traffic),
                                 ctx->hs->handshake_messages, ctx->handshake_messages_len,
                                 ctx->hs->client_early_traffic_secret, hash_len);
    }
    /* early_secret is PSK-equivalent: wipe the stack copy on every exit. */
    noxtls_secure_zero(early_secret_buf, sizeof(early_secret_buf));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, ctx->hs->client_early_traffic_secret, hash_len,
                                 s_tls13_label_key, (uint32_t)(sizeof(s_tls13_label_key) - 1U), NULL, 0,
                                 ctx->hs->early_write_key, key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, ctx->hs->client_early_traffic_secret, hash_len,
                                 s_tls13_label_iv, (uint32_t)(sizeof(s_tls13_label_iv) - 1U), NULL, 0,
                                 ctx->hs->early_write_iv, 12U);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    ctx->hs->early_seq_num = 0U;
    ctx->early_data_phase = 1U;
    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] 0-RTT keys derived (ticket_cipher=0x%04X)\n", ctx->ticket_cipher_suite);
    return NOXTLS_RETURN_SUCCESS;
}
#endif /* NOXTLS_FEATURE_TLS_CLIENT */

/**
 * @brief Derive the handshake keys, then release the ephemeral key exchange material.
 *
 * Once the handshake secret is derived the (EC)DHE private key, the ML-KEM secret key and the
 * combined/FFDHE shared secrets are never used again: they are wiped and freed here instead of
 * at handshake completion (RFC 8446 7.1; forward secrecy).
 *
 * @param[in] ctx The context.
 * @param[in] shared_secret The (EC)DHE / hybrid shared secret, or NULL for PSK-only.
 * @param[in] shared_secret_len Its length.
 * @return The result of the key derivation.
 */
static noxtls_return_t tls13_derive_handshake_keys(tls13_context_t *ctx, const uint8_t *shared_secret, uint32_t shared_secret_len)
{
    noxtls_return_t rc = tls13_derive_handshake_keys_from_secret(ctx, shared_secret, shared_secret_len);

    if((ctx != NULL) && (ctx->hs != NULL)) {
        tls13_release_ecdhe_ctx(ctx);
        noxtls_secure_zero(ctx->hs->mlkem_client_secret_key, sizeof(ctx->hs->mlkem_client_secret_key));
        ctx->hs->mlkem_client_secret_key_len = 0U;
        noxtls_secure_zero(ctx->hs->mlkem_server_secret_key, sizeof(ctx->hs->mlkem_server_secret_key));
        ctx->hs->mlkem_server_secret_key_len = 0U;
        noxtls_secure_zero(ctx->hs->hybrid_shared_secret, sizeof(ctx->hs->hybrid_shared_secret));
        ctx->hs->hybrid_shared_secret_len = 0U;
#if NOXTLS_FEATURE_DH
        noxtls_secure_zero(ctx->hs->ffdhe_shared_secret, sizeof(ctx->hs->ffdhe_shared_secret));
        ctx->hs->ffdhe_shared_secret_len = 0U;
#endif
    }
    return rc;
}

/**
 * @brief Derive the handshake keys
 *
 * @param[in] ctx The context to derive the handshake keys from
 * @param[in] shared_secret The shared secret to derive the handshake keys from
 * @param[in] shared_secret_len The length of the shared secret
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context is NULL, or 
 *         NOXTLS_RETURN_FAILED if the handshake keys cannot be derived, or 
 *         NOXTLS_RETURN_NOT_ENOUGH_MEMORY if the handshake keys are too long
 */
static noxtls_return_t tls13_derive_handshake_keys_from_secret(tls13_context_t *ctx, const uint8_t *shared_secret, uint32_t shared_secret_len)
{
    static const uint8_t s_tls13_label_s_hs_traffic[] = "s hs traffic";

    static const uint8_t s_tls13_label_c_hs_traffic[] = "c hs traffic";

    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    uint32_t hash_len = 0U;
    uint32_t key_len = 0U;
    uint32_t prk_len = 0U;
    uint8_t derived_secret[64];
    const uint8_t zero_ikm[64] = {0};
    uint8_t hs_transcript_hash[TLS_MAX_SECRET_LEN];
    uint32_t hs_transcript_len = (uint32_t)sizeof(hs_transcript_hash);
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    rc = tls13_get_cipher_params(ctx->cipher_suite, &hash_algo, &hash_len, &key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_KEYSCHED, NOXSIGHT_SEVERITY_DEBUG,
                    NOXTLS_EVT_KEY_SCHEDULE_STAGE, 1U, ctx->cipher_suite);
    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] derive_handshake_keys: cipher=0x%04X hash=%u key_len=%u\n",
                          ctx->cipher_suite, (uint32_t)hash_algo, key_len);
    /* Transcript-Hash(ClientHello..ServerHello) */
    rc = tls13_transcript_hash(ctx, hash_algo, hs_transcript_hash, &hs_transcript_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    if((shared_secret != NULL) && (shared_secret_len > 0U)) {
        (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] derive_handshake_keys: shared secret len=%u\n", shared_secret_len);
    } else {
        (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] derive_handshake_keys: no ecdhe shared secret (PSK-only path)\n");
    }

    prk_len = hash_len;
    if((ctx->psk_in_use != 0U) && (ctx->hs->psk_key_len > 0U)) {
        rc = noxtls_hkdf_extract(hash_algo, NULL, 0, ctx->hs->psk_key, ctx->hs->psk_key_len, ctx->hs->early_secret, &prk_len);
    } else {
        /* MISRA 15.7: final else path */
        rc = noxtls_hkdf_extract(hash_algo, NULL, 0, zero_ikm, hash_len, ctx->hs->early_secret, &prk_len);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_KEYSCHED, NOXSIGHT_SEVERITY_DEBUG,
                    NOXTLS_EVT_KEY_SCHEDULE_STAGE, 2U, hash_len);

    /* Server: derive 0-RTT read keys only when 0-RTT was explicitly accepted (NX-B01). */
    if((ctx->base.base.role == TLS_ROLE_SERVER) && (ctx->early_data_accepted != 0U) &&
       (ctx->hs->transcript_hashing == 0U) &&
       (ctx->hs->handshake_messages != NULL) && (ctx->handshake_messages_len >= 4U)) {
        uint32_t ch_len = (uint32_t)(4U + ((uint32_t)ctx->hs->handshake_messages[1U] << 16U) + ((uint32_t)ctx->hs->handshake_messages[2U] << 8U) + ctx->hs->handshake_messages[3U]);
        if(ch_len > ctx->handshake_messages_len) {
            ch_len = ctx->handshake_messages_len;
        }
        rc = tls13_ctx_derive_secret(ctx, hash_algo, ctx->hs->early_secret, hash_len,
                                 s_tls13_label_c_e_traffic, (uint32_t)sizeof(s_tls13_label_c_e_traffic),
                                 ctx->hs->handshake_messages, ch_len,
                                 ctx->hs->client_early_traffic_secret, hash_len);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, ctx->hs->client_early_traffic_secret, hash_len,
                                         s_tls13_label_key, (uint32_t)(sizeof(s_tls13_label_key) - 1U), NULL, 0,
                                         ctx->hs->early_write_key, key_len);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, ctx->hs->client_early_traffic_secret, hash_len,
                                             s_tls13_label_iv, (uint32_t)(sizeof(s_tls13_label_iv) - 1U), NULL, 0,
                                             ctx->hs->early_write_iv, 12U);
            }
            if(rc == NOXTLS_RETURN_SUCCESS) {
                ctx->hs->early_seq_num = 0U;
                (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] server 0-RTT read keys derived\n");
            }
        }
    }

    rc = tls13_ctx_derive_secret(ctx, hash_algo, ctx->hs->early_secret, hash_len,
                             s_tls13_label_derived, (uint32_t)(sizeof(s_tls13_label_derived) - 1U), NULL, 0,
                             derived_secret, hash_len);
    /* early_secret (PSK-equivalent) is not needed once "derived" has been taken from it. */
    noxtls_secure_zero(ctx->hs->early_secret, sizeof(ctx->hs->early_secret));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(derived_secret, sizeof(derived_secret));
        return rc;
    }

    prk_len = hash_len;
    if((shared_secret != NULL) && (shared_secret_len > 0U)) {
        rc = noxtls_hkdf_extract(hash_algo, derived_secret, hash_len, shared_secret, shared_secret_len,
                          ctx->hs->handshake_secret, &prk_len);
    } else {
        rc = noxtls_hkdf_extract(hash_algo, derived_secret, hash_len, zero_ikm, hash_len,
                          ctx->hs->handshake_secret, &prk_len);
    }
    noxtls_secure_zero(derived_secret, sizeof(derived_secret));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    /* The handshake hash is fixed now: keep only a running hash of the transcript. */
    rc = tls13_transcript_start_hash(ctx, hash_algo);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, ctx->hs->handshake_secret, hash_len,
                             s_tls13_label_c_hs_traffic, (uint32_t)(sizeof(s_tls13_label_c_hs_traffic) - 1U),
                             hs_transcript_hash, hs_transcript_len,
                             ctx->hs->client_handshake_traffic_secret, hash_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, ctx->hs->handshake_secret, hash_len,
                             s_tls13_label_s_hs_traffic, (uint32_t)(sizeof(s_tls13_label_s_hs_traffic) - 1U),
                             hs_transcript_hash, hs_transcript_len,
                             ctx->hs->server_handshake_traffic_secret, hash_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
#if NOXTLS_FEATURE_KEYLOG && NOXTLS_HAVE_FILE_IO
    /* Secrets are written only through the explicit SSLKEYLOGFILE path. */
    tls13_keylog_write((const uint8_t[]){ (uint8_t)'C', (uint8_t)'L', (uint8_t)'I', (uint8_t)'E', (uint8_t)'N', (uint8_t)'T', (uint8_t)'_', (uint8_t)'H', (uint8_t)'A', (uint8_t)'N', (uint8_t)'D', (uint8_t)'S', (uint8_t)'H', (uint8_t)'A', (uint8_t)'K', (uint8_t)'E', (uint8_t)'_', (uint8_t)'T', (uint8_t)'R', (uint8_t)'A', (uint8_t)'F', (uint8_t)'F', (uint8_t)'I', (uint8_t)'C', (uint8_t)'_', (uint8_t)'S', (uint8_t)'E', (uint8_t)'C', (uint8_t)'R', (uint8_t)'E', (uint8_t)'T', 0 }, ctx->hs->client_random,
                       ctx->hs->client_handshake_traffic_secret, hash_len);
    tls13_keylog_write((const uint8_t[]){ (uint8_t)'S', (uint8_t)'E', (uint8_t)'R', (uint8_t)'V', (uint8_t)'E', (uint8_t)'R', (uint8_t)'_', (uint8_t)'H', (uint8_t)'A', (uint8_t)'N', (uint8_t)'D', (uint8_t)'S', (uint8_t)'H', (uint8_t)'A', (uint8_t)'K', (uint8_t)'E', (uint8_t)'_', (uint8_t)'T', (uint8_t)'R', (uint8_t)'A', (uint8_t)'F', (uint8_t)'F', (uint8_t)'I', (uint8_t)'C', (uint8_t)'_', (uint8_t)'S', (uint8_t)'E', (uint8_t)'C', (uint8_t)'R', (uint8_t)'E', (uint8_t)'T', 0 }, ctx->hs->client_random,
                       ctx->hs->server_handshake_traffic_secret, hash_len);
#endif

    rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, ctx->hs->client_handshake_traffic_secret, hash_len,
                                 s_tls13_label_key, (uint32_t)(sizeof(s_tls13_label_key) - 1U), NULL, 0,
                                 ctx->client_write_key, key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, ctx->hs->client_handshake_traffic_secret, hash_len,
                                 s_tls13_label_iv, (uint32_t)(sizeof(s_tls13_label_iv) - 1U), NULL, 0,
                                 ctx->client_write_iv, 12U);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, ctx->hs->server_handshake_traffic_secret, hash_len,
                                 s_tls13_label_key, (uint32_t)(sizeof(s_tls13_label_key) - 1U), NULL, 0,
                                 ctx->server_write_key, key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, ctx->hs->server_handshake_traffic_secret, hash_len,
                                 s_tls13_label_iv, (uint32_t)(sizeof(s_tls13_label_iv) - 1U), NULL, 0,
                                 ctx->server_write_iv, 12U);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    /* RFC 9147 ?4.2.3: record number encryption keys for DTLS 1.3 handshake */
    rc = tls13_derive_sn_key(ctx, hash_algo, ctx->hs->client_handshake_traffic_secret, hash_len,
                                 ctx->hs->client_handshake_sn_key, key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = tls13_derive_sn_key(ctx, hash_algo, ctx->hs->server_handshake_traffic_secret, hash_len,
                                 ctx->hs->server_handshake_sn_key, key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    ctx->client_seq_num = 0U;
    ctx->server_seq_num = 0U;

    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] handshake keys installed: key_len=%u\n", key_len);

    ctx->handshake_encrypted = 1U;
#if NOXTLS_FEATURE_DTLS
    if(tls13_is_dtls(ctx) != 0) {
        ctx->base.epoch = DTLS13_EPOCH_HANDSHAKE;
        ctx->base.connection_epoch = DTLS13_EPOCH_HANDSHAKE;
        ctx->base.read_connection_epoch = DTLS13_EPOCH_HANDSHAKE;
        /* Fragments that arrived in plaintext records never complete a protected message. */
        noxtls_dtls_reassembly_discard(&ctx->base);
        ctx->base.write_seq_num = 0U;
        ctx->base.read_seq_num = 0U;
        ctx->base.replay_window.window_bitmap = 0U;
        ctx->base.replay_window.last_seq = 0U;
    }
#endif
    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_KEYSCHED, NOXSIGHT_SEVERITY_DEBUG,
                    NOXTLS_EVT_KEY_SCHEDULE_STAGE, 3U, key_len);

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Derive the application secrets
 *
 * @param[in] ctx The context to derive the application secrets from
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context is NULL, or 
 *         NOXTLS_RETURN_FAILED if the application secrets cannot be derived, or 
 *         NOXTLS_RETURN_NOT_ENOUGH_MEMORY if the application secrets are too long
 */
static noxtls_return_t tls13_derive_application_secrets(tls13_context_t *ctx)
{
    /* Application traffic labels (Rule 8.9). */
    static const uint8_t s_tls13_label_c_ap_traffic[] = "c ap traffic";
    static const uint8_t s_tls13_label_s_ap_traffic[] = "s ap traffic";

    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    uint32_t hash_len = 0U;
    uint32_t key_len = 0U;
    uint32_t prk_len = 0U;
    static const uint8_t s_tls13_label_exp_master[] = "exp master";
    uint8_t derived_secret[64];
    const uint8_t zero_ikm[64] = {0};
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    rc = tls13_get_cipher_params(ctx->cipher_suite, &hash_algo, &hash_len, &key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    /* Transcript-Hash(ClientHello..server Finished), captured when that Finished was appended. */
    if(ctx->hs->app_transcript_hash_len != (uint8_t)hash_len) {
        rc = tls13_transcript_capture_app_hash(ctx);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }
    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_KEYSCHED, NOXSIGHT_SEVERITY_DEBUG,
                    NOXTLS_EVT_KEY_SCHEDULE_STAGE, 4U, ctx->cipher_suite);

    rc = tls13_ctx_derive_secret(ctx, hash_algo, ctx->hs->handshake_secret, hash_len,
                             s_tls13_label_derived, (uint32_t)(sizeof(s_tls13_label_derived) - 1U), NULL, 0,
                             derived_secret, hash_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(derived_secret, sizeof(derived_secret));
        return rc;
    }

    prk_len = hash_len;
    rc = noxtls_hkdf_extract(hash_algo, derived_secret, hash_len, zero_ikm, hash_len,
                      ctx->hs->master_secret, &prk_len);
    noxtls_secure_zero(derived_secret, sizeof(derived_secret));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    /*
     * handshake_secret (with the public transcript hash) re-derives master_secret and every
     * application traffic secret generation 0: drop it now, also for DTLS 1.3, which keeps the
     * handshake state for retransmission (the handshake traffic secrets stay for that).
     */
    noxtls_secure_zero(ctx->hs->handshake_secret, sizeof(ctx->hs->handshake_secret));
    noxtls_secure_zero(ctx->hs->early_secret, sizeof(ctx->hs->early_secret));

    rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, ctx->hs->master_secret, hash_len,
                             s_tls13_label_c_ap_traffic, (uint32_t)(sizeof(s_tls13_label_c_ap_traffic) - 1U),
                             ctx->hs->app_transcript_hash, ctx->hs->app_transcript_hash_len,
                             ctx->client_application_traffic_secret, hash_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, ctx->hs->master_secret, hash_len,
                             s_tls13_label_s_ap_traffic, (uint32_t)(sizeof(s_tls13_label_s_ap_traffic) - 1U),
                             ctx->hs->app_transcript_hash, ctx->hs->app_transcript_hash_len,
                             ctx->server_application_traffic_secret, hash_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    /* RFC 8446 7.5: exporter_master_secret, kept for noxtls_tls13_export_keying_material(). */
    rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, ctx->hs->master_secret, hash_len,
                             s_tls13_label_exp_master, (uint32_t)(sizeof(s_tls13_label_exp_master) - 1U),
                             ctx->hs->app_transcript_hash, ctx->hs->app_transcript_hash_len,
                             ctx->exporter_master_secret, hash_len);
    ctx->exporter_master_secret_len = (rc == NOXTLS_RETURN_SUCCESS) ? (uint8_t)hash_len : 0U;
    noxtls_secure_zero(derived_secret, sizeof(derived_secret));
    return rc;
}

#if NOXTLS_FEATURE_TLS_CLIENT
/**
 * @brief Install the application keys
 *
 * @param[in] ctx The context to install the application keys from
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context is NULL, or 
 *         NOXTLS_RETURN_FAILED if the application keys cannot be installed, or 
 *         NOXTLS_RETURN_NOT_ENOUGH_MEMORY if the application keys are too long
 */
static noxtls_return_t tls13_install_application_keys(tls13_context_t *ctx)
{
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    uint32_t hash_len = 0U;
    uint32_t key_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    rc = tls13_get_cipher_params(ctx->cipher_suite, &hash_algo, &hash_len, &key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_KEYSCHED, NOXSIGHT_SEVERITY_DEBUG,
                    NOXTLS_EVT_KEY_SCHEDULE_STAGE, 5U, key_len);

    rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, ctx->client_application_traffic_secret, hash_len,
                                 s_tls13_label_key, (uint32_t)(sizeof(s_tls13_label_key) - 1U), NULL, 0,
                                 ctx->client_write_key, key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, ctx->client_application_traffic_secret, hash_len,
                                 s_tls13_label_iv, (uint32_t)(sizeof(s_tls13_label_iv) - 1U), NULL, 0,
                                 ctx->client_write_iv, 12U);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, ctx->server_application_traffic_secret, hash_len,
                                 s_tls13_label_key, (uint32_t)(sizeof(s_tls13_label_key) - 1U), NULL, 0,
                                 ctx->server_write_key, key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, ctx->server_application_traffic_secret, hash_len,
                                 s_tls13_label_iv, (uint32_t)(sizeof(s_tls13_label_iv) - 1U), NULL, 0,
                                 ctx->server_write_iv, 12U);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

#if NOXTLS_FEATURE_DTLS
    /* RFC 9147 ?4.2.3: record number encryption keys for DTLS 1.3 application data */
    rc = tls13_derive_sn_key(ctx, hash_algo, ctx->client_application_traffic_secret, hash_len,
                                 ctx->client_sn_key, key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = tls13_derive_sn_key(ctx, hash_algo, ctx->server_application_traffic_secret, hash_len,
                                 ctx->server_sn_key, key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
#endif

    ctx->client_seq_num = 0U;
    ctx->server_seq_num = 0U;
#if NOXTLS_FEATURE_DTLS
    if(tls13_is_dtls(ctx) != 0) {
        uint8_t epoch_low = (uint8_t)(DTLS13_EPOCH_APPLICATION & DTLS13_UNIFIED_EPOCH_MASK);
        ctx->base.prev_write_seq_num = ctx->base.write_seq_num;
        ctx->base.epoch = DTLS13_EPOCH_APPLICATION;
        ctx->base.connection_epoch = DTLS13_EPOCH_APPLICATION;
        ctx->base.read_connection_epoch = DTLS13_EPOCH_APPLICATION;
        ctx->base.write_seq_num = 0U;
        ctx->base.read_seq_num = 0U;
        ctx->base.replay_window.window_bitmap = 0U;
        ctx->base.replay_window.last_seq = 0U;
        ctx->base.replay_windows[epoch_low].window_bitmap = 0U;
        ctx->base.replay_windows[epoch_low].last_seq = 0U;
        ctx->base.highest_recv_seq[epoch_low] = 0;
        ctx->base.highest_recv_seq_valid[epoch_low] = 0;
    }
#endif

    return NOXTLS_RETURN_SUCCESS;
}
#endif /* NOXTLS_FEATURE_TLS_CLIENT */

#if NOXTLS_FEATURE_TLS_SERVER
/**
 * @brief Install the server application write keys
 *
 * @param[in] ctx The context to install the server application write keys from
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context is NULL, or 
 *         NOXTLS_RETURN_FAILED if the server application write keys cannot be installed, or 
 *         NOXTLS_RETURN_NOT_ENOUGH_MEMORY if the server application write keys are too long
 */
static noxtls_return_t tls13_install_server_application_write_keys(tls13_context_t *ctx)
{
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    uint32_t hash_len = 0U;
    uint32_t key_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    rc = tls13_get_cipher_params(ctx->cipher_suite, &hash_algo, &hash_len, &key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, ctx->server_application_traffic_secret, hash_len,
                                 s_tls13_label_key, (uint32_t)(sizeof(s_tls13_label_key) - 1U), NULL, 0,
                                 ctx->server_write_key, key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, ctx->server_application_traffic_secret, hash_len,
                                 s_tls13_label_iv, (uint32_t)(sizeof(s_tls13_label_iv) - 1U), NULL, 0,
                                 ctx->server_write_iv, 12U);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
#if NOXTLS_FEATURE_DTLS
    if(tls13_is_dtls(ctx) != 0) {
        rc = tls13_derive_sn_key(ctx, hash_algo, ctx->server_application_traffic_secret, hash_len,
                                     ctx->server_sn_key, key_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        ctx->base.connection_epoch = DTLS13_EPOCH_APPLICATION;
        ctx->base.prev_write_seq_num = ctx->base.write_seq_num;
        ctx->base.epoch = DTLS13_EPOCH_APPLICATION;
        ctx->base.write_seq_num = 0U;
    }
#endif

    /* RFC 8446: server write direction switches after server Finished. */
    ctx->server_seq_num = 0U;

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Install the client application read keys
 *
 * @param[in] ctx The context to install the client application read keys from
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context is NULL, or 
 *         NOXTLS_RETURN_FAILED if the client application read keys cannot be installed, or 
 *         NOXTLS_RETURN_NOT_ENOUGH_MEMORY if the client application read keys are too long
 */
static noxtls_return_t tls13_install_client_application_read_keys(tls13_context_t *ctx)
{
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    uint32_t hash_len = 0U;
    uint32_t key_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    rc = tls13_get_cipher_params(ctx->cipher_suite, &hash_algo, &hash_len, &key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, ctx->client_application_traffic_secret, hash_len,
                                 s_tls13_label_key, (uint32_t)(sizeof(s_tls13_label_key) - 1U), NULL, 0,
                                 ctx->client_write_key, key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, ctx->client_application_traffic_secret, hash_len,
                                 s_tls13_label_iv, (uint32_t)(sizeof(s_tls13_label_iv) - 1U), NULL, 0,
                                 ctx->client_write_iv, 12U);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
#if NOXTLS_FEATURE_DTLS
    if(tls13_is_dtls(ctx) != 0) {
        uint8_t epoch_low = (uint8_t)(DTLS13_EPOCH_APPLICATION & DTLS13_UNIFIED_EPOCH_MASK);
        rc = tls13_derive_sn_key(ctx, hash_algo, ctx->client_application_traffic_secret, hash_len,
                                     ctx->client_sn_key, key_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        ctx->base.read_connection_epoch = DTLS13_EPOCH_APPLICATION;
        ctx->base.read_seq_num = 0U;
        ctx->base.replay_windows[epoch_low].window_bitmap = 0U;
        ctx->base.replay_windows[epoch_low].last_seq = 0U;
        ctx->base.highest_recv_seq[epoch_low] = 0;
        ctx->base.highest_recv_seq_valid[epoch_low] = 0;
    }
#endif

    /* RFC 8446: client read direction switches after client Finished. */
    ctx->client_seq_num = 0U;

    return NOXTLS_RETURN_SUCCESS;
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */

/**
 * @brief Update the write traffic secret
 *
 * @param[in] ctx The context to update the write traffic secret from
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context is NULL, NOXTLS_RETURN_INVALID_PARAM if the hash length is too long, or NOXTLS_RETURN_FAILED if the write traffic secret cannot be updated
 */
static noxtls_return_t tls13_update_write_traffic_secret(tls13_context_t *ctx)
{
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    uint32_t hash_len = 0U;
    uint32_t key_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint8_t *write_secret = NULL;
    uint8_t *write_key = NULL;
    uint8_t *write_iv = NULL;
    uint64_t *write_seq = NULL;
    uint8_t next_secret[64];

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    rc = tls13_get_cipher_params(ctx->cipher_suite, &hash_algo, &hash_len, &key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    if((size_t)(hash_len) > sizeof(next_secret)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    write_secret = (ctx->base.base.role == TLS_ROLE_SERVER)
                     ? ctx->server_application_traffic_secret
                     : ctx->client_application_traffic_secret;

    if(ctx->base.base.role == TLS_ROLE_SERVER) {
        write_key = ctx->server_write_key;
        write_iv = ctx->server_write_iv;
        write_seq = &ctx->server_seq_num;
    } else {
        write_key = ctx->client_write_key;
        write_iv = ctx->client_write_iv;
        write_seq = &ctx->client_seq_num;
    }

    rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, write_secret, hash_len,
                                 s_tls13_label_traffic_upd, (uint32_t)(sizeof(s_tls13_label_traffic_upd) - 1U),
                                 NULL, 0, next_secret, hash_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_copy_u8(write_secret, (size_t)hash_len, next_secret, (size_t)hash_len);
    }
    /* next_secret equals the new traffic secret: never leave the stack copy behind. */
    noxtls_secure_zero(next_secret, sizeof(next_secret));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, write_secret, hash_len,
                                 s_tls13_label_key, (uint32_t)(sizeof(s_tls13_label_key) - 1U), NULL, 0,
                                 write_key, key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, write_secret, hash_len,
                                 s_tls13_label_iv, (uint32_t)(sizeof(s_tls13_label_iv) - 1U), NULL, 0,
                                 write_iv, 12U);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
#if NOXTLS_FEATURE_DTLS
    if(tls13_is_dtls(ctx) != 0) {
        uint8_t *write_sn_key = (ctx->base.base.role == TLS_ROLE_SERVER) ? ctx->server_sn_key : ctx->client_sn_key;
        rc = tls13_derive_sn_key(ctx, hash_algo, write_secret, hash_len,
                                     write_sn_key, key_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        if(ctx->base.connection_epoch < DTLS13_EPOCH_APPLICATION) {
            ctx->base.connection_epoch = DTLS13_EPOCH_APPLICATION;
        }
        ctx->base.connection_epoch += 1U;
        ctx->base.epoch = (uint16_t)ctx->base.connection_epoch;
        ctx->base.write_seq_num = 0U;
    }
#endif
    *write_seq = 0U;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Update the read traffic secret
 *
 * @param[in] ctx The context to update the read traffic secret from
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context is NULL, NOXTLS_RETURN_INVALID_PARAM if the hash length is too long, or NOXTLS_RETURN_FAILED if the read traffic secret cannot be updated
 */
static noxtls_return_t tls13_update_read_traffic_secret(tls13_context_t *ctx)
{
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    uint32_t hash_len = 0U;
    uint32_t key_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint8_t *read_secret = NULL;
    uint8_t *read_key = NULL;
    uint8_t *read_iv = NULL;
    uint64_t *read_seq = NULL;
    uint8_t next_secret[64];

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    rc = tls13_get_cipher_params(ctx->cipher_suite, &hash_algo, &hash_len, &key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    if((size_t)(hash_len) > sizeof(next_secret)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    read_secret = (ctx->base.base.role == TLS_ROLE_SERVER)
                    ? ctx->client_application_traffic_secret
                    : ctx->server_application_traffic_secret;

    if(ctx->base.base.role == TLS_ROLE_SERVER) {
        read_key = ctx->client_write_key;
        read_iv = ctx->client_write_iv;
        read_seq = &ctx->client_seq_num;
    } else {
        read_key = ctx->server_write_key;
        read_iv = ctx->server_write_iv;
        read_seq = &ctx->server_seq_num;
    }

    rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, read_secret, hash_len,
                                 s_tls13_label_traffic_upd, (uint32_t)(sizeof(s_tls13_label_traffic_upd) - 1U),
                                 NULL, 0, next_secret, hash_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        noxtls_copy_u8(read_secret, (size_t)hash_len, next_secret, (size_t)hash_len);
    }
    /* next_secret equals the new traffic secret: never leave the stack copy behind. */
    noxtls_secure_zero(next_secret, sizeof(next_secret));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, read_secret, hash_len,
                                 s_tls13_label_key, (uint32_t)(sizeof(s_tls13_label_key) - 1U), NULL, 0,
                                 read_key, key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, read_secret, hash_len,
                                 s_tls13_label_iv, (uint32_t)(sizeof(s_tls13_label_iv) - 1U), NULL, 0,
                                 read_iv, 12);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
#if NOXTLS_FEATURE_DTLS
    if(tls13_is_dtls(ctx) != 0) {
        uint8_t *read_sn_key = (ctx->base.base.role == TLS_ROLE_SERVER) ? ctx->client_sn_key : ctx->server_sn_key;
        uint8_t epoch_low = 0U;
        rc = tls13_derive_sn_key(ctx, hash_algo, read_secret, hash_len,
                                     read_sn_key, key_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        if(ctx->base.read_connection_epoch < DTLS13_EPOCH_APPLICATION) {
            ctx->base.read_connection_epoch = DTLS13_EPOCH_APPLICATION;
        }
        ctx->base.read_connection_epoch += 1U;
        ctx->base.read_seq_num = 0U;
        epoch_low = (uint8_t)(ctx->base.read_connection_epoch & DTLS13_UNIFIED_EPOCH_MASK);
        ctx->base.replay_windows[epoch_low].window_bitmap = 0U;
        ctx->base.replay_windows[epoch_low].last_seq = 0U;
        ctx->base.highest_recv_seq[epoch_low] = 0;
        ctx->base.highest_recv_seq_valid[epoch_low] = 0;
    }
#endif
    *read_seq = 0U;
    return NOXTLS_RETURN_SUCCESS;
}

#if NOXTLS_FEATURE_DTLS
/**
 * @brief Generate a connection ID
 *
 * @param[out] cid The output connection ID
 * @param[in] cid_len The length of the connection ID
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_INVALID_PARAM if the connection ID is invalid, or NOXTLS_RETURN_FAILED if the connection ID cannot be generated
 */
static noxtls_return_t tls13_dtls_generate_cid(uint8_t *cid, uint8_t cid_len)
{
    drbg_state_t drbg;

    if((cid == NULL) || (cid_len == 0U) || (cid_len > 32U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(drbg_instantiate(&drbg, DRBG_AES256, NULL, 0, NULL, 0, NULL, 0U) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if(drbg_generate(&drbg, cid, (uint32_t)cid_len * 8U, NULL, 0U) != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_drbg_uninstantiate(&drbg);
        return NOXTLS_RETURN_FAILED;
    }
    (void)noxtls_drbg_uninstantiate(&drbg);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Clear the peer connection ID pool
 *
 * @param[in] ctx The context to clear the peer connection ID pool from
 */
static void tls13_dtls_peer_cid_pool_clear(tls13_context_t *ctx)
{
    if(ctx == NULL) {
        return;
    }
    noxtls_secure_zero((ctx->peer_spare_connection_ids), sizeof(ctx->peer_spare_connection_ids));
    noxtls_secure_zero((ctx->peer_spare_connection_id_lens), sizeof(ctx->peer_spare_connection_id_lens));
    ctx->peer_spare_connection_id_count = 0U;
}

/**
 * @brief Clear the own connection ID pool
 *
 * @param[in] ctx The context to clear the own connection ID pool from
 */
static void tls13_dtls_own_cid_pool_clear(tls13_context_t *ctx)
{
    if(ctx == NULL) {
        return;
    }
    noxtls_secure_zero((ctx->own_spare_connection_ids), sizeof(ctx->own_spare_connection_ids));
    noxtls_secure_zero((ctx->own_spare_connection_id_lens), sizeof(ctx->own_spare_connection_id_lens));
    ctx->own_spare_connection_id_count = 0U;
}

/**
 * @brief Add a connection ID to the peer connection ID pool
 *
 * @param[in] ctx The context to add the connection ID to the peer connection ID pool from
 * @param[in] cid The connection ID to add
 * @param[in] cid_len The length of the connection ID
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_INVALID_PARAM if the connection ID is invalid, or 
 *         NOXTLS_RETURN_FAILED if the connection ID cannot be added to the peer connection ID pool, or 
 *         NOXTLS_RETURN_NOT_ENOUGH_MEMORY if the peer connection ID pool is full
 */
static noxtls_return_t tls13_dtls_peer_cid_pool_add(tls13_context_t *ctx, const uint8_t *cid, uint8_t cid_len)
{
    uint8_t idx = 0U;

    if((ctx == NULL) || (cid == NULL) || (cid_len == 0U) || (cid_len > 32U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    for(idx = 0U; idx < ctx->peer_spare_connection_id_count; idx += 1U) {
        if(ctx->peer_spare_connection_id_lens[idx] == cid_len) {
            if((noxtls_ct_equal(ctx->peer_spare_connection_ids[idx], cid, (size_t)(cid_len)) != 0)) {
                return NOXTLS_RETURN_SUCCESS;
            }
        }
    }
    if(ctx->peer_spare_connection_id_count >= DTLS13_MAX_CID_POOL) {
        return NOXTLS_RETURN_SUCCESS;
    }
    idx = ctx->peer_spare_connection_id_count;
    ctx->peer_spare_connection_id_count += 1U;
    noxtls_copy_u8(ctx->peer_spare_connection_ids[idx], sizeof(ctx->peer_spare_connection_ids[idx]), cid, (size_t)cid_len);
    ctx->peer_spare_connection_id_lens[idx] = cid_len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Add a connection ID to the own connection ID pool
 *
 * @param[in] ctx The context to add the connection ID to the own connection ID pool from
 * @param[in] cid The connection ID to add
 * @param[in] cid_len The length of the connection ID
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_INVALID_PARAM if the connection ID is invalid, or 
 *         NOXTLS_RETURN_FAILED if the connection ID cannot be added to the own connection ID pool, or 
 *         NOXTLS_RETURN_NOT_ENOUGH_MEMORY if the own connection ID pool is full
 */
static noxtls_return_t tls13_dtls_own_cid_pool_add(tls13_context_t *ctx, const uint8_t *cid, uint8_t cid_len)
{
    uint8_t idx = 0U;

    if((ctx == NULL) || (cid == NULL) || (cid_len == 0U) || (cid_len > 32U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((ctx->own_connection_id_len == 0U) || (cid_len != ctx->own_connection_id_len)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((noxtls_ct_equal(ctx->own_connection_id, cid, (size_t)(cid_len)) != 0)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    for(idx = 0U; idx < ctx->own_spare_connection_id_count; idx += 1U) {
        if(ctx->own_spare_connection_id_lens[idx] == cid_len) {
            if((noxtls_ct_equal(ctx->own_spare_connection_ids[idx], cid, (size_t)(cid_len)) != 0)) {
                return NOXTLS_RETURN_SUCCESS;
            }
        }
    }
    if(ctx->own_spare_connection_id_count >= DTLS13_MAX_CID_POOL) {
        return NOXTLS_RETURN_SUCCESS;
    }
    idx = ctx->own_spare_connection_id_count;
    ctx->own_spare_connection_id_count += 1U;
    noxtls_copy_u8(ctx->own_spare_connection_ids[idx], sizeof(ctx->own_spare_connection_ids[idx]), cid, (size_t)cid_len);
    ctx->own_spare_connection_id_lens[idx] = cid_len;
    return NOXTLS_RETURN_SUCCESS;
}
#endif /* NOXTLS_FEATURE_DTLS */


#if NOXTLS_FEATURE_DTLS
/**
 * @brief Handle the request connection ID message
 *
 * @param[in] ctx The context to handle the request connection ID message from
 * @param[in] body The body of the request connection ID message
 * @param[in] body_len The length of the body of the request connection ID message
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_BAD_DATA if the request connection ID message is invalid, or 
 *         NOXTLS_RETURN_TLS_ERROR if the request connection ID message is invalid, or 
 *         NOXTLS_RETURN_FAILED if the request connection ID message cannot be handled, or 
 *         NOXTLS_RETURN_NOT_ENOUGH_MEMORY if the request connection ID message is too long
 */
static noxtls_return_t tls13_handle_request_connection_id(tls13_context_t *ctx, const uint8_t *body, uint32_t body_len)
{
    uint8_t num_cids = 0U;

    if((ctx == NULL) || (body == NULL) || (body_len != 1U)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if((tls13_is_dtls(ctx) == 0) || (ctx->own_connection_id_len == 0U)) {
        return NOXTLS_RETURN_TLS_ERROR;
    }

    num_cids = body[0];
    if(num_cids == 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }

    return noxtls_dtls13_send_new_connection_ids(ctx, num_cids, 1U);
}

/**
 * @brief Handle the new connection ID message
 *
 * @param[in] ctx The context to handle the new connection ID message from
 * @param[in] body The body of the new connection ID message
 * @param[in] body_len The length of the body of the new connection ID message
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_BAD_DATA if the new connection ID message is invalid, or NOXTLS_RETURN_TLS_ERROR if the new connection ID message is invalid
 *         NOXTLS_RETURN_FAILED if the new connection ID message cannot be handled, or 
 *         NOXTLS_RETURN_NOT_ENOUGH_MEMORY if the new connection ID message is too long
 */
static noxtls_return_t tls13_handle_new_connection_id(tls13_context_t *ctx, const uint8_t *body, uint32_t body_len)
{
    uint16_t vector_len = 0U;
    uint32_t offset = 2U;
    uint8_t cids[DTLS13_MAX_CID_POOL][32];
    uint8_t cid_lens[DTLS13_MAX_CID_POOL];
    uint8_t cid_count = 0U;
    uint8_t usage = 0U;

    if((ctx == NULL) || (body == NULL) || (body_len < 3U)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if((tls13_is_dtls(ctx) == 0) || (ctx->peer_connection_id_len == 0U)) {
        return NOXTLS_RETURN_TLS_ERROR;
    }

    vector_len = (uint16_t)(((uint16_t)body[0] << 8U) | (uint16_t)body[1]);
    if(((uint32_t)vector_len + 3U) != body_len) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    while(offset < (2U + (uint32_t)vector_len)) {
        uint8_t cid_len = body[offset];
        offset += 1U;
        if((offset + (uint32_t)cid_len) > (2U + (uint32_t)vector_len)) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        if((cid_len > 0U) && (cid_count < DTLS13_MAX_CID_POOL)) {
            if(cid_len > 32U) {
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            noxtls_copy_u8(cids[cid_count], sizeof(cids[cid_count]), &body[offset], (size_t)cid_len);
            cid_lens[cid_count] = cid_len;
            cid_count += 1U;
        }
        offset += cid_len;
    }
    usage = body[offset];
    if(usage > 1U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(usage == 0U) {
        if(cid_count > 0U) {
            noxtls_copy_u8(ctx->peer_connection_id, sizeof(ctx->peer_connection_id), cids[0], (size_t)(cid_lens[0]));
            ctx->peer_connection_id_len = cid_lens[0];
        }
        tls13_dtls_peer_cid_pool_clear(ctx);
        for(uint8_t i = 1U; i < cid_count; i += 1U) {
            (void)tls13_dtls_peer_cid_pool_add(ctx, cids[i], cid_lens[i]);
        }
    } else {
        for(uint8_t i = 0U; i < cid_count; i += 1U) {
            (void)tls13_dtls_peer_cid_pool_add(ctx, cids[i], cid_lens[i]);
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}
#endif /* NOXTLS_FEATURE_DTLS */

/**
 * @brief Handle the post-handshake message
 *
 * @param[in] ctx The context to handle the post-handshake message from
 * @param[in] msg The post-handshake message
 * @param[in] msg_len The length of the post-handshake message
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_BAD_DATA if the post-handshake message is invalid, 
 *         NOXTLS_RETURN_TLS_ERROR if the post-handshake message is invalid, or 
 *         NOXTLS_RETURN_FAILED if the post-handshake message cannot be handled, or 
 *         NOXTLS_RETURN_NOT_ENOUGH_MEMORY if the post-handshake message is too long
 */
static noxtls_return_t tls13_handle_post_handshake_message(tls13_context_t *ctx, const uint8_t *msg, uint32_t msg_len)
{
    uint32_t hs_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((ctx == NULL) || (msg == NULL) || (msg_len < 4U)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    hs_len = ((uint32_t)msg[1] << 16U) | ((uint32_t)msg[2] << 8U) | (uint32_t)msg[3];
    /* Post-handshake messages must be exactly one complete handshake message per record boundary. */
    if((4U + hs_len) != msg_len) {
        return (hs_len > msg_len) ? NOXTLS_RETURN_BAD_DATA : NOXTLS_RETURN_TLS_ERROR;
    }

    if(msg[0] == TLS_HANDSHAKE_NEW_SESSION_TICKET) {
        /* SECURITY (NX-B12): RFC 8446 Section 4.6.1 — only clients may receive NewSessionTicket. */
        if(ctx->base.base.role != TLS_ROLE_CLIENT) {
            return NOXTLS_RETURN_TLS_ERROR;
        }
        return tls13_try_store_nst_from_handshake(ctx, msg, msg_len);
    }

#if NOXTLS_FEATURE_DTLS
    if(msg[0] == TLS_HANDSHAKE_REQUEST_CONNECTION_ID) {
        return tls13_handle_request_connection_id(ctx, &msg[4], hs_len);
    }

    if(msg[0] == TLS_HANDSHAKE_NEW_CONNECTION_ID) {
        return tls13_handle_new_connection_id(ctx, &msg[4], hs_len);
    }
#endif

    if(msg[0] == TLS_HANDSHAKE_KEY_UPDATE) {
        uint8_t request_update = 0U;
        if(hs_len != 1U) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        request_update = msg[4];
        if(request_update > 1U) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        rc = tls13_update_read_traffic_secret(ctx);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        if(request_update == 1U) {
            rc = noxtls_tls13_send_key_update(ctx, 0U);
            return rc;
        }
        return NOXTLS_RETURN_SUCCESS;
    }

    return NOXTLS_RETURN_TLS_ERROR;
}

/**
 * @brief Build the inner plaintext
 *
 * @param[in] content The content to build the inner plaintext from
 * @param[in] content_len The length of the content
 * @param[in] content_type The content type of the inner plaintext
 * @param[out] out_plaintext The output inner plaintext
 * @param[out] out_len The length of the output inner plaintext
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the output inner plaintext is NULL, 
 *         NOXTLS_RETURN_BAD_DATA if the content is invalid, or 
 *         NOXTLS_RETURN_FAILED if the inner plaintext cannot be built, or 
 *         NOXTLS_RETURN_NOT_ENOUGH_MEMORY if the output inner plaintext is too long
 */
static noxtls_return_t tls13_build_inner_plaintext(const uint8_t *content, uint32_t content_len,
                                                     uint8_t content_type,
                                                     uint8_t *out_plaintext, uint32_t *out_len)
{
    if((out_plaintext == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(*out_len < (content_len + 1U)) {
        *out_len = content_len + 1U;
        return NOXTLS_RETURN_FAILED;
    }
    if((content != NULL) && (content_len > 0U)) {
        noxtls_copy_u8(out_plaintext, (size_t)content_len, content, (size_t)content_len);
    }
    out_plaintext[content_len] = content_type;
    *out_len = content_len + 1U;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Extract the inner plaintext from the plaintext
 *
 * @param[in] plaintext The plaintext to extract the inner plaintext from
 * @param[in] plaintext_len The length of the plaintext
 * @param[out] content_type The content type of the inner plaintext
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the plaintext is NULL, NOXTLS_RETURN_BAD_DATA if the plaintext is invalid, or NOXTLS_RETURN_FAILED if the inner plaintext cannot be extracted
 */
static noxtls_return_t tls13_extract_inner_plaintext(const uint8_t *plaintext, uint32_t *plaintext_len, uint8_t *content_type)
{
    if((plaintext == NULL) || (plaintext_len == NULL) || (content_type == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    uint32_t len = (uint32_t)(*plaintext_len);
    while((len > 0U) && (plaintext[len - 1U] == 0U)) {
        len -= 1U;
    }
    if(len == 0U) {
        return NOXTLS_RETURN_TLS_ERROR;
    }
    *content_type = plaintext[len - 1U];
    *plaintext_len = len - 1U;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Reset the handshake buffer
 *
 * @param[in] ctx The context to reset the handshake buffer from
 */
static void tls13_handshake_buffer_reset(tls13_context_t *ctx)
{
    if(ctx == NULL) {
        return;
    }
    if(ctx->handshake_buffer != NULL) {
        NOXTLS_SECURE_FREE(ctx->handshake_buffer, (size_t)ctx->handshake_buffer_len);
    }
    ctx->handshake_buffer_len = 0U;
    ctx->handshake_buffer_pos = 0U;
    ctx->handshake_next_at_record_boundary = 0U;
}

/**
 * @brief Append data to the handshake buffer
 *
 * @param[in] ctx The context to append the data to
 * @param[in] data The data to append
 * @param[in] len The length of the data
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context is NULL, NOXTLS_RETURN_BAD_DATA if the data is invalid, or NOXTLS_RETURN_FAILED if the data cannot be appended to the handshake buffer
 */
static noxtls_return_t tls13_handshake_buffer_append(tls13_context_t *ctx, const uint8_t *data, uint32_t len)
{
    if((ctx == NULL) || ((data == NULL) && (len > 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    if(len == 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(ctx->handshake_buffer_len < ctx->handshake_buffer_pos) {
        return NOXTLS_RETURN_FAILED;
    }
    uint32_t remaining = (uint32_t)(ctx->handshake_buffer_len - ctx->handshake_buffer_pos);
    if(len > (UINT32_MAX - remaining)) {
        return NOXTLS_RETURN_FAILED;
    }
    uint32_t new_len = (uint32_t)(remaining + len);
    /* Compact the unread bytes to the front of the current allocation BEFORE resizing it:
     * new_len (remaining + len) can be smaller than the current length (pos + remaining)
     * when len < pos, and a shrinking realloc would truncate the unread bytes we still
     * have to move. After compaction the buffer state is consistent even if the
     * realloc below fails. */
    if((ctx->handshake_buffer != NULL) && (ctx->handshake_buffer_pos > 0U)) {
        if(remaining > 0U) {
            noxtls_move_u8(ctx->handshake_buffer, (size_t)remaining,
                           &ctx->handshake_buffer[ctx->handshake_buffer_pos], (size_t)remaining);
        }
        ctx->handshake_buffer_len = remaining;
        ctx->handshake_buffer_pos = 0U;
    }
    uint8_t *new_buffer = (uint8_t*)NOXTLS_REALLOC(ctx->handshake_buffer, new_len);
    if(new_buffer == NULL) {
        /* The buffer is unchanged (compacted); the caller reports the exhaustion. */
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    noxtls_copy_u8(&new_buffer[remaining], (size_t)len, data, (size_t)len);
    ctx->handshake_buffer = new_buffer;
    ctx->handshake_buffer_len = new_len;
    ctx->handshake_buffer_pos = 0U;
    /* Track whether the next handshake noxtls_message starts at a new record boundary.
     * If we had no buffered remainder, this append begins a fresh record payload.
     * If we had remainder, this append is a continuation (cross-record fragment). */
    ctx->handshake_next_at_record_boundary = (remaining == 0U) ? 1U : 0U;
    return NOXTLS_RETURN_SUCCESS;
}

/* RFC 8446 ?5.1: these handshake types must not span a key change; they must be at a record boundary. */
/**
 * @brief Check if the handshake type requires a record boundary
 *
 * @param[in] msg_type The handshake type to check
 * @return 1 if the handshake type requires a record boundary, 0 otherwise
 */
static int tls13_handshake_type_requires_record_boundary(uint8_t msg_type)
{
    return (((msg_type == TLS_HANDSHAKE_CLIENT_HELLO) ||
            (msg_type == TLS_HANDSHAKE_SERVER_HELLO) ||
            (msg_type == TLS_HANDSHAKE_END_OF_EARLY_DATA)) ? 1 :  0);
}

/**
 * @brief Get the next handshake message from the handshake buffer
 *
 * @param[in] ctx The context to get the next handshake message from
 * @param[out] out_msg The output handshake message
 * @param[out] out_len The length of the output handshake message
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context is NULL, 
 *         NOXTLS_RETURN_BAD_DATA if the handshake message is invalid, or 
 *         NOXTLS_RETURN_FAILED if the handshake message cannot be retrieved, or 
 *         NOXTLS_RETURN_NOT_ENOUGH_MEMORY if the output handshake message is too long
 */
static noxtls_return_t tls13_handshake_buffer_get(tls13_context_t *ctx, uint8_t **out_msg, uint32_t *out_len)
{
    if((ctx == NULL) || (out_msg == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->handshake_buffer_len < ctx->handshake_buffer_pos) {
        return NOXTLS_RETURN_FAILED;
    }
    uint32_t available = (uint32_t)(ctx->handshake_buffer_len - ctx->handshake_buffer_pos);
    if(available < 4U) {
        return NOXTLS_RETURN_FAILED;
    }
    const uint8_t *buf = &ctx->handshake_buffer[ctx->handshake_buffer_pos];
    uint32_t hs_len = ((uint32_t)buf[1] << 16U) | ((uint32_t)buf[2] << 8U) | (uint32_t)buf[3];
    uint32_t total_len = (uint32_t)(hs_len + 4U);
    /*
     * Enforce NOXTLS_TLS_MAX_HANDSHAKE_SIZE as soon as the 4-byte header is buffered, so a
     * peer cannot make the reassembly buffer grow towards the 24-bit length limit.
     */
    if(hs_len > (uint32_t)TLS_MAX_HANDSHAKE_SIZE) {
        tls13_handshake_buffer_reset(ctx);
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(available < total_len) {
        return NOXTLS_RETURN_FAILED;
    }
    /* RFC 8446 ?5.1: reject messages that must be at record boundary but were received fragmented. */
    if((tls13_handshake_type_requires_record_boundary(buf[0]) != 0) && (ctx->handshake_next_at_record_boundary == 0U)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    uint8_t *msg = (uint8_t*)NOXTLS_MALLOC(total_len);
    if(msg == NULL) {
        return NOXTLS_RETURN_FAILED;
    }
    noxtls_copy_u8(msg, (size_t)total_len, buf, (size_t)(total_len));
    ctx->handshake_buffer_pos += total_len;
    ctx->handshake_next_at_record_boundary = 0U;  /* Next noxtls_message in buffer (if any) does not start at boundary */
    if(ctx->handshake_buffer_pos >= ctx->handshake_buffer_len) {
        tls13_handshake_buffer_reset(ctx);
    }
    *out_msg = msg;
    *out_len = total_len;
    return NOXTLS_RETURN_SUCCESS;
}



#if NOXTLS_FEATURE_DTLS
/**
 * Send one logical handshake message as MTU-sized DTLS 1.3 records.
 * Each fragment has the same message_seq, and the record layer retains each
 * fragment independently so loss recovery can send it again.
 */
static noxtls_return_t tls13_send_dtls_handshake_fragments(tls13_context_t *ctx,
                                                         const uint8_t *msg,
                                                         uint32_t msg_len)
{
    const uint32_t inner_overhead = DTLS_HANDSHAKE_HEADER_SIZE + 1U;
    /* A unified header without length uses at most 3 bytes plus the CID.
     * Reserve 16 bytes for the AEAD tag. */
    const uint32_t record_overhead = 3U + (uint32_t)ctx->peer_connection_id_len + 16U;
    const uint32_t mtu = (uint32_t)ctx->base.mtu;
    const uint16_t message_seq = ctx->base.send_message_seq;
    const int32_t use_hs_keys = (ctx->base.epoch < (uint16_t)DTLS13_EPOCH_APPLICATION) ? 1 : 0;
    uint32_t body_len;
    uint32_t offset = 0U;
    uint32_t limit;
    uint8_t *inner;
    noxtls_return_t rc;

    if(msg_len < 4U) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    body_len = ((uint32_t)msg[1] << 16U) | ((uint32_t)msg[2] << 8U) | (uint32_t)msg[3];
    if((msg_len - 4U != body_len) || (body_len > (uint32_t)TLS_MAX_HANDSHAKE_SIZE)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if((mtu <= record_overhead + inner_overhead) ||
       ((uint32_t)TLS13_RECORD_WORKSPACE_HALF <= inner_overhead)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    limit = mtu - record_overhead - inner_overhead;
    if(limit > (uint32_t)DTLS_MAX_FRAGMENT_SIZE) {
        limit = (uint32_t)DTLS_MAX_FRAGMENT_SIZE;
    }
    if(limit > (uint32_t)TLS13_RECORD_WORKSPACE_HALF - inner_overhead) {
        limit = (uint32_t)TLS13_RECORD_WORKSPACE_HALF - inner_overhead;
    }
    inner = tls13_dtls_record_workspace(ctx);
    if(inner == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    noxtls_copy_u8(inner, (size_t)TLS13_RECORD_WORKSPACE_HALF, msg, 4U);
    inner[4] = (uint8_t)(message_seq >> 8U);
    inner[5] = (uint8_t)message_seq;

    do {
        uint32_t chunk = body_len - offset;
        if(chunk > limit) {
            chunk = limit;
        }
        inner[6] = (uint8_t)(offset >> 16U);
        inner[7] = (uint8_t)(offset >> 8U);
        inner[8] = (uint8_t)offset;
        inner[9] = (uint8_t)(chunk >> 16U);
        inner[10] = (uint8_t)(chunk >> 8U);
        inner[11] = (uint8_t)chunk;
        if(chunk != 0U) {
            noxtls_copy_u8(&inner[DTLS_HANDSHAKE_HEADER_SIZE],
                           (size_t)limit, &msg[4U + offset], (size_t)chunk);
        }
        inner[DTLS_HANDSHAKE_HEADER_SIZE + chunk] = TLS_RECORD_HANDSHAKE;
        rc = noxtls_tls13_send_dtls13_encrypted_record(ctx, use_hs_keys, TLS_RECORD_HANDSHAKE,
                                                       inner, inner_overhead + chunk, 1);
        offset += chunk;
    } while((rc == NOXTLS_RETURN_SUCCESS) && (offset < body_len));

    noxtls_secure_zero(inner, (size_t)TLS13_RECORD_WORKSPACE_HALF);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        ctx->base.send_message_seq += 1U;
    }
    return rc;
}

/**
 * @brief Append the inner handshake fragments to the handshake buffer
 *
 * @param[in] ctx The context to append the inner handshake fragments to
 * @param[in] inner The inner handshake fragments
 * @param[in] inner_len The length of the inner handshake fragments
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context is NULL, NOXTLS_RETURN_BAD_DATA if the inner handshake fragments are invalid, or NOXTLS_RETURN_FAILED if the inner handshake fragments cannot be appended to the handshake buffer
 *
 * Decrypted DTLS 1.3 handshake inner plaintext is a sequence of DTLS handshake fragments.
 * Reassemble each logical message and append TLS wire encoding (type||len||body) for tls13_handshake_buffer_get.
 */
static noxtls_return_t tls13_dtls_append_inner_handshake_fragments(tls13_context_t *ctx,
                                                                    const uint8_t *inner,
                                                                    uint32_t inner_len)
{
    dtls_context_t *dctx = &ctx->base;
    uint32_t pos = 0U;

    if((ctx == NULL) || ((inner == NULL) && (inner_len > 0U))) {
        return NOXTLS_RETURN_NULL;
    }

    while(pos < inner_len) {
        dtls_handshake_fragment_t frag;
        uint8_t *complete = NULL;
        uint32_t complete_len = 0U;
        noxtls_return_t rc_ass = NOXTLS_RETURN_FAILED;
        uint32_t frag_len = 0U;
        uint8_t *wire = NULL;
        uint32_t wire_len = 0U;

        if((inner_len - pos) < DTLS_HANDSHAKE_HEADER_SIZE) {
            return NOXTLS_RETURN_BAD_DATA;
        }

        frag.msg_type = inner[pos + DTLS_HANDSHAKE_TYPE_OFFSET];
        frag.length = ((uint32_t)inner[pos + DTLS_HANDSHAKE_LENGTH_OFFSET] << 16U) |
                       ((uint32_t)inner[pos + DTLS_HANDSHAKE_LENGTH_OFFSET + 1U] << 8U) |
                       (uint32_t)inner[pos + DTLS_HANDSHAKE_LENGTH_OFFSET + 2U];
        frag.message_seq = (uint16_t)((uint16_t)(((uint16_t)inner[pos + DTLS_HANDSHAKE_MESSAGE_SEQ_OFFSET] << 8U) | (uint16_t)inner[pos + DTLS_HANDSHAKE_MESSAGE_SEQ_OFFSET + 1U]));
        frag.fragment_offset = ((uint32_t)inner[pos + DTLS_HANDSHAKE_FRAGMENT_OFFSET] << 16U) |
                               ((uint32_t)inner[pos + DTLS_HANDSHAKE_FRAGMENT_OFFSET + 1U] << 8U) |
                               (uint32_t)inner[pos + DTLS_HANDSHAKE_FRAGMENT_OFFSET + 2U];
        frag.fragment_length = ((uint32_t)inner[pos + DTLS_HANDSHAKE_FRAGMENT_LEN_OFFSET] << 16U) |
                                ((uint32_t)inner[pos + DTLS_HANDSHAKE_FRAGMENT_LEN_OFFSET + 1U] << 8U) |
                                (uint32_t)inner[pos + DTLS_HANDSHAKE_FRAGMENT_LEN_OFFSET + 2U];
        frag_len = frag.fragment_length;

        /* RFC 9147 section 5.2 permits discarding future messages. Keep the
         * authenticated DTLS 1.3 path out of the plaintext reassembly queue;
         * its retransmitted flight supplies this message after the gap. */
        if(frag.message_seq > dctx->expected_message_seq) {
            return NOXTLS_RETURN_TIMEOUT;
        }

        if(((frag.msg_type < TLS_HANDSHAKE_CLIENT_HELLO) || (frag.msg_type > TLS_HANDSHAKE_FINISHED)) &&
           (frag.msg_type != TLS_HANDSHAKE_KEY_UPDATE)) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        /* Zero-length messages (e.g. EndOfEarlyData) are one fragment with offset 0, length 0. */
        if((frag.fragment_length > frag.length) ||
           ((frag.fragment_offset + frag.fragment_length) > frag.length)) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        if(frag_len > (inner_len - pos - DTLS_HANDSHAKE_HEADER_SIZE)) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        if((inner_len - pos) < (DTLS_HANDSHAKE_HEADER_SIZE + frag_len)) {
            return NOXTLS_RETURN_BAD_DATA;
        }

        frag.data = NULL;
        if(frag_len > 0U) {
            frag.data = (uint8_t*)NOXTLS_MALLOC(frag_len);
            if(frag.data == NULL) {
                return NOXTLS_RETURN_FAILED;
            }
            noxtls_copy_u8(frag.data, (size_t)frag_len, &inner[pos + DTLS_HANDSHAKE_BODY_OFFSET], (size_t)frag_len);
        }

        rc_ass = noxtls_dtls_reassemble_handshake(dctx, &frag, &complete, &complete_len);
        if(frag.data != NULL) {
            (void)noxtls_free(frag.data);
            frag.data = NULL;
        }
        if(rc_ass != NOXTLS_RETURN_SUCCESS) {
            return rc_ass;
        }

        pos += DTLS_HANDSHAKE_HEADER_SIZE + frag_len;

        if(complete != NULL) {
            wire_len = 4U + complete_len;
            wire = (uint8_t*)NOXTLS_MALLOC(wire_len);
            if(wire == NULL) {
                (void)noxtls_free(complete);
                return NOXTLS_RETURN_FAILED;
            }
            wire[0] = frag.msg_type;
            wire[1] = (uint8_t)((((uint32_t)complete_len) >> 16U) & 0xFFU);
            wire[2] = (uint8_t)((((uint32_t)complete_len) >> 8U) & 0xFFU);
            wire[3] = (uint8_t)(complete_len & 0xFFU);
            if(complete_len > 0U) {
                noxtls_copy_u8(&wire[4], (size_t)(wire_len), complete, (size_t)(complete_len));
            }
            (void)noxtls_free(complete);
            {
                noxtls_return_t ap = tls13_handshake_buffer_append(ctx, wire, wire_len);
                (void)noxtls_free(wire);
                if(ap != NOXTLS_RETURN_SUCCESS) {
                    return ap;
                }
            }
        }
    }

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief DTLS 1.3: accept a post-handshake handshake record (KeyUpdate, NewSessionTicket,
 *        NewConnectionId, RequestConnectionId) and acknowledge it (RFC 9147 5.2, 7, 8).
 *
 * @param[in,out] ctx   Connected DTLS 1.3 context.
 * @param[in] inner     Decrypted DTLSInnerPlaintext content (DTLS handshake fragments).
 * @param[in] inner_len Length of @p inner.
 * @param[in] epoch     Epoch of the record that carried @p inner.
 * @param[in] seq       Record sequence number of the record that carried @p inner.
 * @return NOXTLS_RETURN_SUCCESS when the fragments were accepted (complete messages are
 *         queued in the handshake buffer); a decode error otherwise.
 */
static noxtls_return_t tls13_dtls_recv_post_handshake(tls13_context_t *ctx,
                                                      const uint8_t *inner,
                                                      uint32_t inner_len,
                                                      uint16_t epoch,
                                                      uint64_t seq)
{
    if(inner_len >= DTLS_HANDSHAKE_HEADER_SIZE &&
       tls13_read_uint16(&inner[DTLS_HANDSHAKE_MESSAGE_SEQ_OFFSET]) > ctx->base.expected_message_seq) {
        /* Discarded future messages must remain unacknowledged. */
        return NOXTLS_RETURN_SUCCESS;
    }

    noxtls_return_t rc = tls13_dtls_append_inner_handshake_fragments(ctx, inner, inner_len);
    if(rc == NOXTLS_RETURN_TIMEOUT) {
        /* Retransmission of an already processed message: drop it but acknowledge again. */
        rc = NOXTLS_RETURN_SUCCESS;
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        tls13_dtls_ack_range_add(&ctx->base, epoch, seq);
        ctx->base.ack_pending = 1U;
        (void)tls13_dtls_flush_ack(ctx, 0U);
    }
    return rc;
}
#endif /* NOXTLS_FEATURE_DTLS */

/**
 * @brief Send encrypted handshake
 *
 * @param[in] ctx The context to send the encrypted handshake from
 * @param[in] msg The message to send
 * @param[in] msg_len The length of the message
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context is NULL, NOXTLS_RETURN_NOT_ENOUGH_MEMORY if the record workspace is not allocated, or NOXTLS_RETURN_FAILED if the encrypted handshake cannot be sent
 */
static noxtls_return_t tls13_send_encrypted_handshake(tls13_context_t *ctx, const uint8_t *msg, uint32_t msg_len)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((ctx == NULL) || (msg == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

#if NOXTLS_FEATURE_DTLS
    if(tls13_is_dtls(ctx) != 0) {
        return tls13_send_dtls_handshake_fragments(ctx, msg, msg_len);
    }
#endif

    {
        uint32_t offset = 0U;
        /* RFC 8446 5.1: TLSInnerPlaintext content is at most 2^14 bytes per record.
         * RFC 8449 4: within the peer's record_size_limit, which in TLS 1.3 counts the
         * inner content type octet too. */
        uint32_t max_fragment = (uint32_t)TLS_MAX_RECORD_SIZE;
        if((ctx->record_size_limit_send > 1U) && (((uint32_t)ctx->record_size_limit_send - 1U) < max_fragment)) {
            max_fragment = (uint32_t)ctx->record_size_limit_send - 1U;
        }

        while(offset < msg_len) {
            uint32_t fragment_len = (uint32_t)(msg_len - offset);
            if(fragment_len > max_fragment) {
                fragment_len = max_fragment;
            }
            rc = tls13_seal_and_send(ctx, TLS_RECORD_HANDSHAKE, &msg[offset], fragment_len, 0U);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                return rc;
            }
            offset += fragment_len;
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}

#if NOXTLS_FEATURE_TLS_SERVER
/** ticket_lifetime advertised in NewSessionTicket and enforced by the ticket store (seconds). */
#define TLS13_TICKET_LIFETIME_S (86400U)

/**
 * @brief Fingerprint the server configuration, SNI and ALPN a ticket is issued or resumed under.
 *
 * The ticket store is process-global. Binding entries to SHA-256 over the transport (TLS or
 * DTLS), the server leaf certificate(s), the client's server_name and the negotiated ALPN
 * protocol keeps a ticket issued by one server context from resuming on another context in the
 * same process (a different certificate, virtual host or application protocol).
 *
 * @param[in] ctx Server context (ClientHello extensions parsed).
 * @param[out] out TLS13_PSK_TICKET_BINDING_LEN-byte digest (all zero if hashing fails).
 */
static NOXTLS_UNUSED_ATTR void tls13_server_ticket_binding(const tls13_context_t *ctx, uint8_t *out)
{
    static const uint8_t label[] = "noxtls tls13 ticket binding v1";
    noxtls_sha_ctx_t sha_ctx;
    uint8_t hdr[4];
    uint32_t i = 0U;
    const tls_sni_extension_t *sni = ctx->hs->client_extensions.sni;

    noxtls_secure_zero(out, (size_t)TLS13_PSK_TICKET_BINDING_LEN);
    if(noxtls_sha256_init(&sha_ctx, NOXTLS_HASH_SHA_256) != NOXTLS_RETURN_SUCCESS) {
        return;
    }
    (void)noxtls_sha256_update(&sha_ctx, label, (uint32_t)(sizeof(label) - 1U));
    hdr[0] = (uint8_t)((tls13_is_dtls(ctx) != 0) ? 1U : 0U);
    hdr[1] = (uint8_t)ctx->server_ecdsa_matrix_count;
    hdr[2] = 0U;
    hdr[3] = 0U;
    if((sni != NULL) && (sni->hostname != NULL) && (sni->name_len > 0U)) {
        hdr[2] = (uint8_t)((((uint32_t)sni->name_len) >> 8U) & 0xFFU);
        hdr[3] = (uint8_t)(((uint32_t)sni->name_len) & 0xFFU);
    }
    (void)noxtls_sha256_update(&sha_ctx, hdr, (uint32_t)sizeof(hdr));
    if(ctx->server_ecdsa_matrix_count > 0U) {
        /* The leaf actually used is picked per handshake: bind the whole configured matrix. */
        for(i = 0U; (i < ctx->server_ecdsa_matrix_count) && (i < 8U); i += 1U) {
            if((ctx->server_ecdsa_matrix_certs[i] != NULL) && (ctx->server_ecdsa_matrix_cert_lens[i] > 0U)) {
                (void)noxtls_sha256_update(&sha_ctx, ctx->server_ecdsa_matrix_certs[i], ctx->server_ecdsa_matrix_cert_lens[i]);
            }
        }
    } else if((ctx->server_cert != NULL) && (ctx->server_cert_len > 0U)) {
        (void)noxtls_sha256_update(&sha_ctx, ctx->server_cert, ctx->server_cert_len);
    } else {
        /* MISRA 15.7: PSK-only server, no certificate to bind. */
    }
    if((sni != NULL) && (sni->hostname != NULL) && (sni->name_len > 0U)) {
        /* DNS names compare case-insensitively (RFC 6066 3). */
        for(i = 0U; i < (uint32_t)sni->name_len; i += 1U) {
            uint8_t c = sni->hostname[i];
            if((c >= (uint8_t)'A') && (c <= (uint8_t)'Z')) {
                c = (uint8_t)(c + 32U);
            }
            (void)noxtls_sha256_update(&sha_ctx, &c, 1U);
        }
    }
    hdr[0] = (uint8_t)((((uint32_t)ctx->negotiated_alpn_len) >> 8U) & 0xFFU);
    hdr[1] = (uint8_t)(((uint32_t)ctx->negotiated_alpn_len) & 0xFFU);
    (void)noxtls_sha256_update(&sha_ctx, hdr, 2U);
    if((ctx->negotiated_alpn_len > 0U) && (ctx->negotiated_alpn_len <= (uint16_t)NOXTLS_TLS_ALPN_MAX_PROTOCOL_LEN)) {
        (void)noxtls_sha256_update(&sha_ctx, ctx->negotiated_alpn, (uint32_t)ctx->negotiated_alpn_len);
    }
    /* SECURITY (NX-B13): bind server client-auth policy and verification mode into tickets so
     * a non-mTLS ticket cannot resume on an mTLS server (or bypass client-cert verification). */
    {
        uint8_t auth_bind[4];
        auth_bind[0] = (ctx->require_client_auth != 0U) ? 2U :
                       ((ctx->request_client_auth != 0U) ? 1U : 0U);
        /* When issuing a ticket on an optional-mTLS server where the client sent no cert,
         * use tag 3 so it cannot resume as an authenticated client-cert session. */
        if((ctx->base.base.state == TLS_STATE_CONNECTED) &&
           (ctx->request_client_auth != 0U) && (ctx->require_client_auth == 0U) &&
           ((ctx->client_cert == NULL) || (ctx->client_cert_len == 0U))) {
            auth_bind[0] = 3U;
        }
        auth_bind[1] = (ctx->client_chain_verify_disabled != 0U) ? 1U : 0U;
        auth_bind[2] = (uint8_t)(ctx->cnsa2_mode & 0xFFU);
        auth_bind[3] = 0U;
        (void)noxtls_sha256_update(&sha_ctx, auth_bind, (uint32_t)sizeof(auth_bind));
    }
    (void)noxtls_sha256_finish(&sha_ctx, out);
}

/**
 * @brief Check that a resumption ticket's cipher suite may be used by this server and client.
 *
 * The suite must be a TLS 1.3 suite in the server allowlist (or the built-in list when none
 * is configured) and must be offered in the ClientHello cipher_suites.
 *
 * @param[in] ctx Server context.
 * @param[in] suite Ticket cipher suite.
 * @param[in] offered ClientHello cipher_suites vector body.
 * @param[in] offered_len Length of @p offered in bytes.
 * @return 1 if acceptable, 0 otherwise.
 */
static NOXTLS_UNUSED_ATTR int tls13_server_ticket_suite_acceptable(const tls13_context_t *ctx, uint16_t suite,
                                                const uint8_t *offered, uint32_t offered_len)
{
    static const uint16_t builtin[] = {
        TLS_CIPHER_SUITE_AES_128_GCM_SHA256,
        TLS_CIPHER_SUITE_AES_128_CCM_SHA256,
        TLS_CIPHER_SUITE_AES_128_CCM_8_SHA256,
        TLS_CIPHER_SUITE_AES_256_GCM_SHA384,
        TLS_CIPHER_SUITE_CHACHA20_POLY1305_SHA256
    };
    const uint16_t *allow = builtin;
    uint32_t allow_count = (uint32_t)(sizeof(builtin) / sizeof(builtin[0]));
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    uint32_t hash_len = 0U;
    uint32_t key_len = 0U;
    uint32_t i = 0U;
    int permitted = 0;
    int client_offered = 0;

    if(tls13_get_cipher_params(suite, &hash_algo, &hash_len, &key_len) != NOXTLS_RETURN_SUCCESS) {
        return 0;
    }
    if((ctx->server_cipher_suites != NULL) && (ctx->server_cipher_suites_count > 0U)) {
        allow = ctx->server_cipher_suites;
        allow_count = ctx->server_cipher_suites_count;
    }
    for(i = 0U; i < allow_count; i += 1U) {
        if(allow[i] == suite) {
            permitted = 1;
        }
    }
    for(i = 0U; (offered != NULL) && ((i + 2U) <= offered_len); i += 2U) {
        if((uint16_t)(((uint16_t)offered[i] << 8U) | (uint16_t)offered[i + 1U]) == suite) {
            client_offered = 1;
        }
    }
    return ((permitted != 0) && (client_offered != 0)) ? 1 : 0;
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */

#if NOXTLS_FEATURE_TLS_SERVER
/* RFC 8446 4.6.1: send standards-compliant NewSessionTicket. */
/**
 * @brief Send standards-compliant NewSessionTicket.
 *
 * @param[in] ctx The context to send the NewSessionTicket from
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context is NULL, or NOXTLS_RETURN_FAILED if the NewSessionTicket cannot be sent
 */
static noxtls_return_t tls13_send_new_session_ticket(tls13_context_t *ctx)
{
#if TLS13_PSK_TICKET_STORE_MAX == 0U
    /* No ticket store: tickets could never be resumed, none is issued. */
    (void)ctx;
    return NOXTLS_RETURN_SUCCESS;
#else
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    uint32_t hash_len = 0U;
    uint32_t key_len = 0U;
    uint8_t ticket_nonce[TLS13_PSK_SERVER_NONCE_LEN];
    uint8_t ticket_id[TLS13_PSK_TICKET_ID_LEN];
    uint8_t resumption_psk[TLS13_PSK_RESUMPTION_PSK_MAX];
    uint32_t ticket_age_add = 0U;
    uint8_t *msg = NULL;
    uint32_t msg_len = 0U;
    uint32_t payload_len = 0U;
    drbg_state_t drbg_state;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    rc = tls13_get_cipher_params(ctx->cipher_suite, &hash_algo, &hash_len, &key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    if(drbg_instantiate(&drbg_state, DRBG_AES256, NULL, 0, NULL, 0, NULL, 0U) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    rc = drbg_generate(&drbg_state, ticket_nonce, TLS13_PSK_SERVER_NONCE_LEN * 8U, NULL, 0U);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = drbg_generate(&drbg_state, ticket_id, sizeof(ticket_id) * 8U, NULL, 0U);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = drbg_generate(&drbg_state, (uint8_t*)&ticket_age_add, sizeof(ticket_age_add) * 8U, NULL, 0U);
    }
    (void)noxtls_drbg_uninstantiate(&drbg_state);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    noxtls_copy_u8((uint8_t *)(ctx->ticket_identity), sizeof(ticket_id), (const uint8_t *)(ticket_id), sizeof(ticket_id));
    ctx->ticket_identity_len = (uint16_t)sizeof(ticket_id);

    if((ctx->resumption_master_secret_len != (uint8_t)hash_len) || (hash_len > TLS13_PSK_RESUMPTION_PSK_MAX)) {
        return NOXTLS_RETURN_FAILED;
    }
    rc = tls13_psk_derive_resumption_psk_from_rms(hash_algo, TLS13_LABEL_DTLS(ctx), hash_len, ctx->resumption_master_secret,
                                                  ticket_nonce, 16U, resumption_psk);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    {
        uint8_t binding[TLS13_PSK_TICKET_BINDING_LEN];
        tls13_server_ticket_binding(ctx, binding);
        rc = tls13_psk_ticket_store_add(ticket_id, TLS13_PSK_TICKET_ID_LEN, resumption_psk, (uint8_t)hash_len,
                                        ticket_nonce, 16, ticket_age_add, ctx->cipher_suite,
                                        binding, TLS13_TICKET_LIFETIME_S);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero((resumption_psk), sizeof(resumption_psk));
        return rc;
    }

    /* NST payload: lifetime(4) | age_add(4) | nonce_len(1) | nonce(16) | ticket_len(2) | ticket(16) | extensions_len(2) [| early_data(8)] */
    {
        uint32_t nst_ext_len = (ctx->max_early_data_size > 0U) ? 8U : 0U;
        payload_len = 4U + 4U + 1U + 16U + 2U + 16U + 2U + nst_ext_len;
        msg_len = 4U + payload_len;
        msg = (uint8_t*)NOXTLS_MALLOC(msg_len);
        if(msg == NULL) {
            noxtls_secure_zero((resumption_psk), sizeof(resumption_psk));
            return NOXTLS_RETURN_FAILED;
        }
        msg[0] = TLS_HANDSHAKE_NEW_SESSION_TICKET;
        msg[1] = (uint8_t)(((uint32_t)payload_len) >> 16U);
        msg[2] = (uint8_t)(((uint32_t)payload_len) >> 8U);
        msg[3] = (uint8_t)payload_len;
        /* ticket_lifetime: 86400 seconds (1 day), also enforced by the ticket store */
        {
            uint32_t ticket_lifetime = TLS13_TICKET_LIFETIME_S;
            msg[4] = (uint8_t)((((uint32_t)ticket_lifetime) >> 24U) & 0xFFU);
            msg[5] = (uint8_t)((((uint32_t)ticket_lifetime) >> 16U) & 0xFFU);
            msg[6] = (uint8_t)((((uint32_t)ticket_lifetime) >> 8U) & 0xFFU);
            msg[7] = (uint8_t)(ticket_lifetime & 0xFFU);
        }
        msg[8] = (uint8_t)(((uint32_t)ticket_age_add) >> 24U);
        msg[9] = (uint8_t)(((uint32_t)ticket_age_add) >> 16U);
        msg[10] = (uint8_t)(((uint32_t)ticket_age_add) >> 8U);
        msg[11] = (uint8_t)ticket_age_add;
        msg[12] = 16U;
        noxtls_copy_u8(&msg[13], (size_t)msg_len - (size_t)(13), ticket_nonce, (size_t)(16));
        msg[29] = 0U;
        msg[30] = 16U;
        noxtls_copy_u8(&msg[31], (size_t)msg_len - (size_t)(31), ticket_id, (size_t)(16));
        msg[47] = (uint8_t)((nst_ext_len >> 8U) & 0xFFU);
        msg[48] = (uint8_t)(nst_ext_len & 0xFFU);
        if(nst_ext_len == 8U) {
            /* RFC 8446 Section 4.2.10: early_data(42) carries uint32 max_early_data_size in NST. */
            msg[49] = (uint8_t)(((uint32_t)TLS_EXTENSION_EARLY_DATA >> 8U) & 0xFFU);
            msg[50] = (uint8_t)(TLS_EXTENSION_EARLY_DATA & 0xFFU);
            msg[51] = 0x00U;
            msg[52] = 0x04U;
            msg[53] = (uint8_t)((ctx->max_early_data_size >> 24U) & 0xFFU);
            msg[54] = (uint8_t)((ctx->max_early_data_size >> 16U) & 0xFFU);
            msg[55] = (uint8_t)((ctx->max_early_data_size >> 8U) & 0xFFU);
            msg[56] = (uint8_t)(ctx->max_early_data_size & 0xFFU);
        }
    }

    rc = tls13_send_encrypted_handshake(ctx, msg, msg_len);
    noxtls_secure_zero((resumption_psk), sizeof(resumption_psk));
    (void)noxtls_free(msg);
    return rc;
#endif
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */

/**
 * @brief Try to store the NST from the handshake
 *
 * @param[in] ctx The context to try to store the NST from
 * @param[in] decrypted The decrypted handshake message
 * @param[in] decrypted_len The length of the decrypted handshake message
 */
static noxtls_return_t tls13_try_store_nst_from_handshake(tls13_context_t *ctx, const uint8_t *decrypted, uint32_t decrypted_len)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    uint32_t hash_len = 0U;
    uint32_t key_len = 0U;
    const uint8_t *payload = NULL;
    uint32_t payload_len = 0U;
    uint32_t ticket_lifetime = 0U;
    uint32_t ticket_age_add = 0U;
    uint32_t off = 0U;
    uint8_t nonce_len = 0U;
    uint32_t nonce_off = 0U;
    uint16_t ticket_len = 0U;
    uint32_t ticket_off = 0U;
    uint16_t ext_len = 0U;
    uint32_t nst_max_early_data = 0U;
    uint8_t has_nst_early_data = 0U;
    uint8_t temp_psk[TLS13_SECRET_MAX];

    if((ctx == NULL) || (decrypted == NULL) || (decrypted_len < 4U)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(ctx->base.base.role != TLS_ROLE_CLIENT) {
        return NOXTLS_RETURN_TLS_ERROR;
    }
    if(decrypted[0] != TLS_HANDSHAKE_NEW_SESSION_TICKET) {
        return NOXTLS_RETURN_TLS_ERROR;
    }
    payload_len = ((uint32_t)decrypted[1] << 16U) | ((uint32_t)decrypted[2] << 8U) | (uint32_t)decrypted[3];
    payload = &decrypted[4];
    /* RFC 8446 Section 4.6.1: exact message length, minimum 4+4+1+2+1+2 = 14 bytes (ticket<1..2^16-1>). */
    if((payload_len < 14U) || ((4U + payload_len) != decrypted_len)) {
        return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
    }
    ticket_lifetime = ((uint32_t)payload[0] << 24U) | ((uint32_t)payload[1] << 16U) |
                      ((uint32_t)payload[2] << 8U) | (uint32_t)payload[3];
    /* RFC 8446 Section 4.6.1: ticket_lifetime MUST NOT exceed 604800 seconds (7 days). */
    if(ticket_lifetime > TLS13_PSK_TICKET_LIFETIME_MAX) {
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }
    ticket_age_add = ((uint32_t)payload[4] << 24U) | ((uint32_t)payload[5] << 16U) |
                     ((uint32_t)payload[6] << 8U) | (uint32_t)payload[7];
    nonce_len = payload[8];
    off = 9U;
    if((off + (uint32_t)nonce_len + 2U) > payload_len) {
        return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
    }
    nonce_off = off;
    off += (uint32_t)nonce_len;
    ticket_len = (uint16_t)(((uint16_t)payload[off] << 8U) | (uint16_t)payload[off + 1U]);
    off += 2U;
    /* RFC 8446 Section 4.6.1: opaque ticket<1..2^16-1>. */
    if((ticket_len == 0U) || ((off + (uint32_t)ticket_len + 2U) > payload_len)) {
        return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
    }
    ticket_off = off;
    off += (uint32_t)ticket_len;
    ext_len = (uint16_t)(((uint16_t)payload[off] << 8U) | (uint16_t)payload[off + 1U]);
    off += 2U;
    if((off + (uint32_t)ext_len) != payload_len) {
        return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
    }
    /* Validate NST extensions vector framing strictly and check for duplicates / early_data. */
    {
        uint32_t ep = off;
        uint32_t eend = off + (uint32_t)ext_len;
        uint16_t seen_types[32];
        uint32_t seen_cnt = 0U;
        while(ep < eend) {
            uint16_t etype;
            uint16_t elen;
            if((ep + 4U) > eend) {
                return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
            }
            etype = (uint16_t)(((uint16_t)payload[ep] << 8U) | (uint16_t)payload[ep + 1U]);
            elen = (uint16_t)(((uint16_t)payload[ep + 2U] << 8U) | (uint16_t)payload[ep + 3U]);
            ep += 4U;
            if((ep + (uint32_t)elen) > eend) {
                return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
            }
            for(uint32_t si = 0U; si < seen_cnt; si += 1U) {
                if(seen_types[si] == etype) {
                    return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
                }
            }
            if(seen_cnt < 32U) {
                seen_types[seen_cnt] = etype;
                seen_cnt += 1U;
            }
            if(etype == TLS_EXTENSION_EARLY_DATA) {
                if(elen != 4U) {
                    return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
                }
                nst_max_early_data = ((uint32_t)payload[ep] << 24U) | ((uint32_t)payload[ep + 1U] << 16U) |
                                     ((uint32_t)payload[ep + 2U] << 8U) | (uint32_t)payload[ep + 3U];
                has_nst_early_data = 1U;
            }
            ep += (uint32_t)elen;
        }
    }
    /* RFC 8446 Section 4.6.1: ticket_lifetime == 0 means discard immediately (valid message). */
    /* SECURITY (NX-B23): CNSA 2.0 strict mode prohibits session resumption; do not store NST. */
    if((ticket_lifetime == 0U) || (tls13_cnsa2_strict(ctx) != 0)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    /* Tickets larger than our fixed 32-byte client slot are valid on the wire; skip storing cleanly. */
    if((nonce_len > (uint8_t)sizeof(ctx->ticket_nonce)) || (ticket_len > (uint16_t)sizeof(ctx->ticket_identity))) {
        return NOXTLS_RETURN_SUCCESS;
    }
    rc = tls13_get_cipher_params(ctx->cipher_suite, &hash_algo, &hash_len, &key_len);
    if((rc != NOXTLS_RETURN_SUCCESS) || ((size_t)hash_len > sizeof(temp_psk)) ||
       (ctx->resumption_master_secret_len != (uint8_t)hash_len)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    noxtls_secure_zero(temp_psk, sizeof(temp_psk));
    rc = tls13_psk_derive_resumption_psk_from_rms(hash_algo, TLS13_LABEL_DTLS(ctx), hash_len,
                                                  ctx->resumption_master_secret,
                                                  &payload[nonce_off], nonce_len,
                                                  temp_psk);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(temp_psk, sizeof(temp_psk));
        return NOXTLS_RETURN_SUCCESS;
    }
    /* Commit atomically only after full validation and derivation succeed (NX-B12). */
    ctx->ticket_age_add = ticket_age_add;
    noxtls_secure_zero(ctx->ticket_nonce, sizeof(ctx->ticket_nonce));
    if(nonce_len > 0U) {
        noxtls_copy_u8(ctx->ticket_nonce, sizeof(ctx->ticket_nonce), &payload[nonce_off], (size_t)nonce_len);
    }
    ctx->ticket_nonce_len = nonce_len;
    noxtls_secure_zero(ctx->ticket_identity, sizeof(ctx->ticket_identity));
    noxtls_copy_u8(ctx->ticket_identity, sizeof(ctx->ticket_identity), &payload[ticket_off], (size_t)ticket_len);
    ctx->ticket_identity_len = ticket_len;
    noxtls_secure_zero(ctx->resumption_psk, sizeof(ctx->resumption_psk));
    noxtls_copy_u8(ctx->resumption_psk, sizeof(ctx->resumption_psk), temp_psk, (size_t)hash_len);
    noxtls_secure_zero(temp_psk, sizeof(temp_psk));
    ctx->resumption_psk_len = (uint8_t)hash_len;
    ctx->ticket_cipher_suite = ctx->cipher_suite;
    if(has_nst_early_data != 0U) {
        ctx->max_early_data_size = nst_max_early_data;
    }
    ctx->ticket_stored = 1U;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Client: optionally receive one record after connect; if NST, parse and store ticket; if app data, buffer for noxtls_tls13_recv
 *
 * @param[in] ctx The context to try to receive the NST from
 */
static NOXTLS_UNUSED_ATTR void tls13_try_recv_nst(tls13_context_t *ctx)
{
    tls_record_t record;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint32_t decrypted_len = 0U;
    uint8_t *decrypted = NULL;
    uint8_t content_type = 0U;

    if((ctx == NULL) || (ctx->base.base.role != TLS_ROLE_CLIENT)) {
        return;
    }
    noxtls_secure_zero(&record, sizeof(record));
    rc = noxtls_tls_recv_record(&ctx->base.base, &record);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_free(record.data);
        return;
    }
    if((record.length > 0U) && (record.data == NULL)) {
        return;
    }
    if((record.type != TLS_RECORD_APPLICATION_DATA) || (record.data == NULL)) {
        (void)noxtls_free(record.data);
        return;
    }
    /* Open the record in place. */
    decrypted = record.data;
    decrypted_len = record.length;
    rc = noxtls_tls13_decrypt_record(ctx, record.data, record.length, decrypted, &decrypted_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = tls13_extract_inner_plaintext(decrypted, &decrypted_len, &content_type);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(record.data, (size_t)record.length);
        (void)noxtls_free(record.data);
        return;
    }
    if(content_type == TLS_RECORD_APPLICATION_DATA) {
        (void)tls13_pending_app_data_put(ctx, record.data, 0U, decrypted_len);
        return;
    }
    if(content_type == TLS_RECORD_HANDSHAKE) {
        (void)tls13_try_store_nst_from_handshake(ctx, decrypted, decrypted_len);
    }
    noxtls_secure_zero(record.data, (size_t)record.length);
    (void)noxtls_free(record.data);
}

/**
 * Receive one TLS 1.3 handshake noxtls_message (RFC 8446).
 * - Coalescing: multiple handshake messages in one record are buffered; we return one noxtls_message per call.
 * - Fragmentation: one noxtls_message spanning multiple records is reassembled by appending until we have 4 + length bytes.
 * - Order: callers (recv_encrypted_extensions, recv_certificate_request, etc.) enforce required noxtls_message order by type.
 */
static noxtls_return_t tls13_recv_handshake_message(tls13_context_t *ctx, uint8_t **out_msg, uint32_t *out_len)
{
    tls_record_t record;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint8_t content_type = 0U;
    uint32_t skipped_early_records = 0U;
    uint32_t skipped_early_bytes = 0U;
#if NOXTLS_FEATURE_DTLS
    uint32_t replay_discards = 0U;
#endif

    if((ctx == NULL) || (out_msg == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    if((ctx->hs->pending_handshake_msg != NULL) && (ctx->hs->pending_handshake_len > 0U)) {
        *out_msg = ctx->hs->pending_handshake_msg;
        *out_len = ctx->hs->pending_handshake_len;
        ctx->hs->pending_handshake_msg = NULL;
        ctx->hs->pending_handshake_len = 0U;
        return NOXTLS_RETURN_SUCCESS;
    }

    /* Try to satisfy from buffered data first */
    /* cppcheck-suppress duplicateExpression ; MISRA C:2025 Rule 14.3 infinite-loop idiom */
    while(1U == 1U) {
        rc = tls13_handshake_buffer_get(ctx, out_msg, out_len);
        if(rc == NOXTLS_RETURN_SUCCESS) {
#if NOXTLS_FEATURE_DTLS
            if(tls13_is_ack_message(*out_msg, *out_len) != 0) {
                tls13_dtls_handle_ack(ctx, *out_msg, *out_len);
                (void)noxtls_free(*out_msg);
                *out_msg = NULL;
                *out_len = 0U;
                continue;
            }
#endif
            return rc;
        }
        if(rc == NOXTLS_RETURN_BAD_DATA) {
            return rc;
        }
        break;
    }

    /* cppcheck-suppress duplicateExpression ; MISRA C:2025 Rule 14.3 infinite-loop idiom */
    while(1U == 1U) {
        rc = noxtls_tls_recv_record(&ctx->base.base, &record);
        tls13_diag_note_record(ctx, rc, &record);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] recv_handshake_message: recv_record rc=%d\n", rc);
            return rc;
        }
        if((record.length > 0U) && (record.data == NULL)) {
            (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] recv_handshake_message: record.length=%u with NULL data\n", record.length);
            return NOXTLS_RETURN_FAILED;
        }
        (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] recv_handshake_message: record.type=0x%02X len=%u handshake_encrypted=%u\n",
                            record.type, record.length, ctx->handshake_encrypted != 0U);

        if(record.type == TLS_RECORD_CHANGE_CIPHER_SPEC) {
            noxtls_return_t ccs_rc = tls13_handle_peer_compat_ccs(ctx, &record);
            (void)noxtls_free(record.data);
            if(ccs_rc != NOXTLS_RETURN_SUCCESS) {
                return NOXTLS_RETURN_TLS_ERROR;
            }
            /* Valid single compatibility CCS; ignore it. */
            continue;
        }
        if(record.type == TLS_RECORD_ALERT) {
            /* SECURITY (NX-B11): reject plaintext outer alerts once handshake encryption
             * is active, and require exact 2-byte alert length. */
            if((ctx->handshake_encrypted != 0U) || (record.length != TLS_ALERT_MESSAGE_LEN)) {
                (void)noxtls_free(record.data);
                tls13_send_fatal_alert(ctx, TLS_ALERT_UNEXPECTED_MESSAGE);
                ctx->peer_alert_received = 1U;
                ctx->base.base.state = TLS_STATE_CLOSED;
                return NOXTLS_RETURN_TLS_ERROR;
            }
            tls13_note_peer_alert(ctx, record.data, record.length);
            (void)noxtls_free(record.data);
            ctx->peer_alert_received = 1U;
            ctx->base.base.state = TLS_STATE_CLOSED;
            return NOXTLS_RETURN_FAILED;
        }

        /* RFC 9147: plaintext ACK (content type 26) is only valid for epoch 0 before encryption (NX-B07). */
#if NOXTLS_FEATURE_DTLS
        if((tls13_is_dtls(ctx) != 0) && (record.type == TLS_RECORD_ACK)) {
            if((ctx->base.read_connection_epoch == DTLS13_EPOCH_INITIAL) &&
               (ctx->base.epoch == DTLS13_EPOCH_INITIAL) &&
               (record.length > 0U) && (record.data != NULL)) {
                tls13_dtls_handle_ack(ctx, record.data, record.length);
            }
            (void)noxtls_free(record.data);
            continue;
        }
#endif

        /* RFC 9147: DTLSCiphertext (unified header, first byte 0x20-0x3F); support multiple records per datagram */
#if NOXTLS_FEATURE_DTLS
        if((tls13_is_dtls(ctx) != 0) && (record.type >= 0x20U) && (record.type <= 0x3FU)) {
            uint32_t offset = 0U;
            if(record.data == NULL) {
                return NOXTLS_RETURN_BAD_DATA;
            }
            uint32_t total_len = record.length;
            while(offset < total_len) {
                uint32_t rec_size = (uint32_t)(noxtls_tls13_dtls13_record_size(&record.data[offset], total_len - offset,
                                                                     ctx->own_connection_id_len));
                if(rec_size == 0U) {
                    (void)noxtls_free(record.data);
                    return NOXTLS_RETURN_BAD_DATA;
                }

                /* RFC 9147 Section 5.8.1: discard initial application-epoch
                 * records until peer Finished installs their read keys. Do not
                 * attempt AEAD with handshake keys or advance replay state. */
                if(noxtls_dtls13_application_epoch_pending(
                       ctx->base.base.state == TLS_STATE_HANDSHAKING,
                       ctx->base.read_connection_epoch,
                       (uint8_t)(record.data[offset] & DTLS13_UNIFIED_EPOCH_MASK))) {
                    offset += rec_size;
                    ++replay_discards;
                    if(replay_discards >= DTLS12_MAX_RECORDS_PER_READ) {
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_TIMEOUT;
                    }

                    continue;
                }

                {
                    uint8_t inner_type = 0U;
                    uint32_t inner_len = rec_size;
                    uint8_t *inner_buf = (uint8_t*)NOXTLS_MALLOC(inner_len);
                    if(inner_buf == NULL) {
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_FAILED;
                    }
                    rc = noxtls_tls13_decrypt_dtls13_record(ctx, &record.data[offset], rec_size,
                                                            &inner_type, inner_buf, &inner_len);
                    if(rc != NOXTLS_RETURN_SUCCESS) {
                        (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] recv_handshake_message: decrypt_dtls13_record rc=%d rec_size=%u offset=%u\n",
                                            rc, rec_size, offset);
                        (void)noxtls_free(inner_buf);
                        if((rc == NOXTLS_RETURN_DTLS_RECORD_REPLAYED) || (rc == NOXTLS_RETURN_BAD_DATA)) {
                            /* RFC 9147 section 4.5.1: discard authentic duplicates without
                             * failing the handshake or delivering plaintext; the peer may
                             * have lost our final ACK. RFC 9147 section 4.5.2: an invalid
                             * record (including one that fails deprotection) is silently
                             * discarded, the handshake and its retransmission timer are
                             * unaffected, and retransmission recovers the lost record. */
                            if(rc == NOXTLS_RETURN_DTLS_RECORD_REPLAYED) {
                                (void)tls13_dtls_resend_retained_final_ack(ctx);
                            }

                            ++replay_discards;
                            if(replay_discards >= DTLS12_MAX_RECORDS_PER_READ) {
                                (void)noxtls_free(record.data);
                                return NOXTLS_RETURN_TIMEOUT;
                            }
                            offset += rec_size;
                            continue;
                        }

                        /* RFC 9147 4.5.3 limit exceeded (bad_record_mac) or an authentic record
                         * without a content type (RFC 8446 5.4, unexpected_message): the
                         * caller sends the fatal alert for rc and the handshake ends. */
                        (void)noxtls_free(record.data);
                        return rc;
                    }
                    if(inner_type == TLS_RECORD_HANDSHAKE) {
                        (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] recv_handshake_message: decrypted inner handshake len=%u\n", inner_len);
                        if(inner_len == 0U) {
                            (void)noxtls_free(inner_buf);
                            (void)noxtls_free(record.data);
                            tls13_send_fatal_alert(ctx, TLS_ALERT_UNEXPECTED_MESSAGE);
                            ctx->base.base.state = TLS_STATE_CLOSED;
                            return NOXTLS_RETURN_TLS_ERROR;
                        }
                        if(inner_buf[0] == TLS_HANDSHAKE_KEY_UPDATE) {
                            (void)noxtls_free(inner_buf);
                            (void)noxtls_free(record.data);
                            tls13_send_fatal_alert(ctx, TLS_ALERT_UNEXPECTED_MESSAGE);
                            ctx->base.base.state = TLS_STATE_CLOSED;
                            return NOXTLS_RETURN_TLS_ERROR;
                        }
#if NOXTLS_FEATURE_DTLS
                        rc = tls13_dtls_append_inner_handshake_fragments(ctx, inner_buf, inner_len);
#else
                        rc = NOXTLS_RETURN_FAILED;
#endif
                        (void)noxtls_free(inner_buf);
                        if(rc != NOXTLS_RETURN_SUCCESS) {
                            (void)noxtls_free(record.data);
                            return rc;
                        }
                        /* ACK retained messages using their record epoch;
                         * discarded future messages leave above without ACK. */
                        tls13_dtls_ack_range_add(&ctx->base,
                            ((uint16_t)record.data[offset] & DTLS13_UNIFIED_EPOCH_MASK),
                            ctx->base.read_seq_num - 1U);
                        ctx->base.ack_pending = 1U;
                        rc = tls13_handshake_buffer_get(ctx, out_msg, out_len);
                        if(rc == NOXTLS_RETURN_SUCCESS) {
                            if(tls13_is_ack_message(*out_msg, *out_len) != 0) {
                                tls13_dtls_handle_ack(ctx, *out_msg, *out_len);
                                (void)noxtls_free(*out_msg);
                                *out_msg = NULL;
                                *out_len = 0U;
                                offset += rec_size;
                                continue;
                            }
                            (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] recv_handshake_message: returning hs msg type=0x%02X len=%u\n",
                                                (((*out_len > 0U) && (*out_msg != NULL)) ? (*out_msg)[0] : 0U),
                                                *out_len);
                            (void)noxtls_free(record.data);
                            return rc;
                        }
                        if(rc == NOXTLS_RETURN_BAD_DATA) {
                            (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] recv_handshake_message: handshake_buffer_get bad data after decrypt\n");
                            (void)noxtls_free(record.data);
                            return rc;
                        }
                    } else if(inner_type == TLS_RECORD_ACK) {
                        /* RFC 9147 7: protected ACK (only authenticated ACKs release a flight). */
                        if(inner_len > 0U) {
                            tls13_dtls_handle_ack(ctx, inner_buf, inner_len);
                        }
                        (void)noxtls_free(inner_buf);
                    } else if(inner_type == TLS_RECORD_APPLICATION_DATA) {
                        /* SECURITY (NX-B06): application data must never be accepted under handshake keys. */
                        (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] recv_handshake_message: rejecting inner app-data under handshake keys len=%u\n", inner_len);
                        noxtls_secure_zero(inner_buf, (size_t)inner_len);
                        (void)noxtls_free(inner_buf);
                        (void)noxtls_free(record.data);
                        tls13_send_fatal_alert(ctx, TLS_ALERT_UNEXPECTED_MESSAGE);
                        ctx->base.base.state = TLS_STATE_CLOSED;
                        return NOXTLS_RETURN_TLS_ERROR;
                    } else if(inner_type == TLS_RECORD_ALERT) {
                        /* RFC 8446 6 / NX-B11: exact 2-byte alert length required. */
                        uint8_t alert_ok = (inner_len == TLS_ALERT_MESSAGE_LEN) ? 1U : 0U;
                        tls13_note_peer_alert(ctx, inner_buf, inner_len);
                        (void)noxtls_free(inner_buf);
                        (void)noxtls_free(record.data);
                        if(alert_ok == 0U) {
                            tls13_send_fatal_alert(ctx, TLS_ALERT_UNEXPECTED_MESSAGE);
                        }

                        ctx->peer_alert_received = 1U;
                        ctx->base.base.state = TLS_STATE_CLOSED;
                        return NOXTLS_RETURN_FAILED;
                    } else {
                        (void)noxtls_free(inner_buf);
                    }
                }
                offset += rec_size;
            }
            (void)noxtls_free(record.data);
            continue;
        }
#endif

#if NOXTLS_FEATURE_DTLS
        if((tls13_is_dtls(ctx) != 0) && (record.type == TLS_RECORD_HANDSHAKE)) {
            dtls_context_t *dctx = &ctx->base;
            if((record.length > 0U) && (record.data[0] == TLS_HANDSHAKE_ACK)) {
                dctx->ack_pending = 0U;
                dctx->ack_range_valid = 0U;
                dctx->ack_range_count = 0U;
            } else if(dctx->ack_pending != 0U) {
                rc = tls13_dtls_flush_ack(ctx, 0U);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_free(record.data);
                    return rc;
                }
            }
             else {
                 /* MISRA 15.7: no remaining alternative */
             }
        }
#endif

        if(record.type == TLS_RECORD_HANDSHAKE) {
            /*
             * RFC 8446: after ServerHello, handshake messages are carried in
             * encrypted TLSInnerPlaintext inside ApplicationData records.
             * A plaintext handshake record here is treated as a failed decrypt
             * (BoringSSL UnencryptedEncryptedExtensions expects bad_record_mac).
             */
            if(ctx->handshake_encrypted != 0U) {
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_TLS_RECORD_AUTH_FAILED;
            }
            /* Append and return a single handshake noxtls_message */
            rc = tls13_handshake_buffer_append(ctx, record.data, record.length);
            (void)noxtls_free(record.data);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                return rc;
            }
            rc = tls13_handshake_buffer_get(ctx, out_msg, out_len);
            if(rc == NOXTLS_RETURN_SUCCESS) {
#if NOXTLS_FEATURE_DTLS
                if(tls13_is_ack_message(*out_msg, *out_len) != 0) {
                    tls13_dtls_handle_ack(ctx, *out_msg, *out_len);
                    (void)noxtls_free(*out_msg);
                    *out_msg = NULL;
                    *out_len = 0U;
                    continue;
                }
#endif
                return rc;
            }
            if(rc == NOXTLS_RETURN_BAD_DATA) {
                return rc;
            }
            continue;
        }

        if(record.type == TLS_RECORD_APPLICATION_DATA) {
            uint8_t *decrypted = NULL;
            uint32_t decrypted_len = record.length;
            uint32_t inner_plaintext_len = 0U;
            uint8_t record_starts_msg = 0U;
            uint8_t decrypted_with_early = 0U;
            /* RFC 8446 4.2.10 / 4.5: while the server has accepted 0-RTT and has not yet
             * received EndOfEarlyData, incoming encrypted records MUST be protected under
             * client_early_traffic_secret (early data records followed by EndOfEarlyData).
             * Never mix early keys and handshake keys on the same record. */
            uint8_t expect_early = ((ctx->base.base.role == TLS_ROLE_SERVER) &&
                                    (ctx->early_data_accepted != 0U) &&
                                    (ctx->end_of_early_data_seen == 0U)) ? 1U : 0U;
            if(record.data == NULL) {
                return NOXTLS_RETURN_BAD_DATA;
            }
            decrypted = record.data;
            if(expect_early != 0U) {
                rc = noxtls_tls13_decrypt_record_early(ctx, ctx->cipher_suite, record.data, record.length,
                                                       decrypted, &decrypted_len);
                if(rc == NOXTLS_RETURN_SUCCESS) {
                    decrypted_with_early = 1U;
                }
            } else {
                rc = noxtls_tls13_decrypt_record(ctx, record.data, record.length, decrypted, &decrypted_len);
            }
            record.data = NULL;
            if(rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] recv_handshake: decrypt rc=%d len=%u\n", rc, decrypted_len);
                (void)noxtls_free(decrypted);
                if(rc == NOXTLS_RETURN_RECORD_OVERFLOW) {
                    return rc;
                }
                /*
                 * Client may send fake 0-RTT ciphertext with &early_data[invalid] PSK (binder mismatch).
                 * We reject the PSK but continue with ECDHE; discard those records while we have not yet
                 * accepted any decrypted handshake bytes for the current message (RFC: skip rejected 0-RTT).
                 * If a handshake fragment is already buffered (e.g. split Finished), a later decrypt failure
                 * must not be dropped ��� tlsfuzzer expects fatal bad_record_mac.
                 * After HelloRetryRequest, the first-flight early data is drained before the second ClientHello,
                 * so decrypt failures on the client's post-server Finished flight must not be skipped (avoids
                 * hanging when the client sends only a bogus record, e.g. tlsfuzzer "early data after 2nd CH").
                 */
                if((rc == NOXTLS_RETURN_BAD_DATA) &&
                   (ctx->base.base.role == TLS_ROLE_SERVER) &&
                   (ctx->early_data_accepted == 0U) && (ctx->client_offered_early_data != 0U) && (ctx->end_of_early_data_seen == 0U) &&
                   (ctx->sent_hrr == 0U)) {
                    uint32_t hs_pending = 0U;
                    if(ctx->handshake_buffer_len >= ctx->handshake_buffer_pos) {
                        hs_pending = ctx->handshake_buffer_len - ctx->handshake_buffer_pos;
                    }
                    if((hs_pending == 0U) &&
                       (skipped_early_records < 64U) &&
                       (record.length <= (uint32_t)NOXTLS_TLS13_SERVER_MAX_EARLY_DATA) &&
                       (skipped_early_bytes <= ((uint32_t)NOXTLS_TLS13_SERVER_MAX_EARLY_DATA - record.length))) {
                        skipped_early_records += 1U;
                        skipped_early_bytes += record.length;
                        continue;
                    }
                }
                if(rc == NOXTLS_RETURN_BAD_DATA) {
                    return NOXTLS_RETURN_TLS_RECORD_AUTH_FAILED;
                }
                return NOXTLS_RETURN_TLS_ERROR;
            }
            inner_plaintext_len = decrypted_len;
            if(inner_plaintext_len > tls13_rx_inner_limit(ctx)) {
                (void)noxtls_free(decrypted);
                return NOXTLS_RETURN_RECORD_OVERFLOW;
            }
            rc = tls13_extract_inner_plaintext(decrypted, &decrypted_len, &content_type);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_free(decrypted);
                if(rc == NOXTLS_RETURN_BAD_DATA) {
                    return NOXTLS_RETURN_TLS_ERROR;
                }
                return rc;
            }
            if(((content_type == TLS_RECORD_HANDSHAKE) || (content_type == TLS_RECORD_ALERT)) && (decrypted_len == 0U)) {
                (void)noxtls_free(decrypted);
                tls13_send_fatal_alert(ctx, TLS_ALERT_UNEXPECTED_MESSAGE);
                ctx->base.base.state = TLS_STATE_CLOSED;
                return NOXTLS_RETURN_TLS_ERROR;
            }
            /* Server: only allow 0-RTT app data when actually decrypted under early traffic keys.
             * Every early-data record is kept (in order) for noxtls_tls13_recv(). */
            if((content_type == TLS_RECORD_APPLICATION_DATA) && (decrypted_with_early != 0U)) {
                uint32_t early_cap = (uint32_t)NOXTLS_TLS13_SERVER_MAX_EARLY_DATA;
                if((ctx->max_early_data_size > 0U) && (ctx->max_early_data_size < early_cap)) {
                    early_cap = ctx->max_early_data_size;
                }
                if((decrypted_len > early_cap) ||
                   (ctx->pending_app_data_len > (early_cap - decrypted_len))) {
                    /* RFC 8446 4.2.10: more 0-RTT data than the server accepts. */
                    noxtls_secure_zero(decrypted, (size_t)inner_plaintext_len);
                    (void)noxtls_free(decrypted);
                    tls13_send_fatal_alert(ctx, TLS_ALERT_UNEXPECTED_MESSAGE);
                    ctx->base.base.state = TLS_STATE_CLOSED;
                    return NOXTLS_RETURN_TLS_ERROR;
                }
                rc = tls13_pending_app_data_put(ctx, decrypted, 0U, decrypted_len);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                continue;
            }
            if(content_type == TLS_RECORD_ALERT) {
                /* SECURITY (NX-B11): require exact 2-byte alert length (no coalesced alerts). */
                if(decrypted_len != 2U) {
                    (void)noxtls_free(decrypted);
                    tls13_send_fatal_alert(ctx, TLS_ALERT_UNEXPECTED_MESSAGE);
                    ctx->peer_alert_received = 1U;
                    ctx->base.base.state = TLS_STATE_CLOSED;
                    return NOXTLS_RETURN_FAILED;
                }
                tls13_note_peer_alert(ctx, decrypted, decrypted_len);
                (void)noxtls_free(decrypted);
                ctx->peer_alert_received = 1U;
                ctx->base.base.state = TLS_STATE_CLOSED;
                return NOXTLS_RETURN_FAILED;
            }
            if(content_type != TLS_RECORD_HANDSHAKE) {
                (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] recv_handshake: inner type=%u len=%u\n", content_type, decrypted_len);
                (void)noxtls_free(decrypted);
                tls13_send_fatal_alert(ctx, TLS_ALERT_UNEXPECTED_MESSAGE);
                ctx->base.base.state = TLS_STATE_CLOSED;
                return NOXTLS_RETURN_TLS_ERROR;
            }
            /*
             * RFC 8446 5.1: a handshake message may span records. The first byte of this
             * record is a HandshakeType only when no partial message is buffered; otherwise
             * it is a continuation byte of the buffered message (e.g. part of a Finished
             * verify_data) and must not be classified as KeyUpdate / EndOfEarlyData.
             */
            record_starts_msg = (ctx->handshake_buffer_len > ctx->handshake_buffer_pos) ? 0U : 1U;
            if((record_starts_msg != 0U) && (decrypted_len >= 1U) && (decrypted[0] == TLS_HANDSHAKE_KEY_UPDATE)) {
                (void)noxtls_free(decrypted);
                tls13_send_fatal_alert(ctx, TLS_ALERT_UNEXPECTED_MESSAGE);
                ctx->base.base.state = TLS_STATE_CLOSED;
                return NOXTLS_RETURN_TLS_ERROR;
            }
            if(decrypted_with_early != 0U) {
                /* RFC 8446 4.5: the ONLY handshake message permitted under client_early_traffic_secret
                 * is a complete 4-byte EndOfEarlyData (05 00 00 00). Reject any other handshake message
                 * (e.g. Finished/Certificate injected under 0-RTT keys) with unexpected_message. */
                if((record_starts_msg == 0U) || (decrypted_len != 4U) ||
                   (decrypted[0] != TLS_HANDSHAKE_END_OF_EARLY_DATA) ||
                   (decrypted[1] != 0U) || (decrypted[2] != 0U) || (decrypted[3] != 0U)) {
                    noxtls_secure_zero(decrypted, (size_t)inner_plaintext_len);
                    (void)noxtls_free(decrypted);
                    tls13_send_fatal_alert(ctx, TLS_ALERT_UNEXPECTED_MESSAGE);
                    ctx->base.base.state = TLS_STATE_CLOSED;
                    return NOXTLS_RETURN_TLS_ERROR;
                }
                ctx->end_of_early_data_seen = 1U;
                /* Wipe early traffic secrets/keys now that 0-RTT has ended. */
                noxtls_secure_zero(ctx->hs->client_early_traffic_secret, sizeof(ctx->hs->client_early_traffic_secret));
                noxtls_secure_zero(ctx->hs->early_write_key, sizeof(ctx->hs->early_write_key));
                noxtls_secure_zero(ctx->hs->early_write_iv, sizeof(ctx->hs->early_write_iv));
            } else if((record_starts_msg != 0U) && (decrypted_len >= 1U) && (decrypted[0] == TLS_HANDSHAKE_END_OF_EARLY_DATA)) {
                /* RFC 8446 4.5: EndOfEarlyData must never be accepted under handshake keys (nor by a client). */
                (void)noxtls_free(decrypted);
                tls13_send_fatal_alert(ctx, TLS_ALERT_UNEXPECTED_MESSAGE);
                ctx->base.base.state = TLS_STATE_CLOSED;
                return NOXTLS_RETURN_TLS_ERROR;
            } else {
                /* MISRA 15.7: ordinary handshake message under handshake traffic keys */
            }
#if NOXTLS_FEATURE_DTLS
            if(tls13_is_dtls(ctx) != 0) {
                dtls_context_t *dctx = &ctx->base;
                tls13_dtls_ack_range_add(dctx, dctx->epoch, dctx->read_seq_num);
                dctx->ack_pending = 1U;
            }
#endif
            rc = tls13_handshake_buffer_append(ctx, decrypted, decrypted_len);
            (void)noxtls_free(decrypted);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                return rc;
            }
            rc = tls13_handshake_buffer_get(ctx, out_msg, out_len);
            if(rc == NOXTLS_RETURN_SUCCESS) {
#if NOXTLS_FEATURE_DTLS
                if(tls13_is_ack_message(*out_msg, *out_len) != 0) {
                    tls13_dtls_handle_ack(ctx, *out_msg, *out_len);
                    (void)noxtls_free(*out_msg);
                    *out_msg = NULL;
                    *out_len = 0U;
                    continue;
                }
#endif
                return rc;
            }
            if(rc == NOXTLS_RETURN_BAD_DATA) {
                return rc;
            }
            continue;
        }

        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_TLS_ERROR;
    }
}

#if NOXTLS_FEATURE_DTLS
/**
 * @brief Re-encrypt a retained handshake fragment with a fresh record number.
 * @internal
 *
 * RFC 9147 sections 5.2/5.8: retain message bytes, not protected wire records.
 * The final Finished can outlive the switch to application write keys. Derive
 * its handshake write keys from retained secrets, then restore application state.
 *
 * @param[in,out] base Sole-owner DTLS base, first member of TLS 1.3 context.
 * @param[in] epoch Original handshake write epoch.
 * @param[in] inner Saved inner plaintext.
 * @param[in] length Saved bytes.
 * @param[out] sequence Fresh record number actually used.
 *
 * @return SUCCESS or the checked key derivation/send error.
 */
static noxtls_return_t tls13_retransmit_handshake(dtls_context_t *base, uint16_t epoch,
    const uint8_t *inner, uint32_t length, uint64_t *sequence)
{
    tls13_context_t *ctx = (tls13_context_t *)(void *)base;
    if(epoch == base->epoch) {
        *sequence = base->write_seq_num;
        /* content_type zero prevents adding a second copy to this flight. */
        return noxtls_tls13_send_dtls13_encrypted_record(ctx,
            epoch == DTLS13_EPOCH_HANDSHAKE, 0U, inner, length, 1);
    }

    if((epoch != DTLS13_EPOCH_HANDSHAKE) || (base->epoch != DTLS13_EPOCH_APPLICATION) || (ctx->hs == NULL)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    uint8_t saved_key[sizeof(ctx->client_write_key)];
    uint8_t saved_iv[sizeof(ctx->client_write_iv)];
    uint8_t *key = base->base.role == TLS_ROLE_CLIENT ? ctx->client_write_key : ctx->server_write_key;
    uint8_t *iv = base->base.role == TLS_ROLE_CLIENT ? ctx->client_write_iv : ctx->server_write_iv;
    const uint8_t *secret = base->base.role == TLS_ROLE_CLIENT ?
        ctx->hs->client_handshake_traffic_secret : ctx->hs->server_handshake_traffic_secret;
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    uint32_t hash_len = 0U;
    uint32_t key_len = 0U;
    noxtls_return_t rc = tls13_get_cipher_params(ctx->cipher_suite, &hash_algo, &hash_len, &key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) { return rc; }

    noxtls_copy_u8(saved_key, sizeof(saved_key), key, sizeof(saved_key));
    noxtls_copy_u8(saved_iv, sizeof(saved_iv), iv, sizeof(saved_iv));
    rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, secret, hash_len,
        s_tls13_label_key, sizeof(s_tls13_label_key) - 1U, NULL, 0U, key, key_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, secret, hash_len,
            s_tls13_label_iv, sizeof(s_tls13_label_iv) - 1U, NULL, 0U, iv, sizeof(saved_iv));
    }

    if(rc == NOXTLS_RETURN_SUCCESS) {
        const uint16_t current_epoch = base->epoch;
        const uint64_t current_sequence = base->write_seq_num;
        base->epoch = epoch;
        base->write_seq_num = base->prev_write_seq_num;
        *sequence = base->write_seq_num;
        rc = noxtls_tls13_send_dtls13_encrypted_record(ctx, 1, 0U, inner, length, 1);
        base->prev_write_seq_num = base->write_seq_num;
        base->write_seq_num = current_sequence;
        base->epoch = current_epoch;
    }

    noxtls_copy_u8(key, sizeof(saved_key), saved_key, sizeof(saved_key));
    noxtls_copy_u8(iv, sizeof(saved_iv), saved_iv, sizeof(saved_iv));
    noxtls_secure_zero(saved_key, sizeof(saved_key));
    noxtls_secure_zero(saved_iv, sizeof(saved_iv));
    return rc;
}
#endif

/**
 * @brief Initialize a TLS 1.3 context for client or server role.
 *
 * @param[in,out] ctx Context structure to initialize.
 * @param[in] role Client or server role.
 * @param[in] record_workspace Optional caller-owned record workspace.
 * @param[in] record_workspace_len Record workspace capacity.
 * @param[in] handshake_workspace Optional caller-owned handshake workspace.
 * @param[in] handshake_workspace_len Handshake workspace capacity.
 *
 * @return SUCCESS or a checked binding, workspace or allocation error.
 */
static noxtls_return_t tls13_context_init_internal(tls13_context_t *ctx,
                                                   tls_role_t role,
                                                   uint8_t *record_workspace,
                                                   uint32_t record_workspace_len,
                                                   uint8_t *handshake_workspace,
                                                   uint32_t handshake_workspace_len,
                                                   const tls13_memory_bind_t *bind)
{
    uint8_t use_caller_workspaces = 0U;
    noxtls_return_t rc;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    use_caller_workspaces = ((record_workspace != NULL) || (handshake_workspace != NULL)) ? 1U : 0U;
    if((use_caller_workspaces != 0U) &&
       ((record_workspace == NULL) || (handshake_workspace == NULL))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((use_caller_workspaces != 0U) &&
       ((record_workspace_len < (uint32_t)TLS13_RECORD_WORKSPACE_SIZE) ||
        (handshake_workspace_len < TLS_HANDSHAKE_WORKSPACE_SIZE))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
#if NOXTLS_CONN_MEMORY
    /* Caller memory that a live connection still uses (for example a context initialized
     * again without noxtls_tls13_context_free()) is refused before the context is zeroed,
     * so that connection and its registration stay intact. */
    if((bind != NULL) && (bind->memory != NULL)) {
        rc = noxtls_conn_mem_check_unused(role, bind->profile, bind->memory, bind->handshake);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }
#endif
    /* Start from a fully zeroed context: not every field is assigned below, and the storage
     * may be reused. */
    noxtls_secure_zero(ctx, sizeof(*ctx));
    
    /* TLS 1.3 uses 0x0303 in the record layer */
    rc = NOXTLS_DTLS_BASE_INIT(&ctx->base, role, TLS_VERSION_1_2);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
#if NOXTLS_CONN_MEMORY
    /* Static memory: hs, workspaces and record buffers are slots of the connection block. */
    if(bind == NULL) {
        (void)NOXTLS_DTLS_BASE_FREE(&ctx->base);
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(bind->handshake != NULL) {
        rc = noxtls_conn_mem_bind_split(ctx, bind->profile, bind->memory, bind->memory_len,
                                        bind->handshake, bind->handshake_len);
    } else if(bind->memory != NULL) {
        rc = noxtls_conn_mem_bind(ctx, bind->profile, bind->memory, bind->memory_len, 0U);
    } else {
        rc = noxtls_conn_mem_pool_bind(ctx, role, bind->is_dtls);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)NOXTLS_DTLS_BASE_FREE(&ctx->base);
        return rc;
    }
#else
    (void)bind;
#endif
    if(ctx->hs == NULL) {
        ctx->hs = (tls13_hs_state_t *)NOXTLS_CALLOC(1U, sizeof(tls13_hs_state_t));
    }
    if(ctx->hs == NULL) {
        (void)NOXTLS_DTLS_BASE_FREE(&ctx->base);
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    
#if NOXTLS_FEATURE_DTLS
    ctx->base.retransmit_handshake = tls13_retransmit_handshake;
#endif

    noxtls_secure_zero((ctx->hs->client_random), sizeof(ctx->hs->client_random));
    noxtls_secure_zero((ctx->hs->server_random), sizeof(ctx->hs->server_random));
    noxtls_secure_zero((ctx->hs->client_legacy_session_id), sizeof(ctx->hs->client_legacy_session_id));
    ctx->hs->client_legacy_session_id_len = 0U;
    ctx->cipher_suite = 0U;
#if NOXTLS_CNSA2_TLS13
    ctx->cnsa2_mode = NOXTLS_TLS13_CNSA2_STRICT;
#else
    ctx->cnsa2_mode = NOXTLS_TLS13_CNSA2_DISABLED;
#endif
    ctx->cnsa2_established = 0U;
    ctx->cnsa2_peer_cert_valid = 0U;
    ctx->cnsa2_local_cert_valid = 0U;
    ctx->cnsa2_peer_cv_valid = 0U;
    ctx->cnsa2_local_cv_valid = 0U;
    noxtls_secure_zero((ctx->hs->early_secret), sizeof(ctx->hs->early_secret));
    noxtls_secure_zero((ctx->hs->handshake_secret), sizeof(ctx->hs->handshake_secret));
    noxtls_secure_zero((ctx->hs->master_secret), sizeof(ctx->hs->master_secret));
    ctx->client_seq_num = 0U;
    ctx->server_seq_num = 0U;
    ctx->server_cert = NULL;
    ctx->server_cert_len = 0U;
    ctx->server_cert_chain = NULL;
    ctx->server_cert_chain_len = NULL;
    ctx->server_cert_chain_count = 0U;
    ctx->server_cert_parsed = NULL;
    ctx->hs->handshake_messages = NULL;
    ctx->server_verify_policy = NULL;
    ctx->handshake_messages_len = 0U;
    ctx->hs->client_tls12_downgrade_server_hello = NULL;
    ctx->hs->client_tls12_downgrade_server_hello_len = 0U;
    ctx->handshake_buffer = NULL;
    ctx->handshake_buffer_len = 0U;
    ctx->handshake_buffer_pos = 0U;
    ctx->handshake_encrypted = 0U;
    ctx->hs->awaiting_hrr_client_hello = 0U;
    ctx->sent_hrr = 0U;
    ctx->received_hrr = 0U;

    ctx->hs->hrr_selected_group = 0U;
    ctx->hs->hrr_cipher_suite = 0U;
    ctx->hs->hrr_first_clienthello_ext_order = NULL;
    ctx->hs->hrr_first_clienthello_ext_order_count = 0U;
    ctx->handshake_next_at_record_boundary = 0U;
    ctx->client_handshake_step = (uint8_t)TLS13_CLIENT_HS_STEP_NONE;
    ctx->server_handshake_step = 0U;
    ctx->hs->client_key_shares = NULL;
    ctx->hs->client_key_shares_count = 0U;
    ctx->hs->server_key_share = NULL;
    ctx->hs->ecdhe_ctx = NULL;
    ctx->selected_kex_group = 0U;
    ctx->selected_kex_is_hybrid = 0U;
    ctx->hs->selected_mlkem_param = NOXTLS_MLKEM_NONE;
    ctx->hs->mlkem_client_public_key_len = 0U;
    ctx->hs->mlkem_client_secret_key_len = 0U;
    ctx->hs->mlkem_server_public_key_len = 0U;
    ctx->hs->mlkem_server_secret_key_len = 0U;
    noxtls_secure_zero((ctx->hs->mlkem_client_public_key), sizeof(ctx->hs->mlkem_client_public_key));
    noxtls_secure_zero((ctx->hs->mlkem_client_secret_key), sizeof(ctx->hs->mlkem_client_secret_key));
    noxtls_secure_zero((ctx->hs->mlkem_server_public_key), sizeof(ctx->hs->mlkem_server_public_key));
    noxtls_secure_zero((ctx->hs->mlkem_server_secret_key), sizeof(ctx->hs->mlkem_server_secret_key));
    noxtls_secure_zero((ctx->hs->hybrid_shared_secret), sizeof(ctx->hs->hybrid_shared_secret));
    ctx->hs->hybrid_shared_secret_len = 0U;
    ctx->server_name = NULL;
    ctx->server_name_len = 0U;
    ctx->server_expect_client_sni = NULL;
    ctx->server_expect_sni_fatal = 0U;
#if NOXTLS_TLS13_ACCEPT_TIMING
    noxtls_secure_zero((&ctx->last_accept_timing), (sizeof(ctx->last_accept_timing)));
#endif
    ctx->server_private_rsa = NULL;
    ctx->server_private_ecdsa = NULL;
    ctx->server_ecdsa_matrix_count = 0U;
    noxtls_secure_zero((ctx->server_ecdsa_matrix_certs), sizeof(ctx->server_ecdsa_matrix_certs));
    noxtls_secure_zero((ctx->server_ecdsa_matrix_cert_lens), sizeof(ctx->server_ecdsa_matrix_cert_lens));
    noxtls_secure_zero((ctx->server_ecdsa_matrix_keys), sizeof(ctx->server_ecdsa_matrix_keys));
    noxtls_secure_zero((ctx->hs->server_private_ed25519), sizeof(ctx->hs->server_private_ed25519));
    ctx->server_cert_use_ed25519 = 0U;
    noxtls_secure_zero((ctx->hs->server_private_ed448), sizeof(ctx->hs->server_private_ed448));
    ctx->server_cert_use_ed448 = 0U;
    noxtls_secure_zero((ctx->hs->server_private_mldsa), sizeof(ctx->hs->server_private_mldsa));
    ctx->hs->server_private_mldsa_len = 0U;
    ctx->hs->server_private_mldsa_param = NOXTLS_MLDSA_NONE;
    ctx->server_cert_use_mldsa = 0U;
    noxtls_secure_zero((ctx->hs->server_private_slhdsa), sizeof(ctx->hs->server_private_slhdsa));
    ctx->hs->server_private_slhdsa_len = 0U;
    ctx->hs->server_private_slhdsa_param = NOXTLS_SLHDSA_NONE;
    ctx->server_cert_use_slhdsa = 0U;
    ctx->crypto_provider = NULL;
    ctx->server_private_key_handle = NULL;
    ctx->request_client_auth = 0U;
    ctx->require_client_auth = 0U;
    ctx->force_cert_verify_fail = 0U;
    ctx->client_auth_requested = 0U;
    ctx->hs->cert_request_context_len = 0U;
    ctx->client_cert = NULL;
    ctx->client_cert_len = 0U;
    ctx->client_cert_chain = NULL;
    ctx->client_cert_chain_len = NULL;
    ctx->client_cert_chain_count = 0U;
    ctx->client_cert_parsed = NULL;
    ctx->client_private_rsa = NULL;
    ctx->client_private_ecdsa = NULL;
    noxtls_secure_zero((ctx->hs->client_private_ed25519), sizeof(ctx->hs->client_private_ed25519));
    ctx->client_cert_use_ed25519 = 0U;
    noxtls_secure_zero((ctx->hs->client_private_ed448), sizeof(ctx->hs->client_private_ed448));
    ctx->client_cert_use_ed448 = 0U;
    noxtls_secure_zero((ctx->hs->client_private_mldsa), sizeof(ctx->hs->client_private_mldsa));
    ctx->hs->client_private_mldsa_len = 0U;
    ctx->hs->client_private_mldsa_param = NOXTLS_MLDSA_NONE;
    ctx->client_cert_use_mldsa = 0U;
    noxtls_secure_zero((ctx->hs->client_private_slhdsa), sizeof(ctx->hs->client_private_slhdsa));
    ctx->hs->client_private_slhdsa_len = 0U;
    ctx->hs->client_private_slhdsa_param = NOXTLS_SLHDSA_NONE;
    ctx->client_cert_use_slhdsa = 0U;
    ctx->client_private_key_handle = NULL;
    ctx->prefer_chacha20 = 0U;
    ctx->server_cipher_suites = NULL;
    ctx->server_cipher_suites_count = 0U;
    ctx->client_supported_groups = NULL;
    ctx->client_supported_groups_count = 0U;
    ctx->client_signature_algorithms = NULL;
    ctx->client_signature_algorithms_count = 0U;
    ctx->server_alpn_protocols = NULL;
    ctx->server_alpn_count = 0U;
    ctx->negotiated_alpn_len = 0U;
    noxtls_secure_zero((ctx->negotiated_alpn), sizeof(ctx->negotiated_alpn));
    noxtls_secure_zero((ctx->hs->psk_identity), sizeof(ctx->hs->psk_identity));
    ctx->hs->psk_identity_len = 0U;
    noxtls_secure_zero((ctx->hs->psk_key), sizeof(ctx->hs->psk_key));
    ctx->hs->psk_key_len = 0U;
    ctx->psk_configured = 0U;
    ctx->psk_preferred_mode = TLS13_PSK_KE_MODE_PSK_DHE_KE;
    ctx->psk_in_use = 0U;
    ctx->psk_use_ecdhe = 0U;
    ctx->psk_selected_identity = 0U;

    ctx->ticket_identity_len = 0U;
    ctx->ticket_nonce_len = 0U;
    ctx->resumption_psk_len = 0U;
    ctx->ticket_age_add = 0U;
    ctx->ticket_cipher_suite = 0U;
    ctx->ticket_stored = 0U;
    ctx->pending_app_data = NULL;
    ctx->pending_app_data_off = 0U;
    ctx->pending_app_data_len = 0U;
    ctx->peer_alert_received = 0U;
    ctx->hs->pending_handshake_msg = NULL;
    ctx->hs->pending_handshake_len = 0U;
    noxtls_secure_zero((ctx->ticket_identity), sizeof(ctx->ticket_identity));
    noxtls_secure_zero((ctx->ticket_nonce), sizeof(ctx->ticket_nonce));
    noxtls_secure_zero((ctx->resumption_psk), sizeof(ctx->resumption_psk));
    ctx->early_data_phase = 0U;
    ctx->early_data_accepted = 0U;
    ctx->sent_end_of_early_data = 0U;
    ctx->early_data_sent = 0U;
    ctx->client_offered_early_data = 0U;
    ctx->end_of_early_data_seen = 0U;
    ctx->end_of_early_data_appended = 0U;
    /* SECURITY (NX-B01): 0-RTT early data is opt-in only on servers (default 0). */
    ctx->max_early_data_size = (role == TLS_ROLE_SERVER) ? 0U : 0xFFFFFFFFU;
#if NOXTLS_FEATURE_DTLS
    ctx->peer_connection_id_len = 0U;
    ctx->own_connection_id_len = 0U;
    ctx->base.own_connection_id_len = 0U;
    tls13_dtls_peer_cid_pool_clear(ctx);
    tls13_dtls_own_cid_pool_clear(ctx);
    ctx->cid_request_outstanding = 0U;
    ctx->cid_new_outstanding = 0U;
#endif
    ctx->hs->early_seq_num = 0U;
#if !NOXTLS_CONN_MEMORY
    ctx->record_workspace = NULL;
    ctx->record_workspace_owned = 0U;
    ctx->handshake_workspace = NULL;
    ctx->handshake_workspace_owned = 0U;
#endif

    if(use_caller_workspaces != 0U) {
        ctx->record_workspace = record_workspace;
        ctx->record_workspace_owned = 0U;
        ctx->handshake_workspace = handshake_workspace;
        ctx->handshake_workspace_owned = 0U;
    } else {
        /* No record workspace: TLS 1.3 protects records in place in the record TX buffer and
         * opens them in their receive buffer; DTLS 1.3 allocates one on first use. Static
         * memory has carved the workspace (or, with NOXTLS_STATIC_HS_WORKSPACE_IN_ARENA, a
         * server has none: its builders allocate in the handshake arena). */
#if !NOXTLS_CONN_MEMORY
        if(ctx->handshake_workspace == NULL) {
            ctx->handshake_workspace = (uint8_t*)NOXTLS_MALLOC(TLS_HANDSHAKE_WORKSPACE_SIZE);
            if(ctx->handshake_workspace == NULL) {
                (void)noxtls_free(ctx->hs);
                ctx->hs = NULL;
                (void)NOXTLS_DTLS_BASE_FREE(&ctx->base);
                return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            }
            ctx->handshake_workspace_owned = 1U;
        }
#endif
    }

    /* Zero extensions so noxtls_tls13_context_free can safely call noxtls_tls_extensions_free */
    noxtls_secure_zero((&ctx->hs->client_extensions), (sizeof(ctx->hs->client_extensions)));
    noxtls_secure_zero((&ctx->hs->server_extensions), (sizeof(ctx->hs->server_extensions)));

    ctx->record_size_limit_send = 0U;
    ctx->record_size_limit_recv = 0U;

    noxtls_secure_zero((ctx->channel_binding_first_finished), sizeof(ctx->channel_binding_first_finished));
    ctx->channel_binding_first_finished_len = 0U;

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Initialize with the memory source of this build.
 *
 * Heap builds allocate as before. Static memory builds use @p memory, or a library
 * pool block (NOXTLS_STATIC_CONNECTION_POOL_COUNT) when @p memory is NULL.
 */
static noxtls_return_t tls13_context_init_bound(tls13_context_t *ctx, tls_role_t role,
                                                uint8_t *record_workspace, uint32_t record_workspace_len,
                                                uint8_t *handshake_workspace, uint32_t handshake_workspace_len,
                                                uint8_t is_dtls, uint32_t profile, void *memory, size_t memory_len)
{
    noxtls_return_t rc;
    tls13_memory_bind_t bind;

    bind.profile = profile;
    bind.memory = memory;
    bind.memory_len = memory_len;
    bind.handshake = NULL;
    bind.handshake_len = 0U;
    bind.is_dtls = is_dtls;
#if !NOXTLS_CONN_MEMORY
    if(memory != NULL) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
#endif
    rc = tls13_context_init_internal(ctx, role, record_workspace, record_workspace_len,
                                     handshake_workspace, handshake_workspace_len, &bind);
#if NOXTLS_FEATURE_DTLS
    if((rc == NOXTLS_RETURN_SUCCESS) && (is_dtls != 0U)) {
        ctx->base.base.version = DTLS_VERSION_1_3;
    }
#endif
    return rc;
}

noxtls_return_t noxtls_tls13_context_init(tls13_context_t *ctx, tls_role_t role)
{
    return tls13_context_init_bound(ctx, role, NULL, 0U, NULL, 0U, 0U, NOXTLS_CONN_PROFILE_TLS13_CERT, NULL, 0U);
}

#if NOXTLS_CONN_MEMORY
noxtls_return_t noxtls_tls13_context_init_static(tls13_context_t *ctx, tls_role_t role, uint32_t profile,
                                                 void *memory, size_t memory_len)
{
    if((ctx == NULL) || (memory == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((profile != NOXTLS_CONN_PROFILE_TLS13_PSK) && (profile != NOXTLS_CONN_PROFILE_TLS13_CERT)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    return tls13_context_init_bound(ctx, role, NULL, 0U, NULL, 0U, 0U, profile, memory, memory_len);
}

noxtls_return_t noxtls_dtls13_context_init_static(tls13_context_t *ctx, tls_role_t role, uint32_t profile,
                                                  void *memory, size_t memory_len)
{
    if((ctx == NULL) || (memory == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
#if NOXTLS_FEATURE_DTLS
    if((profile != NOXTLS_CONN_PROFILE_DTLS13_PSK) && (profile != NOXTLS_CONN_PROFILE_DTLS13_CERT)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    return tls13_context_init_bound(ctx, role, NULL, 0U, NULL, 0U, 1U, profile, memory, memory_len);
#else
    (void)role;
    (void)profile;
    (void)memory_len;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/** Shared body of the _split init functions (profile already checked). */
static noxtls_return_t tls13_context_init_split(tls13_context_t *ctx, tls_role_t role, uint32_t profile,
                                                uint8_t is_dtls, void *steady, size_t steady_len,
                                                void *handshake, size_t handshake_len)
{
    noxtls_return_t rc;
    tls13_memory_bind_t bind;

    if((ctx == NULL) || (steady == NULL) || (handshake == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    bind.profile = profile;
    bind.memory = steady;
    bind.memory_len = steady_len;
    bind.handshake = handshake;
    bind.handshake_len = handshake_len;
    bind.is_dtls = is_dtls;
    rc = tls13_context_init_internal(ctx, role, NULL, 0U, NULL, 0U, &bind);
#if NOXTLS_FEATURE_DTLS
    if((rc == NOXTLS_RETURN_SUCCESS) && (is_dtls != 0U)) {
        ctx->base.base.version = DTLS_VERSION_1_3;
    }
#endif
    return rc;
}

noxtls_return_t noxtls_dtls13_context_init_static_record(tls13_context_t *ctx, tls_role_t role, uint32_t profile,
                                                         uint16_t record_max, void *memory, size_t memory_len)
{
    if((ctx == NULL) || (memory == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
#if NOXTLS_FEATURE_DTLS
    if(((profile != NOXTLS_CONN_PROFILE_DTLS13_PSK) && (profile != NOXTLS_CONN_PROFILE_DTLS13_CERT)) ||
       ((uint32_t)record_max < NOXTLS_CONN_RECORD_MIN) || ((uint32_t)record_max > (uint32_t)TLS_MAX_RECORD_SIZE)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    return tls13_context_init_bound(ctx, role, NULL, 0U, NULL, 0U, 1U, NOXTLS_CONN_PROFILE_RECORD(profile, record_max),
                                    memory, memory_len);
#else
    (void)role;
    (void)profile;
    (void)record_max;
    (void)memory_len;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

noxtls_return_t noxtls_dtls13_context_init_static_split_record(tls13_context_t *ctx, tls_role_t role,
                                                               uint32_t profile, uint16_t record_max,
                                                               void *steady, size_t steady_len,
                                                               void *handshake, size_t handshake_len)
{
#if NOXTLS_FEATURE_DTLS
    if(((profile != NOXTLS_CONN_PROFILE_DTLS13_PSK) && (profile != NOXTLS_CONN_PROFILE_DTLS13_CERT)) ||
       ((uint32_t)record_max < NOXTLS_CONN_RECORD_MIN) || ((uint32_t)record_max > (uint32_t)TLS_MAX_RECORD_SIZE)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    return tls13_context_init_split(ctx, role, NOXTLS_CONN_PROFILE_RECORD(profile, record_max), 1U,
                                    steady, steady_len, handshake, handshake_len);
#else
    (void)ctx;
    (void)role;
    (void)profile;
    (void)record_max;
    (void)steady;
    (void)steady_len;
    (void)handshake;
    (void)handshake_len;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

noxtls_return_t noxtls_tls13_context_init_static_split(tls13_context_t *ctx, tls_role_t role, uint32_t profile,
                                                       void *steady, size_t steady_len,
                                                       void *handshake, size_t handshake_len)
{
    if((profile != NOXTLS_CONN_PROFILE_TLS13_PSK) && (profile != NOXTLS_CONN_PROFILE_TLS13_CERT)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    return tls13_context_init_split(ctx, role, profile, 0U, steady, steady_len, handshake, handshake_len);
}

noxtls_return_t noxtls_dtls13_context_init_static_split(tls13_context_t *ctx, tls_role_t role, uint32_t profile,
                                                        void *steady, size_t steady_len,
                                                        void *handshake, size_t handshake_len)
{
#if NOXTLS_FEATURE_DTLS
    if((profile != NOXTLS_CONN_PROFILE_DTLS13_PSK) && (profile != NOXTLS_CONN_PROFILE_DTLS13_CERT)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    return tls13_context_init_split(ctx, role, profile, 1U, steady, steady_len, handshake, handshake_len);
#else
    (void)ctx;
    (void)role;
    (void)profile;
    (void)steady;
    (void)steady_len;
    (void)handshake;
    (void)handshake_len;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}
#endif /* NOXTLS_CONN_MEMORY */

noxtls_return_t noxtls_tls13_session_export(
    const tls13_context_t *ctx, noxtls_tls13_session_t *session)
{
    if((ctx == NULL) || (session == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((ctx->base.base.role != TLS_ROLE_CLIENT) || (ctx->ticket_stored == 0U) ||
       (ctx->ticket_identity_len == 0U) ||
       ((size_t)(ctx->ticket_identity_len) > sizeof(session->ticket_identity)) ||
       ((size_t)(ctx->ticket_nonce_len) > sizeof(session->ticket_nonce)) ||
       (ctx->resumption_psk_len == 0U) ||
       ((size_t)(ctx->resumption_psk_len) > sizeof(session->resumption_psk))) {
        return NOXTLS_RETURN_FAILED;
    }
    noxtls_secure_zero((session), sizeof(*(session)));
    noxtls_copy_u8(session->ticket_identity, sizeof(session->ticket_identity), ctx->ticket_identity, (size_t)(ctx->ticket_identity_len));
    session->ticket_identity_len = ctx->ticket_identity_len;
    noxtls_copy_u8(session->ticket_nonce, sizeof(session->ticket_nonce), ctx->ticket_nonce, (size_t)(ctx->ticket_nonce_len));
    session->ticket_nonce_len = ctx->ticket_nonce_len;
    noxtls_copy_u8(session->resumption_psk, sizeof(session->resumption_psk), ctx->resumption_psk, (size_t)(ctx->resumption_psk_len));
    session->resumption_psk_len = ctx->resumption_psk_len;
    session->ticket_age_add = ctx->ticket_age_add;
    session->ticket_cipher_suite = ctx->ticket_cipher_suite;
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_tls13_session_import(
    tls13_context_t *ctx, const noxtls_tls13_session_t *session)
{
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    uint32_t hash_len = 0U;
    uint32_t key_len = 0U;
    if((ctx == NULL) || (session == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((ctx->base.base.role != TLS_ROLE_CLIENT) || (ctx->base.base.state != TLS_STATE_INIT) ||
       (session->ticket_identity_len == 0U) ||
       ((size_t)(session->ticket_identity_len) > sizeof(ctx->ticket_identity)) ||
       ((size_t)(session->ticket_nonce_len) > sizeof(ctx->ticket_nonce)) ||
       (session->resumption_psk_len == 0U) ||
       ((size_t)(session->resumption_psk_len) > sizeof(ctx->resumption_psk))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    {
        noxtls_return_t cipher_rc = tls13_get_cipher_params(session->ticket_cipher_suite, &hash_algo,
                                                            &hash_len, &key_len);
        if((cipher_rc != NOXTLS_RETURN_SUCCESS) || (session->resumption_psk_len != hash_len)) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
    }
    noxtls_secure_zero((ctx->ticket_identity), sizeof(ctx->ticket_identity));
    noxtls_secure_zero((ctx->ticket_nonce), sizeof(ctx->ticket_nonce));
    noxtls_secure_zero((ctx->resumption_psk), sizeof(ctx->resumption_psk));
    noxtls_copy_u8(ctx->ticket_identity, sizeof(ctx->ticket_identity), session->ticket_identity, (size_t)(session->ticket_identity_len));
    ctx->ticket_identity_len = session->ticket_identity_len;
    noxtls_copy_u8(ctx->ticket_nonce, sizeof(ctx->ticket_nonce), session->ticket_nonce, (size_t)(session->ticket_nonce_len));
    ctx->ticket_nonce_len = session->ticket_nonce_len;
    noxtls_copy_u8(ctx->resumption_psk, sizeof(ctx->resumption_psk), session->resumption_psk, (size_t)(session->resumption_psk_len));
    ctx->resumption_psk_len = session->resumption_psk_len;
    ctx->ticket_age_add = session->ticket_age_add;
    ctx->ticket_cipher_suite = session->ticket_cipher_suite;
    ctx->ticket_stored = 1U;
    (void)hash_algo;
    (void)key_len;
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_tls13_context_init_with_workspaces(tls13_context_t *ctx,
                                                          tls_role_t role,
                                                          uint8_t *record_workspace,
                                                          uint32_t record_workspace_len,
                                                          uint8_t *handshake_workspace,
                                                          uint32_t handshake_workspace_len)
{
    return tls13_context_init_bound(ctx, role, record_workspace, record_workspace_len,
                                    handshake_workspace, handshake_workspace_len,
                                    0U, NOXTLS_CONN_PROFILE_TLS13_CERT, NULL, 0U);
}

/**
 * @brief Set the maximum plaintext record size this endpoint will receive (RFC 8449).
 * @param[in,out] ctx   TLS 1.3 context.
 * @param[in] limit     Maximum plaintext bytes to accept; 0 uses the default (16384).
 */
void noxtls_tls13_set_record_size_limit(tls13_context_t *ctx, uint16_t limit)
{
    if(ctx != NULL) {
        ctx->record_size_limit_recv = limit;
    }
}

noxtls_return_t noxtls_tls13_set_cnsa2_mode(tls13_context_t *ctx, noxtls_tls13_cnsa2_mode_t mode)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->hs == NULL) {
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }
    if((tls13_configured_hqc_group(ctx) != 0U) && (mode != NOXTLS_TLS13_CNSA2_DISABLED)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((ctx->base.base.state != TLS_STATE_INIT) && (ctx->base.base.state != TLS_STATE_CLOSED)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
#if NOXTLS_CNSA2_TLS13
    if(mode != NOXTLS_TLS13_CNSA2_STRICT) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(tls13_cnsa2_crypto_available() == 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    ctx->cnsa2_mode = NOXTLS_TLS13_CNSA2_STRICT;
#else
    if((mode == NOXTLS_TLS13_CNSA2_DISABLED) ||
       (mode == NOXTLS_TLS13_CNSA2_PREFER) ||
       (mode == NOXTLS_TLS13_CNSA2_STRICT)) {
        if((mode != NOXTLS_TLS13_CNSA2_DISABLED) && (tls13_cnsa2_crypto_available() == 0)) {
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
        ctx->cnsa2_mode = mode;
    } else {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
#endif
    ctx->cnsa2_established = 0U;
    ctx->cnsa2_peer_cert_valid = 0U;
    ctx->cnsa2_local_cert_valid = 0U;
    ctx->cnsa2_peer_cv_valid = 0U;
    ctx->cnsa2_local_cv_valid = 0U;
    return NOXTLS_RETURN_SUCCESS;
}

#if NOXTLS_FEATURE_HQC
noxtls_return_t noxtls_tls13_set_hqc_group(tls13_context_t *ctx, uint16_t group)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->hs == NULL) {
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }
    if(ctx->base.base.state != TLS_STATE_INIT) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((group != 0U) && (tls13_cnsa2_enabled(ctx) != 0)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((group != 0U) && (tls13_hqc_group(group) == NULL)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    ctx->hqc_group = group;
    return NOXTLS_RETURN_SUCCESS;
}
#endif

int noxtls_tls13_is_cnsa2(const tls13_context_t *ctx)
{
    return (((ctx != NULL) && (ctx->base.base.state == TLS_STATE_CONNECTED) &&
             (ctx->cnsa2_established != 0U)) ? 1 : 0);
}

void noxtls_tls13_set_prefer_chacha20(tls13_context_t *ctx, int prefer_chacha20)
{
    if(ctx != NULL) {
        ctx->prefer_chacha20 = (prefer_chacha20 != 0) ? 1U : 0U;
    }
}

void noxtls_tls13_set_client_fallback_scsv(tls13_context_t *ctx, int enable)
{
    if(ctx != NULL) {
        ctx->client_send_fallback_scsv = (enable != 0) ? 1U : 0U;
    }
}

/**
 * @brief Replace TLS 1.3 internal workspaces with caller-provided buffers.
 * @param[in,out] ctx                      TLS 1.3 context (after `noxtls_tls13_context_init`).
 * @param[in] record_workspace             Caller-managed record workspace.
 * @param[in] record_workspace_len         Size of @p record_workspace (at least `TLS13_RECORD_WORKSPACE_SIZE`).
 * @param[in] handshake_workspace          Caller-managed handshake workspace.
 * @param[in] handshake_workspace_len      Size of @p handshake_workspace (at least `TLS_HANDSHAKE_WORKSPACE_SIZE`).
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL` or `NOXTLS_RETURN_INVALID_PARAM` on error.
 */
noxtls_return_t tls13_set_workspaces(tls13_context_t *ctx,
                                     uint8_t *record_workspace,
                                     uint32_t record_workspace_len,
                                     uint8_t *handshake_workspace,
                                     uint32_t handshake_workspace_len)
{
    if((ctx == NULL) || (record_workspace == NULL) || (handshake_workspace == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((record_workspace_len < (uint32_t)TLS13_RECORD_WORKSPACE_SIZE) ||
       (handshake_workspace_len < TLS_HANDSHAKE_WORKSPACE_SIZE)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    if((ctx->record_workspace != NULL) && (ctx->record_workspace != record_workspace)) {
        noxtls_secure_zero(ctx->record_workspace, (size_t)TLS13_RECORD_WORKSPACE_SIZE);
        if(ctx->record_workspace_owned != 0U) {
            (void)noxtls_free(ctx->record_workspace);
        }
    }
    if((ctx->handshake_workspace != NULL) && (ctx->handshake_workspace_owned != 0U)) {
        noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE));
        (void)noxtls_free(ctx->handshake_workspace);
    }

    ctx->record_workspace = record_workspace;
    ctx->record_workspace_owned = 0U;
    ctx->handshake_workspace = handshake_workspace;
    ctx->handshake_workspace_owned = 0U;

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Set server RSA private key (`rsa_key_t*`) for CertificateVerify.
 * @param[in,out] ctx      Server context; call before `noxtls_tls13_accept`.
 * @param[in] rsa_key      RSA private key, or NULL to clear.
 */
void noxtls_tls13_set_server_private_rsa(tls13_context_t *ctx, void *rsa_key)
{
    /* The private-key copies live in the handshake-only block (NULL after CONNECTED). */
    if((ctx != NULL) && (ctx->hs != NULL)) {
        ctx->server_private_rsa = rsa_key;
        if(rsa_key != NULL) {
            ctx->server_private_ecdsa = NULL;
            ctx->server_ecdsa_matrix_count = 0U;
            noxtls_secure_zero((ctx->server_ecdsa_matrix_certs), sizeof(ctx->server_ecdsa_matrix_certs));
            noxtls_secure_zero((ctx->server_ecdsa_matrix_cert_lens), sizeof(ctx->server_ecdsa_matrix_cert_lens));
            noxtls_secure_zero((ctx->server_ecdsa_matrix_keys), sizeof(ctx->server_ecdsa_matrix_keys));
            noxtls_secure_zero((ctx->hs->server_private_ed25519), sizeof(ctx->hs->server_private_ed25519));
            ctx->server_cert_use_ed25519 = 0U;
            noxtls_secure_zero((ctx->hs->server_private_ed448), sizeof(ctx->hs->server_private_ed448));
            ctx->server_cert_use_ed448 = 0U;
            ctx->server_cert_use_mldsa = 0U;
            noxtls_secure_zero((ctx->hs->server_private_mldsa), sizeof(ctx->hs->server_private_mldsa));
            ctx->hs->server_private_mldsa_len = 0U;
            ctx->hs->server_private_mldsa_param = NOXTLS_MLDSA_NONE;
            ctx->server_cert_use_slhdsa = 0U;
            noxtls_secure_zero((ctx->hs->server_private_slhdsa), sizeof(ctx->hs->server_private_slhdsa));
            ctx->hs->server_private_slhdsa_len = 0U;
            ctx->hs->server_private_slhdsa_param = NOXTLS_SLHDSA_NONE;
        }
    }
}

/**
 * @brief Set server ECDSA private key (`ecc_key_t*`) for CertificateVerify.
 * @param[in,out] ctx     Server context; call before `noxtls_tls13_accept`.
 * @param[in] ecc_key     ECDSA private key, or NULL to clear.
 */
void noxtls_tls13_set_server_private_ecdsa(tls13_context_t *ctx, void *ecc_key)
{
    /* The private-key copies live in the handshake-only block (NULL after CONNECTED). */
    if((ctx != NULL) && (ctx->hs != NULL)) {
        ctx->server_private_ecdsa = ecc_key;
        if(ecc_key != NULL) {
            ctx->server_private_rsa = NULL;
            ctx->server_ecdsa_matrix_count = 0U;
            noxtls_secure_zero((ctx->server_ecdsa_matrix_certs), sizeof(ctx->server_ecdsa_matrix_certs));
            noxtls_secure_zero((ctx->server_ecdsa_matrix_cert_lens), sizeof(ctx->server_ecdsa_matrix_cert_lens));
            noxtls_secure_zero((ctx->server_ecdsa_matrix_keys), sizeof(ctx->server_ecdsa_matrix_keys));
            noxtls_secure_zero((ctx->hs->server_private_ed25519), sizeof(ctx->hs->server_private_ed25519));
            ctx->server_cert_use_ed25519 = 0U;
            noxtls_secure_zero((ctx->hs->server_private_ed448), sizeof(ctx->hs->server_private_ed448));
            ctx->server_cert_use_ed448 = 0U;
            ctx->server_cert_use_mldsa = 0U;
            noxtls_secure_zero((ctx->hs->server_private_mldsa), sizeof(ctx->hs->server_private_mldsa));
            ctx->hs->server_private_mldsa_len = 0U;
            ctx->hs->server_private_mldsa_param = NOXTLS_MLDSA_NONE;
            ctx->server_cert_use_slhdsa = 0U;
            noxtls_secure_zero((ctx->hs->server_private_slhdsa), sizeof(ctx->hs->server_private_slhdsa));
            ctx->hs->server_private_slhdsa_len = 0U;
            ctx->hs->server_private_slhdsa_param = NOXTLS_SLHDSA_NONE;
        }
    }
}

/**
 * @brief Clear the server ECDSA identity matrix (does not free app-owned keys or certs).
 * @param[in,out] ctx Server context.
 */
void noxtls_tls13_clear_server_ecdsa_identities(tls13_context_t *ctx)
{
    if(ctx == NULL) {
        return;
    }
    ctx->server_ecdsa_matrix_count = 0U;
    noxtls_secure_zero((ctx->server_ecdsa_matrix_certs), sizeof(ctx->server_ecdsa_matrix_certs));
    noxtls_secure_zero((ctx->server_ecdsa_matrix_cert_lens), sizeof(ctx->server_ecdsa_matrix_cert_lens));
    noxtls_secure_zero((ctx->server_ecdsa_matrix_keys), sizeof(ctx->server_ecdsa_matrix_keys));
}

/**
 * @brief Add one ECDSA server identity (DER leaf + `ecc_key_t*`) for matrix selection.
 * @param[in,out] ctx      Server context; call only before `noxtls_tls13_accept`.
 * @param[in] cert_der     DER-encoded leaf certificate (non-owning).
 * @param[in] cert_len     Length of @p cert_der.
 * @param[in] ecc_key      Matching ECDSA private key.
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL` or `NOXTLS_RETURN_INVALID_PARAM` on error.
 */
noxtls_return_t noxtls_tls13_add_server_ecdsa_identity(tls13_context_t *ctx,
                                                       const uint8_t *cert_der,
                                                       uint32_t cert_len,
                                                       void *ecc_key)
{
    uint32_t idx = 0U;

    if((ctx == NULL) || (cert_der == NULL) || (cert_len == 0U) || (ecc_key == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->hs == NULL) {
        /* Handshake-only state released (after CONNECTED) or context not initialized. */
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }
    if(ctx->server_ecdsa_matrix_count >= TLS13_SERVER_ECDSA_MATRIX_MAX) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(ctx->server_private_rsa != NULL) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((ctx->server_cert_use_ed25519 != 0U) || (ctx->server_cert_use_ed448 != 0U) || (ctx->server_cert_use_mldsa != 0U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    idx = ctx->server_ecdsa_matrix_count;
    if(idx == 0U) {
        ctx->server_private_rsa = NULL;
        noxtls_secure_zero((ctx->hs->server_private_ed25519), sizeof(ctx->hs->server_private_ed25519));
        ctx->server_cert_use_ed25519 = 0U;
        noxtls_secure_zero((ctx->hs->server_private_ed448), sizeof(ctx->hs->server_private_ed448));
        ctx->server_cert_use_ed448 = 0U;
        ctx->server_cert_use_mldsa = 0U;
        noxtls_secure_zero((ctx->hs->server_private_mldsa), sizeof(ctx->hs->server_private_mldsa));
        ctx->hs->server_private_mldsa_len = 0U;
        ctx->hs->server_private_mldsa_param = NOXTLS_MLDSA_NONE;
        ctx->server_private_ecdsa = NULL;
    }

    ctx->server_ecdsa_matrix_certs[idx] = cert_der;
    ctx->server_ecdsa_matrix_cert_lens[idx] = cert_len;
    ctx->server_ecdsa_matrix_keys[idx] = ecc_key;
    ctx->server_ecdsa_matrix_count = idx + 1U;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Set server Ed25519 private key seed (32 bytes) for CertificateVerify.
 * @param[in,out] ctx             Server context.
 * @param[in] private_key_32      32-byte private key seed.
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL` on invalid pointers.
 */
noxtls_return_t noxtls_tls13_set_server_private_ed25519(tls13_context_t *ctx, const uint8_t *private_key_32)
{
    if((ctx == NULL) || (private_key_32 == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->hs == NULL) {
        /* Handshake-only state released (after CONNECTED) or context not initialized. */
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }

    noxtls_copy_u8(ctx->hs->server_private_ed25519, sizeof(ctx->hs->server_private_ed25519), private_key_32, 32U);
    ctx->server_cert_use_ed25519 = 1U;
    noxtls_secure_zero((ctx->hs->server_private_ed448), sizeof(ctx->hs->server_private_ed448));
    ctx->server_cert_use_ed448 = 0U;
    ctx->server_private_rsa = NULL;
    ctx->server_private_ecdsa = NULL;
    ctx->server_ecdsa_matrix_count = 0U;
    noxtls_secure_zero((ctx->server_ecdsa_matrix_certs), sizeof(ctx->server_ecdsa_matrix_certs));
    noxtls_secure_zero((ctx->server_ecdsa_matrix_cert_lens), sizeof(ctx->server_ecdsa_matrix_cert_lens));
    noxtls_secure_zero((ctx->server_ecdsa_matrix_keys), sizeof(ctx->server_ecdsa_matrix_keys));
    ctx->server_cert_use_mldsa = 0U;
    noxtls_secure_zero((ctx->hs->server_private_mldsa), sizeof(ctx->hs->server_private_mldsa));
    ctx->hs->server_private_mldsa_len = 0U;
    ctx->hs->server_private_mldsa_param = NOXTLS_MLDSA_NONE;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Set server Ed448 private key seed (57 bytes) for CertificateVerify.
 * @param[in,out] ctx             Server context.
 * @param[in] private_key_57      57-byte private key seed.
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL` or `NOXTLS_RETURN_NOT_SUPPORTED`.
 */
noxtls_return_t noxtls_tls13_set_server_private_ed448(tls13_context_t *ctx, const uint8_t *private_key_57)
{
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
    if((ctx == NULL) || (private_key_57 == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->hs == NULL) {
        /* Handshake-only state released (after CONNECTED) or context not initialized. */
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }

    noxtls_secure_zero((ctx->hs->server_private_ed25519), sizeof(ctx->hs->server_private_ed25519));
    ctx->server_cert_use_ed25519 = 0U;
    noxtls_copy_u8(ctx->hs->server_private_ed448, sizeof(ctx->hs->server_private_ed448), private_key_57, 57U);
    ctx->server_cert_use_ed448 = 1U;
    ctx->server_private_rsa = NULL;
    ctx->server_private_ecdsa = NULL;
    ctx->server_ecdsa_matrix_count = 0U;
    noxtls_secure_zero((ctx->server_ecdsa_matrix_certs), sizeof(ctx->server_ecdsa_matrix_certs));
    noxtls_secure_zero((ctx->server_ecdsa_matrix_cert_lens), sizeof(ctx->server_ecdsa_matrix_cert_lens));
    noxtls_secure_zero((ctx->server_ecdsa_matrix_keys), sizeof(ctx->server_ecdsa_matrix_keys));
    ctx->server_cert_use_mldsa = 0U;
    noxtls_secure_zero((ctx->hs->server_private_mldsa), sizeof(ctx->hs->server_private_mldsa));
    ctx->hs->server_private_mldsa_len = 0U;
    ctx->hs->server_private_mldsa_param = NOXTLS_MLDSA_NONE;
    return NOXTLS_RETURN_SUCCESS;
#else
    (void)private_key_57;
    if(ctx != NULL) {
        ctx->server_cert_use_ed448 = 0U;
    }
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}

/**
 * @brief Set server cipher-suite allowlist (wire IDs). Call before handshake.
 * @param[in,out] ctx    Server context.
 * @param[in] suites     Array of cipher suite identifiers (non-owning).
 * @param[in] count      Number of entries in @p suites.
 */
void noxtls_tls13_set_server_cipher_suites(tls13_context_t *ctx, const uint16_t *suites, uint32_t count)
{
    if(ctx == NULL) {
        return;
    }
    ctx->server_cipher_suites = suites;
    ctx->server_cipher_suites_count = (suites != NULL) ? count : 0U;
}

void noxtls_tls13_set_client_supported_groups(tls13_context_t *ctx, const uint16_t *groups, uint32_t count)
{
    if(ctx == NULL) {
        return;
    }
    ctx->client_supported_groups = groups;
    ctx->client_supported_groups_count = (groups != NULL) ? count : 0U;
}

void noxtls_tls13_set_client_signature_algorithms(tls13_context_t *ctx, const uint16_t *algorithms, uint32_t count)
{
    if(ctx == NULL) {
        return;
    }
    ctx->client_signature_algorithms = algorithms;
    ctx->client_signature_algorithms_count = (algorithms != NULL) ? count : 0U;
}

/**
 * @brief Set supported ALPN protocol names for the server (non-owning).
 * @param[in,out] ctx       Server context.
 * @param[in] protocols     NULL-terminated protocol name pointers.
 * @param[in] count         Number of protocols.
 */
void noxtls_tls13_set_server_alpn_protocols(tls13_context_t *ctx, const uint8_t **protocols, uint32_t count)
{
    if(ctx == NULL) {
        return;
    }
    ctx->server_alpn_protocols = protocols;
    ctx->server_alpn_count = (protocols != NULL) ? count : 0U;
}

/**
 * @brief Require ClientHello SNI to match an expected DNS hostname (RFC 6066).
 * @param[in,out] ctx              Server context.
 * @param[in] ascii_hostname       Expected host name, or NULL to disable checking.
 * @param[in] mismatch_fatal       Non-zero to send fatal alert on mismatch.
 */
void noxtls_tls13_set_server_expected_client_sni(tls13_context_t *ctx, const uint8_t *ascii_hostname, int mismatch_fatal)
{
    if(ctx == NULL) {
        return;
    }
    ctx->server_expect_client_sni = ascii_hostname;
    ctx->server_expect_sni_fatal = (mismatch_fatal != 0) ? 1U : 0U;
}

/**
 * @brief Set optional intermediate server certificate chain (DER, non-owning).
 * @param[in,out] ctx         Server context.
 * @param[in] certs           Array of DER certificate pointers.
 * @param[in] cert_lens       Parallel array of certificate lengths.
 * @param[in] cert_count      Number of intermediate certificates.
 */
void noxtls_tls13_set_server_certificate_chain(tls13_context_t *ctx,
                                               const uint8_t **certs,
                                               const uint32_t *cert_lens,
                                               uint32_t cert_count)
{
    if(ctx == NULL) {
        return;
    }
    ctx->server_cert_chain = certs;
    ctx->server_cert_chain_len = cert_lens;
    ctx->server_cert_chain_count = ((certs != NULL) && (cert_lens != NULL)) ? cert_count : 0U;
}

noxtls_return_t noxtls_tls13_set_client_certificate_chain(tls13_context_t *ctx,
                                                          const uint8_t **certs,
                                                          const uint32_t *cert_lens,
                                                          uint32_t cert_count)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if((ctx->hs == NULL) || ((ctx->base.base.state != TLS_STATE_INIT) && (ctx->base.base.state != TLS_STATE_CLOSED))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((cert_count > 0U) && ((certs == NULL) || (cert_lens == NULL))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    for(uint32_t i = 0U; i < cert_count; i += 1U) {
        if((certs[i] == NULL) || (cert_lens[i] == 0U) || (cert_lens[i] > 0xFFFFFFU)) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
    }
    ctx->client_cert_chain = certs;
    ctx->client_cert_chain_len = cert_lens;
    ctx->client_cert_chain_count = cert_count;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Set optional CRL list for TLS 1.3 peer certificate verification.
 * @param[in,out] ctx  TLS 1.3 context.
 * @param[in] crl      Parsed CRL list head, or NULL to disable CRL checks.
 */
void noxtls_tls13_set_verify_crl(tls13_context_t *ctx, const noxtls_x509_crl_t *crl)
{
    if(ctx != NULL) {
        ctx->verify_crl = crl;
    }
}

/** @copydoc noxtls_tls13_set_client_verify_policy */
void noxtls_tls13_set_client_verify_policy(tls13_context_t *ctx,
    const struct noxtls_x509_verify_policy *policy)
{
    if(ctx != NULL) {
        ctx->client_verify_policy = policy;
    }
}

/** @copydoc noxtls_tls13_set_client_chain_verify_disabled */
void noxtls_tls13_set_client_chain_verify_disabled(tls13_context_t *ctx, int disable)
{
    if(ctx != NULL) {
        ctx->client_chain_verify_disabled = (disable != 0) ? 1U : 0U;
    }
}

/** @copydoc noxtls_tls13_set_server_verify_policy */
void noxtls_tls13_set_server_verify_policy(tls13_context_t *ctx,
    const struct noxtls_x509_verify_policy *policy)
{
    if(ctx != NULL) {
        ctx->server_verify_policy = policy;
    }
}

/**
 * @brief Set optional crypto provider and server key handle for server CertificateVerify.
 * @param[in,out] ctx TLS 1.3 context.
 * @param[in] provider Crypto provider, or NULL to clear.
 * @param[in] server_key_handle Provider handle for the server private key.
 */
void noxtls_tls13_set_crypto_provider_server(tls13_context_t *ctx, const noxtls_crypto_provider_t *provider, noxtls_crypto_key_handle_t server_key_handle)
{
    if(ctx != NULL) {
        ctx->crypto_provider = provider;
        ctx->server_private_key_handle = server_key_handle;
    }
}

#if NOXTLS_FEATURE_ML_DSA
/**
 * @brief Set server ML-DSA private key for CertificateVerify.
 * @param[in,out] ctx          Server context.
 * @param[in] param            ML-DSA parameter set (e.g. ML-DSA-65).
 * @param[in] private_key      Secret key bytes of length `noxtls_mldsa_secret_key_len(param)`.
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL`, `NOXTLS_RETURN_INVALID_PARAM`, or `NOXTLS_RETURN_NOT_SUPPORTED`.
 */
noxtls_return_t noxtls_tls13_set_server_private_mldsa(tls13_context_t *ctx, noxtls_mldsa_param_t param, const uint8_t *private_key)
{
#if NOXTLS_FEATURE_ML_DSA
    uint32_t sk_len = 0U;
    if((ctx == NULL) || (private_key == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->hs == NULL) {
        /* Handshake-only state released (after CONNECTED) or context not initialized. */
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }
    sk_len = noxtls_mldsa_secret_key_len(param);
    if((sk_len == 0U) || (size_t)(sk_len) > sizeof(ctx->hs->server_private_mldsa)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    noxtls_secure_zero((ctx->hs->server_private_mldsa), sizeof(ctx->hs->server_private_mldsa));
    noxtls_copy_u8(ctx->hs->server_private_mldsa, (size_t)sk_len, private_key, (size_t)sk_len);
    ctx->hs->server_private_mldsa_len = sk_len;
    ctx->hs->server_private_mldsa_param = param;
    ctx->server_cert_use_mldsa = 1U;
    ctx->server_private_rsa = NULL;
    ctx->server_private_ecdsa = NULL;
    ctx->server_ecdsa_matrix_count = 0U;
    noxtls_secure_zero((ctx->server_ecdsa_matrix_certs), sizeof(ctx->server_ecdsa_matrix_certs));
    noxtls_secure_zero((ctx->server_ecdsa_matrix_cert_lens), sizeof(ctx->server_ecdsa_matrix_cert_lens));
    noxtls_secure_zero((ctx->server_ecdsa_matrix_keys), sizeof(ctx->server_ecdsa_matrix_keys));
    noxtls_secure_zero((ctx->hs->server_private_ed25519), sizeof(ctx->hs->server_private_ed25519));
    ctx->server_cert_use_ed25519 = 0U;
    noxtls_secure_zero((ctx->hs->server_private_ed448), sizeof(ctx->hs->server_private_ed448));
    ctx->server_cert_use_ed448 = 0U;
    noxtls_secure_zero((ctx->hs->server_private_slhdsa), sizeof(ctx->hs->server_private_slhdsa));
    ctx->hs->server_private_slhdsa_len = 0U;
    ctx->hs->server_private_slhdsa_param = NOXTLS_SLHDSA_NONE;
    ctx->server_cert_use_slhdsa = 0U;
    return NOXTLS_RETURN_SUCCESS;
#else
    (void)ctx;
    (void)param;
    (void)private_key;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}
#endif /* NOXTLS_FEATURE_ML_DSA */

#if NOXTLS_FEATURE_SLH_DSA
/**
 * @brief Set server SLH-DSA private key for CertificateVerify.
 * @param[in,out] ctx          Server context.
 * @param[in] param            SLH-DSA parameter set.
 * @param[in] private_key      Secret key bytes of length `noxtls_slhdsa_secret_key_len(param)`.
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL`, `NOXTLS_RETURN_INVALID_PARAM`, or `NOXTLS_RETURN_NOT_SUPPORTED`.
 */
noxtls_return_t noxtls_tls13_set_server_private_slhdsa(tls13_context_t *ctx,
                                                       noxtls_slhdsa_param_t param,
                                                       const uint8_t *private_key)
{
#if NOXTLS_FEATURE_SLH_DSA
    uint32_t sk_len = 0U;

    if((ctx == NULL) || (private_key == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->hs == NULL) {
        /* Handshake-only state released (after CONNECTED) or context not initialized. */
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }
    sk_len = noxtls_slhdsa_secret_key_len(param);
    if((sk_len == 0U) || (size_t)(sk_len) > sizeof(ctx->hs->server_private_slhdsa)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    noxtls_secure_zero((ctx->hs->server_private_slhdsa), sizeof(ctx->hs->server_private_slhdsa));
    noxtls_copy_u8(ctx->hs->server_private_slhdsa, (size_t)sk_len, private_key, (size_t)sk_len);
    ctx->hs->server_private_slhdsa_len = sk_len;
    ctx->hs->server_private_slhdsa_param = param;
    ctx->server_cert_use_slhdsa = 1U;
    ctx->server_private_rsa = NULL;
    ctx->server_private_ecdsa = NULL;
    ctx->server_ecdsa_matrix_count = 0U;
    noxtls_secure_zero((ctx->server_ecdsa_matrix_certs), sizeof(ctx->server_ecdsa_matrix_certs));
    noxtls_secure_zero((ctx->server_ecdsa_matrix_cert_lens), sizeof(ctx->server_ecdsa_matrix_cert_lens));
    noxtls_secure_zero((ctx->server_ecdsa_matrix_keys), sizeof(ctx->server_ecdsa_matrix_keys));
    noxtls_secure_zero((ctx->hs->server_private_ed25519), sizeof(ctx->hs->server_private_ed25519));
    ctx->server_cert_use_ed25519 = 0U;
    noxtls_secure_zero((ctx->hs->server_private_ed448), sizeof(ctx->hs->server_private_ed448));
    ctx->server_cert_use_ed448 = 0U;
    noxtls_secure_zero((ctx->hs->server_private_mldsa), sizeof(ctx->hs->server_private_mldsa));
    ctx->hs->server_private_mldsa_len = 0U;
    ctx->hs->server_private_mldsa_param = NOXTLS_MLDSA_NONE;
    ctx->server_cert_use_mldsa = 0U;
    return NOXTLS_RETURN_SUCCESS;
#else
    (void)ctx;
    (void)param;
    (void)private_key;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}
#endif /* NOXTLS_FEATURE_SLH_DSA */

#if NOXTLS_FEATURE_FALCON
/**
 * @brief Server: set Falcon private key for CertificateVerify.
 * @param[in,out] ctx          Server context.
 * @param[in] param            Falcon parameter set.
 * @param[in] private_key      Secret key bytes of length `noxtls_falcon_secret_key_len(param)`.
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL`, `NOXTLS_RETURN_INVALID_PARAM`, or `NOXTLS_RETURN_NOT_SUPPORTED`.
 */
noxtls_return_t noxtls_tls13_set_server_private_falcon(tls13_context_t *ctx,
                                                       noxtls_falcon_param_t param,
                                                       const uint8_t *private_key)
{
#if NOXTLS_FEATURE_FALCON
    uint32_t sk_len = 0U;
    if((ctx == NULL) || (private_key == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->hs == NULL) {
        /* Handshake-only state released (after CONNECTED) or context not initialized. */
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }
    sk_len = noxtls_falcon_secret_key_len(param);
    if((sk_len == 0U) || (size_t)(sk_len) > sizeof(ctx->hs->server_private_falcon)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    noxtls_secure_zero((ctx->hs->server_private_falcon), sizeof(ctx->hs->server_private_falcon));
    noxtls_copy_u8(ctx->hs->server_private_falcon, (size_t)sk_len, private_key, (size_t)sk_len);
    ctx->hs->server_private_falcon_len = sk_len;
    ctx->hs->server_private_falcon_param = param;
    ctx->server_cert_use_falcon = 1U;
    ctx->server_private_rsa = NULL;
    ctx->server_private_ecdsa = NULL;
    ctx->server_ecdsa_matrix_count = 0U;
    noxtls_secure_zero((ctx->server_ecdsa_matrix_certs), sizeof(ctx->server_ecdsa_matrix_certs));
    noxtls_secure_zero((ctx->server_ecdsa_matrix_cert_lens), sizeof(ctx->server_ecdsa_matrix_cert_lens));
    noxtls_secure_zero((ctx->server_ecdsa_matrix_keys), sizeof(ctx->server_ecdsa_matrix_keys));
    noxtls_secure_zero((ctx->hs->server_private_ed25519), sizeof(ctx->hs->server_private_ed25519));
    ctx->server_cert_use_ed25519 = 0U;
    noxtls_secure_zero((ctx->hs->server_private_ed448), sizeof(ctx->hs->server_private_ed448));
    ctx->server_cert_use_ed448 = 0U;
    noxtls_secure_zero((ctx->hs->server_private_mldsa), sizeof(ctx->hs->server_private_mldsa));
    ctx->hs->server_private_mldsa_len = 0U;
    ctx->hs->server_private_mldsa_param = NOXTLS_MLDSA_NONE;
    ctx->server_cert_use_mldsa = 0U;
    noxtls_secure_zero((ctx->hs->server_private_slhdsa), sizeof(ctx->hs->server_private_slhdsa));
    ctx->hs->server_private_slhdsa_len = 0U;
    ctx->hs->server_private_slhdsa_param = NOXTLS_SLHDSA_NONE;
    ctx->server_cert_use_slhdsa = 0U;
    return NOXTLS_RETURN_SUCCESS;
#else
    (void)ctx;
    (void)param;
    (void)private_key;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}
#endif /* NOXTLS_FEATURE_FALCON */

/**
 * @brief Server: request a client certificate (mutual TLS). Call before `noxtls_tls13_accept`.
 * @param[in,out] ctx      Server context.
 * @param[in] request      Non-zero to send CertificateRequest.
 */
void noxtls_tls13_request_client_auth(tls13_context_t *ctx, int request)
{
#if !NOXTLS_TLS13_PEER_CERTIFICATES
    /* PSK-only build: never send CertificateRequest. */
    (void)request;
    if(ctx != NULL) {
        ctx->request_client_auth = 0U;
        ctx->require_client_auth = 0U;
    }
#else
    if(ctx != NULL) {
        ctx->request_client_auth = (request != 0) ? 1U : 0U;
        if(request == 0) {
            ctx->require_client_auth = 0U;
        }
    }
#endif
}

/**
 * @brief Server: require a client certificate (implies request). Missing cert yields `certificate_required`.
 * @param[in,out] ctx      Server context.
 * @param[in] require      Non-zero to require client authentication.
 */
void noxtls_tls13_require_client_auth(tls13_context_t *ctx, int require)
{
#if !NOXTLS_TLS13_PEER_CERTIFICATES
    /* PSK-only build: never send CertificateRequest. */
    (void)require;
    if(ctx != NULL) {
        ctx->request_client_auth = 0U;
        ctx->require_client_auth = 0U;
    }
#else
    if(ctx != NULL) {
        ctx->require_client_auth = (require != 0) ? 1U : 0U;
        if(require != 0) {
            /* Requiring a client cert implies requesting one in handshake. */
            ctx->request_client_auth = 1U;
        }
    }
#endif
}

void noxtls_tls13_set_force_cert_verify_fail(tls13_context_t *ctx, int enable)
{
    if(ctx != NULL) {
        ctx->force_cert_verify_fail = (enable != 0) ? 1U : 0U;
    }
}

/**
 * @brief Client: set DER certificate and RSA private key for mutual TLS.
 * @param[in,out] ctx      Client context; call before `noxtls_tls13_connect`.
 * @param[in] cert_der     Client certificate (DER); copied into context.
 * @param[in] cert_len     Length of @p cert_der.
 * @param[in] rsa_key      `rsa_key_t*` private key.
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL` or memory error otherwise.
 */
noxtls_return_t noxtls_tls13_set_client_cert(tls13_context_t *ctx, const uint8_t *cert_der, uint32_t cert_len, void *rsa_key)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->hs == NULL) {
        /* Handshake-only state released (after CONNECTED) or context not initialized. */
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }
    if((cert_der == NULL) || (cert_len == 0U) || (rsa_key == NULL)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(ctx->client_cert != NULL) {
        (void)noxtls_free(ctx->client_cert);
        ctx->client_cert = NULL;
    }
    ctx->client_cert_len = 0U;
    ctx->client_cert = tls13_conn_malloc(ctx, cert_len);
    if(ctx->client_cert == NULL) {
        return NOXTLS_RETURN_FAILED;
    }
    noxtls_copy_u8(ctx->client_cert, (size_t)cert_len, cert_der, (size_t)cert_len);
    ctx->client_cert_len = cert_len;
    ctx->client_private_rsa = rsa_key;
    ctx->client_private_ecdsa = NULL;
    ctx->client_cert_use_ed25519 = 0U;
    noxtls_secure_zero((ctx->hs->client_private_ed25519), sizeof(ctx->hs->client_private_ed25519));
    noxtls_secure_zero((ctx->hs->client_private_ed448), sizeof(ctx->hs->client_private_ed448));
    ctx->client_cert_use_ed448 = 0U;
    noxtls_secure_zero((ctx->hs->client_private_mldsa), sizeof(ctx->hs->client_private_mldsa));
    ctx->hs->client_private_mldsa_len = 0U;
    ctx->hs->client_private_mldsa_param = NOXTLS_MLDSA_NONE;
    ctx->client_cert_use_mldsa = 0U;
    noxtls_secure_zero((ctx->hs->client_private_slhdsa), sizeof(ctx->hs->client_private_slhdsa));
    ctx->hs->client_private_slhdsa_len = 0U;
    ctx->hs->client_private_slhdsa_param = NOXTLS_SLHDSA_NONE;
    ctx->client_cert_use_slhdsa = 0U;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Client: set DER certificate and ECDSA private key (`ecc_key_t*`) for mutual TLS.
 * @param[in,out] ctx      Client context.
 * @param[in] cert_der     Client certificate (DER); copied into context.
 * @param[in] cert_len     Length of @p cert_der.
 * @param[in] ecc_key      ECDSA private key.
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL` or memory error otherwise.
 */
noxtls_return_t noxtls_tls13_set_client_cert_ecdsa(tls13_context_t *ctx, const uint8_t *cert_der, uint32_t cert_len, void *ecc_key)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->hs == NULL) {
        /* Handshake-only state released (after CONNECTED) or context not initialized. */
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }
    if((cert_der == NULL) || (cert_len == 0U) || (ecc_key == NULL)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(ctx->client_cert != NULL) {
        (void)noxtls_free(ctx->client_cert);
        ctx->client_cert = NULL;
    }
    ctx->client_cert_len = 0U;
    ctx->client_cert = tls13_conn_malloc(ctx, cert_len);
    if(ctx->client_cert == NULL) {
        return NOXTLS_RETURN_FAILED;
    }
    noxtls_copy_u8(ctx->client_cert, (size_t)cert_len, cert_der, (size_t)cert_len);
    ctx->client_cert_len = cert_len;
    ctx->client_private_rsa = NULL;
    ctx->client_private_ecdsa = ecc_key;
    ctx->client_cert_use_ed25519 = 0U;
    noxtls_secure_zero((ctx->hs->client_private_ed25519), sizeof(ctx->hs->client_private_ed25519));
    noxtls_secure_zero((ctx->hs->client_private_ed448), sizeof(ctx->hs->client_private_ed448));
    ctx->client_cert_use_ed448 = 0U;
    noxtls_secure_zero((ctx->hs->client_private_mldsa), sizeof(ctx->hs->client_private_mldsa));
    ctx->hs->client_private_mldsa_len = 0U;
    ctx->hs->client_private_mldsa_param = NOXTLS_MLDSA_NONE;
    ctx->client_cert_use_mldsa = 0U;
    noxtls_secure_zero((ctx->hs->client_private_slhdsa), sizeof(ctx->hs->client_private_slhdsa));
    ctx->hs->client_private_slhdsa_len = 0U;
    ctx->hs->client_private_slhdsa_param = NOXTLS_SLHDSA_NONE;
    ctx->client_cert_use_slhdsa = 0U;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Client: set DER certificate and Ed25519 private key seed for mutual TLS.
 * @param[in,out] ctx              Client context.
 * @param[in] cert_der             Client certificate (DER); copied into context.
 * @param[in] cert_len             Length of @p cert_der.
 * @param[in] private_key_32       32-byte Ed25519 private key seed.
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL` or memory error otherwise.
 */
noxtls_return_t noxtls_tls13_set_client_cert_ed25519(tls13_context_t *ctx, const uint8_t *cert_der, uint32_t cert_len, const uint8_t *private_key_32)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->hs == NULL) {
        /* Handshake-only state released (after CONNECTED) or context not initialized. */
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }
    if((cert_der == NULL) || (cert_len == 0U) || (private_key_32 == NULL)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(ctx->client_cert != NULL) {
        (void)noxtls_free(ctx->client_cert);
        ctx->client_cert = NULL;
    }
    ctx->client_cert_len = 0U;
    ctx->client_cert = tls13_conn_malloc(ctx, cert_len);
    if(ctx->client_cert == NULL) {
        return NOXTLS_RETURN_FAILED;
    }
    noxtls_copy_u8(ctx->client_cert, (size_t)cert_len, cert_der, (size_t)cert_len);
    ctx->client_cert_len = cert_len;
    ctx->client_private_rsa = NULL;
    ctx->client_private_ecdsa = NULL;
    noxtls_copy_u8(ctx->hs->client_private_ed25519, sizeof(ctx->hs->client_private_ed25519), private_key_32, 32U);
    ctx->client_cert_use_ed25519 = 1U;
    noxtls_secure_zero((ctx->hs->client_private_ed448), sizeof(ctx->hs->client_private_ed448));
    ctx->client_cert_use_ed448 = 0U;
    noxtls_secure_zero((ctx->hs->client_private_mldsa), sizeof(ctx->hs->client_private_mldsa));
    ctx->hs->client_private_mldsa_len = 0U;
    ctx->hs->client_private_mldsa_param = NOXTLS_MLDSA_NONE;
    ctx->client_cert_use_mldsa = 0U;
    noxtls_secure_zero((ctx->hs->client_private_slhdsa), sizeof(ctx->hs->client_private_slhdsa));
    ctx->hs->client_private_slhdsa_len = 0U;
    ctx->hs->client_private_slhdsa_param = NOXTLS_SLHDSA_NONE;
    ctx->client_cert_use_slhdsa = 0U;
    return NOXTLS_RETURN_SUCCESS;
}

#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
/**
 * @brief Client: set DER certificate and Ed448 private key seed for mutual TLS.
 * @param[in,out] ctx              Client context.
 * @param[in] cert_der             Client certificate (DER); copied into context.
 * @param[in] cert_len             Length of @p cert_der.
 * @param[in] private_key_57       57-byte Ed448 private key seed.
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL` or memory error otherwise.
 */
noxtls_return_t noxtls_tls13_set_client_cert_ed448(tls13_context_t *ctx, const uint8_t *cert_der, uint32_t cert_len, const uint8_t *private_key_57)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->hs == NULL) {
        /* Handshake-only state released (after CONNECTED) or context not initialized. */
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }
    if((cert_der == NULL) || (cert_len == 0U) || (private_key_57 == NULL)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(ctx->client_cert != NULL) {
        (void)noxtls_free(ctx->client_cert);
        ctx->client_cert = NULL;
    }
    ctx->client_cert_len = 0U;
    ctx->client_cert = tls13_conn_malloc(ctx, cert_len);
    if(ctx->client_cert == NULL) {
        return NOXTLS_RETURN_FAILED;
    }
    noxtls_copy_u8(ctx->client_cert, (size_t)cert_len, cert_der, (size_t)cert_len);
    ctx->client_cert_len = cert_len;
    ctx->client_private_rsa = NULL;
    ctx->client_private_ecdsa = NULL;
    ctx->client_cert_use_ed25519 = 0U;
    noxtls_secure_zero((ctx->hs->client_private_ed25519), sizeof(ctx->hs->client_private_ed25519));
    noxtls_copy_u8(ctx->hs->client_private_ed448, sizeof(ctx->hs->client_private_ed448), private_key_57, 57U);
    ctx->client_cert_use_ed448 = 1U;
    noxtls_secure_zero((ctx->hs->client_private_mldsa), sizeof(ctx->hs->client_private_mldsa));
    ctx->hs->client_private_mldsa_len = 0U;
    ctx->hs->client_private_mldsa_param = NOXTLS_MLDSA_NONE;
    ctx->client_cert_use_mldsa = 0U;
    noxtls_secure_zero((ctx->hs->client_private_slhdsa), sizeof(ctx->hs->client_private_slhdsa));
    ctx->hs->client_private_slhdsa_len = 0U;
    ctx->hs->client_private_slhdsa_param = NOXTLS_SLHDSA_NONE;
    ctx->client_cert_use_slhdsa = 0U;
    return NOXTLS_RETURN_SUCCESS;
}
#else
/**
 * @brief Client: set DER certificate and Ed448 private key seed for mutual TLS.
 * @param[in,out] ctx              Client context.
 * @param[in] cert_der             Client certificate (DER); copied into context.
 * @param[in] cert_len             Length of @p cert_der.
 * @param[in] private_key_57       57-byte Ed448 private key seed.
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NOT_SUPPORTED`.
 */
noxtls_return_t noxtls_tls13_set_client_cert_ed448(tls13_context_t *ctx, const uint8_t *cert_der, uint32_t cert_len, const uint8_t *private_key_57)
{
    (void)cert_der;
    (void)cert_len;
    (void)private_key_57;
    if(ctx != NULL) {
        ctx->client_cert_use_ed448 = 0U;
    }
    return NOXTLS_RETURN_NOT_SUPPORTED;
}
#endif

#if NOXTLS_FEATURE_ML_DSA
/**
 * @brief Client: set DER certificate and ML-DSA private key for mutual TLS.
 * @param[in,out] ctx          Client context.
 * @param[in] cert_der         Client certificate (DER); copied into context.
 * @param[in] cert_len         Length of @p cert_der.
 * @param[in] param            ML-DSA parameter set.
 * @param[in] private_key      ML-DSA secret key bytes.
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL`, `NOXTLS_RETURN_INVALID_PARAM`, or `NOXTLS_RETURN_NOT_SUPPORTED`.
 */
noxtls_return_t tls13_set_client_cert_mldsa(tls13_context_t *ctx, const uint8_t *cert_der, uint32_t cert_len,
                                            noxtls_mldsa_param_t param, /* NOLINT(bugprone-easily-swappable-parameters): public API preserves cert+param+key tuple. */
                                            const uint8_t *private_key)
{
#if NOXTLS_FEATURE_ML_DSA
    uint32_t sk_len = noxtls_mldsa_secret_key_len(param);
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->hs == NULL) {
        /* Handshake-only state released (after CONNECTED) or context not initialized. */
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }
    if((cert_der == NULL) || (cert_len == 0U) || (private_key == NULL) || (sk_len == 0U) || (size_t)(sk_len) > sizeof(ctx->hs->client_private_mldsa)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(ctx->client_cert != NULL) {
        (void)noxtls_free(ctx->client_cert);
        ctx->client_cert = NULL;
    }
    ctx->client_cert_len = 0U;
    ctx->client_cert = tls13_conn_malloc(ctx, cert_len);
    if(ctx->client_cert == NULL) {
        return NOXTLS_RETURN_FAILED;
    }
    noxtls_copy_u8(ctx->client_cert, (size_t)cert_len, cert_der, (size_t)cert_len);
    ctx->client_cert_len = cert_len;
    ctx->client_private_rsa = NULL;
    ctx->client_private_ecdsa = NULL;
    noxtls_secure_zero((ctx->hs->client_private_ed25519), sizeof(ctx->hs->client_private_ed25519));
    ctx->client_cert_use_ed25519 = 0U;
    noxtls_secure_zero((ctx->hs->client_private_ed448), sizeof(ctx->hs->client_private_ed448));
    ctx->client_cert_use_ed448 = 0U;
    noxtls_secure_zero((ctx->hs->client_private_mldsa), sizeof(ctx->hs->client_private_mldsa));
    noxtls_copy_u8(ctx->hs->client_private_mldsa, (size_t)sk_len, private_key, (size_t)sk_len);
    ctx->hs->client_private_mldsa_len = sk_len;
    ctx->hs->client_private_mldsa_param = param;
    ctx->client_cert_use_mldsa = 1U;
    noxtls_secure_zero((ctx->hs->client_private_slhdsa), sizeof(ctx->hs->client_private_slhdsa));
    ctx->hs->client_private_slhdsa_len = 0U;
    ctx->hs->client_private_slhdsa_param = NOXTLS_SLHDSA_NONE;
    ctx->client_cert_use_slhdsa = 0U;
    return NOXTLS_RETURN_SUCCESS;
#else
    (void)ctx;
    (void)cert_der;
    (void)cert_len;
    (void)param;
    (void)private_key;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}
#endif /* NOXTLS_FEATURE_ML_DSA */

#if NOXTLS_FEATURE_SLH_DSA
/**
 * @brief Client: set DER certificate and SLH-DSA private key for mutual TLS.
 * @param[in,out] ctx          Client context.
 * @param[in] cert_der         Client certificate (DER); copied into context.
 * @param[in] cert_len         Length of @p cert_der.
 * @param[in] param            SLH-DSA parameter set.
 * @param[in] private_key      SLH-DSA secret key bytes.
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL`, `NOXTLS_RETURN_INVALID_PARAM`, or `NOXTLS_RETURN_NOT_SUPPORTED`.
 */
noxtls_return_t tls13_set_client_cert_slhdsa(tls13_context_t *ctx,
                                             const uint8_t *cert_der,
                                             uint32_t cert_len,
                                             noxtls_slhdsa_param_t param, /* NOLINT(bugprone-easily-swappable-parameters): public API preserves cert+param+key tuple. */
                                             const uint8_t *private_key)
{
#if NOXTLS_FEATURE_SLH_DSA
    uint32_t sk_len = noxtls_slhdsa_secret_key_len(param);

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->hs == NULL) {
        /* Handshake-only state released (after CONNECTED) or context not initialized. */
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }
    if(cert_der == NULL || cert_len == 0U || private_key == NULL ||
       sk_len == 0U || (size_t)(sk_len) > sizeof(ctx->hs->client_private_slhdsa)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(ctx->client_cert != NULL) {
        (void)noxtls_free(ctx->client_cert);
        ctx->client_cert = NULL;
    }
    ctx->client_cert_len = 0U;
    ctx->client_cert = tls13_conn_malloc(ctx, cert_len);
    if(ctx->client_cert == NULL) {
        return NOXTLS_RETURN_FAILED;
    }
    noxtls_copy_u8(ctx->client_cert, (size_t)cert_len, cert_der, (size_t)cert_len);
    ctx->client_cert_len = cert_len;
    ctx->client_private_rsa = NULL;
    ctx->client_private_ecdsa = NULL;
    noxtls_secure_zero((ctx->hs->client_private_ed25519), sizeof(ctx->hs->client_private_ed25519));
    ctx->client_cert_use_ed25519 = 0U;
    noxtls_secure_zero((ctx->hs->client_private_ed448), sizeof(ctx->hs->client_private_ed448));
    ctx->client_cert_use_ed448 = 0U;
    noxtls_secure_zero((ctx->hs->client_private_mldsa), sizeof(ctx->hs->client_private_mldsa));
    ctx->hs->client_private_mldsa_len = 0U;
    ctx->hs->client_private_mldsa_param = NOXTLS_MLDSA_NONE;
    ctx->client_cert_use_mldsa = 0U;
    noxtls_secure_zero((ctx->hs->client_private_slhdsa), sizeof(ctx->hs->client_private_slhdsa));
    noxtls_copy_u8(ctx->hs->client_private_slhdsa, (size_t)sk_len, private_key, (size_t)sk_len);
    ctx->hs->client_private_slhdsa_len = sk_len;
    ctx->hs->client_private_slhdsa_param = param;
    ctx->client_cert_use_slhdsa = 1U;
    return NOXTLS_RETURN_SUCCESS;
#else
    (void)ctx;
    (void)cert_der;
    (void)cert_len;
    (void)param;
    (void)private_key;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}
#endif /* NOXTLS_FEATURE_SLH_DSA */

#if NOXTLS_FEATURE_FALCON
/**
 * @brief Set the client certificate and Falcon private key
 *
 * @param[in] ctx The context to set the client certificate and Falcon private key from
 * @param[in] cert_der The certificate to set the client certificate and Falcon private key from
 * @param[in] cert_len The length of the certificate to set the client certificate and Falcon private key from
 * @param[in] param The Falcon parameter to set the client certificate and Falcon private key from
 * @param[in] private_key The Falcon private key to set the client certificate and Falcon private key from
 * @return The return code
 */
noxtls_return_t tls13_set_client_cert_falcon(tls13_context_t *ctx,
                                             const uint8_t *cert_der,
                                             uint32_t cert_len,
                                             noxtls_falcon_param_t param,
                                             const uint8_t *private_key)
{
#if NOXTLS_FEATURE_FALCON
    uint32_t sk_len = noxtls_falcon_secret_key_len(param);
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->hs == NULL) {
        /* Handshake-only state released (after CONNECTED) or context not initialized. */
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }
    if(cert_der == NULL || cert_len == 0U || private_key == NULL ||
       sk_len == 0U || (size_t)(sk_len) > sizeof(ctx->hs->client_private_falcon)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(ctx->client_cert != NULL) {
        (void)noxtls_free(ctx->client_cert);
        ctx->client_cert = NULL;
    }
    ctx->client_cert_len = 0U;
    ctx->client_cert = tls13_conn_malloc(ctx, cert_len);
    if(ctx->client_cert == NULL) {
        return NOXTLS_RETURN_FAILED;
    }
    noxtls_copy_u8(ctx->client_cert, (size_t)cert_len, cert_der, (size_t)cert_len);
    ctx->client_cert_len = cert_len;
    ctx->client_private_rsa = NULL;
    ctx->client_private_ecdsa = NULL;
    noxtls_secure_zero((ctx->hs->client_private_ed25519), sizeof(ctx->hs->client_private_ed25519));
    ctx->client_cert_use_ed25519 = 0U;
    noxtls_secure_zero((ctx->hs->client_private_ed448), sizeof(ctx->hs->client_private_ed448));
    ctx->client_cert_use_ed448 = 0U;
    noxtls_secure_zero((ctx->hs->client_private_mldsa), sizeof(ctx->hs->client_private_mldsa));
    ctx->hs->client_private_mldsa_len = 0U;
    ctx->hs->client_private_mldsa_param = NOXTLS_MLDSA_NONE;
    ctx->client_cert_use_mldsa = 0U;
    noxtls_secure_zero((ctx->hs->client_private_slhdsa), sizeof(ctx->hs->client_private_slhdsa));
    ctx->hs->client_private_slhdsa_len = 0U;
    ctx->hs->client_private_slhdsa_param = NOXTLS_SLHDSA_NONE;
    ctx->client_cert_use_slhdsa = 0U;
    noxtls_secure_zero((ctx->hs->client_private_falcon), sizeof(ctx->hs->client_private_falcon));
    noxtls_copy_u8(ctx->hs->client_private_falcon, (size_t)sk_len, private_key, (size_t)sk_len);
    ctx->hs->client_private_falcon_len = sk_len;
    ctx->hs->client_private_falcon_param = param;
    ctx->client_cert_use_falcon = 1U;
    return NOXTLS_RETURN_SUCCESS;
#else
    (void)ctx;
    (void)cert_der;
    (void)cert_len;
    (void)param;
    (void)private_key;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
}
#endif /* NOXTLS_FEATURE_FALCON */

/**
 * @brief Configure external PSK identity and key for TLS 1.3 PSK or ECDHE-PSK handshakes.
 * @param[in,out] ctx              Context; call before connect/accept.
 * @param[in] identity             PSK identity bytes.
 * @param[in] identity_len         Length of @p identity.
 * @param[in] psk_key              Pre-shared key bytes.
 * @param[in] psk_key_len          Length of @p psk_key.
 * @param[in] preferred_mode       `TLS13_PSK_KE_MODE_PSK_KE` or `TLS13_PSK_KE_MODE_PSK_DHE_KE`.
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL` or `NOXTLS_RETURN_INVALID_PARAM` on error.
 *
 * NOLINTBEGIN(bugprone-easily-swappable-parameters)
 */
noxtls_return_t tls13_set_external_psk(tls13_context_t *ctx,
                                       const uint8_t *identity, uint16_t identity_len, /* NOLINT(bugprone-easily-swappable-parameters): identity/key length pairs intentionally adjacent. */
                                       const uint8_t *psk_key, uint16_t psk_key_len,
                                       uint8_t preferred_mode)
/* NOLINTEND(bugprone-easily-swappable-parameters) */
{
    if((ctx == NULL) || (identity == NULL) || (psk_key == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->hs == NULL) {
        /* Handshake-only state released (after CONNECTED) or context not initialized. */
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }
    if((identity_len == 0U) || ((size_t)(identity_len) > sizeof(ctx->hs->psk_identity)) ||
       (psk_key_len == 0U) || ((size_t)(psk_key_len) > sizeof(ctx->hs->psk_key))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((preferred_mode != (uint8_t)TLS13_PSK_KE_MODE_PSK_KE) && (preferred_mode != (uint8_t)TLS13_PSK_KE_MODE_PSK_DHE_KE)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    noxtls_secure_zero((ctx->hs->psk_identity), sizeof(ctx->hs->psk_identity));
    noxtls_copy_u8(ctx->hs->psk_identity, sizeof(ctx->hs->psk_identity), identity, (size_t)identity_len);
    ctx->hs->psk_identity_len = identity_len;
    noxtls_secure_zero((ctx->hs->psk_key), sizeof(ctx->hs->psk_key));
    noxtls_copy_u8(ctx->hs->psk_key, sizeof(ctx->hs->psk_key), psk_key, (size_t)psk_key_len);
    ctx->hs->psk_key_len = psk_key_len;
    ctx->psk_configured = 1U;
    ctx->psk_preferred_mode = preferred_mode;
    ctx->psk_in_use = 0U;
    ctx->psk_use_ecdhe = 0U;
    ctx->psk_selected_identity = 0U;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Release all resources owned by a TLS 1.3 context.
 * @param[in,out] ctx Context to free; safe to call with NULL.
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL` if @p ctx is NULL.
 */
/**
 * @brief Release (wipe and free) the handshake-only state.
 *
 * Frees the transcript, ephemeral key shares and ECDHE context (private keys are wiped),
 * FFDHE/hybrid shared secrets, the handshake/early secrets, parsed extensions and the
 * handshake-only configuration. Safe to call when already released.
 *
 * @param[in,out] ctx The context.
 */
static void tls13_hs_state_release(tls13_context_t *ctx)
{
    tls13_hs_state_t *hs = ctx->hs;

    if(hs == NULL) {
        return;
    }
    if(hs->pending_handshake_msg != NULL) {
        (void)noxtls_free(hs->pending_handshake_msg);
        hs->pending_handshake_msg = NULL;
    }
    tls13_transcript_free(ctx);
    if(hs->client_tls12_downgrade_server_hello != NULL) {
        (void)noxtls_free(hs->client_tls12_downgrade_server_hello);
        hs->client_tls12_downgrade_server_hello = NULL;
    }
    tls13_free_client_key_shares(ctx);
    tls13_free_server_key_share(ctx);
    tls13_release_ecdhe_ctx(ctx);
    (void)noxtls_tls_extensions_free(&hs->client_extensions);
    (void)noxtls_tls_extensions_free(&hs->server_extensions);
    if(hs->hrr_first_clienthello_ext_order != NULL) {
        (void)noxtls_free(hs->hrr_first_clienthello_ext_order);
        hs->hrr_first_clienthello_ext_order = NULL;
    }
    if(hs->hrr_cookie != NULL) {
        (void)noxtls_free(hs->hrr_cookie);
        hs->hrr_cookie = NULL;
        hs->hrr_cookie_len = 0U;
    }
    noxtls_secure_zero(hs, sizeof(*hs));
    (void)noxtls_free(hs);
    ctx->hs = NULL;
}

/**
 * @brief A TLS (not DTLS) handshake completed: drop the handshake-only memory.
 *
 * The handshake state and the handshake workspace are released. DTLS 1.3 keeps both: the
 * last flight may still be retransmitted and epoch-2 records may still arrive.
 */
static void tls13_handshake_done_release(tls13_context_t *ctx)
{
#if NOXTLS_CONN_MEMORY
    if(noxtls_conn_mem_of(&ctx->base.base) != NULL) {
        /* Static memory: the whole handshake part is wiped and released at the end of
         * this call (DTLS client: once its final flight is acknowledged). */
        noxtls_conn_mem_handshake_done(ctx);
        return;
    }
#endif
    if(tls13_is_dtls(ctx) != 0) {
        return;
    }
    tls13_hs_state_release(ctx);
    if((ctx->handshake_workspace != NULL) && (ctx->handshake_workspace_owned != 0U)) {
        noxtls_secure_zero(ctx->handshake_workspace, (size_t)TLS_HANDSHAKE_WORKSPACE_SIZE);
        (void)noxtls_free(ctx->handshake_workspace);
        ctx->handshake_workspace = NULL;
        ctx->handshake_workspace_owned = 0U;
    }
}

static noxtls_return_t tls13_context_free_body(tls13_context_t *ctx);

noxtls_return_t noxtls_tls13_context_free(tls13_context_t *ctx)
{
#if NOXTLS_CONN_MEMORY
    noxtls_connection_memory_t *conn;
    noxtls_mem_scope_t *previous;
    noxtls_return_t rc;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    conn = noxtls_conn_mem_of(&ctx->base.base);
    previous = noxtls_conn_mem_enter(&ctx->base.base);
    rc = tls13_context_free_body(ctx);
    /* Wipes the whole block (steady and handshake parts) and returns a pool block. */
    noxtls_conn_mem_free(ctx, conn);
    noxtls_mem_scope_exit(previous);
    return rc;
#else
    return tls13_context_free_body(ctx);
#endif
}

static noxtls_return_t tls13_context_free_body(tls13_context_t *ctx)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    ctx->server_verify_policy = NULL;
    
    if(ctx->server_cert != NULL) {
        if(ctx->base.base.role == TLS_ROLE_CLIENT) {
            (void)noxtls_free(ctx->server_cert);
        }
        ctx->server_cert = NULL;
    }
    
    if(ctx->server_cert_parsed != NULL) {
        (void)noxtls_x509_certificate_free((x509_certificate_t*)ctx->server_cert_parsed);
        (void)noxtls_free(ctx->server_cert_parsed);
        ctx->server_cert_parsed = NULL;
    }
    ctx->server_ecdsa_matrix_count = 0U;
    noxtls_secure_zero((ctx->server_ecdsa_matrix_certs), sizeof(ctx->server_ecdsa_matrix_certs));
    noxtls_secure_zero((ctx->server_ecdsa_matrix_cert_lens), sizeof(ctx->server_ecdsa_matrix_cert_lens));
    noxtls_secure_zero((ctx->server_ecdsa_matrix_keys), sizeof(ctx->server_ecdsa_matrix_keys));
    if(ctx->client_cert != NULL) {
        (void)noxtls_free(ctx->client_cert);
        ctx->client_cert = NULL;
    }
    ctx->client_cert_len = 0U;
    ctx->client_private_rsa = NULL;
    ctx->client_private_ecdsa = NULL;
    if(ctx->client_cert_parsed != NULL) {
        (void)noxtls_x509_certificate_free((x509_certificate_t*)ctx->client_cert_parsed);
        (void)noxtls_free(ctx->client_cert_parsed);
        ctx->client_cert_parsed = NULL;
    }
    tls13_hs_state_release(ctx);
    tls13_handshake_buffer_reset(ctx);
    if(ctx->record_workspace != NULL) {
        /* Wiped in both cases: a caller-supplied workspace is abandoned here, not reused. */
        noxtls_secure_zero(ctx->record_workspace, (size_t)TLS13_RECORD_WORKSPACE_SIZE);
        if(ctx->record_workspace_owned != 0U) {
            (void)noxtls_free(ctx->record_workspace);
        }
        ctx->record_workspace = NULL;
        ctx->record_workspace_owned = 0U;
    }
    if(ctx->handshake_workspace != NULL) {
        noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE));
        if(ctx->handshake_workspace_owned != 0U) {
            (void)noxtls_free(ctx->handshake_workspace);
        }
        ctx->handshake_workspace = NULL;
        ctx->handshake_workspace_owned = 0U;
    }

    tls13_pending_app_data_clear(ctx);

    (void)NOXTLS_DTLS_BASE_FREE(&ctx->base);
    /*
     * The base free wipes only the embedded dtls_context_t. Application traffic secrets,
     * write keys/IVs, exporter and resumption secrets, the resumption PSK and ticket state
     * live in the TLS 1.3 fields after it: wipe the whole context (as TLS 1.2 does).
     */
    noxtls_secure_zero(ctx, sizeof(*ctx));
    
    return NOXTLS_RETURN_SUCCESS;
}

#if NOXTLS_FEATURE_TLS_CLIENT
/**
 * @brief Client: construct and send ClientHello (key shares, cipher suites, extensions).
 * @param[in,out] ctx Client context with transport initialized.
 * @return `NOXTLS_RETURN_SUCCESS` on success; error codes for DRBG, encoding, send, or memory failure.
 */
noxtls_return_t noxtls_tls13_send_client_hello(tls13_context_t *ctx)
{
    uint8_t cnsa2_prefer_first = 0U;
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(tls13_cnsa2_strict(ctx) != 0) {
        if(tls13_cnsa2_crypto_available() == 0) {
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
#if !NOXTLS_TLS13_PEER_CERTIFICATES
        return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    }
    uint32_t client_hello_capacity = TLS_CLIENT_HELLO_DEFAULT_SIZE;
#if NOXTLS_FEATURE_HQC
    const tls13_hqc_group_t *hqc = tls13_hqc_group(ctx->hqc_group);
    if(hqc != NULL) {
        client_hello_capacity += tls13_hqc_client_share_len(hqc);
    }
#endif
    /* Reuse the handshake workspace when it holds the full message. */
    uint8_t *client_hello = TLS13_WORKSPACE_FOR(ctx, client_hello_capacity);
    if(client_hello == NULL) {
        client_hello = (uint8_t*)NOXTLS_MALLOC(client_hello_capacity);
        if(client_hello == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
    }
    uint32_t offset = 0U;
    drbg_state_t drbg_state;
    uint16_t cipher_suites[] = {
        TLS_CIPHER_SUITE_AES_128_GCM_SHA256,
        TLS_CIPHER_SUITE_AES_128_CCM_SHA256,
        TLS_CIPHER_SUITE_AES_128_CCM_8_SHA256,
        TLS_CIPHER_SUITE_AES_256_GCM_SHA384,
        TLS_CIPHER_SUITE_CHACHA20_POLY1305_SHA256,
        /* TLS 1.2 suites for downgrade / TLS 1.2-only peers (RFC 8446 §4.1.2): forward-secret
         * AEAD; CBC-mode, static-RSA and 3DES only with NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES. */
        TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        TLS_CIPHER_SUITE_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
#if NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES
        ,
        TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
        TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
        TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
        TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,
        TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_CBC_SHA,
        TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_CBC_SHA,
        TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
        TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_CBC_SHA384,
        TLS_CIPHER_SUITE_RSA_WITH_AES_128_GCM_SHA256,
        TLS_CIPHER_SUITE_RSA_WITH_AES_256_GCM_SHA384,
        TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA,
        TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA,
        TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA256,
        TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA256,
        TLS_CIPHER_SUITE_RSA_WITH_3DES_EDE_CBC_SHA
#endif
    };
    uint16_t supported_groups[12];
    uint16_t signature_algorithms[16];
    uint16_t cnsa2_supported_groups[13];
    uint16_t cnsa2_signature_algorithms[17];
    const uint16_t *supported_groups_list = supported_groups;
    const uint16_t *signature_algorithms_list = signature_algorithms;
    uint32_t supported_groups_count = 0U;
    uint32_t signature_algorithms_count = 0U;
    uint8_t key_share_entries[TLS13_CLIENT_KEY_SHARE_VECTOR_CAPACITY];
    uint32_t key_share_entries_len = 0U;
    tls_ecdhe_context_t *ecdhe_ctx = NULL;
    uint8_t offer_psk = 0U;
    uint8_t offer_resumption = 0U;
    uint8_t offer_external_psk = 0U;
    uint8_t include_key_share = 1U;
    uint8_t resend_after_hrr = 0U;
    uint8_t preserve_key_shares = 0U;
    noxtls_hash_algos_t psk_hash_algo = NOXTLS_HASH_SHA_256;
    uint32_t psk_hash_len = 0U;
    uint32_t psk_key_len = 0U;
    const uint8_t *binder_transcript_prefix = NULL;
    uint32_t binder_transcript_prefix_len = 0U;
    uint32_t resumption_binder_offset = 0U;
    uint32_t external_binder_offset = 0U;
    uint16_t psk_binder_len = 0U;
    const uint8_t *dtls_hrr_cookie = NULL;
    uint32_t dtls_hrr_cookie_len = 0U;
    
    ctx->psk_in_use = 0U;
    ctx->psk_use_ecdhe = 0U;
    ctx->psk_selected_identity = 0U;
    offer_resumption = (((ctx->ticket_stored != 0U) && (ctx->ticket_identity_len > 0U) && (ctx->resumption_psk_len > 0U)) ? 1U : 0U);
    if(offer_resumption != 0U) {
        noxtls_copy_u8(ctx->offered_ticket_identity, sizeof(ctx->offered_ticket_identity), ctx->ticket_identity,
               (size_t)(ctx->ticket_identity_len));
        ctx->offered_ticket_identity_len = ctx->ticket_identity_len;
    }
    offer_external_psk = (((ctx->psk_configured != 0U) && (ctx->hs->psk_identity_len > 0U) && (ctx->hs->psk_key_len > 0U)) ? 1U : 0U);
    offer_psk = ((offer_resumption != 0U) || (offer_external_psk != 0U)) ? 1U : 0U;
    if(tls13_cnsa2_strict(ctx) != 0) {
        offer_resumption = 0U;
        offer_external_psk = 0U;
        offer_psk = 0U;
    }
    if((ctx->client_supported_groups != NULL) && (ctx->client_supported_groups_count > 0U)) {
        supported_groups_list = ctx->client_supported_groups;
        supported_groups_count = ctx->client_supported_groups_count;
    } else {
        supported_groups_count = tls13_build_supported_groups(supported_groups, 12U);
    }
#if NOXTLS_FEATURE_HQC
    if(hqc != NULL) {
        supported_groups_list = &ctx->hqc_group;
        supported_groups_count = 1U;
    }
#endif
    if((ctx->client_signature_algorithms != NULL) && (ctx->client_signature_algorithms_count > 0U)) {
        signature_algorithms_list = ctx->client_signature_algorithms;
        signature_algorithms_count = ctx->client_signature_algorithms_count;
    } else {
        signature_algorithms_count = tls13_build_signature_algorithms(signature_algorithms, 16U);
    }
    if(tls13_cnsa2_strict(ctx) != 0) {
        cnsa2_supported_groups[0] = TLS_NAMED_GROUP_MLKEM1024;
        cnsa2_signature_algorithms[0] = TLS_SIGSCHEME_MLDSA87;
        supported_groups_list = cnsa2_supported_groups;
        supported_groups_count = 1U;
        signature_algorithms_list = cnsa2_signature_algorithms;
        signature_algorithms_count = 1U;
        cnsa2_prefer_first = 1U;
    } else if((tls13_cnsa2_enabled(ctx) != 0) &&
              (tls13_cnsa2_crypto_available() != 0)) {
        uint32_t write_index = 0U;
        cnsa2_supported_groups[write_index] = TLS_NAMED_GROUP_MLKEM1024;
        write_index += 1U;
        for(uint32_t i = 0U; (i < supported_groups_count) && (write_index < 13U); i += 1U) {
            if(supported_groups_list[i] != TLS_NAMED_GROUP_MLKEM1024) {
                cnsa2_supported_groups[write_index] = supported_groups_list[i];
                write_index += 1U;
            }
        }
        supported_groups_list = cnsa2_supported_groups;
        supported_groups_count = write_index;
        write_index = 0U;
        cnsa2_signature_algorithms[write_index] = TLS_SIGSCHEME_MLDSA87;
        write_index += 1U;
        for(uint32_t i = 0U; (i < signature_algorithms_count) && (write_index < 17U); i += 1U) {
            if(signature_algorithms_list[i] != TLS_SIGSCHEME_MLDSA87) {
                cnsa2_signature_algorithms[write_index] = signature_algorithms_list[i];
                write_index += 1U;
            }
        }
        signature_algorithms_list = cnsa2_signature_algorithms;
        signature_algorithms_count = write_index;
        cnsa2_prefer_first = (tls13_cnsa2_crypto_available() != 0) ? 1U : 0U;
    } else {
        /* MISRA 15.7: CNSA 2.0 not requested; the lists selected above are offered */
    }
    if(offer_psk != 0U) {
        uint16_t cs = (uint16_t)((offer_resumption != 0U) ? ctx->ticket_cipher_suite : cipher_suites[0U]);
#if NOXTLS_TLS_ALGORITHM_FILTER
        if(offer_resumption == 0U) {
            /* External PSK binder hash: first TLS 1.3 suite this build can offer. */
            for(uint32_t ci = 0U; ci < (sizeof(cipher_suites) / sizeof(cipher_suites[0])); ci += 1U) {
                if(noxtls_tls_cipher_suite_is_available(cipher_suites[ci]) != 0) {
                    cs = cipher_suites[ci];
                    break;
                }
            }
        }
#endif
        if(tls13_get_cipher_params(cs, &psk_hash_algo, &psk_hash_len, &psk_key_len) != NOXTLS_RETURN_SUCCESS) {
            tls13_connect_log_fail(ctx, (const uint8_t[]){ (uint8_t)'s', (uint8_t)'e', (uint8_t)'n', (uint8_t)'d', (uint8_t)'_', (uint8_t)'c', (uint8_t)'l', (uint8_t)'i', (uint8_t)'e', (uint8_t)'n', (uint8_t)'t', (uint8_t)'_', (uint8_t)'h', (uint8_t)'e', (uint8_t)'l', (uint8_t)'l', (uint8_t)'o', (uint8_t)'/', (uint8_t)'g', (uint8_t)'e', (uint8_t)'t', (uint8_t)'_', (uint8_t)'c', (uint8_t)'i', (uint8_t)'p', (uint8_t)'h', (uint8_t)'e', (uint8_t)'r', (uint8_t)'_', (uint8_t)'p', (uint8_t)'a', (uint8_t)'r', (uint8_t)'a', (uint8_t)'m', (uint8_t)'s', 0 }, NOXTLS_RETURN_FAILED);
            if(client_hello != ctx->handshake_workspace) { NOXTLS_SECURE_FREE(client_hello, client_hello_capacity); } else if(ctx->handshake_workspace != NULL) { noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE)); }
                     else {
                         /* MISRA 15.7: no remaining alternative */
                     }
            return NOXTLS_RETURN_FAILED;
        }
    }
    if((ctx->received_hrr != 0U) ||
       ((ctx->hs->handshake_messages != NULL) &&
        (ctx->handshake_messages_len > 0U) &&
        (ctx->hs->handshake_messages[0] == TLS_HANDSHAKE_MESSAGE_HASH))) {
        resend_after_hrr = 1U;
        binder_transcript_prefix = ctx->hs->handshake_messages;
        binder_transcript_prefix_len = ctx->handshake_messages_len;
    } else {
        if(ctx->hs->hrr_cookie != NULL) {
            (void)noxtls_free(ctx->hs->hrr_cookie);
            ctx->hs->hrr_cookie = NULL;
            ctx->hs->hrr_cookie_len = 0U;
        }
#if NOXTLS_FEATURE_DTLS
        if((tls13_is_dtls(ctx) != 0) && (ctx->base.hrr_cookie != NULL)) {
            (void)noxtls_free(ctx->base.hrr_cookie);
            ctx->base.hrr_cookie = NULL;
            ctx->base.hrr_cookie_len = 0U;
        }
#endif
    }
    if((resend_after_hrr != 0U) && (ctx->hs->hrr_cookie != NULL) && (ctx->hs->hrr_cookie_len > 0U)) {
        dtls_hrr_cookie = ctx->hs->hrr_cookie;
        dtls_hrr_cookie_len = ctx->hs->hrr_cookie_len;
    }
#if NOXTLS_FEATURE_DTLS
    else if((tls13_is_dtls(ctx) != 0) && (resend_after_hrr != 0U) && (ctx->base.hrr_cookie != NULL) && (ctx->base.hrr_cookie_len > 0U)) {
        dtls_hrr_cookie = ctx->base.hrr_cookie;
        dtls_hrr_cookie_len = ctx->base.hrr_cookie_len;
    }
#endif
    else {
        /* MISRA 15.7: no HelloRetryRequest cookie to echo */
    }
    if((resend_after_hrr != 0U) && (ctx->hs->hrr_selected_group == 0U) &&
       (ctx->hs->client_key_shares != NULL) && (ctx->hs->client_key_shares_count > 0U) &&
       (((cnsa2_prefer_first != 0U) &&
         (ctx->hs->client_key_shares[0U].group == TLS_NAMED_GROUP_MLKEM1024)) ||
        ((tls13_configured_hqc_group(ctx) != 0U) &&
         (ctx->hs->client_key_shares[0U].group == tls13_configured_hqc_group(ctx))))) {
        /* A cookie-only DTLS HRR does not ask for a new group; preserve the original key pair. */
        preserve_key_shares = 1U;
    }
    include_key_share = (((offer_psk == 0U) || (ctx->psk_preferred_mode == (uint8_t)TLS13_PSK_KE_MODE_PSK_DHE_KE) ||
                          (tls13_cnsa2_enabled(ctx) != 0) ||
                          (tls13_configured_hqc_group(ctx) != 0U)) ? 1U : 0U);
    
    /* Generate ClientHello.random once and reuse it across HRR retries. */
    if(drbg_instantiate(&drbg_state, DRBG_AES256, NULL, 0, NULL, 0, NULL, 0U) != NOXTLS_RETURN_SUCCESS) {
        tls13_connect_log_fail(ctx, (const uint8_t[]){ (uint8_t)'s', (uint8_t)'e', (uint8_t)'n', (uint8_t)'d', (uint8_t)'_', (uint8_t)'c', (uint8_t)'l', (uint8_t)'i', (uint8_t)'e', (uint8_t)'n', (uint8_t)'t', (uint8_t)'_', (uint8_t)'h', (uint8_t)'e', (uint8_t)'l', (uint8_t)'l', (uint8_t)'o', (uint8_t)'/', (uint8_t)'d', (uint8_t)'r', (uint8_t)'b', (uint8_t)'g', (uint8_t)'_', (uint8_t)'i', (uint8_t)'n', (uint8_t)'s', (uint8_t)'t', (uint8_t)'a', (uint8_t)'n', (uint8_t)'t', (uint8_t)'i', (uint8_t)'a', (uint8_t)'t', (uint8_t)'e', 0 }, NOXTLS_RETURN_FAILED);
        if(client_hello != ctx->handshake_workspace) { NOXTLS_SECURE_FREE(client_hello, client_hello_capacity); } else if(ctx->handshake_workspace != NULL) { noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE)); }
                 else {
                     /* MISRA 15.7: no remaining alternative */
                 }
        return NOXTLS_RETURN_FAILED;
    }
    if(resend_after_hrr == 0U) {
        if(drbg_generate(&drbg_state, ctx->hs->client_random, sizeof(ctx->hs->client_random) * 8U, NULL, 0U) != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_drbg_uninstantiate(&drbg_state);
            tls13_connect_log_fail(ctx, (const uint8_t[]){ (uint8_t)'s', (uint8_t)'e', (uint8_t)'n', (uint8_t)'d', (uint8_t)'_', (uint8_t)'c', (uint8_t)'l', (uint8_t)'i', (uint8_t)'e', (uint8_t)'n', (uint8_t)'t', (uint8_t)'_', (uint8_t)'h', (uint8_t)'e', (uint8_t)'l', (uint8_t)'l', (uint8_t)'o', (uint8_t)'/', (uint8_t)'d', (uint8_t)'r', (uint8_t)'b', (uint8_t)'g', (uint8_t)'_', (uint8_t)'g', (uint8_t)'e', (uint8_t)'n', (uint8_t)'e', (uint8_t)'r', (uint8_t)'a', (uint8_t)'t', (uint8_t)'e', (uint8_t)'_', (uint8_t)'r', (uint8_t)'a', (uint8_t)'n', (uint8_t)'d', (uint8_t)'o', (uint8_t)'m', 0 }, NOXTLS_RETURN_FAILED);
            if(client_hello != ctx->handshake_workspace) { NOXTLS_SECURE_FREE(client_hello, client_hello_capacity); } else if(ctx->handshake_workspace != NULL) { noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE)); }
                     else {
                         /* MISRA 15.7: no remaining alternative */
                     }
            return NOXTLS_RETURN_FAILED;
        }
    }
    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] client_random=");
    for(uint32_t i = 0U; i < 32U; i += 1U) {
        (void)noxtls_debug_printf((const uint8_t *)"%02X", ctx->hs->client_random[i]);
    }
    (void)noxtls_debug_printf((const uint8_t *)"\n");
    if(tls13_is_dtls(ctx) != 0) {
        (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] send_client_hello: dtls cookie_len=%u\n",
                            (uint32_t)ctx->base.cookie_len);
        (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] send_client_hello: resend_after_hrr=%u received_hrr=%u transcript_len=%lu\n",
                            (uint32_t)resend_after_hrr,
                            (uint32_t)ctx->received_hrr,
                            (unsigned long)ctx->handshake_messages_len);
    }
    
    /* Build Client Hello noxtls_message */
    client_hello[offset] = TLS_HANDSHAKE_CLIENT_HELLO;
    offset += 1U;
    client_hello[offset] = 0x00U; /* Length (3 bytes) - placeholder */
    offset += 1U;
    client_hello[offset] = 0x00U;
    offset += 1U;
    client_hello[offset] = 0x00U;
    offset += 1U;
    
    /* Legacy version (for compatibility) */
    if(tls13_is_dtls(ctx) != 0) {
        client_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)DTLS_VERSION_1_2 >> 8U) & 0xFFU);
        offset += 1U;
        client_hello[offset] = (uint8_t)(DTLS_VERSION_1_2 & 0xFFU);
        offset += 1U;
    } else {
        client_hello[offset] = 0x03U;
        offset += 1U;
        client_hello[offset] = 0x03U;
        offset += 1U;
    }
    
    /* Random (32 bytes) */
    noxtls_copy_u8(&client_hello[offset], (size_t)client_hello_capacity - (size_t)(offset), ctx->hs->client_random, (size_t)(TLS_RANDOM_SIZE));
    offset += TLS_RANDOM_SIZE;
    
    /* Legacy session ID length (1 byte). DTLS 1.3 clients use an empty legacy_session_id by default. */
    if(tls13_is_dtls(ctx) != 0) {
        client_hello[offset] = 0x00U;
        offset += 1U;
        client_hello[offset] = 0x00U; /* legacy_cookie length */
        offset += 1U;
    } else if((resend_after_hrr != 0U) && (ctx->hs->client_legacy_session_id_len > 0U)) {
        /* Reuse the first ClientHello session id across HRR (RFC 8446). */
        client_hello[offset] = ctx->hs->client_legacy_session_id_len;
        offset += 1U;
        noxtls_copy_u8(&client_hello[offset], (size_t)client_hello_capacity - (size_t)(offset), ctx->hs->client_legacy_session_id, (size_t)(ctx->hs->client_legacy_session_id_len));
        offset += ctx->hs->client_legacy_session_id_len;
    } else {
        uint8_t session_id[TLS_SESSION_ID_MAX_LEN];
        if(drbg_generate(&drbg_state, session_id, sizeof(session_id) * 8U, NULL, 0U) != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_drbg_uninstantiate(&drbg_state);
            tls13_connect_log_fail(ctx, (const uint8_t[]){ (uint8_t)'s', (uint8_t)'e', (uint8_t)'n', (uint8_t)'d', (uint8_t)'_', (uint8_t)'c', (uint8_t)'l', (uint8_t)'i', (uint8_t)'e', (uint8_t)'n', (uint8_t)'t', (uint8_t)'_', (uint8_t)'h', (uint8_t)'e', (uint8_t)'l', (uint8_t)'l', (uint8_t)'o', (uint8_t)'/', (uint8_t)'d', (uint8_t)'r', (uint8_t)'b', (uint8_t)'g', (uint8_t)'_', (uint8_t)'g', (uint8_t)'e', (uint8_t)'n', (uint8_t)'e', (uint8_t)'r', (uint8_t)'a', (uint8_t)'t', (uint8_t)'e', (uint8_t)'_', (uint8_t)'s', (uint8_t)'e', (uint8_t)'s', (uint8_t)'s', (uint8_t)'i', (uint8_t)'o', (uint8_t)'n', (uint8_t)'_', (uint8_t)'i', (uint8_t)'d', 0 }, NOXTLS_RETURN_FAILED);
            if(client_hello != ctx->handshake_workspace) { NOXTLS_SECURE_FREE(client_hello, client_hello_capacity); } else if(ctx->handshake_workspace != NULL) { noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE)); }
                     else {
                         /* MISRA 15.7: no remaining alternative */
                     }
            return NOXTLS_RETURN_FAILED;
        }
        ctx->hs->client_legacy_session_id_len = (uint8_t)sizeof(session_id);
        noxtls_copy_u8((uint8_t *)(ctx->hs->client_legacy_session_id), sizeof(session_id), (const uint8_t *)(session_id), sizeof(session_id));
        client_hello[offset] = ctx->hs->client_legacy_session_id_len;
        offset += 1U;
        noxtls_copy_u8(&client_hello[offset], (size_t)client_hello_capacity - (size_t)(offset), ctx->hs->client_legacy_session_id, (size_t)(ctx->hs->client_legacy_session_id_len));
        offset += ctx->hs->client_legacy_session_id_len;
    }
    /* ClientHello.random and legacy_session_id are drawn; wipe the throw-away DRBG (SP 800-90A 9.4). */
    (void)noxtls_drbg_uninstantiate(&drbg_state);
    
    /* Cipher suites length (2 bytes) */
    uint16_t cipher_suites_len = (tls13_cnsa2_strict(ctx) != 0) ? 2U : (uint16_t)sizeof(cipher_suites);
#if NOXTLS_TLS_ALGORITHM_FILTER
    if(tls13_cnsa2_strict(ctx) == 0) {
        cipher_suites_len = 0U;
        for(uint32_t i = 0U; i < (sizeof(cipher_suites) / sizeof(cipher_suites[0])); i += 1U) {
            if(noxtls_tls_cipher_suite_is_available(cipher_suites[i]) != 0) {
                cipher_suites_len = (uint16_t)(cipher_suites_len + 2U);
            }
        }
    }
#endif
    if((ctx->client_send_fallback_scsv != 0U) && (tls13_cnsa2_strict(ctx) == 0)) {
        cipher_suites_len = (uint16_t)(cipher_suites_len + 2U);
    }
    client_hello[offset] = (uint8_t)(((uint32_t)(cipher_suites_len) >> 8U) & 0xFFU);
    offset += 1U;
    client_hello[offset] = (uint8_t)(cipher_suites_len & 0xFFU);
    offset += 1U;
    
    /* Cipher suites (network byte order) */
    if(cnsa2_prefer_first != 0U) {
        client_hello[offset] = (uint8_t)(((uint32_t)TLS_CIPHER_SUITE_AES_256_GCM_SHA384) >> 8U);
        offset += 1U;
        client_hello[offset] = (uint8_t)TLS_CIPHER_SUITE_AES_256_GCM_SHA384;
        offset += 1U;
    }
    for(uint32_t i = 0U; i < (sizeof(cipher_suites) / sizeof(cipher_suites[0])); i += 1U) {
        if((cnsa2_prefer_first != 0U) &&
           ((tls13_cnsa2_strict(ctx) != 0) || (cipher_suites[i] == TLS_CIPHER_SUITE_AES_256_GCM_SHA384))) {
            continue;
        }
#if NOXTLS_TLS_ALGORITHM_FILTER
        if(noxtls_tls_cipher_suite_is_available(cipher_suites[i]) == 0) {
            continue;
        }
#endif
        client_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)cipher_suites[i] >> 8U) & 0xFFU);
        offset += 1U;
        client_hello[offset] = (uint8_t)(cipher_suites[i] & 0xFFU);
        offset += 1U;
    }
    if((ctx->client_send_fallback_scsv != 0U) && (tls13_cnsa2_strict(ctx) == 0)) {
        client_hello[offset] = (uint8_t)((uint32_t)(uint32_t)TLS_CIPHER_SUITE_FALLBACK_SCSV >> 8U);
        offset += 1U;
        client_hello[offset] = (uint8_t)(TLS_CIPHER_SUITE_FALLBACK_SCSV & 0xFFU);
        offset += 1U;
    }
    
    /* Legacy compression methods length (1 byte) */
    client_hello[offset] = 0x01U;
    offset += 1U;
    client_hello[offset] = 0x00U; /* NULL compression */
    offset += 1U;
    
    /* Extensions length (2 bytes) - placeholder */
    uint32_t extensions_start = offset;
    client_hello[offset] = 0x00U;
    offset += 1U;
    client_hello[offset] = 0x00U;
    offset += 1U;
    
    if(preserve_key_shares == 0U) {
        tls13_free_client_key_shares(ctx);
    }
#if NOXTLS_FEATURE_HQC
    if(hqc != NULL) {
        if(preserve_key_shares == 0U) {
            noxtls_return_t hqc_rc = tls13_hqc_make_client_share(ctx);
            if(hqc_rc != NOXTLS_RETURN_SUCCESS) {
                tls13_release_handshake_buffer_sized(ctx, client_hello, client_hello_capacity);
                return hqc_rc;
            }
        }
        key_share_entries_len = 4U + ctx->hs->client_key_shares[0U].key_exchange_len;
    } else
#endif
    if(include_key_share != 0U) {
        uint8_t encoded_entry[TLS13_CLIENT_KEY_SHARE_ENCODED_CAPACITY];
        uint32_t encoded_entry_len = (uint32_t)sizeof(encoded_entry);
#if NOXTLS_FEATURE_ML_KEM
        uint32_t shares_capacity = 3U;
        tls13_key_share_entry_t *shares = (preserve_key_shares != 0U) ?
                                          ctx->hs->client_key_shares :
                                          (tls13_key_share_entry_t*)NOXTLS_CALLOC(shares_capacity, sizeof(tls13_key_share_entry_t));
        if(shares == NULL) {
            tls13_connect_log_fail(ctx, (const uint8_t *)"send_client_hello/alloc_client_shares", NOXTLS_RETURN_NOT_ENOUGH_MEMORY);
            if(client_hello != ctx->handshake_workspace) {
                NOXTLS_SECURE_FREE(client_hello, client_hello_capacity);
            } else if(ctx->handshake_workspace != NULL) {
                noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE));
            }
             else {
                 /* MISRA 15.7: no remaining alternative */
             }
            return NOXTLS_RETURN_FAILED;
        }
#else
        tls13_key_share_entry_t *shares = &ctx->hs->client_key_share_inline;
        noxtls_secure_zero((&ctx->hs->client_key_share_inline), (sizeof(ctx->hs->client_key_share_inline)));
        noxtls_secure_zero((ctx->hs->client_key_share_inline_buf), sizeof(ctx->hs->client_key_share_inline_buf));
#endif

        {
            /*
             * RFC 8446 4.2.8 / 4.1.4: offer a share for the first (EC)DHE group the
             * client is configured for; after a HelloRetryRequest send exactly one share
             * for the group the server selected.
             */
            uint16_t ecdhe_group = 0U;
            uint8_t emit_ecdhe_share = 0U;
            uint8_t ks_setup_failed = 0U;
            uint32_t gi = 0U;
#if NOXTLS_FEATURE_ML_KEM
            uint8_t emit_mlkem768 = 0U;
            uint8_t emit_mlkem1024 = 0U;
            uint8_t emit_hybrid768 = 0U;
#endif

            if(preserve_key_shares != 0U) {
                uint32_t si = 0U;
                for(si = 0U; si < ctx->hs->client_key_shares_count; si += 1U) {
                    const tls13_key_share_entry_t *entry = &shares[si];
                    uint32_t entry_len = 4U + (uint32_t)entry->key_exchange_len;
                    if((entry->key_exchange == NULL) || (entry->key_exchange_len == 0U) ||
                       (entry_len > (sizeof(key_share_entries) - key_share_entries_len))) {
                        if(client_hello != ctx->handshake_workspace) {
                            NOXTLS_SECURE_FREE(client_hello, client_hello_capacity);
                        } else if(ctx->handshake_workspace != NULL) {
                            noxtls_secure_zero(ctx->handshake_workspace, (size_t)TLS_HANDSHAKE_WORKSPACE_SIZE);
                        } else {
                            /* MISRA 15.7: no remaining alternative */
                        }
                        return NOXTLS_RETURN_FAILED;
                    }
                    tls13_write_uint16(&key_share_entries[key_share_entries_len], entry->group);
                    tls13_write_uint16(&key_share_entries[key_share_entries_len + 2U], entry->key_exchange_len);
                    noxtls_copy_u8(&key_share_entries[key_share_entries_len + 4U],
                                   sizeof(key_share_entries) - (size_t)(key_share_entries_len + 4U),
                                   entry->key_exchange, entry->key_exchange_len);
                    key_share_entries_len += entry_len;
                }
            } else {
            ctx->hs->client_key_shares_count = 0U;
            if((resend_after_hrr != 0U) && (ctx->hs->hrr_selected_group != 0U)) {
                if(tls13_group_is_classical_ecdhe(ctx->hs->hrr_selected_group) != 0) {
                    ecdhe_group = ctx->hs->hrr_selected_group;
                    emit_ecdhe_share = 1U;
                }
#if NOXTLS_FEATURE_ML_KEM
                if(ctx->hs->hrr_selected_group == TLS_NAMED_GROUP_MLKEM768) {
                    emit_mlkem768 = 1U;
                }
                if(ctx->hs->hrr_selected_group == TLS_NAMED_GROUP_MLKEM1024) {
                    emit_mlkem1024 = 1U;
                }
                if(ctx->hs->hrr_selected_group == TLS_NAMED_GROUP_X25519_MLKEM768) {
                    ecdhe_group = TLS_NAMED_GROUP_X25519;
                    emit_hybrid768 = 1U;
                }
#endif
            } else {
                for(gi = 0U; gi < supported_groups_count; gi += 1U) {
                    if(tls13_group_is_classical_ecdhe(supported_groups_list[gi]) != 0) {
                        ecdhe_group = supported_groups_list[gi];
                        break;
                    }
                }
                emit_ecdhe_share = (ecdhe_group != 0U) ? 1U : 0U;
#if NOXTLS_FEATURE_ML_KEM
                for(gi = 0U; gi < supported_groups_count; gi += 1U) {
                    if(supported_groups_list[gi] == TLS_NAMED_GROUP_MLKEM768) {
                        emit_mlkem768 = 1U;
                    }
                    if((cnsa2_prefer_first != 0U) && (supported_groups_list[gi] == TLS_NAMED_GROUP_MLKEM1024)) {
                        emit_mlkem1024 = 1U;
                    }
                    if((supported_groups_list[gi] == TLS_NAMED_GROUP_X25519_MLKEM768) &&
                       (ecdhe_group == TLS_NAMED_GROUP_X25519)) {
                        emit_hybrid768 = 1U;
                    }
                }
#endif
            }

#if NOXTLS_FEATURE_ML_KEM
            if((resend_after_hrr == 0U) && (cnsa2_prefer_first != 0U)) {
                /* Put the CNSA standalone ML-KEM-1024 share first (and alone). If a peer
                 * needs a classic share, its HRR can select one from supported_groups. */
                ecdhe_group = 0U;
                emit_ecdhe_share = 0U;
                emit_mlkem768 = 0U;
                emit_hybrid768 = 0U;
                emit_mlkem1024 = 1U;
            }
#endif

            if(ecdhe_group != 0U) {
                ecdhe_ctx = (tls_ecdhe_context_t*)ctx->hs->ecdhe_ctx;
                if((ecdhe_ctx != NULL) && (ecdhe_ctx->named_group != ecdhe_group)) {
                    /* Releases heap or inline storage correctly (never frees the inline context). */
                    tls13_release_ecdhe_ctx(ctx);
                    ecdhe_ctx = NULL;
                }
                if(ecdhe_ctx == NULL) {
                    noxtls_return_t ecdhe_setup_rc;
                    ecdhe_ctx = &ctx->hs->ecdhe_ctx_inline;
                    noxtls_secure_zero((ecdhe_ctx), sizeof(*(ecdhe_ctx)));
                    ecdhe_setup_rc = noxtls_tls_ecdhe_context_init(ecdhe_ctx, ecdhe_group);
                    if(ecdhe_setup_rc == NOXTLS_RETURN_SUCCESS) {
                        ecdhe_setup_rc = noxtls_tls_ecdhe_generate_ephemeral_key(ecdhe_ctx);
                    }
                    if(ecdhe_setup_rc != NOXTLS_RETURN_SUCCESS) {
                        (void)noxtls_tls_ecdhe_context_free(ecdhe_ctx);
                        noxtls_secure_zero((ecdhe_ctx), sizeof(*(ecdhe_ctx)));
                        ecdhe_ctx = NULL;
                        ks_setup_failed = 1U;
                    } else {
                        ctx->hs->ecdhe_ctx = ecdhe_ctx;
                    }
                }
            }
            if((ks_setup_failed == 0U) && (emit_ecdhe_share != 0U) && (ecdhe_ctx != NULL)) {
                uint32_t si = ctx->hs->client_key_shares_count;
                if((noxtls_tls13_key_share_encode(ecdhe_ctx, encoded_entry, &encoded_entry_len) != NOXTLS_RETURN_SUCCESS) ||
                   ((key_share_entries_len + encoded_entry_len) > sizeof(key_share_entries)) ||
                   (encoded_entry_len < 4U)) {
                    ks_setup_failed = 1U;
                } else {
                    noxtls_copy_u8(&key_share_entries[key_share_entries_len], sizeof(key_share_entries) - (size_t)(key_share_entries_len), encoded_entry, (size_t)(encoded_entry_len));
                    key_share_entries_len += encoded_entry_len;
                    shares[si].group = ecdhe_group;
                    shares[si].key_exchange_len = (uint16_t)(encoded_entry_len - 4U);
                    if(shares[si].key_exchange_len <= sizeof(ctx->hs->client_key_share_inline_buf)) {
                        shares[si].key_exchange = ctx->hs->client_key_share_inline_buf;
                    } else {
                        shares[si].key_exchange = (uint8_t*)NOXTLS_MALLOC(shares[si].key_exchange_len);
                    }
                    if(shares[si].key_exchange == NULL) {
                        ks_setup_failed = 1U;
                    } else {
                        noxtls_copy_u8(shares[si].key_exchange, (size_t)shares[si].key_exchange_len, &encoded_entry[4], (size_t)shares[si].key_exchange_len);
                        ctx->hs->client_key_shares_count = si + 1U;
                    }
                }
            }
            if(ks_setup_failed != 0U) {
                tls13_connect_log_fail(ctx, (const uint8_t *)"send_client_hello/key_share", NOXTLS_RETURN_FAILED);
#if NOXTLS_FEATURE_ML_KEM
                (void)noxtls_free(shares);
#endif
                ctx->hs->client_key_shares_count = 0U;
                if(client_hello != ctx->handshake_workspace) {
                    NOXTLS_SECURE_FREE(client_hello, client_hello_capacity);
                } else if(ctx->handshake_workspace != NULL) {
                    noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE));
                } else {
                    /* MISRA 15.7: no remaining alternative */
                }
                return NOXTLS_RETURN_FAILED;
            }

#if NOXTLS_FEATURE_ML_KEM
            if((emit_mlkem768 != 0U) || (emit_mlkem1024 != 0U) || ((emit_hybrid768 != 0U) && (ecdhe_ctx != NULL))) {
                noxtls_mlkem_param_t mlkem_param = (emit_mlkem1024 != 0U) ? NOXTLS_MLKEM_1024 : NOXTLS_MLKEM_768;
                uint16_t standalone_group = (emit_mlkem1024 != 0U) ? TLS_NAMED_GROUP_MLKEM1024 : TLS_NAMED_GROUP_MLKEM768;
                uint8_t emit_hybrid_share = ((emit_mlkem1024 == 0U) && (emit_hybrid768 != 0U)) ? 1U : 0U;
                uint32_t mlkem_pk_len = noxtls_mlkem_public_key_len(mlkem_param);
                uint32_t mlkem_sk_len = noxtls_mlkem_secret_key_len(mlkem_param);
                if((noxtls_mlkem_keygen(mlkem_param, ctx->hs->mlkem_client_public_key, ctx->hs->mlkem_client_secret_key) == NOXTLS_RETURN_SUCCESS) &&
                   (mlkem_pk_len > 0U) && (mlkem_sk_len > 0U)) {
                    uint8_t *hybrid_payload = NULL;
                    uint32_t hybrid_len = (uint32_t)(NOXTLS_X25519_KEY_SIZE + mlkem_pk_len);
                    uint8_t pq_alloc_failed = 0U;

                    ctx->hs->mlkem_client_public_key_len = mlkem_pk_len;
                    ctx->hs->mlkem_client_secret_key_len = mlkem_sk_len;

                    if(((emit_mlkem768 != 0U) || (emit_mlkem1024 != 0U)) && ((key_share_entries_len + 4U + mlkem_pk_len) <= sizeof(key_share_entries)) &&
                       (ctx->hs->client_key_shares_count < shares_capacity)) {
                        tls13_write_uint16(&key_share_entries[key_share_entries_len], standalone_group);
                        tls13_write_uint16(&key_share_entries[key_share_entries_len + 2U], (uint16_t)mlkem_pk_len);
                        noxtls_copy_u8(&key_share_entries[key_share_entries_len + 4U], sizeof(key_share_entries) - (size_t)(key_share_entries_len + 4U), ctx->hs->mlkem_client_public_key, (size_t)(mlkem_pk_len));
                        key_share_entries_len += 4U + mlkem_pk_len;

                        shares[ctx->hs->client_key_shares_count].group = standalone_group;
                        shares[ctx->hs->client_key_shares_count].key_exchange_len = (uint16_t)mlkem_pk_len;
                        shares[ctx->hs->client_key_shares_count].key_exchange = (uint8_t*)NOXTLS_MALLOC(mlkem_pk_len);
                        if(shares[ctx->hs->client_key_shares_count].key_exchange == NULL) {
                            pq_alloc_failed = 1U;
                        } else {
                            noxtls_copy_u8(shares[ctx->hs->client_key_shares_count].key_exchange, (size_t)mlkem_pk_len, ctx->hs->mlkem_client_public_key, (size_t)mlkem_pk_len);
                            ctx->hs->client_key_shares_count += 1U;
                        }
                    }

                    if((pq_alloc_failed == 0U) && (emit_hybrid_share != 0U) && (ecdhe_ctx != NULL) &&
                       ((key_share_entries_len + 4U + hybrid_len) <= sizeof(key_share_entries)) &&
                       (ctx->hs->client_key_shares_count < shares_capacity)) {
                        tls13_write_uint16(&key_share_entries[key_share_entries_len], TLS_NAMED_GROUP_X25519_MLKEM768);
                        tls13_write_uint16(&key_share_entries[key_share_entries_len + 2U], (uint16_t)hybrid_len);
                        key_share_entries_len += 4U;
                        noxtls_copy_u8(&key_share_entries[key_share_entries_len], sizeof(key_share_entries) - (size_t)(key_share_entries_len), ctx->hs->mlkem_client_public_key, (size_t)(mlkem_pk_len));
                        key_share_entries_len += mlkem_pk_len;
                        noxtls_copy_u8(&key_share_entries[key_share_entries_len], sizeof(key_share_entries) - (size_t)(key_share_entries_len), ecdhe_ctx->x25519_public_key, (size_t)(NOXTLS_X25519_KEY_SIZE));
                        key_share_entries_len += NOXTLS_X25519_KEY_SIZE;

                        hybrid_payload = (uint8_t*)NOXTLS_MALLOC(hybrid_len);
                        if(hybrid_payload == NULL) {
                            pq_alloc_failed = 1U;
                        } else {
                            uint32_t h_off = 0U;
                            shares[ctx->hs->client_key_shares_count].group = TLS_NAMED_GROUP_X25519_MLKEM768;
                            shares[ctx->hs->client_key_shares_count].key_exchange_len = (uint16_t)hybrid_len;
                            shares[ctx->hs->client_key_shares_count].key_exchange = hybrid_payload;
                            noxtls_copy_u8(&hybrid_payload[h_off], (size_t)(hybrid_len), ctx->hs->mlkem_client_public_key, (size_t)(mlkem_pk_len));
                            h_off += mlkem_pk_len;
                            noxtls_copy_u8(&hybrid_payload[h_off], (size_t)(hybrid_len - h_off), ecdhe_ctx->x25519_public_key, (size_t)(NOXTLS_X25519_KEY_SIZE));
                            ctx->hs->client_key_shares_count += 1U;
                        }
                    }
                    if(pq_alloc_failed != 0U) {
                        uint32_t fi = 0U;
                        for(fi = 0U; fi < ctx->hs->client_key_shares_count; fi += 1U) {
                            if((shares[fi].key_exchange != NULL) && (shares[fi].key_exchange != ctx->hs->client_key_share_inline_buf)) {
                                (void)noxtls_free(shares[fi].key_exchange);
                            }
                        }
                        (void)noxtls_free(shares);
                        ctx->hs->client_key_shares_count = 0U;
                        if(client_hello != ctx->handshake_workspace) {
                            NOXTLS_SECURE_FREE(client_hello, client_hello_capacity);
                        } else if(ctx->handshake_workspace != NULL) {
                            noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE));
                        } else {
                            /* MISRA 15.7: no remaining alternative */
                        }
                        return NOXTLS_RETURN_FAILED;
                    }
                }
            }
#endif
        }
            }
        ctx->hs->client_key_shares = shares;
    }
    
    /* Server Name (SNI) */
    if((ctx->server_name != NULL) && (ctx->server_name_len > 0U)) {
        uint32_t ext_start = offset;
        uint32_t sni_list_len = 1U + 2U + (uint32_t)ctx->server_name_len;
        uint32_t sni_ext_len = (uint32_t)(2U + sni_list_len);
        client_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)TLS_EXTENSION_SERVER_NAME >> 8U) & 0xFFU);
        offset += 1U;
        client_hello[offset] = (uint8_t)(TLS_EXTENSION_SERVER_NAME & 0xFFU);
        offset += 1U;
        client_hello[offset] = (uint8_t)(((uint32_t)(sni_ext_len) >> 8U) & 0xFFU);
        offset += 1U;
        client_hello[offset] = (uint8_t)(sni_ext_len & 0xFFU);
        offset += 1U;
        client_hello[offset] = (uint8_t)(((uint32_t)(sni_list_len) >> 8U) & 0xFFU);
        offset += 1U;
        client_hello[offset] = (uint8_t)(sni_list_len & 0xFFU);
        offset += 1U;
        client_hello[offset] = 0x00U; /* host_name */
        offset += 1U;
        client_hello[offset] = (uint8_t)(((uint32_t)ctx->server_name_len >> 8U) & 0xFFU);
        offset += 1U;
        client_hello[offset] = (uint8_t)(ctx->server_name_len & 0xFFU);
        offset += 1U;
        {
            uint32_t si = 0U;
            for(si = 0U; si < ctx->server_name_len; si += 1U) {
                client_hello[offset + si] = (uint8_t)ctx->server_name[si];
            }
        }
        offset += ctx->server_name_len;
        (void)ext_start;
    }

    /* Supported Versions */
    client_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)TLS_EXTENSION_SUPPORTED_VERSIONS >> 8U) & 0xFFU);
    offset += 1U;
    client_hello[offset] = (uint8_t)(TLS_EXTENSION_SUPPORTED_VERSIONS & 0xFFU);
    offset += 1U;
    if(tls13_cnsa2_strict(ctx) != 0) {
        client_hello[offset] = 0x00U;
        offset += 1U;
        client_hello[offset] = 0x03U;
        offset += 1U;
        client_hello[offset] = 0x02U;
        offset += 1U;
        if(tls13_is_dtls(ctx) != 0) {
            client_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)DTLS_VERSION_1_3 >> 8U) & 0xFFU);
            offset += 1U;
            client_hello[offset] = (uint8_t)(DTLS_VERSION_1_3 & 0xFFU);
            offset += 1U;
        } else {
            client_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)TLS_VERSION_1_3 >> 8U) & 0xFFU);
            offset += 1U;
            client_hello[offset] = (uint8_t)(TLS_VERSION_1_3 & 0xFFU);
            offset += 1U;
        }
    } else if(tls13_is_dtls(ctx) != 0) {
#if NOXTLS_FEATURE_TLS12
        /* Offer DTLS 1.3 and 1.2 so peers that only accept 1.2 can negotiate. */
        client_hello[offset] = 0x00U;
        offset += 1U;
        client_hello[offset] = 0x05U;
        offset += 1U;
        client_hello[offset] = 0x04U;
        offset += 1U;
        client_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)DTLS_VERSION_1_3 >> 8U) & 0xFFU);
        offset += 1U;
        client_hello[offset] = (uint8_t)(DTLS_VERSION_1_3 & 0xFFU);
        offset += 1U;
        client_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)DTLS_VERSION_1_2 >> 8U) & 0xFFU);
        offset += 1U;
        client_hello[offset] = (uint8_t)(DTLS_VERSION_1_2 & 0xFFU);
        offset += 1U;
#else
        client_hello[offset] = 0x00U;
        offset += 1U;
        client_hello[offset] = 0x03U;
        offset += 1U;
        client_hello[offset] = 0x02U;
        offset += 1U;
        client_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)DTLS_VERSION_1_3 >> 8U) & 0xFFU);
        offset += 1U;
        client_hello[offset] = (uint8_t)(DTLS_VERSION_1_3 & 0xFFU);
        offset += 1U;
#endif
    } else {
        client_hello[offset] = 0x00U;
        offset += 1U;
        client_hello[offset] = 0x05U;
        offset += 1U;
        client_hello[offset] = 0x04U;
        offset += 1U;
        client_hello[offset] = 0x03U;
        offset += 1U;
        client_hello[offset] = 0x04U;
        offset += 1U;
        client_hello[offset] = 0x03U;
        offset += 1U;
        client_hello[offset] = 0x03U;
        offset += 1U;
    }

#if NOXTLS_FEATURE_TLS12
    /* EC point formats: required by many TLS 1.2 stacks for ECDHE when this
     * ClientHello is used to negotiate TLS 1.2 (RFC 8422; omitted in pure TLS 1.3). */
    if((tls13_is_dtls(ctx) == 0)) {
        client_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)TLS_EXTENSION_EC_POINT_FORMATS >> 8U) & 0xFFU);
        offset += 1U;
        client_hello[offset] = (uint8_t)(TLS_EXTENSION_EC_POINT_FORMATS & 0xFFU);
        offset += 1U;
        client_hello[offset] = 0x00U;
        offset += 1U;
        client_hello[offset] = 0x02U;
        offset += 1U;
        client_hello[offset] = 0x01U;
        offset += 1U;
        client_hello[offset] = 0x00U; /* uncompressed */
        offset += 1U;
    }
#endif

    /* Supported Groups */
    client_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)TLS_EXTENSION_SUPPORTED_GROUPS >> 8U) & 0xFFU);
    offset += 1U;
    client_hello[offset] = (uint8_t)(TLS_EXTENSION_SUPPORTED_GROUPS & 0xFFU);
    offset += 1U;
    uint16_t groups_len = (uint16_t)(supported_groups_count * sizeof(uint16_t));
#if NOXTLS_TLS_ALGORITHM_FILTER
    groups_len = 0U;
    for(uint32_t i = 0U; i < supported_groups_count; i += 1U) {
        if(noxtls_tls_named_group_is_available(supported_groups_list[i]) != 0) {
            groups_len = (uint16_t)(groups_len + 2U);
        }
    }
#endif
    client_hello[offset] = (uint8_t)((groups_len + 2U) >> 8U);
    offset += 1U;
    client_hello[offset] = (uint8_t)((groups_len + 2U) & 0xFFU);
    offset += 1U;
    client_hello[offset] = (uint8_t)(((uint32_t)(groups_len) >> 8U) & 0xFFU);
    offset += 1U;
    client_hello[offset] = (uint8_t)(groups_len & 0xFFU);
    offset += 1U;
    for(uint32_t i = 0U; i < supported_groups_count; i += 1U) {
#if NOXTLS_TLS_ALGORITHM_FILTER
        if(noxtls_tls_named_group_is_available(supported_groups_list[i]) == 0) {
            continue;
        }
#endif
        client_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)supported_groups_list[i] >> 8U) & 0xFFU);
        offset += 1U;
        client_hello[offset] = (uint8_t)(supported_groups_list[i] & 0xFFU);
        offset += 1U;
    }

    /* Signature Algorithms */
    client_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)TLS_EXTENSION_SIGNATURE_ALGORITHMS >> 8U) & 0xFFU);
    offset += 1U;
    client_hello[offset] = (uint8_t)(TLS_EXTENSION_SIGNATURE_ALGORITHMS & 0xFFU);
    offset += 1U;
    uint16_t sig_len = (uint16_t)(signature_algorithms_count * sizeof(uint16_t));
#if NOXTLS_TLS_ALGORITHM_FILTER
    sig_len = 0U;
    for(uint32_t i = 0U; i < signature_algorithms_count; i += 1U) {
        if(noxtls_tls_signature_scheme_is_available(signature_algorithms_list[i]) != 0) {
            sig_len = (uint16_t)(sig_len + 2U);
        }
    }
#endif
    client_hello[offset] = (uint8_t)((sig_len + 2U) >> 8U);
    offset += 1U;
    client_hello[offset] = (uint8_t)((sig_len + 2U) & 0xFFU);
    offset += 1U;
    client_hello[offset] = (uint8_t)(((uint32_t)(sig_len) >> 8U) & 0xFFU);
    offset += 1U;
    client_hello[offset] = (uint8_t)(sig_len & 0xFFU);
    offset += 1U;
    for(uint32_t i = 0U; i < signature_algorithms_count; i += 1U) {
#if NOXTLS_TLS_ALGORITHM_FILTER
        if(noxtls_tls_signature_scheme_is_available(signature_algorithms_list[i]) == 0) {
            continue;
        }
#endif
        client_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)signature_algorithms_list[i] >> 8U) & 0xFFU);
        offset += 1U;
        client_hello[offset] = (uint8_t)(signature_algorithms_list[i] & 0xFFU);
        offset += 1U;
    }

    /* RFC 8449 Record Size Limit: max plaintext we are willing to receive (always offered
     * by a context with a record budget, which cannot receive larger records) */
    if(((ctx->record_size_limit_recv > 0U) || (ctx->base.base.record_budget != 0U)) &&
       (ctx->record_size_limit_off == 0U)) {
        uint16_t rsl = tls13_record_size_limit_advertised(ctx);
        client_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)TLS_EXTENSION_RECORD_SIZE_LIMIT >> 8U) & 0xFFU);
        offset += 1U;
        client_hello[offset] = (uint8_t)(TLS_EXTENSION_RECORD_SIZE_LIMIT & 0xFFU);
        offset += 1U;
        client_hello[offset] = 0x00U;
        offset += 1U;
        client_hello[offset] = 0x02U;
        offset += 1U;
        client_hello[offset] = (uint8_t)(((uint32_t)(rsl) >> 8U) & 0xFFU);
        offset += 1U;
        client_hello[offset] = (uint8_t)(rsl & 0xFFU);
        offset += 1U;
    }

    /* Key Share (required for normal TLS 1.3 and ECDHE-PSK) */
    if(include_key_share != 0U) {
        uint16_t key_share_list_len = (uint16_t)key_share_entries_len;
        uint16_t key_share_ext_len = (uint16_t)(key_share_entries_len + 2U);
        client_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)TLS_EXTENSION_KEY_SHARE >> 8U) & 0xFFU);
        offset += 1U;
        client_hello[offset] = (uint8_t)(TLS_EXTENSION_KEY_SHARE & 0xFFU);
        offset += 1U;
        client_hello[offset] = (uint8_t)(((uint32_t)(key_share_ext_len) >> 8U) & 0xFFU);
        offset += 1U;
        client_hello[offset] = (uint8_t)(key_share_ext_len & 0xFFU);
        offset += 1U;
        client_hello[offset] = (uint8_t)(((uint32_t)(key_share_list_len) >> 8U) & 0xFFU);
        offset += 1U;
        client_hello[offset] = (uint8_t)(key_share_list_len & 0xFFU);
        offset += 1U;
#if NOXTLS_FEATURE_HQC
        if(hqc != NULL) {
            const tls13_key_share_entry_t *share = ctx->hs->client_key_shares;
            tls13_write_uint16(&client_hello[offset], share->group);
            tls13_write_uint16(&client_hello[offset + 2U], share->key_exchange_len);
            noxtls_copy_u8(&client_hello[offset + 4U], client_hello_capacity - offset - 4U,
                           share->key_exchange, share->key_exchange_len);
        } else
#endif
        {
            noxtls_copy_u8(&client_hello[offset], (size_t)client_hello_capacity - (size_t)(offset),
                           key_share_entries, (size_t)(key_share_entries_len));
        }
        offset += key_share_entries_len;
    }

    /* Cookie (TLS 1.3 and DTLS 1.3 HelloRetryRequest, RFC 8446 Section 4.2.2 / NX-B14) */
    {
        const uint8_t *cookie_data = NULL;
        uint16_t cookie_len = 0U;
        if((dtls_hrr_cookie != NULL) && (dtls_hrr_cookie_len > 0U)) {
            cookie_data = dtls_hrr_cookie;
            cookie_len = (uint16_t)dtls_hrr_cookie_len;
        }
#if NOXTLS_FEATURE_DTLS
        else if((tls13_is_dtls(ctx) != 0) && (ctx->base.cookie_len > 0U)) {
            cookie_data = ctx->base.cookie;
            cookie_len = (uint16_t)ctx->base.cookie_len;
        }
#endif
        else {
            /* MISRA 15.7: no cookie to send */
        }
        if((cookie_data != NULL) && (cookie_len > 0U)) {
            uint16_t cookie_ext_len = (uint16_t)(2U + cookie_len);
            client_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)TLS_EXTENSION_COOKIE >> 8U) & 0xFFU);
            offset += 1U;
            client_hello[offset] = (uint8_t)(TLS_EXTENSION_COOKIE & 0xFFU);
            offset += 1U;
            client_hello[offset] = (uint8_t)(((uint32_t)(cookie_ext_len) >> 8U) & 0xFFU);
            offset += 1U;
            client_hello[offset] = (uint8_t)(cookie_ext_len & 0xFFU);
            offset += 1U;
            client_hello[offset] = (uint8_t)(((uint32_t)(cookie_len) >> 8U) & 0xFFU);
            offset += 1U;
            client_hello[offset] = (uint8_t)(cookie_len & 0xFFU);
            offset += 1U;
            noxtls_copy_u8(&client_hello[offset], (size_t)client_hello_capacity - (size_t)(offset), cookie_data, (size_t)(cookie_len));
            offset += cookie_len;
        }
    }

    /* Connection ID (RFC 9146/9147): DTLS 1.3 only; zero-length = prepared but no CID requested */
    if(tls13_is_dtls(ctx) != 0) {
        client_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)TLS_EXTENSION_CONNECTION_ID >> 8U) & 0xFFU);
        offset += 1U;
        client_hello[offset] = (uint8_t)(TLS_EXTENSION_CONNECTION_ID & 0xFFU);
        offset += 1U;
        client_hello[offset] = 0x00U;
        offset += 1U;
        client_hello[offset] = 0x01U; /* extension data length */
        offset += 1U;
        client_hello[offset] = 0x00U; /* ConnectionId: zero-length cid */
        offset += 1U;
    }

#if NOXTLS_FEATURE_TLS12
    /* RFC 5077 session_ticket: allows TLS 1.2 peers to issue/resume tickets after downgrade. */
    if((tls13_is_dtls(ctx) == 0)) {
        uint16_t tlen = 0U;
        uint8_t ticket_buf[TLS12_TICKET_MAX_LEN];
        {
            noxtls_return_t ticket_rc = NOXTLS_RETURN_FAILED;
            if(noxtls_tls12_client_session_matches_name(ctx->server_name, ctx->server_name_len) != 0) {
                ticket_rc = noxtls_tls12_client_session_copy_ticket(ticket_buf, (uint16_t)sizeof(ticket_buf), &tlen);
            }
            if((ticket_rc == NOXTLS_RETURN_SUCCESS) && (tlen > 0U)) {
            client_hello[offset] = (uint8_t)((((uint32_t)TLS_EXTENSION_SESSION_TICKET >> 8U)) & 0xFFU);
            offset += 1U;
            client_hello[offset] = (uint8_t)(TLS_EXTENSION_SESSION_TICKET & 0xFFU);
            offset += 1U;
            client_hello[offset] = (uint8_t)(((uint32_t)tlen) >> 8U);
            offset += 1U;
            client_hello[offset] = (uint8_t)(tlen & 0xFFU);
            offset += 1U;
            noxtls_copy_u8(&client_hello[offset], (size_t)client_hello_capacity - (size_t)(offset), ticket_buf, (size_t)(tlen));
            offset += tlen;
        } else {
            client_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)TLS_EXTENSION_SESSION_TICKET >> 8U) & 0xFFU);
            offset += 1U;
            client_hello[offset] = (uint8_t)(TLS_EXTENSION_SESSION_TICKET & 0xFFU);
            offset += 1U;
            client_hello[offset] = 0x00U;
            offset += 1U;
            client_hello[offset] = 0x00U;
            offset += 1U;
        }
        }
    }
#endif

    ctx->hs->client_offered_psk = (offer_psk != 0U) ? 1U : 0U;
    ctx->hs->client_offered_psk_ke = 0U;
    if(offer_psk != 0U) {
        /* SECURITY (NX-B14): only offer psk_ke when explicitly selected as preferred mode
         * (or when no key share is sent), preserving forward secrecy by default. */
        uint8_t allow_psk_ke = ((include_key_share == 0U) ||
                                (ctx->psk_preferred_mode == (uint8_t)TLS13_PSK_KE_MODE_PSK_KE)) ? 1U : 0U;
        uint8_t modes_len = ((include_key_share != 0U) && (allow_psk_ke != 0U)) ? 2U : 1U;
        ctx->hs->client_offered_psk_ke = allow_psk_ke;
        client_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)TLS_EXTENSION_PSK_KEY_EXCHANGE_MODES >> 8U) & 0xFFU);
        offset += 1U;
        client_hello[offset] = (uint8_t)(TLS_EXTENSION_PSK_KEY_EXCHANGE_MODES & 0xFFU);
        offset += 1U;
        client_hello[offset] = 0x00U;
        offset += 1U;
        client_hello[offset] = (uint8_t)(1U + modes_len);
        offset += 1U;
        client_hello[offset] = modes_len;
        offset += 1U;
        if(include_key_share != 0U) {
            client_hello[offset] = TLS13_PSK_KE_MODE_PSK_DHE_KE;
            offset += 1U;
            if(allow_psk_ke != 0U) {
                client_hello[offset] = TLS13_PSK_KE_MODE_PSK_KE;
                offset += 1U;
            }
        } else {
            client_hello[offset] = TLS13_PSK_KE_MODE_PSK_KE;
            offset += 1U;
        }

        /*
         * early_data (RFC 8446 4.2.10): offer 0-RTT when resuming, but never in the
         * ClientHello sent after a HelloRetryRequest (RFC 8446 4.1.2).
         */
        ctx->hs->client_offered_early_data = 0U;
        if((offer_resumption != 0U) && (resend_after_hrr == 0U) && (ctx->hs->client_hrr_seen == 0U) &&
           (tls13_cnsa2_enabled(ctx) == 0)) {
            ctx->hs->client_offered_early_data = 1U;
            client_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)TLS_EXTENSION_EARLY_DATA >> 8U) & 0xFFU);
            offset += 1U;
            client_hello[offset] = (uint8_t)(TLS_EXTENSION_EARLY_DATA & 0xFFU);
            offset += 1U;
            client_hello[offset] = 0x00U;
            offset += 1U;
            client_hello[offset] = 0x00U;
            offset += 1U;
        }

        /* pre_shared_key must be the last ClientHello extension */
        client_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)TLS_EXTENSION_PRE_SHARED_KEY >> 8U) & 0xFFU);
        offset += 1U;
        client_hello[offset] = (uint8_t)(TLS_EXTENSION_PRE_SHARED_KEY & 0xFFU);
        offset += 1U;
        {
            uint32_t psk_ext_len_pos = offset;
            uint32_t psk_ext_start = 0U;
            uint16_t psk_identities_len = 0U;
            uint16_t psk_binders_len = 0U;
            uint32_t identities_start = 0U;

            client_hello[offset] = 0x00U;
            offset += 1U;
            client_hello[offset] = 0x00U;
            offset += 1U;
            psk_ext_start = offset;

            identities_start = offset + 2U;
            if(offer_resumption != 0U) {
                psk_identities_len += (uint16_t)(2U + ctx->ticket_identity_len + 4U);
            }
            if(offer_external_psk != 0U) {
                psk_identities_len += (uint16_t)(2U + ctx->hs->psk_identity_len + 4U);
            }
            client_hello[offset] = (uint8_t)(((uint32_t)(psk_identities_len) >> 8U));
            offset += 1U;
            client_hello[offset] = (uint8_t)(psk_identities_len & 0xFFU);
            offset += 1U;

            if(offer_resumption != 0U) {
                client_hello[offset] = (uint8_t)(((uint32_t)ctx->ticket_identity_len) >> 8U);
                offset += 1U;
                client_hello[offset] = (uint8_t)(ctx->ticket_identity_len & 0xFFU);
                offset += 1U;
                noxtls_copy_u8(&client_hello[offset], (size_t)client_hello_capacity - (size_t)(offset), ctx->ticket_identity, (size_t)(ctx->ticket_identity_len));
                offset += ctx->ticket_identity_len;
                client_hello[offset] = 0x00U;
                offset += 1U;
                client_hello[offset] = 0x00U;
                offset += 1U;
                client_hello[offset] = 0x00U;
                offset += 1U;
                client_hello[offset] = 0x00U;
                offset += 1U;
            }
            if(offer_external_psk != 0U) {
                client_hello[offset] = (uint8_t)(((uint32_t)ctx->hs->psk_identity_len) >> 8U);
                offset += 1U;
                client_hello[offset] = (uint8_t)(ctx->hs->psk_identity_len & 0xFFU);
                offset += 1U;
                noxtls_copy_u8(&client_hello[offset], (size_t)client_hello_capacity - (size_t)(offset), ctx->hs->psk_identity, (size_t)(ctx->hs->psk_identity_len));
                offset += ctx->hs->psk_identity_len;
                client_hello[offset] = 0x00U;
                offset += 1U;
                client_hello[offset] = 0x00U;
                offset += 1U;
                client_hello[offset] = 0x00U;
                offset += 1U;
                client_hello[offset] = 0x00U;
                offset += 1U;
            }

            psk_binder_len = (uint16_t)psk_hash_len;
            {
                uint16_t binders = 0U;
                if(offer_resumption != 0U) {
                    binders = (uint16_t)(binders + 1U + psk_binder_len);
                }
                if(offer_external_psk != 0U) {
                    binders = (uint16_t)(binders + 1U + psk_binder_len);
                }
                psk_binders_len = binders;
            }
            client_hello[offset] = (uint8_t)(((uint32_t)(psk_binders_len) >> 8U));
            offset += 1U;
            client_hello[offset] = (uint8_t)(psk_binders_len & 0xFFU);
            offset += 1U;
            if(offer_resumption != 0U) {
                client_hello[offset] = (uint8_t)psk_binder_len;
                offset += 1U;
                resumption_binder_offset = offset;
                noxtls_secure_zero((&client_hello[offset]), (size_t)(psk_binder_len));
                offset += psk_binder_len;
            }
            if(offer_external_psk != 0U) {
                client_hello[offset] = (uint8_t)psk_binder_len;
                offset += 1U;
                external_binder_offset = offset;
                noxtls_secure_zero((&client_hello[offset]), (size_t)(psk_binder_len));
                offset += psk_binder_len;
            }

            {
                uint16_t psk_ext_len = (uint16_t)(offset - psk_ext_start);
                client_hello[psk_ext_len_pos] = (uint8_t)(((uint32_t)(psk_ext_len) >> 8U));
                client_hello[psk_ext_len_pos + 1U] = (uint8_t)(psk_ext_len & 0xFFU);
            }
            (void)identities_start;
        }
    }

    /* Update extensions length */
    uint32_t extensions_len32 = (uint32_t)(offset - extensions_start - 2U);
    if(extensions_len32 > (uint32_t)UINT16_MAX) {
        if(client_hello != ctx->handshake_workspace) { NOXTLS_SECURE_FREE(client_hello, client_hello_capacity); } else if(ctx->handshake_workspace != NULL) { noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE)); }
                 else {
                     /* MISRA 15.7: no remaining alternative */
                 }
        return NOXTLS_RETURN_FAILED;
    }
    uint16_t extensions_len = (uint16_t)extensions_len32;
    client_hello[extensions_start] = (uint8_t)((((uint32_t)(extensions_len) >> 8U)) & 0xFFU);
    client_hello[extensions_start + 1U] = (uint8_t)(extensions_len & 0xFFU);
    
    /* Update handshake noxtls_message length */
    uint32_t handshake_len = (uint32_t)(offset - 4U);
    client_hello[1] = (uint8_t)((((uint32_t)handshake_len) >> 16U) & 0xFFU);
    client_hello[2] = (uint8_t)((((uint32_t)handshake_len) >> 8U) & 0xFFU);
    client_hello[3] = (uint8_t)(handshake_len & 0xFFU);
    if((offer_psk != 0U) && (psk_binder_len > 0U)) {
        uint8_t binder[64];
        noxtls_return_t psk_rc = NOXTLS_RETURN_FAILED;
        if((offer_resumption != 0U) && (resumption_binder_offset > 0U)) {
            psk_rc = tls13_psk_compute_resumption_binder(psk_hash_algo, TLS13_LABEL_DTLS(ctx),
                                                         ctx->resumption_psk, ctx->resumption_psk_len,
                                                         ctx->ticket_nonce, ctx->ticket_nonce_len,
                                                         client_hello, offset,
                                                         resumption_binder_offset, psk_binder_len,
                                                         binder,
                                                         binder_transcript_prefix,
                                                         binder_transcript_prefix_len);
            if(psk_rc != NOXTLS_RETURN_SUCCESS) {
                tls13_connect_log_fail(ctx, (const uint8_t[]){ (uint8_t)'s', (uint8_t)'e', (uint8_t)'n', (uint8_t)'d', (uint8_t)'_', (uint8_t)'c', (uint8_t)'l', (uint8_t)'i', (uint8_t)'e', (uint8_t)'n', (uint8_t)'t', (uint8_t)'_', (uint8_t)'h', (uint8_t)'e', (uint8_t)'l', (uint8_t)'l', (uint8_t)'o', (uint8_t)'/', (uint8_t)'r', (uint8_t)'e', (uint8_t)'s', (uint8_t)'u', (uint8_t)'m', (uint8_t)'p', (uint8_t)'t', (uint8_t)'i', (uint8_t)'o', (uint8_t)'n', (uint8_t)'_', (uint8_t)'b', (uint8_t)'i', (uint8_t)'n', (uint8_t)'d', (uint8_t)'e', (uint8_t)'r', 0 }, psk_rc);
                if(client_hello != ctx->handshake_workspace) { NOXTLS_SECURE_FREE(client_hello, client_hello_capacity); } else if(ctx->handshake_workspace != NULL) { noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE)); }
                         else {
                             /* MISRA 15.7: no remaining alternative */
                         }
                return psk_rc;
            }
            noxtls_copy_u8(&client_hello[resumption_binder_offset], (size_t)client_hello_capacity - (size_t)(resumption_binder_offset), binder, (size_t)(psk_binder_len));
        }
        if((offer_external_psk != 0U) && (external_binder_offset > 0U)) {
            const uint8_t *psk_fail_step = NULL;
            psk_rc = tls13_psk_compute_external_binder(psk_hash_algo, TLS13_LABEL_DTLS(ctx),
                                                       ctx->hs->psk_key, ctx->hs->psk_key_len,
                                                       client_hello, offset,
                                                       external_binder_offset, psk_binder_len,
                                                       binder,
                                                       binder_transcript_prefix,
                                                       binder_transcript_prefix_len,
                                                       &psk_fail_step);
            if(psk_rc != NOXTLS_RETURN_SUCCESS) {
                tls13_connect_log_fail_detail(ctx, (const uint8_t[]){ (uint8_t)'s', (uint8_t)'e', (uint8_t)'n', (uint8_t)'d', (uint8_t)'_', (uint8_t)'c', (uint8_t)'l', (uint8_t)'i', (uint8_t)'e', (uint8_t)'n', (uint8_t)'t', (uint8_t)'_', (uint8_t)'h', (uint8_t)'e', (uint8_t)'l', (uint8_t)'l', (uint8_t)'o', (uint8_t)'/', (uint8_t)'e', (uint8_t)'x', (uint8_t)'t', (uint8_t)'e', (uint8_t)'r', (uint8_t)'n', (uint8_t)'a', (uint8_t)'l', (uint8_t)'_', (uint8_t)'b', (uint8_t)'i', (uint8_t)'n', (uint8_t)'d', (uint8_t)'e', (uint8_t)'r', 0 }, psk_fail_step, psk_rc);
                if(client_hello != ctx->handshake_workspace) { NOXTLS_SECURE_FREE(client_hello, client_hello_capacity); } else if(ctx->handshake_workspace != NULL) { noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE)); }
                         else {
                             /* MISRA 15.7: no remaining alternative */
                         }
                return psk_rc;
            }
            if(binder_transcript_prefix_len > 0U) {
                uint8_t prefix_hash[64];
                uint32_t prefix_hash_len = (uint32_t)sizeof(prefix_hash);
                if(tls13_hash_messages(psk_hash_algo,
                                       binder_transcript_prefix,
                                       binder_transcript_prefix_len,
                                       prefix_hash,
                                       &prefix_hash_len) == NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] send_client_hello: external binder prefix_hash=%02X%02X%02X%02X len=%lu binder=%02X%02X%02X%02X\n",
                                        prefix_hash[0],
                                        prefix_hash[1],
                                        prefix_hash[2],
                                        prefix_hash[3],
                                        (unsigned long)binder_transcript_prefix_len,
                                        binder[0],
                                        binder[1],
                                        binder[2],
                                        binder[3]);
                }
            }
            noxtls_copy_u8(&client_hello[external_binder_offset], (size_t)client_hello_capacity - (size_t)(external_binder_offset), binder, (size_t)(psk_binder_len));
        }
    }
    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] client_hello: len=%u\n", handshake_len + 4U);
    
    /* Append to handshake transcript */
    {
        noxtls_return_t append_rc = tls13_append_handshake_message(ctx, client_hello, offset);
        if(append_rc != NOXTLS_RETURN_SUCCESS) {
            tls13_connect_log_fail(ctx, (const uint8_t[]){ (uint8_t)'s', (uint8_t)'e', (uint8_t)'n', (uint8_t)'d', (uint8_t)'_', (uint8_t)'c', (uint8_t)'l', (uint8_t)'i', (uint8_t)'e', (uint8_t)'n', (uint8_t)'t', (uint8_t)'_', (uint8_t)'h', (uint8_t)'e', (uint8_t)'l', (uint8_t)'l', (uint8_t)'o', (uint8_t)'/', (uint8_t)'a', (uint8_t)'p', (uint8_t)'p', (uint8_t)'e', (uint8_t)'n', (uint8_t)'d', (uint8_t)'_', (uint8_t)'t', (uint8_t)'r', (uint8_t)'a', (uint8_t)'n', (uint8_t)'s', (uint8_t)'c', (uint8_t)'r', (uint8_t)'i', (uint8_t)'p', (uint8_t)'t', 0 }, append_rc);
            if(client_hello != ctx->handshake_workspace) { NOXTLS_SECURE_FREE(client_hello, client_hello_capacity); } else if(ctx->handshake_workspace != NULL) { noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE)); }
                     else {
                         /* MISRA 15.7: no remaining alternative */
                     }
            return append_rc;
        }
    }

    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] client_hello hex:\n");
    for(uint32_t i = 0U; i < offset; i += 1U) {
        (void)noxtls_debug_printf((const uint8_t *)"%02X", client_hello[i]);
        if(((i + 1U) & 31U) == 0U) {
            (void)noxtls_debug_printf((const uint8_t *)"\n");
        }
    }
    if((offset % 32U) != 0U) {
        (void)noxtls_debug_printf((const uint8_t *)"\n");
    }

    /* Send via record layer.
     * BoGo ExpectInitialRecordVersion: TLS ClientHello uses record version 0x0301. */
    {
        uint16_t saved_ver = (uint16_t)(ctx->base.base.version);
        noxtls_return_t send_rc = NOXTLS_RETURN_FAILED;
        if((tls13_is_dtls(ctx) == 0)) {
            ctx->base.base.version = TLS_VERSION_1_0;
        }
        send_rc = noxtls_tls_send_record(&ctx->base.base, TLS_RECORD_HANDSHAKE, client_hello, offset);
        ctx->base.base.version = saved_ver;
        if(client_hello != ctx->handshake_workspace) {
            NOXTLS_SECURE_FREE(client_hello, client_hello_capacity);
        } else if(ctx->handshake_workspace != NULL) {
            noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE));
        }
         else {
             /* MISRA 15.7: no remaining alternative */
         }
        if(send_rc == NOXTLS_RETURN_SUCCESS) {
            if(resend_after_hrr == 0U) {
                /* SECURITY (NX-B43): CNSA 2.0 prohibits PSK/resumption, so require offer_psk == 0U. */
                ctx->cnsa2_offer_valid = ((cnsa2_prefer_first != 0U) &&
                                          (offer_psk == 0U) &&
                                          (ctx->hs->client_key_shares != NULL) &&
                                          (ctx->hs->client_key_shares_count > 0U) &&
                                          (ctx->hs->client_key_shares[0U].group == TLS_NAMED_GROUP_MLKEM1024) &&
                                          (ctx->hs->client_offered_early_data == 0U)) ? 1U : 0U;
            }
            NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_HANDSHAKE, NOXSIGHT_SEVERITY_INFO,
                            NOXTLS_EVT_CLIENT_HELLO_SENT, offset, 0U);
        } else {
            tls13_connect_log_fail(ctx, (const uint8_t[]){ (uint8_t)'s', (uint8_t)'e', (uint8_t)'n', (uint8_t)'d', (uint8_t)'_', (uint8_t)'c', (uint8_t)'l', (uint8_t)'i', (uint8_t)'e', (uint8_t)'n', (uint8_t)'t', (uint8_t)'_', (uint8_t)'h', (uint8_t)'e', (uint8_t)'l', (uint8_t)'l', (uint8_t)'o', (uint8_t)'/', (uint8_t)'s', (uint8_t)'e', (uint8_t)'n', (uint8_t)'d', (uint8_t)'_', (uint8_t)'r', (uint8_t)'e', (uint8_t)'c', (uint8_t)'o', (uint8_t)'r', (uint8_t)'d', 0 }, send_rc);
            NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_IO, NOXSIGHT_SEVERITY_ERROR,
                            NOXTLS_EVT_INTERNAL_ERROR, NOXTLS_EVT_CLIENT_HELLO_SENT, send_rc);
        }
        return send_rc;
    }
}

/**
 * @brief Client: receive and process ServerHello (cipher suite, key share, transcript update).
 * @param[in,out] ctx Client context; derives handshake keys on success.
 * @return `NOXTLS_RETURN_SUCCESS` on success; I/O, parse, or key-exchange error otherwise.
 */
noxtls_return_t noxtls_tls13_recv_server_hello(tls13_context_t *ctx)
{
    tls_record_t record;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint8_t is_hrr = 0U;
    
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    while (1 != 0) {
        is_hrr = 0U;
        rc = noxtls_tls_recv_record(&ctx->base.base, &record);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_IO, NOXSIGHT_SEVERITY_ERROR,
                            NOXTLS_EVT_INTERNAL_ERROR, NOXTLS_EVT_SERVER_HELLO_RECV, rc);
            return rc;
        }
        if(record.data == NULL) {
            return NOXTLS_RETURN_FAILED;
        }
        if(record.type == TLS_RECORD_CHANGE_CIPHER_SPEC) {
            noxtls_return_t ccs_rc = tls13_handle_peer_compat_ccs(ctx, &record);
            (void)noxtls_free(record.data);
            if(ccs_rc != NOXTLS_RETURN_SUCCESS) {
                return NOXTLS_RETURN_TLS_ERROR;
            }
            continue;
        }
#if NOXTLS_FEATURE_DTLS
        if((tls13_is_dtls(ctx) != 0) && (record.type == TLS_RECORD_ACK)) {
            if((ctx->base.read_connection_epoch == DTLS13_EPOCH_INITIAL) &&
               (ctx->base.epoch == DTLS13_EPOCH_INITIAL) &&
               (record.length > 0U)) {
                tls13_dtls_handle_ack(ctx, record.data, record.length);
            }
            (void)noxtls_free(record.data);
            continue;
        }
#endif
        if(record.type == TLS_RECORD_ALERT) {
            if((ctx->handshake_encrypted != 0U) || (record.length != TLS_ALERT_MESSAGE_LEN)) {
                (void)noxtls_free(record.data);
                tls13_send_fatal_alert(ctx, TLS_ALERT_UNEXPECTED_MESSAGE);
                ctx->peer_alert_received = 1U;
                ctx->base.base.state = TLS_STATE_CLOSED;
                return NOXTLS_RETURN_TLS_ERROR;
            }
            tls13_note_peer_alert(ctx, record.data, record.length);
            (void)noxtls_free(record.data);
            ctx->peer_alert_received = 1U;
            ctx->base.base.state = TLS_STATE_CLOSED;
            return NOXTLS_RETURN_FAILED;
        }

        (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] recv_server_hello: record type=%u len=%u\n", record.type, record.length);
    if((record.type != TLS_RECORD_HANDSHAKE) || (record.data == NULL) || (record.length < 42U)) {
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_FAILED;
    }
    
    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] recv_server_hello: hs_type=0x%02X\n", record.data[0]);
    if(record.data[0] != TLS_HANDSHAKE_SERVER_HELLO) {
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_FAILED;
    }
    /* SECURITY (NX-B14): ServerHello must consume its record exactly (no coalesced/truncated bytes). */
    {
        uint32_t sh_hs_len = ((uint32_t)record.data[1] << 16U) | ((uint32_t)record.data[2] << 8U) | (uint32_t)record.data[3];
        if((4U + sh_hs_len) != record.length) {
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
        }
    }
    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] recv_server_hello: hs_len=%u\n",
                          ((uint32_t)record.data[1] << 16U) | ((uint32_t)record.data[2] << 8U) | (uint32_t)record.data[3]);
    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] server_hello hex:\n");
    for(uint32_t i = 0U; i < record.length; i += 1U) {
        (void)noxtls_debug_printf((const uint8_t *)"%02X", record.data[i]);
        if(((i + 1U) & 31U) == 0U) {
            (void)noxtls_debug_printf((const uint8_t *)"\n");
        }
    }
    if((record.length & 31U) != 0U) {
        (void)noxtls_debug_printf((const uint8_t *)"\n");
    }

    /* Parse Server Hello */
    uint32_t offset = 4U; /* Skip handshake header */
    uint16_t sh_legacy_version = 0U;
    if((offset + 2U + (TLS_RANDOM_SIZE + 1U)) > record.length) {
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_FAILED;
    }
    sh_legacy_version = (uint16_t)(((uint16_t)record.data[offset] << 8U) | (uint16_t)record.data[offset + 1U]);
    offset += 2U; /* legacy_version */
    noxtls_copy_u8(ctx->hs->server_random, sizeof(ctx->hs->server_random), &record.data[offset], (size_t)(TLS_RANDOM_SIZE));
    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] recv_server_hello: server_random[0..3]=%02X%02X%02X%02X\n",
                          ctx->hs->server_random[0], ctx->hs->server_random[1], ctx->hs->server_random[2], ctx->hs->server_random[3]);
    {
        static const uint8_t hrr_random[TLS_RANDOM_SIZE] = {
            0xCFU, 0x21U, 0xADU, 0x74U, 0xE5U, 0x9AU, 0x61U, 0x11U,
            0xBEU, 0x1DU, 0x8CU, 0x02U, 0x1EU, 0x65U, 0xB8U, 0x91U,
            0xC2U, 0xA2U, 0x11U, 0x16U, 0x7AU, 0xBBU, 0x8CU, 0x5EU,
            0x07U, 0x9EU, 0x09U, 0xE2U, 0xC8U, 0xA8U, 0x33U, 0x9CU
        };
        if((noxtls_ct_equal(ctx->hs->server_random, hrr_random, sizeof(hrr_random)) != 0)) {
            (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] recv_server_hello: detected HelloRetryRequest (HRR)\n");
            if(ctx->received_hrr != 0U) {
                /* RFC 8446 4.1.4 / RFC 9147 4.2.1: a second HelloRetryRequest is unexpected_message. */
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_TLS_ERROR;
            }
            is_hrr = 1U;
            ctx->received_hrr = 1U;
            /*
             * RFC 8446 4.1.2: early data is not permitted after a HelloRetryRequest. End the
             * 0-RTT phase and drop the early keys; the second ClientHello omits early_data.
             */
            ctx->hs->client_hrr_seen = 1U;
            ctx->early_data_phase = 0U;
            noxtls_secure_zero(ctx->hs->client_early_traffic_secret, sizeof(ctx->hs->client_early_traffic_secret));
            noxtls_secure_zero(ctx->hs->early_write_key, sizeof(ctx->hs->early_write_key));
            noxtls_secure_zero(ctx->hs->early_write_iv, sizeof(ctx->hs->early_write_iv));
        }
    }
    offset += TLS_RANDOM_SIZE;

    uint8_t session_id_len = record.data[offset];
    const uint8_t *session_id_echo = NULL;
    uint8_t legacy_compression = 0U;
    offset += 1U;
    if((offset + session_id_len + 2U + 1U + 2U) > record.length) {
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_FAILED;
    }
    session_id_echo = &record.data[offset];
    offset += session_id_len;

    ctx->cipher_suite = (uint16_t)(((uint16_t)record.data[offset] << 8U) | (uint16_t)record.data[offset + 1U]);
    if((tls13_cnsa2_strict(ctx) != 0) &&
       (ctx->cipher_suite != TLS_CIPHER_SUITE_AES_256_GCM_SHA384)) {
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }
    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] recv_server_hello: cipher_suite=0x%04X\n", ctx->cipher_suite);
    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_HANDSHAKE, NOXSIGHT_SEVERITY_INFO,
                    NOXTLS_EVT_SERVER_HELLO_RECV, ctx->cipher_suite, record.length);
    offset += 2U;

    legacy_compression = record.data[offset];
    offset += 1U; /* legacy compression method */
    if(legacy_compression != 0U) {
        /* RFC 8446 4.1.3: legacy_compression_method MUST be 0. */
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }

    if((offset + 2U) > record.length) {
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_FAILED;
    }

    /* Parse extensions */
    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] recv_server_hello: extensions_len=%u\n", (uint32_t)(record.length - offset));
    {
        noxtls_return_t ext_rc;
        /* After a HelloRetryRequest server_extensions still owns the HRR's extension list
         * (the HRR cookie was copied into base.hrr_cookie); release it before the
         * re-parse, which zeroes the structure. */
        (void)noxtls_tls_extensions_free(&ctx->hs->server_extensions);
        ext_rc = tls13_parse_raw_extension_list(&record.data[offset], record.length - offset,
                                                &ctx->hs->server_extensions);
        if(ext_rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(record.data);
            /* Duplicate extension -> illegal_parameter; malformed list -> decode_error. */
            if(ext_rc == NOXTLS_RETURN_BAD_DATA) {
                ext_rc = NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
            } else if(ext_rc != NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER) {
                ext_rc = NOXTLS_RETURN_FAILED;
            } else {
                /* MISRA 15.7: illegal_parameter propagated as is */
            }
            return ext_rc;
        }
    }
    if(is_hrr != 0U) {
        noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
        uint32_t hash_len = 0U;
        uint32_t key_len = 0U;
        tls_extension_t *ext_keyshare = NULL;
        tls_extension_t *ext_cookie_check = NULL;
        tls_extension_t *ext_hrr_sv = NULL;
        uint8_t hrr_causes_change = 0U;
        const uint16_t expected_legacy = (tls13_is_dtls(ctx) != 0) ? DTLS_VERSION_1_2 : TLS_VERSION_1_2;
        const uint16_t expected_sv = (tls13_is_dtls(ctx) != 0) ? DTLS_VERSION_1_3 : TLS_VERSION_1_3;
        /* RFC 8446 4.1.4 / NX-B14: HRR MUST carry legacy_version=0x0303 (0xFEFD for DTLS),
         * supported_versions=TLS/DTLS 1.3, echo legacy_session_id, select an offered TLS 1.3 suite,
         * and carry ONLY allowed HRR extensions (supported_versions, key_share, cookie). */
        if(sh_legacy_version != expected_legacy) {
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        }
        if((noxtls_tls_find_extension(&ctx->hs->server_extensions, TLS_EXTENSION_SUPPORTED_VERSIONS, &ext_hrr_sv) != NOXTLS_RETURN_SUCCESS) ||
           (ext_hrr_sv == NULL) || (ext_hrr_sv->data == NULL) || (ext_hrr_sv->length != 2U) ||
           ((uint16_t)(((uint16_t)ext_hrr_sv->data[0U] << 8U) | (uint16_t)ext_hrr_sv->data[1U]) != expected_sv)) {
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        }
        for(uint32_t ei = 0U; ei < ctx->hs->server_extensions.count; ei += 1U) {
            uint16_t et = ctx->hs->server_extensions.extensions[ei].type;
            if((et != TLS_EXTENSION_SUPPORTED_VERSIONS) &&
               (et != TLS_EXTENSION_KEY_SHARE) &&
               (et != TLS_EXTENSION_COOKIE)) {
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
            }
        }
        int hrr_sid_mismatch = (session_id_len != ctx->hs->client_legacy_session_id_len) ? 1 : 0;
        if((hrr_sid_mismatch == 0) && (session_id_len > 0U)) {
            hrr_sid_mismatch = (noxtls_ct_equal(session_id_echo, ctx->hs->client_legacy_session_id, (size_t)session_id_len) == 0) ? 1 : 0;
        }
        if(hrr_sid_mismatch != 0) {
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        }
        if(tls13_get_cipher_params(ctx->cipher_suite, &hash_algo, &hash_len, &key_len) != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        }
#if NOXTLS_TLS_ALGORITHM_FILTER
        if(noxtls_tls_cipher_suite_is_available(ctx->cipher_suite) == 0) {
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        }
#endif
        ctx->hs->hrr_cipher_suite = ctx->cipher_suite;
        /* Store HRR cookie for BOTH TCP TLS 1.3 and DTLS 1.3, requiring cookie_len >= 1 (NX-B14). */
        if(noxtls_tls_find_extension(&ctx->hs->server_extensions, TLS_EXTENSION_COOKIE, &ext_cookie_check) == NOXTLS_RETURN_SUCCESS) {
            uint16_t ext_cookie_len = 0U;
            if((ext_cookie_check == NULL) || (ext_cookie_check->data == NULL) || (ext_cookie_check->length < 3U)) {
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
            }
            ext_cookie_len = (uint16_t)(((uint16_t)ext_cookie_check->data[0U] << 8U) |
                                        (uint16_t)ext_cookie_check->data[1U]);
            if((ext_cookie_len == 0U) || (((uint32_t)ext_cookie_len + 2U) != (uint32_t)ext_cookie_check->length)) {
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
            }
            {
                noxtls_return_t cookie_rc = tls13_store_hrr_cookie(ctx, &ext_cookie_check->data[2U], ext_cookie_len);
                if(cookie_rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_free(record.data);
                    return cookie_rc;
                }
            }
            hrr_causes_change = 1U;
        }
#if NOXTLS_FEATURE_DTLS
        if((tls13_is_dtls(ctx) != 0) && (ctx->hrr_observer != NULL)) {
            uint8_t hrr_has_cookie = ((ext_cookie_check != NULL) && (ctx->base.hrr_cookie != NULL) &&
                                      (ctx->base.hrr_cookie_len > 0U)) ? 1U : 0U;
            ctx->hrr_observer(ctx->hrr_observer_arg, (hrr_has_cookie != 0U) ? ctx->base.hrr_cookie : NULL,
                              (hrr_has_cookie != 0U) ? (uint16_t)ctx->base.hrr_cookie_len : 0U);
        }
#endif
        /*
         * RFC 8446 4.2.8: the HRR selected_group must be one the client offered in
         * supported_groups and not one it already sent a share for; remember it so the
         * second ClientHello carries exactly one share for that group (4.1.4).
         */
        ctx->hs->hrr_selected_group = 0U;
        if(noxtls_tls_find_extension(&ctx->hs->server_extensions, TLS_EXTENSION_KEY_SHARE, &ext_keyshare) == NOXTLS_RETURN_SUCCESS) {
            uint16_t group = 0U;
            uint32_t ks_i = 0U;
            uint8_t already_shared = 0U;
            if((ext_keyshare == NULL) || (ext_keyshare->data == NULL) || (ext_keyshare->length != 2U)) {
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
            }
            group = (uint16_t)(((uint16_t)ext_keyshare->data[0U] << 8U) | (uint16_t)ext_keyshare->data[1U]);
            if(ctx->hs->client_key_shares != NULL) {
                for(ks_i = 0U; ks_i < ctx->hs->client_key_shares_count; ks_i += 1U) {
                    if(ctx->hs->client_key_shares[ks_i].group == group) {
                        already_shared = 1U;
                    }
                }
            }
            if((tls13_client_offers_group(ctx, group) == 0) || (already_shared != 0U) ||
               (tls13_client_can_generate_share(group) == 0)) {
                (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] recv_server_hello: HRR selected unacceptable group 0x%04X\n",
                                          (uint32_t)group);
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
            }
            ctx->hs->hrr_selected_group = group;
            hrr_causes_change = 1U;
        }
        if(hrr_causes_change == 0U) {
            /* RFC 8446 4.1.4: an HRR that would not change the ClientHello is illegal_parameter. */
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        }
        if(tls13_reset_transcript_for_hrr(ctx, hash_algo, hash_len) != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_FAILED;
        }
        (void)tls13_append_handshake_message(ctx, record.data, record.length);
        (void)noxtls_free(record.data);
        /* RFC 8446 D.4: dummy CCS before the second ClientHello after HRR (TCP). */
        if((tls13_is_dtls(ctx) == 0) && (ctx->hs->client_legacy_session_id_len > 0U)) {
            rc = tls13_send_middlebox_compat_ccs(ctx);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                return rc;
            }
        }
        rc = noxtls_tls13_send_client_hello(ctx);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        continue; /* retry after HelloRetryRequest */
    }

    ctx->received_hrr = 0U;

    if(tls13_cnsa2_strict(ctx) != 0) {
        tls_extension_t *psk_selection = NULL;
        if(noxtls_tls_find_extension(&ctx->hs->server_extensions, TLS_EXTENSION_PRE_SHARED_KEY,
                                     &psk_selection) == NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        }
    }
    tls_extension_t *ext = NULL;
    {
        uint8_t downgrade_to_tls12 = 0U;
        if(noxtls_tls_find_extension(&ctx->hs->server_extensions, TLS_EXTENSION_SUPPORTED_VERSIONS, &ext) == NOXTLS_RETURN_SUCCESS) {
            if((ext == NULL) || (ext->length != 2U) || (ext->data == NULL)) {
                (void)noxtls_free(record.data);
                (void)noxtls_tls_extensions_free(&ctx->hs->server_extensions);
                noxtls_secure_zero((&ctx->hs->server_extensions), (sizeof(ctx->hs->server_extensions)));
                return NOXTLS_RETURN_FAILED;
            }
            {
                uint16_t negotiated = (uint16_t)(((uint16_t)ext->data[0U] << 8U) | (uint16_t)ext->data[1U]);
                (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] recv_server_hello: supported_versions=0x%04X\n", negotiated);
                if(((tls13_is_dtls(ctx) != 0) && (negotiated == DTLS_VERSION_1_3)) ||
                   ((tls13_is_dtls(ctx) == 0) && (negotiated == TLS_VERSION_1_3))) {
                    /* continue as TLS 1.3 */
                } else {
                    /* RFC 8446 Section 4.2.1 / NX-B14: TLS 1.2 servers MUST NOT send
                     * supported_versions; 0x0303 or any non-1.3 value is illegal_parameter. */
                    (void)noxtls_free(record.data);
                    (void)noxtls_tls_extensions_free(&ctx->hs->server_extensions);
                    noxtls_secure_zero((&ctx->hs->server_extensions), (sizeof(ctx->hs->server_extensions)));
                    return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
                }
            }
        } else {
            /* Legacy TLS 1.2 ServerHello has no supported_versions extension */
            (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] recv_server_hello: supported_versions not found (TLS 1.2 downgrade)\n");
            downgrade_to_tls12 = 1U;
        }

        if(downgrade_to_tls12 != 0U) {
            if((tls13_cnsa2_strict(ctx) != 0) || (tls13_configured_hqc_group(ctx) != 0U)) {
                (void)noxtls_tls_send_alert(&ctx->base.base, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_PROTOCOL_VERSION);
                ctx->peer_alert_received = 1U;
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_FAILED;
            }
            if((ctx->cipher_suite >= 0x1300U) && (ctx->cipher_suite <= 0x13FFU)) {
                (void)noxtls_free(record.data);
                (void)noxtls_tls_extensions_free(&ctx->hs->server_extensions);
                noxtls_secure_zero((&ctx->hs->server_extensions), (sizeof(ctx->hs->server_extensions)));
                return NOXTLS_RETURN_FAILED;
            }
            if(ctx->hs->client_tls12_downgrade_server_hello != NULL) {
                (void)noxtls_free(ctx->hs->client_tls12_downgrade_server_hello);
                ctx->hs->client_tls12_downgrade_server_hello = NULL;
                ctx->hs->client_tls12_downgrade_server_hello_len = 0U;
            }
            ctx->hs->client_tls12_downgrade_server_hello = record.data;
            ctx->hs->client_tls12_downgrade_server_hello_len = record.length;
            record.data = NULL;
            (void)noxtls_tls_extensions_free(&ctx->hs->server_extensions);
            noxtls_secure_zero((&ctx->hs->server_extensions), (sizeof(ctx->hs->server_extensions)));
            return NOXTLS_RETURN_NEGOTIATED_TLS12;
        }
    }

    /* Confirmed TLS 1.3 ServerHello: enforce RFC 8446 4.1.3/4.1.4/4.2 invariants (NX-B14). */
    {
        const uint16_t expected_legacy = (tls13_is_dtls(ctx) != 0) ? DTLS_VERSION_1_2 : TLS_VERSION_1_2;
        if(sh_legacy_version != expected_legacy) {
            (void)noxtls_free(record.data);
            (void)noxtls_tls_extensions_free(&ctx->hs->server_extensions);
            noxtls_secure_zero((&ctx->hs->server_extensions), (sizeof(ctx->hs->server_extensions)));
            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        }
        for(uint32_t ei = 0U; ei < ctx->hs->server_extensions.count; ei += 1U) {
            uint16_t et = ctx->hs->server_extensions.extensions[ei].type;
            uint8_t allowed = ((et == TLS_EXTENSION_SUPPORTED_VERSIONS) ||
                               (et == TLS_EXTENSION_KEY_SHARE) ||
                               ((et == TLS_EXTENSION_PRE_SHARED_KEY) &&
                                (ctx->hs->client_offered_psk != 0U) &&
                                (tls13_cnsa2_strict(ctx) == 0)) ||
                               ((tls13_is_dtls(ctx) != 0) && (et == TLS_EXTENSION_CONNECTION_ID))) ? 1U : 0U;
            if(allowed == 0U) {
                (void)noxtls_free(record.data);
                (void)noxtls_tls_extensions_free(&ctx->hs->server_extensions);
                noxtls_secure_zero((&ctx->hs->server_extensions), (sizeof(ctx->hs->server_extensions)));
                return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
            }
        }
    }
    int sid_mismatch = (session_id_len != ctx->hs->client_legacy_session_id_len) ? 1 : 0;
    if((sid_mismatch == 0) && (session_id_len > 0U)) {
        sid_mismatch = (noxtls_ct_equal(session_id_echo, ctx->hs->client_legacy_session_id, (size_t)session_id_len) == 0) ? 1 : 0;
    }
    if(sid_mismatch != 0) {
        (void)noxtls_free(record.data);
        (void)noxtls_tls_extensions_free(&ctx->hs->server_extensions);
        noxtls_secure_zero((&ctx->hs->server_extensions), (sizeof(ctx->hs->server_extensions)));
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }
    {
        noxtls_hash_algos_t sh_hash = NOXTLS_HASH_SHA_256;
        uint32_t sh_hlen = 0U;
        uint32_t sh_klen = 0U;
        if(tls13_get_cipher_params(ctx->cipher_suite, &sh_hash, &sh_hlen, &sh_klen) != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(record.data);
            (void)noxtls_tls_extensions_free(&ctx->hs->server_extensions);
            noxtls_secure_zero((&ctx->hs->server_extensions), (sizeof(ctx->hs->server_extensions)));
            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        }
#if NOXTLS_TLS_ALGORITHM_FILTER
        if(noxtls_tls_cipher_suite_is_available(ctx->cipher_suite) == 0) {
            (void)noxtls_free(record.data);
            (void)noxtls_tls_extensions_free(&ctx->hs->server_extensions);
            noxtls_secure_zero((&ctx->hs->server_extensions), (sizeof(ctx->hs->server_extensions)));
            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        }
#endif
        if((ctx->hs->client_hrr_seen != 0U) && (ctx->hs->hrr_cipher_suite != 0U) &&
           (ctx->cipher_suite != ctx->hs->hrr_cipher_suite)) {
            /* RFC 8446 4.1.4: ServerHello cipher_suite MUST match HelloRetryRequest cipher_suite. */
            (void)noxtls_free(record.data);
            (void)noxtls_tls_extensions_free(&ctx->hs->server_extensions);
            noxtls_secure_zero((&ctx->hs->server_extensions), (sizeof(ctx->hs->server_extensions)));
            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        }
    }

    /* Append only after ServerHello is confirmed TLS 1.3 (avoids corrupt transcript on early reject). */
    (void)tls13_append_handshake_message(ctx, record.data, record.length);
#if NOXTLS_FEATURE_DTLS
    /* Connection ID (RFC 9147): store server's CID for use in record header when sending */
    {
        tls_extension_t *ext_cid = NULL;
        noxtls_return_t cid_find_rc = NOXTLS_RETURN_FAILED;
        if(tls13_is_dtls(ctx) != 0) {
            cid_find_rc = noxtls_tls_find_extension(&ctx->hs->server_extensions, TLS_EXTENSION_CONNECTION_ID, &ext_cid);
        }
        if((cid_find_rc == NOXTLS_RETURN_SUCCESS) &&
           (ext_cid != NULL) && (ext_cid->length >= 1U) && (ext_cid->data != NULL)) {
            uint8_t cid_len = (uint8_t)(ext_cid->data[0U]);
            if((cid_len > 32U) || (ext_cid->length != (1U + (uint32_t)cid_len))) {
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
            }
            if(cid_len > 0U) {
                ctx->peer_connection_id_len = cid_len;
                noxtls_copy_u8(ctx->peer_connection_id, sizeof(ctx->peer_connection_id), &ext_cid->data[1], (size_t)(cid_len));
            }
        }
    }
#endif

    {
        uint8_t have_key_share = 0U;
        uint8_t server_selected_psk = 0U;
        uint8_t offered_resumption = 0U;
        uint8_t offered_external_psk = 0U;
        uint16_t selected_identity = 0U;
        const uint8_t *shared_secret = NULL;
        uint32_t shared_secret_len = 0U;

        offered_resumption = (((ctx->ticket_stored != 0U) && (ctx->ticket_identity_len > 0U) && (ctx->resumption_psk_len > 0U)) ? 1U : 0U);
        offered_external_psk = (((ctx->psk_configured != 0U) && (ctx->hs->psk_identity_len > 0U) && (ctx->hs->psk_key_len > 0U)) ? 1U : 0U);

        if(noxtls_tls_find_extension(&ctx->hs->server_extensions, TLS_EXTENSION_PRE_SHARED_KEY, &ext) == NOXTLS_RETURN_SUCCESS) {
            if((ctx->hs->client_offered_psk == 0U) || (tls13_cnsa2_strict(ctx) != 0)) {
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
            }
            if((ext == NULL) || (ext->data == NULL) || (ext->length != 2U)) {
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
            }
            selected_identity = tls13_read_uint16(ext->data);
            if((offered_resumption != 0U) && (selected_identity == 0U)) {
                /* RFC 8446 4.2.11: selected cipher suite hash MUST match the ticket's hash algorithm. */
                noxtls_hash_algos_t sh_h = NOXTLS_HASH_SHA_256;
                noxtls_hash_algos_t tk_h = NOXTLS_HASH_SHA_256;
                uint32_t d1 = 0U;
                uint32_t d2 = 0U;
                noxtls_return_t params_rc = tls13_get_cipher_params(ctx->cipher_suite, &sh_h, &d1, &d2);
                if(params_rc == NOXTLS_RETURN_SUCCESS) {
                    params_rc = tls13_get_cipher_params(ctx->ticket_cipher_suite, &tk_h, &d1, &d2);
                }
                if((params_rc != NOXTLS_RETURN_SUCCESS) || (sh_h != tk_h)) {
                    (void)noxtls_free(record.data);
                    return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
                }
                noxtls_secure_zero((ctx->hs->psk_key), sizeof(ctx->hs->psk_key));
                noxtls_copy_u8(ctx->hs->psk_key, sizeof(ctx->hs->psk_key), ctx->resumption_psk, (size_t)ctx->resumption_psk_len);
                ctx->hs->psk_key_len = ctx->resumption_psk_len;
            } else {
                /* MISRA 15.7: final else path */
                const uint16_t external_identity_index = (offered_resumption != 0U) ? 1U : 0U;
                if((offered_external_psk == 0U) || (selected_identity != external_identity_index)) {
                    (void)noxtls_free(record.data);
                    return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
                }
            }
            server_selected_psk = 1U;
            ctx->psk_in_use = 1U;
            ctx->psk_selected_identity = selected_identity;
            if((offered_resumption != 0U) && (selected_identity == 0U)) {
                tls13_keep_selected_psk_identity(ctx, ctx->ticket_identity, ctx->ticket_identity_len);
            } else {
                tls13_keep_selected_psk_identity(ctx, ctx->hs->psk_identity, ctx->hs->psk_identity_len);
            }
        }

        if(noxtls_tls_find_extension(&ctx->hs->server_extensions, TLS_EXTENSION_KEY_SHARE, &ext) == NOXTLS_RETURN_SUCCESS) {
            uint16_t group = 0U;
            uint16_t key_len = 0U;
            have_key_share = 1U;
            if((ext == NULL) || (ext->length < 4U) || (ext->data == NULL)) {
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_FAILED;
            }
            group = (uint16_t)((uint16_t)(((uint16_t)ext->data[0U] << 8U) | (uint16_t)ext->data[1U]));
            if((tls13_cnsa2_strict(ctx) != 0) && (group != TLS_NAMED_GROUP_MLKEM1024)) {
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
            }
            key_len = (uint16_t)((uint16_t)(((uint16_t)ext->data[2U] << 8U) | (uint16_t)ext->data[3U]));
#if NOXTLS_FEATURE_HQC
            if(ctx->hqc_group != 0U) {
                const tls13_hqc_group_t *hqc = tls13_hqc_group(ctx->hqc_group);
                if((hqc == NULL) || (group != ctx->hqc_group) || (key_len != tls13_hqc_server_share_len(hqc)) ||
                   (ext->length != 4U + key_len)) {
                    (void)noxtls_free(record.data);
                    return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
                }
                ctx->selected_kex_is_hybrid =
                    ((hqc->mlkem != NOXTLS_MLKEM_NONE) || (hqc->ecdh_len != 0U)) ? 1U : 0U;
            } else
#endif
            {
                ctx->selected_kex_is_hybrid = (tls13_group_is_hybrid(group) != 0) ? 1U : 0U;
            }
            (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] recv_server_hello: key_share group=0x%04X len=%u\n", group, key_len);
            if(ext->length >= 8U) {
                (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] server_key_share: key[0..3]=%02X%02X%02X%02X\n",
                                      ext->data[4], ext->data[5], ext->data[6], ext->data[7]);
            }
            if((key_len == 0U) || ((4U + (uint32_t)key_len) != (uint32_t)ext->length)) {
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
            }
            /* RFC 8446 4.2.8: the server's share must be in a group the client sent a share for;
             * otherwise the client's ML-KEM / ECDHE state is for a different parameter set. */
            {
                uint8_t offered = 0U;
                for(uint32_t si = 0U; (ctx->hs->client_key_shares != NULL) && (si < ctx->hs->client_key_shares_count); si += 1U) {
                    if(ctx->hs->client_key_shares[si].group == group) {
                        offered = 1U;
                    }
                }
                if(offered == 0U) {
                    (void)noxtls_free(record.data);
                    return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
                }
            }
            tls13_free_server_key_share(ctx);
            if((size_t)(key_len) <= sizeof(ctx->hs->server_key_share_inline_buf)) {
                noxtls_secure_zero((&ctx->hs->server_key_share_inline), (sizeof(ctx->hs->server_key_share_inline)));
                noxtls_secure_zero((ctx->hs->server_key_share_inline_buf), sizeof(ctx->hs->server_key_share_inline_buf));
                ctx->hs->server_key_share = &ctx->hs->server_key_share_inline;
                ctx->hs->server_key_share->key_exchange = ctx->hs->server_key_share_inline_buf;
            } else {
                /* MISRA 15.7: final else path */
                ctx->hs->server_key_share = (tls13_key_share_entry_t*)NOXTLS_MALLOC(sizeof(tls13_key_share_entry_t));
                if(ctx->hs->server_key_share == NULL) {
                    (void)noxtls_free(record.data);
                    return NOXTLS_RETURN_FAILED;
                }
                noxtls_secure_zero((ctx->hs->server_key_share), sizeof(*(ctx->hs->server_key_share)));
                ctx->hs->server_key_share->key_exchange = (uint8_t*)NOXTLS_MALLOC(key_len);
                if(ctx->hs->server_key_share->key_exchange == NULL) {
                    (void)noxtls_free(ctx->hs->server_key_share);
                    ctx->hs->server_key_share = NULL;
                    (void)noxtls_free(record.data);
                    return NOXTLS_RETURN_FAILED;
                }
            }
            ctx->hs->server_key_share->group = group;
            ctx->hs->server_key_share->key_exchange_len = key_len;
            noxtls_copy_u8(ctx->hs->server_key_share->key_exchange, (size_t)key_len, &ext->data[4], (size_t)key_len);
            ctx->selected_kex_group = group;
            ctx->hs->selected_mlkem_param = tls13_group_mlkem_param(group);
        }

        (void)noxtls_free(record.data);

        if((tls13_configured_hqc_group(ctx) != 0U) && (have_key_share == 0U)) {
            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        }
        if(have_key_share != 0U) {
            tls_ecdhe_context_t *ecdhe_ctx;
            if(ctx->hs->server_key_share == NULL) {
                return NOXTLS_RETURN_FAILED;
            }
#if NOXTLS_FEATURE_HQC
            if(ctx->hqc_group != 0U) {
                rc = tls13_hqc_client_decaps(ctx, ctx->hs->server_key_share);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_tls_send_alert(&ctx->base.base, TLS_ALERT_LEVEL_FATAL,
                                               (rc == NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER) ?
                                               TLS_ALERT_ILLEGAL_PARAMETER : TLS_ALERT_INTERNAL_ERROR);
                    return rc;
                }
                shared_secret = ctx->hs->hybrid_shared_secret;
                shared_secret_len = ctx->hs->hybrid_shared_secret_len;
            } else
#endif
            if((tls13_group_is_mlkem(ctx->hs->server_key_share->group) == 0) &&
               (tls13_group_is_hybrid(ctx->hs->server_key_share->group) == 0)) {
                if(ctx->hs->ecdhe_ctx == NULL) {
                    return NOXTLS_RETURN_FAILED;
                }
                ecdhe_ctx = (tls_ecdhe_context_t*)ctx->hs->ecdhe_ctx;
                rc = noxtls_tls13_process_server_key_share(ctx, ecdhe_ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] recv_server_hello: process_key_share rc=%d\n", rc);
                    return rc;
                }
                if((ecdhe_ctx->shared_secret == NULL) || (ecdhe_ctx->shared_secret_len == 0U)) {
                    return NOXTLS_RETURN_FAILED;
                }
                shared_secret = ecdhe_ctx->shared_secret;
                shared_secret_len = ecdhe_ctx->shared_secret_len;
            } else {
#if NOXTLS_FEATURE_ML_KEM
                noxtls_mlkem_param_t p = tls13_group_mlkem_param(ctx->hs->server_key_share->group);
                uint8_t pq_ss[NOXTLS_MLKEM_SHARED_SECRET_LEN];
                if(p == NOXTLS_MLKEM_NONE) {
                    return NOXTLS_RETURN_FAILED;
                }
                if(tls13_group_is_mlkem(ctx->hs->server_key_share->group) != 0) {
                    uint32_t ct_expected_len = noxtls_mlkem_ciphertext_len(p);
                    if(ct_expected_len == 0U ||
                       ctx->hs->server_key_share->key_exchange_len != (uint16_t)ct_expected_len) {
                        return NOXTLS_RETURN_FAILED;
                    }
                    if(noxtls_mlkem_decaps(p, ctx->hs->mlkem_client_public_key, ctx->hs->mlkem_client_secret_key,
                                           ctx->hs->server_key_share->key_exchange, pq_ss) != NOXTLS_RETURN_SUCCESS) {
                        noxtls_secure_zero(pq_ss, sizeof(pq_ss));
                        return NOXTLS_RETURN_FAILED;
                    }
                    noxtls_copy_u8(ctx->hs->hybrid_shared_secret, sizeof(ctx->hs->hybrid_shared_secret), pq_ss, (size_t)NOXTLS_MLKEM_SHARED_SECRET_LEN);
                    noxtls_secure_zero(pq_ss, sizeof(pq_ss));
                    ctx->hs->hybrid_shared_secret_len = NOXTLS_MLKEM_SHARED_SECRET_LEN;
                    shared_secret = ctx->hs->hybrid_shared_secret;
                    shared_secret_len = ctx->hs->hybrid_shared_secret_len;
                } else {
                    uint16_t x_len = 0U;
                    uint16_t ct_len = 0U;
                    uint32_t ct_expected_len = noxtls_mlkem_ciphertext_len(p);
                    const uint8_t *x_pub = NULL;
                    const uint8_t *ct = NULL;
                    if(ctx->hs->ecdhe_ctx == NULL) {
                        return NOXTLS_RETURN_FAILED;
                    }
                    ecdhe_ctx = (tls_ecdhe_context_t*)ctx->hs->ecdhe_ctx;
                    if(ctx->hs->server_key_share->group == TLS_NAMED_GROUP_X25519_MLKEM768) {
                        if((ct_expected_len == 0U) || (ctx->hs->server_key_share->key_exchange_len != (uint16_t)(NOXTLS_X25519_KEY_SIZE + ct_expected_len))) {
                            return NOXTLS_RETURN_FAILED;
                        }
                        x_len = NOXTLS_X25519_KEY_SIZE;
                        ct_len = (uint16_t)ct_expected_len;
                        ct = ctx->hs->server_key_share->key_exchange;
                        x_pub = &ctx->hs->server_key_share->key_exchange[ct_expected_len];
                    } else {
                        /* MISRA 15.7: final else path */
                        if(ctx->hs->server_key_share->key_exchange_len < 4U) {
                            return NOXTLS_RETURN_FAILED;
                        }
                        x_len = tls13_read_uint16(ctx->hs->server_key_share->key_exchange);
                        if(ctx->hs->server_key_share->key_exchange_len < 2U + x_len + 2U) {
                            return NOXTLS_RETURN_FAILED;
                        }
                        x_pub = &ctx->hs->server_key_share->key_exchange[2U];
                        ct_len = tls13_read_uint16(&ctx->hs->server_key_share->key_exchange[2U + x_len]);
                        if((ctx->hs->server_key_share->key_exchange_len < 2U + x_len + 2U + ct_len) || (x_len != NOXTLS_X25519_KEY_SIZE)) {
                            return NOXTLS_RETURN_FAILED;
                        }
                        ct = &ctx->hs->server_key_share->key_exchange[2U + x_len + 2U];
                    }
                    if(noxtls_tls_ecdhe_compute_shared_secret_x25519(ecdhe_ctx, x_pub) != NOXTLS_RETURN_SUCCESS) {
                        return NOXTLS_RETURN_FAILED;
                    }
                    if(noxtls_mlkem_decaps_ex(p, ctx->hs->mlkem_client_public_key, ctx->hs->mlkem_client_secret_key, ct, (uint32_t)ct_len, pq_ss) != NOXTLS_RETURN_SUCCESS) {
                        noxtls_secure_zero(pq_ss, sizeof(pq_ss));
                        return NOXTLS_RETURN_FAILED;
                    }
                    {
                        noxtls_return_t comb_rc = tls13_combine_hybrid_secrets(ctx, ecdhe_ctx->shared_secret, ecdhe_ctx->shared_secret_len,
                                                                               pq_ss, NOXTLS_MLKEM_SHARED_SECRET_LEN);
                        noxtls_secure_zero(pq_ss, sizeof(pq_ss));
                        if(comb_rc != NOXTLS_RETURN_SUCCESS) {
                            return NOXTLS_RETURN_FAILED;
                        }
                    }
                    shared_secret = ctx->hs->hybrid_shared_secret;
                    shared_secret_len = ctx->hs->hybrid_shared_secret_len;
                }
#else
                return NOXTLS_RETURN_FAILED;
#endif
            }
            ctx->psk_use_ecdhe = (server_selected_psk != 0U) ? 1U : 0U;
        } else if((server_selected_psk != 0U) && (ctx->hs->client_offered_psk_ke != 0U)) {
            ctx->psk_use_ecdhe = 0U;
        } else {
            /* SECURITY (NX-B14): reject PSK-only if client did not offer psk_ke, or missing both. */
            (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] recv_server_hello: missing key_share or disallowed psk_ke\n");
            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        }

        rc = tls13_derive_handshake_keys(ctx, shared_secret, shared_secret_len);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] recv_server_hello: derive_handshake_keys rc=%d\n", rc);
    }
    return rc;
    }
}

/**
 * @brief Client: receive EncryptedExtensions handshake message.
 * @param[in,out] ctx Client context with handshake traffic keys active.
 * @return `NOXTLS_RETURN_SUCCESS` on success; receive or parse error otherwise.
 */
noxtls_return_t noxtls_tls13_recv_encrypted_extensions(tls13_context_t *ctx)
{
    uint8_t *msg = NULL;
    uint32_t msg_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    rc = tls13_recv_handshake_message(ctx, &msg, &msg_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    if((msg_len < 4U) || (msg[0] != TLS_HANDSHAKE_ENCRYPTED_EXTENSIONS)) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_FAILED;
    }

    /* Append to transcript */
    (void)tls13_append_handshake_message(ctx, msg, msg_len);
    /* Parse encrypted extensions: extensions<0..2^16-1> must fill the message body exactly. */
    if((msg_len < 6U) || ((6U + (((uint32_t)msg[4] << 8U) | (uint32_t)msg[5])) != msg_len)) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
    }
    {
        uint32_t ext_len = ((uint32_t)msg[4] << 8U) | (uint32_t)msg[5];
        if(ext_len > 0U) {
            /* Replace the ServerHello extensions (parse would otherwise leak them). */
            noxtls_return_t ext_rc;
            (void)noxtls_tls_extensions_free(&ctx->hs->server_extensions);
            noxtls_secure_zero((&ctx->hs->server_extensions), (sizeof(ctx->hs->server_extensions)));
            ext_rc = noxtls_tls_parse_server_extensions(&msg[4], msg_len - 4U, &ctx->hs->server_extensions);
            if(ext_rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_free(msg);
                (void)noxtls_tls_extensions_free(&ctx->hs->server_extensions);
                noxtls_secure_zero((&ctx->hs->server_extensions), (sizeof(ctx->hs->server_extensions)));
                /* Duplicate extension -> illegal_parameter; malformed list -> decode_error. */
                if((ext_rc != NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER) && (ext_rc != NOXTLS_RETURN_NOT_ENOUGH_MEMORY)) {
                    ext_rc = NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
                }
                return ext_rc;
            }
            /* SECURITY (NX-B46): enforce RFC 8446 Section 4.2 EncryptedExtensions allowlist. */
            for(uint32_t ei = 0U; ei < ctx->hs->server_extensions.count; ei += 1U) {
                uint16_t et = ctx->hs->server_extensions.extensions[ei].type;
                uint16_t el = ctx->hs->server_extensions.extensions[ei].length;
                uint8_t ee_ok = 0U;
                if(et == TLS_EXTENSION_SERVER_NAME) {
                    ee_ok = ((ctx->server_name != NULL) && (ctx->server_name_len > 0U) && (el == 0U)) ? 1U : 0U;
                } else if(et == TLS_EXTENSION_EARLY_DATA) {
                    ee_ok = 1U; /* validated strictly below */
                } else if(et == TLS_EXTENSION_RECORD_SIZE_LIMIT) {
                    ee_ok = ((ctx->record_size_limit_off == 0U) && (ctx->record_size_limit_recv > 0U) && (el == 2U)) ? 1U : 0U;
                } else if(et == TLS_EXTENSION_SUPPORTED_GROUPS) {
                    ee_ok = 1U; /* RFC 8446 Section 4.2.7 permits supported_groups in EE */
                } else if(et == TLS_EXTENSION_APPLICATION_LAYER_PROTOCOL_NEGOTIATION) {
                    ee_ok = (ctx->hs->client_offered_alpn != 0U) ? 1U : 0U;
                } else {
                    ee_ok = 0U;
                }
                if(ee_ok == 0U) {
                    (void)noxtls_free(msg);
                    (void)noxtls_tls_extensions_free(&ctx->hs->server_extensions);
                    noxtls_secure_zero((&ctx->hs->server_extensions), (sizeof(ctx->hs->server_extensions)));
                    return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
                }
            }
            /* RFC 8446 Section 4.2: a server cannot acknowledge unoffered SNI. */
            {
                tls_extension_t *server_name_ack = NULL;
                if ((noxtls_tls_find_extension(&ctx->hs->server_extensions, TLS_EXTENSION_SERVER_NAME,
                        &server_name_ack) == NOXTLS_RETURN_SUCCESS) &&
                    (server_name_ack != NULL) &&
                    ((ctx->server_name == NULL) || (ctx->server_name_len == 0U))) {
                    (void)noxtls_free(msg);
                    (void)noxtls_tls_extensions_free(&ctx->hs->server_extensions);
                    noxtls_secure_zero((&ctx->hs->server_extensions), (sizeof(ctx->hs->server_extensions)));
                    return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
                }
            }
            /* If server sent early_data extension, 0-RTT was accepted */
            {
                tls_extension_t *ext_early = NULL;
                if((noxtls_tls_find_extension(&ctx->hs->server_extensions, TLS_EXTENSION_EARLY_DATA, &ext_early) == NOXTLS_RETURN_SUCCESS) &&
                   (ext_early != NULL)) {
                    if(tls13_cnsa2_strict(ctx) != 0) {
                        (void)noxtls_free(msg);
                        (void)noxtls_tls_extensions_free(&ctx->hs->server_extensions);
                        noxtls_secure_zero((&ctx->hs->server_extensions), (sizeof(ctx->hs->server_extensions)));
                        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
                    }
                    /*
                     * RFC 8446 4.2.10 (NX-B01): early_data in EncryptedExtensions MUST be empty
                     * (0-byte extension data) and is valid only when offered without HRR on PSK.
                     */
                    if((ext_early->length != 0U) ||
                       (ctx->hs->client_offered_early_data == 0U) || (ctx->hs->client_hrr_seen != 0U) ||
                       (ctx->psk_in_use == 0U) || (ctx->psk_selected_identity != 0U)) {
                        (void)noxtls_free(msg);
                        (void)noxtls_tls_extensions_free(&ctx->hs->server_extensions);
                        noxtls_secure_zero((&ctx->hs->server_extensions), (sizeof(ctx->hs->server_extensions)));
                        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
                    }
                    ctx->early_data_accepted = 1U;
                }
            }
            /* RFC 8449: record_size_limit = max plaintext we may send to server */
            {
                tls_extension_t *ext_rsl = NULL;
                int rsl_found = 0;
                if(ctx->record_size_limit_off == 0U) {
                    rsl_found = (noxtls_tls_find_extension(&ctx->hs->server_extensions, TLS_EXTENSION_RECORD_SIZE_LIMIT, &ext_rsl) == NOXTLS_RETURN_SUCCESS) ? 1 : 0;
                }
                if((rsl_found != 0) && (ext_rsl != NULL)) {
                    uint16_t rsl_limit = 0U;
                    if((ext_rsl->data != NULL) && (ext_rsl->length == 2U)) {
                        rsl_limit = (uint16_t)((uint16_t)(((uint16_t)ext_rsl->data[0U] << 8U) | (uint16_t)ext_rsl->data[1U]));
                    }
                    /*
                     * RFC 8449 section 4: values below 64 are illegal_parameter; the client offers the
                     * extension only when record_size_limit_recv is set, so an unsolicited one is rejected too.
                     */
                    if((ctx->record_size_limit_recv == 0U) || (rsl_limit < TLS13_RECORD_SIZE_LIMIT_MIN)) {
                        (void)noxtls_free(msg);
                        (void)noxtls_tls_extensions_free(&ctx->hs->server_extensions);
                        noxtls_secure_zero((&ctx->hs->server_extensions), (sizeof(ctx->hs->server_extensions)));
                        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
                    }
                    ctx->record_size_limit_send = rsl_limit;
                    /* RFC 8449 4: the server acknowledged ours, so it sends no larger records. */
                    ctx->record_size_limit_acked = 1U;
                    if((tls13_is_dtls(ctx) == 0) && (ctx->record_size_limit_recv > 0U)) {
                        ctx->base.base.rx_protected_limit = (uint32_t)ctx->record_size_limit_recv +
                                                            (uint32_t)TLS13_MAX_ENCRYPTED_RECORD_OVERHEAD;
                    }
                    if(tls13_diag_applies(ctx) != 0U) {
                        s_tls13_handshake_diag.rsl_acknowledged = 1U;
                        s_tls13_handshake_diag.rsl_value = ctx->record_size_limit_send;
                    }
                }
                if(tls13_diag_applies(ctx) != 0U) {
                    s_tls13_handshake_diag.rx_record_limit = (ctx->base.base.rx_protected_limit != 0U)
                        ? ctx->base.base.rx_protected_limit : (uint32_t)TLS_MAX_RECV_PROTECTED_RECORD_FRAGMENT;
                }
            }
        }
    }

    (void)noxtls_free(msg);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Client: receive CertificateRequest or stash the next message if it is Certificate.
 *
 * Call after EncryptedExtensions. Parses CertificateRequest and sets `client_auth_requested`, or
 * stores a pending server Certificate for `noxtls_tls13_recv_certificate`.
 *
 * @param[in,out] ctx Client context.
 * @return `NOXTLS_RETURN_SUCCESS` on success; handshake ordering or I/O error otherwise.
 */
noxtls_return_t noxtls_tls13_recv_certificate_request(tls13_context_t *ctx)
{
    uint8_t *msg = NULL;
    uint32_t msg_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->hs->pending_handshake_msg != NULL) {
        (void)noxtls_free(ctx->hs->pending_handshake_msg);
        ctx->hs->pending_handshake_msg = NULL;
        ctx->hs->pending_handshake_len = 0U;
    }
    ctx->client_auth_requested = 0U;
    ctx->hs->cert_request_context_len = 0U;

    rc = tls13_recv_handshake_message(ctx, &msg, &msg_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    if(msg_len < 4U) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_FAILED;
    }

    if(msg[0] == TLS_HANDSHAKE_CERTIFICATE_REQUEST) {
        /* RFC 8446 4.3.2: CertificateRequest MUST NOT be sent when authenticating with a PSK. */
        if(ctx->psk_in_use != 0U) {
            (void)noxtls_free(msg);
            return NOXTLS_RETURN_TLS_ERROR;
        }
        /* Parse CertificateRequest: certificate_request_context<0..255>, Extension extensions<2..2^16-1> */
        uint32_t off = 4U;
        uint8_t ctx_len = 0U;
        uint16_t ext_len = 0U;
        if((off + 1U) > msg_len) {
            (void)noxtls_free(msg);
            return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
        }
        ctx_len = msg[off];
        off += 1U;
        if((size_t)(ctx_len) > sizeof(ctx->hs->cert_request_context)) {
            /* Do not silently truncate certificate_request_context (would break Certificate echo). */
            (void)noxtls_free(msg);
            return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
        }
        if((off + (uint32_t)ctx_len + 2U) > msg_len) {
            (void)noxtls_free(msg);
            return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
        }
        noxtls_copy_u8(ctx->hs->cert_request_context, sizeof(ctx->hs->cert_request_context), &msg[off], (size_t)ctx_len);
        ctx->hs->cert_request_context_len = ctx_len;
        off += (uint32_t)ctx_len;
        ext_len = (uint16_t)(((uint16_t)msg[off] << 8U) | (uint16_t)msg[off + 1U]);
        if((ext_len < 2U) || ((off + 2U + (uint32_t)ext_len) != msg_len)) {
            (void)noxtls_free(msg);
            return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
        }
        if(tls13_cnsa2_enabled(ctx) != 0) {
            tls_extensions_t request_extensions;
            uint8_t request_profile_valid = 0U;
            noxtls_secure_zero(&request_extensions, sizeof(request_extensions));
            rc = noxtls_tls_parse_extensions(&msg[off], ((uint32_t)ext_len + 2U), &request_extensions);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                const tls_signature_algorithms_extension_t *req_sigalgs = request_extensions.signature_algorithms;
                request_profile_valid = ((req_sigalgs != NULL) && (req_sigalgs->count > 0U) &&
                                         (req_sigalgs->algorithms != NULL) &&
                                         (req_sigalgs->algorithms[0U] == TLS_SIGSCHEME_MLDSA87) &&
                                         (tls13_cnsa2_signature_algorithms_cert_first(&request_extensions) != 0)) ? 1U : 0U;
            }
            (void)noxtls_tls_extensions_free(&request_extensions);
            if((rc != NOXTLS_RETURN_SUCCESS) || (request_profile_valid == 0U)) {
                if(tls13_cnsa2_strict(ctx) != 0) {
                    (void)noxtls_free(msg);
                    return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
                }
                ctx->cnsa2_offer_valid = 0U;
            }
        }
        (void)tls13_append_handshake_message(ctx, msg, msg_len);
        ctx->client_auth_requested = 1U;
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_SUCCESS;
    }

    if(msg[0] == TLS_HANDSHAKE_CERTIFICATE) {
        /* Server did not send CertificateRequest; next noxtls_message is server Certificate. Push back for recv_certificate. */
        ctx->hs->pending_handshake_msg = msg;
        ctx->hs->pending_handshake_len = msg_len;
        return NOXTLS_RETURN_SUCCESS;
    }

    if(msg[0] == TLS_HANDSHAKE_FINISHED) {
        /* PSK-only handshake without client auth: after EncryptedExtensions, server can send Finished directly. */
        ctx->hs->pending_handshake_msg = msg;
        ctx->hs->pending_handshake_len = msg_len;
        return NOXTLS_RETURN_SUCCESS;
    }

    (void)noxtls_free(msg);
    return NOXTLS_RETURN_FAILED;
}

/**
 * @brief Client: receive and parse the server Certificate message.
 * @param[in,out] ctx Client context; stores DER chain for verification.
 * @return `NOXTLS_RETURN_SUCCESS` on success; receive, parse, or memory error otherwise.
 */
noxtls_return_t noxtls_tls13_recv_certificate(tls13_context_t *ctx)
{
#if !NOXTLS_TLS13_PEER_CERTIFICATES
    /* PSK-only build: a server Certificate is never parsed. */
    (void)ctx;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#else
    uint8_t *msg = NULL;
    uint32_t msg_len = 0U;
    uint32_t cert_list_len = 0U;
    uint32_t cert_len = 0U;
    uint32_t cert_list_start = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    if(ctx->hs->pending_handshake_msg != NULL) {
        msg = ctx->hs->pending_handshake_msg;
        msg_len = ctx->hs->pending_handshake_len;
        ctx->hs->pending_handshake_msg = NULL;
        ctx->hs->pending_handshake_len = 0U;
    } else {
        /* MISRA 15.7: final else path */
        rc = tls13_recv_handshake_message(ctx, &msg, &msg_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }

    if((msg_len < 8U) || (msg[0] != TLS_HANDSHAKE_CERTIFICATE)) {
        (void)noxtls_free(msg);
        NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_X509, NOXSIGHT_SEVERITY_ERROR,
                        NOXTLS_EVT_CERT_PARSE_FAIL, msg_len, 0U);
        return NOXTLS_RETURN_FAILED;
    }

    tls13_diag_note_certificate(ctx, msg, msg_len);
    /* Append to transcript */
    (void)tls13_append_handshake_message(ctx, msg, msg_len);
    /* Parse Certificate noxtls_message (TLS 1.3 format); need at least 4 bytes handshake header + 1 byte cert_request_context_len */
    uint32_t offset = 4U;
    uint8_t cert_request_context_len = msg[offset];
    offset += 1U;
    /* RFC 8446 4.4.2: server Certificate message MUST carry a zero-length certificate_request_context. */
    if(cert_request_context_len != 0U) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }
    if((offset + 3U) > msg_len) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_FAILED;
    }

    cert_list_len = (uint32_t)(((uint32_t)msg[offset] << 16U) | ((uint32_t)msg[offset + 1U] << 8U) | (uint32_t)msg[offset + 2U]);
    offset += 3U;
    cert_list_start = offset;
    if((cert_list_len < 3U) || ((offset + cert_list_len) != msg_len)) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_FAILED;
    }

    cert_len = (uint32_t)(((uint32_t)msg[offset] << 16U) | ((uint32_t)msg[offset + 1U] << 8U) | (uint32_t)msg[offset + 2U]);
    offset += 3U;
    if((cert_len == 0U) || ((offset + cert_len) > msg_len)) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_FAILED;
    }

    /* The parsed leaf borrows ctx->server_cert: release it before the DER it points into. */
    tls13_release_peer_cert_parsed(ctx, 0);
    if(ctx->server_cert != NULL) {
        (void)noxtls_free(ctx->server_cert);
    }
    ctx->server_cert_len = 0U;
    ctx->server_cert = (uint8_t*)NOXTLS_MALLOC(cert_len);
    if(ctx->server_cert == NULL) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_FAILED;
    }
    noxtls_copy_u8(ctx->server_cert, (size_t)cert_len, &msg[offset], (size_t)cert_len);
    ctx->server_cert_len = cert_len;
    offset += cert_len;

    if((offset + 2U) > msg_len) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_FAILED;
    }
    {
        uint16_t leaf_ext_len = (uint16_t)(((uint16_t)msg[offset] << 8U) | (uint16_t)msg[offset + 1U]);
        offset += 2U;
        if((offset + leaf_ext_len) > msg_len) {
            (void)noxtls_free(msg);
            return NOXTLS_RETURN_FAILED;
        }
        offset += leaf_ext_len;
    }

    x509_certificate_t *parsed_cert = (x509_certificate_t*)NOXTLS_MALLOC(sizeof(x509_certificate_t));
    if(parsed_cert != NULL) {
        x509_certificate_chain_t presented_chain;
        uint32_t cert_list_end = (uint32_t)(cert_list_start + cert_list_len);

        (void)noxtls_x509_certificate_chain_init(&presented_chain);  /* allocates nothing */
        (void)noxtls_x509_certificate_init(parsed_cert);
        /* The leaf borrows ctx->server_cert (kept for the connection): no second DER copy. */
        noxtls_return_t parse_rc = noxtls_x509_certificate_parse_der_nocopy(parsed_cert, ctx->server_cert, ctx->server_cert_len);
        if(parse_rc == NOXTLS_RETURN_SUCCESS) {
            ctx->server_cert_parsed = parsed_cert;
            rc = NOXTLS_RETURN_SUCCESS;

            /* Intermediates are parsed in borrow mode straight from the handshake message into
             * chain slots (no stack certificate, no copy); the chain is released before msg. */
            while((rc == NOXTLS_RETURN_SUCCESS) && ((offset + 3U) <= cert_list_end)) {
                uint32_t issuer_len = ((uint32_t)msg[offset] << 16U) |
                                      ((uint32_t)msg[offset + 1U] << 8U) |
                                      (uint32_t)msg[offset + 2U];
                uint16_t issuer_ext_len = 0U;
                offset += 3U;
                if((issuer_len == 0U) || ((offset + (issuer_len + 2U)) > cert_list_end)) {
                    rc = NOXTLS_RETURN_FAILED;
#if NOXTLS_CONFIG_STATIC_MEMORY
                } else if(TLS13_STATIC_CHAIN_FULL(&presented_chain) != 0) {
                    /* Static memory: leaf + intermediates <= NOXTLS_STATIC_CERT_CHAIN_DEPTH_MAX. */
                    rc = NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
#endif
                } else {
                    rc = noxtls_x509_certificate_chain_add_presented_der_nocopy(&presented_chain,
                                                                                &msg[offset], issuer_len);
                }
                if(rc == NOXTLS_RETURN_SUCCESS) {
                    offset += issuer_len;
                    issuer_ext_len = ((uint16_t)msg[offset] << 8U) | (uint16_t)msg[offset + 1U];
                    offset += 2U;
                    if((offset + issuer_ext_len) > cert_list_end) {
                        rc = NOXTLS_RETURN_FAILED;
                    } else {
                        offset += issuer_ext_len;
                    }
                }
            }

            if((rc == NOXTLS_RETURN_SUCCESS) && (offset != cert_list_end)) {
                rc = NOXTLS_RETURN_FAILED;
            }
            if(rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_x509_certificate_chain_free(&presented_chain);
                (void)noxtls_x509_certificate_free(parsed_cert);
                (void)noxtls_free(parsed_cert);
                ctx->server_cert_parsed = NULL;
                (void)noxtls_free(msg);
                return rc;
            }

            ctx->cnsa2_peer_cert_valid = 0U;
            if(tls13_cnsa2_strict(ctx) != 0) {
                rc = tls13_cnsa2_verify_peer_policy(parsed_cert, &presented_chain,
                                                    ctx->server_verify_policy, ctx->verify_crl,
                                                    X509_EKU_SERVER_AUTH);
                if(rc == NOXTLS_RETURN_SUCCESS) {
                    ctx->cnsa2_peer_cert_valid = 1U;
                }
            } else if(ctx->server_verify_policy != NULL) {
                noxtls_x509_verify_policy_t effective = *ctx->server_verify_policy;
                /* A TLS server leaf must allow serverAuth even if the caller
                 * accidentally selects a different or unrestricted purpose. */
                effective.required_eku |= X509_EKU_SERVER_AUTH;
                if((effective.required_eku != X509_EKU_SERVER_AUTH) ||
                   ((ctx->verify_crl != NULL) && (effective.crl != NULL) &&
                    (ctx->verify_crl != effective.crl))) {
                    rc = NOXTLS_RETURN_INVALID_PARAM;
                } else {
                    if(effective.crl == NULL) {
                        effective.crl = ctx->verify_crl;
                    }
                    rc = noxtls_x509_verify_cert_with_policy(parsed_cert, &presented_chain,
                                                               &effective, NULL);
                }
            } else {
                rc = noxtls_x509_verify_server_cert_trust_ex((x509_certificate_t*)ctx->server_cert_parsed,
                                                         &presented_chain,
                                                         ctx->verify_crl,
                                                         NULL);
            }
            if((rc == NOXTLS_RETURN_SUCCESS) && (tls13_cnsa2_enabled(ctx) != 0) &&
               (tls13_cnsa2_strict(ctx) == 0) && (ctx->server_verify_policy != NULL)) {
                if(tls13_cnsa2_verify_peer_policy(parsed_cert, &presented_chain,
                                                  ctx->server_verify_policy, ctx->verify_crl,
                                                  X509_EKU_SERVER_AUTH) == NOXTLS_RETURN_SUCCESS) {
                    ctx->cnsa2_peer_cert_valid = 1U;
                }
            }
            (void)noxtls_x509_certificate_chain_free(&presented_chain);
            if(ctx->force_cert_verify_fail != 0U) {
                rc = NOXTLS_RETURN_CERT_VERIFY_FAILED;
            }
            if(rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_x509_certificate_free(parsed_cert);
                (void)noxtls_free(parsed_cert);
                ctx->server_cert_parsed = NULL;
                (void)noxtls_free(msg);
                return rc;
            }
        } else {
            NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_X509, NOXSIGHT_SEVERITY_ERROR,
                            NOXTLS_EVT_CERT_PARSE_FAIL, ctx->server_cert_len, 1U);
            (void)noxtls_x509_certificate_free(parsed_cert);
            (void)noxtls_free(parsed_cert);
            (void)noxtls_free(msg);
            return parse_rc;
        }
    } else {
        /* MISRA 15.7: final else path */
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_FAILED;
    }

    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_X509, NOXSIGHT_SEVERITY_INFO,
                    NOXTLS_EVT_CERTIFICATE_RECV, ctx->server_cert_len, 0U);
    (void)noxtls_free(msg);
    return NOXTLS_RETURN_SUCCESS;
#endif
}

/**
 * @brief Client: receive CertificateVerify and verify the server signature over the transcript.
 * @param[in,out] ctx Client context with server certificate loaded.
 * @return `NOXTLS_RETURN_SUCCESS` on valid signature; verification or I/O error otherwise.
 */
noxtls_return_t noxtls_tls13_recv_certificate_verify(tls13_context_t *ctx)
{
#if !NOXTLS_TLS13_PEER_CERTIFICATES
    /* PSK-only build: there is no server certificate to verify. */
    (void)ctx;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#else
    uint8_t *msg = NULL;
    uint32_t msg_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    ctx->cnsa2_peer_cv_valid = 0U;

    rc = tls13_recv_handshake_message(ctx, &msg, &msg_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_IO, NOXSIGHT_SEVERITY_ERROR,
                        NOXTLS_EVT_INTERNAL_ERROR, NOXTLS_EVT_VERIFY_SIG_FAIL, rc);
        return rc;
    }

    if((msg_len < 4U) || (msg[0] != TLS_HANDSHAKE_CERTIFICATE_VERIFY)) {
        (void)noxtls_free(msg);
        NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_X509, NOXSIGHT_SEVERITY_ERROR,
                        NOXTLS_EVT_VERIFY_SIG_FAIL, 1U, msg_len);
        return NOXTLS_RETURN_FAILED;
    }

    if((msg_len < 8U) || (ctx->server_cert_parsed == NULL)) {
        (void)noxtls_free(msg);
        NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_X509, NOXSIGHT_SEVERITY_ERROR,
                        NOXTLS_EVT_VERIFY_SIG_FAIL, 2U, msg_len);
        return NOXTLS_RETURN_FAILED;
    }

    /* Verify Certificate Verify signature before appending (signature is over transcript excluding this noxtls_message) */
    {
        uint16_t sig_scheme = (uint16_t)(((uint16_t)msg[4] << 8U) | (uint16_t)msg[5]);
        uint16_t sig_len = (uint16_t)(((uint16_t)msg[6] << 8U) | (uint16_t)msg[7]);
        /* Signed content per RFC 8446: 64*0x20 + "TLS 1.3, server CertificateVerify" + 0x00 + Hash */
        static const uint8_t ctx_str[] = "TLS 1.3, server CertificateVerify";
        uint8_t to_verify[TLS13_CV_PAD_LEN + sizeof(ctx_str) + TLS13_CV_TRANSCRIPT_HASH_MAX_LEN];
        uint32_t to_verify_len = (uint32_t)sizeof(to_verify);

        if((8U + (uint32_t)sig_len) != msg_len) {
            (void)noxtls_free(msg);
            return NOXTLS_RETURN_FAILED;
        }
        /*
         * RFC 8446 section 4.4.3: the scheme must be one we offered in signature_algorithms
         * (this also covers algorithms compiled out of the build).
         */
        if(tls13_client_offered_signature_scheme(ctx, sig_scheme) == 0) {
            (void)noxtls_free(msg);
            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        }
        if((tls13_cnsa2_strict(ctx) != 0) && (sig_scheme != TLS_SIGSCHEME_MLDSA87)) {
            (void)noxtls_free(msg);
            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        }
        /* RFC 5280 4.2.1.3: a Key Usage extension must allow digitalSignature for CertificateVerify. */
        if(tls13_cert_allows_handshake_signature((const x509_certificate_t *)ctx->server_cert_parsed) == 0) {
            (void)noxtls_free(msg);
            NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_X509, NOXSIGHT_SEVERITY_ERROR,
                            NOXTLS_EVT_CERT_VERIFY_FAIL, 7U, 0U);
            return NOXTLS_RETURN_CERT_VERIFY_FAILED;
        }
        rc = tls13_build_certificate_verify_tosign(ctx, sig_scheme, ctx_str,
                                                   (uint32_t)(sizeof(ctx_str) - 1U),
                                                   to_verify, &to_verify_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(msg);
            return rc;
        }

        {
            x509_certificate_t *cert = (x509_certificate_t *)ctx->server_cert_parsed;
            if(sig_scheme == TLS_SIGSCHEME_RSA_PSS_RSAE_SHA256) {
#if NOXTLS_FEATURE_RSA
                const uint8_t *mod_ptr = NULL;
                const uint8_t *exp_ptr = NULL;
                uint32_t mod_len = 0U;
                uint32_t exp_len = 0U;
                rsa_key_t rsa_key;
                rsa_key_size_t key_size = RSA_2048_BIT;

                if((cert->rsa_modulus == NULL) || (cert->rsa_exponent == NULL)) {
                    (void)noxtls_free(msg);
                    return NOXTLS_RETURN_FAILED;
                }
                /* DER INTEGER may include a leading 0x00 when the high bit is set. */
                mod_ptr = cert->rsa_modulus;
                mod_len = cert->rsa_modulus_len;
                exp_ptr = cert->rsa_exponent;
                exp_len = cert->rsa_exponent_len;
                if((mod_len > 0U) && (mod_ptr[0] == 0x00U)) {
                    mod_ptr = &mod_ptr[1];
                    mod_len -= 1U;
                }
                if((exp_len > 0U) && (exp_ptr[0] == 0x00U)) {
                    exp_ptr = &exp_ptr[1];
                    exp_len -= 1U;
                }
                if(mod_len == 128U) {
                    key_size = RSA_1024_BIT;
                } else if(mod_len == 256U) {
                    key_size = RSA_2048_BIT;
                } else if(mod_len == 384U) {
                    key_size = RSA_3072_BIT;
                } else if(mod_len == 512U) {
                    key_size = RSA_4096_BIT;
                } else {
                    /* MISRA 15.7: final else path */
                    (void)noxtls_free(msg);
                    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_X509, NOXSIGHT_SEVERITY_ERROR,
                                    NOXTLS_EVT_VERIFY_SIG_FAIL, 2U, mod_len);
                    return NOXTLS_RETURN_FAILED;
                }
                /* Public key only: n and e at their significant length (no d/CRT buffers). */
                rc = noxtls_rsa_key_init_public(&rsa_key, key_size, mod_ptr, mod_len, exp_ptr, exp_len);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_free(msg);
                    return rc;
                }
                rc = noxtls_rsa_verify_pss(&rsa_key, to_verify, to_verify_len, &msg[8], sig_len, NOXTLS_HASH_SHA_256);
                (void)noxtls_rsa_key_free(&rsa_key);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_free(msg);
                    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_X509, NOXSIGHT_SEVERITY_ERROR,
                                    NOXTLS_EVT_VERIFY_SIG_FAIL, 3U, rc);
                    return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
                }
#else
                (void)noxtls_free(msg);
                return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
            } else if((sig_scheme == TLS_SIGSCHEME_ECDSA_SECP256R1_SHA256) || (sig_scheme == TLS_SIGSCHEME_ECDSA_SECP384R1_SHA384)) {
#if NOXTLS_FEATURE_ECDSA
                void *pubkey;
                uint32_t key_type = 0U;
                ecc_key_t *ecc_key;
                ecdsa_signature_t ecdsa_sig;
                uint32_t coord_size = 0U;
                noxtls_hash_algos_t verify_hash = NOXTLS_HASH_SHA_256;

                if((cert->ecc_public_key == NULL) || (cert->ecc_public_key_len == 0U)) {
                    (void)noxtls_free(msg);
                    return NOXTLS_RETURN_FAILED;
                }
                coord_size = (sig_scheme == TLS_SIGSCHEME_ECDSA_SECP256R1_SHA256) ? 32U : 48U;
                if((tls13_ecdsa_sig_scheme_to_hash(sig_scheme, &verify_hash) == 0)) {
                    (void)noxtls_free(msg);
                    return NOXTLS_RETURN_INVALID_ALGORITHM;
                }

                pubkey = NULL;
                key_type = 0U;
                rc = noxtls_x509_certificate_get_public_key(cert, &pubkey, &key_type);
                if((rc != NOXTLS_RETURN_SUCCESS) || (pubkey == NULL) || (key_type != 2U)) {
                    if(pubkey != NULL) {
                        (void)noxtls_free(pubkey);
                    }
                    (void)noxtls_free(msg);
                    return NOXTLS_RETURN_FAILED;
                }
                ecc_key = (ecc_key_t *)pubkey;
                if((ecc_key->curve == NULL) || (ecc_key->curve->size != coord_size)) {
                    (void)noxtls_ecc_key_free(ecc_key);
                    (void)noxtls_free(ecc_key);
                    (void)noxtls_free(msg);
                    return NOXTLS_RETURN_FAILED;
                }
                rc = noxtls_ecdsa_signature_init(&ecdsa_sig, coord_size);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_ecc_key_free(ecc_key);
                    (void)noxtls_free(ecc_key);
                    (void)noxtls_free(msg);
                    return NOXTLS_RETURN_FAILED;
                }
                rc = noxtls_ecdsa_signature_parse_der(&msg[8], (uint32_t)sig_len, &ecdsa_sig, coord_size);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_ecdsa_signature_free(&ecdsa_sig);
                    (void)noxtls_ecc_key_free(ecc_key);
                    (void)noxtls_free(ecc_key);
                    (void)noxtls_free(msg);
                    return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
                }
                rc = noxtls_ecdsa_verify(ecc_key, to_verify, to_verify_len, &ecdsa_sig, verify_hash);
                (void)noxtls_ecdsa_signature_free(&ecdsa_sig);
                (void)noxtls_ecc_key_free(ecc_key);
                (void)noxtls_free(ecc_key);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_free(msg);
                    return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
                }
#else
                (void)noxtls_free(msg);
                return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
            } else if(sig_scheme == TLS_SIGSCHEME_ED25519) {
#if NOXTLS_FEATURE_ED25519
                if((cert->has_ed25519 == 0U) || (sig_len != 64U)) {
                    (void)noxtls_free(msg);
                    return NOXTLS_RETURN_FAILED;
                }
                rc = noxtls_ed25519_verify(cert->ed25519_public_key, to_verify, to_verify_len, &msg[8]);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_free(msg);
                    return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
                }
#else
                (void)noxtls_free(msg);
                return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
            } else if(sig_scheme == TLS_SIGSCHEME_ED448) {
                if((cert->has_ed448 == 0U) || (sig_len != 114U)) {
                    (void)noxtls_free(msg);
                    return NOXTLS_RETURN_FAILED;
                }
                rc = noxtls_ed448_verify(cert->ed448_public_key, to_verify, to_verify_len, &msg[8]);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_free(msg);
                    return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
                }
#endif
            } else if((cert->has_mldsa != 0U) &&
                      ((sig_scheme == TLS_SIGSCHEME_MLDSA44) || (sig_scheme == TLS_SIGSCHEME_MLDSA65) || (sig_scheme == TLS_SIGSCHEME_MLDSA87))) {
#if NOXTLS_FEATURE_ML_DSA
                noxtls_mldsa_param_t mldsa_param = tls13_mldsa_sig_scheme_to_param(sig_scheme);
                /*
                 * The scheme is chosen by the peer: it must name the certificate's own parameter set,
                 * otherwise verify would read a larger public key than the certificate holds.
                 */
                if((mldsa_param == NOXTLS_MLDSA_NONE) || (cert->mldsa_param != mldsa_param)) {
                    (void)noxtls_free(msg);
                    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_X509, NOXSIGHT_SEVERITY_ERROR,
                                    NOXTLS_EVT_VERIFY_SIG_FAIL, 5U, sig_scheme);
                    return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
                }
                rc = noxtls_mldsa_verify(mldsa_param, cert->mldsa_public_key,
                                         to_verify, to_verify_len, &msg[8], sig_len);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_free(msg);
                    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_X509, NOXSIGHT_SEVERITY_ERROR,
                                    NOXTLS_EVT_VERIFY_SIG_FAIL, 5U, rc);
                    return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
                }
#else
                (void)noxtls_free(msg);
                return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
            } else if((cert->has_slhdsa != 0U) &&
                      (sig_scheme >= TLS_SIGSCHEME_SLHDSA_SHA2_128S) &&
                      (sig_scheme <= TLS_SIGSCHEME_SLHDSA_SHAKE_256F)) {
#if NOXTLS_FEATURE_SLH_DSA
                noxtls_slhdsa_param_t slhdsa_param = NOXTLS_SLHDSA_NONE;

                rc = tls13_slhdsa_sig_scheme_to_param(sig_scheme, &slhdsa_param);
                if((rc != NOXTLS_RETURN_SUCCESS) || (cert->slhdsa_param != slhdsa_param)) {
                    (void)noxtls_free(msg);
                    return NOXTLS_RETURN_FAILED;
                }
                rc = noxtls_slhdsa_verify(slhdsa_param,
                                          cert->slhdsa_public_key,
                                          to_verify,
                                          to_verify_len,
                                          &msg[8],
                                          sig_len);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_free(msg);
                    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_X509, NOXSIGHT_SEVERITY_ERROR,
                                    NOXTLS_EVT_VERIFY_SIG_FAIL, 6U, rc);
                    return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
                }
#else
                (void)noxtls_free(msg);
                return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
            } else {
                /* MISRA 15.7: final else path */
                (void)noxtls_free(msg);
                NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_X509, NOXSIGHT_SEVERITY_ERROR,
                                NOXTLS_EVT_VERIFY_SIG_FAIL, 4U, sig_scheme);
                return NOXTLS_RETURN_FAILED;
            }
        }
        /* Client: verify server cert is valid for the requested hostname (SAN or CN) */
        if((ctx->server_name != NULL) && (ctx->server_name_len > 0U)) {
            rc = noxtls_x509_certificate_matches_hostname((x509_certificate_t*)ctx->server_cert_parsed,
                ctx->server_name, ctx->server_name_len);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_free(msg);
                NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_X509, NOXSIGHT_SEVERITY_ERROR,
                                NOXTLS_EVT_CERT_VERIFY_FAIL, rc, 2U);
                return NOXTLS_RETURN_FAILED;
            }
        }
        if((tls13_cnsa2_enabled(ctx) != 0) && (sig_scheme == TLS_SIGSCHEME_MLDSA87) &&
           (ctx->cnsa2_peer_cert_valid != 0U)) {
            ctx->cnsa2_peer_cv_valid = 1U;
        }
    }

    /* Append to transcript after verification */
    (void)tls13_append_handshake_message(ctx, msg, msg_len);
    (void)noxtls_free(msg);
#if !NOXTLS_TLS_RETAIN_PEER_CERT
    /* Chain, hostname and CertificateVerify are verified: later APIs need only the DER
     * (ctx->server_cert), so the parsed view is released (NOXTLS_TLS_RETAIN_PEER_CERT=1 keeps it). */
    tls13_release_peer_cert_parsed(ctx, 0);
#endif
    return NOXTLS_RETURN_SUCCESS;
#endif
}

/**
 * @brief Client: receive server Finished and verify verify_data against the transcript.
 * @param[in,out] ctx Client context; derives application traffic secrets after verify.
 * @return `NOXTLS_RETURN_SUCCESS` on success; MAC mismatch or handshake error otherwise.
 */
noxtls_return_t noxtls_tls13_recv_finished(tls13_context_t *ctx)
{
    uint8_t *msg = NULL;
    uint32_t msg_len = 0U;
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    uint32_t hash_len = 0U;
    uint32_t key_len = 0U;
    uint8_t transcript_hash[64];
    uint32_t transcript_len = (uint32_t)sizeof(transcript_hash);
    uint8_t finished_key[64];
    uint32_t finished_key_len = 0U;
    uint8_t verify_data[64];
    uint32_t verify_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    rc = tls13_recv_handshake_message(ctx, &msg, &msg_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    if((msg_len < 4U) || (msg[0] != TLS_HANDSHAKE_FINISHED)) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_BAD_DATA;
    }
    /* SECURITY (NX-B10): RFC 8446 Section 5.1 — Finished triggers a key change and MUST end
     * at a record boundary (no coalesced handshake bytes may follow in the same record). */
    if((tls13_is_dtls(ctx) == 0) && (ctx->handshake_buffer_pos < ctx->handshake_buffer_len)) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_TLS_ERROR;
    }

    rc = tls13_get_cipher_params(ctx->cipher_suite, &hash_algo, &hash_len, &key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_free(msg);
        return rc;
    }

    rc = tls13_transcript_hash(ctx, hash_algo, transcript_hash, &transcript_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_free(msg);
        return rc;
    }

    finished_key_len = hash_len;
    rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, ctx->hs->server_handshake_traffic_secret, hash_len,
                                 s_tls13_label_finished, (uint32_t)(sizeof(s_tls13_label_finished) - 1U), NULL, 0,
                                 finished_key, finished_key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(finished_key, sizeof(finished_key));
        noxtls_secure_zero(transcript_hash, sizeof(transcript_hash));
        (void)noxtls_free(msg);
        return rc;
    }

    verify_len = hash_len;
    {
        const uint8_t *data = transcript_hash;
        uint8_t *mac = verify_data;
        rc = noxtls_hmac_compute(hash_algo, finished_key, hash_len, data, transcript_len,
                                 mac, &verify_len);
    }
    noxtls_secure_zero(finished_key, sizeof(finished_key));
    noxtls_secure_zero(transcript_hash, sizeof(transcript_hash));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(verify_data, sizeof(verify_data));
        (void)noxtls_free(msg);
        return rc;
    }

    if(msg_len != (4U + verify_len)) {
        noxtls_secure_zero(verify_data, sizeof(verify_data));
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(noxtls_secret_memcmp(&msg[4], verify_data, (size_t)(verify_len)) != 0) {
        noxtls_secure_zero(verify_data, sizeof(verify_data));
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
    }
    noxtls_secure_zero(verify_data, sizeof(verify_data));

    /* RFC 5929: store first Finished verify_data for tls-unique channel binding (TLS 1.3: server sends first) */
    if((ctx->channel_binding_first_finished_len == 0U) && ((size_t)(verify_len) <= sizeof(ctx->channel_binding_first_finished))) {
        noxtls_copy_u8(ctx->channel_binding_first_finished, sizeof(ctx->channel_binding_first_finished), &msg[4], (size_t)verify_len);
        ctx->channel_binding_first_finished_len = verify_len;
    }

    /* Append server Finished to transcript */
    (void)tls13_append_handshake_message(ctx, msg, msg_len);
    rc = tls13_transcript_capture_app_hash(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_free(msg);
        return rc;
    }

    (void)noxtls_free(msg);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Client: send an empty Certificate message when authentication was requested but no cert is configured.
 * @param[in,out] ctx Client context with `client_auth_requested` set.
 * @return `NOXTLS_RETURN_SUCCESS` on success; send or encoding error otherwise.
 */
static noxtls_return_t tls13_send_client_certificate_empty(tls13_context_t *ctx)
{
    uint8_t certificate[64];
    uint32_t offset = 0U;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->base.base.role != TLS_ROLE_CLIENT) {
        return NOXTLS_RETURN_FAILED;
    }
    if(tls13_cnsa2_strict(ctx) != 0) {
        return NOXTLS_RETURN_CERT_VERIFY_FAILED;
    }
    certificate[offset] = TLS_HANDSHAKE_CERTIFICATE;
    offset += 1U;
    certificate[offset] = 0x00U;
    offset += 1U;
    certificate[offset] = 0x00U;
    offset += 1U;
    certificate[offset] = 0x00U;
    offset += 1U;
    certificate[offset] = ctx->hs->cert_request_context_len;
    offset += 1U;
    if(ctx->hs->cert_request_context_len > 0U) {
        if((offset + ctx->hs->cert_request_context_len) > sizeof(certificate)) {
            return NOXTLS_RETURN_FAILED;
        }
        noxtls_copy_u8(&certificate[offset], sizeof(certificate) - (size_t)(offset), ctx->hs->cert_request_context, (size_t)(ctx->hs->cert_request_context_len));
        offset += ctx->hs->cert_request_context_len;
    }
    certificate[offset] = 0x00U;
    offset += 1U;
    certificate[offset] = 0x00U;
    offset += 1U;
    certificate[offset] = 0x00U;
    offset += 1U;
    uint32_t handshake_len = (uint32_t)(offset - 4U);
    certificate[1] = (uint8_t)((((uint32_t)handshake_len) >> 16U) & 0xFFU);
    certificate[2] = (uint8_t)((((uint32_t)handshake_len) >> 8U) & 0xFFU);
    certificate[3] = (uint8_t)(handshake_len & 0xFFU);
    {
        noxtls_return_t rc = tls13_send_encrypted_handshake(ctx, certificate, offset);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }
    (void)tls13_append_handshake_message(ctx, certificate, offset);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Client: send Certificate with the configured client identity (mutual TLS).
 * @param[in,out] ctx Client context with client certificate configured.
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_FAILED` if no cert when required.
 */
noxtls_return_t noxtls_tls13_send_client_certificate(tls13_context_t *ctx)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if((ctx->base.base.role != TLS_ROLE_CLIENT) || (ctx->client_cert == NULL) || (ctx->client_cert_len == 0U)) {
        return NOXTLS_RETURN_FAILED;
    }
    ctx->cnsa2_local_cert_valid = 0U;
#if NOXTLS_FEATURE_ML_DSA
    if(tls13_cnsa2_enabled(ctx) != 0) {
        if((ctx->client_auth_requested == 0U) || (ctx->client_cert_use_mldsa == 0U) ||
           (ctx->hs->client_private_mldsa_param != NOXTLS_MLDSA_87)) {
            if(tls13_cnsa2_strict(ctx) != 0) {
                return NOXTLS_RETURN_NOT_SUPPORTED;
            }
        } else if(tls13_cnsa2_check_local_chain(ctx->client_cert, ctx->client_cert_len,
                                                ctx->client_cert_chain, ctx->client_cert_chain_len,
                                                ctx->client_cert_chain_count, X509_EKU_CLIENT_AUTH) == NOXTLS_RETURN_SUCCESS) {
            ctx->cnsa2_local_cert_valid = 1U;
        } else if(tls13_cnsa2_strict(ctx) != 0) {
            return NOXTLS_RETURN_CERT_VERIFY_FAILED;
        } else {
            /* MISRA 15.7: non-strict mode leaves cnsa2_local_cert_valid clear */
        }
    }
#else
    if(tls13_cnsa2_strict(ctx) != 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
#endif
    uint8_t *certificate = ctx->handshake_workspace;
    uint32_t certificate_capacity = (certificate != NULL) ? (uint32_t)TLS_HANDSHAKE_WORKSPACE_SIZE : 0U;
    if(certificate == NULL) {
        certificate = (uint8_t*)NOXTLS_MALLOC(TLS_HANDSHAKE_WORKSPACE_SIZE);
        if(certificate == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        certificate_capacity = (uint32_t)TLS_HANDSHAKE_WORKSPACE_SIZE;
    }
    uint32_t offset = 0U;

    certificate[offset] = TLS_HANDSHAKE_CERTIFICATE;
    offset += 1U;
    certificate[offset] = 0x00U;
    offset += 1U;
    certificate[offset] = 0x00U;
    offset += 1U;
    certificate[offset] = 0x00U;
    offset += 1U;
    certificate[offset] = ctx->hs->cert_request_context_len;
    offset += 1U;
    if(ctx->hs->cert_request_context_len > 0U) {
        noxtls_copy_u8(&certificate[offset], (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE), ctx->hs->cert_request_context, (size_t)(ctx->hs->cert_request_context_len));
        offset += ctx->hs->cert_request_context_len;
    }
    if(ctx->client_cert_len > (0xFFFFFFU - 5U)) {
        tls13_release_handshake_cert_buffer(ctx, certificate);
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    uint32_t cert_list_len = (uint32_t)(ctx->client_cert_len + 5U);
    for(uint32_t i = 0U; i < ctx->client_cert_chain_count; i += 1U) {
        uint32_t issuer_len = 0U;
        if((ctx->client_cert_chain == NULL) || (ctx->client_cert_chain_len == NULL)) {
            tls13_release_handshake_cert_buffer(ctx, certificate);
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        issuer_len = ctx->client_cert_chain_len[i];
        if((ctx->client_cert_chain[i] == NULL) || (issuer_len == 0U) || (issuer_len > (0xFFFFFFU - 5U)) ||
           (cert_list_len > (0xFFFFFFU - (issuer_len + 5U)))) {
            tls13_release_handshake_cert_buffer(ctx, certificate);
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        cert_list_len += issuer_len + 5U;
    }
    if(cert_list_len > 0xFFFFFFU) {
        tls13_release_handshake_cert_buffer(ctx, certificate);
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    {
        uint8_t *old_certificate = certificate;
        uint32_t required = offset + 3U + cert_list_len;
        noxtls_return_t reserve_rc = tls13_reserve_handshake_cert_buffer(ctx, &certificate,
                                                                         &certificate_capacity, required);
        if(reserve_rc != NOXTLS_RETURN_SUCCESS) {
            tls13_release_handshake_buffer_sized(ctx, certificate, certificate_capacity);
            return reserve_rc;
        }
        if(certificate != old_certificate) {
            offset = 0U;
            certificate[offset++] = TLS_HANDSHAKE_CERTIFICATE;
            certificate[offset++] = 0x00U;
            certificate[offset++] = 0x00U;
            certificate[offset++] = 0x00U;
            certificate[offset++] = ctx->hs->cert_request_context_len;
            if(ctx->hs->cert_request_context_len > 0U) {
                noxtls_copy_u8(&certificate[offset], (size_t)(certificate_capacity - offset),
                               ctx->hs->cert_request_context, (size_t)ctx->hs->cert_request_context_len);
                offset += ctx->hs->cert_request_context_len;
            }
        }
    }
    certificate[offset] = (uint8_t)((((uint32_t)cert_list_len) >> 16U) & 0xFFU);
    offset += 1U;
    certificate[offset] = (uint8_t)((((uint32_t)cert_list_len) >> 8U) & 0xFFU);
    offset += 1U;
    certificate[offset] = (uint8_t)(cert_list_len & 0xFFU);
    offset += 1U;
    certificate[offset] = (uint8_t)((ctx->client_cert_len >> 16U) & 0xFFU);
    offset += 1U;
    certificate[offset] = (uint8_t)((ctx->client_cert_len >> 8U) & 0xFFU);
    offset += 1U;
    certificate[offset] = (uint8_t)(ctx->client_cert_len & 0xFFU);
    offset += 1U;
    if((offset > certificate_capacity) || (ctx->client_cert_len > (certificate_capacity - offset))) {
        tls13_release_handshake_buffer_sized(ctx, certificate, certificate_capacity);
        return NOXTLS_RETURN_FAILED;
    }
    noxtls_copy_u8(&certificate[offset], (size_t)(certificate_capacity - offset), ctx->client_cert, (size_t)(ctx->client_cert_len));
    offset += ctx->client_cert_len;
    certificate[offset] = 0x00U;
    offset += 1U;
    certificate[offset] = 0x00U;
    offset += 1U;

    for(uint32_t i = 0U; i < ctx->client_cert_chain_count; i += 1U) {
        uint32_t issuer_len = ctx->client_cert_chain_len[i];
        if((offset + issuer_len + 5U) > certificate_capacity) {
            tls13_release_handshake_buffer_sized(ctx, certificate, certificate_capacity);
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        certificate[offset] = (uint8_t)((issuer_len >> 16U) & 0xFFU);
        offset += 1U;
        certificate[offset] = (uint8_t)((issuer_len >> 8U) & 0xFFU);
        offset += 1U;
        certificate[offset] = (uint8_t)(issuer_len & 0xFFU);
        offset += 1U;
        noxtls_copy_u8(&certificate[offset], (size_t)(certificate_capacity - offset),
                       ctx->client_cert_chain[i], (size_t)issuer_len);
        offset += issuer_len;
        certificate[offset] = 0x00U;
        offset += 1U;
        certificate[offset] = 0x00U;
        offset += 1U;
    }

    uint32_t handshake_len = (uint32_t)(offset - 4U);
    certificate[1] = (uint8_t)((((uint32_t)handshake_len) >> 16U) & 0xFFU);
    certificate[2] = (uint8_t)((((uint32_t)handshake_len) >> 8U) & 0xFFU);
    certificate[3] = (uint8_t)(handshake_len & 0xFFU);

    noxtls_return_t rc = tls13_send_encrypted_handshake(ctx, certificate, offset);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        tls13_release_handshake_buffer_sized(ctx, certificate, certificate_capacity);
        return rc;
    }
    (void)tls13_append_handshake_message(ctx, certificate, offset);
    tls13_release_handshake_buffer_sized(ctx, certificate, certificate_capacity);
    return NOXTLS_RETURN_SUCCESS;
}

/** @brief Encode ECDSA signature (r, s) to DER for TLS CertificateVerify. Returns bytes written or 0 on error. 
 *
 * @param[in] sig The ECDSA signature to encode
 * @param[out] der The output DER encoded signature
 * @param[in] der_max The maximum length of the output DER encoded signature
 * @return The number of bytes written, or 0 if the signature is invalid or the output DER encoded signature is too long
 */
#endif /* NOXTLS_FEATURE_TLS_CLIENT */
#if NOXTLS_FEATURE_ECDSA
static uint32_t tls13_ecdsa_signature_to_der(const ecdsa_signature_t *sig, uint8_t *der, uint32_t der_max)
{
    uint32_t size = (uint32_t)(sig->size);
    const uint8_t *r = sig->r;
    const uint8_t *s = sig->s;
    uint8_t r_buf[ECC_MAX_KEY_SIZE + 1U];
    uint8_t s_buf[ECC_MAX_KEY_SIZE + 1U];
    uint32_t r_len = 0U;
    uint32_t s_len = 0U;
    uint32_t r_off = 0U;
    uint32_t s_off = 0U;
    uint32_t content_len = 0U;
    uint32_t hdr_len = 0U;
    uint32_t pos = 0U;

    if((der == NULL) || (der_max < 10U) || (size > ECC_MAX_KEY_SIZE)) {
        return 0U;
    }
    while((r_off < size) && (r[r_off] == 0U)) {
        r_off += 1U;
    }
    if(r_off == size) {
        r_buf[0] = 0x00U;
        r_len = 1U;
    } else {
        r_len = size - r_off;
        if(r[r_off] >= 0x80U) {
            r_buf[0] = 0x00U;
            noxtls_copy_u8(&r_buf[1], sizeof(r_buf) - (size_t)(1), &r[r_off], (size_t)(r_len));
            r_len += 1U;
        } else {
            noxtls_copy_u8(r_buf, sizeof(r_buf), &r[r_off], (size_t)(r_len));
        }
    }
    while((s_off < size) && (s[s_off] == 0U)) {
        s_off += 1U;
    }
    if(s_off == size) {
        s_buf[0] = 0x00U;
        s_len = 1U;
    } else {
        s_len = size - s_off;
        if(s[s_off] >= 0x80U) {
            s_buf[0] = 0x00U;
            noxtls_copy_u8(&s_buf[1], sizeof(s_buf) - (size_t)(1), &s[s_off], (size_t)(s_len));
            s_len += 1U;
        } else {
            noxtls_copy_u8(s_buf, sizeof(s_buf), &s[s_off], (size_t)(s_len));
        }
    }
    content_len = 2U + r_len + 2U + s_len;
    /* DER length: short form if <= 127, else one-byte long form (0x81 LL). */
    hdr_len = (content_len > 127U) ? 3U : 2U;
    if(der_max < (hdr_len + content_len)) {
        return 0U;
    }
    der[0] = 0x30U;
    if(content_len > 127U) {
        der[1] = 0x81U;
        der[2] = (uint8_t)content_len;
        pos = 3U;
    } else {
        der[1] = (uint8_t)content_len;
        pos = 2U;
    }
    der[pos] = 0x02U;
    pos += 1U;
    der[pos] = (uint8_t)r_len;
    pos += 1U;
    noxtls_copy_u8(&der[pos], (size_t)der_max - (size_t)(pos), r_buf, (size_t)(r_len));
    pos += r_len;
    der[pos] = 0x02U;
    pos += 1U;
    der[pos] = (uint8_t)s_len;
    pos += 1U;
    noxtls_copy_u8(&der[pos], (size_t)der_max - (size_t)(pos), s_buf, (size_t)s_len);
    pos += s_len;
    return pos;
}
#endif /* NOXTLS_FEATURE_ECDSA */
#if NOXTLS_FEATURE_TLS_CLIENT

/**
 * @brief Client: sign the handshake transcript and send CertificateVerify.
 *
 * Supports RSA-PSS, ECDSA P-256/P-384, Ed25519, Ed448, and ML-DSA schemes per configured client key.
 *
 * @param[in,out] ctx Client context with client private key configured.
 * @return `NOXTLS_RETURN_SUCCESS` on success; signing or send error otherwise.
 */
noxtls_return_t noxtls_tls13_send_client_certificate_verify(tls13_context_t *ctx)
{
    tls13_cv_msg_buf_t cv_msg;
    uint32_t offset = 0U;
    static const uint8_t ctx_str[] = "TLS 1.3, client CertificateVerify";
    uint8_t to_sign[TLS13_CV_PAD_LEN + sizeof(ctx_str) + TLS13_CV_TRANSCRIPT_HASH_MAX_LEN];
    uint32_t to_sign_len = (uint32_t)sizeof(to_sign);
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint16_t sig_scheme = 0U;
    uint32_t signature_len = 0U;

    noxtls_secure_zero(&cv_msg, sizeof(cv_msg));

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->base.base.role != TLS_ROLE_CLIENT) {
        return NOXTLS_RETURN_FAILED;
    }
    if((ctx->client_private_rsa == NULL) && (ctx->client_private_ecdsa == NULL) && (ctx->client_cert_use_ed25519 == 0U)
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
        && (ctx->client_cert_use_ed448 == 0U)
#endif
        && (ctx->client_cert_use_mldsa == 0U) &&
        (ctx->client_cert_use_slhdsa == 0U)
        ) {
        return NOXTLS_RETURN_FAILED;
    }

    if(ctx->client_private_rsa != NULL) {
        sig_scheme = TLS_SIGSCHEME_RSA_PSS_RSAE_SHA256;
    } else if(ctx->client_private_ecdsa != NULL) {
        const ecc_key_t *eckey = (const ecc_key_t *)ctx->client_private_ecdsa;
        uint32_t coord_size = (uint32_t)((eckey->curve != NULL) ? eckey->curve->size : 32U);
        if(coord_size == 32U) {
            sig_scheme = TLS_SIGSCHEME_ECDSA_SECP256R1_SHA256;
        } else if(coord_size == 48U) {
            sig_scheme = TLS_SIGSCHEME_ECDSA_SECP384R1_SHA384;
        } else {
            /* MISRA 15.7: final else path */
            return NOXTLS_RETURN_INVALID_ALGORITHM;
        }
    } else if(ctx->client_cert_use_ed25519 != 0U) {
        sig_scheme = TLS_SIGSCHEME_ED25519;
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
    } else if(ctx->client_cert_use_ed448 != 0U) {
        sig_scheme = TLS_SIGSCHEME_ED448;
#endif
    } else if(ctx->client_cert_use_mldsa != 0U) {
#if NOXTLS_FEATURE_ML_DSA
        sig_scheme = tls13_mldsa_param_to_sig_scheme(ctx->hs->client_private_mldsa_param);
#else
        return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    } else if(ctx->client_cert_use_slhdsa != 0U) {
#if NOXTLS_FEATURE_SLH_DSA
        sig_scheme = tls13_slhdsa_param_to_sig_scheme(ctx->hs->client_private_slhdsa_param);
        if(sig_scheme == 0U) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
#else
        return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    } else {
        /* MISRA 15.7: final else path */
        return NOXTLS_RETURN_FAILED;
    }

    if((tls13_cnsa2_strict(ctx) != 0) && (sig_scheme != TLS_SIGSCHEME_MLDSA87)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    rc = tls13_cv_msg_buf_init(&cv_msg, sig_scheme);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    rc = tls13_build_certificate_verify_tosign(ctx, sig_scheme, ctx_str,
                                             (uint32_t)(sizeof(ctx_str) - 1U),
                                             to_sign, &to_sign_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        tls13_cv_msg_buf_free(&cv_msg);
        return rc;
    }

    /* Handshake header: type + 24-bit length placeholder (length filled in once the
     * signature is known; offset is set to the full message length below). */
    cv_msg.buf[0] = TLS_HANDSHAKE_CERTIFICATE_VERIFY;
    cv_msg.buf[1] = 0x00U;
    cv_msg.buf[2] = 0x00U;
    cv_msg.buf[3] = 0x00U;

    if(ctx->client_private_rsa != NULL) {
#if NOXTLS_FEATURE_RSA
        signature_len = cv_msg.cap - 8U;
        rc = noxtls_rsa_sign_pss((const rsa_key_t *)ctx->client_private_rsa, to_sign, to_sign_len,
                                 &cv_msg.buf[8], &signature_len, NOXTLS_HASH_SHA_256);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            tls13_cv_msg_buf_free(&cv_msg);
            return rc;
        }
#else
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
        tls13_cv_msg_buf_free(&cv_msg);
        return rc;
#endif
    } else if(ctx->client_private_ecdsa != NULL) {
#if NOXTLS_FEATURE_ECDSA
        const ecc_key_t *eckey = (const ecc_key_t *)ctx->client_private_ecdsa;
        uint32_t coord_size = (uint32_t)((eckey->curve != NULL) ? eckey->curve->size : 32U);
        noxtls_hash_algos_t sig_hash = NOXTLS_HASH_SHA_256;
        if((tls13_ecdsa_sig_scheme_to_hash(sig_scheme, &sig_hash) == 0)) {
            rc = NOXTLS_RETURN_INVALID_ALGORITHM;
            tls13_cv_msg_buf_free(&cv_msg);
            return rc;
        }
        {
            ecdsa_signature_t sig;
            uint32_t der_len = 0U;
            rc = noxtls_ecdsa_signature_init(&sig, coord_size);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                tls13_cv_msg_buf_free(&cv_msg);
            return rc;
            }
            rc = noxtls_ecdsa_sign(eckey, to_sign, to_sign_len, &sig, sig_hash);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_ecdsa_signature_free(&sig);
                tls13_cv_msg_buf_free(&cv_msg);
            return rc;
            }
            der_len = tls13_ecdsa_signature_to_der(&sig, &cv_msg.buf[8], cv_msg.cap - 8U);
            (void)noxtls_ecdsa_signature_free(&sig);
            if(der_len == 0U) {
                rc = NOXTLS_RETURN_FAILED;
                tls13_cv_msg_buf_free(&cv_msg);
            return rc;
            }
            signature_len = der_len;
        }
#else
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
        tls13_cv_msg_buf_free(&cv_msg);
        return rc;
#endif
    } else if(ctx->client_cert_use_ed25519 != 0U) {
#if NOXTLS_FEATURE_ED25519
        rc = noxtls_ed25519_sign(ctx->hs->client_private_ed25519, to_sign, to_sign_len, &cv_msg.buf[8]);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            tls13_cv_msg_buf_free(&cv_msg);
            return rc;
        }
        signature_len = 64U;
#else
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
        tls13_cv_msg_buf_free(&cv_msg);
        return rc;
#endif
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
    } else if(ctx->client_cert_use_ed448 != 0U) {
        rc = noxtls_ed448_sign(ctx->hs->client_private_ed448, to_sign, to_sign_len, &cv_msg.buf[8]);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            tls13_cv_msg_buf_free(&cv_msg);
            return rc;
        }
        signature_len = 114U;
#endif
    } else if(ctx->client_cert_use_mldsa != 0U) {
#if NOXTLS_FEATURE_ML_DSA
        signature_len = cv_msg.cap - 8U;
        rc = noxtls_mldsa_sign(ctx->hs->client_private_mldsa_param, ctx->hs->client_private_mldsa,
                               to_sign, to_sign_len, &cv_msg.buf[8], &signature_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            tls13_cv_msg_buf_free(&cv_msg);
            return rc;
        }
#else
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
        tls13_cv_msg_buf_free(&cv_msg);
            return rc;
#endif
    } else if(ctx->client_cert_use_slhdsa != 0U) {
#if NOXTLS_FEATURE_SLH_DSA
        signature_len = cv_msg.cap - 8U;
        rc = noxtls_slhdsa_sign(ctx->hs->client_private_slhdsa_param,
                                ctx->hs->client_private_slhdsa,
                                to_sign,
                                to_sign_len,
                                &cv_msg.buf[8],
                                &signature_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            tls13_cv_msg_buf_free(&cv_msg);
            return rc;
        }
#else
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
        tls13_cv_msg_buf_free(&cv_msg);
            return rc;
#endif
    } else {
        /* MISRA 15.7: final else path */
        rc = NOXTLS_RETURN_FAILED;
        tls13_cv_msg_buf_free(&cv_msg);
            return rc;
    }

    cv_msg.buf[4] = (uint8_t)(((uint32_t)(sig_scheme) >> 8U));
    cv_msg.buf[5] = (uint8_t)sig_scheme;
    cv_msg.buf[6] = (uint8_t)(((uint32_t)signature_len) >> 8U);
    cv_msg.buf[7] = (uint8_t)signature_len;
    offset = 8U + signature_len;
    {
        uint32_t handshake_len = (uint32_t)(offset - 4U);
        cv_msg.buf[1] = (uint8_t)((((uint32_t)handshake_len) >> 16U) & 0xFFU);
        cv_msg.buf[2] = (uint8_t)((((uint32_t)handshake_len) >> 8U) & 0xFFU);
        cv_msg.buf[3] = (uint8_t)(handshake_len & 0xFFU);
    }

    rc = tls13_send_encrypted_handshake(ctx, cv_msg.buf, offset);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        tls13_cv_msg_buf_free(&cv_msg);
            return rc;
    }
    (void)tls13_append_handshake_message(ctx, cv_msg.buf, offset);
    if((tls13_cnsa2_enabled(ctx) != 0) && (sig_scheme == TLS_SIGSCHEME_MLDSA87) &&
       (ctx->cnsa2_local_cert_valid != 0U)) {
        ctx->cnsa2_local_cv_valid = 1U;
    }
    rc = NOXTLS_RETURN_SUCCESS;

    tls13_cv_msg_buf_free(&cv_msg);
    return rc;
}

/**
 * @brief Client: send Finished with verify_data for the current transcript.
 * @param[in,out] ctx Client context after server Finished has been processed.
 * @return `NOXTLS_RETURN_SUCCESS` on success; error from Finished construction or encrypted send.
 */
noxtls_return_t noxtls_tls13_send_finished(tls13_context_t *ctx)
{
    uint8_t finished[80];
    uint32_t offset = 0U;
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    uint32_t hash_len = 0U;
    uint32_t key_len = 0U;
    uint8_t transcript_hash[64];
    uint32_t transcript_len = (uint32_t)sizeof(transcript_hash);
    uint8_t finished_key[64];
    uint32_t finished_key_len = 0U;
    uint8_t verify_data[64];
    uint32_t verify_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    rc = tls13_get_cipher_params(ctx->cipher_suite, &hash_algo, &hash_len, &key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    rc = tls13_transcript_hash(ctx, hash_algo, transcript_hash, &transcript_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    finished_key_len = hash_len;
    rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, ctx->hs->client_handshake_traffic_secret, hash_len,
                                 s_tls13_label_finished, (uint32_t)(sizeof(s_tls13_label_finished) - 1U), NULL, 0,
                                 finished_key, finished_key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    verify_len = hash_len;
    {
        const uint8_t *data = transcript_hash;
        uint8_t *mac = verify_data;
        rc = noxtls_hmac_compute(hash_algo, finished_key, hash_len, data, transcript_len,
                                 mac, &verify_len);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    /* Build Finished noxtls_message */
    finished[offset] = TLS_HANDSHAKE_FINISHED;
    offset += 1U;
    finished[offset] = 0x00U;
    offset += 1U;
    finished[offset] = 0x00U;
    offset += 1U;
    finished[offset] = (uint8_t)verify_len;
    offset += 1U;
    noxtls_copy_u8(&finished[offset], sizeof(finished) - (size_t)(offset), verify_data, (size_t)(verify_len));
    offset += verify_len;

    rc = tls13_send_encrypted_handshake(ctx, finished, offset);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    /* Append client Finished to transcript */
    (void)tls13_append_handshake_message(ctx, finished, offset);
    /* The resumption secret needs the transcript through the client Finished. */
    return tls13_transcript_capture_resumption_secret(ctx);
}
#endif /* NOXTLS_FEATURE_TLS_CLIENT */

/**
 * @brief Get TLS channel binding data (RFC 5929). Call after handshake completes.
 * @param[in] ctx            Established TLS 1.3 context.
 * @param[in] binding_type   `NOXTLS_TLS_CHANNEL_BINDING_TLS_UNIQUE` or `NOXTLS_TLS_CHANNEL_BINDING_TLS_SERVER_END_POINT`.
 * @param[out] out           Output buffer for binding data.
 * @param[in,out] out_len    On input, size of @p out; on success, bytes written (28/32/48/64 depending on type).
 *                           When @p out is too small nothing is written and it is set to the required length.
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL` on invalid pointers;
 *         `NOXTLS_RETURN_FAILED` if binding is unavailable, type is invalid or @p out is too small.
 */
noxtls_return_t noxtls_tls13_get_channel_binding(tls13_context_t *ctx, uint32_t binding_type, uint8_t *out, uint32_t *out_len)
{
    if((ctx == NULL) || (out == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    if(binding_type == NOXTLS_TLS_CHANNEL_BINDING_TLS_UNIQUE) {
        if(ctx->channel_binding_first_finished_len == 0U) {
            return NOXTLS_RETURN_FAILED;
        }
        if(ctx->channel_binding_first_finished_len > (uint32_t)sizeof(ctx->channel_binding_first_finished)) {
            return NOXTLS_RETURN_FAILED;
        }
        if(*out_len < ctx->channel_binding_first_finished_len) {
            *out_len = ctx->channel_binding_first_finished_len;
            return NOXTLS_RETURN_FAILED;
        }
        noxtls_copy_u8(out, (size_t)ctx->channel_binding_first_finished_len, ctx->channel_binding_first_finished, (size_t)ctx->channel_binding_first_finished_len);
        *out_len = ctx->channel_binding_first_finished_len;
        return NOXTLS_RETURN_SUCCESS;
    }

    if(binding_type == NOXTLS_TLS_CHANNEL_BINDING_TLS_SERVER_END_POINT) {
        if((ctx->server_cert == NULL) || (ctx->server_cert_len == 0U)) {
            return NOXTLS_RETURN_FAILED;
        }
        noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
        /* Read from the certificate DER: the parsed peer certificate may have been released. */
        if(noxtls_x509_der_get_channel_binding_hash_algo(ctx->server_cert, ctx->server_cert_len, &hash_algo) != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_FAILED;
        }
        uint32_t hash_size = 32U;
        if(hash_algo == NOXTLS_HASH_SHA_224) {
            hash_size = 28U;
        } else if(hash_algo == NOXTLS_HASH_SHA_384) {
            hash_size = 48U;
        } else if(hash_algo == NOXTLS_HASH_SHA_512) {
            hash_size = 64U;
        } else {
            /* MISRA 15.7: SHA-256 (and fallback) digest size already set */
        }
        if(*out_len < hash_size) {
            *out_len = hash_size;
            return NOXTLS_RETURN_FAILED;
        }
        if((hash_algo == NOXTLS_HASH_SHA_256) || (hash_algo == NOXTLS_HASH_SHA_224)) {
            noxtls_sha_ctx_t sha_ctx;
            if(noxtls_sha256_init(&sha_ctx, hash_algo) != NOXTLS_RETURN_SUCCESS) {
                return NOXTLS_RETURN_FAILED;
            }
            (void)noxtls_sha256_update(&sha_ctx, ctx->server_cert, ctx->server_cert_len);
            if(noxtls_sha256_finish(&sha_ctx, out) != NOXTLS_RETURN_SUCCESS) {
                return NOXTLS_RETURN_FAILED;
            }
            *out_len = hash_size;
            return NOXTLS_RETURN_SUCCESS;
        }
#if !NOXTLS_FEATURE_SHA384
        if(hash_algo == NOXTLS_HASH_SHA_384) {
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
#endif
#if !NOXTLS_FEATURE_SHA512
        if(hash_algo == NOXTLS_HASH_SHA_512) {
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
#endif
#if NOXTLS_FEATURE_SHA384 || NOXTLS_FEATURE_SHA512
        if((hash_algo == NOXTLS_HASH_SHA_384) || (hash_algo == NOXTLS_HASH_SHA_512)) {
            noxtls_sha512_ctx_t sha_ctx;
            if(noxtls_sha512_init(&sha_ctx, hash_algo) != NOXTLS_RETURN_SUCCESS) {
                return NOXTLS_RETURN_FAILED;
            }
            (void)noxtls_sha512_update(&sha_ctx, ctx->server_cert, ctx->server_cert_len);
            if(noxtls_sha512_finish(&sha_ctx, out) != NOXTLS_RETURN_SUCCESS) {
                return NOXTLS_RETURN_FAILED;
            }
            *out_len = hash_size;
            return NOXTLS_RETURN_SUCCESS;
        }
#endif
        return NOXTLS_RETURN_FAILED;
    }

    return NOXTLS_RETURN_FAILED;
}

/**
 * @brief RFC 8446 7.5 TLS exporter (call after the handshake has completed).
 * @param[in] ctx          Established TLS 1.3 / DTLS 1.3 context.
 * @param[in] label        Exporter label without the "tls13 " prefix (1..249 bytes).
 * @param[in] label_len    Length of @p label.
 * @param[in] context      Exporter context, or NULL when @p context_len is 0.
 * @param[in] context_len  Length of @p context.
 * @param[out] output      Caller buffer of exactly @p output_len bytes.
 * @param[in] output_len   Requested keying material length (1..255 * HashLen).
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL` on invalid pointers or zero lengths;
 *         `NOXTLS_RETURN_INVALID_PARAM` when a length exceeds the HKDF limits; `NOXTLS_RETURN_FAILED`
 *         when the handshake is not complete.
 */
noxtls_return_t noxtls_tls13_export_keying_material(
    tls13_context_t *ctx,
    const uint8_t *label, uint32_t label_len,
    const uint8_t *context, uint32_t context_len,
    uint8_t *output, uint32_t output_len)
{
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    uint32_t hash_len = 0U;
    uint32_t key_len = 0U;
    uint32_t context_hash_len = 0U;
    uint8_t context_hash[64];
    uint8_t exporter_secret[64];
    static const uint8_t k_exporter_label[] = "exporter";
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((ctx == NULL) || (label == NULL) || (label_len == 0U) ||
       (output == NULL) || (output_len == 0U) ||
       ((context == NULL) && (context_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    if((ctx->base.base.state != TLS_STATE_CONNECTED) || (ctx->exporter_master_secret_len == 0U)) {
        return NOXTLS_RETURN_FAILED;
    }
    rc = tls13_get_cipher_params(
        ctx->cipher_suite, &hash_algo, &hash_len, &key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    /*
     * RFC 5869 2.3: L <= 255 * HashLen; RFC 8446 7.1: HkdfLabel.length is a uint16 and the
     * full label ("tls13 " + label) is at most 255 bytes.
     */
    if((hash_len == 0U) || (hash_len != (uint32_t)ctx->exporter_master_secret_len) ||
       (output_len > (255U * hash_len)) || (label_len > 249U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    context_hash_len = (uint32_t)sizeof(context_hash);
    rc = tls13_hash_messages(
        hash_algo, context, context_len,
        context_hash, &context_hash_len);
    if((rc != NOXTLS_RETURN_SUCCESS) || (context_hash_len != hash_len)) {
        return (rc != NOXTLS_RETURN_SUCCESS) ? rc : NOXTLS_RETURN_FAILED;
    }
    /*
     * RFC 8446 7.5: TLS-Exporter(label, context_value, key_length) =
     *   HKDF-Expand-Label(Derive-Secret(exporter_master_secret, label, ""),
     *                     "exporter", Hash(context_value), key_length)
     * (the intermediate Derive-Secret step was missing, so the output did not match other
     * TLS 1.3 implementations).
     */
    rc = tls13_ctx_derive_secret(ctx, hash_algo, ctx->exporter_master_secret, hash_len,
                                 label, label_len, NULL, 0U, exporter_secret, hash_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = tls13_ctx_hkdf_expand_label(
            ctx, hash_algo, exporter_secret, hash_len,
            k_exporter_label, (uint32_t)(sizeof(k_exporter_label) - 1U), context_hash, context_hash_len,
            output, output_len);
    }
    noxtls_secure_zero((context_hash), sizeof(context_hash));
    noxtls_secure_zero((exporter_secret), sizeof(exporter_secret));
    return rc;
}

#if NOXTLS_FEATURE_TLS_CLIENT
/**
 * @brief Client: run the full TLS 1.3 handshake through application key installation.
 * @param[in,out] ctx Initialized client context.
 * @return `NOXTLS_RETURN_SUCCESS` when application keys are ready; error from any handshake step.
 */
static noxtls_return_t tls13_connect_body(tls13_context_t *ctx)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    
    if(ctx->base.base.role != TLS_ROLE_CLIENT) {
        return NOXTLS_RETURN_FAILED;
    }
    /* Calling connect again after the handshake completed (e.g. after WANT_WRITE while the
     * last flight was still queued) must not start a new handshake. */
    if((ctx->base.base.state == TLS_STATE_CONNECTED) &&
       (ctx->client_handshake_step == (uint8_t)TLS13_CLIENT_HS_STEP_NONE)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(ctx->base.base.state == TLS_STATE_CLOSED) {
        return NOXTLS_RETURN_FAILED;
    }
    if(ctx->hs == NULL) {
        /* A completed (then closed) connection cannot run a new handshake. */
        return NOXTLS_RETURN_FAILED;
    }

    if((ctx->client_handshake_step == (uint8_t)TLS13_CLIENT_HS_STEP_NONE) || (ctx->base.base.state != TLS_STATE_HANDSHAKING)) {
        ctx->cnsa2_established = 0U;
        ctx->cnsa2_offer_valid = 0U;
        ctx->cnsa2_peer_cert_valid = 0U;
        ctx->cnsa2_local_cert_valid = 0U;
        ctx->cnsa2_peer_cv_valid = 0U;
        ctx->cnsa2_local_cv_valid = 0U;
        s_tls13_last_connect_fail_step[0] = (uint8_t)'\0';
        if(tls13_diag_applies(ctx) != 0U) {
            noxtls_secure_zero(&s_tls13_handshake_diag, sizeof(s_tls13_handshake_diag));
            s_tls13_handshake_diag.rsl_offered = (ctx->record_size_limit_off == 0U) ? ctx->record_size_limit_recv : 0U;
            s_tls13_handshake_diag.rx_record_limit = (uint32_t)TLS_MAX_RECV_PROTECTED_RECORD_FRAGMENT;
            ctx->record_size_limit_acked = 0U;
            ctx->base.base.rx_protected_limit = 0U;
        }
        ctx->base.base.state = TLS_STATE_HANDSHAKING;
        ctx->hs->peer_compat_ccs_seen = 0U;
        ctx->received_hrr = 0U;
        ctx->client_handshake_step = (uint8_t)TLS13_CLIENT_HS_STEP_SEND_CH;
        NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_START);
    }

    /* cppcheck-suppress duplicateExpression ; MISRA C:2025 Rule 14.3 infinite-loop idiom */
    while(1U == 1U) {
        switch(ctx->client_handshake_step) {
            case (uint8_t)TLS13_CLIENT_HS_STEP_SEND_CH:
                (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] noxtls_tls13_connect: send_client_hello...\n");
                NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_SEND_CH);
                rc = noxtls_tls13_send_client_hello(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] noxtls_tls13_send_client_hello rc=%d\n", rc);
                    tls13_connect_log_fail(ctx, (const uint8_t[]){ (uint8_t)'s', (uint8_t)'e', (uint8_t)'n', (uint8_t)'d', (uint8_t)'_', (uint8_t)'c', (uint8_t)'l', (uint8_t)'i', (uint8_t)'e', (uint8_t)'n', (uint8_t)'t', (uint8_t)'_', (uint8_t)'h', (uint8_t)'e', (uint8_t)'l', (uint8_t)'l', (uint8_t)'o', 0 }, rc);
                    NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_SEND_CH, rc);
                    return rc;
                }
                NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_SEND_CH, rc);
                if((ctx->ticket_stored != 0U) && (ctx->resumption_psk_len > 0U) &&
                   (ctx->hs->client_offered_early_data != 0U)) {
                    rc = tls13_derive_early_data_keys(ctx);
                    if(rc != NOXTLS_RETURN_SUCCESS) {
                        (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] tls13_derive_early_data_keys rc=%d\n", rc);
                        ctx->early_data_phase = 0U;
                    }
                }
                ctx->client_handshake_step = (uint8_t)TLS13_CLIENT_HS_STEP_RECV_SH;
                break;

            case (uint8_t)TLS13_CLIENT_HS_STEP_RECV_SH:
                (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] noxtls_tls13_connect: recv_server_hello...\n");
                NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_RECV_SH);
                rc = noxtls_tls13_recv_server_hello(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] noxtls_tls13_recv_server_hello rc=%d\n", rc);
                    if(((rc == NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER) || (rc == NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR)) &&
                       (ctx->base.base.state != TLS_STATE_CLOSED)) {
                        /* RFC 8446 6.2: abort with the matching fatal alert. */
                        tls13_send_handshake_alert_for_error(ctx, rc);
                        ctx->base.base.state = TLS_STATE_CLOSED;
                    }
                    tls13_connect_log_fail(ctx, (const uint8_t[]){ (uint8_t)'r', (uint8_t)'e', (uint8_t)'c', (uint8_t)'v', (uint8_t)'_', (uint8_t)'s', (uint8_t)'e', (uint8_t)'r', (uint8_t)'v', (uint8_t)'e', (uint8_t)'r', (uint8_t)'_', (uint8_t)'h', (uint8_t)'e', (uint8_t)'l', (uint8_t)'l', (uint8_t)'o', 0 }, rc);
                    NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_RECV_SH, rc);
                    return rc;
                }
                NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_RECV_SH, rc);
                /* RFC 8446 D.4: dummy CCS before the client's second flight when
                 * ClientHello carried a non-empty legacy_session_id. */
                if((tls13_is_dtls(ctx) == 0) && (ctx->hs->client_legacy_session_id_len > 0U)) {
                    rc = tls13_send_middlebox_compat_ccs(ctx);
                    if(rc != NOXTLS_RETURN_SUCCESS) {
                        tls13_connect_log_fail(ctx, (const uint8_t[]){ (uint8_t)'s', (uint8_t)'e', (uint8_t)'n', (uint8_t)'d', (uint8_t)'_', (uint8_t)'m', (uint8_t)'i', (uint8_t)'d', (uint8_t)'d', (uint8_t)'l', (uint8_t)'e', (uint8_t)'b', (uint8_t)'o', (uint8_t)'x', (uint8_t)'_', (uint8_t)'c', (uint8_t)'o', (uint8_t)'m', (uint8_t)'p', (uint8_t)'a', (uint8_t)'t', (uint8_t)'_', (uint8_t)'c', (uint8_t)'c', (uint8_t)'s', 0 }, rc);
                        return rc;
                    }
                }
                ctx->client_handshake_step = (uint8_t)TLS13_CLIENT_HS_STEP_RECV_ENC_EXT;
                break;

            case (uint8_t)TLS13_CLIENT_HS_STEP_RECV_ENC_EXT:
                (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] noxtls_tls13_connect: recv_encrypted_extensions...\n");
                rc = noxtls_tls13_recv_encrypted_extensions(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] noxtls_tls13_recv_encrypted_extensions rc=%d\n", rc);
                    tls13_connect_log_fail(ctx, (const uint8_t[]){ (uint8_t)'r', (uint8_t)'e', (uint8_t)'c', (uint8_t)'v', (uint8_t)'_', (uint8_t)'e', (uint8_t)'n', (uint8_t)'c', (uint8_t)'r', (uint8_t)'y', (uint8_t)'p', (uint8_t)'t', (uint8_t)'e', (uint8_t)'d', (uint8_t)'_', (uint8_t)'e', (uint8_t)'x', (uint8_t)'t', (uint8_t)'e', (uint8_t)'n', (uint8_t)'s', (uint8_t)'i', (uint8_t)'o', (uint8_t)'n', (uint8_t)'s', 0 }, rc);
                    /* DTLS: TIMEOUT means "retransmit / keep waiting" (flight not complete yet). */
                    if((rc != NOXTLS_RETURN_WANT_READ) && (rc != NOXTLS_RETURN_WANT_WRITE) &&
                       (rc != NOXTLS_RETURN_TIMEOUT) &&
                       (ctx->base.base.state != TLS_STATE_CLOSED)) {
                        tls13_send_handshake_alert_for_error(ctx, rc);
                        ctx->base.base.state = TLS_STATE_CLOSED;
                    }
                    return rc;
                }
#if !NOXTLS_TLS13_PEER_CERTIFICATES
                /* RFC 8446 (August 2018), Section 4.1.1: a server that did not
                 * select the offered PSK authenticates with a certificate. A
                 * PSK-only build has no certificate path, so abort with
                 * handshake_failure before reading the server Certificate. */
                if(ctx->psk_in_use == 0U) {
                    rc = NOXTLS_RETURN_NOT_SUPPORTED;
                    tls13_connect_log_fail(ctx, (const uint8_t[]){ (uint8_t)'p', (uint8_t)'s', (uint8_t)'k', (uint8_t)'_', (uint8_t)'n', (uint8_t)'o', (uint8_t)'t', (uint8_t)'_', (uint8_t)'s', (uint8_t)'e', (uint8_t)'l', (uint8_t)'e', (uint8_t)'c', (uint8_t)'t', (uint8_t)'e', (uint8_t)'d', 0 }, rc);
                    tls13_send_handshake_alert_for_error(ctx, rc);
                    ctx->base.base.state = TLS_STATE_CLOSED;
                    return rc;
                }
#endif
                ctx->client_handshake_step = (uint8_t)TLS13_CLIENT_HS_STEP_RECV_CERT_REQ;
                break;

            case (uint8_t)TLS13_CLIENT_HS_STEP_RECV_CERT_REQ:
                (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] noxtls_tls13_connect: recv_certificate_request...\n");
                rc = noxtls_tls13_recv_certificate_request(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] noxtls_tls13_recv_certificate_request rc=%d\n", rc);
                    tls13_connect_log_fail(ctx, (const uint8_t[]){ (uint8_t)'r', (uint8_t)'e', (uint8_t)'c', (uint8_t)'v', (uint8_t)'_', (uint8_t)'c', (uint8_t)'e', (uint8_t)'r', (uint8_t)'t', (uint8_t)'i', (uint8_t)'f', (uint8_t)'i', (uint8_t)'c', (uint8_t)'a', (uint8_t)'t', (uint8_t)'e', (uint8_t)'_', (uint8_t)'r', (uint8_t)'e', (uint8_t)'q', (uint8_t)'u', (uint8_t)'e', (uint8_t)'s', (uint8_t)'t', 0 }, rc);
                    if((rc != NOXTLS_RETURN_WANT_READ) && (rc != NOXTLS_RETURN_WANT_WRITE) &&
                       (rc != NOXTLS_RETURN_TIMEOUT) && (ctx->base.base.state != TLS_STATE_CLOSED)) {
                        tls13_send_handshake_alert_for_error(ctx, rc);
                    }
                    return rc;
                }
                ctx->client_handshake_step =
                    (uint8_t)((ctx->psk_in_use != 0U) ? TLS13_CLIENT_HS_STEP_RECV_FINISHED : TLS13_CLIENT_HS_STEP_RECV_CERT);
                break;

            case (uint8_t)TLS13_CLIENT_HS_STEP_RECV_CERT:
                (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] noxtls_tls13_connect: recv_certificate...\n");
                NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_VERIFY_CERT);
                rc = noxtls_tls13_recv_certificate(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] noxtls_tls13_recv_certificate rc=%d\n", rc);
                    tls13_connect_log_fail(ctx, (const uint8_t[]){ (uint8_t)'r', (uint8_t)'e', (uint8_t)'c', (uint8_t)'v', (uint8_t)'_', (uint8_t)'c', (uint8_t)'e', (uint8_t)'r', (uint8_t)'t', (uint8_t)'i', (uint8_t)'f', (uint8_t)'i', (uint8_t)'c', (uint8_t)'a', (uint8_t)'t', (uint8_t)'e', 0 }, rc);
                    /* DTLS: TIMEOUT means "retransmit / keep waiting" (flight not complete yet). */
                    if((rc != NOXTLS_RETURN_WANT_READ) && (rc != NOXTLS_RETURN_WANT_WRITE) &&
                       (rc != NOXTLS_RETURN_TIMEOUT) &&
                       (ctx->base.base.state != TLS_STATE_CLOSED)) {
                        /* BoGo CertificateVerificationFail expects handshake_failure. */
                        tls13_send_handshake_alert_for_error(ctx, rc);
                        ctx->base.base.state = TLS_STATE_CLOSED;
                    }
                    NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_VERIFY_CERT, rc);
                    return rc;
                }
                NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_VERIFY_CERT, rc);
                ctx->client_handshake_step = (uint8_t)TLS13_CLIENT_HS_STEP_RECV_CERT_VERIFY;
                break;

            case (uint8_t)TLS13_CLIENT_HS_STEP_RECV_CERT_VERIFY:
                (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] noxtls_tls13_connect: recv_certificate_verify...\n");
                NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_RECV_CERT_VERIFY);
                rc = noxtls_tls13_recv_certificate_verify(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] noxtls_tls13_recv_certificate_verify rc=%d\n", rc);
                    tls13_connect_log_fail(ctx, (const uint8_t[]){ (uint8_t)'r', (uint8_t)'e', (uint8_t)'c', (uint8_t)'v', (uint8_t)'_', (uint8_t)'c', (uint8_t)'e', (uint8_t)'r', (uint8_t)'t', (uint8_t)'i', (uint8_t)'f', (uint8_t)'i', (uint8_t)'c', (uint8_t)'a', (uint8_t)'t', (uint8_t)'e', (uint8_t)'_', (uint8_t)'v', (uint8_t)'e', (uint8_t)'r', (uint8_t)'i', (uint8_t)'f', (uint8_t)'y', 0 }, rc);
                    /* DTLS: TIMEOUT means "retransmit / keep waiting" (flight not complete yet). */
                    if((rc != NOXTLS_RETURN_WANT_READ) && (rc != NOXTLS_RETURN_WANT_WRITE) &&
                       (rc != NOXTLS_RETURN_TIMEOUT) &&
                       (ctx->base.base.state != TLS_STATE_CLOSED)) {
                        tls13_send_handshake_alert_for_error(ctx, rc);
                        ctx->base.base.state = TLS_STATE_CLOSED;
                    }
                    NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_RECV_CERT_VERIFY, rc);
                    return rc;
                }
                NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_RECV_CERT_VERIFY, rc);
                ctx->client_handshake_step = (uint8_t)TLS13_CLIENT_HS_STEP_RECV_FINISHED;
                break;

            case (uint8_t)TLS13_CLIENT_HS_STEP_RECV_FINISHED:
                (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] noxtls_tls13_connect: recv_finished...\n");
                NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_RECV_FINISHED);
                rc = noxtls_tls13_recv_finished(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] noxtls_tls13_recv_finished rc=%d\n", rc);
                    tls13_connect_log_fail(ctx, (const uint8_t[]){ (uint8_t)'r', (uint8_t)'e', (uint8_t)'c', (uint8_t)'v', (uint8_t)'_', (uint8_t)'f', (uint8_t)'i', (uint8_t)'n', (uint8_t)'i', (uint8_t)'s', (uint8_t)'h', (uint8_t)'e', (uint8_t)'d', 0 }, rc);
                    if((rc != NOXTLS_RETURN_WANT_READ) && (rc != NOXTLS_RETURN_WANT_WRITE) &&
                       (rc != NOXTLS_RETURN_TIMEOUT) && (ctx->base.base.state != TLS_STATE_CLOSED)) {
                        tls13_send_handshake_alert_for_error(ctx, rc);
                    }
                    NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_RECV_FINISHED, rc);
                    return rc;
                }
                NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_RECV_FINISHED, rc);
                ctx->client_handshake_step = (uint8_t)TLS13_CLIENT_HS_STEP_DERIVE_APP_SECRETS;
                break;

            case (uint8_t)TLS13_CLIENT_HS_STEP_DERIVE_APP_SECRETS:
                (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] noxtls_tls13_connect: derive_application_secrets...\n");
                rc = tls13_derive_application_secrets(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] tls13_derive_application_secrets rc=%d\n", rc);
                    tls13_connect_log_fail(ctx, (const uint8_t[]){ (uint8_t)'d', (uint8_t)'e', (uint8_t)'r', (uint8_t)'i', (uint8_t)'v', (uint8_t)'e', (uint8_t)'_', (uint8_t)'a', (uint8_t)'p', (uint8_t)'p', (uint8_t)'l', (uint8_t)'i', (uint8_t)'c', (uint8_t)'a', (uint8_t)'t', (uint8_t)'i', (uint8_t)'o', (uint8_t)'n', (uint8_t)'_', (uint8_t)'s', (uint8_t)'e', (uint8_t)'c', (uint8_t)'r', (uint8_t)'e', (uint8_t)'t', (uint8_t)'s', 0 }, rc);
                    ctx->base.base.state = TLS_STATE_CLOSED;
                    return rc;
                }
                /* RFC 8446 4.5: client sends EndOfEarlyData (under early keys) BEFORE Certificate/Finished. */
                ctx->client_handshake_step = (uint8_t)TLS13_CLIENT_HS_STEP_SEND_EOED;
                break;

            case (uint8_t)TLS13_CLIENT_HS_STEP_SEND_EOED:
                if((ctx->early_data_accepted != 0U) && (ctx->sent_end_of_early_data == 0U)) {
                    uint8_t eoed[4];

                    eoed[0] = TLS_HANDSHAKE_END_OF_EARLY_DATA;
                    eoed[1] = 0U;
                    eoed[2] = 0U;
                    eoed[3] = 0U;
                    rc = tls13_append_handshake_message(ctx, eoed, 4U);
                    if(rc != NOXTLS_RETURN_SUCCESS) {
                        tls13_connect_log_fail(ctx, (const uint8_t[]){ (uint8_t)'a', (uint8_t)'p', (uint8_t)'p', (uint8_t)'e', (uint8_t)'n', (uint8_t)'d', (uint8_t)'_', (uint8_t)'e', (uint8_t)'n', (uint8_t)'d', (uint8_t)'_', (uint8_t)'o', (uint8_t)'f', (uint8_t)'_', (uint8_t)'e', (uint8_t)'a', (uint8_t)'r', (uint8_t)'l', (uint8_t)'y', (uint8_t)'_', (uint8_t)'d', (uint8_t)'a', (uint8_t)'t', (uint8_t)'a', 0 }, rc);
                        ctx->base.base.state = TLS_STATE_CLOSED;
                        return rc;
                    }
                    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] noxtls_tls13_connect: send EndOfEarlyData (early keys)...\n");
                    /* RFC 8446 4.5: EndOfEarlyData is encrypted under client_early_traffic_secret. */
                    rc = tls13_seal_and_send(ctx, TLS_RECORD_HANDSHAKE, eoed, 4U, 1U);
                    if(rc != NOXTLS_RETURN_SUCCESS) {
                        (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] noxtls_tls13_send EndOfEarlyData rc=%d\n", rc);
                        tls13_connect_log_fail(ctx, (const uint8_t[]){ (uint8_t)'s', (uint8_t)'e', (uint8_t)'n', (uint8_t)'d', (uint8_t)'_', (uint8_t)'e', (uint8_t)'n', (uint8_t)'d', (uint8_t)'_', (uint8_t)'o', (uint8_t)'f', (uint8_t)'_', (uint8_t)'e', (uint8_t)'a', (uint8_t)'r', (uint8_t)'l', (uint8_t)'y', (uint8_t)'_', (uint8_t)'d', (uint8_t)'a', (uint8_t)'t', (uint8_t)'a', 0 }, rc);
                        if((rc != NOXTLS_RETURN_WANT_READ) && (rc != NOXTLS_RETURN_WANT_WRITE)) {
                            ctx->base.base.state = TLS_STATE_CLOSED;
                        }
                        return rc;
                    }
                    ctx->sent_end_of_early_data = 1U;
                    ctx->early_data_phase = 0U;
                    noxtls_secure_zero(ctx->hs->client_early_traffic_secret, sizeof(ctx->hs->client_early_traffic_secret));
                    noxtls_secure_zero(ctx->hs->early_write_key, sizeof(ctx->hs->early_write_key));
                    noxtls_secure_zero(ctx->hs->early_write_iv, sizeof(ctx->hs->early_write_iv));
                }
                ctx->client_handshake_step = (uint8_t)TLS13_CLIENT_HS_STEP_SEND_CLIENT_AUTH;
                break;

            case (uint8_t)TLS13_CLIENT_HS_STEP_SEND_CLIENT_AUTH:
                if(ctx->client_auth_requested != 0U) {
                    /* SECURITY (NX-B23): in CNSA 2.0 strict mode verify server-side CNSA 2.0
                     * compliance BEFORE exposing our client certificate or signing a transcript. */
                    if(tls13_cnsa2_strict(ctx) != 0) {
                        if((ctx->cipher_suite != TLS_CIPHER_SUITE_AES_256_GCM_SHA384) ||
                           (ctx->selected_kex_group != TLS_NAMED_GROUP_MLKEM1024) ||
                           (ctx->psk_in_use != 0U) || (ctx->early_data_accepted != 0U) ||
                           (ctx->cnsa2_peer_cert_valid == 0U) || (ctx->cnsa2_peer_cv_valid == 0U)) {
                            tls13_send_fatal_alert(ctx, TLS_ALERT_HANDSHAKE_FAILURE);
                            ctx->peer_alert_received = 1U;
                            ctx->base.base.state = TLS_STATE_CLOSED;
                            return NOXTLS_RETURN_CERT_VERIFY_FAILED;
                        }
                    }
                    if((ctx->client_cert != NULL) && (ctx->client_cert_len > 0U) &&
                   ((ctx->client_private_rsa != NULL) || (ctx->client_private_ecdsa != NULL) || (ctx->client_cert_use_ed25519 != 0U)
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
                        || (ctx->client_cert_use_ed448 != 0U)
#endif
#if NOXTLS_FEATURE_ML_DSA
                        || (ctx->client_cert_use_mldsa != 0U)
#endif
#if NOXTLS_FEATURE_SLH_DSA
                        || (ctx->client_cert_use_slhdsa != 0U)
#endif
#if NOXTLS_FEATURE_FALCON
                        || (ctx->client_cert_use_falcon != 0U)
#endif
                        )) {
                        (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] noxtls_tls13_connect: send_client_certificate...\n");
                        rc = noxtls_tls13_send_client_certificate(ctx);
                        if(rc != NOXTLS_RETURN_SUCCESS) {
                            (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] noxtls_tls13_send_client_certificate rc=%d\n", rc);
                            tls13_connect_log_fail(ctx, (const uint8_t[]){ (uint8_t)'s', (uint8_t)'e', (uint8_t)'n', (uint8_t)'d', (uint8_t)'_', (uint8_t)'c', (uint8_t)'l', (uint8_t)'i', (uint8_t)'e', (uint8_t)'n', (uint8_t)'t', (uint8_t)'_', (uint8_t)'c', (uint8_t)'e', (uint8_t)'r', (uint8_t)'t', (uint8_t)'i', (uint8_t)'f', (uint8_t)'i', (uint8_t)'c', (uint8_t)'a', (uint8_t)'t', (uint8_t)'e', 0 }, rc);
                            if((rc != NOXTLS_RETURN_WANT_READ) && (rc != NOXTLS_RETURN_WANT_WRITE)) {
                                ctx->base.base.state = TLS_STATE_CLOSED;
                            }
                            return rc;
                        }
                        (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] noxtls_tls13_connect: send_client_certificate_verify...\n");
                        rc = noxtls_tls13_send_client_certificate_verify(ctx);
                        if(rc != NOXTLS_RETURN_SUCCESS) {
                            (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] noxtls_tls13_send_client_certificate_verify rc=%d\n", rc);
                            tls13_connect_log_fail(ctx, (const uint8_t[]){ (uint8_t)'s', (uint8_t)'e', (uint8_t)'n', (uint8_t)'d', (uint8_t)'_', (uint8_t)'c', (uint8_t)'l', (uint8_t)'i', (uint8_t)'e', (uint8_t)'n', (uint8_t)'t', (uint8_t)'_', (uint8_t)'c', (uint8_t)'e', (uint8_t)'r', (uint8_t)'t', (uint8_t)'i', (uint8_t)'f', (uint8_t)'i', (uint8_t)'c', (uint8_t)'a', (uint8_t)'t', (uint8_t)'e', (uint8_t)'_', (uint8_t)'v', (uint8_t)'e', (uint8_t)'r', (uint8_t)'i', (uint8_t)'f', (uint8_t)'y', 0 }, rc);
                            if((rc != NOXTLS_RETURN_WANT_READ) && (rc != NOXTLS_RETURN_WANT_WRITE)) {
                                ctx->base.base.state = TLS_STATE_CLOSED;
                            }
                            return rc;
                        }
                    } else {
                        (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] noxtls_tls13_connect: send_client_certificate (empty)...\n");
                        rc = tls13_send_client_certificate_empty(ctx);
                        if(rc != NOXTLS_RETURN_SUCCESS) {
                            (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] tls13_send_client_certificate_empty rc=%d\n", rc);
                            tls13_connect_log_fail(ctx, (const uint8_t[]){ (uint8_t)'s', (uint8_t)'e', (uint8_t)'n', (uint8_t)'d', (uint8_t)'_', (uint8_t)'c', (uint8_t)'l', (uint8_t)'i', (uint8_t)'e', (uint8_t)'n', (uint8_t)'t', (uint8_t)'_', (uint8_t)'c', (uint8_t)'e', (uint8_t)'r', (uint8_t)'t', (uint8_t)'i', (uint8_t)'f', (uint8_t)'i', (uint8_t)'c', (uint8_t)'a', (uint8_t)'t', (uint8_t)'e', (uint8_t)'_', (uint8_t)'e', (uint8_t)'m', (uint8_t)'p', (uint8_t)'t', (uint8_t)'y', 0 }, rc);
                            if((rc != NOXTLS_RETURN_WANT_READ) && (rc != NOXTLS_RETURN_WANT_WRITE)) {
                                ctx->base.base.state = TLS_STATE_CLOSED;
                            }
                            return rc;
                        }
                    }
                }
                ctx->client_handshake_step = (uint8_t)TLS13_CLIENT_HS_STEP_SEND_FINISHED;
                break;

            case (uint8_t)TLS13_CLIENT_HS_STEP_SEND_FINISHED:
                (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] noxtls_tls13_connect: send_finished...\n");
                tls13_cnsa2_mark_handshake_result(ctx);
                if((tls13_cnsa2_strict(ctx) != 0) && (ctx->cnsa2_established == 0U)) {
                    tls13_send_fatal_alert(ctx, TLS_ALERT_HANDSHAKE_FAILURE);
                    ctx->peer_alert_received = 1U;
                    ctx->base.base.state = TLS_STATE_CLOSED;
                    return NOXTLS_RETURN_CERT_VERIFY_FAILED;
                }
                NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_SEND_FINISHED);
                rc = noxtls_tls13_send_finished(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] noxtls_tls13_send_finished rc=%d\n", rc);
                    tls13_connect_log_fail(ctx, (const uint8_t[]){ (uint8_t)'s', (uint8_t)'e', (uint8_t)'n', (uint8_t)'d', (uint8_t)'_', (uint8_t)'f', (uint8_t)'i', (uint8_t)'n', (uint8_t)'i', (uint8_t)'s', (uint8_t)'h', (uint8_t)'e', (uint8_t)'d', 0 }, rc);
                    NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_SEND_FINISHED, rc);
                    return rc;
                }
                NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_SEND_FINISHED, rc);
                ctx->client_handshake_step = (uint8_t)TLS13_CLIENT_HS_STEP_INSTALL_APP_KEYS;
                break;

            case (uint8_t)TLS13_CLIENT_HS_STEP_INSTALL_APP_KEYS:
                (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] noxtls_tls13_connect: install_application_keys...\n");
                rc = tls13_install_application_keys(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] tls13_install_application_keys rc=%d\n", rc);
                    tls13_connect_log_fail(ctx, (const uint8_t[]){ (uint8_t)'i', (uint8_t)'n', (uint8_t)'s', (uint8_t)'t', (uint8_t)'a', (uint8_t)'l', (uint8_t)'l', (uint8_t)'_', (uint8_t)'a', (uint8_t)'p', (uint8_t)'p', (uint8_t)'l', (uint8_t)'i', (uint8_t)'c', (uint8_t)'a', (uint8_t)'t', (uint8_t)'i', (uint8_t)'o', (uint8_t)'n', (uint8_t)'_', (uint8_t)'k', (uint8_t)'e', (uint8_t)'y', (uint8_t)'s', 0 }, rc);
                    return rc;
                }
                ctx->base.base.state = TLS_STATE_CONNECTED;
                tls13_cnsa2_mark_handshake_result(ctx);
                ctx->client_handshake_step = (uint8_t)TLS13_CLIENT_HS_STEP_NONE;
                NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_CONNECTED);
                tls13_handshake_done_release(ctx);
#if NOXTLS_FEATURE_DTLS
                noxtls_dtls_mark_validated(&ctx->base);
#endif
                /*
                 * Do not eagerly read the next record here. A blocking
                 * try_recv_nst() can consume an application record (including
                 * an oversized one) and drop it without sending an alert,
                 * which breaks BoGo LargePlaintext and similar tests.
                 * NewSessionTicket is handled in noxtls_tls13_recv().
                 */
                return NOXTLS_RETURN_SUCCESS;

            case (uint8_t)TLS13_CLIENT_HS_STEP_NONE:
            default:
                ctx->client_handshake_step = (uint8_t)TLS13_CLIENT_HS_STEP_SEND_CH;
                break;
        }
    }
}
#else /* !NOXTLS_FEATURE_TLS_CLIENT */
/* Server-only build: the client handshake is not available. */
static noxtls_return_t tls13_connect_body(tls13_context_t *ctx)
{
    (void)ctx;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}
#endif /* NOXTLS_FEATURE_TLS_CLIENT */

#if NOXTLS_FEATURE_TLS_SERVER
/** @brief Process ALPN after ClientHello extension parse; sends fatal alerts on failure. 
 *
 * @param[in] ctx The context to process the ALPN negotiation from
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context is NULL, 
 *         NOXTLS_RETURN_BAD_DATA if the ALPN is invalid, or NOXTLS_RETURN_NOT_SUPPORTED if the ALPN is not supported
 */
static noxtls_return_t tls13_process_alpn_negotiation(tls13_context_t *ctx)
{
    noxtls_tls_alpn_status_t alpn_status;
    uint16_t selected_len = 0U;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    ctx->negotiated_alpn_len = 0U;
    noxtls_secure_zero((ctx->negotiated_alpn), sizeof(ctx->negotiated_alpn));

    alpn_status = noxtls_tls_alpn_server_process(&ctx->hs->client_extensions,
                                                ctx->server_alpn_protocols,
                                                ctx->server_alpn_count,
                                                (uint8_t *)ctx->negotiated_alpn,
                                                sizeof(ctx->negotiated_alpn) - 1U,
                                                &selected_len);
    if(alpn_status == NOXTLS_TLS_ALPN_STATUS_NONE) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(alpn_status == NOXTLS_TLS_ALPN_STATUS_DECODE_ERROR) {
        if(ctx->base.base.send_callback != NULL) {
            (void)noxtls_tls_send_alert(&ctx->base.base, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
        }
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(alpn_status == NOXTLS_TLS_ALPN_STATUS_NO_OVERLAP) {
        if(ctx->base.base.send_callback != NULL) {
            (void)noxtls_tls_send_alert(&ctx->base.base, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_NO_APPLICATION_PROTOCOL);
        }
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    ctx->negotiated_alpn_len = selected_len;
    return NOXTLS_RETURN_SUCCESS;
}


/**
 * @brief Free the client hello extension type order
 *
 * @param[in] ctx The context to free the client hello extension type order from
 */
static void tls13_hrr_first_ch_ext_order_free(tls13_context_t *ctx)
{
    if(ctx == NULL) {
        return;
    }
    if(ctx->hs->hrr_first_clienthello_ext_order != NULL) {
        (void)noxtls_free(ctx->hs->hrr_first_clienthello_ext_order);
        ctx->hs->hrr_first_clienthello_ext_order = NULL;
    }
    ctx->hs->hrr_first_clienthello_ext_order_count = 0U;
}

/**
 * @brief Extract the client hello extension type order
 *
 * @param[in] ext_block The extension block to extract the client hello extension type order from
 * @param[in] ext_block_len The length of the extension block
 * @param[out] out_types The output types
 * @param[out] out_count The output count
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the output types or count is NULL, NOXTLS_RETURN_BAD_DATA if the extension block is invalid, or NOXTLS_RETURN_FAILED if the allocation fails
 */
static noxtls_return_t tls13_extract_clienthello_extension_type_order(const uint8_t *ext_block,
                                                                      uint32_t ext_block_len,
                                                                      uint16_t **out_types,
                                                                      uint32_t *out_count)
{
    uint32_t ext_total = 0U;
    uint32_t pos = 0U;
    uint32_t end = 0U;
    uint32_t cap = 64U;
    uint32_t count = 0U;
    uint16_t *types = NULL;

    if((out_types == NULL) || (out_count == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *out_types = NULL;
    *out_count = 0U;
    if((ext_block == NULL) || (ext_block_len < 2U)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    ext_total = ((uint32_t)ext_block[0] << 8U) | (uint32_t)ext_block[1];
    pos = 2U;
    if(ext_total > (ext_block_len - 2U)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    end = pos + ext_total;
    if(pos >= end) {
        return NOXTLS_RETURN_SUCCESS;
    }
    types = (uint16_t*)NOXTLS_MALLOC(cap * sizeof(uint16_t));
    if(types == NULL) {
        return NOXTLS_RETURN_FAILED;
    }
    while((pos + 4U) <= end) {
        uint16_t etype = (uint16_t)(((uint16_t)ext_block[pos] << 8U) | (uint16_t)ext_block[pos + 1U]);
        uint16_t elen = (uint16_t)(((uint16_t)ext_block[pos + 2U] << 8U) | (uint16_t)ext_block[pos + 3U]);
        pos += 4U;
        if((uint32_t)elen > (end - pos)) {
            (void)noxtls_free(types);
            return NOXTLS_RETURN_BAD_DATA;
        }
        if(count >= TLS13_CLIENTHELLO_EXT_ORDER_MAX) {
            (void)noxtls_free(types);
            return NOXTLS_RETURN_BAD_DATA;
        }
        if(count >= cap) {
            uint32_t ncap = (uint32_t)(cap * 2U);
            uint16_t *nt = NULL;
            if(ncap > TLS13_CLIENTHELLO_EXT_ORDER_MAX) {
                (void)noxtls_free(types);
                return NOXTLS_RETURN_BAD_DATA;
            }
            nt = (uint16_t*)NOXTLS_REALLOC(types, ncap * sizeof(uint16_t));
            if(nt == NULL) {
                (void)noxtls_free(types);
                return NOXTLS_RETURN_FAILED;
            }
            types = nt;
            cap = ncap;
        }
        types[count] = etype;
        count += 1U;
        pos += (uint32_t)elen;
    }
    if(pos != end) {
        (void)noxtls_free(types);
        return NOXTLS_RETURN_BAD_DATA;
    }
    *out_types = types;
    *out_count = count;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Capture the first ClientHello extension type order
 *
 * @param[in] ctx The context to capture the first ClientHello extension type order from
 * @param[in] ext_block The extension block to capture the first ClientHello extension type order from
 * @param[in] ext_block_len The length of the extension block to capture the first ClientHello extension type order from
 * @return The return code
 */
static noxtls_return_t tls13_hrr_first_ch_ext_order_capture(tls13_context_t *ctx,
                                                            const uint8_t *ext_block,
                                                            uint32_t ext_block_len)
{
    uint16_t *types = NULL;
    uint32_t count = 0U;
    noxtls_return_t rc = tls13_extract_clienthello_extension_type_order(ext_block, ext_block_len, &types, &count);

    tls13_hrr_first_ch_ext_order_free(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    /*
     * RFC 8446 §4.1.2: HRR allows the second ClientHello to omit early_data and
     * add a cookie extension. Those differences are not extension-order violations.
     */
    if((types != NULL) && (count > 0U)) {
        uint32_t w = 0U;
        for(uint32_t r = 0U; r < count; r += 1U) {
            if((types[r] == TLS_EXTENSION_EARLY_DATA) || (types[r] == TLS_EXTENSION_COOKIE)) {
                continue;
            }
            types[w] = types[r];
            w += 1U;
        }
        count = w;
    }
    ctx->hs->hrr_first_clienthello_ext_order = types;
    ctx->hs->hrr_first_clienthello_ext_order_count = count;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Server: receive and parse ClientHello (cipher suites, groups, key shares, extensions).
 * @param[in,out] ctx Server context; may send HelloRetryRequest on mismatch.
 * @return `NOXTLS_RETURN_SUCCESS` on success; I/O, parse, or policy error otherwise.
 */
noxtls_return_t noxtls_tls13_recv_client_hello(tls13_context_t *ctx)
{
    tls_record_t record;
    tls_record_t next_record;
    uint32_t offset = 0U;
    uint32_t client_hello_total_len = 0U;
    uint32_t assembled_len = 0U;
    uint16_t version = 0U;
    uint8_t session_id_len = 0U;
    uint16_t cipher_suites_len = 0U;
    uint32_t cipher_suites_offset = 0U;
    uint16_t client_first_suite = 0U;
    uint8_t compression_methods_len = 0U;
    uint8_t saw_key_share_ext = 0U;
    uint8_t key_share_empty_or_invalid = 0U;
    const uint8_t *psk_binder_transcript_prefix = NULL;
    uint32_t psk_binder_transcript_prefix_len = 0U;
    
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    
    if(ctx->base.base.role != TLS_ROLE_SERVER) {
        return NOXTLS_RETURN_FAILED;
    }
    
    /* Check if we have a pending Client Hello from version negotiation */
    if((ctx->base.base.pending_client_hello != NULL) && (ctx->base.base.pending_client_hello_len > 0U)) {
        record.type = TLS_RECORD_HANDSHAKE;
        record.version = TLS_VERSION_1_3;  /* Legacy version for TLS 1.3 */
        (void)record.version;
        if(ctx->base.base.pending_client_hello_len > TLS_MAX_CLIENT_HELLO_BYTES) {
            return NOXTLS_RETURN_FAILED;
        }
        record.length = ctx->base.base.pending_client_hello_len;
        record.data = (uint8_t*)NOXTLS_MALLOC((size_t)record.length);
        if((record.length > 0U) && (record.data == NULL)) {
            return NOXTLS_RETURN_FAILED;
        }
        noxtls_copy_u8(record.data, (size_t)record.length, ctx->base.base.pending_client_hello, (size_t)record.length);
        (void)noxtls_free(ctx->base.base.pending_client_hello);
        ctx->base.base.pending_client_hello = NULL;
        ctx->base.base.pending_client_hello_len = 0U;
    } else {
        noxtls_return_t rc = NOXTLS_RETURN_FAILED;
        for(;;) {
            rc = noxtls_tls_recv_record(&ctx->base.base, &record);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                return rc;
            }
            if((record.length > 0U) && (record.data == NULL)) {
                return NOXTLS_RETURN_FAILED;
            }
            if(record.type == TLS_RECORD_CHANGE_CIPHER_SPEC) {
                noxtls_return_t ccs_rc = tls13_handle_peer_compat_ccs(ctx, &record);
                (void)noxtls_free(record.data);
                if(ccs_rc != NOXTLS_RETURN_SUCCESS) {
                    return NOXTLS_RETURN_TLS_ERROR;
                }
                continue;
            }
#if NOXTLS_FEATURE_DTLS
            if((tls13_is_dtls(ctx) != 0) && (record.type == TLS_RECORD_ACK)) {
                if((ctx->base.read_connection_epoch == DTLS13_EPOCH_INITIAL) &&
                   (ctx->base.epoch == DTLS13_EPOCH_INITIAL) &&
                   (record.length > 0U) && (record.data != NULL)) {
                    tls13_dtls_handle_ack(ctx, record.data, record.length);
                }
                (void)noxtls_free(record.data);
                continue;
            }
#endif
            /*
             * SECURITY (NX-B15): After HelloRetryRequest, skip 0-RTT ApplicationData ONLY
             * when the client actually offered early_data in CH1, and bound records + bytes.
             */
            if((ctx->sent_hrr != 0U) && (ctx->client_offered_early_data != 0U) &&
               (record.type == TLS_RECORD_APPLICATION_DATA)) {
                if((ctx->hs->post_hrr_skipped_app_records < 64U) &&
                   (record.length <= (uint32_t)NOXTLS_TLS13_SERVER_MAX_EARLY_DATA) &&
                   (ctx->hs->post_hrr_skipped_app_bytes <= ((uint32_t)NOXTLS_TLS13_SERVER_MAX_EARLY_DATA - record.length))) {
                    ctx->hs->post_hrr_skipped_app_records += 1U;
                    ctx->hs->post_hrr_skipped_app_bytes += record.length;
                    (void)noxtls_free(record.data);
                    continue;
                }
            }
            break;
        }
    }
    
    if((record.type != TLS_RECORD_HANDSHAKE) || (record.length < 4U)) {
        tls13_accept_log_fail_detail(ctx, (const uint8_t[]){ (uint8_t)'r', (uint8_t)'e', (uint8_t)'c', (uint8_t)'v', (uint8_t)'_', (uint8_t)'c', (uint8_t)'l', (uint8_t)'i', (uint8_t)'e', (uint8_t)'n', (uint8_t)'t', (uint8_t)'_', (uint8_t)'h', (uint8_t)'e', (uint8_t)'l', (uint8_t)'l', (uint8_t)'o', 0 }, (const uint8_t[]){ (uint8_t)'r', (uint8_t)'e', (uint8_t)'c', (uint8_t)'o', (uint8_t)'r', (uint8_t)'d', (uint8_t)'_', (uint8_t)'t', (uint8_t)'y', (uint8_t)'p', (uint8_t)'e', 0 }, NOXTLS_RETURN_TLS_ERROR);
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_TLS_ERROR;
    }

    /* Reassemble fragmented ClientHello that spans multiple handshake records. */
    client_hello_total_len = 4U + (((uint32_t)record.data[1] << 16U) |
                                   ((uint32_t)record.data[2] << 8U) |
                                   (uint32_t)record.data[3]);
    if((client_hello_total_len > TLS_MAX_CLIENT_HELLO_BYTES) || (client_hello_total_len < 38U)) {
        tls13_accept_log_fail_detail(ctx, (const uint8_t[]){ (uint8_t)'r', (uint8_t)'e', (uint8_t)'c', (uint8_t)'v', (uint8_t)'_', (uint8_t)'c', (uint8_t)'l', (uint8_t)'i', (uint8_t)'e', (uint8_t)'n', (uint8_t)'t', (uint8_t)'_', (uint8_t)'h', (uint8_t)'e', (uint8_t)'l', (uint8_t)'l', (uint8_t)'o', 0 }, (const uint8_t[]){ (uint8_t)'h', (uint8_t)'e', (uint8_t)'l', (uint8_t)'l', (uint8_t)'o', (uint8_t)'_', (uint8_t)'l', (uint8_t)'e', (uint8_t)'n', 0 }, NOXTLS_RETURN_TLS_ERROR);
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_TLS_ERROR;
    }
    assembled_len = record.length;
    while(assembled_len < client_hello_total_len) {
        noxtls_return_t rc = noxtls_tls_recv_record(&ctx->base.base, &next_record);
        uint8_t *new_buf = NULL;
        if(rc != NOXTLS_RETURN_SUCCESS) {
            /* SECURITY (NX-B15): preserve accumulated ClientHello fragments across WANT_READ/WANT_WRITE. */
            if((ctx->base.base.io_mode == TLS_IO_MODE_NON_BLOCKING) &&
               ((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE))) {
                ctx->base.base.pending_client_hello = record.data;
                ctx->base.base.pending_client_hello_len = assembled_len;
                return rc;
            }
            (void)noxtls_free(record.data);
            return rc;
        }
        if((next_record.length == 0U) || (next_record.data == NULL)) {
            (void)noxtls_free(next_record.data);
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_BAD_DATA;
        }
        if(next_record.type != TLS_RECORD_HANDSHAKE) {
            (void)noxtls_free(next_record.data);
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_TLS_ERROR;
        }
        if(next_record.length > (UINT32_MAX - assembled_len)) {
            (void)noxtls_free(next_record.data);
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_FAILED;
        }
        new_buf = (uint8_t*)NOXTLS_REALLOC(record.data, assembled_len + next_record.length);
        if(new_buf == NULL) {
            (void)noxtls_free(next_record.data);
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_FAILED;
        }
        record.data = new_buf;
        noxtls_copy_u8(&record.data[assembled_len], (size_t)next_record.length, next_record.data, (size_t)next_record.length);
        assembled_len += next_record.length;
        (void)noxtls_free(next_record.data);
    }

    if((assembled_len != client_hello_total_len) || (assembled_len < 38U)) {
        tls13_accept_log_fail_detail(ctx, (const uint8_t[]){ (uint8_t)'r', (uint8_t)'e', (uint8_t)'c', (uint8_t)'v', (uint8_t)'_', (uint8_t)'c', (uint8_t)'l', (uint8_t)'i', (uint8_t)'e', (uint8_t)'n', (uint8_t)'t', (uint8_t)'_', (uint8_t)'h', (uint8_t)'e', (uint8_t)'l', (uint8_t)'l', (uint8_t)'o', 0 }, (const uint8_t[]){ (uint8_t)'r', (uint8_t)'e', (uint8_t)'a', (uint8_t)'s', (uint8_t)'s', (uint8_t)'e', (uint8_t)'m', (uint8_t)'b', (uint8_t)'l', (uint8_t)'y', 0 }, NOXTLS_RETURN_TLS_ERROR);
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_TLS_ERROR;
    }
    record.length = assembled_len;

    
    if(record.data[0] != TLS_HANDSHAKE_CLIENT_HELLO) {
        tls13_accept_log_fail_detail(ctx, (const uint8_t[]){ (uint8_t)'r', (uint8_t)'e', (uint8_t)'c', (uint8_t)'v', (uint8_t)'_', (uint8_t)'c', (uint8_t)'l', (uint8_t)'i', (uint8_t)'e', (uint8_t)'n', (uint8_t)'t', (uint8_t)'_', (uint8_t)'h', (uint8_t)'e', (uint8_t)'l', (uint8_t)'l', (uint8_t)'o', 0 }, (const uint8_t[]){ (uint8_t)'h', (uint8_t)'a', (uint8_t)'n', (uint8_t)'d', (uint8_t)'s', (uint8_t)'h', (uint8_t)'a', (uint8_t)'k', (uint8_t)'e', (uint8_t)'_', (uint8_t)'t', (uint8_t)'y', (uint8_t)'p', (uint8_t)'e', 0 }, NOXTLS_RETURN_TLS_ERROR);
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_TLS_ERROR;
    }

    if((ctx->sent_hrr != 0U) && (ctx->hs->handshake_messages != NULL) && (ctx->handshake_messages_len > 0U)) {
        psk_binder_transcript_prefix = ctx->hs->handshake_messages;
        psk_binder_transcript_prefix_len = ctx->handshake_messages_len;
    } else {
        /* First ClientHello participates in the transcript immediately. */
        (void)tls13_append_handshake_message(ctx, record.data, record.length);
    }
    offset = 4U;  /* Skip handshake header */
    
    /* Version */
    version = (uint16_t)(((uint16_t)record.data[offset] << 8U) | (uint16_t)record.data[offset + 1U]);
    if(((tls13_is_dtls(ctx) != 0) && (version != DTLS_VERSION_1_2)) ||
       ((tls13_is_dtls(ctx) == 0) && (version != TLS_VERSION_1_2))) {
        (void)noxtls_tls_send_alert(&ctx->base.base, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_PROTOCOL_VERSION);
        /*
         * Prevent duplicate generic alert from accept() path after we've sent
         * the standards-compliant protocol_version alert.
         */
        ctx->peer_alert_received = 1U;
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_FAILED;
    }
    offset += 2U;
    
    /* Client Random (32 bytes) */
    noxtls_copy_u8(ctx->hs->client_random, sizeof(ctx->hs->client_random), &record.data[offset], (size_t)(TLS_RANDOM_SIZE));
    offset += TLS_RANDOM_SIZE;
    
    /* Session ID length + value (legacy_session_id to echo in ServerHello) */
    if(offset >= record.length) {
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_FAILED;
    }
    session_id_len = record.data[offset];
    offset += 1U;
    if((session_id_len > TLS_SESSION_ID_MAX_LEN) || ((offset + session_id_len) > record.length)) {
        if(ctx->base.base.send_callback != NULL) {
            (void)noxtls_tls_send_alert(&ctx->base.base, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
        }
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_FAILED;
    }
    ctx->hs->client_legacy_session_id_len = session_id_len;
    if(session_id_len > 0U) {
        noxtls_copy_u8(ctx->hs->client_legacy_session_id, sizeof(ctx->hs->client_legacy_session_id), &record.data[offset], (size_t)(session_id_len));
    }
    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] client_legacy_session_id_len=%u\n", ctx->hs->client_legacy_session_id_len);
    offset += session_id_len;

    if(tls13_is_dtls(ctx) != 0) {
        uint8_t legacy_cookie_len = 0U;
        if((offset + 1U) > record.length) {
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_FAILED;
        }
        legacy_cookie_len = record.data[offset];
        offset += 1U;
        if((offset + legacy_cookie_len) > record.length) {
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_FAILED;
        }
        if(legacy_cookie_len != 0U) {
            (void)noxtls_tls_send_alert(&ctx->base.base, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_ILLEGAL_PARAMETER);
            ctx->peer_alert_received = 1U;
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        }
        offset += legacy_cookie_len;
    }
    
    /* Cipher suites length: two bytes must remain after the session id (and DTLS cookie). */
    if((offset + 2U) > record.length) {
        if(ctx->base.base.send_callback != NULL) {
            (void)noxtls_tls_send_alert(&ctx->base.base, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
            ctx->peer_alert_received = 1U;
        }
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_BAD_DATA;
    }
    cipher_suites_len = (uint16_t)(((uint16_t)record.data[offset] << 8U) | (uint16_t)record.data[offset + 1U]);
    offset += 2U;
    cipher_suites_offset = offset;
    if((cipher_suites_len == 0U) || ((cipher_suites_len & 1U) != 0U) ||
       ((offset + cipher_suites_len) > record.length)) {
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_BAD_DATA;
    }
    client_first_suite = (uint16_t)(((uint16_t)record.data[cipher_suites_offset] << 8U) |
                                    (uint16_t)record.data[cipher_suites_offset + 1U]);
    
    /* Parse and select first supported cipher suite from client's list */
    {
        static const uint16_t supported[] = {
            TLS_CIPHER_SUITE_AES_128_GCM_SHA256,
            TLS_CIPHER_SUITE_AES_128_CCM_SHA256,
            TLS_CIPHER_SUITE_AES_128_CCM_8_SHA256,
            TLS_CIPHER_SUITE_AES_256_GCM_SHA384,
            TLS_CIPHER_SUITE_CHACHA20_POLY1305_SHA256
        };
        const uint16_t *supported_suites = supported;
        uint32_t num_supported = (uint32_t)(sizeof(supported) / sizeof(supported[0]));
        if((ctx->server_cipher_suites != NULL) && (ctx->server_cipher_suites_count > 0U)) {
            supported_suites = ctx->server_cipher_suites;
            num_supported = ctx->server_cipher_suites_count;
        }
        ctx->cipher_suite = 0U;
        for(uint32_t i = 0U; (i + 2U) <= cipher_suites_len; i += 2U) {
            uint16_t candidate = (uint16_t)(((uint16_t)record.data[offset + i] << 8U) | (uint16_t)record.data[offset + i + 1U]);
            noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
            uint32_t hash_len = 0U;
            uint32_t key_len = 0U;
            /* SECURITY (NX-B43): CNSA 2.0 strict server permits only TLS_AES_256_GCM_SHA384. */
            if((tls13_cnsa2_strict(ctx) != 0) && (candidate != TLS_CIPHER_SUITE_AES_256_GCM_SHA384)) {
                continue;
            }
            /* Mixed TLS 1.2/1.3 allowlists must not select TLS 1.2 suites here. */
            if(tls13_get_cipher_params(candidate, &hash_algo, &hash_len, &key_len) != NOXTLS_RETURN_SUCCESS) {
                continue;
            }
            for(uint32_t j = 0U; j < num_supported; j += 1U) {
                if(candidate == supported_suites[j]) {
                    ctx->cipher_suite = candidate;
                    break;
                }
            }
            if(ctx->cipher_suite != 0U) { break; }
        }
        if(ctx->cipher_suite == 0U) {
            tls13_accept_log_fail_detail(ctx, (const uint8_t[]){ (uint8_t)'r', (uint8_t)'e', (uint8_t)'c', (uint8_t)'v', (uint8_t)'_', (uint8_t)'c', (uint8_t)'l', (uint8_t)'i', (uint8_t)'e', (uint8_t)'n', (uint8_t)'t', (uint8_t)'_', (uint8_t)'h', (uint8_t)'e', (uint8_t)'l', (uint8_t)'l', (uint8_t)'o', 0 }, (const uint8_t[]){ (uint8_t)'c', (uint8_t)'i', (uint8_t)'p', (uint8_t)'h', (uint8_t)'e', (uint8_t)'r', (uint8_t)'_', (uint8_t)'s', (uint8_t)'u', (uint8_t)'i', (uint8_t)'t', (uint8_t)'e', 0 }, NOXTLS_RETURN_FAILED);
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_FAILED;
        }
        /* RFC 8446 4.1.4: after a stateless HelloRetryRequest the ServerHello repeats its cipher_suite. */
        if((ctx->sent_hrr != 0U) && (ctx->hs->hrr_cipher_suite != 0U) &&
           (ctx->cipher_suite != ctx->hs->hrr_cipher_suite)) {
            uint8_t hrr_suite_offered = 0U;
            for(uint32_t i = 0U; (i + 2U) <= cipher_suites_len; i += 2U) {
                uint16_t offered_suite = (uint16_t)(((uint16_t)record.data[offset + i] << 8U) |
                                                    (uint16_t)record.data[offset + i + 1U]);
                if(offered_suite == ctx->hs->hrr_cipher_suite) {
                    hrr_suite_offered = 1U;
                }
            }
            if(hrr_suite_offered == 0U) {
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
            }
            ctx->cipher_suite = ctx->hs->hrr_cipher_suite;
        }
    }
    offset += cipher_suites_len;
    
    /* Legacy compression methods (RFC 8446 ?4.1.2: exactly one octet, set to zero) */
    if(offset >= record.length) {
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_BAD_DATA;
    }
    compression_methods_len = record.data[offset];
    offset += 1U;
    if((offset + compression_methods_len) > record.length) {
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_BAD_DATA;
    }
    if((compression_methods_len != 1U) || (record.data[offset] != 0U)) {
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }
    offset += compression_methods_len;

    /*
     * RFC 8446 ?4.1.2: the client's second ClientHello must be the same as the first except for
     * listed changes; reordering extensions is not allowed (tlsfuzzer test_tls13_shuffled_extentions).
     */
    if((ctx->sent_hrr != 0U) && (ctx->hs->hrr_first_clienthello_ext_order != NULL)) {
        uint32_t ext_remain = (uint32_t)((offset < record.length) ? (record.length - offset) : 0U);
        uint16_t *cur_types = NULL;
        uint32_t cur_count = 0U;
        noxtls_return_t ord_rc = tls13_extract_clienthello_extension_type_order(&record.data[offset], ext_remain,
                                                                                &cur_types, &cur_count);
        if(ord_rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(record.data);
            tls13_hrr_first_ch_ext_order_free(ctx);
            return ord_rc;
        }
        if((cur_types != NULL) && (cur_count > 0U)) {
            uint32_t w = 0U;
            for(uint32_t r = 0U; r < cur_count; r += 1U) {
                if((cur_types[r] == TLS_EXTENSION_EARLY_DATA) || (cur_types[r] == TLS_EXTENSION_COOKIE)) {
                    continue;
                }
                cur_types[w] = cur_types[r];
                w += 1U;
            }
            cur_count = w;
        }
        {
            uint8_t order_mismatch = 0U;
            if(cur_count != ctx->hs->hrr_first_clienthello_ext_order_count) {
                order_mismatch = 1U;
            } else if(cur_count > 0U) {
                if(cur_types == NULL) {
                    order_mismatch = 1U;
                } else if(noxtls_ct_equal(cur_types, ctx->hs->hrr_first_clienthello_ext_order,
                                 (size_t)cur_count * sizeof(uint16_t)) == 0) {
                    order_mismatch = 1U;
                }
                 else {
                     /* MISRA 15.7: no remaining alternative */
                 }
            }
             else {
                 /* MISRA 15.7: no remaining alternative */
             }
            if(order_mismatch != 0U) {
                (void)noxtls_free(cur_types);
                (void)noxtls_free(record.data);
                tls13_hrr_first_ch_ext_order_free(ctx);
                return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
            }
        }
        (void)noxtls_free(cur_types);
        tls13_hrr_first_ch_ext_order_free(ctx);
    }
    
    /* Parse extensions (especially key_share extension) */
    {
        uint32_t ext_scan_offset = offset;
        if((ext_scan_offset + 2U) <= record.length) {
            uint32_t ext_total_len = ((uint32_t)record.data[ext_scan_offset] << 8U) |
                                     (uint32_t)record.data[ext_scan_offset + 1U];
            uint32_t ext_pos = (uint32_t)(ext_scan_offset + 2U);
            uint32_t ext_end = (uint32_t)(ext_pos + ext_total_len);
            if(ext_end <= record.length) {
                while((ext_pos + 4U) <= ext_end) {
                    uint16_t ext_type = (uint16_t)(((uint16_t)record.data[ext_pos] << 8U) |
                                        (uint16_t)record.data[ext_pos + 1U]);
                    uint16_t ext_len = (uint16_t)(((uint16_t)record.data[ext_pos + 2U] << 8U) |
                                       (uint16_t)record.data[ext_pos + 3U]);
                    ext_pos = ext_pos + 4U;
                    if((ext_pos + ext_len) > ext_end) {
                        break;
                    }
                    if(ext_type == TLS_EXTENSION_KEY_SHARE) {
                        saw_key_share_ext = 1U;
                        if(ext_len < 2U) {
                            key_share_empty_or_invalid = 1U;
                        } else {
                            uint16_t list_len = (uint16_t)(((uint16_t)record.data[ext_pos] << 8U) |
                                                (uint16_t)record.data[ext_pos + 1U]);
                            {
                                uint32_t list_len_u = (uint32_t)list_len;
                                uint32_t expect_len_u = (uint32_t)ext_len - 2U;
                                if(list_len_u != expect_len_u) {
                                    key_share_empty_or_invalid = 1U;
                                }
                            }
                        }
                    }
                    ext_pos = ext_pos + ext_len;
                }
            }
        }
    }

    if(offset < record.length) {
        uint32_t extensions_len = (uint32_t)(record.length - offset);
        if(extensions_len >= 2U) {
            /* Re-parse extensions from scratch (important for second ClientHello after HRR). */
            (void)noxtls_tls_extensions_free(&ctx->hs->client_extensions);
            noxtls_secure_zero((&ctx->hs->client_extensions), (sizeof(ctx->hs->client_extensions)));
            noxtls_return_t ext_rc = noxtls_tls_parse_extensions(&record.data[offset], extensions_len, &ctx->hs->client_extensions);
            if(ext_rc != NOXTLS_RETURN_SUCCESS) {
                tls13_accept_log_fail_detail(ctx, (const uint8_t[]){ (uint8_t)'r', (uint8_t)'e', (uint8_t)'c', (uint8_t)'v', (uint8_t)'_', (uint8_t)'c', (uint8_t)'l', (uint8_t)'i', (uint8_t)'e', (uint8_t)'n', (uint8_t)'t', (uint8_t)'_', (uint8_t)'h', (uint8_t)'e', (uint8_t)'l', (uint8_t)'l', (uint8_t)'o', 0 }, (const uint8_t[]){ (uint8_t)'p', (uint8_t)'a', (uint8_t)'r', (uint8_t)'s', (uint8_t)'e', (uint8_t)'_', (uint8_t)'e', (uint8_t)'x', (uint8_t)'t', (uint8_t)'e', (uint8_t)'n', (uint8_t)'s', (uint8_t)'i', (uint8_t)'o', (uint8_t)'n', (uint8_t)'s', 0 }, ext_rc);
                (void)noxtls_tls_extensions_free(&ctx->hs->client_extensions);
                noxtls_secure_zero((&ctx->hs->client_extensions), (sizeof(ctx->hs->client_extensions)));
                (void)noxtls_free(record.data);
                return ext_rc;
            }
            if((ctx->hs->client_extensions.count > 0U) && (ctx->hs->client_extensions.extensions != NULL)) {
                uint32_t psk_ext_index = 0U;
                for(psk_ext_index = 0U; psk_ext_index < ctx->hs->client_extensions.count; psk_ext_index += 1U) {
                    if(ctx->hs->client_extensions.extensions[psk_ext_index].type == TLS_EXTENSION_PRE_SHARED_KEY) {
                        if((psk_ext_index + 1U) != ctx->hs->client_extensions.count) {
                            tls13_accept_log_fail_detail(ctx, (const uint8_t[]){ (uint8_t)'r', (uint8_t)'e', (uint8_t)'c', (uint8_t)'v', (uint8_t)'_', (uint8_t)'c', (uint8_t)'l', (uint8_t)'i', (uint8_t)'e', (uint8_t)'n', (uint8_t)'t', (uint8_t)'_', (uint8_t)'h', (uint8_t)'e', (uint8_t)'l', (uint8_t)'l', (uint8_t)'o', 0 }, (const uint8_t[]){ (uint8_t)'p', (uint8_t)'r', (uint8_t)'e', (uint8_t)'_', (uint8_t)'s', (uint8_t)'h', (uint8_t)'a', (uint8_t)'r', (uint8_t)'e', (uint8_t)'d', (uint8_t)'_', (uint8_t)'k', (uint8_t)'e', (uint8_t)'y', (uint8_t)'_', (uint8_t)'n', (uint8_t)'o', (uint8_t)'t', (uint8_t)'_', (uint8_t)'l', (uint8_t)'a', (uint8_t)'s', (uint8_t)'t', 0 }, NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER);
                            (void)noxtls_tls_extensions_free(&ctx->hs->client_extensions);
                            noxtls_secure_zero((&ctx->hs->client_extensions), (sizeof(ctx->hs->client_extensions)));
                            (void)noxtls_free(record.data);
                            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
                        }
                        break;
                    }
                }
            }
            {
                noxtls_return_t obs_rc = tls13_reject_obsolete_client_named_groups(ctx);
                if(obs_rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_tls_extensions_free(&ctx->hs->client_extensions);
                    noxtls_secure_zero((&ctx->hs->client_extensions), (sizeof(ctx->hs->client_extensions)));
                    (void)noxtls_free(record.data);
                    return obs_rc;
                }
            }
            if(ctx->hs->client_extensions.key_share != NULL) {
                noxtls_return_t list_rc = tls13_validate_client_key_share_list(ctx);
                if(list_rc != NOXTLS_RETURN_SUCCESS) {
                    tls13_accept_log_fail_detail(ctx, (const uint8_t[]){ (uint8_t)'r', (uint8_t)'e', (uint8_t)'c', (uint8_t)'v', (uint8_t)'_', (uint8_t)'c', (uint8_t)'l', (uint8_t)'i', (uint8_t)'e', (uint8_t)'n', (uint8_t)'t', (uint8_t)'_', (uint8_t)'h', (uint8_t)'e', (uint8_t)'l', (uint8_t)'l', (uint8_t)'o', 0 }, (const uint8_t[]){ (uint8_t)'k', (uint8_t)'e', (uint8_t)'y', (uint8_t)'_', (uint8_t)'s', (uint8_t)'h', (uint8_t)'a', (uint8_t)'r', (uint8_t)'e', (uint8_t)'_', (uint8_t)'l', (uint8_t)'i', (uint8_t)'s', (uint8_t)'t', 0 }, list_rc);
                    (void)noxtls_free(record.data);
                    return list_rc;
                }
                /*
                 * Extract client key shares for key exchange. The count is published only
                 * once the array and every entry are allocated, so an allocation failure
                 * never leaves client_key_shares_count > 0 with a NULL or partial array.
                 */
                tls13_free_client_key_shares(ctx);
                {
                    noxtls_return_t share_rc = tls13_copy_client_key_shares(ctx);
                    if(share_rc != NOXTLS_RETURN_SUCCESS) {
                        (void)noxtls_free(record.data);
                        return share_rc;
                    }
                }
            }
        }
    }

    if(tls13_cnsa2_enabled(ctx) != 0) {
        uint8_t current_offer_valid = (uint8_t)tls13_cnsa2_clienthello_offer_valid(ctx, client_first_suite);
        if(ctx->sent_hrr != 0U) {
            current_offer_valid = ((ctx->cnsa2_offer_valid != 0U) && (current_offer_valid != 0U)) ? 1U : 0U;
        }
        ctx->cnsa2_offer_valid = current_offer_valid;
        if((tls13_cnsa2_strict(ctx) != 0) && (ctx->cnsa2_offer_valid == 0U)) {
            (void)noxtls_tls_send_alert(&ctx->base.base, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_ILLEGAL_PARAMETER);
            ctx->peer_alert_received = 1U;
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        }
    } else {
        ctx->cnsa2_offer_valid = 0U;
    }

    /*
     * RFC 8446 4.1.4 / 4.2.8: after a HelloRetryRequest that selected a group, the
     * second ClientHello must carry exactly one KeyShareEntry, for that group.
     */
    if((ctx->sent_hrr != 0U) && (ctx->hs->hrr_selected_group != 0U)) {
        tls_extension_t *ext_cookie2 = NULL;
        uint8_t check_share = 1U;
        if(tls13_is_dtls(ctx) != 0) {
            if(noxtls_tls_find_extension(&ctx->hs->client_extensions, TLS_EXTENSION_COOKIE, &ext_cookie2) != NOXTLS_RETURN_SUCCESS) {
                /* DTLS: a retransmitted first ClientHello (no cookie) is answered with the HRR again. */
                check_share = 0U;
            }
        }
        if((check_share != 0U) &&
           ((ctx->hs->client_extensions.key_share == NULL) || (ctx->hs->client_extensions.key_share->count != 1U) ||
            (ctx->hs->client_extensions.key_share->entries == NULL) ||
            (ctx->hs->client_extensions.key_share->entries[0].group != ctx->hs->hrr_selected_group))) {
            tls13_accept_log_fail_detail(ctx, (const uint8_t *)"recv_client_hello", (const uint8_t *)"hrr_key_share_mismatch",
                                         NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER);
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        }
    }

    ctx->client_offered_early_data = 0U;
    ctx->early_data_accepted = 0U;
    {
        tls_extension_t *ext_early = NULL;
        if((noxtls_tls_find_extension(&ctx->hs->client_extensions, TLS_EXTENSION_EARLY_DATA, &ext_early) == NOXTLS_RETURN_SUCCESS) && (ext_early != NULL)) {
            tls_extension_t *ext_cookie_ed = NULL;
            /* RFC 8446 Section 4.2.10 (NX-B01): early_data in ClientHello MUST be empty (length 0). */
            if(ext_early->length != 0U) {
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
            }
            /* DTLS: a retransmitted first ClientHello (no cookie) is answered with the HRR again. */
            int is_second_ch = (ctx->sent_hrr != 0U) ? 1 : 0;
            if((is_second_ch != 0) && (tls13_is_dtls(ctx) != 0)) {
                is_second_ch = (noxtls_tls_find_extension(&ctx->hs->client_extensions, TLS_EXTENSION_COOKIE, &ext_cookie_ed) == NOXTLS_RETURN_SUCCESS) ? 1 : 0;
            }
            if(is_second_ch != 0) {
                /*
                 * RFC 8446 4.1.2: the ClientHello after a HelloRetryRequest must not offer
                 * early_data (the early records sent with the first one were discarded).
                 */
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
            }
            ctx->client_offered_early_data = 1U;
        }
    }
    if((tls13_cnsa2_strict(ctx) != 0) && (ctx->client_offered_early_data != 0U)) {
        (void)noxtls_tls_send_alert(&ctx->base.base, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_ILLEGAL_PARAMETER);
        ctx->peer_alert_received = 1U;
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }

    /* RFC 8449: client's record_size_limit = max plaintext we may send to client */
    {
        tls_extension_t *ext_rsl = NULL;
        int rsl_found = 0;
        if(ctx->record_size_limit_off == 0U) {
            rsl_found = (noxtls_tls_find_extension(&ctx->hs->client_extensions, TLS_EXTENSION_RECORD_SIZE_LIMIT, &ext_rsl) == NOXTLS_RETURN_SUCCESS) ? 1 : 0;
        }
        if((rsl_found != 0) && (ext_rsl != NULL)) {
            uint16_t rsl_limit = 0U;
            if((ext_rsl->data != NULL) && (ext_rsl->length == 2U)) {
                rsl_limit = (uint16_t)((uint16_t)(((uint16_t)ext_rsl->data[0U] << 8U) | (uint16_t)ext_rsl->data[1U]));
            }
            /* RFC 8449 section 4: a value below 64 (or a malformed body) is a fatal illegal_parameter. */
            if(rsl_limit < TLS13_RECORD_SIZE_LIMIT_MIN) {
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
            }
            ctx->record_size_limit_send = rsl_limit;
        }
    }

    {
        noxtls_return_t alpn_rc = tls13_process_alpn_negotiation(ctx);
        if(alpn_rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(record.data);
            return alpn_rc;
        }
    }

    ctx->psk_in_use = 0U;
    ctx->psk_use_ecdhe = 0U;
    ctx->psk_selected_identity = 0U;
    tls13_keep_selected_psk_identity(ctx, NULL, 0U);
    {
        tls_extension_t *ext_psk = NULL;
        tls_extension_t *ext_modes = NULL;
        int have_psk = ((noxtls_tls_find_extension(&ctx->hs->client_extensions, TLS_EXTENSION_PRE_SHARED_KEY, &ext_psk) == NOXTLS_RETURN_SUCCESS) ? 1 : 0);
        int have_modes = (((noxtls_tls_find_extension(&ctx->hs->client_extensions, TLS_EXTENSION_PSK_KEY_EXCHANGE_MODES, &ext_modes) == NOXTLS_RETURN_SUCCESS)) ? 1 : 0);
        if((have_psk != 0) && (have_modes != 0) && (ext_psk != NULL) && (ext_psk->data != NULL) && (ext_modes != NULL) && (ext_modes->data != NULL)) {
            tls13_psk_clienthello_t parsed_psk;
            uint16_t identity_index = 0U;
            uint8_t identity_buf[256];
            uint16_t id_len = 0U;
            uint32_t binder_offset = 0U;
            uint16_t binder_loc_len = 0U;
            uint8_t psk_select_done = 0U;
            noxtls_return_t rc_psk = NOXTLS_RETURN_FAILED;

            rc_psk = tls13_psk_parse_clienthello(record.data, record.length, &parsed_psk);
            if(rc_psk != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_free(record.data);
                return rc_psk;
            }

            for(identity_index = 0U; (identity_index < parsed_psk.count) && (psk_select_done == 0U); identity_index += 1U) {
                id_len = parsed_psk.entries[identity_index].identity_len;
                binder_offset = parsed_psk.entries[identity_index].binder_offset;
                binder_loc_len = parsed_psk.entries[identity_index].binder_len;
                if(id_len > (uint16_t)sizeof(identity_buf)) {
                    continue;
                }
                noxtls_copy_u8(identity_buf, sizeof(identity_buf),
                               &record.data[parsed_psk.entries[identity_index].identity_offset],
                               (size_t)id_len);
                /* Try session ticket (resumption) first: identity is 16-byte ticket_id */
                if(id_len == TLS13_PSK_TICKET_ID_LEN) {
                    /*
                     * One copy-out of the store entry (PSK, nonce, suite), checked against this
                     * server's binding and the ticket lifetime: the bytes verified below are the
                     * bytes that were matched, and a ticket from another server context, virtual
                     * host or ALPN protocol, or past its lifetime, is not resumed here.
                     */
                    tls13_psk_ticket_t ticket;
                    uint8_t binding[TLS13_PSK_TICKET_BINDING_LEN];
                    tls13_server_ticket_binding(ctx, binding);
                    if(tls13_psk_ticket_store_get(identity_buf, (uint32_t)id_len, binding, &ticket) == NOXTLS_RETURN_SUCCESS) {
                        noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
                        uint32_t hash_len = 0U;
                        uint32_t key_len = 0U;
                        uint8_t expected_binder[64];
                        noxtls_return_t rc_binder = NOXTLS_RETURN_FAILED;
                        uint8_t ticket_ok = 1U;

                        /* The ticket suite must be allowed here and offered by the client. */
                        int suite_ok = (tls13_server_ticket_suite_acceptable(ctx, ticket.cipher_suite,
                                                                             &record.data[cipher_suites_offset],
                                                                             (uint32_t)cipher_suites_len) != 0) ? 1 : 0;
                        if(suite_ok != 0) {
                            suite_ok = (tls13_get_cipher_params(ticket.cipher_suite, &hash_algo, &hash_len, &key_len) == NOXTLS_RETURN_SUCCESS) ? 1 : 0;
                        }
                        if((suite_ok == 0) ||
                           (binder_loc_len != hash_len) || ((uint32_t)ticket.resumption_psk_len != hash_len)) {
                            ticket_ok = 0U;
                        }
                        if(ticket_ok != 0U) {
                            rc_binder = tls13_psk_compute_resumption_binder(hash_algo, TLS13_LABEL_DTLS(ctx),
                                                                            ticket.resumption_psk, ticket.resumption_psk_len,
                                                                            ticket.ticket_nonce, ticket.ticket_nonce_len,
                                                                            record.data, record.length,
                                                                            binder_offset, binder_loc_len,
                                                                            expected_binder,
                                                                            psk_binder_transcript_prefix,
                                                                            psk_binder_transcript_prefix_len);
                            if(rc_binder != NOXTLS_RETURN_SUCCESS) {
                                ticket_ok = 0U;
                            }
                        }
                        int binder_bad = 0;
                        if(ticket_ok != 0U) {
                            binder_bad = (noxtls_secret_memcmp(&record.data[binder_offset], expected_binder, (size_t)(binder_loc_len)) != 0) ? 1 : 0;
                        }
                        if(binder_bad != 0) {
                            /* RFC 8446 4.2.11: a binder that does not validate aborts the handshake. */
                            (void)noxtls_tls_send_alert(&ctx->base.base, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECRYPT_ERROR);
                            ctx->peer_alert_received = 1U;
                            ctx->base.base.state = TLS_STATE_CLOSED;
                            noxtls_secure_zero(&ticket, sizeof(ticket));
                            noxtls_secure_zero(expected_binder, sizeof(expected_binder));
                            (void)noxtls_free(record.data);
                            return NOXTLS_RETURN_FAILED;
                        }
                        noxtls_secure_zero(expected_binder, sizeof(expected_binder));
                        if(ticket_ok != 0U) {
                            const int dhe_with_shares = (((ctx->hs->client_key_shares_count > 0U) &&
                                                         (noxtls_tls13_psk_mode_offered(ext_modes->data, ext_modes->length,
                                                                                       TLS13_PSK_KE_MODE_PSK_DHE_KE) != 0)) ? 1 : 0);
                            const int psk_ke_offered = ((noxtls_tls13_psk_mode_offered(ext_modes->data, ext_modes->length,
                                                                                     TLS13_PSK_KE_MODE_PSK_KE) != 0) ? 1 : 0);

                            if(dhe_with_shares != 0) {
                                ctx->psk_use_ecdhe = 1U;
                            } else if(psk_ke_offered != 0) {
                                ctx->psk_use_ecdhe = 0U;
                            } else {
                                /* No supported PSK KE mode for this ticket identity. */
                                ticket_ok = 0U;
                            }
                        }
                        if(ticket_ok != 0U) {
                            ctx->cipher_suite = ticket.cipher_suite;
                            noxtls_copy_u8(ctx->hs->psk_key, sizeof(ctx->hs->psk_key), ticket.resumption_psk, (size_t)ticket.resumption_psk_len);
                            ctx->hs->psk_key_len = ticket.resumption_psk_len;
                            ctx->psk_selected_identity = identity_index;
                            ctx->psk_in_use = 1U;
                            noxtls_copy_u8(ctx->offered_ticket_identity, sizeof(ctx->offered_ticket_identity), identity_buf, (size_t)id_len);
                            ctx->offered_ticket_identity_len = id_len;
                            tls13_keep_selected_psk_identity(ctx, identity_buf, id_len);
                            if(ticket.single_use != 0U) {
                                /* Single-use ticket: consume immediately after binder verification (NX-B01). */
                                tls13_psk_ticket_store_remove(identity_buf, (uint32_t)id_len);
                            }
                            /* SECURITY (NX-B01): accept 0-RTT ONLY when explicitly opted in
                             * (max_early_data_size > 0), first PSK identity (== 0), single-use
                             * resumption ticket consumed, and not in CNSA 2.0 strict mode. */
                            if((ctx->max_early_data_size > 0U) &&
                               (ctx->client_offered_early_data != 0U) &&
                               (ctx->psk_selected_identity == 0U) &&
                               (ticket.single_use != 0U) &&
                               (tls13_cnsa2_strict(ctx) == 0)) {
                                ctx->early_data_accepted = 1U;
                            }
                            psk_select_done = 1U;
                        }
                    }
                    /* The PSK copy never outlives this block (every exit above wipes it too). */
                    noxtls_secure_zero(&ticket, sizeof(ticket));
                    if(psk_select_done != 0U) {
                        continue;
                    }
                }
                /* Try external PSK (only if this identity was not already accepted as a ticket). */
                if((psk_select_done == 0U) && (ctx->psk_configured != 0U) && (id_len == ctx->hs->psk_identity_len)) {
                  if((noxtls_ct_equal(identity_buf, ctx->hs->psk_identity, (size_t)(id_len)) != 0)) {
                    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
                    uint32_t hash_len = 0U;
                    uint32_t key_len = 0U;
                    uint8_t expected_binder[64];

                    if(tls13_get_cipher_params(ctx->cipher_suite, &hash_algo, &hash_len, &key_len) != NOXTLS_RETURN_SUCCESS) {
                        continue;
                    }
                    if(binder_loc_len != hash_len) {
                        continue;
                    }
                    if(tls13_psk_compute_external_binder(hash_algo, TLS13_LABEL_DTLS(ctx),
                                                          ctx->hs->psk_key, ctx->hs->psk_key_len,
                                                          record.data, record.length,
                                                          binder_offset, binder_loc_len,
                                                          expected_binder,
                                                          psk_binder_transcript_prefix,
                                                          psk_binder_transcript_prefix_len,
                                                          NULL) != NOXTLS_RETURN_SUCCESS) {
                        (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] recv_client_hello: external PSK binder compute failed id=%u\n",
                                            (uint32_t)identity_index);
                        continue;
                    }
                    if(noxtls_secret_memcmp(&record.data[binder_offset], expected_binder, (size_t)(binder_loc_len)) != 0) {
                        if(psk_binder_transcript_prefix_len > 0U) {
                            uint8_t prefix_hash[64];
                            uint32_t prefix_hash_len = (uint32_t)sizeof(prefix_hash);
                            if(tls13_hash_messages(hash_algo,
                                                   psk_binder_transcript_prefix,
                                                   psk_binder_transcript_prefix_len,
                                                   prefix_hash,
                                                   &prefix_hash_len) == NOXTLS_RETURN_SUCCESS) {
                                (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] recv_client_hello: external binder prefix_hash=%02X%02X%02X%02X len=%lu\n",
                                                    prefix_hash[0],
                                                    prefix_hash[1],
                                                    prefix_hash[2],
                                                    prefix_hash[3],
                                                    (unsigned long)psk_binder_transcript_prefix_len);
                            }
                        }
                        (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] recv_client_hello: external PSK binder mismatch id=%u len=%u actual=%02X%02X%02X%02X expected=%02X%02X%02X%02X prefix_len=%lu\n",
                                            (uint32_t)identity_index,
                                            (uint32_t)binder_loc_len,
                                            record.data[binder_offset + 0U],
                                            record.data[binder_offset + 1U],
                                            record.data[binder_offset + 2U],
                                            record.data[binder_offset + 3U],
                                            expected_binder[0],
                                            expected_binder[1],
                                            expected_binder[2],
                                            expected_binder[3],
                                            (unsigned long)psk_binder_transcript_prefix_len);
                        /* RFC 8446 4.2.11: a binder that does not validate aborts the handshake. */
                        (void)noxtls_tls_send_alert(&ctx->base.base, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECRYPT_ERROR);
                        ctx->peer_alert_received = 1U;
                        ctx->base.base.state = TLS_STATE_CLOSED;
                        noxtls_secure_zero(expected_binder, sizeof(expected_binder));
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_FAILED;
                    }
                    noxtls_secure_zero(expected_binder, sizeof(expected_binder));
                    {
                        const int dhe_with_shares = (((ctx->hs->client_key_shares_count > 0U) &&
                                                     (noxtls_tls13_psk_mode_offered(ext_modes->data, ext_modes->length,
                                                                                   TLS13_PSK_KE_MODE_PSK_DHE_KE) != 0)) ? 1 : 0);
                        const int psk_ke_offered = noxtls_tls13_psk_mode_offered(ext_modes->data, ext_modes->length,
                                                                                 TLS13_PSK_KE_MODE_PSK_KE);
                        const int preferred_dhe_ok = (((ctx->psk_preferred_mode == (uint8_t)TLS13_PSK_KE_MODE_PSK_DHE_KE) && (dhe_with_shares != 0)) ? 1 : 0);

                        if((preferred_dhe_ok != 0) || ((psk_ke_offered == 0) && (dhe_with_shares != 0))) {
                            ctx->psk_use_ecdhe = 1U;
                        } else if(psk_ke_offered != 0) {
                            ctx->psk_use_ecdhe = 0U;
                        } else {
                            /* No supported PSK KE mode for this external PSK identity. */
                            continue;
                        }
                    }
                    ctx->psk_in_use = 1U;
                    ctx->psk_selected_identity = identity_index;
                    tls13_keep_selected_psk_identity(ctx, identity_buf, id_len);
                    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] recv_client_hello: external PSK accepted id=%u dhe=%u\n",
                                        (uint32_t)identity_index,
                                        ((ctx->psk_use_ecdhe != 0U) ? 1U : 0U));
                    psk_select_done = 1U;
                  }
                }
            }
        }
    }

    /*
     * RFC 8446 ?4.2.8: key_share is required in ClientHello for non-PSK-KE.
     * - Missing key_share -> missing_extension
     * - Present but empty key_share list -> decode_error
     */
    if((tls13_configured_hqc_group(ctx) != 0U) &&
       (ctx->psk_in_use != 0U) && (ctx->psk_use_ecdhe == 0U)) {
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }
    if(key_share_empty_or_invalid != 0U) {
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_BAD_DATA;
    }
    if((saw_key_share_ext != 0U) && (ctx->hs->client_extensions.supported_groups == NULL)) {
        tls13_accept_log_fail_detail(ctx, (const uint8_t[]){ (uint8_t)'r', (uint8_t)'e', (uint8_t)'c', (uint8_t)'v', (uint8_t)'_', (uint8_t)'c', (uint8_t)'l', (uint8_t)'i', (uint8_t)'e', (uint8_t)'n', (uint8_t)'t', (uint8_t)'_', (uint8_t)'h', (uint8_t)'e', (uint8_t)'l', (uint8_t)'l', (uint8_t)'o', 0 }, (const uint8_t[]){ (uint8_t)'m', (uint8_t)'i', (uint8_t)'s', (uint8_t)'s', (uint8_t)'i', (uint8_t)'n', (uint8_t)'g', (uint8_t)'_', (uint8_t)'s', (uint8_t)'u', (uint8_t)'p', (uint8_t)'p', (uint8_t)'o', (uint8_t)'r', (uint8_t)'t', (uint8_t)'e', (uint8_t)'d', (uint8_t)'_', (uint8_t)'g', (uint8_t)'r', (uint8_t)'o', (uint8_t)'u', (uint8_t)'p', (uint8_t)'s', 0 }, NOXTLS_RETURN_NOT_INITIALIZED);
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }
    if(((ctx->psk_in_use == 0U) || (ctx->psk_use_ecdhe != 0U)) && (saw_key_share_ext == 0U)) {
        tls13_accept_log_fail_detail(ctx, (const uint8_t[]){ (uint8_t)'r', (uint8_t)'e', (uint8_t)'c', (uint8_t)'v', (uint8_t)'_', (uint8_t)'c', (uint8_t)'l', (uint8_t)'i', (uint8_t)'e', (uint8_t)'n', (uint8_t)'t', (uint8_t)'_', (uint8_t)'h', (uint8_t)'e', (uint8_t)'l', (uint8_t)'l', (uint8_t)'o', 0 }, (const uint8_t[]){ (uint8_t)'m', (uint8_t)'i', (uint8_t)'s', (uint8_t)'s', (uint8_t)'i', (uint8_t)'n', (uint8_t)'g', (uint8_t)'_', (uint8_t)'k', (uint8_t)'e', (uint8_t)'y', (uint8_t)'_', (uint8_t)'s', (uint8_t)'h', (uint8_t)'a', (uint8_t)'r', (uint8_t)'e', 0 }, NOXTLS_RETURN_NOT_INITIALIZED);
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_NOT_INITIALIZED;
    }

    /*
     * RFC 8446 ?4.1.4: if the client did not provide a compatible key_share entry
     * (including bogus/unknown groups only), send HelloRetryRequest for the first
     * mutually supported group from supported_groups. Empty key_share list remains
     * a decode_error via key_share_empty_or_invalid above.
     */
    if((tls13_is_dtls(ctx) == 0) &&
       ((ctx->psk_in_use == 0U) || (ctx->psk_use_ecdhe != 0U)) &&
       (tls13_select_server_group(ctx) == 0U)) {
        noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
        uint32_t hash_len = 0U;
        uint32_t key_len = 0U;
        uint16_t selected_group = tls13_select_hrr_group(ctx);
        uint8_t hrr_msg[256];
        uint32_t hrr_len = (uint32_t)sizeof(hrr_msg);
        if(selected_group == 0U) {
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
        if(tls13_get_cipher_params(ctx->cipher_suite, &hash_algo, &hash_len, &key_len) != NOXTLS_RETURN_SUCCESS) {
            tls13_accept_log_fail_detail(ctx, (const uint8_t[]){ (uint8_t)'r', (uint8_t)'e', (uint8_t)'c', (uint8_t)'v', (uint8_t)'_', (uint8_t)'c', (uint8_t)'l', (uint8_t)'i', (uint8_t)'e', (uint8_t)'n', (uint8_t)'t', (uint8_t)'_', (uint8_t)'h', (uint8_t)'e', (uint8_t)'l', (uint8_t)'l', (uint8_t)'o', 0 }, (const uint8_t[]){ (uint8_t)'g', (uint8_t)'e', (uint8_t)'t', (uint8_t)'_', (uint8_t)'c', (uint8_t)'i', (uint8_t)'p', (uint8_t)'h', (uint8_t)'e', (uint8_t)'r', (uint8_t)'_', (uint8_t)'p', (uint8_t)'a', (uint8_t)'r', (uint8_t)'a', (uint8_t)'m', (uint8_t)'s', 0 }, NOXTLS_RETURN_FAILED);
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_FAILED;
        }
        {
            uint32_t ext_remain = (uint32_t)((offset < record.length) ? (record.length - offset) : 0U);
            noxtls_return_t cap_rc = tls13_hrr_first_ch_ext_order_capture(ctx, &record.data[offset], ext_remain);
            if(cap_rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_free(record.data);
                return cap_rc;
            }
        }
        if(tls13_reset_transcript_for_hrr(ctx, hash_algo, hash_len) != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_FAILED;
        }
        if(tls13_send_hello_retry_request_dtls(ctx, NULL, 0, selected_group, hrr_msg, &hrr_len) != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_FAILED;
        }
        if(tls13_send_middlebox_compat_ccs(ctx) != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_FAILED;
        }
        (void)tls13_append_handshake_message(ctx, hrr_msg, hrr_len);
        ctx->hs->awaiting_hrr_client_hello = 1U;
        ctx->sent_hrr = 1U;
        ctx->hs->hrr_selected_group = selected_group;
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_TIMEOUT;
    }

#if NOXTLS_FEATURE_DTLS
    if(tls13_is_dtls(ctx) != 0) {
        tls_extension_t *ext = NULL;
        uint8_t cookie_valid = 0U;
        uint8_t hrr_msg[256];
        uint32_t hrr_len = (uint32_t)sizeof(hrr_msg);
        uint8_t cookie[32];
        uint32_t cookie_len = (uint32_t)sizeof(cookie);
        noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
        uint32_t hash_len = 0U;
        uint32_t key_len = 0U;
        /* RFC 8446 4.1.4: after a HelloRetryRequest that named a group, that group is the one in use. */
        uint16_t selected_group = ((ctx->sent_hrr != 0U) && (ctx->hs->hrr_selected_group != 0U)) ?
                                  ctx->hs->hrr_selected_group : tls13_select_hrr_group(ctx);
        uint8_t has_key_share = 0U;
        uint8_t need_key_share = 1U;

        if((ctx->psk_in_use != 0U) && (ctx->psk_use_ecdhe == 0U)) {
            need_key_share = 0U;
        }
        has_key_share = (uint8_t)((tls13_client_has_key_share(ctx, selected_group) != 0) ? 1U : 0U);

        if(ctx->dtls_cookie_mode != 0U) {
            /* The application admits clients itself: no NoxTLS cookie exchange
             * (noxtls_dtls13_set_cookie_exchange()), or it verified a stateless cookie. */
            cookie_valid = 1U;
            if(ctx->dtls_cookie_mode == 2U) {
                noxtls_dtls_mark_validated(&ctx->base);
            }
        } else if(noxtls_tls_find_extension(&ctx->hs->client_extensions, TLS_EXTENSION_COOKIE, &ext) == NOXTLS_RETURN_SUCCESS) {
            if((ext != NULL) && (ext->length >= 2U)) {
                uint16_t ext_cookie_len = (uint16_t)(((uint16_t)ext->data[0U] << 8U) | (uint16_t)ext->data[1U]);
                if(((size_t)(ext_cookie_len) <= sizeof(ctx->base.cookie)) && (ext_cookie_len == (ext->length - 2U))) {
                    if(noxtls_dtls_verify_cookie(&ctx->base, &ext->data[2], ext_cookie_len) == NOXTLS_RETURN_SUCCESS) {
                        noxtls_copy_u8(ctx->base.cookie, sizeof(ctx->base.cookie), &ext->data[2], (size_t)(ext_cookie_len));
                        ctx->base.cookie_len = ext_cookie_len;
                        cookie_valid = 1U;
                        noxtls_dtls_mark_validated(&ctx->base);
                    }
                }
            }
        } else {
            /* No cookie yet: the cookie HelloRetryRequest below asks for one. */
        }

        if(tls13_get_cipher_params(ctx->cipher_suite, &hash_algo, &hash_len, &key_len) != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_FAILED;
        }

        if((cookie_valid == 0U) && (ctx->sent_hrr != 0U)) {
            /* SECURITY (NX-B09): retransmitted CH1 without a valid cookie after HRR was already
             * sent. NEVER double-hash the transcript or regenerate the cookie; resend the cached
             * HRR flight up to a bounded retry count. */
            if(ctx->hs->dtls_hrr_retransmit_count < 6U) {
                ctx->hs->dtls_hrr_retransmit_count += 1U;
                if(ctx->base.flight_buffer_len > 0U) {
                    (void)noxtls_dtls_answer_repeated_flight(&ctx->base);
                } else if(ctx->base.cookie_len > 0U) {
                    (void)tls13_send_hello_retry_request_dtls(ctx, ctx->base.cookie, (uint16_t)ctx->base.cookie_len,
                                                              ctx->hs->hrr_selected_group, hrr_msg, &hrr_len);
                } else {
                    /* MISRA 15.7: no cached flight or cookie to resend */
                }
            }
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_TIMEOUT;
        }

        if(cookie_valid == 0U) {
            if(noxtls_dtls_generate_cookie(&ctx->base, record.data, record.length, cookie, &cookie_len) != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_FAILED;
            }
        } else {
            noxtls_copy_u8(cookie, sizeof(cookie), ctx->base.cookie, (size_t)(ctx->base.cookie_len));
            cookie_len = ctx->base.cookie_len;
        }

        if((cookie_valid == 0U) || ((need_key_share != 0U) && (has_key_share == 0U))) {
            if(ctx->sent_hrr != 0U) {
                /* Already sent HRR once; never double-reset transcript or send a second HRR. */
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
            }
            if((has_key_share != 0U) || (need_key_share == 0U)) {
                selected_group = 0U;
            }
            {
                uint32_t ext_remain = (uint32_t)((offset < record.length) ? (record.length - offset) : 0U);
                noxtls_return_t cap_rc = tls13_hrr_first_ch_ext_order_capture(ctx, &record.data[offset], ext_remain);
                if(cap_rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_free(record.data);
                    return cap_rc;
                }
            }
            if(tls13_reset_transcript_for_hrr(ctx, hash_algo, hash_len) != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_FAILED;
            }
            if(tls13_send_hello_retry_request_dtls(ctx, cookie, (uint16_t)cookie_len,
                                                   selected_group, hrr_msg, &hrr_len) != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_FAILED;
            }
            (void)tls13_append_handshake_message(ctx, hrr_msg, hrr_len);
            ctx->hs->awaiting_hrr_client_hello = 1U;
            ctx->sent_hrr = 1U;
            ctx->hs->hrr_selected_group = selected_group;
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_TIMEOUT;
        }
    }
#endif /* NOXTLS_FEATURE_DTLS */

    if(ctx->sent_hrr != 0U) {
        /* After HRR, append the second ClientHello only after binder verification succeeds. */
        (void)tls13_append_handshake_message(ctx, record.data, record.length);
    }

    (void)noxtls_free(record.data);
    
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Server: send ServerHello and derive handshake traffic keys from the shared secret.
 * @param[in,out] ctx Server context after ClientHello has been processed.
 * @return `NOXTLS_RETURN_SUCCESS` on success; key generation, encoding, or send error otherwise.
 */
noxtls_return_t noxtls_tls13_send_server_hello(tls13_context_t *ctx)
{
    uint64_t stage_t0 = 0U;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->base.base.role != TLS_ROLE_SERVER) {
        return NOXTLS_RETURN_FAILED;
    }
    uint32_t server_hello_capacity = NOXTLS_TLS13_SERVER_HELLO_ALLOC;
#if NOXTLS_FEATURE_HQC
    const tls13_hqc_group_t *hqc = tls13_hqc_group(ctx->hqc_group);
    if(hqc != NULL) {
        /* Keep the largest draft share and remaining extensions in one TLS record. */
        uint32_t hqc_need = 256U + tls13_hqc_server_share_len(hqc);
        if(hqc_need > server_hello_capacity) {
            server_hello_capacity = hqc_need;
        }
    }
#endif
    uint8_t *server_hello = TLS13_WORKSPACE_FOR(ctx, server_hello_capacity);
    if(server_hello == NULL) {
        server_hello = (uint8_t*)NOXTLS_MALLOC(server_hello_capacity);
        if(server_hello == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
    }
    uint32_t offset = 0U;
    drbg_state_t drbg_state;
    
    /* Generate server random */
    if(drbg_instantiate(&drbg_state, DRBG_AES256, NULL, 0, NULL, 0, NULL, 0U) != NOXTLS_RETURN_SUCCESS) {
        if(server_hello != ctx->handshake_workspace) { NOXTLS_SECURE_FREE(server_hello, server_hello_capacity); } else if(ctx->handshake_workspace != NULL) { noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE)); }
               else {
                   /* MISRA 15.7: no remaining alternative */
               }
        return NOXTLS_RETURN_FAILED;
    }
    if(drbg_generate(&drbg_state, ctx->hs->server_random, sizeof(ctx->hs->server_random) * 8U, NULL, 0U) != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_drbg_uninstantiate(&drbg_state);
        if(server_hello != ctx->handshake_workspace) { NOXTLS_SECURE_FREE(server_hello, server_hello_capacity); } else if(ctx->handshake_workspace != NULL) { noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE)); }
               else {
                   /* MISRA 15.7: no remaining alternative */
               }
        return NOXTLS_RETURN_FAILED;
    }
    (void)noxtls_drbg_uninstantiate(&drbg_state);
    
    /* Build Server Hello noxtls_message */
    server_hello[offset] = TLS_HANDSHAKE_SERVER_HELLO;
    offset += 1U;
    server_hello[offset] = 0x00U; /* Length (3 bytes) - placeholder */
    offset += 1U;
    server_hello[offset] = 0x00U;
    offset += 1U;
    server_hello[offset] = 0x00U;
    offset += 1U;
    
    /* Version */
    if(tls13_is_dtls(ctx) != 0) {
        server_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)DTLS_VERSION_1_2 >> 8U) & 0xFFU);
        offset += 1U;
        server_hello[offset] = (uint8_t)(DTLS_VERSION_1_2 & 0xFFU);
        offset += 1U;
    } else {
        /* RFC 8446: legacy_version in ServerHello is 0x0303 (TLS 1.2). */
        server_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)TLS_VERSION_1_2 >> 8U) & 0xFFU);
        offset += 1U;
        server_hello[offset] = (uint8_t)(TLS_VERSION_1_2 & 0xFFU);
        offset += 1U;
    }
    
    /* Random (32 bytes) */
    noxtls_copy_u8(&server_hello[offset], (size_t)server_hello_capacity - (size_t)(offset), ctx->hs->server_random, (size_t)(TLS_RANDOM_SIZE));
    offset += TLS_RANDOM_SIZE;
    
    /* RFC 8446: echo ClientHello legacy_session_id exactly. */
    server_hello[offset] = ctx->hs->client_legacy_session_id_len;
    offset += 1U;
    if(ctx->hs->client_legacy_session_id_len > 0U) {
        noxtls_copy_u8(&server_hello[offset], (size_t)server_hello_capacity - (size_t)(offset), ctx->hs->client_legacy_session_id, (size_t)(ctx->hs->client_legacy_session_id_len));
        offset += ctx->hs->client_legacy_session_id_len;
    }
    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] server_legacy_session_id_echo_len=%u\n", ctx->hs->client_legacy_session_id_len);
    
    /* Cipher suite (2 bytes) */
    server_hello[offset] = (uint8_t)(((uint32_t)ctx->cipher_suite >> 8U) & 0xFFU);
    offset += 1U;
    server_hello[offset] = (uint8_t)(ctx->cipher_suite & 0xFFU);
    offset += 1U;
    
    /* Compression method (1 byte) */
    server_hello[offset] = 0x00U; /* NULL compression */
    offset += 1U;

    /* Extensions length (2 bytes) placeholder */
    uint32_t extensions_start = offset;
    server_hello[offset] = 0x00U;
    offset += 1U;
    server_hello[offset] = 0x00U;
    offset += 1U;

    /* Supported Versions */
    server_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)TLS_EXTENSION_SUPPORTED_VERSIONS >> 8U) & 0xFFU);
    offset += 1U;
    server_hello[offset] = (uint8_t)(TLS_EXTENSION_SUPPORTED_VERSIONS & 0xFFU);
    offset += 1U;
    server_hello[offset] = 0x00U;
    offset += 1U;
    server_hello[offset] = 0x02U;
    offset += 1U;
    if(tls13_is_dtls(ctx) != 0) {
        server_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)DTLS_VERSION_1_3 >> 8U) & 0xFFU);
        offset += 1U;
        server_hello[offset] = (uint8_t)(DTLS_VERSION_1_3 & 0xFFU);
        offset += 1U;
    } else {
        server_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)TLS_VERSION_1_3 >> 8U) & 0xFFU);
        offset += 1U;
        server_hello[offset] = (uint8_t)(TLS_VERSION_1_3 & 0xFFU);
        offset += 1U;
    }

#if NOXTLS_FEATURE_HQC
    if(hqc != NULL) {
        const tls13_key_share_entry_t *client_share = NULL;
        const uint16_t share_len = (uint16_t)tls13_hqc_server_share_len(hqc);
        for(uint32_t i = 0U; i < ctx->hs->client_key_shares_count; ++i) {
            if(ctx->hs->client_key_shares[i].group == hqc->group) {
                client_share = &ctx->hs->client_key_shares[i];
                break;
            }
        }
        if(client_share == NULL) {
            tls13_release_handshake_buffer_sized(ctx, server_hello, server_hello_capacity);
            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        }
        noxtls_return_t hqc_rc = tls13_hqc_server_encaps(ctx, client_share, &server_hello[offset + 8U]);
        if(hqc_rc != NOXTLS_RETURN_SUCCESS) {
            tls13_release_handshake_buffer_sized(ctx, server_hello, server_hello_capacity);
            return hqc_rc;
        }
        tls13_write_uint16(&server_hello[offset], TLS_EXTENSION_KEY_SHARE);
        tls13_write_uint16(&server_hello[offset + 2U], (uint16_t)(share_len + 4U));
        tls13_write_uint16(&server_hello[offset + 4U], hqc->group);
        tls13_write_uint16(&server_hello[offset + 6U], share_len);
        offset += 8U + share_len;
        ctx->selected_kex_group = hqc->group;
        ctx->selected_kex_is_hybrid = ((hqc->mlkem != NOXTLS_MLKEM_NONE) || (hqc->ecdh_len != 0U)) ? 1U : 0U;
    } else
#endif
    if((ctx->psk_in_use == 0U) || (ctx->psk_use_ecdhe != 0U)) {
        tls_ecdhe_context_t *ecdhe_ctx = (tls_ecdhe_context_t*)ctx->hs->ecdhe_ctx;
        uint16_t selected_group = tls13_select_server_group(ctx);
        /* The key share entry is staged behind the ServerHello only when the workspace holds
         * both; a smaller NOXTLS_TLS_HANDSHAKE_WORKSPACE_SIZE must not be written past. */
        uint8_t key_share_owned = ((server_hello != ctx->handshake_workspace) ||
            (TLS13_WORKSPACE_FOR(ctx, (uint32_t)server_hello_capacity + (uint32_t)NOXTLS_TLS13_SERVER_KEY_SHARE_ALLOC) == NULL)) ? 1U : 0U;
        uint8_t *key_share_entry = (key_share_owned == 0U) ? (&ctx->handshake_workspace[server_hello_capacity]) : (uint8_t*)NOXTLS_MALLOC(NOXTLS_TLS13_SERVER_KEY_SHARE_ALLOC);
        uint32_t key_share_entry_len = NOXTLS_TLS13_SERVER_KEY_SHARE_ALLOC;
        const tls13_key_share_entry_t *client_share = NULL;
        uint32_t i = 0U;

        for(i = 0U; i < ctx->hs->client_key_shares_count; i += 1U) {
            if(ctx->hs->client_key_shares[i].group == selected_group) {
                client_share = &ctx->hs->client_key_shares[i];
                break;
            }
        }
        ctx->selected_kex_group = selected_group;
        ctx->selected_kex_is_hybrid = (tls13_group_is_hybrid(selected_group) != 0) ? 1U : 0U;
        ctx->hs->selected_mlkem_param = tls13_group_mlkem_param(selected_group);
        TLS13_ACCEPT_TIMING(ctx, send_server_hello_key_share_gen_us, 0U);

        if((selected_group == 0U) || (key_share_entry == NULL) || (client_share == NULL)) {
            (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] send_server_hello: no compatible client key_share group found\n");
            if(server_hello != ctx->handshake_workspace) { NOXTLS_SECURE_FREE(server_hello, server_hello_capacity); } else if(ctx->handshake_workspace != NULL) { noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE)); }
                   else {
                       /* MISRA 15.7: no remaining alternative */
                   }
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }

        {
            int is_mlkem = tls13_group_is_mlkem(selected_group);
            int is_hybrid = tls13_group_is_hybrid(selected_group);
            if((is_mlkem != 0) || (is_hybrid != 0)) {
#if NOXTLS_FEATURE_ML_KEM
            noxtls_mlkem_param_t mlkem_param = tls13_group_mlkem_param(selected_group);
            uint8_t pq_ss[NOXTLS_MLKEM_SHARED_SECRET_LEN];
            uint8_t pq_ct[NOXTLS_MLKEM_MAX_CIPHERTEXT_LEN];
            uint32_t pq_ct_len = noxtls_mlkem_ciphertext_len(mlkem_param);
            if((mlkem_param == NOXTLS_MLKEM_NONE) || (pq_ct_len == 0U)) {
                if(key_share_owned != 0U) {
                    NOXTLS_SECURE_FREE(key_share_entry, NOXTLS_TLS13_SERVER_KEY_SHARE_ALLOC);
                }
                if(server_hello != ctx->handshake_workspace) {
                    NOXTLS_SECURE_FREE(server_hello, server_hello_capacity);
                } else if(ctx->handshake_workspace != NULL) {
                    noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE));
                }
                 else {
                     /* MISRA 15.7: no remaining alternative */
                 }
                return NOXTLS_RETURN_FAILED;
            }
            if(tls13_group_is_mlkem(selected_group) != 0) {
                if(noxtls_mlkem_encaps_ex(mlkem_param, client_share->key_exchange, (uint32_t)client_share->key_exchange_len, pq_ct, pq_ss) != NOXTLS_RETURN_SUCCESS ||
                   (4U + pq_ct_len) > key_share_entry_len) {
                    noxtls_secure_zero(pq_ss, sizeof(pq_ss));
                    if(key_share_owned != 0U) {
                        NOXTLS_SECURE_FREE(key_share_entry, NOXTLS_TLS13_SERVER_KEY_SHARE_ALLOC);
                    }
                    if(server_hello != ctx->handshake_workspace) {
                        NOXTLS_SECURE_FREE(server_hello, server_hello_capacity);
                    } else if(ctx->handshake_workspace != NULL) {
                        noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE));
                    }
                     else {
                         /* MISRA 15.7: no remaining alternative */
                     }
                    return NOXTLS_RETURN_FAILED;
                }
                tls13_write_uint16(key_share_entry, selected_group);
                tls13_write_uint16(&key_share_entry[2U], (uint16_t)pq_ct_len);
                noxtls_copy_u8(&key_share_entry[4U], (size_t)NOXTLS_TLS13_SERVER_KEY_SHARE_ALLOC - (size_t)(4U), pq_ct, (size_t)(pq_ct_len));
                key_share_entry_len = 4U + pq_ct_len;
                noxtls_copy_u8(ctx->hs->hybrid_shared_secret, sizeof(ctx->hs->hybrid_shared_secret), pq_ss, (size_t)NOXTLS_MLKEM_SHARED_SECRET_LEN);
                noxtls_secure_zero(pq_ss, sizeof(pq_ss));
                ctx->hs->hybrid_shared_secret_len = NOXTLS_MLKEM_SHARED_SECRET_LEN;
            } else {
                uint16_t x_len = 0U;
                uint16_t pk_len = 0U;
                const uint8_t *x_pub = NULL;
                const uint8_t *pk_pub = NULL;
                uint32_t body_len = 0U;
                noxtls_return_t hybrid_combine_rc = NOXTLS_RETURN_FAILED;
                if(selected_group == TLS_NAMED_GROUP_X25519_MLKEM768) {
                    uint32_t pk_expected_len = noxtls_mlkem_public_key_len(mlkem_param);
                    if((pk_expected_len == 0U) || (client_share->key_exchange_len != (uint16_t)(NOXTLS_X25519_KEY_SIZE + pk_expected_len))) {
                        if(key_share_owned != 0U) {
                            NOXTLS_SECURE_FREE(key_share_entry, NOXTLS_TLS13_SERVER_KEY_SHARE_ALLOC);
                        }
                        if(server_hello != ctx->handshake_workspace) {
                            NOXTLS_SECURE_FREE(server_hello, server_hello_capacity);
                        } else if(ctx->handshake_workspace != NULL) {
                            noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE));
                        }
                         else {
                             /* MISRA 15.7: no remaining alternative */
                         }
                        return NOXTLS_RETURN_FAILED;
                    }
                    x_len = NOXTLS_X25519_KEY_SIZE;
                    pk_len = (uint16_t)pk_expected_len;
                    pk_pub = client_share->key_exchange;
                    x_pub = &client_share->key_exchange[pk_expected_len];
                } else {
                    if(client_share->key_exchange_len < 4U) {
                        if(key_share_owned != 0U) {
                            NOXTLS_SECURE_FREE(key_share_entry, NOXTLS_TLS13_SERVER_KEY_SHARE_ALLOC);
                        }
                        if(server_hello != ctx->handshake_workspace) {
                            NOXTLS_SECURE_FREE(server_hello, server_hello_capacity);
                        } else if(ctx->handshake_workspace != NULL) {
                            noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE));
                        }
                         else {
                             /* MISRA 15.7: no remaining alternative */
                         }
                        return NOXTLS_RETURN_FAILED;
                    }
                    x_len = tls13_read_uint16(client_share->key_exchange);
                    if(client_share->key_exchange_len < 2U + x_len + 2U) {
                        if(key_share_owned != 0U) {
                            NOXTLS_SECURE_FREE(key_share_entry, NOXTLS_TLS13_SERVER_KEY_SHARE_ALLOC);
                        }
                        if(server_hello != ctx->handshake_workspace) {
                            NOXTLS_SECURE_FREE(server_hello, server_hello_capacity);
                        } else if(ctx->handshake_workspace != NULL) {
                            noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE));
                        }
                         else {
                             /* MISRA 15.7: no remaining alternative */
                         }
                        return NOXTLS_RETURN_FAILED;
                    }
                    x_pub = &client_share->key_exchange[2U];
                    pk_len = tls13_read_uint16(&client_share->key_exchange[2U + x_len]);
                    if(client_share->key_exchange_len < 2U + x_len + 2U + pk_len) {
                        if(key_share_owned != 0U) {
                            NOXTLS_SECURE_FREE(key_share_entry, NOXTLS_TLS13_SERVER_KEY_SHARE_ALLOC);
                        }
                        if(server_hello != ctx->handshake_workspace) {
                            NOXTLS_SECURE_FREE(server_hello, server_hello_capacity);
                        } else if(ctx->handshake_workspace != NULL) {
                            noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE));
                        }
                         else {
                             /* MISRA 15.7: no remaining alternative */
                         }
                        return NOXTLS_RETURN_FAILED;
                    }
                    pk_pub = &client_share->key_exchange[2U + x_len + 2U];
                }
                if(ecdhe_ctx == NULL) {
                    ecdhe_ctx = (tls_ecdhe_context_t*)NOXTLS_MALLOC(sizeof(tls_ecdhe_context_t));
                    if(ecdhe_ctx == NULL) {
                        if(key_share_owned != 0U) {
                            NOXTLS_SECURE_FREE(key_share_entry, NOXTLS_TLS13_SERVER_KEY_SHARE_ALLOC);
                        }
                        if(server_hello != ctx->handshake_workspace) {
                            NOXTLS_SECURE_FREE(server_hello, server_hello_capacity);
                        } else if(ctx->handshake_workspace != NULL) {
                            noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE));
                        }
                         else {
                             /* MISRA 15.7: no remaining alternative */
                         }
                        return NOXTLS_RETURN_FAILED;
                    }
                    ctx->hs->ecdhe_ctx = ecdhe_ctx;
                } else {
                    (void)noxtls_tls_ecdhe_context_free(ecdhe_ctx);
                }
                {
                    noxtls_return_t hybrid_rc = noxtls_tls_ecdhe_context_init(ecdhe_ctx, TLS_NAMED_GROUP_X25519);
                    if(hybrid_rc == NOXTLS_RETURN_SUCCESS) {
                        hybrid_rc = noxtls_tls_ecdhe_generate_ephemeral_key(ecdhe_ctx);
                    }
                    if(hybrid_rc == NOXTLS_RETURN_SUCCESS) {
                        if(x_len != NOXTLS_X25519_KEY_SIZE) {
                            hybrid_rc = NOXTLS_RETURN_FAILED;
                        }
                    }
                    if(hybrid_rc == NOXTLS_RETURN_SUCCESS) {
                        hybrid_rc = noxtls_tls_ecdhe_compute_shared_secret_x25519(ecdhe_ctx, x_pub);
                    }
                    if(hybrid_rc == NOXTLS_RETURN_SUCCESS) {
                        hybrid_rc = noxtls_mlkem_encaps_ex(mlkem_param, pk_pub, (uint32_t)pk_len, pq_ct, pq_ss);
                    }
                    if(hybrid_rc != NOXTLS_RETURN_SUCCESS) {
                    noxtls_secure_zero(pq_ss, sizeof(pq_ss));
                    if(key_share_owned != 0U) {
                        NOXTLS_SECURE_FREE(key_share_entry, NOXTLS_TLS13_SERVER_KEY_SHARE_ALLOC);
                    }
                    if(server_hello != ctx->handshake_workspace) {
                        NOXTLS_SECURE_FREE(server_hello, server_hello_capacity);
                    } else if(ctx->handshake_workspace != NULL) {
                        noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE));
                    }
                     else {
                         /* MISRA 15.7: no remaining alternative */
                     }
                    return NOXTLS_RETURN_FAILED;
                                    }
                }
                /* Combine straight from the ECDHE context: no stack copy of the X25519 secret. */
                hybrid_combine_rc = tls13_combine_hybrid_secrets(ctx, ecdhe_ctx->shared_secret, ecdhe_ctx->shared_secret_len,
                                                                 pq_ss, NOXTLS_MLKEM_SHARED_SECRET_LEN);
                noxtls_secure_zero(pq_ss, sizeof(pq_ss));
                if(hybrid_combine_rc != NOXTLS_RETURN_SUCCESS) {
                    if(key_share_owned != 0U) {
                        NOXTLS_SECURE_FREE(key_share_entry, NOXTLS_TLS13_SERVER_KEY_SHARE_ALLOC);
                    }
                    if(server_hello != ctx->handshake_workspace) {
                        NOXTLS_SECURE_FREE(server_hello, server_hello_capacity);
                    } else if(ctx->handshake_workspace != NULL) {
                        noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE));
                    }
                     else {
                         /* MISRA 15.7: no remaining alternative */
                     }
                    return NOXTLS_RETURN_FAILED;
                }
                if(selected_group == TLS_NAMED_GROUP_X25519_MLKEM768) {
                    body_len = (uint32_t)(NOXTLS_X25519_KEY_SIZE + pq_ct_len);
                } else {
                    body_len = (uint32_t)(2U + NOXTLS_X25519_KEY_SIZE + 2U + pq_ct_len);
                }
                if((4U + body_len) > key_share_entry_len) {
                    if(key_share_owned != 0U) {
                        NOXTLS_SECURE_FREE(key_share_entry, NOXTLS_TLS13_SERVER_KEY_SHARE_ALLOC);
                    }
                    if(server_hello != ctx->handshake_workspace) {
                        NOXTLS_SECURE_FREE(server_hello, server_hello_capacity);
                    } else if(ctx->handshake_workspace != NULL) {
                        noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE));
                    }
                     else {
                         /* MISRA 15.7: no remaining alternative */
                     }
                    return NOXTLS_RETURN_FAILED;
                }
                tls13_write_uint16(key_share_entry, selected_group);
                tls13_write_uint16(&key_share_entry[2U], (uint16_t)body_len);
                if(selected_group == TLS_NAMED_GROUP_X25519_MLKEM768) {
                    noxtls_copy_u8(&key_share_entry[4U], (size_t)NOXTLS_TLS13_SERVER_KEY_SHARE_ALLOC - (size_t)(4U), pq_ct, (size_t)(pq_ct_len));
                    noxtls_copy_u8(&key_share_entry[4U + pq_ct_len], (size_t)NOXTLS_TLS13_SERVER_KEY_SHARE_ALLOC - (size_t)(4U + pq_ct_len), ecdhe_ctx->x25519_public_key, (size_t)(NOXTLS_X25519_KEY_SIZE));
                } else {
                    tls13_write_uint16(&key_share_entry[4U], NOXTLS_X25519_KEY_SIZE);
                    noxtls_copy_u8(&key_share_entry[6U], (size_t)NOXTLS_TLS13_SERVER_KEY_SHARE_ALLOC - (size_t)(6U), ecdhe_ctx->x25519_public_key, (size_t)(NOXTLS_X25519_KEY_SIZE));
                    tls13_write_uint16(&key_share_entry[6U + NOXTLS_X25519_KEY_SIZE], (uint16_t)pq_ct_len);
                    noxtls_copy_u8(&key_share_entry[8U + NOXTLS_X25519_KEY_SIZE], (size_t)NOXTLS_TLS13_SERVER_KEY_SHARE_ALLOC - (size_t)(8U + NOXTLS_X25519_KEY_SIZE), pq_ct, (size_t)(pq_ct_len));
                }
                key_share_entry_len = 4U + body_len;
            }
#else
            if(key_share_owned != 0U) { NOXTLS_SECURE_FREE(key_share_entry, NOXTLS_TLS13_SERVER_KEY_SHARE_ALLOC); }
            if(server_hello != ctx->handshake_workspace) { NOXTLS_SECURE_FREE(server_hello, server_hello_capacity); } else if(ctx->handshake_workspace != NULL) { noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE)); }
                   else {
                       /* MISRA 15.7: no remaining alternative */
                   }
            return NOXTLS_RETURN_FAILED;
#endif
#if NOXTLS_FEATURE_DH
        } else if(tls13_group_is_ffdhe(selected_group) != 0) {
            const uint8_t *p = NULL;
            const uint8_t *g = NULL;
            uint32_t p_len = 0U;
            /* One heap block sized for the selected group (instead of 3 x FFDHE8192 on the
             * stack): server private || server public || client public. */
            uint8_t *ffdhe_buf = NULL;
            uint8_t *server_private = NULL;
            uint8_t *server_public = NULL;
            uint8_t *client_public = NULL;

            {
                noxtls_return_t ffdhe_params_rc = NOXTLS_RETURN_FAILED;
                if(client_share->key_exchange_len != 0U) {
                    ffdhe_params_rc = noxtls_dh_ffdhe_params(selected_group, &p, &g, &p_len);
                }
                if((ffdhe_params_rc != NOXTLS_RETURN_SUCCESS) ||
                   (p_len == 0U) || (p_len > NOXTLS_FFDHE8192_P_BYTES) ||
                   (client_share->key_exchange_len > p_len)) {
                    if(key_share_owned != 0U) { NOXTLS_SECURE_FREE(key_share_entry, NOXTLS_TLS13_SERVER_KEY_SHARE_ALLOC); }
                    if(server_hello != ctx->handshake_workspace) { NOXTLS_SECURE_FREE(server_hello, server_hello_capacity); } else if(ctx->handshake_workspace != NULL) { noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE)); }
                           else {
                               /* MISRA 15.7: no remaining alternative */
                           }
                    return NOXTLS_RETURN_FAILED;
                }
            }
            ffdhe_buf = (uint8_t *)NOXTLS_CALLOC(3U, (size_t)p_len);
            if(ffdhe_buf == NULL) {
                if(key_share_owned != 0U) { NOXTLS_SECURE_FREE(key_share_entry, NOXTLS_TLS13_SERVER_KEY_SHARE_ALLOC); }
                if(server_hello != ctx->handshake_workspace) { NOXTLS_SECURE_FREE(server_hello, server_hello_capacity); } else if(ctx->handshake_workspace != NULL) { noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE)); }
                       else {
                           /* MISRA 15.7: no remaining alternative */
                       }
                return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            }
            server_private = ffdhe_buf;
            server_public = &ffdhe_buf[p_len];
            client_public = &ffdhe_buf[2U * p_len];
            noxtls_copy_u8(&client_public[(p_len - client_share->key_exchange_len)],
                   (size_t)(client_share->key_exchange_len),
                   client_share->key_exchange,
                   (size_t)(client_share->key_exchange_len));
            {
                noxtls_return_t ffdhe_ss_rc = noxtls_dh_ffdhe_generate_ephemeral(selected_group, server_private, server_public);
                if(ffdhe_ss_rc == NOXTLS_RETURN_SUCCESS) {
                    ffdhe_ss_rc = noxtls_dh_shared_secret(server_private, p_len, client_public, p_len, p, p_len,
                                                          ctx->hs->ffdhe_shared_secret);
                }
                if((ffdhe_ss_rc != NOXTLS_RETURN_SUCCESS) || ((4U + p_len) > key_share_entry_len)) {
                    NOXTLS_SECURE_FREE(ffdhe_buf, 3U * p_len);
                    if(key_share_owned != 0U) { NOXTLS_SECURE_FREE(key_share_entry, NOXTLS_TLS13_SERVER_KEY_SHARE_ALLOC); }
                    if(server_hello != ctx->handshake_workspace) { NOXTLS_SECURE_FREE(server_hello, server_hello_capacity); } else if(ctx->handshake_workspace != NULL) { noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE)); }
                           else {
                               /* MISRA 15.7: no remaining alternative */
                           }
                    return NOXTLS_RETURN_FAILED;
                }
            }
            ctx->hs->ffdhe_shared_secret_len = p_len;
            tls13_write_uint16(key_share_entry, selected_group);
            tls13_write_uint16(&key_share_entry[2U], (uint16_t)p_len);
            noxtls_copy_u8(&key_share_entry[4U], (size_t)NOXTLS_TLS13_SERVER_KEY_SHARE_ALLOC - (size_t)(4U), server_public, (size_t)(p_len));
            key_share_entry_len = 4U + p_len;
            /* The ephemeral private key is wiped together with the public values. */
            NOXTLS_SECURE_FREE(ffdhe_buf, 3U * p_len);
#endif
        } else {
            stage_t0 = tls13_profile_now_us();
            if((ecdhe_ctx == NULL) || (ecdhe_ctx->named_group != selected_group)) {
                if(ecdhe_ctx != NULL) {
                    /* May be the inline context: never pass it to noxtls_free(). */
                    tls13_release_ecdhe_ctx(ctx);
                }
                ecdhe_ctx = (tls_ecdhe_context_t*)NOXTLS_MALLOC(sizeof(tls_ecdhe_context_t));
                if(ecdhe_ctx == NULL) {
                    if(key_share_owned != 0U) { NOXTLS_SECURE_FREE(key_share_entry, NOXTLS_TLS13_SERVER_KEY_SHARE_ALLOC); }
                    if(server_hello != ctx->handshake_workspace) { NOXTLS_SECURE_FREE(server_hello, server_hello_capacity); } else if(ctx->handshake_workspace != NULL) { noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE)); }
                           else {
                               /* MISRA 15.7: no remaining alternative */
                           }
                    return NOXTLS_RETURN_FAILED;
                }
                {
                    noxtls_return_t ecdhe_setup_rc = noxtls_tls_ecdhe_context_init(ecdhe_ctx, selected_group);
                    if(ecdhe_setup_rc == NOXTLS_RETURN_SUCCESS) {
                        ecdhe_setup_rc = noxtls_tls_ecdhe_generate_ephemeral_key(ecdhe_ctx);
                    }
                    if(ecdhe_setup_rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_tls_ecdhe_context_free(ecdhe_ctx);
                    (void)noxtls_free(ecdhe_ctx);
                    if(key_share_owned != 0U) { NOXTLS_SECURE_FREE(key_share_entry, NOXTLS_TLS13_SERVER_KEY_SHARE_ALLOC); }
                    if(server_hello != ctx->handshake_workspace) { NOXTLS_SECURE_FREE(server_hello, server_hello_capacity); } else if(ctx->handshake_workspace != NULL) { noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE)); }
                           else {
                               /* MISRA 15.7: no remaining alternative */
                           }
                    return NOXTLS_RETURN_FAILED;
                                    }
                }
                ctx->hs->ecdhe_ctx = ecdhe_ctx;
            }
            key_share_entry_len = NOXTLS_TLS13_SERVER_KEY_SHARE_ALLOC;
            if(noxtls_tls13_key_share_encode(ecdhe_ctx, key_share_entry, &key_share_entry_len) != NOXTLS_RETURN_SUCCESS) {
                if(key_share_owned != 0U) { NOXTLS_SECURE_FREE(key_share_entry, NOXTLS_TLS13_SERVER_KEY_SHARE_ALLOC); }
                if(server_hello != ctx->handshake_workspace) { NOXTLS_SECURE_FREE(server_hello, server_hello_capacity); } else if(ctx->handshake_workspace != NULL) { noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE)); }
                       else {
                           /* MISRA 15.7: no remaining alternative */
                       }
                return NOXTLS_RETURN_FAILED;
            }
            TLS13_ACCEPT_TIMING(ctx, send_server_hello_key_share_gen_us, tls13_profile_elapsed_us(stage_t0));
        }
        }

        server_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)TLS_EXTENSION_KEY_SHARE >> 8U) & 0xFFU);
        offset += 1U;
        server_hello[offset] = (uint8_t)(TLS_EXTENSION_KEY_SHARE & 0xFFU);
        offset += 1U;
        server_hello[offset] = (uint8_t)((((uint32_t)key_share_entry_len) >> 8U) & 0xFFU);
        offset += 1U;
        server_hello[offset] = (uint8_t)(key_share_entry_len & 0xFFU);
        offset += 1U;
        noxtls_copy_u8(&server_hello[offset], (size_t)server_hello_capacity - (size_t)(offset), key_share_entry, (size_t)(key_share_entry_len));
        offset += key_share_entry_len;
        if(key_share_owned != 0U) { NOXTLS_SECURE_FREE(key_share_entry, NOXTLS_TLS13_SERVER_KEY_SHARE_ALLOC); }
    }

    if(ctx->psk_in_use != 0U) {
        server_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)TLS_EXTENSION_PRE_SHARED_KEY >> 8U) & 0xFFU);
        offset += 1U;
        server_hello[offset] = (uint8_t)(TLS_EXTENSION_PRE_SHARED_KEY & 0xFFU);
        offset += 1U;
        server_hello[offset] = 0x00U;
        offset += 1U;
        server_hello[offset] = 0x02U;
        offset += 1U;
        server_hello[offset] = (uint8_t)(((uint32_t)ctx->psk_selected_identity) >> 8U);
        offset += 1U;
        server_hello[offset] = (uint8_t)(ctx->psk_selected_identity & 0xFFU);
        offset += 1U;
    }

#if NOXTLS_FEATURE_DTLS
    /* Connection ID (RFC 9146/9147): DTLS 1.3 only; echo client's CID if present (store for record header),
     * or send the server's own CID when the application set one (noxtls_dtls13_set_own_connection_id()). */
    {
        tls_extension_t *ext_cid = NULL;
        noxtls_return_t cid_find_rc = NOXTLS_RETURN_FAILED;
        if(tls13_is_dtls(ctx) != 0) {
            cid_find_rc = noxtls_tls_find_extension(&ctx->hs->client_extensions, TLS_EXTENSION_CONNECTION_ID, &ext_cid);
        }
        if((tls13_is_dtls(ctx) != 0) && (ctx->own_connection_id_fixed != 0U)) {
            if((cid_find_rc == NOXTLS_RETURN_SUCCESS) && (ext_cid != NULL) && (ext_cid->length >= 1U) &&
               (ext_cid->data != NULL)) {
                /* RFC 9146 3: ConnectionId cid<0..2^8-1>; the client's value (often empty) is the CID
                 * this server puts in its records, the server's value the one the client puts in its. */
                uint8_t peer_cid_len = (uint8_t)(ext_cid->data[0U]);
                if(ext_cid->length != (1U + (uint32_t)peer_cid_len)) {
                    return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
                }
                if(peer_cid_len > (uint8_t)sizeof(ctx->peer_connection_id)) {
                    return NOXTLS_RETURN_NOT_SUPPORTED;
                }
                ctx->peer_connection_id_len = peer_cid_len;
                if(peer_cid_len > 0U) {
                    noxtls_copy_u8(ctx->peer_connection_id, sizeof(ctx->peer_connection_id), &ext_cid->data[1],
                                   (size_t)peer_cid_len);
                }
                server_hello[offset] = (uint8_t)(((uint32_t)TLS_EXTENSION_CONNECTION_ID >> 8U) & 0xFFU);
                offset += 1U;
                server_hello[offset] = (uint8_t)(TLS_EXTENSION_CONNECTION_ID & 0xFFU);
                offset += 1U;
                server_hello[offset] = 0x00U;
                offset += 1U;
                server_hello[offset] = (uint8_t)(1U + ctx->own_connection_id_len);
                offset += 1U;
                server_hello[offset] = ctx->own_connection_id_len;
                offset += 1U;
                noxtls_copy_u8(&server_hello[offset], (size_t)NOXTLS_TLS13_SERVER_HELLO_ALLOC - (size_t)(offset),
                               ctx->own_connection_id, (size_t)(ctx->own_connection_id_len));
                offset += ctx->own_connection_id_len;
            } else {
                /* RFC 9146 3: the client did not offer a CID, so none is negotiated. */
                ctx->own_connection_id_len = 0U;
                ctx->base.own_connection_id_len = 0U;
                ctx->peer_connection_id_len = 0U;
            }
        } else if((cid_find_rc == NOXTLS_RETURN_SUCCESS) &&
           (ext_cid != NULL) && (ext_cid->length >= 1U)) {
            uint8_t cid_len = (uint8_t)(ext_cid->data[0U]);
            if((cid_len > 0U) && (cid_len <= 32U) && (ext_cid->length >= (1U + (uint32_t)cid_len))) {
                ctx->peer_connection_id_len = cid_len;
                noxtls_copy_u8(ctx->peer_connection_id, sizeof(ctx->peer_connection_id), &ext_cid->data[1], (size_t)(cid_len));
                ctx->own_connection_id_len = cid_len;
                ctx->base.own_connection_id_len = cid_len;
                noxtls_copy_u8(ctx->own_connection_id, sizeof(ctx->own_connection_id), ctx->peer_connection_id, (size_t)cid_len);  /* echo for simplicity */
            }
            server_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)TLS_EXTENSION_CONNECTION_ID >> 8U) & 0xFFU);
            offset += 1U;
            server_hello[offset] = (uint8_t)(TLS_EXTENSION_CONNECTION_ID & 0xFFU);
            offset += 1U;
            server_hello[offset] = 0x00U;
            offset += 1U;
            server_hello[offset] = (uint8_t)(1U + ctx->peer_connection_id_len);
            offset += 1U;
            server_hello[offset] = ctx->peer_connection_id_len;
            offset += 1U;
            if(ctx->peer_connection_id_len > 0U) {
                noxtls_copy_u8(&server_hello[offset], (size_t)server_hello_capacity - (size_t)(offset), ctx->peer_connection_id, (size_t)(ctx->peer_connection_id_len));
                offset += ctx->peer_connection_id_len;
            }
        } else if(tls13_is_dtls(ctx) != 0) {
            noxtls_return_t cid_empty_rc = noxtls_tls_find_extension(&ctx->hs->client_extensions,
                                                                     TLS_EXTENSION_CONNECTION_ID,
                                                                     &ext_cid);
            if(cid_empty_rc == NOXTLS_RETURN_SUCCESS) {
                server_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)TLS_EXTENSION_CONNECTION_ID >> 8U) & 0xFFU);
                offset += 1U;
                server_hello[offset] = (uint8_t)(TLS_EXTENSION_CONNECTION_ID & 0xFFU);
                offset += 1U;
                server_hello[offset] = 0x00U;
                offset += 1U;
                server_hello[offset] = 0x01U;
                offset += 1U;
                server_hello[offset] = 0x00U; /* zero-length CID */
                offset += 1U;
            }
        }
         else {
             /* MISRA 15.7: no remaining alternative */
         }
    }
#endif

    /* Update extensions length */
    uint32_t extensions_len32 = (uint32_t)(offset - extensions_start - 2U);
    if(extensions_len32 > (uint32_t)UINT16_MAX) {
        return NOXTLS_RETURN_FAILED;
    }
    uint16_t extensions_len = (uint16_t)extensions_len32;
    server_hello[extensions_start] = (uint8_t)((((uint32_t)(extensions_len) >> 8U)) & 0xFFU);
    server_hello[extensions_start + 1U] = (uint8_t)(extensions_len & 0xFFU);
    
    /* Update handshake noxtls_message length */
    uint32_t handshake_len = (uint32_t)(offset - 4U);
    server_hello[1] = (uint8_t)((((uint32_t)handshake_len) >> 16U) & 0xFFU);
    server_hello[2] = (uint8_t)((((uint32_t)handshake_len) >> 8U) & 0xFFU);
    server_hello[3] = (uint8_t)(handshake_len & 0xFFU);
    
    /* Append to transcript before deriving keys; server derives after this returns. */
    (void)tls13_append_handshake_message(ctx, server_hello, offset);
    /* Send via record layer */
    stage_t0 = tls13_profile_now_us();
    noxtls_return_t rc = noxtls_tls_send_record(&ctx->base.base, TLS_RECORD_HANDSHAKE, server_hello, offset);
    TLS13_ACCEPT_TIMING(ctx, send_server_hello_record_send_us, tls13_profile_elapsed_us(stage_t0));
    if(server_hello != ctx->handshake_workspace) { NOXTLS_SECURE_FREE(server_hello, server_hello_capacity); } else if(ctx->handshake_workspace != NULL) { noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE)); }
           else {
               /* MISRA 15.7: no remaining alternative */
           }
    return rc;
}

/**
 * @brief Server: send EncryptedExtensions (ALPN, early data limits, etc.) under handshake encryption.
 * @param[in,out] ctx Server context with handshake write keys installed.
 * @return `NOXTLS_RETURN_SUCCESS` on success; message build or encrypted send error otherwise.
 */
noxtls_return_t noxtls_tls13_send_encrypted_extensions(tls13_context_t *ctx)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->base.base.role != TLS_ROLE_SERVER) {
        return NOXTLS_RETURN_FAILED;
    }
    uint8_t *encrypted_extensions = ctx->handshake_workspace;
    if(encrypted_extensions == NULL) {
        encrypted_extensions = (uint8_t*)NOXTLS_MALLOC(512);
        if(encrypted_extensions == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
    }
    uint32_t offset = 0U;
    uint32_t ext_len = 0U;
    
    /* Build Encrypted Extensions noxtls_message */
    encrypted_extensions[offset] = TLS_HANDSHAKE_ENCRYPTED_EXTENSIONS;
    offset += 1U;
    encrypted_extensions[offset] = 0x00U; /* Length (3 bytes) - placeholder */
    offset += 1U;
    encrypted_extensions[offset] = 0x00U;
    offset += 1U;
    encrypted_extensions[offset] = 0x00U;
    offset += 1U;
    
    /* Extensions: early_data (0-RTT, RFC 8446 Section 4.2.10 0-byte body), RFC 8449 record_size_limit */
    ext_len = 0U;
    if(ctx->early_data_accepted != 0U) {
        ext_len += 4U;  /* type(2) + length(2) + empty(0) per RFC 8446 Section 4.2.10 (NX-B01) */
    }
    tls_extension_t *ext_rsl_client = NULL;
    int rsl_client_found = 0;
    if(ctx->record_size_limit_off == 0U) {
        rsl_client_found = (noxtls_tls_find_extension(&ctx->hs->client_extensions, TLS_EXTENSION_RECORD_SIZE_LIMIT, &ext_rsl_client) == NOXTLS_RETURN_SUCCESS) ? 1 : 0;
    }
    if((rsl_client_found != 0) && (ext_rsl_client != NULL)) {
        /* RFC 8449: record_size_limit = max plaintext we are willing to receive from client */
        ext_len += 6U;  /* type(2) + length(2) + limit(2) */
    }
    if(ctx->negotiated_alpn_len > 0U) {
        ext_len += (uint16_t)(4U + 2U + 1U + (uint32_t)ctx->negotiated_alpn_len);
    }
    encrypted_extensions[offset] = (uint8_t)((((uint32_t)ext_len) >> 8U) & 0xFFU);
    offset += 1U;
    encrypted_extensions[offset] = (uint8_t)(ext_len & 0xFFU);
    offset += 1U;
    if(ctx->early_data_accepted != 0U) {
        encrypted_extensions[offset] = (uint8_t)(((uint32_t)(uint32_t)TLS_EXTENSION_EARLY_DATA >> 8U) & 0xFFU);
        offset += 1U;
        encrypted_extensions[offset] = (uint8_t)(TLS_EXTENSION_EARLY_DATA & 0xFFU);
        offset += 1U;
        encrypted_extensions[offset] = 0x00U;
        offset += 1U;
        encrypted_extensions[offset] = 0x00U;
        offset += 1U;
    }
    if((ctx->record_size_limit_off == 0U) && (ext_rsl_client != NULL)) {
        /*
         * RFC 8449: TLS 1.3 RecordSizeLimit includes the ContentType octet and
         * padding. Default max plaintext TLS_MAX_RECORD_SIZE (16384) is
         * advertised as 16385.
         */
        uint16_t rsl = tls13_record_size_limit_advertised(ctx);
        encrypted_extensions[offset] = (uint8_t)(((uint32_t)(uint32_t)TLS_EXTENSION_RECORD_SIZE_LIMIT >> 8U) & 0xFFU);
        offset += 1U;
        encrypted_extensions[offset] = (uint8_t)(TLS_EXTENSION_RECORD_SIZE_LIMIT & 0xFFU);
        offset += 1U;
        encrypted_extensions[offset] = 0x00U;
        offset += 1U;
        encrypted_extensions[offset] = 0x02U;
        offset += 1U;
        encrypted_extensions[offset] = (uint8_t)(((uint32_t)(uint32_t)rsl >> 8U) & 0xFFU);
        offset += 1U;
        encrypted_extensions[offset] = (uint8_t)(rsl & 0xFFU);
        offset += 1U;
    }
    if(ctx->negotiated_alpn_len > 0U) {
        uint32_t alpn_written = (uint32_t)(noxtls_tls_alpn_write_selected_extension(
            (const uint8_t *)ctx->negotiated_alpn,
            ctx->negotiated_alpn_len,
            &encrypted_extensions[offset],
            512U - offset));
        if(alpn_written == 0U) {
            if(encrypted_extensions != ctx->handshake_workspace) {
                NOXTLS_SECURE_FREE(encrypted_extensions, 512);
            } else if(ctx->handshake_workspace != NULL) {
                noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE));
            }
             else {
                 /* MISRA 15.7: no remaining alternative */
             }
            return NOXTLS_RETURN_FAILED;
        }
        offset += alpn_written;
    }
    
    /* Update handshake noxtls_message length */
    uint32_t handshake_len = (uint32_t)(offset - 4U);
    encrypted_extensions[1] = (uint8_t)((((uint32_t)handshake_len) >> 16U) & 0xFFU);
    encrypted_extensions[2] = (uint8_t)((((uint32_t)handshake_len) >> 8U) & 0xFFU);
    encrypted_extensions[3] = (uint8_t)(handshake_len & 0xFFU);
    
    {
        noxtls_return_t rc = tls13_send_handshake_message(ctx, encrypted_extensions, offset);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            if(encrypted_extensions != ctx->handshake_workspace) { NOXTLS_SECURE_FREE(encrypted_extensions, 512); } else if(ctx->handshake_workspace != NULL) { noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE)); }
                   else {
                       /* MISRA 15.7: no remaining alternative */
                   }
            return rc;
        }
    }
    (void)tls13_append_handshake_message(ctx, encrypted_extensions, offset);
    if(encrypted_extensions != ctx->handshake_workspace) { NOXTLS_SECURE_FREE(encrypted_extensions, 512); } else if(ctx->handshake_workspace != NULL) { noxtls_secure_zero((ctx->handshake_workspace), (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE)); }
           else {
               /* MISRA 15.7: no remaining alternative */
           }
    return NOXTLS_RETURN_SUCCESS;
}

/** signature_algorithms sent in the server CertificateRequest (and accepted in client CertificateVerify). */
static const uint16_t s_tls13_cert_req_sigalgs[] = {
    TLS_SIGSCHEME_ED25519,
    TLS_SIGSCHEME_ED448,
    0x0603U, /* ecdsa_secp521r1_sha512 */
    TLS_SIGSCHEME_ECDSA_SECP384R1_SHA384,
    TLS_SIGSCHEME_ECDSA_SECP256R1_SHA256,
    0x0303U, /* ecdsa_sha224 */
    0x0203U, /* ecdsa_sha1 */
    0x0806U, /* rsa_pss_rsae_sha512 */
    0x080BU, /* rsa_pss_pss_sha512 */
    0x0805U, /* rsa_pss_rsae_sha384 */
    0x080AU, /* rsa_pss_pss_sha384 */
    TLS_SIGSCHEME_RSA_PSS_RSAE_SHA256,
    0x0809U, /* rsa_pss_pss_sha256 */
    0x0601U, /* rsa_pkcs1_sha512 */
    0x0501U, /* rsa_pkcs1_sha384 */
    0x0401U, /* rsa_pkcs1_sha256 */
    0x0301U, /* rsa_pkcs1_sha224 */
    0x0201U, /* rsa_pkcs1_sha1 */
#if NOXTLS_FEATURE_ML_DSA
    TLS_SIGSCHEME_MLDSA44,
    TLS_SIGSCHEME_MLDSA65,
    TLS_SIGSCHEME_MLDSA87,
#endif
#if NOXTLS_FEATURE_SLH_DSA
    TLS_SIGSCHEME_SLHDSA_SHA2_128S,
    TLS_SIGSCHEME_SLHDSA_SHA2_128F,
    TLS_SIGSCHEME_SLHDSA_SHA2_192S,
    TLS_SIGSCHEME_SLHDSA_SHA2_192F,
    TLS_SIGSCHEME_SLHDSA_SHA2_256S,
    TLS_SIGSCHEME_SLHDSA_SHA2_256F,
    TLS_SIGSCHEME_SLHDSA_SHAKE_128S,
    TLS_SIGSCHEME_SLHDSA_SHAKE_128F,
    TLS_SIGSCHEME_SLHDSA_SHAKE_192S,
    TLS_SIGSCHEME_SLHDSA_SHAKE_192F,
    TLS_SIGSCHEME_SLHDSA_SHAKE_256S,
    TLS_SIGSCHEME_SLHDSA_SHAKE_256F,
#endif
};

/**
 * @brief Check that a client CertificateVerify scheme was requested in our CertificateRequest
 *
 * RFC 8446 section 4.4.3: the scheme must be one of those listed in the CertificateRequest
 * signature_algorithms extension (filtered by availability, as sent).
 *
 * @param[in] sig_scheme Scheme from the client CertificateVerify.
 * @return 1 if the scheme was requested, 0 otherwise.
 */
static NOXTLS_UNUSED_ATTR int tls13_server_requested_signature_scheme(uint16_t sig_scheme)
{
    uint32_t i = 0U;
    int found = 0;

#if NOXTLS_TLS_ALGORITHM_FILTER
    if(noxtls_tls_signature_scheme_is_available(sig_scheme) == 0) {
        return 0;
    }
#endif
    for(i = 0U; i < (uint32_t)(sizeof(s_tls13_cert_req_sigalgs) / sizeof(s_tls13_cert_req_sigalgs[0])); i += 1U) {
        if(s_tls13_cert_req_sigalgs[i] == sig_scheme) {
            found = 1;
        }
    }
    return found;
}

/**
 * @brief Server: send CertificateRequest to solicit a client certificate (mutual TLS).
 * @param[in,out] ctx Server context with `request_client_auth` or `require_client_auth` set.
 * @return `NOXTLS_RETURN_SUCCESS` on success; send or encoding error otherwise.
 */
noxtls_return_t noxtls_tls13_send_certificate_request(tls13_context_t *ctx)
{
    uint8_t cert_req[128];
    uint32_t offset = 0U;
    uint32_t sigalgs_len = (uint32_t)(sizeof(s_tls13_cert_req_sigalgs));
    uint32_t i = 0U;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->base.base.role != TLS_ROLE_SERVER) {
        return NOXTLS_RETURN_FAILED;
    }
#if NOXTLS_TLS_ALGORITHM_FILTER
    if(tls13_cnsa2_strict(ctx) == 0) {
        sigalgs_len = 0U;
        for(i = 0U; i < (uint32_t)(sizeof(s_tls13_cert_req_sigalgs) / sizeof(s_tls13_cert_req_sigalgs[0])); i += 1U) {
            if(noxtls_tls_signature_scheme_is_available(s_tls13_cert_req_sigalgs[i]) != 0) {
                sigalgs_len += 2U;
            }
        }
    }
#endif
    if(tls13_cnsa2_strict(ctx) != 0) {
        sigalgs_len = 2U;
    }
    /*
     * RFC 8446 4.3.2:
     * CertificateRequest includes certificate_request_context and extensions.
     * The signature_algorithms extension is required for certificate-based client auth.
     */
    cert_req[offset] = TLS_HANDSHAKE_CERTIFICATE_REQUEST;
    offset += 1U;
    cert_req[offset] = 0x00U;
    offset += 1U;
    cert_req[offset] = 0x00U;
    offset += 1U;
    cert_req[offset] = 0x00U; /* handshake len placeholder */
    offset += 1U;
    cert_req[offset] = 0x00U; /* certificate_request_context length 0 */
    offset += 1U;

    /*
     * extensions length:
     *   2 (ext type) + 2 (ext len) + 2 (sig list len) + N (sig list bytes)
     */
    {
        uint16_t ext_block_len = (uint16_t)(2U + 2U + 2U + sigalgs_len);
        cert_req[offset] = (uint8_t)(((uint32_t)(ext_block_len) >> 8U));
        offset += 1U;
        cert_req[offset] = (uint8_t)(ext_block_len & 0xFFU);
        offset += 1U;
    }

    /* extension type signature_algorithms (0x000d) */
    cert_req[offset] = 0x00U;
    offset += 1U;
    cert_req[offset] = (uint8_t)(TLS_EXTENSION_SIGNATURE_ALGORITHMS & 0xFFU);
    offset += 1U;
    cert_req[offset] = (uint8_t)(((uint32_t)(uint16_t)(2U + sigalgs_len)) >> 8U);
    offset += 1U;
    cert_req[offset] = (uint8_t)(((uint16_t)(2U + sigalgs_len)) & 0xFFU);
    offset += 1U;

    /* SignatureScheme vector length */
    cert_req[offset] = (uint8_t)(((uint32_t)(uint16_t)sigalgs_len) >> 8U);
    offset += 1U;
    cert_req[offset] = (uint8_t)(((uint16_t)sigalgs_len) & 0xFFU);
    offset += 1U;

    if(tls13_cnsa2_strict(ctx) != 0) {
        cert_req[offset] = (uint8_t)(TLS_SIGSCHEME_MLDSA87 >> 8U);
        offset += 1U;
        cert_req[offset] = (uint8_t)TLS_SIGSCHEME_MLDSA87;
        offset += 1U;
    } else {
    for(i = 0U; i < (uint32_t)(sizeof(s_tls13_cert_req_sigalgs) / sizeof(s_tls13_cert_req_sigalgs[0])); i += 1U) {
#if NOXTLS_TLS_ALGORITHM_FILTER
        if(noxtls_tls_signature_scheme_is_available(s_tls13_cert_req_sigalgs[i]) == 0) {
            continue;
        }
#endif
        cert_req[offset] = (uint8_t)(((uint32_t)s_tls13_cert_req_sigalgs[(uint32_t)i]) >> 8U);
        offset += 1U;
        cert_req[offset] = (uint8_t)(s_tls13_cert_req_sigalgs[i] & 0xFFU);
        offset += 1U;
    }
    }

    {
        uint32_t hs_len = (uint32_t)(offset - 4U);
        cert_req[1] = (uint8_t)(((uint32_t)hs_len) >> 16U);
        cert_req[2] = (uint8_t)(((uint32_t)hs_len) >> 8U);
        cert_req[3] = (uint8_t)(hs_len & 0xFFU);
    }

    {
        noxtls_return_t rc = tls13_send_handshake_message(ctx, cert_req, offset);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }
    (void)tls13_append_handshake_message(ctx, cert_req, offset);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Server: append one CertificateEntry (RFC 8446 Section 4.4.2: 24-bit length, DER,
 *        empty extensions) at @p *offset of @p msg.
 * @internal
 */
static void tls13_put_certificate_entry(uint8_t *msg, uint32_t *offset, const uint8_t *der, uint32_t der_len)
{
    uint32_t o = *offset;

    msg[o] = (uint8_t)((der_len >> 16U) & 0xFFU);
    msg[o + 1U] = (uint8_t)((der_len >> 8U) & 0xFFU);
    msg[o + 2U] = (uint8_t)(der_len & 0xFFU);
    o += 3U;
    noxtls_copy_u8(&msg[o], (size_t)der_len, der, (size_t)der_len);
    o += der_len;
    msg[o] = 0x00U;
    msg[o + 1U] = 0x00U;
    *offset = o + 2U;
}

/**
 * @brief Server: send Certificate message from the configured server chain.
 *
 * The message is built in the handshake workspace when it fits, otherwise in a buffer
 * of its own size (a chain above TLS_HANDSHAKE_WORKSPACE_SIZE, for example four 1 to 2 KB
 * certificates; in static memory it comes from the handshake arena, whose budget holds
 * a Certificate message of NOXTLS_STATIC_CERT_MSG_MAX).
 * @param[in,out] ctx Server context with server certificate configured.
 * @return `NOXTLS_RETURN_SUCCESS` on success; error if no certificate or send failure.
 */
noxtls_return_t noxtls_tls13_send_certificate(tls13_context_t *ctx)
{
    uint32_t cert_list_len = 0U;
    uint32_t msg_len = 0U;
    uint32_t offset = 0U;
    uint32_t i = 0U;
    uint8_t *certificate = NULL;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->base.base.role != TLS_ROLE_SERVER) {
        return NOXTLS_RETURN_FAILED;
    }
    if((ctx->server_cert == NULL) || (ctx->server_cert_len == 0U) ||
       (ctx->server_cert_len > (uint32_t)TLS_MAX_HANDSHAKE_SIZE)) {
        return NOXTLS_RETURN_FAILED;
    }
    ctx->cnsa2_local_cert_valid = 0U;
#if NOXTLS_FEATURE_ML_DSA
    if(tls13_cnsa2_enabled(ctx) != 0) {
        int chain_ok = ((ctx->server_cert_use_mldsa != 0U) &&
                        (ctx->hs->server_private_mldsa_param == NOXTLS_MLDSA_87)) ? 1 : 0;
        if(chain_ok != 0) {
            chain_ok = (tls13_cnsa2_check_local_chain(ctx->server_cert, ctx->server_cert_len,
                                                      ctx->server_cert_chain, ctx->server_cert_chain_len,
                                                      ctx->server_cert_chain_count, X509_EKU_SERVER_AUTH) == NOXTLS_RETURN_SUCCESS) ? 1 : 0;
        }
        if(chain_ok != 0) {
            ctx->cnsa2_local_cert_valid = 1U;
        } else if(tls13_cnsa2_strict(ctx) != 0) {
            return NOXTLS_RETURN_CERT_VERIFY_FAILED;
        } else {
            /* MISRA 15.7: non-strict mode leaves cnsa2_local_cert_valid clear */
        }
    }
#else
    if(tls13_cnsa2_strict(ctx) != 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
#endif
    if((ctx->server_cert_chain_count > 0U) &&
       ((ctx->server_cert_chain == NULL) || (ctx->server_cert_chain_len == NULL))) {
        return NOXTLS_RETURN_FAILED;
    }
    /* certificate_list: leaf + intermediates, each 3-byte length + DER + 2-byte extensions. */
    cert_list_len = ctx->server_cert_len + 5U;
    for(i = 0U; i < ctx->server_cert_chain_count; i += 1U) {
        uint32_t chain_len = ctx->server_cert_chain_len[i];
        if((ctx->server_cert_chain[i] == NULL) || (chain_len == 0U) ||
           (chain_len > ((uint32_t)TLS_MAX_HANDSHAKE_SIZE - cert_list_len))) {
            return NOXTLS_RETURN_FAILED;
        }
        cert_list_len += 5U + chain_len;
    }
    /* Header (4) + empty certificate_request_context (1) + list length (3). */
    if(cert_list_len > ((uint32_t)TLS_MAX_HANDSHAKE_SIZE - 8U)) {
        return NOXTLS_RETURN_FAILED;
    }
    msg_len = 8U + cert_list_len;
    if((ctx->handshake_workspace != NULL) && (msg_len <= (uint32_t)TLS_HANDSHAKE_WORKSPACE_SIZE)) {
        certificate = ctx->handshake_workspace;
    } else {
        certificate = (uint8_t *)NOXTLS_MALLOC(msg_len);
        if(certificate == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
    }

    certificate[0] = TLS_HANDSHAKE_CERTIFICATE;
    certificate[1] = (uint8_t)(((msg_len - 4U) >> 16U) & 0xFFU);
    certificate[2] = (uint8_t)(((msg_len - 4U) >> 8U) & 0xFFU);
    certificate[3] = (uint8_t)((msg_len - 4U) & 0xFFU);
    certificate[4] = 0x00U; /* certificate_request_context: empty for a server */
    certificate[5] = (uint8_t)((cert_list_len >> 16U) & 0xFFU);
    certificate[6] = (uint8_t)((cert_list_len >> 8U) & 0xFFU);
    certificate[7] = (uint8_t)(cert_list_len & 0xFFU);
    offset = 8U;
    tls13_put_certificate_entry(certificate, &offset, ctx->server_cert, ctx->server_cert_len);
    for(i = 0U; i < ctx->server_cert_chain_count; i += 1U) {
        tls13_put_certificate_entry(certificate, &offset, ctx->server_cert_chain[i], ctx->server_cert_chain_len[i]);
    }

    rc = tls13_send_handshake_message(ctx, certificate, offset);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        (void)tls13_append_handshake_message(ctx, certificate, offset);
    }
    if(certificate == ctx->handshake_workspace) {
        noxtls_secure_zero(ctx->handshake_workspace, (size_t)TLS_HANDSHAKE_WORKSPACE_SIZE);
    } else {
        NOXTLS_SECURE_FREE(certificate, msg_len);
    }
    return rc;
}

/**
 * @brief Server: sign the handshake transcript and send CertificateVerify.
 * @param[in,out] ctx Server context with server private key for the selected certificate.
 * @return `NOXTLS_RETURN_SUCCESS` on success; signing or send error otherwise.
 */
noxtls_return_t noxtls_tls13_send_certificate_verify(tls13_context_t *ctx)
{
    tls13_cv_msg_buf_t cv_msg;
    uint32_t offset = 0U;
    static const uint8_t ctx_str[] = "TLS 1.3, server CertificateVerify";
    uint8_t to_sign[TLS13_CV_PAD_LEN + sizeof(ctx_str) + TLS13_CV_TRANSCRIPT_HASH_MAX_LEN];
    uint32_t to_sign_len = (uint32_t)sizeof(to_sign);
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint32_t signature_len = 0U;
    uint16_t selected_sig_scheme = 0U;
    uint64_t stage_t0 = 0U;

    noxtls_secure_zero(&cv_msg, sizeof(cv_msg));

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->base.base.role != TLS_ROLE_SERVER) {
        return NOXTLS_RETURN_FAILED;
    }
    if((tls13_server_has_rsa_signer(ctx) == 0) &&
       (ctx->server_private_ecdsa == NULL) &&
       (ctx->server_cert_use_ed25519 == 0U) &&
       (ctx->server_cert_use_ed448 == 0U) &&
       (ctx->server_cert_use_mldsa == 0U) &&
       (ctx->server_cert_use_slhdsa == 0U)) {
        return NOXTLS_RETURN_FAILED;
    }

    /* Pick SignatureScheme before building Transcript-Hash (RFC 8446 §4.4.3). */
    if(ctx->server_cert_use_mldsa != 0U) {
#if NOXTLS_FEATURE_ML_DSA
        selected_sig_scheme = tls13_mldsa_param_to_sig_scheme(ctx->hs->server_private_mldsa_param);
#else
        return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    } else if(ctx->server_cert_use_slhdsa != 0U) {
#if NOXTLS_FEATURE_SLH_DSA
        selected_sig_scheme = tls13_slhdsa_param_to_sig_scheme(ctx->hs->server_private_slhdsa_param);
        if(selected_sig_scheme == 0U ||
           (tls13_client_supports_signature_scheme(ctx, selected_sig_scheme) == 0)) 
        {
            return NOXTLS_RETURN_FAILED;
        }
#else
        return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    } else {
        /* MISRA 15.7: final else path */
        selected_sig_scheme = tls13_select_server_certificate_sig_scheme(ctx);
        if(selected_sig_scheme == 0U) {
            return NOXTLS_RETURN_FAILED;
        }
        if((tls13_client_supports_signature_scheme(ctx, selected_sig_scheme) == 0)) 
        {
            return NOXTLS_RETURN_FAILED;
        }
    }

    if((tls13_cnsa2_strict(ctx) != 0) && (selected_sig_scheme != TLS_SIGSCHEME_MLDSA87)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    rc = tls13_cv_msg_buf_init(&cv_msg, selected_sig_scheme);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    signature_len = cv_msg.cap - 8U;

    stage_t0 = tls13_profile_now_us();
    rc = tls13_build_certificate_verify_tosign(ctx, selected_sig_scheme, ctx_str,
                                             (uint32_t)(sizeof(ctx_str) - 1U),
                                             to_sign, &to_sign_len);
    TLS13_ACCEPT_TIMING(ctx, send_certificate_verify_build_tosign_us, tls13_profile_elapsed_us(stage_t0));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        tls13_cv_msg_buf_free(&cv_msg);
        return rc;
    }

    cv_msg.buf[offset] = TLS_HANDSHAKE_CERTIFICATE_VERIFY;
    offset += 1U;
    cv_msg.buf[offset] = 0x00U;
    offset += 1U;
    cv_msg.buf[offset] = 0x00U;
    offset += 1U;
    cv_msg.buf[offset] = 0x00U;
    offset += 1U;
    /* NOLINTNEXTLINE(bugprone-branch-clone): branch shape is intentionally parallel across signature algorithms. */
    stage_t0 = tls13_profile_now_us();
    if(ctx->server_cert_use_mldsa != 0U) {
#if NOXTLS_FEATURE_ML_DSA
        rc = noxtls_mldsa_sign(ctx->hs->server_private_mldsa_param, ctx->hs->server_private_mldsa,
                               to_sign, to_sign_len, &cv_msg.buf[8], &signature_len);
#else
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
        tls13_cv_msg_buf_free(&cv_msg);
            return rc;
#endif
    } else if(ctx->server_cert_use_slhdsa != 0U) {
#if NOXTLS_FEATURE_SLH_DSA
        rc = noxtls_slhdsa_sign(ctx->hs->server_private_slhdsa_param,
                                ctx->hs->server_private_slhdsa,
                                to_sign,
                                to_sign_len,
                                &cv_msg.buf[8],
                                &signature_len);
#else
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
        tls13_cv_msg_buf_free(&cv_msg);
            return rc;
#endif
    } else {
        if(ctx->server_private_ecdsa != NULL) {
#if NOXTLS_FEATURE_ECDSA
            const ecc_key_t *eckey = (const ecc_key_t *)ctx->server_private_ecdsa;
            uint32_t coord_size = (uint32_t)((eckey->curve != NULL) ? eckey->curve->size : 32U);
            noxtls_hash_algos_t verify_hash = NOXTLS_HASH_SHA_256;
            ecdsa_signature_t sig;
            uint32_t der_len = 0U;

            if((tls13_ecdsa_sig_scheme_to_hash(selected_sig_scheme, &verify_hash) == 0)) {
                rc = NOXTLS_RETURN_INVALID_ALGORITHM;
                tls13_cv_msg_buf_free(&cv_msg);
            return rc;
            }
            rc = noxtls_ecdsa_signature_init(&sig, coord_size);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                tls13_cv_msg_buf_free(&cv_msg);
            return rc;
            }
            rc = noxtls_ecdsa_sign(eckey, to_sign, to_sign_len, &sig, verify_hash);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_debug_printf((const uint8_t *)"[TLS_DEBUG] certificate_verify: ecdsa_sign failed rc=%d\n", (int)rc);
                (void)noxtls_ecdsa_signature_free(&sig);
                tls13_cv_msg_buf_free(&cv_msg);
            return rc;
            }
            TLS13_ACCEPT_TIMING(ctx, send_certificate_verify_sign_us, tls13_profile_elapsed_us(stage_t0));
            stage_t0 = tls13_profile_now_us();
            der_len = tls13_ecdsa_signature_to_der(&sig, &cv_msg.buf[8], cv_msg.cap - 8U);
            (void)noxtls_ecdsa_signature_free(&sig);
            TLS13_ACCEPT_TIMING(ctx, send_certificate_verify_der_encode_us, tls13_profile_elapsed_us(stage_t0));
            if(der_len == 0U) {
                rc = NOXTLS_RETURN_FAILED;
                tls13_cv_msg_buf_free(&cv_msg);
            return rc;
            }
            signature_len = der_len;
#else
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
            tls13_cv_msg_buf_free(&cv_msg);
            return rc;
#endif
        } else if(ctx->server_cert_use_ed25519 != 0U) {
#if NOXTLS_FEATURE_ED25519
            if(selected_sig_scheme != TLS_SIGSCHEME_ED25519) {
                rc = NOXTLS_RETURN_FAILED;
                tls13_cv_msg_buf_free(&cv_msg);
            return rc;
            }
            rc = noxtls_ed25519_sign(ctx->hs->server_private_ed25519, to_sign, to_sign_len, &cv_msg.buf[8]);
            signature_len = 64U;
#else
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
            tls13_cv_msg_buf_free(&cv_msg);
            return rc;
#endif
        } else if(ctx->server_cert_use_ed448 != 0U) {
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
            if(selected_sig_scheme != TLS_SIGSCHEME_ED448) {
                rc = NOXTLS_RETURN_FAILED;
                tls13_cv_msg_buf_free(&cv_msg);
            return rc;
            }
            rc = noxtls_ed448_sign(ctx->hs->server_private_ed448, to_sign, to_sign_len, &cv_msg.buf[8]);
            signature_len = 114U;
#else
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
            tls13_cv_msg_buf_free(&cv_msg);
            return rc;
#endif
        } else if(tls13_server_has_rsa_signer(ctx) != 0) {
#if NOXTLS_FEATURE_RSA
            noxtls_hash_algos_t rsa_hash = NOXTLS_HASH_SHA_256;
            if((selected_sig_scheme == 0x0805u) || (selected_sig_scheme == 0x080Au)) {
                rsa_hash = NOXTLS_HASH_SHA_384;
            } else if((selected_sig_scheme == 0x0806u) || (selected_sig_scheme == 0x080Bu)) {
                rsa_hash = NOXTLS_HASH_SHA_512;
            } else if((selected_sig_scheme == TLS_SIGSCHEME_RSA_PSS_RSAE_SHA256) ||
                      (selected_sig_scheme == 0x0809u)) {
                rsa_hash = NOXTLS_HASH_SHA_256;
            } else {
                /* MISRA 15.7: final else path */
                rc = NOXTLS_RETURN_NOT_SUPPORTED;
                tls13_cv_msg_buf_free(&cv_msg);
            return rc;
            }
            if(tls13_server_provider_key_registered(ctx) != 0) {
                /* Hardware/external key: sign through the provider, no software fallback. */
                rc = ctx->crypto_provider->ops->rsa_sign_pss(ctx->crypto_provider->ctx, ctx->server_private_key_handle,
                                                             to_sign, to_sign_len, &cv_msg.buf[8], &signature_len,
                                                             (noxtls_crypto_hash_algo_t)rsa_hash);
                if((rc == NOXTLS_RETURN_SUCCESS) && ((signature_len == 0U) || (signature_len > (cv_msg.cap - 8U)))) {
                    rc = NOXTLS_RETURN_FAILED;
                }
            } else {
                rc = noxtls_rsa_sign_pss((const rsa_key_t *)ctx->server_private_rsa, to_sign, to_sign_len,
                                         &cv_msg.buf[8], &signature_len, rsa_hash);
            }
#else
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
            tls13_cv_msg_buf_free(&cv_msg);
            return rc;
#endif
        } else {
            /* MISRA 15.7: final else path */
            rc = NOXTLS_RETURN_FAILED;
            tls13_cv_msg_buf_free(&cv_msg);
            return rc;
        }
    }
    if(ctx->server_private_ecdsa == NULL) {
        TLS13_ACCEPT_TIMING(ctx, send_certificate_verify_sign_us, tls13_profile_elapsed_us(stage_t0));
        TLS13_ACCEPT_TIMING(ctx, send_certificate_verify_der_encode_us, 0U);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        tls13_cv_msg_buf_free(&cv_msg);
            return rc;
    }
    cv_msg.buf[offset] = (uint8_t)(((uint32_t)(selected_sig_scheme) >> 8U));
    offset += 1U;
    cv_msg.buf[offset] = (uint8_t)(selected_sig_scheme & 0xFFU);
    offset += 1U;
    cv_msg.buf[offset] = (uint8_t)((((uint32_t)signature_len) >> 8U) & 0xFFU);
    offset += 1U;
    cv_msg.buf[offset] = (uint8_t)(signature_len & 0xFFU);
    offset += 1U;
    offset += signature_len;
    {
        uint32_t handshake_len = (uint32_t)(offset - 4U);
        cv_msg.buf[1] = (uint8_t)((((uint32_t)handshake_len) >> 16U) & 0xFFU);
        cv_msg.buf[2] = (uint8_t)((((uint32_t)handshake_len) >> 8U) & 0xFFU);
        cv_msg.buf[3] = (uint8_t)(handshake_len & 0xFFU);
    }
    stage_t0 = tls13_profile_now_us();
    rc = tls13_send_handshake_message(ctx, cv_msg.buf, offset);
    TLS13_ACCEPT_TIMING(ctx, send_certificate_verify_record_send_us, tls13_profile_elapsed_us(stage_t0));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        tls13_cv_msg_buf_free(&cv_msg);
            return rc;
    }
    (void)tls13_append_handshake_message(ctx, cv_msg.buf, offset);
    if((tls13_cnsa2_enabled(ctx) != 0) && (selected_sig_scheme == TLS_SIGSCHEME_MLDSA87) &&
       (ctx->cnsa2_local_cert_valid != 0U)) {
        ctx->cnsa2_local_cv_valid = 1U;
    }
    rc = NOXTLS_RETURN_SUCCESS;

    tls13_cv_msg_buf_free(&cv_msg);
    return rc;
}

/**
 * @brief Server: send Finished and derive application traffic secrets.
 * @param[in,out] ctx Server context after CertificateVerify has been sent.
 * @return `NOXTLS_RETURN_SUCCESS` on success; Finished build, send, or key derivation error otherwise.
 */
noxtls_return_t noxtls_tls13_send_finished_server(tls13_context_t *ctx)
{
    uint8_t finished[64];
    uint32_t offset = 0U;
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    uint32_t hash_len = 0U;
    uint32_t key_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->base.base.role != TLS_ROLE_SERVER) {
        return NOXTLS_RETURN_FAILED;
    }
    rc = tls13_get_cipher_params(ctx->cipher_suite, &hash_algo, &hash_len, &key_len);
    if(rc != NOXTLS_RETURN_SUCCESS) { return rc; }
    {
        uint8_t transcript_hash[64];
        uint32_t transcript_len = (uint32_t)sizeof(transcript_hash);
        uint8_t finished_key[64];
        uint32_t verify_len = 0U;
        rc = tls13_transcript_hash(ctx, hash_algo, transcript_hash, &transcript_len);
        if(rc != NOXTLS_RETURN_SUCCESS) { return rc; }
        rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, ctx->hs->server_handshake_traffic_secret, hash_len,
                                    s_tls13_label_finished, (uint32_t)(sizeof(s_tls13_label_finished) - 1U), NULL, 0,
                                    finished_key, hash_len);
        if(rc != NOXTLS_RETURN_SUCCESS) { return rc; }
        verify_len = hash_len;
        {
            const uint8_t *data = transcript_hash;
            uint8_t *mac = &finished[4];
            rc = noxtls_hmac_compute(hash_algo, finished_key, hash_len, data, transcript_len,
                                     mac, &verify_len);
        }
        if(rc != NOXTLS_RETURN_SUCCESS) { return rc; }
        finished[offset] = TLS_HANDSHAKE_FINISHED;
        offset += 1U;
        finished[offset] = 0x00U;
        offset += 1U;
        finished[offset] = 0x00U;
        offset += 1U;
        finished[offset] = (uint8_t)verify_len;
        offset += 1U;
        offset += verify_len;
        /* RFC 5929: store first Finished verify_data for tls-unique (TLS 1.3 server sends first) */
        if((ctx->channel_binding_first_finished_len == 0U) && ((size_t)(verify_len) <= sizeof(ctx->channel_binding_first_finished))) {
            noxtls_copy_u8(ctx->channel_binding_first_finished, sizeof(ctx->channel_binding_first_finished), &finished[4], (size_t)verify_len);
            ctx->channel_binding_first_finished_len = verify_len;
        }
    }
    {
        rc = tls13_send_handshake_message(ctx, finished, offset);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }
    /* Server Finished is included in transcript after sending. */
    (void)tls13_append_handshake_message(ctx, finished, offset);
    return tls13_transcript_capture_app_hash(ctx);
}

/**
 * @brief Server: receive and parse the client Certificate message (mutual TLS).
 * @param[in,out] ctx Server context with `request_client_auth` enabled.
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_TLS_ALERT_CERTIFICATE_REQUIRED` if required but absent.
 */
static noxtls_return_t tls13_recv_client_certificate(tls13_context_t *ctx)
{
#if !NOXTLS_TLS13_PEER_CERTIFICATES
    /* PSK-only build: client authentication is never requested. */
    (void)ctx;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#else
    uint8_t *msg = NULL;
    uint32_t msg_len = 0U;
    uint32_t offset = 0U;
    uint8_t ctx_len = 0U;
    uint32_t cert_list_len = 0U;
    uint32_t cert_len = 0U;
    uint32_t cert_list_start = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->base.base.role != TLS_ROLE_SERVER) {
        return NOXTLS_RETURN_FAILED;
    }
    ctx->cnsa2_peer_cert_valid = 0U;
    rc = tls13_recv_handshake_message(ctx, &msg, &msg_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    if((msg_len == 4U) && (msg[0] == TLS_HANDSHAKE_END_OF_EARLY_DATA) &&
       (ctx->early_data_accepted != 0U) &&
       (ctx->end_of_early_data_appended == 0U)) {
        (void)tls13_append_handshake_message(ctx, msg, msg_len);
        (void)noxtls_free(msg);
        msg = NULL;
        msg_len = 0U;
        ctx->end_of_early_data_appended = 1U;
        rc = tls13_recv_handshake_message(ctx, &msg, &msg_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }
    if((msg_len < 4U) || (msg[0] != TLS_HANDSHAKE_CERTIFICATE)) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_FAILED;
    }
    (void)tls13_append_handshake_message(ctx, msg, msg_len);
    offset = 4U;
    if((offset + 1U) > msg_len) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_FAILED;
    }
    ctx_len = msg[offset];
    offset += 1U;
    if((offset + ((uint32_t)ctx_len + 3U)) > msg_len) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_FAILED;
    }
    /* RFC 8446 Section 4.4.2 (NX-B46): client Certificate MUST echo certificate_request_context. */
    int context_mismatch = (ctx_len != ctx->hs->cert_request_context_len) ? 1 : 0;
    if((context_mismatch == 0) && (ctx_len > 0U)) {
        context_mismatch = (noxtls_ct_equal(&msg[offset], ctx->hs->cert_request_context, (size_t)ctx_len) == 0) ? 1 : 0;
    }
    if(context_mismatch != 0) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }
    offset += ctx_len;
    cert_list_len = (uint32_t)(((uint32_t)msg[offset] << 16U) | ((uint32_t)msg[offset + 1U] << 8U) | (uint32_t)msg[offset + 2U]);
    offset += 3U;
    cert_list_start = offset;
    if((offset + cert_list_len) != msg_len) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
    }
    if(cert_list_len == 0U) {
        (void)noxtls_free(msg);
        if(tls13_cnsa2_strict(ctx) != 0) {
            tls13_send_fatal_alert(ctx, TLS_ALERT_CERTIFICATE_REQUIRED);
            ctx->peer_alert_received = 1U;
            ctx->base.base.state = TLS_STATE_CLOSED;
            return NOXTLS_RETURN_CERT_VERIFY_FAILED;
        }
        return NOXTLS_RETURN_SUCCESS;  /* Client sent no certificate */
    }
    if(cert_list_len < 3U) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_FAILED;
    }
    cert_len = (uint32_t)(((uint32_t)msg[offset] << 16U) | ((uint32_t)msg[offset + 1U] << 8U) | (uint32_t)msg[offset + 2U]);
    offset += 3U;
    if((cert_len == 0U) || ((offset + cert_len) > msg_len)) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_FAILED;
    }
    /* The parsed client leaf borrows ctx->client_cert: release it before the DER. */
    tls13_release_peer_cert_parsed(ctx, 1);
    if(ctx->client_cert != NULL) {
        (void)noxtls_free(ctx->client_cert);
        ctx->client_cert = NULL;
    }
    ctx->client_cert_len = 0U;
    ctx->client_cert = tls13_conn_malloc(ctx, cert_len);
    if(ctx->client_cert == NULL) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_FAILED;
    }
    noxtls_copy_u8(ctx->client_cert, (size_t)cert_len, &msg[offset], (size_t)cert_len);
    ctx->client_cert_len = cert_len;
    offset += cert_len;
    if((offset + 2U) > msg_len) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_FAILED;
    }
    {
        uint16_t leaf_ext_len = (uint16_t)(((uint16_t)msg[offset] << 8U) | (uint16_t)msg[offset + 1U]);
        offset += 2U;
        if((offset + leaf_ext_len) > msg_len) {
            (void)noxtls_free(msg);
            return NOXTLS_RETURN_FAILED;
        }
        offset += leaf_ext_len;
    }
    {
        x509_certificate_t *parsed = (x509_certificate_t*)NOXTLS_MALLOC(sizeof(x509_certificate_t));
        if(parsed != NULL) {
            x509_certificate_chain_t presented_chain;
            uint32_t cert_list_end = (uint32_t)(cert_list_start + cert_list_len);
            noxtls_return_t parse_rc = NOXTLS_RETURN_FAILED;
            (void)noxtls_x509_certificate_chain_init(&presented_chain);  /* allocates nothing */
            (void)noxtls_x509_certificate_init(parsed);
            /* The leaf borrows ctx->client_cert (kept for the connection): no second DER copy. */
            parse_rc = noxtls_x509_certificate_parse_der_nocopy(parsed, ctx->client_cert, ctx->client_cert_len);
            if(parse_rc == NOXTLS_RETURN_SUCCESS) {
                rc = NOXTLS_RETURN_SUCCESS;
                /* Intermediates: borrow-mode chain slots over msg (released before msg). */
                while((rc == NOXTLS_RETURN_SUCCESS) && ((offset + 3U) <= cert_list_end)) {
                    uint32_t issuer_len = ((uint32_t)msg[offset] << 16U) |
                                          ((uint32_t)msg[offset + 1U] << 8U) |
                                          (uint32_t)msg[offset + 2U];
                    uint16_t issuer_ext_len = 0U;
                    offset += 3U;
                    if((issuer_len == 0U) || ((offset + (issuer_len + 2U)) > cert_list_end)) {
                        rc = NOXTLS_RETURN_FAILED;
#if NOXTLS_CONFIG_STATIC_MEMORY
                    } else if(TLS13_STATIC_CHAIN_FULL(&presented_chain) != 0) {
                        /* Static memory: leaf + intermediates <= NOXTLS_STATIC_CERT_CHAIN_DEPTH_MAX. */
                        rc = NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
#endif
                    } else {
                        rc = noxtls_x509_certificate_chain_add_presented_der_nocopy(&presented_chain,
                                                                                    &msg[offset], issuer_len);
                    }
                    if(rc == NOXTLS_RETURN_SUCCESS) {
                        offset += issuer_len;
                        issuer_ext_len = ((uint16_t)msg[offset] << 8U) | (uint16_t)msg[offset + 1U];
                        offset += 2U;
                        if((offset + issuer_ext_len) > cert_list_end) {
                            rc = NOXTLS_RETURN_FAILED;
                        } else {
                            offset += issuer_ext_len;
                        }
                    }
                }
                if((rc == NOXTLS_RETURN_SUCCESS) && (offset != cert_list_end)) {
                    rc = NOXTLS_RETURN_FAILED;
                }
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_x509_certificate_chain_free(&presented_chain);
                    (void)noxtls_x509_certificate_free(parsed);
                    (void)noxtls_free(parsed);
                    (void)noxtls_free(msg);
                    return rc;
                }
                /*
                 * Proof of possession is checked by CertificateVerify; the chain is checked here.
                 * An explicit per-context policy never falls back to the global store; without
                 * one the global store is used, and when it is empty the handshake fails
                 * (an unconfigured or failed trust-store load must not accept any client).
                 * Only an explicit opt-out skips the chain check.
                 */
                if(tls13_cnsa2_strict(ctx) != 0) {
                    if(ctx->client_chain_verify_disabled != 0U) {
                        rc = NOXTLS_RETURN_CERT_VERIFY_FAILED;
                    } else {
                        rc = tls13_cnsa2_verify_peer_policy(parsed, &presented_chain,
                                                            ctx->client_verify_policy, ctx->verify_crl,
                                                            X509_EKU_CLIENT_AUTH);
                        if(rc == NOXTLS_RETURN_SUCCESS) {
                            ctx->cnsa2_peer_cert_valid = 1U;
                        }
                    }
                } else if(ctx->client_chain_verify_disabled != 0U) {
                    rc = NOXTLS_RETURN_SUCCESS;
                } else if(ctx->client_verify_policy != NULL) {
                    noxtls_x509_verify_policy_t effective = *ctx->client_verify_policy;
                    if((effective.required_eku != 0U) &&
                       (effective.required_eku != X509_EKU_CLIENT_AUTH)) {
                        rc = NOXTLS_RETURN_INVALID_PARAM;
                    } else {
                        /* A TLS client identity must permit id-kp-clientAuth. */
                        effective.required_eku = X509_EKU_CLIENT_AUTH;
                        if(effective.crl == NULL) {
                            effective.crl = ctx->verify_crl;
                        }
                        rc = noxtls_x509_verify_cert_with_policy(parsed, &presented_chain,
                                                                 &effective, NULL);
                    }
                } else {
                    /* Fails closed (NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED class) with no anchors. */
                    rc = noxtls_x509_verify_client_cert_trust_ex(parsed, &presented_chain,
                                                                 ctx->verify_crl, NULL);
                }
                if((rc == NOXTLS_RETURN_SUCCESS) && (tls13_cnsa2_enabled(ctx) != 0) &&
                   (tls13_cnsa2_strict(ctx) == 0) && (ctx->client_chain_verify_disabled == 0U) &&
                   (ctx->client_verify_policy != NULL)) {
                    if(tls13_cnsa2_verify_peer_policy(parsed, &presented_chain,
                                                      ctx->client_verify_policy, ctx->verify_crl,
                                                      X509_EKU_CLIENT_AUTH) == NOXTLS_RETURN_SUCCESS) {
                        ctx->cnsa2_peer_cert_valid = 1U;
                    }
                }
                if(ctx->force_cert_verify_fail != 0U) {
                    rc = NOXTLS_RETURN_CERT_VERIFY_FAILED;
                }
                (void)noxtls_x509_certificate_chain_free(&presented_chain);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_x509_certificate_free(parsed);
                    (void)noxtls_free(parsed);
                    (void)noxtls_free(msg);
                    return rc;
                }
                ctx->client_cert_parsed = parsed;
            } else {
                (void)noxtls_x509_certificate_free(parsed);
                (void)noxtls_free(parsed);
                (void)noxtls_free(msg);
                return parse_rc;
            }
        } else {
            /* MISRA 15.7: final else path */
            (void)noxtls_free(msg);
            return NOXTLS_RETURN_FAILED;
        }
    }
    (void)noxtls_free(msg);
    return NOXTLS_RETURN_SUCCESS;
#endif
}

/**
 * @brief Server: receive client CertificateVerify and verify the signature over the transcript.
 * @param[in,out] ctx Server context with client certificate loaded (may be empty for optional auth).
 * @return `NOXTLS_RETURN_SUCCESS` on valid signature; verification or I/O error otherwise.
 */
static noxtls_return_t tls13_recv_client_certificate_verify(tls13_context_t *ctx)
{
#if !NOXTLS_TLS13_PEER_CERTIFICATES
    /* PSK-only build: client authentication is never requested. */
    (void)ctx;
    return NOXTLS_RETURN_NOT_SUPPORTED;
#else
    static const uint8_t ctx_str[] = "TLS 1.3, client CertificateVerify";
    uint8_t *msg = NULL;
    uint32_t msg_len = 0U;
    /* sizeof(ctx_str) covers the context string plus its 0x00 separator. */
    uint8_t to_verify[TLS13_CV_PAD_LEN + sizeof(ctx_str) + TLS13_CV_TRANSCRIPT_HASH_MAX_LEN];
    uint32_t to_verify_len = (uint32_t)sizeof(to_verify);
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint16_t sig_scheme = 0U;
    uint16_t sig_len = 0U;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if((ctx->base.base.role != TLS_ROLE_SERVER) || (ctx->client_cert_parsed == NULL)) {
        return NOXTLS_RETURN_FAILED;
    }
    ctx->cnsa2_peer_cv_valid = 0U;
    rc = tls13_recv_handshake_message(ctx, &msg, &msg_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    if((msg_len < 8U) || (msg[0] != TLS_HANDSHAKE_CERTIFICATE_VERIFY)) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_FAILED;
    }

    sig_scheme = (uint16_t)((uint16_t)(((uint16_t)msg[4] << 8U) | (uint16_t)msg[5]));
    sig_len = (uint16_t)((uint16_t)(((uint16_t)msg[6] << 8U) | (uint16_t)msg[7]));
    if((tls13_cnsa2_strict(ctx) != 0) && (sig_scheme != TLS_SIGSCHEME_MLDSA87)) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }
    if((8U + (uint32_t)sig_len) != msg_len) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
    }
    /* RFC 8446 section 4.4.3: only schemes listed in our CertificateRequest are acceptable. */
    if(tls13_server_requested_signature_scheme(sig_scheme) == 0) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }
    /* RFC 5280 4.2.1.3: a Key Usage extension must allow digitalSignature for CertificateVerify. */
    if(tls13_cert_allows_handshake_signature((const x509_certificate_t *)ctx->client_cert_parsed) == 0) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_CERT_VERIFY_FAILED;
    }
    rc = tls13_build_certificate_verify_tosign(ctx, sig_scheme, ctx_str,
                                             (uint32_t)(sizeof(ctx_str) - 1U),
                                             to_verify, &to_verify_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_free(msg);
        return rc;
    }

    {
        x509_certificate_t *cert = (x509_certificate_t *)ctx->client_cert_parsed;

        if((sig_scheme == TLS_SIGSCHEME_RSA_PSS_RSAE_SHA256) ||
           (sig_scheme == 0x0805U) || (/* rsa_pss_rsae_sha384 */
           sig_scheme == 0x0806U)) { /* rsa_pss_rsae_sha512 */
#if NOXTLS_FEATURE_RSA
            if((cert->rsa_modulus == NULL) || (cert->rsa_exponent == NULL)) {
                (void)noxtls_free(msg);
                return NOXTLS_RETURN_FAILED;
            }
            {
                uint32_t mod_len = 0U;
                uint32_t exp_len = 0U;
                const uint8_t *mod_ptr = NULL;
                const uint8_t *exp_ptr = NULL;
                rsa_key_size_t key_size = RSA_2048_BIT;
                rsa_key_t rsa_key;
                noxtls_hash_algos_t verify_hash = NOXTLS_HASH_SHA_256;
                mod_ptr = cert->rsa_modulus;
                mod_len = cert->rsa_modulus_len;
                exp_ptr = cert->rsa_exponent;
                exp_len = cert->rsa_exponent_len;
                if((mod_len > 0U) && (mod_ptr[0] == 0x00U)) { mod_ptr = &mod_ptr[1]; mod_len--; }
                if((exp_len > 0U) && (exp_ptr[0] == 0x00U)) { exp_ptr = &exp_ptr[1]; exp_len--; }
                if(mod_len == 128U) { key_size = RSA_1024_BIT; }
                else if(mod_len == 256U) { key_size = RSA_2048_BIT; }
                else if(mod_len == 384U) { key_size = RSA_3072_BIT; }
                else if(mod_len == 512U) { key_size = RSA_4096_BIT; }
                else {
                    /* MISRA 15.7: final else path */
                    (void)noxtls_free(msg);
                    return NOXTLS_RETURN_FAILED;
                }
                if(sig_scheme == 0x0805U) {
                    verify_hash = NOXTLS_HASH_SHA_384;
                } else if(sig_scheme == 0x0806U) {
                    verify_hash = NOXTLS_HASH_SHA_512;
                }
                 else {
                     /* MISRA 15.7: no remaining alternative */
                 }
                /* Public key only: n and e at their significant length (no d/CRT buffers). */
                rc = noxtls_rsa_key_init_public(&rsa_key, key_size, mod_ptr, mod_len, exp_ptr, exp_len);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_free(msg);
                    return rc;
                }
                rc = noxtls_rsa_verify_pss(&rsa_key, to_verify, to_verify_len, &msg[8], sig_len, verify_hash);
                (void)noxtls_rsa_key_free(&rsa_key);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_free(msg);
                    return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
                }
            }
#else
            (void)cert;
            (void)noxtls_free(msg);
            return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
        } else if((sig_scheme == 0x081Au /* ecdsa_brainpoolP256r1tls13_sha256 */) ||
                  (sig_scheme == 0x081Bu /* ecdsa_brainpoolP384r1tls13_sha384 */) ||
                  (sig_scheme == 0x081Cu /* ecdsa_brainpoolP512r1tls13_sha512 */)) {
            /*
             * Brainpool TLS 1.3 CertificateVerify schemes are not enabled.
             * Do not verify them as secp256r1/secp384r1/secp521r1 lookalikes
             * (tlsfuzzer test_tls13_ecdsa_in_certificate_verify refuse probes).
             */
            (void)noxtls_free(msg);
            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        } else if((sig_scheme == TLS_SIGSCHEME_ECDSA_SECP256R1_SHA256) ||
                  (sig_scheme == TLS_SIGSCHEME_ECDSA_SECP384R1_SHA384) ||
                  (sig_scheme == 0x0603U /* ecdsa_secp521r1_sha512 */)) {
#if NOXTLS_FEATURE_ECDSA
            if((cert->ecc_public_key == NULL) || (cert->ecc_public_key_len == 0U)) {
                (void)noxtls_free(msg);
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            {
                void *pubkey = NULL;
                uint32_t key_type = 0U;
                ecc_key_t *ecc_key;
                ecdsa_signature_t ecdsa_sig;
                uint32_t coord_size = 0U;
                noxtls_hash_algos_t verify_hash = NOXTLS_HASH_SHA_256;
                if(sig_scheme == TLS_SIGSCHEME_ECDSA_SECP256R1_SHA256) {
                    coord_size = 32U;
                    verify_hash = NOXTLS_HASH_SHA_256;
                } else if(sig_scheme == TLS_SIGSCHEME_ECDSA_SECP384R1_SHA384) {
                    coord_size = 48U;
                    verify_hash = NOXTLS_HASH_SHA_384;
                } else if(sig_scheme == 0x0603u) {
                    coord_size = 66u;
                    verify_hash = NOXTLS_HASH_SHA_512;
                } else {
                    /* MISRA 15.7: final else path */
                    (void)noxtls_free(msg);
                    return NOXTLS_RETURN_INVALID_PARAM;
                }

                if(sig_scheme == 0x0603U) {
                    coord_size = 66U;
                }

                rc = noxtls_x509_certificate_get_public_key(cert, &pubkey, &key_type);
                if((rc != NOXTLS_RETURN_SUCCESS) || (pubkey == NULL) || (key_type != 2U)) {
                    if(pubkey != NULL) { (void)noxtls_free(pubkey); }
                    (void)noxtls_free(msg);
                    return NOXTLS_RETURN_INVALID_PARAM;
                }
                ecc_key = (ecc_key_t *)pubkey;
                if((ecc_key->curve == NULL) || (ecc_key->curve->size != coord_size)) {
                    (void)noxtls_ecc_key_free(ecc_key);
                    (void)noxtls_free(ecc_key);
                    (void)noxtls_free(msg);
                    return NOXTLS_RETURN_INVALID_PARAM;
                }
                rc = noxtls_ecdsa_signature_init(&ecdsa_sig, coord_size);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_ecc_key_free(ecc_key);
                    (void)noxtls_free(ecc_key);
                    (void)noxtls_free(msg);
                    return rc;
                }
                rc = noxtls_ecdsa_signature_parse_der(&msg[8], (uint32_t)sig_len, &ecdsa_sig, coord_size);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_ecdsa_signature_free(&ecdsa_sig);
                    (void)noxtls_ecc_key_free(ecc_key);
                    (void)noxtls_free(ecc_key);
                    (void)noxtls_free(msg);
                    return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
                }
                rc = noxtls_ecdsa_verify(ecc_key, to_verify, to_verify_len, &ecdsa_sig, verify_hash);
                (void)noxtls_ecdsa_signature_free(&ecdsa_sig);
                (void)noxtls_ecc_key_free(ecc_key);
                (void)noxtls_free(ecc_key);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_free(msg);
                    return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
                }
            }
#else
            (void)noxtls_free(msg);
            return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
        } else if(sig_scheme == TLS_SIGSCHEME_ED25519) {
#if NOXTLS_FEATURE_ED25519
            if((cert->has_ed25519 == 0U) || (sig_len != 64U)) {
                (void)noxtls_free(msg);
                return NOXTLS_RETURN_FAILED;
            }
            rc = noxtls_ed25519_verify(cert->ed25519_public_key, to_verify, to_verify_len, &msg[8]);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_free(msg);
                return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
            }
#else
            (void)noxtls_free(msg);
            return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
#if NOXTLS_FEATURE_ED448 && NOXTLS_FEATURE_SHA3
        } else if(sig_scheme == TLS_SIGSCHEME_ED448) {
            if((cert->has_ed448 == 0U) || (sig_len != 114U)) {
                (void)noxtls_free(msg);
                return NOXTLS_RETURN_FAILED;
            }
            rc = noxtls_ed448_verify(cert->ed448_public_key, to_verify, to_verify_len, &msg[8]);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_free(msg);
                return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
            }
#endif
        } else if((sig_scheme == TLS_SIGSCHEME_MLDSA44) || (sig_scheme == TLS_SIGSCHEME_MLDSA65) || (sig_scheme == TLS_SIGSCHEME_MLDSA87)) {
#if NOXTLS_FEATURE_ML_DSA
            noxtls_mldsa_param_t p = (sig_scheme == TLS_SIGSCHEME_MLDSA44) ? NOXTLS_MLDSA_44 :
                                     (sig_scheme == TLS_SIGSCHEME_MLDSA65) ? NOXTLS_MLDSA_65 :
                                     NOXTLS_MLDSA_87;
            if((cert->has_mldsa == 0U) || (cert->mldsa_param != p)) {
                (void)noxtls_free(msg);
                return NOXTLS_RETURN_FAILED;
            }
            rc = noxtls_mldsa_verify(p, cert->mldsa_public_key, to_verify, to_verify_len, &msg[8], sig_len);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_free(msg);
                return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
            }
#else
            (void)noxtls_free(msg);
            return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
        } else if((sig_scheme >= TLS_SIGSCHEME_SLHDSA_SHA2_128S) &&
                  (sig_scheme <= TLS_SIGSCHEME_SLHDSA_SHAKE_256F)) {
#if NOXTLS_FEATURE_SLH_DSA
            noxtls_slhdsa_param_t p = NOXTLS_SLHDSA_NONE;

            rc = tls13_slhdsa_sig_scheme_to_param(sig_scheme, &p);
            if((rc != NOXTLS_RETURN_SUCCESS) || (cert->has_slhdsa == 0U) || (cert->slhdsa_param != p)) {
                (void)noxtls_free(msg);
                return NOXTLS_RETURN_FAILED;
            }
            rc = noxtls_slhdsa_verify(p, cert->slhdsa_public_key, to_verify, to_verify_len, &msg[8], sig_len);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_free(msg);
                return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
            }
#else
            (void)noxtls_free(msg);
            return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
        } else {
            /* MISRA 15.7: final else path */
            (void)noxtls_free(msg);
            return NOXTLS_RETURN_INVALID_PARAM;
        }
    }
    (void)tls13_append_handshake_message(ctx, msg, msg_len);
    if((tls13_cnsa2_enabled(ctx) != 0) && (sig_scheme == TLS_SIGSCHEME_MLDSA87) &&
       (ctx->cnsa2_peer_cert_valid != 0U)) {
        ctx->cnsa2_peer_cv_valid = 1U;
    }
    (void)noxtls_free(msg);
#if !NOXTLS_TLS_RETAIN_PEER_CERT
    /* Client leaf verified: keep only its DER (ctx->client_cert). */
    tls13_release_peer_cert_parsed(ctx, 1);
#endif
    return NOXTLS_RETURN_SUCCESS;
#endif
}

/**
 * @brief Server: receive client Finished, verify, and install application traffic keys.
 * @param[in,out] ctx Server context after server Finished has been sent.
 * @return `NOXTLS_RETURN_SUCCESS` when application keys are installed; verify or I/O error otherwise.
 */
noxtls_return_t noxtls_tls13_recv_finished_client(tls13_context_t *ctx)
{
    uint8_t *msg = NULL;
    uint32_t msg_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    
    if(ctx->base.base.role != TLS_ROLE_SERVER) {
        return NOXTLS_RETURN_FAILED;
    }
    
    rc = tls13_recv_handshake_message(ctx, &msg, &msg_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    /*
     * RFC 8446 4.5: when the server accepted 0-RTT (early_data in EncryptedExtensions) the
     * client sends EndOfEarlyData before its Finished; it is part of the transcript.
     */
    if((msg_len == 4U) && (msg[0] == TLS_HANDSHAKE_END_OF_EARLY_DATA) &&
       (ctx->early_data_accepted != 0U) &&
       (ctx->end_of_early_data_appended == 0U)) {
        (void)tls13_append_handshake_message(ctx, msg, msg_len);
        (void)noxtls_free(msg);
        msg = NULL;
        msg_len = 0U;
        ctx->end_of_early_data_appended = 1U;
        rc = tls13_recv_handshake_message(ctx, &msg, &msg_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }
    if((msg_len < 4U) || (msg[0] != TLS_HANDSHAKE_FINISHED)) {
        if(msg != NULL) { (void)noxtls_free(msg); }
        return NOXTLS_RETURN_BAD_DATA;
    }
    /* SECURITY (NX-B10): RFC 8446 Section 5.1 — Finished must end at a record boundary. */
    if((tls13_is_dtls(ctx) == 0) && (ctx->handshake_buffer_pos < ctx->handshake_buffer_len)) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_TLS_ERROR;
    }
    {
        noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
        uint32_t hash_len = 0U;
        uint32_t key_len = 0U;
        uint8_t transcript_hash[64];
        uint32_t transcript_len = (uint32_t)sizeof(transcript_hash);
        uint8_t finished_key[64];
        uint8_t verify_data[64];
        uint32_t verify_len = 0U;
        rc = tls13_get_cipher_params(ctx->cipher_suite, &hash_algo, &hash_len, &key_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(msg);
            return rc;
        }
        rc = tls13_transcript_hash(ctx, hash_algo, transcript_hash, &transcript_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(msg);
            return rc;
        }
        rc = tls13_ctx_hkdf_expand_label(ctx, hash_algo, ctx->hs->client_handshake_traffic_secret, hash_len,
                                     s_tls13_label_finished, (uint32_t)(sizeof(s_tls13_label_finished) - 1U), NULL, 0,
                                     finished_key, hash_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(finished_key, sizeof(finished_key));
            noxtls_secure_zero(transcript_hash, sizeof(transcript_hash));
            (void)noxtls_free(msg);
            return rc;
        }
        verify_len = hash_len;
        {
            const uint8_t *data = transcript_hash;
            uint8_t *mac = verify_data;
            rc = noxtls_hmac_compute(hash_algo, finished_key, hash_len, data, transcript_len,
                                     mac, &verify_len);
        }
        noxtls_secure_zero(finished_key, sizeof(finished_key));
        noxtls_secure_zero(transcript_hash, sizeof(transcript_hash));
        if(rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(verify_data, sizeof(verify_data));
            (void)noxtls_free(msg);
            return rc;
        }
        if(msg_len != (4U + verify_len)) {
            noxtls_secure_zero(verify_data, sizeof(verify_data));
            (void)noxtls_free(msg);
            return NOXTLS_RETURN_BAD_DATA;
        }
        if(noxtls_secret_memcmp(&msg[4], verify_data, (size_t)(verify_len)) != 0) {
            noxtls_secure_zero(verify_data, sizeof(verify_data));
            (void)noxtls_free(msg);
            return NOXTLS_RETURN_CERT_VERIFY_SIGNATURE_FAILED;
        }
        noxtls_secure_zero(verify_data, sizeof(verify_data));
    }
    (void)tls13_append_handshake_message(ctx, msg, msg_len);
    (void)noxtls_free(msg);
    /* The resumption secret needs the transcript through the client Finished. */
    return tls13_transcript_capture_resumption_secret(ctx);
}

/**
 * @brief Fold the ASCII character to lowercase
 *
 * @param[in] c The character to fold
 * @return The folded character
 */
static uint8_t tls13_sni_ascii_fold_lc(uint8_t c)
{
    if((c >= (uint8_t)'A') && (c <= (uint8_t)'Z')) {
        return (uint8_t)(c + 32U);
    }
    return c;
}

/**
 * @brief Check if the SNI is equal to the expected SNI
 *
 * @param[in] expect The expected SNI
 * @param[in] client The client SNI
 * @param[in] client_len The length of the client SNI
 * @return 1 if the SNI is equal to the expected SNI, 0 otherwise
 */
static int tls13_sni_eq_dns_case_insensitive(const uint8_t *expect, const uint8_t *client, uint16_t client_len)
{
    size_t elen = 0U;
    uint32_t i = 0U;

    if((expect == NULL) || (client == NULL) || (client_len == 0U)) {
        return 0;
    }
    elen = noxtls_u8_strlen(expect);
    if((elen == 0U) || (elen != (size_t)client_len)) {
        return 0;
    }
    for(i = 0U; i < (uint32_t)elen; i += 1U) {
        if(tls13_sni_ascii_fold_lc((uint8_t)expect[i]) != tls13_sni_ascii_fold_lc((uint8_t)client[i])) {
            return 0;
        }
    }
    return 1;
}

/**
 * @brief Server: maybe alert unrecognized SNI
 *
 * @param[in] ctx The context to maybe alert unrecognized SNI from
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context is NULL, or NOXTLS_RETURN_TLS_ERROR if the SNI is unrecognized
 */
static noxtls_return_t tls13_server_maybe_alert_unrecognized_sni(tls13_context_t *ctx)
{
    const uint8_t *exp = NULL;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->base.base.role != TLS_ROLE_SERVER) {
        return NOXTLS_RETURN_SUCCESS;
    }
    exp = ctx->server_expect_client_sni;
    if((exp == NULL) || (exp[0] == 0U)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if((ctx->hs->client_extensions.sni == NULL) ||
       (ctx->hs->client_extensions.sni->hostname == NULL) ||
       (ctx->hs->client_extensions.sni->name_len == 0U)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(tls13_sni_eq_dns_case_insensitive(exp,
                                         ctx->hs->client_extensions.sni->hostname,
                                         ctx->hs->client_extensions.sni->name_len) != 0) {
        return NOXTLS_RETURN_SUCCESS;
    }
    {
        uint8_t lvl = (uint8_t)((ctx->server_expect_sni_fatal != 0U) ? TLS_ALERT_LEVEL_FATAL : TLS_ALERT_LEVEL_WARNING);
        noxtls_return_t arc = noxtls_tls_send_alert(&ctx->base.base, lvl, TLS_ALERT_UNRECOGNIZED_NAME);
        if(arc != NOXTLS_RETURN_SUCCESS) {
            return arc;
        }
        if(ctx->server_expect_sni_fatal != 0U) {
            return NOXTLS_RETURN_TLS_ERROR;
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}



#endif /* NOXTLS_FEATURE_TLS_SERVER */
/**
 * @brief Get the last accept fail step
 *
 * @return The last accept fail step
 */
const uint8_t *noxtls_tls13_last_accept_fail_step(void)
{
    return s_tls13_last_accept_fail_step;
}

const uint8_t *noxtls_tls13_last_connect_fail_step(void)
{
    return s_tls13_last_connect_fail_step;
}

/**
 * @brief Largest TLSInnerPlaintext this endpoint accepts now (RFC 8449 section 4).
 *
 * A stream connection accepts TLS_MAX_RECV_RECORD_SIZE plus the content type until the
 * peer acknowledges record_size_limit, then the limit it advertised. DTLS keeps
 * TLS_MAX_RECORD_SIZE.
 *
 * @param[in] ctx Context.
 * @return Byte limit.
 */
static uint32_t tls13_rx_inner_limit(const tls13_context_t *ctx)
{
    uint32_t limit = noxtls_tls_record_max(&ctx->base.base) + 1U;

    if(tls13_is_dtls(ctx) == 0) {
        limit = (uint32_t)TLS_MAX_RECV_RECORD_SIZE + 1U;
        if((ctx->record_size_limit_acked != 0U) && (ctx->record_size_limit_recv > 0U) &&
           ((uint32_t)ctx->record_size_limit_recv < limit)) {
            limit = (uint32_t)ctx->record_size_limit_recv;
        }
    }
    return limit;
}

/**
 * @brief The handshake diagnostics cover this context: a TLS (stream) client.
 *
 * @param[in] ctx Context.
 * @return 1 when they do.
 */
static uint8_t tls13_diag_applies(const tls13_context_t *ctx)
{
    return ((ctx != NULL) && (ctx->base.base.role == TLS_ROLE_CLIENT) && (tls13_is_dtls(ctx) == 0)) ? 1U : 0U;
}

/**
 * @brief Note one received handshake-phase record, or the one refused for its length.
 *
 * @param[in] ctx Context.
 * @param[in] rc Record receive result.
 * @param[in] record The record when @p rc is success.
 */
static void tls13_diag_note_record(const tls13_context_t *ctx, noxtls_return_t rc, const tls_record_t *record)
{
    uint8_t type = 0U;
    uint32_t length = 0U;

    if(tls13_diag_applies(ctx) == 0U) {
        return;
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        type = record->type;
        length = record->length;
    } else if((rc == NOXTLS_RETURN_RECORD_OVERFLOW) && (ctx->base.base.io_mode == TLS_IO_MODE_NON_BLOCKING)) {
        /* The header of the refused record is still in the stream header buffer. */
        type = ctx->base.base.io_rx_header[0];
        length = ((uint32_t)ctx->base.base.io_rx_header[3] << 8U) | (uint32_t)ctx->base.base.io_rx_header[4];
        s_tls13_handshake_diag.record_refused = 1U;
    } else {
        /* MISRA 15.7: any other result left no record header to note */
        return;
    }
    if(s_tls13_handshake_diag.records < NOXTLS_TLS13_DIAG_RECORDS) {
        s_tls13_handshake_diag.record_type[s_tls13_handshake_diag.records] = type;
        s_tls13_handshake_diag.record_length[s_tls13_handshake_diag.records] = (uint16_t)length;
    }
    if(s_tls13_handshake_diag.records < (uint16_t)UINT16_MAX) {
        s_tls13_handshake_diag.records += 1U;
    }
    if(length > (uint32_t)s_tls13_handshake_diag.max_record_length) {
        s_tls13_handshake_diag.max_record_length = (uint16_t)length;
    }
}

#if NOXTLS_TLS13_PEER_CERTIFICATES
/**
 * @brief Note the size of each entry of a server Certificate message (RFC 8446 4.4.2).
 *
 * @param[in] ctx Context.
 * @param[in] msg Certificate message, handshake header included.
 * @param[in] msg_len Its length.
 */
static void tls13_diag_note_certificate(const tls13_context_t *ctx, const uint8_t *msg, uint32_t msg_len)
{
    uint32_t pos = 4U;
    uint32_t end = 0U;

    if((tls13_diag_applies(ctx) == 0U) || (msg == NULL) || (msg_len < 8U)) {
        return;
    }
    s_tls13_handshake_diag.certificate_message = msg_len;
    pos += 1U + (uint32_t)msg[pos];
    if((pos + 3U) > msg_len) {
        return;
    }
    end = pos + 3U + (((uint32_t)msg[pos] << 16U) | ((uint32_t)msg[pos + 1U] << 8U) | (uint32_t)msg[pos + 2U]);
    pos += 3U;
    if(end > msg_len) {
        end = msg_len;
    }
    while((pos + 3U) <= end) {
        uint32_t der = ((uint32_t)msg[pos] << 16U) | ((uint32_t)msg[pos + 1U] << 8U) | (uint32_t)msg[pos + 2U];
        if(s_tls13_handshake_diag.certificates < NOXTLS_TLS13_DIAG_CERTS) {
            s_tls13_handshake_diag.certificate_der[s_tls13_handshake_diag.certificates] =
                (uint16_t)((der > (uint32_t)UINT16_MAX) ? (uint32_t)UINT16_MAX : der);
        }
        if(s_tls13_handshake_diag.certificates < (uint8_t)UINT8_MAX) {
            s_tls13_handshake_diag.certificates += 1U;
        }
        pos += 3U + der;
        if((pos + 2U) > end) {
            break;
        }
        pos += 2U + (((uint32_t)msg[pos] << 8U) | (uint32_t)msg[pos + 1U]);
    }
}
#endif

/**
 * @brief Note a failed client handshake and the handshake arena use at that point.
 *
 * @param[in] ctx Context.
 * @param[in] rc Failing return code.
 */
static void tls13_diag_note_failure(const tls13_context_t *ctx, noxtls_return_t rc)
{
    /* A nonblocking step that waits for I/O has not failed. */
    if((tls13_diag_applies(ctx) == 0U) || (rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE)) {
        return;
    }
    s_tls13_handshake_diag.result = rc;
#if NOXTLS_CONFIG_STATIC_MEMORY
    {
        const noxtls_connection_memory_t *conn = noxtls_conn_mem_of(&ctx->base.base);
        noxtls_mem_region_stats_t stats;
        if((conn != NULL) && (noxtls_mem_region_get_stats(&conn->hs_arena, &stats) == NOXTLS_RETURN_SUCCESS)) {
            s_tls13_handshake_diag.arena_peak = (uint32_t)stats.peak;
            s_tls13_handshake_diag.arena_capacity = (uint32_t)stats.capacity;
        }
    }
#endif
}

/** @copydoc noxtls_tls13_last_handshake_diag */
const noxtls_tls13_handshake_diag_t *noxtls_tls13_last_handshake_diag(void)
{
    return &s_tls13_handshake_diag;
}

/** @copydoc noxtls_tls13_record_size_limit_acknowledged */
uint8_t noxtls_tls13_record_size_limit_acknowledged(const tls13_context_t *ctx)
{
    return ((ctx != NULL) && (ctx->record_size_limit_acked != 0U)) ? 1U : 0U;
}

/** @copydoc noxtls_tls13_set_record_size_limit_negotiation */
void noxtls_tls13_set_record_size_limit_negotiation(tls13_context_t *ctx, uint8_t enabled)
{
    if(ctx != NULL) {
        ctx->record_size_limit_off = (enabled != 0U) ? 0U : 1U;
    }
}

#if NOXTLS_FEATURE_TLS_CLIENT
static void tls13_connect_log_fail(const tls13_context_t *ctx, const uint8_t *step, noxtls_return_t rc)
{
    if((ctx == NULL) || (step == NULL) || (rc == NOXTLS_RETURN_SUCCESS) || (rc == NOXTLS_RETURN_TIMEOUT)) {
        return;
    }
    tls13_diag_note_failure(ctx, rc);
    if((noxtls_u8_strcmp(step, (const uint8_t[]){ (uint8_t)'s', (uint8_t)'e', (uint8_t)'n', (uint8_t)'d', (uint8_t)'_', (uint8_t)'c', (uint8_t)'l', (uint8_t)'i', (uint8_t)'e', (uint8_t)'n', (uint8_t)'t', (uint8_t)'_', (uint8_t)'h', (uint8_t)'e', (uint8_t)'l', (uint8_t)'l', (uint8_t)'o', 0 }) == 0) &&
       (s_tls13_last_connect_fail_step[0] != 0U)) {
        return;
    }
    {
        size_t n = noxtls_u8_strlen(step);
        if((size_t)(n) >= sizeof(s_tls13_last_connect_fail_step)) {
            n = sizeof(s_tls13_last_connect_fail_step) - 1U;
        }
        noxtls_copy_u8((uint8_t *)(void *)s_tls13_last_connect_fail_step,
                       sizeof(s_tls13_last_connect_fail_step),
                       (const uint8_t *)(const void *)step,
                       n);
        s_tls13_last_connect_fail_step[n] = (uint8_t)'\0';
    }
    (void)noxtls_debug_printf((const uint8_t *)"[TLS_DEBUG] tls13_connect: %s failed rc=%d (state=%u cipher=0x%04x)\n",
                        step, (int)rc, (uint32_t)ctx->base.base.state, (uint32_t)ctx->cipher_suite);
}
#endif /* NOXTLS_FEATURE_TLS_CLIENT */
#if NOXTLS_FEATURE_TLS_SERVER

static void tls13_accept_log_fail_detail(const tls13_context_t *ctx,
                                         const uint8_t *prefix,
                                         const uint8_t *detail,
                                         noxtls_return_t rc)
{
    if((ctx == NULL) || (prefix == NULL) || (detail == NULL) || (detail[0] == 0U)) {
        return;
    }
    if((rc == NOXTLS_RETURN_SUCCESS) || (rc == NOXTLS_RETURN_TIMEOUT)) {
        return;
    }
    {
        uint8_t step[sizeof(s_tls13_last_accept_fail_step)];
        (void)tls13_join_step(step, sizeof(step), prefix, detail);
        if(step[0] == 0U) {
            return;
        }
        tls13_accept_log_fail(ctx, step, rc);
    }
}

/**
 * @brief Log the accept fail
 *
 * @param[in] ctx The context to log the accept fail from
 * @param[in] step The step to log the accept fail from
 * @param[in] rc The return code to log the accept fail from
 * @return void
 */
static void tls13_accept_log_fail(const tls13_context_t *ctx, const uint8_t *step, noxtls_return_t rc)
{
    if((ctx == NULL) || (step == NULL) || (rc == NOXTLS_RETURN_SUCCESS) || (rc == NOXTLS_RETURN_TIMEOUT)) {
        return;
    }
    if((noxtls_u8_strcmp(step, (const uint8_t[]){ (uint8_t)'r', (uint8_t)'e', (uint8_t)'c', (uint8_t)'v', (uint8_t)'_', (uint8_t)'c', (uint8_t)'l', (uint8_t)'i', (uint8_t)'e', (uint8_t)'n', (uint8_t)'t', (uint8_t)'_', (uint8_t)'h', (uint8_t)'e', (uint8_t)'l', (uint8_t)'l', (uint8_t)'o', 0 }) == 0) &&
       (s_tls13_last_accept_fail_step[0] != 0U)) {
        return;
    }
    {
        size_t n = noxtls_u8_strlen(step);
        if((size_t)(n) >= sizeof(s_tls13_last_accept_fail_step)) {
            n = sizeof(s_tls13_last_accept_fail_step) - 1U;
        }
        noxtls_copy_u8((uint8_t *)(void *)s_tls13_last_accept_fail_step,
                       sizeof(s_tls13_last_accept_fail_step),
                       (const uint8_t *)(const void *)step,
                       n);
        s_tls13_last_accept_fail_step[n] = (uint8_t)'\0';
    }
    (void)noxtls_debug_printf((const uint8_t *)"[TLS_DEBUG] tls13_accept: %s failed rc=%d (state=%u cipher=0x%04x)\n",
                        step, (int)rc, (uint32_t)ctx->base.base.state, (uint32_t)ctx->cipher_suite);
}

/**
 * @brief Server: run the full TLS 1.3 handshake through application key installation.
 * @param[in,out] ctx Initialized server context with credentials configured.
 * @return `NOXTLS_RETURN_SUCCESS` when the handshake completes; error from any server step.
 */
static noxtls_return_t tls13_accept_body(tls13_context_t *ctx)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint64_t accept_t0 = 0U;
    uint64_t step_t0 = 0U;
    
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    
    if(ctx->base.base.role != TLS_ROLE_SERVER) {
        return NOXTLS_RETURN_FAILED;
    }
    /* Calling accept again after the handshake completed must not start a new handshake. */
    if((ctx->base.base.state == TLS_STATE_CONNECTED) &&
       (ctx->server_handshake_step == (uint8_t)TLS13_SERVER_HS_STEP_NONE)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(ctx->base.base.state == TLS_STATE_CLOSED) {
        return NOXTLS_RETURN_FAILED;
    }
    if(ctx->hs == NULL) {
        return NOXTLS_RETURN_FAILED;
    }

    if((ctx->server_handshake_step == (uint8_t)TLS13_SERVER_HS_STEP_NONE) || (ctx->base.base.state != TLS_STATE_HANDSHAKING)) {
        ctx->cnsa2_established = 0U;
        ctx->cnsa2_offer_valid = 0U;
        ctx->cnsa2_peer_cert_valid = 0U;
        ctx->cnsa2_local_cert_valid = 0U;
        ctx->cnsa2_peer_cv_valid = 0U;
        ctx->cnsa2_local_cv_valid = 0U;
        s_tls13_last_accept_fail_step[0] = (uint8_t)'\0';
#if NOXTLS_TLS13_ACCEPT_TIMING
        noxtls_secure_zero((&ctx->last_accept_timing), (sizeof(ctx->last_accept_timing)));
#endif
        ctx->base.base.state = TLS_STATE_HANDSHAKING;
        ctx->hs->peer_compat_ccs_seen = 0U;
        ctx->server_handshake_step = (uint8_t)(TLS13_SERVER_HS_STEP_RECV_CH);
        NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_START);
    }

    accept_t0 = tls13_profile_now_us();

    /* cppcheck-suppress duplicateExpression ; MISRA C:2025 Rule 14.3 infinite-loop idiom */
    while(1U == 1U) {
        switch(ctx->server_handshake_step) {
            case (uint8_t)TLS13_SERVER_HS_STEP_RECV_CH:
                step_t0 = tls13_profile_now_us();
                NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_ACCEPT_RECV_CH);
                rc = noxtls_tls13_recv_client_hello(ctx);
                if((tls13_is_dtls(ctx) != 0) && (rc == NOXTLS_RETURN_TIMEOUT)) {
                    /*
                     * DTLS HRR / flight wait: return so the application can
                     * drive retransmission timers and call accept again.
                     */
                    TLS13_ACCEPT_TIMING(ctx, recv_client_hello_us, tls13_profile_elapsed_us(step_t0));
                    TLS13_ACCEPT_TIMING(ctx, total_us, tls13_profile_elapsed_us(accept_t0));
                    return rc;
                }
                if((rc == NOXTLS_RETURN_TIMEOUT) && (ctx->hs->awaiting_hrr_client_hello != 0U)) {
                    /*
                     * TCP HelloRetryRequest was sent. Keep this accept() call
                     * open and wait for the second ClientHello instead of
                     * returning TIMEOUT (which caused https_server to close).
                     */
                    TLS13_ACCEPT_TIMING(ctx, recv_client_hello_us, tls13_profile_elapsed_us(step_t0));
                    break;
                }
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_ACCEPT_RECV_CH, rc);
                    tls13_send_handshake_alert_for_error(ctx, rc);
                    tls13_accept_log_fail(ctx, (const uint8_t[]){ (uint8_t)'r', (uint8_t)'e', (uint8_t)'c', (uint8_t)'v', (uint8_t)'_', (uint8_t)'c', (uint8_t)'l', (uint8_t)'i', (uint8_t)'e', (uint8_t)'n', (uint8_t)'t', (uint8_t)'_', (uint8_t)'h', (uint8_t)'e', (uint8_t)'l', (uint8_t)'l', (uint8_t)'o', 0 }, rc);
                    TLS13_ACCEPT_TIMING(ctx, recv_client_hello_us, tls13_profile_elapsed_us(step_t0));
                    TLS13_ACCEPT_TIMING(ctx, total_us, tls13_profile_elapsed_us(accept_t0));
                    return rc;
                }
                ctx->hs->awaiting_hrr_client_hello = 0U;
                NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_ACCEPT_RECV_CH, rc);
                TLS13_ACCEPT_TIMING(ctx, recv_client_hello_us, tls13_profile_elapsed_us(step_t0));
                ctx->server_handshake_step = (uint8_t)(TLS13_SERVER_HS_STEP_PICK_SERVER_IDENTITY);
                break;

            case (uint8_t)TLS13_SERVER_HS_STEP_PICK_SERVER_IDENTITY:
                step_t0 = tls13_profile_now_us();
                tls13_pick_server_ecdsa_identity_from_matrix(ctx);
                TLS13_ACCEPT_TIMING(ctx, pick_server_identity_us, tls13_profile_elapsed_us(step_t0));
                ctx->server_handshake_step = (uint8_t)(TLS13_SERVER_HS_STEP_SELECT_CERT_SIG_SCHEME);
                break;

            case (uint8_t)TLS13_SERVER_HS_STEP_SELECT_CERT_SIG_SCHEME:
                step_t0 = tls13_profile_now_us();
                if(ctx->psk_in_use == 0U) {
        if(tls13_select_server_certificate_sig_scheme(ctx) == 0U) {
                    tls13_send_handshake_alert_for_error(ctx, NOXTLS_RETURN_FAILED);
                    tls13_accept_log_fail(ctx, (const uint8_t[]){ (uint8_t)'s', (uint8_t)'e', (uint8_t)'l', (uint8_t)'e', (uint8_t)'c', (uint8_t)'t', (uint8_t)'_', (uint8_t)'c', (uint8_t)'e', (uint8_t)'r', (uint8_t)'t', (uint8_t)'i', (uint8_t)'f', (uint8_t)'i', (uint8_t)'c', (uint8_t)'a', (uint8_t)'t', (uint8_t)'e', (uint8_t)'_', (uint8_t)'s', (uint8_t)'i', (uint8_t)'g', (uint8_t)'_', (uint8_t)'s', (uint8_t)'c', (uint8_t)'h', (uint8_t)'e', (uint8_t)'m', (uint8_t)'e', 0 }, NOXTLS_RETURN_FAILED);
                    TLS13_ACCEPT_TIMING(ctx, select_certificate_sig_scheme_us, tls13_profile_elapsed_us(step_t0));
                    TLS13_ACCEPT_TIMING(ctx, total_us, tls13_profile_elapsed_us(accept_t0));
                    return NOXTLS_RETURN_FAILED;
                        }
    }
                TLS13_ACCEPT_TIMING(ctx, select_certificate_sig_scheme_us, tls13_profile_elapsed_us(step_t0));
                ctx->server_handshake_step = (uint8_t)(TLS13_SERVER_HS_STEP_SNI_CHECK);
                break;

            case (uint8_t)TLS13_SERVER_HS_STEP_SNI_CHECK:
                step_t0 = tls13_profile_now_us();
                rc = tls13_server_maybe_alert_unrecognized_sni(ctx);
                TLS13_ACCEPT_TIMING(ctx, sni_check_us, tls13_profile_elapsed_us(step_t0));
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    tls13_accept_log_fail(ctx, (const uint8_t[]){ (uint8_t)'s', (uint8_t)'n', (uint8_t)'i', (uint8_t)'_', (uint8_t)'c', (uint8_t)'h', (uint8_t)'e', (uint8_t)'c', (uint8_t)'k', 0 }, rc);
                    TLS13_ACCEPT_TIMING(ctx, total_us, tls13_profile_elapsed_us(accept_t0));
                    return rc;
                }
                ctx->server_handshake_step = (uint8_t)(TLS13_SERVER_HS_STEP_SEND_SH);
                break;

            case (uint8_t)TLS13_SERVER_HS_STEP_SEND_SH:
                step_t0 = tls13_profile_now_us();
                NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_ACCEPT_SEND_SH);
                rc = noxtls_tls13_send_server_hello(ctx);
                TLS13_ACCEPT_TIMING(ctx, send_server_hello_us, tls13_profile_elapsed_us(step_t0));
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_ACCEPT_SEND_SH, rc);
                    tls13_send_handshake_alert_for_error(ctx, rc);
                    tls13_accept_log_fail(ctx, (const uint8_t[]){ (uint8_t)'s', (uint8_t)'e', (uint8_t)'n', (uint8_t)'d', (uint8_t)'_', (uint8_t)'s', (uint8_t)'e', (uint8_t)'r', (uint8_t)'v', (uint8_t)'e', (uint8_t)'r', (uint8_t)'_', (uint8_t)'h', (uint8_t)'e', (uint8_t)'l', (uint8_t)'l', (uint8_t)'o', 0 }, rc);
                    TLS13_ACCEPT_TIMING(ctx, total_us, tls13_profile_elapsed_us(accept_t0));
                    return rc;
                }
                NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_ACCEPT_SEND_SH, rc);
                ctx->server_handshake_step = (uint8_t)(TLS13_SERVER_HS_STEP_SEND_MIDDLEBOX_CCS);
                break;

            case (uint8_t)TLS13_SERVER_HS_STEP_SEND_MIDDLEBOX_CCS:
                if(ctx->sent_hrr == 0U) {
                    step_t0 = tls13_profile_now_us();
                    rc = tls13_send_middlebox_compat_ccs(ctx);
                    TLS13_ACCEPT_TIMING(ctx, send_middlebox_compat_ccs_us, tls13_profile_elapsed_us(step_t0));
                    if(rc != NOXTLS_RETURN_SUCCESS) {
                        tls13_send_handshake_alert_for_error(ctx, rc);
                        TLS13_ACCEPT_TIMING(ctx, total_us, tls13_profile_elapsed_us(accept_t0));
                        return rc;
                    }
                } else {
                    /* MISRA 15.7: final else path */
                    TLS13_ACCEPT_TIMING(ctx, send_middlebox_compat_ccs_us, 0U);
                }
                ctx->server_handshake_step = (uint8_t)(TLS13_SERVER_HS_STEP_PROCESS_CLIENT_SHARE);
                break;

            case (uint8_t)TLS13_SERVER_HS_STEP_PROCESS_CLIENT_SHARE:
                step_t0 = tls13_profile_now_us();
                if((ctx->psk_in_use == 0U) || (ctx->psk_use_ecdhe != 0U)) {
                    rc = tls13_process_client_key_share_internal(ctx);
                    TLS13_ACCEPT_TIMING(ctx, process_client_key_share_us, tls13_profile_elapsed_us(step_t0));
                } else {
                    rc = tls13_derive_handshake_keys(ctx, NULL, 0U);
                    TLS13_ACCEPT_TIMING(ctx, derive_handshake_keys_us, tls13_profile_elapsed_us(step_t0));
                }
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    tls13_send_handshake_alert_for_error(ctx, rc);
                    TLS13_ACCEPT_TIMING(ctx, total_us, tls13_profile_elapsed_us(accept_t0));
                    return rc;
                }
                ctx->server_handshake_step = (uint8_t)(TLS13_SERVER_HS_STEP_SEND_ENCRYPTED_EXTENSIONS);
                break;

            case (uint8_t)TLS13_SERVER_HS_STEP_SEND_ENCRYPTED_EXTENSIONS:
                step_t0 = tls13_profile_now_us();
                rc = noxtls_tls13_send_encrypted_extensions(ctx);
                TLS13_ACCEPT_TIMING(ctx, send_encrypted_extensions_us, tls13_profile_elapsed_us(step_t0));
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    tls13_send_handshake_alert_for_error(ctx, rc);
                    TLS13_ACCEPT_TIMING(ctx, total_us, tls13_profile_elapsed_us(accept_t0));
                    return rc;
                }
                /* RFC 8446 Section 4.3.2 (NX-B13): CertificateRequest MUST NOT be sent when
                 * authenticating with a PSK. */
                if((ctx->request_client_auth != 0U) && (ctx->psk_in_use == 0U)) {
                    ctx->server_handshake_step = (uint8_t)(TLS13_SERVER_HS_STEP_SEND_CERTIFICATE_REQUEST);
                } else if(ctx->psk_in_use == 0U) {
                    ctx->server_handshake_step = (uint8_t)(TLS13_SERVER_HS_STEP_SEND_CERTIFICATE);
                } else {
                    /* MISRA 15.7: final else path */
                    ctx->server_handshake_step = (uint8_t)(TLS13_SERVER_HS_STEP_SEND_FINISHED);
                }
                break;

            case (uint8_t)TLS13_SERVER_HS_STEP_SEND_CERTIFICATE_REQUEST:
                step_t0 = tls13_profile_now_us();
                rc = noxtls_tls13_send_certificate_request(ctx);
                TLS13_ACCEPT_TIMING(ctx, send_certificate_request_us, tls13_profile_elapsed_us(step_t0));
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    tls13_send_handshake_alert_for_error(ctx, rc);
                    TLS13_ACCEPT_TIMING(ctx, total_us, tls13_profile_elapsed_us(accept_t0));
                    return rc;
                }
                ctx->server_handshake_step = (ctx->psk_in_use == 0U) ?
                    (uint8_t)TLS13_SERVER_HS_STEP_SEND_CERTIFICATE :
                    (uint8_t)TLS13_SERVER_HS_STEP_SEND_FINISHED;
                break;

            case (uint8_t)TLS13_SERVER_HS_STEP_SEND_CERTIFICATE:
                step_t0 = tls13_profile_now_us();
                rc = noxtls_tls13_send_certificate(ctx);
                TLS13_ACCEPT_TIMING(ctx, send_certificate_us, tls13_profile_elapsed_us(step_t0));
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    tls13_send_handshake_alert_for_error(ctx, rc);
                    TLS13_ACCEPT_TIMING(ctx, total_us, tls13_profile_elapsed_us(accept_t0));
                    return rc;
                }
                ctx->server_handshake_step = (uint8_t)(TLS13_SERVER_HS_STEP_SEND_CERTIFICATE_VERIFY);
                break;

            case (uint8_t)TLS13_SERVER_HS_STEP_SEND_CERTIFICATE_VERIFY:
                step_t0 = tls13_profile_now_us();
                rc = noxtls_tls13_send_certificate_verify(ctx);
                TLS13_ACCEPT_TIMING(ctx, send_certificate_verify_us, tls13_profile_elapsed_us(step_t0));
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    tls13_send_handshake_alert_for_error(ctx, rc);
                    tls13_accept_log_fail(ctx, (const uint8_t[]){ (uint8_t)'s', (uint8_t)'e', (uint8_t)'n', (uint8_t)'d', (uint8_t)'_', (uint8_t)'c', (uint8_t)'e', (uint8_t)'r', (uint8_t)'t', (uint8_t)'i', (uint8_t)'f', (uint8_t)'i', (uint8_t)'c', (uint8_t)'a', (uint8_t)'t', (uint8_t)'e', (uint8_t)'_', (uint8_t)'v', (uint8_t)'e', (uint8_t)'r', (uint8_t)'i', (uint8_t)'f', (uint8_t)'y', 0 }, rc);
                    TLS13_ACCEPT_TIMING(ctx, total_us, tls13_profile_elapsed_us(accept_t0));
                    return rc;
                }
                ctx->server_handshake_step = (uint8_t)(TLS13_SERVER_HS_STEP_SEND_FINISHED);
                break;

            case (uint8_t)TLS13_SERVER_HS_STEP_SEND_FINISHED:
                step_t0 = tls13_profile_now_us();
                NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_ACCEPT_SEND_FINISHED);
                rc = noxtls_tls13_send_finished_server(ctx);
                TLS13_ACCEPT_TIMING(ctx, send_finished_us, tls13_profile_elapsed_us(step_t0));
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_ACCEPT_SEND_FINISHED, rc);
                    tls13_send_handshake_alert_for_error(ctx, rc);
                    tls13_accept_log_fail(ctx, (const uint8_t[]){ (uint8_t)'s', (uint8_t)'e', (uint8_t)'n', (uint8_t)'d', (uint8_t)'_', (uint8_t)'f', (uint8_t)'i', (uint8_t)'n', (uint8_t)'i', (uint8_t)'s', (uint8_t)'h', (uint8_t)'e', (uint8_t)'d', 0 }, rc);
                    TLS13_ACCEPT_TIMING(ctx, total_us, tls13_profile_elapsed_us(accept_t0));
                    return rc;
                }
                NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_ACCEPT_SEND_FINISHED, rc);
                ctx->server_handshake_step = (uint8_t)(TLS13_SERVER_HS_STEP_DERIVE_APP_SECRETS);
                break;

            case (uint8_t)TLS13_SERVER_HS_STEP_DERIVE_APP_SECRETS:
                step_t0 = tls13_profile_now_us();
                rc = tls13_derive_application_secrets(ctx);
                TLS13_ACCEPT_TIMING(ctx, derive_application_secrets_us, tls13_profile_elapsed_us(step_t0));
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    tls13_send_handshake_alert_for_error(ctx, rc);
                    TLS13_ACCEPT_TIMING(ctx, total_us, tls13_profile_elapsed_us(accept_t0));
                    return rc;
                }
                ctx->server_handshake_step = (uint8_t)(TLS13_SERVER_HS_STEP_INSTALL_SERVER_APP_WRITE_KEYS);
                break;

            case (uint8_t)TLS13_SERVER_HS_STEP_INSTALL_SERVER_APP_WRITE_KEYS:
                step_t0 = tls13_profile_now_us();
                rc = tls13_install_server_application_write_keys(ctx);
                TLS13_ACCEPT_TIMING(ctx, install_server_application_write_keys_us, tls13_profile_elapsed_us(step_t0));
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    tls13_send_handshake_alert_for_error(ctx, rc);
                    TLS13_ACCEPT_TIMING(ctx, total_us, tls13_profile_elapsed_us(accept_t0));
                    return rc;
                }
                ctx->server_handshake_step = ((ctx->request_client_auth != 0U) && (ctx->psk_in_use == 0U)) ?
                    (uint8_t)TLS13_SERVER_HS_STEP_RECV_CLIENT_CERTIFICATE :
                    (uint8_t)TLS13_SERVER_HS_STEP_RECV_FINISHED;
                break;

            case (uint8_t)TLS13_SERVER_HS_STEP_RECV_CLIENT_CERTIFICATE:
                step_t0 = tls13_profile_now_us();
                rc = tls13_recv_client_certificate(ctx);
                TLS13_ACCEPT_TIMING(ctx, recv_client_certificate_us, tls13_profile_elapsed_us(step_t0));
                if(rc == NOXTLS_RETURN_TIMEOUT) {
                    TLS13_ACCEPT_TIMING(ctx, total_us, tls13_profile_elapsed_us(accept_t0));
                    return rc;
                }
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    tls13_send_handshake_alert_for_error(ctx, rc);
                    TLS13_ACCEPT_TIMING(ctx, total_us, tls13_profile_elapsed_us(accept_t0));
                    return rc;
                }
                if((ctx->require_client_auth != 0U) && ((ctx->client_cert == NULL) || (ctx->client_cert_len == 0U))) {
                    rc = NOXTLS_RETURN_CERT_REQUIRED;
                    tls13_send_handshake_alert_for_error(ctx, rc);
                    TLS13_ACCEPT_TIMING(ctx, total_us, tls13_profile_elapsed_us(accept_t0));
                    return rc;
                }
                ctx->server_handshake_step =
                    ((ctx->client_cert != NULL) && (ctx->client_cert_len > 0U)) ?
                        (uint8_t)TLS13_SERVER_HS_STEP_RECV_CLIENT_CERTIFICATE_VERIFY :
                        (uint8_t)TLS13_SERVER_HS_STEP_RECV_FINISHED;
                break;

            case (uint8_t)TLS13_SERVER_HS_STEP_RECV_CLIENT_CERTIFICATE_VERIFY:
                step_t0 = tls13_profile_now_us();
                rc = tls13_recv_client_certificate_verify(ctx);
                TLS13_ACCEPT_TIMING(ctx, recv_client_certificate_verify_us, tls13_profile_elapsed_us(step_t0));
                if(rc == NOXTLS_RETURN_TIMEOUT) {
                    TLS13_ACCEPT_TIMING(ctx, total_us, tls13_profile_elapsed_us(accept_t0));
                    return rc;
                }
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    if(ctx->base.base.state != TLS_STATE_CLOSED) {
                        tls13_send_handshake_alert_for_error(ctx, rc);
                    }
                    TLS13_ACCEPT_TIMING(ctx, total_us, tls13_profile_elapsed_us(accept_t0));
                    return rc;
                }
                ctx->server_handshake_step = (uint8_t)(TLS13_SERVER_HS_STEP_RECV_FINISHED);
                break;

            case (uint8_t)TLS13_SERVER_HS_STEP_RECV_FINISHED:
                step_t0 = tls13_profile_now_us();
                NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_ACCEPT_RECV_FINISHED);
                rc = noxtls_tls13_recv_finished_client(ctx);
                TLS13_ACCEPT_TIMING(ctx, recv_finished_us, tls13_profile_elapsed_us(step_t0));
                if(rc == NOXTLS_RETURN_TIMEOUT) {
                    TLS13_ACCEPT_TIMING(ctx, total_us, tls13_profile_elapsed_us(accept_t0));
                    return rc;
                }
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_ACCEPT_RECV_FINISHED, rc);
                    if(ctx->base.base.state != TLS_STATE_CLOSED) {
                        tls13_send_handshake_alert_for_error(ctx, rc);
                    }
                    tls13_accept_log_fail(ctx, (const uint8_t[]){ (uint8_t)'r', (uint8_t)'e', (uint8_t)'c', (uint8_t)'v', (uint8_t)'_', (uint8_t)'f', (uint8_t)'i', (uint8_t)'n', (uint8_t)'i', (uint8_t)'s', (uint8_t)'h', (uint8_t)'e', (uint8_t)'d', 0 }, rc);
                    TLS13_ACCEPT_TIMING(ctx, total_us, tls13_profile_elapsed_us(accept_t0));
                    return rc;
                }
                NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_ACCEPT_RECV_FINISHED, rc);
#if NOXTLS_FEATURE_DTLS
                if(tls13_is_dtls(ctx) != 0) {
                    /* RFC 9147 7.1/7.2: the verified client Finished implicitly
                     * acknowledges our entire server flight. Stop its timer before
                     * retaining the final ACK; a lost ACK still requires that ACK
                     * to be resent in response to another client Finished. */
                    noxtls_dtls_flight_reset(&ctx->base);
                }
#endif
                ctx->server_handshake_step = (tls13_is_dtls(ctx) != 0) ?
                    (uint8_t)TLS13_SERVER_HS_STEP_FLUSH_ACK :
                    (uint8_t)TLS13_SERVER_HS_STEP_INSTALL_CLIENT_APP_READ_KEYS;
                break;

#if NOXTLS_FEATURE_DTLS
            case (uint8_t)TLS13_SERVER_HS_STEP_FLUSH_ACK:
                rc = tls13_dtls_flush_ack(ctx, 1U);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    tls13_send_handshake_alert_for_error(ctx, rc);
                    TLS13_ACCEPT_TIMING(ctx, total_us, tls13_profile_elapsed_us(accept_t0));
                    return rc;
                }
                ctx->server_handshake_step = (uint8_t)(TLS13_SERVER_HS_STEP_INSTALL_CLIENT_APP_READ_KEYS);
                break;
#endif

            case (uint8_t)TLS13_SERVER_HS_STEP_INSTALL_CLIENT_APP_READ_KEYS:
                tls13_cnsa2_mark_handshake_result(ctx);
                if((tls13_cnsa2_strict(ctx) != 0) && (ctx->cnsa2_established == 0U)) {
                    tls13_send_fatal_alert(ctx, TLS_ALERT_HANDSHAKE_FAILURE);
                    ctx->peer_alert_received = 1U;
                    ctx->base.base.state = TLS_STATE_CLOSED;
                    TLS13_ACCEPT_TIMING(ctx, total_us, tls13_profile_elapsed_us(accept_t0));
                    return NOXTLS_RETURN_CERT_VERIFY_FAILED;
                }
                step_t0 = tls13_profile_now_us();
                rc = tls13_install_client_application_read_keys(ctx);
                TLS13_ACCEPT_TIMING(ctx, install_client_application_read_keys_us, tls13_profile_elapsed_us(step_t0));
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    tls13_send_handshake_alert_for_error(ctx, rc);
                    TLS13_ACCEPT_TIMING(ctx, total_us, tls13_profile_elapsed_us(accept_t0));
                    return rc;
                }
                ctx->server_handshake_step = (uint8_t)(TLS13_SERVER_HS_STEP_SEND_NEW_SESSION_TICKET);
                break;

            case (uint8_t)TLS13_SERVER_HS_STEP_SEND_NEW_SESSION_TICKET:
                if((tls13_is_dtls(ctx) == 0) && (tls13_cnsa2_strict(ctx) == 0)) {
                    step_t0 = tls13_profile_now_us();
                    rc = tls13_send_new_session_ticket(ctx);
                    TLS13_ACCEPT_TIMING(ctx, send_new_session_ticket_us, tls13_profile_elapsed_us(step_t0));
                    if(rc != NOXTLS_RETURN_SUCCESS) {
                        /* NST is optional post-handshake data; handshake is already complete. */
                        (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] noxtls_tls13_accept: send_new_session_ticket failed rc=%d (ignored)\n", rc);
                    }
                } else {
                    TLS13_ACCEPT_TIMING(ctx, send_new_session_ticket_us, 0U);
                }
                ctx->base.base.state = TLS_STATE_CONNECTED;
                tls13_cnsa2_mark_handshake_result(ctx);
                ctx->server_handshake_step = (uint8_t)(TLS13_SERVER_HS_STEP_NONE);
                NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_CONNECTED);
                tls13_handshake_done_release(ctx);
#if NOXTLS_FEATURE_DTLS
                noxtls_dtls_mark_validated(&ctx->base);
#endif
                TLS13_ACCEPT_TIMING(ctx, total_us, tls13_profile_elapsed_us(accept_t0));
                return NOXTLS_RETURN_SUCCESS;

            case (uint8_t)TLS13_SERVER_HS_STEP_NONE:
            default:
                ctx->server_handshake_step = (uint8_t)(TLS13_SERVER_HS_STEP_RECV_CH);
                break;
        }
    }
}
#else /* !NOXTLS_FEATURE_TLS_SERVER */
/* Client-only build: the server handshake is not available. */
static noxtls_return_t tls13_accept_body(tls13_context_t *ctx)
{
    (void)ctx;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */

/**
 * @brief Client: send 0-RTT early data when resuming, before the handshake completes.
 *
 * Encrypts with early traffic keys and sends as APPLICATION_DATA. Call only after ClientHello
 * and before EndOfEarlyData.
 *
 * @param[in,out] ctx  Resuming client context in early-data phase.
 * @param[in] data     Plaintext early application bytes.
 * @param[in] len      Length of @p data (must not exceed `TLS_MAX_RECORD_SIZE`).
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL`, `NOXTLS_RETURN_FAILED`, or
 *         `NOXTLS_RETURN_INVALID_PARAM` on invalid state or input.
 */
static noxtls_return_t tls13_send_early_data_body(tls13_context_t *ctx, const uint8_t *data, uint32_t len)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((ctx == NULL) || (data == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((ctx->base.base.role != TLS_ROLE_CLIENT) || (ctx->early_data_phase == 0U) || (ctx->sent_end_of_early_data != 0U)) {
        return NOXTLS_RETURN_FAILED;
    }
    if((len == 0U) || (len > TLS_MAX_RECORD_SIZE)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    /* Optional: enforce max_early_data_size if server sent it (after EE we'd know; for now we allow) */

    rc = tls13_seal_and_send(ctx, TLS_RECORD_APPLICATION_DATA, data, len, 1U);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    ctx->early_data_sent = 1U;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Send application data on an established TLS 1.3 or DTLS 1.3 connection.
 * @param[in,out] ctx  Context with application write keys installed.
 * @param[in] data     Plaintext application bytes.
 * @param[in] len      Length of @p data.
 * @return `NOXTLS_RETURN_SUCCESS` on success; encrypt or transport error otherwise.
 */
static noxtls_return_t tls13_send_body(tls13_context_t *ctx, const uint8_t *data, uint32_t len)
{
    uint32_t inner_len = 0U;
    uint8_t *inner = NULL;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint32_t max_payload = 0U;

    if((ctx == NULL) || (data == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    if(ctx->base.base.state != TLS_STATE_CONNECTED) {
        return NOXTLS_RETURN_FAILED;
    }

    if(len > TLS_MAX_RECORD_SIZE) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    if(tls13_is_dtls(ctx) != 0) {
        inner = tls13_dtls_record_workspace(ctx);
        if(inner == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
    }
    /* RFC 8449 4: in TLS 1.3 the limit covers TLSInnerPlaintext, i.e. the content plus the
     * inner content type octet (no padding is added), so content <= limit - 1. */
    max_payload = noxtls_tls_record_max(&ctx->base.base);
    if(ctx->record_size_limit_send > 1U) {
        uint32_t limit_content = (uint32_t)ctx->record_size_limit_send - 1U;
        if(limit_content < max_payload) {
            max_payload = limit_content;
        }
    }

    /* RFC 8449: send in chunks whose TLSInnerPlaintext does not exceed record_size_limit_send */
    uint32_t sent = 0U;
    while(sent < len) {
        uint32_t chunk = (uint32_t)(len - sent);
        if(chunk > max_payload) {
            chunk = max_payload;
        }
        if(tls13_is_dtls(ctx) != 0) {
            inner_len = tls13_record_workspace_half(ctx);
            rc = tls13_build_inner_plaintext(&data[sent], chunk, TLS_RECORD_APPLICATION_DATA, inner, &inner_len);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                rc = noxtls_tls13_send_dtls13_encrypted_record(ctx, 0, TLS_RECORD_APPLICATION_DATA, inner, inner_len, 1);
            }
        } else {
            rc = tls13_seal_and_send(ctx, TLS_RECORD_APPLICATION_DATA, &data[sent], chunk, 0U);
        }
        if(inner != NULL) {
            /* DTLSInnerPlaintext of this chunk: do not leave application data in the workspace. */
            noxtls_secure_zero(inner, (size_t)TLS13_RECORD_WORKSPACE_HALF);
        }
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] noxtls_tls13_send: chunk failed rc=%d sent=%u total=%u\n",
                                rc, chunk, sent);
            return rc;
        }
        sent += chunk;
    }
    (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] noxtls_tls13_send: sent total=%u\n", sent);
    return NOXTLS_RETURN_SUCCESS;
}

#if NOXTLS_FEATURE_DTLS
/**
 * @brief DTLS 1.3: send RequestConnectionId post-handshake message (RFC 9147).
 * @param[in,out] ctx       Connected DTLS 1.3 context with peer CID negotiated.
 * @param[in] num_cids      Number of connection IDs requested from the peer.
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL`, `NOXTLS_RETURN_FAILED`, or `NOXTLS_RETURN_TLS_ERROR`.
 */
static noxtls_return_t tls13_dtls13_send_request_connection_id_body(tls13_context_t *ctx, uint8_t num_cids)
{
    uint8_t msg[5];

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(tls13_cnsa2_enabled(ctx) != 0) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if((tls13_is_dtls(ctx) == 0) || (ctx->base.base.state != TLS_STATE_CONNECTED)) {
        return NOXTLS_RETURN_FAILED;
    }
    if((ctx->peer_connection_id_len == 0U) || (ctx->cid_request_outstanding != 0U)) {
        return NOXTLS_RETURN_TLS_ERROR;
    }

    msg[0] = TLS_HANDSHAKE_REQUEST_CONNECTION_ID;
    msg[1] = 0x00U;
    msg[2] = 0x00U;
    msg[3] = 0x01U;
    msg[4] = num_cids;
    ctx->cid_request_outstanding = 1U;
    return tls13_send_encrypted_handshake(ctx, msg, sizeof(msg));
}

noxtls_return_t noxtls_dtls13_send_request_connection_id(tls13_context_t *ctx, uint8_t num_cids)
{
    noxtls_return_t rc;
    TLS13_SCOPE_BEGIN(ctx);
    rc = tls13_dtls13_send_request_connection_id_body(ctx, num_cids);
    TLS13_SCOPE_END(ctx);
    return rc;
}

/**
 * @brief DTLS 1.3: send NewConnectionId with one connection ID (RFC 9147).
 * @param[in,out] ctx       Connected DTLS 1.3 context.
 * @param[in] cid           New connection ID bytes (may be NULL if @p cid_len is 0).
 * @param[in] cid_len       Length of @p cid (must match negotiated CID length when non-zero).
 * @param[in] usage         0 = replace active CID; 1 = add spare CID.
 * @return `NOXTLS_RETURN_SUCCESS` on success; error codes for invalid state, parameters, or send failure.
 */
static noxtls_return_t tls13_dtls13_send_new_connection_id_body(tls13_context_t *ctx, const uint8_t *cid, uint8_t cid_len, uint8_t usage)
{
    uint8_t msg[4U + 2U + 1U + 32U + 1U];
    uint32_t body_len = 0U;
    uint32_t offset = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((ctx == NULL) || ((cid == NULL) && (cid_len > 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    if((tls13_is_dtls(ctx) == 0) || (ctx->base.base.state != TLS_STATE_CONNECTED)) {
        return NOXTLS_RETURN_FAILED;
    }
    if((usage > 1U) || (cid_len > 32U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((ctx->own_connection_id_len == 0U) || (cid_len != ctx->own_connection_id_len) ||
       (ctx->cid_new_outstanding != 0U)) {
        return NOXTLS_RETURN_TLS_ERROR;
    }

    body_len = 2U + 1U + (uint32_t)cid_len + 1U;
    msg[offset] = TLS_HANDSHAKE_NEW_CONNECTION_ID;
    offset += 1U;
    msg[offset] = (uint8_t)((((uint32_t)body_len) >> 16U) & 0xFFU);
    offset += 1U;
    msg[offset] = (uint8_t)((((uint32_t)body_len) >> 8U) & 0xFFU);
    offset += 1U;
    msg[offset] = (uint8_t)(body_len & 0xFFU);
    offset += 1U;
    msg[offset] = 0U; /* cid_len is uint8_t; 1+cid_len fits in one byte */
    offset += 1U;
    msg[offset] = (uint8_t)((1U + cid_len) & 0xFFU);
    offset += 1U;
    msg[offset] = cid_len;
    offset += 1U;
    noxtls_copy_u8(&msg[offset], sizeof(msg) - (size_t)(offset), cid, (size_t)(cid_len));
    offset += cid_len;
    msg[offset] = usage;
    offset += 1U;
    rc = tls13_send_encrypted_handshake(ctx, msg, offset);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    if(usage == 0U) {
        noxtls_copy_u8(ctx->own_connection_id, sizeof(ctx->own_connection_id), cid, (size_t)cid_len);
        ctx->own_connection_id_len = cid_len;
        ctx->base.own_connection_id_len = cid_len;
        tls13_dtls_own_cid_pool_clear(ctx);
    } else {
        /* MISRA 15.7: final else path */
        rc = tls13_dtls_own_cid_pool_add(ctx, cid, cid_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }
    ctx->cid_new_outstanding = 1U;
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_dtls13_send_new_connection_id(tls13_context_t *ctx, const uint8_t *cid, uint8_t cid_len, uint8_t usage)
{
    noxtls_return_t rc;
    TLS13_SCOPE_BEGIN(ctx);
    rc = tls13_dtls13_send_new_connection_id_body(ctx, cid, cid_len, usage);
    TLS13_SCOPE_END(ctx);
    return rc;
}

/**
 * @brief DTLS 1.3: generate and send multiple NewConnectionId values (RFC 9147).
 * @param[in,out] ctx       Connected DTLS 1.3 context.
 * @param[in] num_cids      Number of CIDs to generate (capped by pool size).
 * @param[in] usage         0 = replace active CID; 1 = add spare CIDs.
 * @return `NOXTLS_RETURN_SUCCESS` on success; error codes for invalid state or crypto/send failure.
 */
static noxtls_return_t tls13_dtls13_send_new_connection_ids_body(tls13_context_t *ctx, uint8_t num_cids, uint8_t usage)
{
    uint8_t msg[4U + 2U + (DTLS13_MAX_CID_POOL * (1U + 32U)) + 1U];
    uint8_t generated[DTLS13_MAX_CID_POOL][32];
    uint8_t cid_len = 0U;
    uint8_t send_count = 0U;
    uint32_t vector_len = 0U;
    uint32_t body_len = 0U;
    uint32_t offset = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if((tls13_is_dtls(ctx) == 0) || (ctx->base.base.state != TLS_STATE_CONNECTED)) {
        return NOXTLS_RETURN_FAILED;
    }
    if((usage > 1U) || (ctx->own_connection_id_len == 0U) || (ctx->cid_new_outstanding != 0U) ||
       ((usage == 0U) && (num_cids == 0U))) {
        return NOXTLS_RETURN_TLS_ERROR;
    }

    cid_len = ctx->own_connection_id_len;
    send_count = num_cids;
    if(send_count > DTLS13_MAX_CID_POOL) {
        send_count = DTLS13_MAX_CID_POOL;
    }
    for(uint8_t i = 0U; i < send_count; i += 1U) {
        rc = tls13_dtls_generate_cid(generated[i], cid_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }

    vector_len = (uint32_t)send_count * (1U + (uint32_t)cid_len);
    body_len = 2U + vector_len + 1U;
    msg[offset] = TLS_HANDSHAKE_NEW_CONNECTION_ID;
    offset += 1U;
    msg[offset] = (uint8_t)((((uint32_t)body_len) >> 16U) & 0xFFU);
    offset += 1U;
    msg[offset] = (uint8_t)((((uint32_t)body_len) >> 8U) & 0xFFU);
    offset += 1U;
    msg[offset] = (uint8_t)(body_len & 0xFFU);
    offset += 1U;
    msg[offset] = (uint8_t)((((uint32_t)vector_len) >> 8U) & 0xFFU);
    offset += 1U;
    msg[offset] = (uint8_t)(vector_len & 0xFFU);
    offset += 1U;
    for(uint8_t i = 0U; i < send_count; i += 1U) {
        msg[offset] = cid_len;
        offset += 1U;
        noxtls_copy_u8(&msg[offset], sizeof(msg) - (size_t)(offset), generated[i], (size_t)(cid_len));
        offset += cid_len;
    }
    msg[offset] = usage;
    offset += 1U;

    rc = tls13_send_encrypted_handshake(ctx, msg, offset);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    if((usage == 0U) && (send_count > 0U)) {
        noxtls_copy_u8(ctx->own_connection_id, sizeof(ctx->own_connection_id), generated[0], (size_t)cid_len);
        ctx->own_connection_id_len = cid_len;
        ctx->base.own_connection_id_len = cid_len;
        tls13_dtls_own_cid_pool_clear(ctx);
        for(uint8_t i = 1U; i < send_count; i += 1U) {
            (void)tls13_dtls_own_cid_pool_add(ctx, generated[i], cid_len);
        }
    } else {
        /* MISRA 15.7: final else path */
        for(uint8_t i = 0U; i < send_count; i += 1U) {
            rc = tls13_dtls_own_cid_pool_add(ctx, generated[i], cid_len);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                return rc;
            }
        }
    }

    ctx->cid_new_outstanding = 1U;
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_dtls13_send_new_connection_ids(tls13_context_t *ctx, uint8_t num_cids, uint8_t usage)
{
    noxtls_return_t rc;
    TLS13_SCOPE_BEGIN(ctx);
    rc = tls13_dtls13_send_new_connection_ids_body(ctx, num_cids, usage);
    TLS13_SCOPE_END(ctx);
    return rc;
}

/**
 * @brief DTLS 1.3: activate the next spare peer connection ID from the pool.
 * @param[in,out] ctx  Connected DTLS 1.3 context with spare CIDs available.
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL`, `NOXTLS_RETURN_FAILED`, or `NOXTLS_RETURN_TIMEOUT`.
 */
noxtls_return_t noxtls_dtls13_rotate_connection_id(tls13_context_t *ctx)
{
    uint8_t cid_len = 0U;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if((tls13_is_dtls(ctx) == 0) || (ctx->base.base.state != TLS_STATE_CONNECTED)) {
        return NOXTLS_RETURN_FAILED;
    }
    if(ctx->peer_spare_connection_id_count == 0U) {
        return NOXTLS_RETURN_TIMEOUT;
    }

    cid_len = ctx->peer_spare_connection_id_lens[0];
    noxtls_copy_u8(ctx->peer_connection_id, sizeof(ctx->peer_connection_id), ctx->peer_spare_connection_ids[0], (size_t)(cid_len));
    ctx->peer_connection_id_len = cid_len;
    for(uint8_t i = 1U; i < ctx->peer_spare_connection_id_count; i += 1U) {
        noxtls_copy_u8(ctx->peer_spare_connection_ids[i - 1U], sizeof(ctx->peer_spare_connection_ids[i - 1U]), ctx->peer_spare_connection_ids[i], 32U);
        ctx->peer_spare_connection_id_lens[i - 1U] = ctx->peer_spare_connection_id_lens[i];
    }
    ctx->peer_spare_connection_id_count--;
    noxtls_secure_zero((ctx->peer_spare_connection_ids[ctx->peer_spare_connection_id_count]), (size_t)(32U));
    ctx->peer_spare_connection_id_lens[ctx->peer_spare_connection_id_count] = 0U;
    return NOXTLS_RETURN_SUCCESS;
}
#endif /* NOXTLS_FEATURE_DTLS */

/* ---- Single-association support (noxtls_tls13.h) ----------------------------------- */

#if NOXTLS_FEATURE_DTLS
/** @brief Forget the last consumed record before an accept/recv call (N2). */
static void tls13_dtls_last_record_reset(tls13_context_t *ctx)
{
    if(ctx != NULL) {
        ctx->last_record_consumed = 0U;
        ctx->last_record_newest = 0U;
    }
}

/** @brief 1 for a DTLS 1.3 server context whose handshake has not started. */
static uint8_t tls13_dtls_server_fresh(const tls13_context_t *ctx)
{
    return ((ctx->base.base.role == TLS_ROLE_SERVER) && (tls13_is_dtls(ctx) != 0) && (ctx->hs != NULL) &&
            (ctx->base.base.state == TLS_STATE_INIT) &&
            (ctx->server_handshake_step == (uint8_t)TLS13_SERVER_HS_STEP_NONE) &&
            (ctx->handshake_messages_len == 0U)) ? 1U : 0U;
}

noxtls_return_t noxtls_dtls13_set_own_connection_id(tls13_context_t *ctx, const uint8_t *cid, uint8_t cid_len)
{
    if((ctx == NULL) || (cid == NULL) || (cid_len == 0U) || ((size_t)cid_len > sizeof(ctx->own_connection_id)) ||
       (tls13_dtls_server_fresh(ctx) == 0U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    noxtls_copy_u8(ctx->own_connection_id, sizeof(ctx->own_connection_id), cid, (size_t)cid_len);
    ctx->own_connection_id_len = cid_len;
    ctx->base.own_connection_id_len = cid_len;
    ctx->own_connection_id_fixed = 1U;
    return NOXTLS_RETURN_SUCCESS;
}

bool noxtls_dtls13_last_record_is_newest(const tls13_context_t *ctx)
{
    return ((ctx != NULL) && (ctx->last_record_consumed != 0U) && (ctx->last_record_newest != 0U));
}

noxtls_return_t noxtls_dtls13_set_hrr_observer(tls13_context_t *ctx, noxtls_dtls13_hrr_observer_fn fn, void *arg)
{
    if((ctx == NULL) || (ctx->base.base.role != TLS_ROLE_CLIENT) || (tls13_is_dtls(ctx) == 0)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    ctx->hrr_observer = fn;
    ctx->hrr_observer_arg = (fn != NULL) ? arg : NULL;
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_dtls13_set_legacy_psk_labels(tls13_context_t *ctx, uint8_t legacy)
{
    if((ctx == NULL) || (legacy > 1U) || (tls13_is_dtls(ctx) == 0) || (ctx->hs == NULL) ||
       (ctx->base.base.state != TLS_STATE_INIT) || (ctx->handshake_messages_len != 0U) ||
       (ctx->server_handshake_step != (uint8_t)TLS13_SERVER_HS_STEP_NONE) ||
       (ctx->client_handshake_step != (uint8_t)TLS13_CLIENT_HS_STEP_NONE)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    ctx->dtls_legacy_psk_labels = legacy;
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_dtls13_set_cookie_exchange(tls13_context_t *ctx, uint8_t enabled)
{
    if((ctx == NULL) || (enabled > 1U) || (tls13_dtls_server_fresh(ctx) == 0U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    ctx->dtls_cookie_mode = (enabled != 0U) ? 0U : 1U;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Seed the transcript after a stateless HelloRetryRequest and accept the second ClientHello (N4b).
 *
 * RFC 8446 4.4.1: Transcript-Hash(ClientHello1, HelloRetryRequest, ...) starts with the
 * synthetic message_hash(Hash(ClientHello1)). The HelloRetryRequest is rebuilt exactly as
 * noxtls_dtls13_stateless_hrr() built it. RFC 9147 5.2: it consumed ClientHello1's
 * message_seq, so the ServerHello takes the second ClientHello's; its record number
 * follows the HelloRetryRequest's (ClientHello1's), so the second ClientHello's is used.
 */
static noxtls_return_t tls13_dtls13_accept_after_stateless_hrr_body(tls13_context_t *ctx, const uint8_t *ch1_hash,
                                                                    uint16_t cipher_suite, uint16_t group,
                                                                    const uint8_t *ch2, uint32_t len)
{
    dtls13_ch_view_t view;
    const uint8_t *cookie = NULL;
    uint16_t cookie_len = 0U;
    uint8_t msg_hash[36];
    uint8_t *hrr = NULL;
    uint8_t hrr_owned = 0U;
    uint32_t hrr_len = 0U;
    noxtls_return_t rc;

    if((ctx == NULL) || (ch1_hash == NULL) || (ch2 == NULL) || (dtls13_suite_is_sha256(cipher_suite) == 0U) ||
       (tls13_dtls_server_fresh(ctx) == 0U) || (ctx->psk_configured == 0U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    rc = dtls13_parse_client_hello_datagram(ch2, len, &view);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = dtls13_ch_cookie(&view, &cookie, &cookie_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = dtls13_ch2_check_hrr_params(&view, cipher_suite, group);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    (void)dtls13_build_hrr_message(view.session_id, view.session_id_len, cipher_suite, group,
                                   cookie, cookie_len, NULL, 0U, &hrr_len);
    if((ctx->handshake_workspace != NULL) && (hrr_len <= (uint32_t)TLS_HANDSHAKE_WORKSPACE_SIZE)) {
        hrr = ctx->handshake_workspace;
    } else {
        hrr = (uint8_t *)NOXTLS_MALLOC(hrr_len);
        hrr_owned = 1U;
    }
    if(hrr == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    rc = dtls13_build_hrr_message(view.session_id, view.session_id_len, cipher_suite, group,
                                  cookie, cookie_len, hrr, hrr_len, &hrr_len);
    dtls13_message_hash(ch1_hash, msg_hash);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = tls13_append_handshake_message(ctx, msg_hash, (uint32_t)sizeof(msg_hash));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = tls13_append_handshake_message(ctx, hrr, hrr_len);
    }
    noxtls_secure_zero(hrr, (size_t)hrr_len);
    if(hrr_owned != 0U) {
        (void)noxtls_free(hrr);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    ctx->sent_hrr = 1U;
    ctx->hs->hrr_selected_group = group;
    ctx->hs->hrr_cipher_suite = cipher_suite;
    ctx->dtls_cookie_mode = 2U;
    ctx->base.expected_message_seq = view.message_seq;
    ctx->base.send_message_seq = view.message_seq;
    if(ctx->base.write_seq_num < view.record_seq) {
        ctx->base.write_seq_num = view.record_seq;
    }
    rc = noxtls_dtls_inject_datagram(&ctx->base, ch2, len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    return tls13_accept_body(ctx);
}

noxtls_return_t noxtls_dtls13_accept_after_stateless_hrr(tls13_context_t *ctx, const uint8_t ch1_hash[32],
                                                         uint16_t cipher_suite, uint16_t group,
                                                         const uint8_t *ch2, uint32_t len)
{
    noxtls_return_t rc;
    tls13_dtls_last_record_reset(ctx);
    TLS13_SCOPE_BEGIN(ctx);
    rc = tls13_dtls13_accept_after_stateless_hrr_body(ctx, ch1_hash, cipher_suite, group, ch2, len);
    TLS13_SCOPE_END(ctx);
    return rc;
}
#endif /* NOXTLS_FEATURE_DTLS */

/**
 * @brief Release the handshake state of a connected context now (N5a).
 *
 * Static memory releases the whole handshake part at the end of this call (the release
 * that otherwise happens at the end of the handshake); heap builds free the handshake
 * state and workspace at once. exporter_master_secret and the traffic keys are context
 * fields and stay (RFC 8446 7.5).
 */
static noxtls_return_t tls13_release_handshake_state_body(tls13_context_t *ctx)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(ctx->base.base.state != TLS_STATE_CONNECTED) {
        return NOXTLS_RETURN_BAD_STATE;
    }
#if NOXTLS_FEATURE_DTLS
    /* SECURITY (NX-B08): protect both client and server from freeing ctx->hs while a
     * handshake flight can still be retransmitted; clear any exhausted flight before release. */
    if((tls13_is_dtls(ctx) != 0) && (ctx->hs != NULL) && (ctx->base.flight_buffer_len != 0U)) {
        if(ctx->base.retransmit_exhausted == 0U) {
            return NOXTLS_RETURN_BAD_STATE;
        }
        noxtls_dtls_flight_reset(&ctx->base);
    }
#endif
#if NOXTLS_CONN_MEMORY
    if(noxtls_conn_mem_of(&ctx->base.base) != NULL) {
        /* The release runs when this call leaves the connection's scope. */
        noxtls_conn_mem_handshake_done(ctx);
        return NOXTLS_RETURN_SUCCESS;
    }
#endif
    tls13_hs_state_release(ctx);
    if(ctx->handshake_workspace != NULL) {
        noxtls_secure_zero(ctx->handshake_workspace, (size_t)TLS_HANDSHAKE_WORKSPACE_SIZE);
        if(ctx->handshake_workspace_owned != 0U) {
            (void)noxtls_free(ctx->handshake_workspace);
        }
        ctx->handshake_workspace = NULL;
        ctx->handshake_workspace_owned = 0U;
    }
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_tls13_release_handshake_state(tls13_context_t *ctx)
{
    noxtls_return_t rc;
    TLS13_SCOPE_BEGIN(ctx);
    rc = tls13_release_handshake_state_body(ctx);
    TLS13_SCOPE_END(ctx);
    return rc;
}

noxtls_return_t noxtls_tls13_selected_psk_identity(const tls13_context_t *ctx, const uint8_t **id, uint16_t *len)
{
    if((ctx == NULL) || (id == NULL) || (len == NULL)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((ctx->psk_in_use == 0U) || (ctx->selected_psk_identity_state == 0U)) {
        return NOXTLS_RETURN_BAD_STATE;
    }
    if(ctx->selected_psk_identity_state != 1U) {
        return NOXTLS_RETURN_BUFFER_TOO_SMALL;
    }
    *id = ctx->selected_psk_identity;
    *len = ctx->selected_psk_identity_len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Send KeyUpdate and roll the local write traffic secret (RFC 8446 ?4.6.3).
 * @param[in,out] ctx              Established TLS 1.3 or DTLS 1.3 context.
 * @param[in] request_update       0 = update local keys only; 1 = request peer KeyUpdate.
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL`, `NOXTLS_RETURN_FAILED`, or `NOXTLS_RETURN_INVALID_PARAM`.
 */
static noxtls_return_t tls13_send_key_update_body(tls13_context_t *ctx, uint8_t request_update)
{
    uint8_t msg[5];
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->base.base.state != TLS_STATE_CONNECTED) {
        return NOXTLS_RETURN_FAILED;
    }
    if(request_update > 1U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    msg[0] = TLS_HANDSHAKE_KEY_UPDATE;
    msg[1] = 0x00U;
    msg[2] = 0x00U;
    msg[3] = 0x01U;
    msg[4] = request_update;

    rc = tls13_send_encrypted_handshake(ctx, msg, sizeof(msg));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    return tls13_update_write_traffic_secret(ctx);
}

/**
 * @brief Receive application data on an established TLS 1.3 or DTLS 1.3 connection.
 * @param[in,out] ctx  Context with application read keys installed.
 * @param[out] data    Buffer for decrypted application plaintext.
 * @param[in,out] len  On input, size of @p data; on success, bytes written.
 * @return `NOXTLS_RETURN_SUCCESS` on success; I/O, decrypt, or inner-plaintext error otherwise.
 */
static noxtls_return_t tls13_recv_body(tls13_context_t *ctx, uint8_t *data, uint32_t *len)
{
    tls_record_t record;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint8_t content_type = 0U;
    uint32_t out_capacity = 0U;
#if NOXTLS_FEATURE_DTLS
    uint32_t replay_discards = 0U;
#endif
    
    if((ctx == NULL) || (data == NULL) || (len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    
    if(ctx->base.base.state != TLS_STATE_CONNECTED) {
        return NOXTLS_RETURN_FAILED;
    }
    out_capacity = *len;
    if(out_capacity == 0U) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    if((ctx->pending_app_data != NULL) && (ctx->pending_app_data_len > 0U)) {
        uint32_t copy_len = (uint32_t)(ctx->pending_app_data_len);
        if(out_capacity < copy_len) {
            copy_len = out_capacity;
        }
        noxtls_copy_u8(data, (size_t)copy_len, &ctx->pending_app_data[ctx->pending_app_data_off], (size_t)copy_len);
        *len = copy_len;
        if(copy_len < ctx->pending_app_data_len) {
            ctx->pending_app_data_off += copy_len;
            ctx->pending_app_data_len -= copy_len;
        } else {
            tls13_pending_app_data_clear(ctx);
        }
        return NOXTLS_RETURN_SUCCESS;
    }
    
    /* cppcheck-suppress duplicateExpression ; MISRA C:2025 Rule 14.3 infinite-loop idiom */
    while(1U == 1U) {
        uint32_t inner_plaintext_len = 0U;
        /*
         * Non-application content (post-handshake handshake messages, alerts, ACKs) is
         * dispatched from its own plaintext buffer, never from the caller's read buffer,
         * so a short application read buffer cannot break post-handshake processing.
         */
        const uint8_t *msg = NULL;
        uint32_t msg_len = 0U;
        uint8_t *msg_owned = NULL;
        uint16_t rec_epoch = 0U;
        uint64_t rec_seq = 0U;
        rc = noxtls_tls_recv_record(&ctx->base.base, &record);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            /* No data is returned, whether or not the record layer discarded invalid records. */
            *len = 0U;
            if(rc == NOXTLS_RETURN_RECORD_OVERFLOW) {
                tls13_send_handshake_alert_for_error(ctx, rc);
                ctx->base.base.state = TLS_STATE_CLOSED;
            }
            return rc;
        }
        if((record.length > 0U) && (record.data == NULL)) {
            return NOXTLS_RETURN_FAILED;
        }
#if NOXTLS_FEATURE_DTLS
        if((tls13_is_dtls(ctx) != 0) &&
           ((record.type < DTLS13_UNIFIED_FIRST_BYTE_MIN) || (record.type > DTLS13_UNIFIED_FIRST_BYTE_MAX))) {
            /*
             * RFC 9147 4.5.2 (NX-B07): once the handshake is complete EVERY DTLS 1.3 record
             * (including ACKs) MUST be a DTLSCiphertext. Any unprotected record cannot be
             * authenticated and is discarded silently.
             */
            (void)noxtls_free(record.data);
            *len = 0U;
            ++replay_discards;
            if(replay_discards >= DTLS12_MAX_RECORDS_PER_READ) {
                return NOXTLS_RETURN_TIMEOUT;
            }

            continue;
        }
#endif

        /* RFC 8446: encrypted record length MUST NOT exceed 2^14 + 256. DTLS 1.3 checks the
         * DTLSCiphertext length when it opens the record (RFC 9147 4.5.2 discard). */
        if((tls13_is_dtls(ctx) == 0) && (record.length > (uint32_t)TLS13_MAX_RECV_ENCRYPTED_RECORD_SIZE)) {
            (void)noxtls_free(record.data);
            tls13_send_handshake_alert_for_error(ctx, NOXTLS_RETURN_RECORD_OVERFLOW);
            ctx->base.base.state = TLS_STATE_CLOSED;
            return NOXTLS_RETURN_RECORD_OVERFLOW;
        }

        if(record.type == TLS_RECORD_CHANGE_CIPHER_SPEC) {
            /*
             * RFC 8446 Appendix D.4: compatibility CCS is only allowed during
             * the handshake. After application keys are installed, treat CCS
             * as unexpected_message.
             */
            (void)noxtls_free(record.data);
            tls13_send_fatal_alert(ctx, TLS_ALERT_UNEXPECTED_MESSAGE);
            ctx->base.base.state = TLS_STATE_CLOSED;
            return NOXTLS_RETURN_FAILED;
        }
        if(record.type == TLS_RECORD_ALERT) {
            /* SECURITY (NX-B11): on an established TLS 1.3 connection all alerts MUST be
             * encrypted inside TLSInnerPlaintext; reject plaintext outer alerts with
             * fatal unexpected_message to block unauthenticated close_notify truncation. */
            (void)noxtls_free(record.data);
            tls13_send_fatal_alert(ctx, TLS_ALERT_UNEXPECTED_MESSAGE);
            ctx->base.base.state = TLS_STATE_CLOSED;
            return NOXTLS_RETURN_TLS_ERROR;
        }
#if NOXTLS_FEATURE_DTLS
        if((tls13_is_dtls(ctx) != 0) && (record.type >= 0x20U) && (record.type <= 0x3FU)) {
            uint8_t *plain = data;
            uint32_t plain_len = out_capacity;
            uint8_t *owned_plain = NULL;
            if(out_capacity < (noxtls_tls_record_max(&ctx->base.base) + 1U)) {
                plain_len = tls13_record_workspace_half(ctx);
                plain = tls13_dtls_record_workspace(ctx);
                if(plain == NULL) {
                    (void)noxtls_free(record.data);
                    return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
                }
            }
            const uint16_t received_epoch_low = ((uint16_t)record.data[0] & DTLS13_UNIFIED_EPOCH_MASK);
            rc = noxtls_tls13_decrypt_dtls13_record(ctx, record.data, record.length, &content_type, plain, &plain_len);
            (void)noxtls_free(record.data);
            if((rc == NOXTLS_RETURN_DTLS_RECORD_REPLAYED) || (rc == NOXTLS_RETURN_BAD_DATA)) {
                /* RFC 9147 4.5.1 / 4.5.2: a repeated datagram or an invalid record (malformed,
                 * or failing deprotection within the 4.5.3 limit) is not a connection failure.
                 * Both are discarded the same way: no plaintext, no alert, no state change.
                 * An invalid record is logged locally only (RFC 9147 4.5.2 MAY log). The
                 * per-read bound limits the work spent on them. */
                if(rc == NOXTLS_RETURN_BAD_DATA) {
                    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_CRYPTO, NOXSIGHT_SEVERITY_WARN,
                                    NOXTLS_EVT_DECRYPT_FAIL, rc, record.length);
                }
                if(plain != data) {
                    noxtls_secure_zero(plain, (size_t)tls13_record_workspace_half(ctx));
                }
                if(owned_plain != NULL) {
                    (void)noxtls_free(owned_plain);
                }
                *len = 0U;
                ++replay_discards;
                if(replay_discards >= DTLS12_MAX_RECORDS_PER_READ) {
                    return NOXTLS_RETURN_TIMEOUT;
                }
                continue;
            }
            if(rc != NOXTLS_RETURN_SUCCESS) {
                NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_CRYPTO, NOXSIGHT_SEVERITY_ERROR,
                                NOXTLS_EVT_DECRYPT_FAIL, rc, record.length);
                if(owned_plain != NULL) {
                    (void)noxtls_free(owned_plain);
                }
                /* RFC 9147 4.5.3 limit exceeded: bad_record_mac; an authentic record without a
                 * content type: unexpected_message (RFC 8446 5.4); local failures as mapped. */
                tls13_send_handshake_alert_for_error(ctx, rc);
                ctx->base.base.state = TLS_STATE_CLOSED;
                return rc;
            }
            /* Record number of this record (for ACKs of post-handshake messages). */
            rec_epoch = (uint16_t)((ctx->base.read_connection_epoch &
                ~(uint64_t)DTLS13_UNIFIED_EPOCH_MASK) | received_epoch_low);
            if((uint64_t)rec_epoch > ctx->base.read_connection_epoch) {
                rec_epoch = (uint16_t)(rec_epoch - (DTLS13_UNIFIED_EPOCH_MASK + 1U));
            }
            rec_seq = (ctx->base.read_seq_num > 0U) ? (ctx->base.read_seq_num - 1U) : 0U;
            /* SECURITY (NX-B45): enforce RFC 8449 record_size_limit on DTLS 1.3 inner plaintext. */
            if((plain_len + 1U) > tls13_rx_inner_limit(ctx)) {
                if(plain != data) {
                    noxtls_secure_zero(plain, (size_t)plain_len);
                }
                if(owned_plain != NULL) {
                    (void)noxtls_free(owned_plain);
                }
                tls13_send_handshake_alert_for_error(ctx, NOXTLS_RETURN_RECORD_OVERFLOW);
                ctx->base.base.state = TLS_STATE_CLOSED;
                return NOXTLS_RETURN_RECORD_OVERFLOW;
            }
            *len = plain_len;
            if(content_type == TLS_RECORD_APPLICATION_DATA) {
                /* SECURITY (NX-B45): bound consecutive empty application-data records in DTLS 1.3. */
                if(plain_len == 0U) {
                    if(owned_plain != NULL) {
                        (void)noxtls_free(owned_plain);
                    }
                    ctx->empty_record_count += 1U;
                    if(ctx->empty_record_count > TLS_MAX_EMPTY_RECORDS) {
                        tls13_send_fatal_alert(ctx, TLS_ALERT_UNEXPECTED_MESSAGE);
                        ctx->base.base.state = TLS_STATE_CLOSED;
                        return NOXTLS_RETURN_FAILED;
                    }
                    continue;
                }
                ctx->empty_record_count = 0U;
                ctx->warning_alert_count = 0U;
                ctx->post_hs_msg_count = 0U;
                if(plain != data) {
                    uint32_t take = out_capacity;
                    if(take > plain_len) {
                        take = plain_len;
                    }
                    noxtls_copy_u8(data, (size_t)take, plain, (size_t)take);
                    *len = take;
                    if(plain_len > take) {
                        uint32_t rem = (uint32_t)(plain_len - take);
                        uint8_t *keep = (uint8_t*)NOXTLS_MALLOC(rem);
                        if(keep == NULL) {
                            if(owned_plain != NULL) {
                                (void)noxtls_free(owned_plain);
                            }
                            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
                        }
                        noxtls_copy_u8(keep, (size_t)rem, &plain[take], (size_t)rem);
                        (void)tls13_pending_app_data_put(ctx, keep, 0U, rem);
                    }
                    /* The record workspace must not keep application plaintext after the copy. */
                    noxtls_secure_zero(plain, (size_t)plain_len);
                    if(owned_plain != NULL) {
                        (void)noxtls_free(owned_plain);
                    }
                    if(ctx->handshake_buffer_len > ctx->handshake_buffer_pos) {
                        tls13_send_handshake_alert_for_error(ctx, NOXTLS_RETURN_TLS_ERROR);
                        ctx->base.base.state = TLS_STATE_CLOSED;
                        return NOXTLS_RETURN_TLS_ERROR;
                    }
                    return NOXTLS_RETURN_SUCCESS;
                }
            } else {
                /* Non-application content: dispatch from the decrypt buffer (any size). */
                msg = plain;
                msg_len = plain_len;
                msg_owned = owned_plain;
                owned_plain = NULL;
            }
            if(owned_plain != NULL) {
                (void)noxtls_free(owned_plain);
            }
            (void)noxtls_debug_printf((const uint8_t *)"[TLS13_DEBUG] tls13_recv(app): dtls content_type=0x%02X plain_len=%u\n",
                                content_type,
                                (uint32_t)plain_len);
        } else
#endif
        {
            uint8_t *plain = data;
            uint32_t plain_len = out_capacity;
            uint8_t *owned_plain = NULL;

            if(record.type != TLS_RECORD_APPLICATION_DATA) {
                (void)noxtls_free(record.data);
                tls13_send_handshake_alert_for_error(ctx, NOXTLS_RETURN_TLS_ERROR);
                ctx->base.base.state = TLS_STATE_CLOSED;
                return NOXTLS_RETURN_TLS_ERROR;
            }

            /* A read buffer that can hold a full record receives the plaintext directly;
             * otherwise the record is opened in place in its receive buffer, which then
             * holds any unread remainder (no second record-sized buffer). */
            if((out_capacity < (uint32_t)(TLS_MAX_RECV_RECORD_SIZE + 1U)) && (record.data != NULL)) {
                plain = record.data;
                plain_len = record.length;
                owned_plain = record.data;
            }

            rc = noxtls_tls13_decrypt_record(ctx, record.data, record.length, plain, &plain_len);
            if(record.data != owned_plain) {
                (void)noxtls_free(record.data);
            }
            record.data = NULL;
            if(rc != NOXTLS_RETURN_SUCCESS) {
                NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_CRYPTO, NOXSIGHT_SEVERITY_ERROR,
                                NOXTLS_EVT_DECRYPT_FAIL, rc, record.length);
                if(owned_plain != NULL) {
                    (void)noxtls_free(owned_plain);
                }
                if(rc == NOXTLS_RETURN_BAD_DATA) {
                    tls13_send_fatal_alert(ctx, TLS_ALERT_BAD_RECORD_MAC);
                } else {
                    /* MISRA 15.7: final else path */
                    tls13_send_handshake_alert_for_error(ctx, rc);
                }
                ctx->base.base.state = TLS_STATE_CLOSED;
                return rc;
            }
            inner_plaintext_len = plain_len;
            if(inner_plaintext_len > tls13_rx_inner_limit(ctx)) {
                if(owned_plain != NULL) {
                    (void)noxtls_free(owned_plain);
                }
                tls13_send_handshake_alert_for_error(ctx, NOXTLS_RETURN_RECORD_OVERFLOW);
                ctx->base.base.state = TLS_STATE_CLOSED;
                return NOXTLS_RETURN_RECORD_OVERFLOW;
            }

            rc = tls13_extract_inner_plaintext(plain, &plain_len, &content_type);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                if(owned_plain != NULL) {
                    (void)noxtls_free(owned_plain);
                }
                tls13_send_handshake_alert_for_error(ctx, NOXTLS_RETURN_TLS_ERROR);
                ctx->base.base.state = TLS_STATE_CLOSED;
                return NOXTLS_RETURN_TLS_ERROR;
            }

            if(content_type == TLS_RECORD_APPLICATION_DATA) {
                uint32_t take = out_capacity;
                if(plain_len == 0U) {
                    if(owned_plain != NULL) {
                        (void)noxtls_free(owned_plain);
                    }
                    ctx->empty_record_count += 1U;
                    if(ctx->empty_record_count > TLS_MAX_EMPTY_RECORDS) {
                        tls13_send_fatal_alert(ctx, TLS_ALERT_UNEXPECTED_MESSAGE);
                        ctx->base.base.state = TLS_STATE_CLOSED;
                        return NOXTLS_RETURN_FAILED;
                    }
                    continue;
                }
                if(plain_len > (uint32_t)TLS_MAX_RECV_RECORD_SIZE) {
                    if(owned_plain != NULL) {
                        (void)noxtls_free(owned_plain);
                    }
                    tls13_send_handshake_alert_for_error(ctx, NOXTLS_RETURN_RECORD_OVERFLOW);
                    ctx->base.base.state = TLS_STATE_CLOSED;
                    return NOXTLS_RETURN_RECORD_OVERFLOW;
                }
                ctx->empty_record_count = 0U;
                ctx->warning_alert_count = 0U;
                ctx->post_hs_msg_count = 0U;
                if(take > plain_len) {
                    take = plain_len;
                }
                if(plain != data) {
                    noxtls_copy_u8(data, (size_t)take, plain, (size_t)take);
                }
                *len = take;
                if(owned_plain != NULL) {
                    if(plain_len > take) {
                        /* Keep the received record buffer as the pending data (no copy). */
                        rc = tls13_pending_app_data_put(ctx, owned_plain, take, (uint32_t)(plain_len - take));
                        owned_plain = NULL;
                        if(rc != NOXTLS_RETURN_SUCCESS) {
                            return rc;
                        }
                    } else {
                        noxtls_secure_zero(owned_plain, (size_t)inner_plaintext_len);
                        (void)noxtls_free(owned_plain);
                        owned_plain = NULL;
                    }
                }
                if(ctx->handshake_buffer_len > ctx->handshake_buffer_pos) {
                    tls13_send_handshake_alert_for_error(ctx, NOXTLS_RETURN_TLS_ERROR);
                    ctx->base.base.state = TLS_STATE_CLOSED;
                    return NOXTLS_RETURN_TLS_ERROR;
                }
                return NOXTLS_RETURN_SUCCESS;
            }

            /* Handshake/alert: dispatch from the decrypt buffer (independent of the read size). */
            msg = plain;
            msg_len = plain_len;
            msg_owned = owned_plain;
        }

        if(content_type == TLS_RECORD_APPLICATION_DATA) {
            /*
             * If a fragmented post-handshake handshake message is in progress,
             * receiving application data before completing it is unexpected.
             */
            if(ctx->handshake_buffer_len > ctx->handshake_buffer_pos) {
                tls13_send_handshake_alert_for_error(ctx, NOXTLS_RETURN_TLS_ERROR);
                ctx->base.base.state = TLS_STATE_CLOSED;
                return NOXTLS_RETURN_TLS_ERROR;
            }
            return NOXTLS_RETURN_SUCCESS;
        }

        if(((content_type == TLS_RECORD_HANDSHAKE) || (content_type == TLS_RECORD_ALERT)) &&
           ((msg == NULL) || (msg_len == 0U))) {
            if(msg_owned != NULL) {
                (void)noxtls_free(msg_owned);
            }
            tls13_send_fatal_alert(ctx, TLS_ALERT_UNEXPECTED_MESSAGE);
            ctx->base.base.state = TLS_STATE_CLOSED;
            return NOXTLS_RETURN_TLS_ERROR;
        }

        if(content_type == TLS_RECORD_HANDSHAKE) {
            /*
             * Each post-handshake message (KeyUpdate, NewSessionTicket, ...) costs key
             * derivation and possibly a response, and keeps this call looping: bound the run
             * of them that arrives without application data.
             */
            ctx->post_hs_msg_count += 1U;
            if(ctx->post_hs_msg_count > TLS13_MAX_POST_HS_MESSAGES) {
                if(msg_owned != NULL) {
                    (void)noxtls_free(msg_owned);
                }
                tls13_send_fatal_alert(ctx, TLS_ALERT_UNEXPECTED_MESSAGE);
                ctx->base.base.state = TLS_STATE_CLOSED;
                return NOXTLS_RETURN_FAILED;
            }
            if(tls13_is_dtls(ctx) != 0) {
#if NOXTLS_FEATURE_DTLS
                /* RFC 9147 5.2: DTLS handshake messages carry the 12-byte DTLS header. */
                rc = tls13_dtls_recv_post_handshake(ctx, msg, msg_len, rec_epoch, rec_seq);
#else
                (void)rec_epoch;
                (void)rec_seq;
                rc = NOXTLS_RETURN_TLS_ERROR;
#endif
            } else {
                rc = NOXTLS_RETURN_SUCCESS;
                if((ctx->handshake_buffer_len == ctx->handshake_buffer_pos) && (msg_len >= 4U)) {
                    uint32_t first_hs_len = ((uint32_t)msg[1] << 16U) | ((uint32_t)msg[2] << 8U) | (uint32_t)msg[3];
                    if((4U + first_hs_len) < msg_len) {
                        /*
                         * Post-handshake records must carry a single complete handshake message.
                         * Fragmentation is handled via the handshake buffer path below.
                         * Reject only records that carry extra bytes beyond the first
                         * complete handshake message.
                         */
                        rc = NOXTLS_RETURN_TLS_ERROR;
                    }
                }
                if(rc == NOXTLS_RETURN_SUCCESS) {
                    rc = tls13_handshake_buffer_append(ctx, msg, msg_len);
                }
            }
            if(msg_owned != NULL) {
                (void)noxtls_free(msg_owned);
                msg_owned = NULL;
            }
            msg = NULL;
            if(rc != NOXTLS_RETURN_SUCCESS) {
                tls13_send_handshake_alert_for_error(ctx, rc);
                ctx->base.base.state = TLS_STATE_CLOSED;
                return rc;
            }

            /* cppcheck-suppress duplicateExpression ; MISRA C:2025 Rule 14.3 infinite-loop idiom */
            while(1U == 1U) {
                uint8_t *hs_msg = NULL;
                uint32_t hs_msg_len = 0U;
                rc = tls13_handshake_buffer_get(ctx, &hs_msg, &hs_msg_len);
                if(rc == NOXTLS_RETURN_FAILED) {
                    /* Need more handshake bytes across records. */
                    break;
                }
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    tls13_send_handshake_alert_for_error(ctx, rc);
                    ctx->base.base.state = TLS_STATE_CLOSED;
                    return rc;
                }

                /* SECURITY (NX-B10): RFC 8446 Section 5.1 — KeyUpdate triggers a key change and
                 * MUST unconditionally end at a record boundary (no trailing bytes in the buffer,
                 * even if the same record completed an earlier fragmented handshake message). */
                if((tls13_is_dtls(ctx) == 0) && (hs_msg[0] == TLS_HANDSHAKE_KEY_UPDATE) &&
                   (ctx->handshake_buffer_pos < ctx->handshake_buffer_len)) {
                    (void)noxtls_free(hs_msg);
                    tls13_send_fatal_alert(ctx, TLS_ALERT_UNEXPECTED_MESSAGE);
                    ctx->base.base.state = TLS_STATE_CLOSED;
                    return NOXTLS_RETURN_TLS_ERROR;
                }

                rc = tls13_handle_post_handshake_message(ctx, hs_msg, hs_msg_len);
                (void)noxtls_free(hs_msg);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    tls13_send_handshake_alert_for_error(ctx, rc);
                    ctx->base.base.state = TLS_STATE_CLOSED;
                    return rc;
                }
            }
            continue;
        }
        if(content_type == TLS_RECORD_ALERT) {
            uint8_t alert_level = 0U;
            uint8_t alert_desc = 0U;
            uint32_t alert_len = msg_len;
            if(alert_len == 2U) {
                alert_level = msg[0];
                alert_desc = msg[1];
                tls13_note_peer_alert(ctx, msg, msg_len);
            }
            if(msg_owned != NULL) {
                (void)noxtls_free(msg_owned);
                msg_owned = NULL;
            }
            msg = NULL;
            /* SECURITY (NX-B11): require exact 2-byte alert length (reject truncated & coalesced). */
            if(alert_len != 2U) {
                tls13_send_fatal_alert(ctx, TLS_ALERT_UNEXPECTED_MESSAGE);
                ctx->peer_alert_received = 1U;
                ctx->base.base.state = TLS_STATE_CLOSED;
                return NOXTLS_RETURN_FAILED;
            }
            if(alert_level == TLS_ALERT_LEVEL_WARNING) {
                if(alert_desc == TLS_ALERT_CLOSE_NOTIFY) {
                    ctx->peer_alert_received = 1U;
                    ctx->base.base.state = TLS_STATE_CLOSING;
                    *len = 0;
                    return NOXTLS_RETURN_SUCCESS;
                }
                /*
                 * TLS 1.3 removed warning alerts except user_canceled (RFC 8446
                 * §6.1 / BoringSSL interop with JDK11).
                 */
                if(alert_desc != (uint8_t)TLS_ALERT_USER_CANCELED) {
                    tls13_send_fatal_alert(ctx, TLS_ALERT_DECODE_ERROR);
                    ctx->base.base.state = TLS_STATE_CLOSED;
                    return NOXTLS_RETURN_FAILED;
                }
                ctx->warning_alert_count += 1U;
                if(ctx->warning_alert_count > TLS_MAX_WARNING_ALERTS) {
                    tls13_send_fatal_alert(ctx, TLS_ALERT_UNEXPECTED_MESSAGE);
                    ctx->base.base.state = TLS_STATE_CLOSED;
                    return NOXTLS_RETURN_FAILED;
                }
                continue;
            }
            if(alert_level == TLS_ALERT_LEVEL_FATAL) {
                ctx->peer_alert_received = 1U;
                ctx->base.base.state = TLS_STATE_CLOSED;
                return NOXTLS_RETURN_FAILED;
            }
            tls13_send_fatal_alert(ctx, TLS_ALERT_ILLEGAL_PARAMETER);
            ctx->base.base.state = TLS_STATE_CLOSED;
            return NOXTLS_RETURN_FAILED;
        }
#if NOXTLS_FEATURE_DTLS
        if((tls13_is_dtls(ctx) != 0) && (content_type == TLS_RECORD_ACK)) {
            /* RFC 9147 7: encrypted ACK record (epoch >= 3). */
            if((msg != NULL) && (msg_len > 0U)) {
                tls13_dtls_handle_ack(ctx, msg, msg_len);
            }
            if(msg_owned != NULL) {
                (void)noxtls_free(msg_owned);
            }
            continue;
        }
#endif

        if(msg_owned != NULL) {
            (void)noxtls_free(msg_owned);
        }
        tls13_send_handshake_alert_for_error(ctx, NOXTLS_RETURN_TLS_ERROR);
        ctx->base.base.state = TLS_STATE_CLOSED;
        return NOXTLS_RETURN_TLS_ERROR;
    }
}

/**
 * @brief Send close_notify and mark the connection closed (TLS 1.3 / DTLS 1.3).
 * @param[in,out] ctx Established context.
 * @return `NOXTLS_RETURN_SUCCESS` on success; `NOXTLS_RETURN_NULL` if @p ctx is NULL; send error otherwise.
 */
static noxtls_return_t tls13_close_body(tls13_context_t *ctx)
{
    uint8_t alert[2];
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    if(ctx->base.base.state == TLS_STATE_CLOSED) {
        return NOXTLS_RETURN_SUCCESS;
    }

    alert[0] = TLS_ALERT_LEVEL_WARNING;
    alert[1] = TLS_ALERT_CLOSE_NOTIFY;
    noxtls_tls_note_alert_sent(&ctx->base.base, TLS_ALERT_LEVEL_WARNING, TLS_ALERT_CLOSE_NOTIFY);

#if NOXTLS_FEATURE_DTLS
    if((tls13_is_dtls(ctx) != 0) && (ctx->handshake_encrypted != 0U)) {
        /*
         * RFC 8446 6 / RFC 9147 4: close_notify is protected with the current write keys. The
         * peer discards an unprotected alert after the handshake (RFC 9147 4.5.2), so there is
         * no plaintext fallback.
         */
        uint8_t inner[TLS_ALERT_MESSAGE_LEN + 1U];
        uint32_t inner_len = (uint32_t)sizeof(inner);
        rc = tls13_build_inner_plaintext(alert, sizeof(alert), TLS_RECORD_ALERT, inner, &inner_len);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            int32_t use_hs_keys = (ctx->base.epoch < (uint16_t)DTLS13_EPOCH_APPLICATION) ? 1 : 0;
            (void)noxtls_tls13_send_dtls13_encrypted_record(ctx, use_hs_keys, TLS_RECORD_ALERT,
                                                            inner, inner_len, 1);
        }
    } else
#endif
    if((tls13_is_dtls(ctx) == 0) && (ctx->handshake_encrypted != 0U)) {
        rc = tls13_seal_and_send(ctx, TLS_RECORD_ALERT, alert, (uint32_t)sizeof(alert), 0U);
        if(rc == NOXTLS_RETURN_NOT_ENOUGH_MEMORY) {
            (void)noxtls_tls_send_alert(&ctx->base.base, TLS_ALERT_LEVEL_WARNING, TLS_ALERT_CLOSE_NOTIFY);
        }
    } else {
        (void)noxtls_tls_send_alert(&ctx->base.base, TLS_ALERT_LEVEL_WARNING, TLS_ALERT_CLOSE_NOTIFY);
    }
    
    ctx->base.base.state = TLS_STATE_CLOSED;
    
    return NOXTLS_RETURN_SUCCESS;
}

/* Public entry points (TLS13_SCOPE_BEGIN / TLS13_SCOPE_END, defined at the top). */

noxtls_return_t noxtls_tls13_connect(tls13_context_t *ctx)
{
    noxtls_return_t rc;
    TLS13_SCOPE_BEGIN(ctx);
    rc = tls13_connect_body(ctx);
    TLS13_SCOPE_END(ctx);
    return rc;
}

noxtls_return_t noxtls_tls13_accept(tls13_context_t *ctx)
{
    noxtls_return_t rc;
#if NOXTLS_FEATURE_DTLS
    tls13_dtls_last_record_reset(ctx);
#endif
    TLS13_SCOPE_BEGIN(ctx);
    rc = tls13_accept_body(ctx);
    TLS13_SCOPE_END(ctx);
    return rc;
}

noxtls_return_t noxtls_tls13_send_early_data(tls13_context_t *ctx, const uint8_t *data, uint32_t len)
{
    noxtls_return_t rc;
    TLS13_SCOPE_BEGIN(ctx);
    rc = tls13_send_early_data_body(ctx, data, len);
    TLS13_SCOPE_END(ctx);
    return rc;
}

noxtls_return_t noxtls_tls13_set_max_early_data_size(tls13_context_t *ctx, uint32_t max_size)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->base.base.role != TLS_ROLE_SERVER) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((tls13_cnsa2_strict(ctx) != 0) && (max_size != 0U)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    ctx->max_early_data_size = max_size;
    return NOXTLS_RETURN_SUCCESS;
}

noxtls_return_t noxtls_tls13_send(tls13_context_t *ctx, const uint8_t *data, uint32_t len)
{
    noxtls_return_t rc;
    TLS13_SCOPE_BEGIN(ctx);
    rc = tls13_send_body(ctx, data, len);
    TLS13_SCOPE_END(ctx);
    return rc;
}

noxtls_return_t noxtls_tls13_send_key_update(tls13_context_t *ctx, uint8_t request_update)
{
    noxtls_return_t rc;
    TLS13_SCOPE_BEGIN(ctx);
    rc = tls13_send_key_update_body(ctx, request_update);
    TLS13_SCOPE_END(ctx);
    return rc;
}

noxtls_return_t noxtls_tls13_recv(tls13_context_t *ctx, uint8_t *data, uint32_t *len)
{
    noxtls_return_t rc;
#if NOXTLS_FEATURE_DTLS
    tls13_dtls_last_record_reset(ctx);
#endif
    TLS13_SCOPE_BEGIN(ctx);
    rc = tls13_recv_body(ctx, data, len);
    TLS13_SCOPE_END(ctx);
    return rc;
}

noxtls_return_t noxtls_tls13_close(tls13_context_t *ctx)
{
    noxtls_return_t rc;
    TLS13_SCOPE_BEGIN(ctx);
    rc = tls13_close_body(ctx);
    TLS13_SCOPE_END(ctx);
    return rc;
}
