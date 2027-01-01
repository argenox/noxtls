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
* File:    noxtls_tls12.c
* Summary: TLS 1.2 Implementation
*
* Note: TLS1.2 is being phased out in favor of TLS1.3
*
*****************************************************************************/

// cppcheck-suppress-file unusedFunction
// cppcheck-suppress-file variableScope
// cppcheck-suppress-file constVariablePointer
// cppcheck-suppress-file constParameterPointer

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include "common/noxtls_time.h"
#include "common/noxtls_memory.h"
#include "common/noxtls_memory_compat.h"
#include "common/noxtls_debug_printf.h"
#include "common/noxtls_ct.h"
#include "noxtls_tls12.h"
#include "noxtls_tls_ticket.h"
#if NOXTLS_FEATURE_TLS_CONTEXT_SERIALIZATION
#include "noxtls_version.h"
#endif
#if NOXTLS_FEATURE_TLS12_RECORD_SIZE_LIMIT
#include "noxtls_tls_record_limits.h"
#endif
#if NOXTLS_FEATURE_DTLS_SRTP
#include "noxtls_tls_srtp.h"
#endif
#include "noxtls_tls_kdf.h"
#include "noxtls_tls_common.h"
#include "noxtls_tls_key_exchange.h"
#include "drbg/noxtls_drbg.h"
#include "certs/noxtls_x509.h"
#include "encryption/aead/noxtls_aead_common.h"
#if NOXTLS_FEATURE_DH
#include "pkc/dh/noxtls_dh.h"
#endif
#include "certs/noxtls_ocsp.h"
#include "pkc/rsa/noxtls_rsa.h"
#include "pkc/rsa/noxtls_bignum.h"
#include "pkc/ecdsa/noxtls_ecdsa.h"
#include "mdigest/sha256/noxtls_sha256.h"
#include "mdigest/sha512/noxtls_sha512.h"
#include "mdigest/sha1/noxtls_sha1.h"
#include "mdigest/md5/noxtls_md5.h"
#include "mdigest/noxtls_sha.h"
#include "noxtls_tls_noxsight.h"
#if NOXTLS_FEATURE_DTLS_ECJPAKE
#include "noxtls_tls12_ecjpake_internal.h"
#endif
#if NOXTLS_FEATURE_TLS12_PSK
#include "noxtls_tls12_psk_internal.h"
#endif

/*
 * Static-RSA key transport (TLS_RSA_WITH_* suites) can be negotiated only with the TLS 1.2 legacy
 * suites or over TLS 1.0 / 1.1; otherwise its ClientKeyExchange code is not built.
 */
#if (NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES != 0) || (NOXTLS_FEATURE_TLS10 != 0) || (NOXTLS_FEATURE_TLS11 != 0)
#define TLS12_STATIC_RSA_KEX_REACHABLE 1
#else
#define TLS12_STATIC_RSA_KEX_REACHABLE 0
#endif

typedef uint32_t tls12_client_poll_step_t;
#define TLS12_CLIENT_POLL_NONE ((tls12_client_poll_step_t)0U)
#define TLS12_CLIENT_POLL_SEND_CH ((tls12_client_poll_step_t)1U)
#define TLS12_CLIENT_POLL_RECV_SH ((tls12_client_poll_step_t)2U)
#define TLS12_CLIENT_POLL_PEEK_RESUME ((tls12_client_poll_step_t)3U)
#define TLS12_CLIENT_POLL_RESUME_DERIVE ((tls12_client_poll_step_t)4U)
#define TLS12_CLIENT_POLL_RESUME_RECV_CCS ((tls12_client_poll_step_t)5U)
#define TLS12_CLIENT_POLL_RESUME_RECV_FINISHED ((tls12_client_poll_step_t)6U)
#define TLS12_CLIENT_POLL_RESUME_SEND_CCS ((tls12_client_poll_step_t)7U)
#define TLS12_CLIENT_POLL_RESUME_SEND_FINISHED ((tls12_client_poll_step_t)8U)
#define TLS12_CLIENT_POLL_RECV_CERTIFICATE ((tls12_client_poll_step_t)9U)
#define TLS12_CLIENT_POLL_RECV_SERVER_KEY_EXCHANGE ((tls12_client_poll_step_t)10U)
#define TLS12_CLIENT_POLL_RECV_CERTIFICATE_REQUEST ((tls12_client_poll_step_t)11U)
#define TLS12_CLIENT_POLL_RECV_SERVER_HELLO_DONE ((tls12_client_poll_step_t)12U)
#define TLS12_CLIENT_POLL_SEND_CERTIFICATE ((tls12_client_poll_step_t)13U)
#define TLS12_CLIENT_POLL_SEND_CLIENT_KEY_EXCHANGE ((tls12_client_poll_step_t)14U)
#define TLS12_CLIENT_POLL_COMPUTE_MASTER_SECRET ((tls12_client_poll_step_t)15U)
#define TLS12_CLIENT_POLL_DERIVE_KEYS ((tls12_client_poll_step_t)16U)
#define TLS12_CLIENT_POLL_SEND_CERTIFICATE_VERIFY ((tls12_client_poll_step_t)17U)
#define TLS12_CLIENT_POLL_SEND_CCS ((tls12_client_poll_step_t)18U)
#define TLS12_CLIENT_POLL_SEND_FINISHED ((tls12_client_poll_step_t)19U)
#define TLS12_CLIENT_POLL_RECV_CCS ((tls12_client_poll_step_t)20U)
#define TLS12_CLIENT_POLL_RECV_FINISHED ((tls12_client_poll_step_t)21U)
#define TLS12_CLIENT_POLL_COMPLETE ((tls12_client_poll_step_t)22U)

typedef uint32_t tls12_server_poll_step_t;
#define TLS12_SERVER_POLL_NONE ((tls12_server_poll_step_t)0U)
#define TLS12_SERVER_POLL_RECV_CH ((tls12_server_poll_step_t)1U)
#define TLS12_SERVER_POLL_CHECK_SNI ((tls12_server_poll_step_t)2U)
#define TLS12_SERVER_POLL_SEND_SH ((tls12_server_poll_step_t)3U)
#define TLS12_SERVER_POLL_RESUME_DERIVE ((tls12_server_poll_step_t)4U)
#define TLS12_SERVER_POLL_RESUME_SEND_TICKET ((tls12_server_poll_step_t)5U)
#define TLS12_SERVER_POLL_RESUME_SEND_CCS ((tls12_server_poll_step_t)6U)
#define TLS12_SERVER_POLL_RESUME_SEND_FINISHED ((tls12_server_poll_step_t)7U)
#define TLS12_SERVER_POLL_RESUME_RECV_CCS ((tls12_server_poll_step_t)8U)
#define TLS12_SERVER_POLL_RESUME_RECV_FINISHED ((tls12_server_poll_step_t)9U)
#define TLS12_SERVER_POLL_SEND_CERTIFICATE ((tls12_server_poll_step_t)10U)
#define TLS12_SERVER_POLL_SEND_SERVER_KEY_EXCHANGE ((tls12_server_poll_step_t)11U)
#define TLS12_SERVER_POLL_SEND_CERTIFICATE_REQUEST ((tls12_server_poll_step_t)12U)
#define TLS12_SERVER_POLL_SEND_SERVER_HELLO_DONE ((tls12_server_poll_step_t)13U)
#define TLS12_SERVER_POLL_RECV_CERTIFICATE ((tls12_server_poll_step_t)14U)
#define TLS12_SERVER_POLL_RECV_CLIENT_KEY_EXCHANGE ((tls12_server_poll_step_t)15U)
#define TLS12_SERVER_POLL_COMPUTE_MASTER_SECRET ((tls12_server_poll_step_t)16U)
#define TLS12_SERVER_POLL_DERIVE_KEYS ((tls12_server_poll_step_t)17U)
#define TLS12_SERVER_POLL_RECV_CERTIFICATE_VERIFY ((tls12_server_poll_step_t)18U)
#define TLS12_SERVER_POLL_RECV_CCS ((tls12_server_poll_step_t)19U)
#define TLS12_SERVER_POLL_RECV_FINISHED ((tls12_server_poll_step_t)20U)
#define TLS12_SERVER_POLL_SEND_TICKET ((tls12_server_poll_step_t)21U)
#define TLS12_SERVER_POLL_SEND_CCS ((tls12_server_poll_step_t)22U)
#define TLS12_SERVER_POLL_SEND_FINISHED ((tls12_server_poll_step_t)23U)
#define TLS12_SERVER_POLL_CACHE_SESSION ((tls12_server_poll_step_t)24U)
#define TLS12_SERVER_POLL_COMPLETE ((tls12_server_poll_step_t)25U)


/* ---- Handshake transcript ----------------------------------------------------------------
 * TLS 1.2 keeps no raw copy of the handshake messages. Every message is absorbed, when it is
 * added, into one running hash state per algorithm that can still be needed (heap, released
 * when the handshake completes):
 *   - the PRF hash for Finished (RFC 5246 7.4.9) and the RFC 7627 session_hash, or MD5 and
 *     SHA-1 for TLS 1.0/1.1 (RFC 2246 7.4.9);
 *   - the CertificateVerify hash (RFC 5246 7.4.8), which can differ from the PRF hash.
 * The set starts with every hash the PRF or a CertificateVerify could need (before ServerHello
 * the PRF hash is unknown) and is narrowed with tls12_transcript_keep() once the cipher suite
 * and the CertificateVerify scheme are known. A value needed mid-handshake (Finished,
 * session_hash, CertificateVerify) is taken by finalizing a copy of the state.
 */
#define TLS12_TH_MD5        0U
#define TLS12_TH_SHA1       1U
#define TLS12_TH_SHA256     2U
#define TLS12_TH_SHA384     3U
#define TLS12_TH_COUNT      4U
#define TLS12_TH_BIT(slot)  ((uint8_t)(1U << (slot)))
#define TLS12_TH_MASK_MD5_SHA1 ((uint8_t)(TLS12_TH_BIT(TLS12_TH_MD5) | TLS12_TH_BIT(TLS12_TH_SHA1)))
/** Hashes a TLS 1.2 CertificateVerify may use (both directions): SHA-256 and SHA-384. */
#define TLS12_TH_MASK_CV    ((uint8_t)(TLS12_TH_BIT(TLS12_TH_SHA256) | TLS12_TH_BIT(TLS12_TH_SHA384)))
/** RFC 7627 session_hash: up to 48 bytes (SHA-384); 36 for TLS 1.0/1.1 (MD5 || SHA-1). */
#define TLS12_SESSION_HASH_MAX_LEN 48U

/** One transcript hash state: MD5 / SHA-1 / SHA-256 use noxtls_sha_ctx_t, SHA-384 the SHA-512 core
 *  state. Each slot is allocated at the exact size of its member (tls12_th_state_size()). */
typedef union
{
    noxtls_sha_ctx_t md;
#if NOXTLS_FEATURE_SHA384
    noxtls_sha512_ctx_t sha384;
#endif
} tls12_th_state_t;

struct tls12_transcript_s
{
    void *state[TLS12_TH_COUNT];                     /* running hash per slot (tls12_th_state_t member); NULL = not needed */
    uint8_t session_hash[TLS12_SESSION_HASH_MAX_LEN]; /* RFC 7627 session_hash (through ClientKeyExchange) */
    uint8_t session_hash_len;
    uint8_t failed;                                   /* an update failed: every later digest fails */
};


#if TLS12_SESSION_CACHE_SIZE > 0U
static tls12_session_cache_entry_t g_tls12_session_cache[TLS12_SESSION_CACHE_SIZE];
static uint32_t g_tls12_session_cache_rr = 0U;
#endif
#if TLS12_TICKET_CACHE_SIZE > 0U
static tls12_ticket_cache_entry_t g_tls12_ticket_cache[TLS12_TICKET_CACHE_SIZE];
static uint32_t g_tls12_ticket_cache_rr = 0U;
#endif

static noxtls_return_t tls12_transcript_update(tls12_context_t *ctx, const uint8_t *data, uint32_t len);
static void tls12_transcript_free(tls12_context_t *ctx);
static void tls12_transcript_keep(tls12_context_t *ctx, uint8_t mask);
static uint8_t tls12_th_prf_mask(const tls12_context_t *ctx);
static noxtls_return_t tls12_transcript_capture_session_hash(tls12_context_t *ctx);
static noxtls_return_t tls12_transcript_add_seq(tls12_context_t *ctx, const uint8_t *msg, uint32_t len, uint16_t message_seq);
static noxtls_return_t tls12_transcript_add_tx(tls12_context_t *ctx, const uint8_t *msg, uint32_t len);
static noxtls_return_t tls12_transcript_add_rx(tls12_context_t *ctx, const uint8_t *msg, uint32_t len);
static int tls12_is_dtls(const tls12_context_t *ctx);
#if NOXTLS_FEATURE_ASYNC_PRIVATE_KEY
static void tls12_async_reset(tls12_context_t *ctx);
#endif
#if NOXTLS_FEATURE_DTLS
static noxtls_return_t tls12_dtls_send_finished(tls12_context_t *ctx, const uint8_t *finished, uint32_t finished_len);
static noxtls_return_t tls12_dtls_finished_to_tls(const tls12_context_t *ctx, const uint8_t *in, uint32_t in_len,
                                                  uint8_t *out, uint16_t *message_seq);
static void tls12_dtls_peer_finished_done(tls12_context_t *ctx, uint16_t message_seq);
#if NOXTLS_FEATURE_DTLS12_CID
static noxtls_return_t tls12_dtls_open_cid_cb(dtls_context_t *dctx, uint8_t *data, uint32_t len,
                                              uint8_t *inner_type, uint32_t *content_off,
                                              uint32_t *content_len);
#endif
static noxtls_return_t tls12_dtls_protect_record_cb(dtls_context_t *dctx, uint8_t type,
                                                    const uint8_t *in, uint32_t in_len,
                                                    uint8_t *out, uint32_t *out_len);
#endif
/**
 * @brief Free the parsed peer certificate view (server_cert_parsed or client_cert_parsed).
 * @internal
 *
 * The parsed certificate borrows ctx->server_cert / ctx->client_cert (DER), so it must be
 * released before that DER is freed or replaced. The DER itself is kept.
 * Used by both roles, so it is defined outside the client/server blocks.
 *
 * @param[in,out] ctx TLS 1.2 context.
 * @param[in] client_cert Nonzero for client_cert_parsed (server role), zero for server_cert_parsed.
 */
static void tls12_release_peer_cert_parsed(tls12_context_t *ctx, int client_cert)
{
    void **slot = (client_cert != 0) ? &ctx->client_cert_parsed : &ctx->server_cert_parsed;

    if(*slot != NULL) {
        (void)noxtls_x509_certificate_free((x509_certificate_t*)(*slot));
        (void)noxtls_free(*slot);
        *slot = NULL;
    }
}

/**
 * @brief Alert for a certificate that did not verify (RFC 5246 7.2.2, RFC 8446 6.2).
 * @internal
 *
 * @param[in] rc Rc.
 * @return Computed value.
 */
static uint8_t tls12_cert_alert_for(noxtls_return_t rc)
{
    uint8_t alert = TLS_ALERT_BAD_CERTIFICATE;

    if((rc == NOXTLS_RETURN_CERT_EXPIRED) || (rc == NOXTLS_RETURN_CERT_NOT_YET_VALID)) {
        alert = TLS_ALERT_CERTIFICATE_EXPIRED;
    } else if(rc == NOXTLS_RETURN_CERT_REVOKED) {
        alert = TLS_ALERT_CERTIFICATE_REVOKED;
    } else if(rc == NOXTLS_RETURN_CERT_VERIFY_CHAIN_FAILED) {
        alert = TLS_ALERT_UNKNOWN_CA;
    } else {
        /* MISRA 15.7: bad_certificate. */
    }
    return alert;
}

#if NOXTLS_FEATURE_TLS_CLIENT
static int tls12_cipher_suite_needs_server_key_exchange(uint16_t cs);
#endif /* NOXTLS_FEATURE_TLS_CLIENT */
#if (NOXTLS_FEATURE_RSA || NOXTLS_FEATURE_ECDSA) && NOXTLS_FEATURE_TLS_CLIENT
static noxtls_return_t tls12_sig_hash_to_noxtls(uint8_t hash_id, noxtls_hash_algos_t *hash_algo);
#endif
#if NOXTLS_FEATURE_TLS_CLIENT
static int tls12_client_offered_sig_scheme(const tls12_context_t *ctx, const tls_signature_algorithms_extension_t *sent, uint16_t sig_scheme);
static noxtls_return_t tls12_client_maybe_abbreviated_after_sh(tls12_context_t *ctx, int *did_abbreviated);
#endif /* NOXTLS_FEATURE_TLS_CLIENT */
static int tls12_ecjpake_is_active(const tls12_context_t *ctx);

/* DTLS 1.2 caller-polled handshakes: every suite with NOXTLS_FEATURE_DTLS12_NONBLOCKING,
 * otherwise EC-JPAKE contexts only. */
/**
 * @brief Handle TLS 1.2 DTLS poll allowed.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_dtls_poll_allowed(const tls12_context_t *ctx)
{
#if NOXTLS_FEATURE_DTLS12_NONBLOCKING
    (void)ctx;
    return 1;
#else
    return tls12_ecjpake_is_active(ctx);
#endif
}

#if NOXTLS_FEATURE_TLS_SERVER
static int tls12_ecjpake_is_negotiated(const tls12_context_t *ctx);
static void tls12_server_binding(const tls12_context_t *ctx, uint8_t *out);
#endif /* NOXTLS_FEATURE_TLS_SERVER */
#if NOXTLS_FEATURE_TLS12_PSK
static noxtls_return_t tls12_psk_send_key_exchange(tls12_context_t *ctx, uint8_t hs_type);
#if NOXTLS_FEATURE_TLS_CLIENT
static noxtls_return_t tls12_psk_client_recv_ske(tls12_context_t *ctx, tls_record_t *record);
#endif
#if NOXTLS_FEATURE_TLS_SERVER
static noxtls_return_t tls12_psk_send_server_key_exchange(tls12_context_t *ctx);
static uint16_t tls12_psk_server_select(const tls12_context_t *ctx, const uint8_t *offered, uint32_t count);
static int tls12_psk_server_allows(const tls12_context_t *ctx, uint16_t cs);
#endif
#endif /* NOXTLS_FEATURE_TLS12_PSK */
#if NOXTLS_FEATURE_DTLS_ECJPAKE
#if NOXTLS_FEATURE_TLS_CLIENT
static noxtls_return_t tls12_ecjpake_send_client_key_exchange(tls12_context_t *ctx);
#endif /* NOXTLS_FEATURE_TLS_CLIENT */
#if NOXTLS_FEATURE_TLS_SERVER
static noxtls_return_t tls12_ecjpake_send_server_key_exchange(tls12_context_t *ctx);
#endif /* NOXTLS_FEATURE_TLS_SERVER */
#endif

#if NOXTLS_FEATURE_TLS_CLIENT
/*
 * TLS 1.2 client signature_algorithms offer (RFC 5246 §7.4.1.4.1; RSA-PSS rsae code points
 * per RFC 8446 §4.2.3). The same table builds the ClientHello extension and gates the
 * ServerKeyExchange SignatureAndHashAlgorithm, so the client only accepts a scheme it
 * advertised (and can verify). Order is the client preference order. SHA-1 schemes
 * (RFC 9155 deprecates them) only with NOXTLS_TLS12_ENABLE_SHA1_SIGNATURES; MD5 never.
 */
static const uint16_t tls12_client_sig_schemes[] = {
    0x0401U, /* rsa_pkcs1_sha256 */
    0x0501U, /* rsa_pkcs1_sha384 */
#if NOXTLS_TLS12_SHA1_SIGNATURES
    0x0201U, /* rsa_pkcs1_sha1 */
#endif
    0x0403U, /* ecdsa_secp256r1_sha256 */
    0x0503U, /* ecdsa_secp384r1_sha384 */
#if NOXTLS_TLS12_SHA1_SIGNATURES
    0x0203U, /* ecdsa_sha1 */
#endif
    0x0601U, /* rsa_pkcs1_sha512 */
    0x0603U, /* ecdsa_secp521r1_sha512 */
    0x0804U, /* rsa_pss_rsae_sha256 */
    0x0805U, /* rsa_pss_rsae_sha384 */
    0x0806U  /* rsa_pss_rsae_sha512 */
};
#endif /* NOXTLS_FEATURE_TLS_CLIENT */
#define TLS12_CLIENT_SIG_SCHEME_COUNT \
    ((uint32_t)(sizeof(tls12_client_sig_schemes) / sizeof(tls12_client_sig_schemes[0])))

#if NOXTLS_FEATURE_TLS_CLIENT || NOXTLS_FEATURE_TLS_SERVER
/**
 * @brief SHA-256 of a name compared on resumption (SNI host_name, ALPN protocol).
 * @internal
 *
 * @param[in] name The name bytes (may be NULL when len is 0).
 * @param[in] len The name length; 0 means absent.
 * @param[out] digest 32-byte digest (zero when absent).
 * @return 1 when the name is present, else 0.
 */
static uint8_t tls12_name_digest(const uint8_t *name, uint32_t len, uint8_t *digest)
{
    noxtls_sha_ctx_t sha_ctx;

    noxtls_secure_zero(digest, (size_t)32U);
    if((name == NULL) || (len == 0U)) {
        return 0U;
    }
    if(noxtls_sha256_init(&sha_ctx, NOXTLS_HASH_SHA_256) != NOXTLS_RETURN_SUCCESS) {
        return 0U;
    }
    (void)noxtls_sha256_update(&sha_ctx, name, len);
    (void)noxtls_sha256_finish(&sha_ctx, digest);
    return 1U;
}
#endif /* NOXTLS_FEATURE_TLS_CLIENT || NOXTLS_FEATURE_TLS_SERVER */

#if NOXTLS_FEATURE_TLS_CLIENT
/* Client-side ticket from the last TLS 1.2 handshake (opaque ticket + master secret), bound to
 * the server_name, protocol version, and cipher_suite verified when the session was established. */
static struct {
    uint8_t ticket[TLS12_TICKET_MAX_LEN];
    uint16_t ticket_len;
    uint8_t master_secret[48];
    uint16_t cipher_suite;
    uint16_t version;
    uint8_t extended_master_secret;
    uint8_t server_name_present;
    uint8_t server_name_digest[32];
    uint8_t in_use;
} g_tls12_client_session;

#endif /* NOXTLS_FEATURE_TLS_CLIENT */

/**
 * @brief Wipe the process-global TLS 1.2 resumption state.
 *
 * Clears the server session-ID cache, the server ticket cache and the client session (ticket
 * and master secret). Master secrets otherwise stay in static memory until their slot is
 * reused. Not synchronised: call when no TLS 1.2 handshake is in progress.
 */
void noxtls_tls12_session_stores_clear(void)
{
    NOXTLS_TLS12_CACHE_LOCK();
#if TLS12_SESSION_CACHE_SIZE > 0U
    noxtls_secure_zero(g_tls12_session_cache, sizeof(g_tls12_session_cache));
    g_tls12_session_cache_rr = 0U;
#endif
#if TLS12_TICKET_CACHE_SIZE > 0U
    noxtls_secure_zero(g_tls12_ticket_cache, sizeof(g_tls12_ticket_cache));
    g_tls12_ticket_cache_rr = 0U;
#endif
#if NOXTLS_FEATURE_TLS_CLIENT
    noxtls_secure_zero(&g_tls12_client_session, sizeof(g_tls12_client_session));
#endif
    NOXTLS_TLS12_CACHE_UNLOCK();
#if NOXTLS_FEATURE_TLS_STATELESS_TICKETS
    noxtls_tls_ticket_keys_clear();
#endif
}

/**
 * @brief Client-side TLS 1.2 session ticket cache (for BoGo/multi-connection resume).
 *
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_tls12_client_session_has_ticket(void)
{
#if NOXTLS_FEATURE_TLS_CLIENT
    int has = 0;
    NOXTLS_TLS12_CACHE_LOCK();
    has = (((g_tls12_client_session.in_use != 0U) && (g_tls12_client_session.ticket_len > 0U)) ? 1 : 0);
    NOXTLS_TLS12_CACHE_UNLOCK();
    return has;
#else
    return 0;
#endif
}

/**
 * @brief Handle TLS 1.2 client session ticket length.
 *
 * @return Computed value.
 */
uint16_t noxtls_tls12_client_session_ticket_len(void)
{
#if NOXTLS_FEATURE_TLS_CLIENT
    uint16_t len = 0U;
    NOXTLS_TLS12_CACHE_LOCK();
    len = (g_tls12_client_session.in_use != 0U) ? g_tls12_client_session.ticket_len : 0U;
    NOXTLS_TLS12_CACHE_UNLOCK();
    return len;
#else
    return 0U;
#endif
}

#if NOXTLS_FEATURE_TLS_CLIENT
/**
 * @brief Handle TLS 1.2 client session matches name locked.
 * @internal
 *
 * @param[in] server_name Server name.
 * @param[in] server_name_len Server name length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_client_session_matches_name_locked(const uint8_t *server_name, uint16_t server_name_len)
{
    uint8_t digest[32];
    uint8_t present = 0U;
    int matched = 0;

    if((g_tls12_client_session.in_use == 0U) || (g_tls12_client_session.ticket_len == 0U)) {
        return 0;
    }
    present = tls12_name_digest(server_name, (uint32_t)server_name_len, digest);
    if((server_name != NULL) && (server_name_len > 0U) && (present == 0U)) {
        return 0;
    }
    if(present != g_tls12_client_session.server_name_present) {
        return 0;
    }
    matched = (present == 0U) ? 1 : 0;
    if(matched == 0) {
        matched = (noxtls_ct_memcmp(digest, g_tls12_client_session.server_name_digest, sizeof(digest)) == 0) ? 1 : 0;
    }
    return matched;
}
#endif /* NOXTLS_FEATURE_TLS_CLIENT */

/**
 * @brief Returns 1 when a ticket is cached for exactly this server_name (NULL/0 matches only an unnamed session).
 *
 * @param[in] server_name Server name.
 * @param[in] server_name_len Server name length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_tls12_client_session_matches_name(const uint8_t *server_name, uint16_t server_name_len)
{
#if NOXTLS_FEATURE_TLS_CLIENT
    int matched = 0;
    NOXTLS_TLS12_CACHE_LOCK();
    matched = tls12_client_session_matches_name_locked(server_name, server_name_len);
    NOXTLS_TLS12_CACHE_UNLOCK();
    return matched;
#else
    (void)server_name;
    (void)server_name_len;
    return 0;
#endif
}

/**
 * @brief Handle TLS 1.2 client session copy ticket.
 *
 * @param[out] out Output buffer.
 * @param[in] out_cap Out capacity.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_client_session_copy_ticket(uint8_t *out, uint16_t out_cap, uint16_t *out_len)
{
    if(out_len == NULL) {
        return NOXTLS_RETURN_NULL;
    }
#if NOXTLS_FEATURE_TLS_CLIENT
    NOXTLS_TLS12_CACHE_LOCK();
    if((g_tls12_client_session.in_use == 0U) || (g_tls12_client_session.ticket_len == 0U)) {
        *out_len = 0U;
        NOXTLS_TLS12_CACHE_UNLOCK();
        return NOXTLS_RETURN_FAILED;
    }
    if((out == NULL) || (out_cap < g_tls12_client_session.ticket_len)) {
        NOXTLS_TLS12_CACHE_UNLOCK();
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    (void)noxtls_copy_u8(out, (size_t)((size_t)g_tls12_client_session.ticket_len), g_tls12_client_session.ticket, (size_t)((size_t)g_tls12_client_session.ticket_len));
    *out_len = g_tls12_client_session.ticket_len;
    NOXTLS_TLS12_CACHE_UNLOCK();
    return NOXTLS_RETURN_SUCCESS;
#else
    *out_len = 0U;
    (void)out;
    (void)out_cap;
    return NOXTLS_RETURN_FAILED;
#endif
}

/**
 * @brief Replace an owned identity buffer with an exact-length copy of src.
 * @internal
 *
 * @param[out] dst Output buffer.
 * @param[in,out] dst_len Dst length.
 * @param[in] src Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return SUCCESS, or NOT_ENOUGH_MEMORY (the identity is then cleared).
 */
static noxtls_return_t tls12_identity_set(uint8_t **dst, uint16_t *dst_len, const uint8_t *src, uint16_t len)
{
    if(*dst != NULL) {
        noxtls_secure_zero(*dst, (size_t)*dst_len);
        (void)noxtls_free(*dst);
        *dst = NULL;
    }
    *dst_len = 0U;
    if((src == NULL) || (len == 0U)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    *dst = (uint8_t *)NOXTLS_MALLOC((size_t)len);
    if(*dst == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    (void)noxtls_copy_u8(*dst, (size_t)len, src, (size_t)len);
    *dst_len = len;
    return NOXTLS_RETURN_SUCCESS;
}

static noxtls_return_t tls12_recv_record(tls12_context_t *ctx, tls_record_t *record);

#if NOXTLS_FEATURE_TLS_CLIENT

/**
 * @brief Handle TLS 1.2 client session store.
 * @internal
 *
 * @param[in] ticket Ticket.
 * @param[in] ticket_len Ticket length.
 * @param[in] master_secret Master secret.
 * @param[in] cipher_suite TLS cipher suite identifier.
 * @param[in] version Version.
 * @param[in] ems Ems.
 * @param[in] server_name Server name.
 * @param[in] server_name_len Server name length.
 */
static void tls12_client_session_store(const uint8_t *ticket, uint16_t ticket_len,
                                       const uint8_t master_secret[48], uint16_t cipher_suite,
                                       uint16_t version,
                                       uint8_t ems, const uint8_t *server_name, uint16_t server_name_len)
{
    uint8_t digest[32];
    uint8_t name_present = 0U;

    if((ticket == NULL) || (ticket_len == 0U) || (ticket_len > TLS12_TICKET_MAX_LEN) || (master_secret == NULL)) {
        return;
    }
    name_present = tls12_name_digest(server_name, (uint32_t)server_name_len, digest);
    if((server_name != NULL) && (server_name_len > 0U) && (name_present == 0U)) {
        return; /* A named session must never be stored as an unnamed one. */
    }
    NOXTLS_TLS12_CACHE_LOCK();
    (void)noxtls_copy_u8(g_tls12_client_session.ticket, (size_t)((size_t)ticket_len), ticket, (size_t)((size_t)ticket_len));
    g_tls12_client_session.ticket_len = ticket_len;
    (void)noxtls_copy_u8(g_tls12_client_session.master_secret, (size_t)((size_t)48), master_secret, (size_t)((size_t)48));
    g_tls12_client_session.cipher_suite = cipher_suite;
    g_tls12_client_session.version = version;
    g_tls12_client_session.extended_master_secret = ems;
    g_tls12_client_session.server_name_present = name_present;
    (void)noxtls_copy_u8(g_tls12_client_session.server_name_digest, sizeof(g_tls12_client_session.server_name_digest),
                         digest, sizeof(digest));
    g_tls12_client_session.in_use = 1U;
    NOXTLS_TLS12_CACHE_UNLOCK();
}

/**
 * @brief 1 when this client has its own trust rules (policy or certificate callbacks).
 * @internal
 *
 * The client session store is process-global, so such a connection neither uses nor fills it:
 * a resumed handshake would skip the certificate checks of this context.
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_client_private_trust(const tls12_context_t *ctx)
{
    /* A raw public key is trusted for one connection's pinned key, never for the whole process. */
    int private_trust = ((ctx->client_verify_policy != NULL) || (ctx->client_accept_server_rpk != 0U)) ? 1 : 0;
#if NOXTLS_FEATURE_TLS_APP_CALLBACKS
    if(noxtls_tls_app_has_verify_hooks(ctx->app_hooks) != 0) {
        private_trust = 1;
    }
#endif
    return private_trust;
}

/**
 * @brief Add a length-prefixed field to the trust fingerprint.
 * @internal
 *
 * @param[in,out] sha Sha.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_trust_add(noxtls_sha_ctx_t *sha, const uint8_t *data, uint32_t len)
{
    const uint8_t prefix[4] = { (uint8_t)(len >> 24U), (uint8_t)(len >> 16U), (uint8_t)(len >> 8U), (uint8_t)len };
    noxtls_return_t rc = noxtls_sha256_update(sha, prefix, (uint32_t)sizeof(prefix));

    if((rc == NOXTLS_RETURN_SUCCESS) && (len > 0U)) {
        rc = noxtls_sha256_update(sha, data, len);
    }
    return rc;
}

/**
 * @brief Handle TLS 1.2 trust add 32-bit.
 * @internal
 *
 * @param[in,out] sha Sha.
 * @param[in] value Value.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_trust_add_u32(noxtls_sha_ctx_t *sha, uint32_t value)
{
    const uint8_t bytes[4] = { (uint8_t)(value >> 24U), (uint8_t)(value >> 16U), (uint8_t)(value >> 8U),
                               (uint8_t)value };

    return tls12_trust_add(sha, bytes, (uint32_t)sizeof(bytes));
}

/**
 * @brief Record a digest of what this client trusts the server by, for session export and import.
 * @internal
 *
 * Only values that mean the same in another process go in (noxtls_tls12_session_import()).
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 */
static void tls12_client_trust_fingerprint(tls12_context_t *ctx)
{
    static const uint8_t label[] = "noxtls tls12 session trust v1";
    const noxtls_x509_verify_policy_t *policy = ctx->client_verify_policy;
    noxtls_sha_ctx_t sha;
    noxtls_return_t rc;
    uint32_t i;

    ctx->trust_fingerprint_valid = 0U;
    rc = noxtls_sha256_init(&sha, NOXTLS_HASH_SHA_256);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = tls12_trust_add(&sha, label, (uint32_t)sizeof(label));
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = tls12_trust_add_u32(&sha, (uint32_t)ctx->client_accept_server_rpk);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = tls12_trust_add(&sha, ctx->rpk_expected_peer,
                             (ctx->rpk_expected_peer != NULL) ? ctx->rpk_expected_peer_len : 0U);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = tls12_trust_add_u32(&sha, (policy != NULL) ? 1U : 0U);
    }
    if(policy != NULL) {
        const uint32_t count = (policy->trust_anchors != NULL) ? policy->trust_anchors->count : 0U;

        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = tls12_trust_add_u32(&sha, count);
        }
        for(i = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (i < count); i += 1U) {
            rc = tls12_trust_add(&sha, policy->trust_anchors->certs[i].raw_data,
                                 policy->trust_anchors->certs[i].raw_data_len);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = tls12_trust_add_u32(&sha, policy->required_eku);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = tls12_trust_add_u32(&sha, (uint32_t)policy->required_key_usage);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = tls12_trust_add_u32(&sha, (uint32_t)policy->require_key_usage_extension);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = tls12_trust_add_u32(&sha, (uint32_t)policy->time_mode);
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = tls12_trust_add_u32(&sha, (uint32_t)policy->require_crl_coverage);
        }
    }
#if NOXTLS_FEATURE_TLS_APP_CALLBACKS
    if(noxtls_tls_app_has_verify_hooks(ctx->app_hooks) != 0) {
        const noxtls_x509_spki_pin_set_t *pins = ctx->app_hooks->spki_pins;

        uint32_t set_hooks = (ctx->app_hooks->verify_callback != NULL) ? 1U : 0U;

        set_hooks |= (ctx->app_hooks->ca_lookup.callback != NULL) ? (uint32_t)2U : (uint32_t)0U;
        set_hooks |= (ctx->app_hooks->ca_lookup.exclusive != 0U) ? (uint32_t)4U : (uint32_t)0U;
        set_hooks |= (pins != NULL) ? (uint32_t)8U : (uint32_t)0U;
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = tls12_trust_add_u32(&sha, set_hooks);
        }
        if((rc == NOXTLS_RETURN_SUCCESS) && (pins != NULL)) {
            rc = tls12_trust_add_u32(&sha, (uint32_t)pins->leaf_only);
            for(i = 0U; (rc == NOXTLS_RETURN_SUCCESS) && (i < pins->count); i += 1U) {
                rc = tls12_trust_add(&sha, pins->pins[i], NOXTLS_X509_SPKI_PIN_LEN);
            }
        }
    }
#endif
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_sha256_finish(&sha, ctx->trust_fingerprint);
    }
    ctx->trust_fingerprint_valid = (rc == NOXTLS_RETURN_SUCCESS) ? 1U : 0U;
}

/**
 * @brief Whether this connection offered the stored ticket and may resume its session.
 * @internal
 *
 * Abbreviated resumption is the only peer authentication on the connection, so it is allowed
 * only for the ticket sent in this ClientHello and the server_name the session was verified for.
 *
 * @param[in] ctx The client context.
 * @return 1 when resumption is allowed, else 0.
 */
static int tls12_client_session_was_offered_locked(const tls12_context_t *ctx)
{
    if((ctx == NULL) || (ctx->client_offered_session_ticket == 0U) ||
       (ctx->resumption_identity == NULL) || (tls12_client_private_trust(ctx) != 0) ||
       (ctx->resumption_identity_len != g_tls12_client_session.ticket_len)) {
        return 0;
    }
    if(tls12_client_session_matches_name_locked(ctx->server_name, ctx->server_name_len) == 0) {
        return 0;
    }
    return (noxtls_ct_memcmp(ctx->resumption_identity, g_tls12_client_session.ticket,
                             (size_t)ctx->resumption_identity_len) == 0) ? 1 : 0;
}

#if NOXTLS_FEATURE_THREADING
/**
 * @brief Copy the shared client session into @p ctx as the one this ClientHello offers. Lock held.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 */
static void tls12_client_session_snapshot_locked(tls12_context_t *ctx)
{
    (void)noxtls_copy_u8(ctx->offered_master_secret, sizeof(ctx->offered_master_secret),
                         g_tls12_client_session.master_secret, sizeof(ctx->offered_master_secret));
    ctx->offered_cipher_suite = g_tls12_client_session.cipher_suite;
    ctx->offered_version = g_tls12_client_session.version;
    ctx->offered_ems = g_tls12_client_session.extended_master_secret;
    ctx->offered_valid = 1U;
}

/**
 * @brief Take the ticket to offer and its secrets in one critical section.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[out] out Output buffer.
 * @param[in] out_cap Out capacity.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_client_session_offer(tls12_context_t *ctx, uint8_t *out, uint16_t out_cap,
                                                  uint16_t *out_len)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    *out_len = 0U;
    ctx->offered_valid = 0U;
    NOXTLS_TLS12_CACHE_LOCK();
    if((tls12_client_session_matches_name_locked(ctx->server_name, ctx->server_name_len) != 0) &&
       (g_tls12_client_session.ticket_len <= out_cap)) {
        (void)noxtls_copy_u8(out, (size_t)out_cap, g_tls12_client_session.ticket,
                             (size_t)g_tls12_client_session.ticket_len);
        *out_len = g_tls12_client_session.ticket_len;
        tls12_client_session_snapshot_locked(ctx);
        rc = NOXTLS_RETURN_SUCCESS;
    }
    NOXTLS_TLS12_CACHE_UNLOCK();
    return rc;
}
#endif /* NOXTLS_FEATURE_THREADING */

/**
 * @brief 1 when this connection may use the process-global client session.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_client_uses_global_session(const tls12_context_t *ctx)
{
    return ((ctx->session_isolated == 0U) && (tls12_client_private_trust(ctx) == 0)) ? 1 : 0;
}

/**
 * @brief 1 when the imported session was established for this connection's server_name.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_client_own_session_matches_name(const tls12_context_t *ctx)
{
    uint8_t digest[32];
    uint8_t present = tls12_name_digest(ctx->server_name, (uint32_t)ctx->server_name_len, digest);

    if((ctx->server_name != NULL) && (ctx->server_name_len > 0U) && (present == 0U)) {
        return 0; /* A named connection is never treated as unnamed. */
    }
    if(present != ctx->own_session->server_name_present) {
        return 0;
    }
    if(present == 0U) {
        return 1;
    }
    return (noxtls_ct_memcmp(digest, ctx->own_session->server_name_digest, sizeof(digest)) == 0) ? 1 : 0;
}

/**
 * @brief 1 when the imported session may be resumed here: same server_name and same trust rules.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_client_own_session_usable(const tls12_context_t *ctx)
{
    if((tls12_client_own_session_matches_name(ctx) == 0) || (ctx->trust_fingerprint_valid == 0U)) {
        return 0;
    }
    return (noxtls_ct_memcmp(ctx->trust_fingerprint, ctx->own_session->trust_fingerprint,
                             sizeof(ctx->trust_fingerprint)) == 0) ? 1 : 0;
}

/**
 * @brief Wipe and release the per-connection session.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 */
static void tls12_client_own_session_clear(tls12_context_t *ctx)
{
    if(ctx->own_session != NULL) {
        noxtls_secure_zero(ctx->own_session, sizeof(*ctx->own_session));
        (void)noxtls_free(ctx->own_session);
        ctx->own_session = NULL;
    }
}

/**
 * @brief Take the ticket this ClientHello offers: the imported session, else the global one.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[out] out Output buffer.
 * @param[in] out_cap Out capacity.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_client_ticket_offer(tls12_context_t *ctx, uint8_t *out, uint16_t out_cap,
                                                 uint16_t *out_len)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    *out_len = 0U;
    if(ctx->own_session != NULL) {
        if((tls12_client_own_session_usable(ctx) != 0) && (ctx->own_session->ticket_len <= out_cap)) {
            (void)noxtls_copy_u8(out, (size_t)out_cap, ctx->own_session->ticket,
                                 (size_t)ctx->own_session->ticket_len);
            *out_len = ctx->own_session->ticket_len;
            rc = NOXTLS_RETURN_SUCCESS;
        }
    } else if(tls12_client_uses_global_session(ctx) != 0) {
#if NOXTLS_FEATURE_THREADING
        rc = tls12_client_session_offer(ctx, out, out_cap, out_len);
#else
        if(noxtls_tls12_client_session_matches_name(ctx->server_name, ctx->server_name_len) != 0) {
            rc = noxtls_tls12_client_session_copy_ticket(out, out_cap, out_len);
        }
#endif
    } else {
        /* MISRA 15.7: this connection has no session to offer */
    }
    return rc;
}

/**
 * @brief Handle TLS 1.2 client session was offered.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_client_session_was_offered(const tls12_context_t *ctx)
{
    if((ctx != NULL) && (ctx->own_session != NULL)) {
        int matched = ((ctx->client_offered_session_ticket != 0U) &&
                       (ctx->resumption_identity != NULL) &&
                       (ctx->resumption_identity_len == ctx->own_session->ticket_len)) ? 1 : 0;
        if(matched != 0) {
            matched = (noxtls_ct_memcmp(ctx->resumption_identity, ctx->own_session->ticket,
                        (size_t)ctx->resumption_identity_len) == 0) ? 1 : 0;
        }
        if(matched != 0) {
            matched = tls12_client_own_session_usable(ctx);
        }
        return matched;
    }
    if((ctx != NULL) && (ctx->session_isolated != 0U)) {
        return 0;
    }
#if NOXTLS_FEATURE_THREADING
    return ((ctx != NULL) && (ctx->client_offered_session_ticket != 0U) &&
            (ctx->resumption_identity != NULL) && (ctx->offered_valid != 0U)) ? 1 : 0;
#else
    int offered = 0;
    NOXTLS_TLS12_CACHE_LOCK();
    offered = tls12_client_session_was_offered_locked(ctx);
    NOXTLS_TLS12_CACHE_UNLOCK();
    return offered;
#endif
}

/**
 * @brief Handle TLS 1.2 client session load into context.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_client_session_load_into_ctx(tls12_context_t *ctx)
{
    uint8_t cached_master[48];
    uint16_t cached_suite = 0U;
    uint16_t cached_version = 0U;
    uint8_t cached_ems = 0U;
    int offered = 0;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->own_session != NULL) {
        offered = tls12_client_session_was_offered(ctx);
        if(offered != 0) {
            (void)noxtls_copy_u8(cached_master, sizeof(cached_master), ctx->own_session->master_secret,
                                 sizeof(cached_master));
            cached_suite = ctx->own_session->cipher_suite;
            cached_version = ctx->own_session->version;
            cached_ems = ctx->own_session->extended_master_secret;
        }
    } else {
#if NOXTLS_FEATURE_THREADING
    offered = tls12_client_session_was_offered(ctx);
    if(offered != 0) {
        (void)noxtls_copy_u8(cached_master, sizeof(cached_master), ctx->offered_master_secret, sizeof(cached_master));
        cached_suite = ctx->offered_cipher_suite;
        cached_version = ctx->offered_version;
        cached_ems = ctx->offered_ems;
    }
#else
    offered = tls12_client_session_was_offered(ctx);
    if(offered != 0) {
        NOXTLS_TLS12_CACHE_LOCK();
        (void)noxtls_copy_u8(cached_master, sizeof(cached_master), g_tls12_client_session.master_secret, sizeof(cached_master));
        cached_suite = g_tls12_client_session.cipher_suite;
        cached_version = g_tls12_client_session.version;
        cached_ems = g_tls12_client_session.extended_master_secret;
        NOXTLS_TLS12_CACHE_UNLOCK();
    }
#endif
    }

    if(offered == 0) {
        noxtls_secure_zero(cached_master, sizeof(cached_master));
        return NOXTLS_RETURN_FAILED;
    }
    /* RFC 5246 §7.4.1.3 / RFC 5077: abbreviated ServerHello MUST match the cached
     * cipher_suite and protocol version; abort with illegal_parameter on mismatch. */
    if((ctx->cipher_suite != cached_suite) || (ctx->base.base.version != cached_version)) {
        noxtls_secure_zero(cached_master, sizeof(cached_master));
        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_ILLEGAL_PARAMETER);
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }
    /* RFC 7627 5.3: the abbreviated ServerHello must carry extended_master_secret exactly when
     * the original session used it. */
    if(ctx->extended_master_secret_negotiated != cached_ems) {
        noxtls_secure_zero(cached_master, sizeof(cached_master));
        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_HANDSHAKE_FAILURE);
        return NOXTLS_RETURN_TLS_ERROR;
    }
    (void)noxtls_copy_u8(ctx->master_secret, (size_t)48U, cached_master, (size_t)48U);
    noxtls_secure_zero(cached_master, sizeof(cached_master));
    ctx->session_resume = 1U;
    ctx->session_resume_ems = cached_ems;
    ctx->extended_master_secret_negotiated = cached_ems;
    /* Abbreviated handshake: no CertificateVerify, only the PRF hash is needed. */
    tls12_transcript_keep(ctx, tls12_th_prf_mask(ctx));
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Parse TLS 1.2 client new session ticket.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] msg Input data buffer.
 * @param[in] msg_len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_client_parse_new_session_ticket(tls12_context_t *ctx,
                                                             const uint8_t *msg, uint32_t msg_len)
{
    uint32_t payload_len = 0U;
    uint16_t ticket_len = 0U;
    if((ctx == NULL) || (msg == NULL) || (msg_len < (4U + 4U + 2U))) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(msg[0] != TLS_HANDSHAKE_NEW_SESSION_TICKET) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    payload_len = ((uint32_t)msg[1] << 16U) | ((uint32_t)msg[2] << 8U) | (uint32_t)msg[3];
    if(((4U + payload_len) != msg_len) || (payload_len < 6U)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    ticket_len = (uint16_t)(((uint16_t)msg[8] << 8U) | (uint16_t)msg[9]);
    if(((uint32_t)6U + ticket_len) != payload_len) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    /*
     * RFC 5077 3.3: a ticket is opaque<0..2^16-1>; servers that embed the client certificate
     * (OpenSSL with client authentication) issue tickets of several hundred bytes. A ticket
     * larger than this client can store is valid: it is ignored (no resumption), not fatal.
     */
    /*
     * The ticket is authenticated only by the server Finished that follows it: it is held
     * in next_session_identity and committed to the session store by
     * noxtls_tls12_recv_finished() once that Finished verifies.
     */
    (void)tls12_identity_set(&ctx->next_session_identity, &ctx->next_session_identity_len, NULL, 0U);
    if((ticket_len > 0U) && (ticket_len <= TLS12_TICKET_MAX_LEN)) {
        (void)tls12_identity_set(&ctx->next_session_identity, &ctx->next_session_identity_len,
                                 &msg[10], ticket_len);
    }
    (void)tls12_transcript_add_rx(ctx, msg, msg_len);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Peek TLS 1.2 client after server hello.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_client_peek_after_server_hello(tls12_context_t *ctx)
{
    tls_record_t record;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->client_pending_record != NULL) {
        return NOXTLS_RETURN_SUCCESS;
    }
    rc = tls12_recv_record(ctx, &record);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    ctx->client_pending_record = record.data;
    ctx->client_pending_record_len = record.length;
    ctx->client_pending_record_type = record.type;
    record.data = NULL;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Client: copy the resumable session of this connection into caller storage.
 *
 * Valid once the server Finished has verified, also after the connection is closed.
 *
 * @param[in] ctx Client context.
 * @param[out] session Destination; wiped first, left empty on failure.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, NOXTLS_RETURN_BAD_STATE (no completed client handshake) or NOXTLS_RETURN_FAILED (the server issued no usable ticket).
 */
noxtls_return_t noxtls_tls12_session_export(const tls12_context_t *ctx, noxtls_tls12_session_t *session)
{
    const uint8_t *ticket = NULL;
    uint16_t ticket_len = 0U;

    if((ctx == NULL) || (session == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    noxtls_secure_zero(session, sizeof(*session));
    if((ctx->base.base.role != TLS_ROLE_CLIENT) || (ctx->session_exportable == 0U)) {
        return NOXTLS_RETURN_BAD_STATE;
    }
    if(ctx->next_session_identity != NULL) {
        ticket = ctx->next_session_identity;
        ticket_len = ctx->next_session_identity_len;
    } else if(ctx->session_resume != 0U) {
        /* Resumed without a new ticket: the offered one stays valid. */
        ticket = ctx->resumption_identity;
        ticket_len = ctx->resumption_identity_len;
    } else {
        /* MISRA 15.7: no ticket was issued */
    }
    if((ticket == NULL) || (ticket_len == 0U) || ((uint32_t)ticket_len > (uint32_t)TLS12_TICKET_MAX_LEN)) {
        return NOXTLS_RETURN_FAILED;
    }
    session->server_name_present = tls12_name_digest(ctx->server_name, (uint32_t)ctx->server_name_len,
                                                     session->server_name_digest);
    if((ctx->server_name != NULL) && (ctx->server_name_len > 0U) && (session->server_name_present == 0U)) {
        noxtls_secure_zero(session, sizeof(*session));
        return NOXTLS_RETURN_FAILED;
    }
    (void)noxtls_copy_u8(session->ticket, sizeof(session->ticket), ticket, (size_t)ticket_len);
    session->ticket_len = ticket_len;
    (void)noxtls_copy_u8(session->master_secret, sizeof(session->master_secret), ctx->master_secret,
                         sizeof(session->master_secret));
    session->cipher_suite = ctx->cipher_suite;
    session->version = ctx->base.base.version;
    session->extended_master_secret = ctx->extended_master_secret_negotiated;
    if(ctx->trust_fingerprint_valid == 0U) {
        noxtls_secure_zero(session, sizeof(*session));
        return NOXTLS_RETURN_FAILED;
    }
    (void)noxtls_copy_u8(session->trust_fingerprint, sizeof(session->trust_fingerprint), ctx->trust_fingerprint,
                         sizeof(session->trust_fingerprint));
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Client: offer a previously exported session on this connection. Call before connect.
 *
 * The session is copied. It is offered only to the server_name it was established for. A
 * connection with an imported session never reads or writes the process-global client
 * session.
 *
 * A resumed handshake does not repeat certificate verification. The session therefore carries a
 * fingerprint of the trust configuration it was established under, and is offered only when the
 * configuration of @p ctx at connect has the same one; otherwise a full handshake runs. It covers
 * the pinned raw public key and whether raw keys are accepted; the verify policy's trust anchors,
 * EKU, key usage, time mode and CRL coverage setting; the SPKI pins of the application hooks and
 * whether a verify callback and a CA lookup are set. It does not cover what cannot be compared
 * across processes: what the callbacks decide, their user data, CRL contents, the verification
 * time and the global trust store. A change in any of those is not rechecked.
 *
 * @param[in,out] ctx Client context in its initial state.
 * @param[in] session Session from noxtls_tls12_session_export().
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, NOXTLS_RETURN_INVALID_PARAM or NOXTLS_RETURN_NOT_ENOUGH_MEMORY.
 */
noxtls_return_t noxtls_tls12_session_import(tls12_context_t *ctx, const noxtls_tls12_session_t *session)
{
    noxtls_tls12_session_t *copy = NULL;

    if((ctx == NULL) || (session == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((ctx->base.base.role != TLS_ROLE_CLIENT) || (ctx->base.base.state != TLS_STATE_INIT) ||
       (session->ticket_len == 0U) || ((uint32_t)session->ticket_len > (uint32_t)TLS12_TICKET_MAX_LEN) ||
       (session->cipher_suite == 0U) || (session->version != ctx->base.base.version) ||
       (session->extended_master_secret > 1U) || (session->server_name_present > 1U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    copy = (noxtls_tls12_session_t *)NOXTLS_MALLOC(sizeof(*copy));
    if(copy == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    *copy = *session;
    tls12_client_own_session_clear(ctx);
    ctx->own_session = copy;
    ctx->session_isolated = 1U;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Client: choose whether this connection uses the process-global client session.
 *
 * On by default. With @p enable 0 the connection neither offers nor stores it; use
 * noxtls_tls12_session_export() / _import() to resume. Call before connect.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] enable Non-zero to enable, zero to disable.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_set_global_session_cache(tls12_context_t *ctx, int enable)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    ctx->session_isolated = (enable != 0) ? 0U : 1U;
    return NOXTLS_RETURN_SUCCESS;
}

#endif /* NOXTLS_FEATURE_TLS_CLIENT */
/**
 * @brief Extract TLS 1.2 client pending record.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[out] out Output buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_client_take_pending_record(tls12_context_t *ctx, tls_record_t *out)
{
    if((ctx == NULL) || (out == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->client_pending_record == NULL) {
        return NOXTLS_RETURN_FAILED;
    }
    out->type = ctx->client_pending_record_type;
    out->length = ctx->client_pending_record_len;
    out->data = ctx->client_pending_record;
    ctx->client_pending_record = NULL;
    ctx->client_pending_record_len = 0U;
    ctx->client_pending_record_type = 0U;
    /* The stashed record precedes anything still buffered for reassembly: drop the
     * stale partial message (freeing it, not just forgetting the pointer). */
    if(ctx->handshake_rx_buffer != NULL) {
        (void)noxtls_free(ctx->handshake_rx_buffer);
        ctx->handshake_rx_buffer = NULL;
    }
    ctx->handshake_rx_buffer_len = 0U;
    return NOXTLS_RETURN_SUCCESS;
}


/**
 * @brief 1 unless the record layer of this build cannot protect @p cs: 3DES needs NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES (also for TLS 1.0 / 1.1), ARIA-GCM needs NOXTLS_FEATURE_ARIA_CAMELLIA_AEAD. Such a suite is neither selected nor accepted.
 * @internal
 *
 * @param[in] cs Cs.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_suite_record_capable(uint16_t cs)
{
    int capable = 1;

#if !NOXTLS_FEATURE_DES || !NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES
    if((cs == TLS_CIPHER_SUITE_RSA_WITH_3DES_EDE_CBC_SHA) ||
       (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_3DES_EDE_CBC_SHA)) {
        capable = 0;
    }
#endif
#if !NOXTLS_AEAD_HAVE_ARIA
    if((cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_128_GCM_SHA256) ||
       (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_256_GCM_SHA384) ||
       (cs == TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256) ||
       (cs == TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384) ||
       (cs == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256) ||
       (cs == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384)) {
        capable = 0;
    }
#endif
    (void)cs;
    return capable;
}

#if NOXTLS_FEATURE_TLS_CLIENT
/**
 * @brief Handle TLS 1.2 cipher suite needs server key exchange.
 * @internal
 *
 * @param[in] cs Cs.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_cipher_suite_needs_server_key_exchange(uint16_t cs)
{
    switch(cs) {
        case TLS_CIPHER_SUITE_RSA_WITH_3DES_EDE_CBC_SHA:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA256:
        case TLS_CIPHER_SUITE_RSA_WITH_ARIA_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_RSA_WITH_ARIA_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_128_CCM:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_256_CCM:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_128_CCM_8:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_256_CCM_8:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_128_GCM_SHA256:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_256_GCM_SHA384:
            return 0;
        default:
            return 1;
    }
}
#endif /* NOXTLS_FEATURE_TLS_CLIENT */


static void tls12_dtls_on_send_ccs(tls12_context_t *ctx);
static noxtls_return_t tls12_send_protected_alert(tls12_context_t *ctx, uint8_t level, uint8_t desc);
#if NOXTLS_FEATURE_TLS_SERVER
static int tls12_cipher_suite_is_ecdhe_ecdsa(uint16_t cs);
static int tls12_server_suite_permitted(uint16_t version, uint16_t cs);
static int tls12_server_can_offer_cipher_suite(const tls12_context_t *ctx, uint16_t cs);
#endif /* NOXTLS_FEATURE_TLS_SERVER */

/*
 * Several builders lay messages out at fixed offsets (for example ClientHello
 * extensions start TLS_CLIENT_HELLO_BASE_SIZE bytes in). Use the shared
 * handshake workspace only when NOXTLS_TLS_HANDSHAKE_WORKSPACE_SIZE can hold
 * that layout; otherwise return NULL so the caller allocates a dedicated
 * buffer instead of writing past the workspace.
 */
/**
 * @brief Handle TLS 1.2 workspace for.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[in] need Need.
 * @return Pointer to the result on success, or NULL on failure.
 */
static uint8_t *tls12_workspace_for(const tls12_context_t *ctx, uint32_t need)
{
    uint8_t *ws = NULL;
    if((uint32_t)TLS_HANDSHAKE_WORKSPACE_SIZE >= need) {
        ws = ctx->handshake_workspace;
    }
    return ws;
}
#define TLS12_WORKSPACE_FOR(ctx, need)     tls12_workspace_for((ctx), (uint32_t)(need))
static noxtls_return_t tls12_handle_heartbeat_record(tls12_context_t *ctx, uint8_t *record_data, uint32_t record_len);
#if NOXTLS_FEATURE_TLS_SERVER
static noxtls_return_t tls12_send_certificate_status(tls12_context_t *ctx);
static int tls12_server_wants_client_cert(const tls12_context_t *ctx);
#if NOXTLS_FEATURE_TLS_CLIENT
static noxtls_return_t tls12_recv_certificate_status(tls12_context_t *ctx);
#endif /* NOXTLS_FEATURE_TLS_CLIENT */
#endif /* NOXTLS_FEATURE_TLS_SERVER */
#if NOXTLS_FEATURE_TLS_CLIENT
static noxtls_return_t tls12_client_recv_pending_certificate_status(tls12_context_t *ctx);
#endif /* NOXTLS_FEATURE_TLS_CLIENT */
#if NOXTLS_FEATURE_ECDSA
static uint32_t tls12_ecdsa_signature_to_der(const ecdsa_signature_t *sig, uint8_t *der, uint32_t der_max);
#endif
#if NOXTLS_FEATURE_TLS_CLIENT
static noxtls_return_t tls12_client_recv_optional_certificate_request(tls12_context_t *ctx);
static noxtls_return_t tls12_client_send_certificate(tls12_context_t *ctx);
static noxtls_return_t tls12_client_send_certificate_verify(tls12_context_t *ctx);
#endif /* NOXTLS_FEATURE_TLS_CLIENT */

/**
 * @brief 1 when application certificate callbacks are attached.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static NOXTLS_UNUSED_ATTR int tls12_verify_hooks(const tls12_context_t *ctx)
{
#if NOXTLS_FEATURE_TLS_APP_CALLBACKS
    return noxtls_tls_app_has_verify_hooks(ctx->app_hooks);
#else
    (void)ctx;
    return 0;
#endif
}

#if NOXTLS_FEATURE_TLS_SERVER
/**
 * @brief Server: whether the ClientHello client_certificate_type extension (RFC 7250 section 4.1) lists RawPublicKey.
 * @internal
 *
 * @param[in] ctx TLS 1.2 server context with the parsed ClientHello extensions.
 * @return 1 when RawPublicKey is listed, 0 when the extension is absent or does not list it, -1 when the extension is malformed.
 */
static int tls12_server_client_offers_rpk(tls12_context_t *ctx)
{
    tls_extension_t *ext = NULL;
    uint32_t i;
    int offered = 0;

    if((noxtls_tls_find_extension(&ctx->client_extensions, TLS_EXTENSION_CLIENT_CERTIFICATE_TYPE,
                                  &ext) == NOXTLS_RETURN_SUCCESS) && (ext != NULL)) {
        /* CertificateType client_certificate_types<1..2^8-1> fills the extension. */
        if((ext->data == NULL) || (ext->length < 2U) ||
           ((uint32_t)ext->data[0] != ((uint32_t)ext->length - 1U))) {
            offered = -1;
        } else {
            for(i = 1U; i < (uint32_t)ext->length; i++) {
                if(ext->data[i] == TLS_CERT_TYPE_RAW_PUBLIC_KEY) {
                    offered = 1;
                }
            }
        }
    }
    return offered;
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */

/**
 * @brief Check if a cipher suite supports encrypt then MAC
 * @internal
 *
 * @param[in] suite The cipher suite to check if it supports encrypt then MAC
 * @return 1 if the cipher suite supports encrypt then MAC, 0 otherwise
 */
static int tls12_suite_supports_encrypt_then_mac(uint16_t suite)
{
    switch(suite) {
        case TLS_CIPHER_SUITE_RSA_WITH_3DES_EDE_CBC_SHA:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_3DES_EDE_CBC_SHA:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CBC_SHA:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_CBC_SHA:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_CBC_SHA:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CBC_SHA256:
        case TLS_CIPHER_SUITE_RSA_WITH_ARIA_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_RSA_WITH_ARIA_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384:
            return 1;
        default:
#if NOXTLS_FEATURE_TLS12_PSK
            if((tls12_psk_kx(suite) != TLS12_PSK_KX_NONE) &&
               (tls12_psk_suite_find(suite)->bulk == TLS12_PSK_BULK_CBC)) {
                return 1;
            }
#endif
            return 0;
    }
}

/**
 * @brief Initialize TLS 1.2 context
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] role TLS endpoint role (client or server).
 * @param[in] version Version.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_context_init_with_version(tls12_context_t *ctx, tls_role_t role, uint16_t version)
{
    noxtls_return_t rc;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    /* Start from a fully zeroed context: not every field is assigned below (e.g.
     * require_client_auth was left indeterminate), and the storage may be reused. */
    noxtls_secure_zero(ctx, sizeof(*ctx));
    /* For TLS 1.0/1.1 use plain TLS context init; for TLS/DTLS 1.2 use noxtls_dtls_context_init */
    if(version == TLS_VERSION_1_0 || version == TLS_VERSION_1_1) {
        noxtls_secure_zero(&ctx->base, sizeof(dtls_context_t));
        rc = noxtls_tls_context_init(&ctx->base.base, role, version);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    } else {
        rc = NOXTLS_DTLS_BASE_INIT(&ctx->base, role, version);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }
    
    ctx->record_workspace = NULL;
    ctx->record_workspace_owned = 0U;
    ctx->handshake_workspace = NULL;
    ctx->handshake_workspace_owned = 0U;
    if(version == TLS_VERSION_1_2) {
        /* No record workspace: records are protected in the record TX buffer and opened in
         * place in their receive buffer. */
        ctx->handshake_workspace = (uint8_t*)NOXTLS_MALLOC(TLS_HANDSHAKE_WORKSPACE_SIZE);
        if(ctx->handshake_workspace == NULL) {
            (void)NOXTLS_DTLS_BASE_FREE(&ctx->base);
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        ctx->handshake_workspace_owned = 1U;
    }
    
    (void)noxtls_secure_zero((ctx->client_random), (size_t)(sizeof(ctx->client_random)));
    (void)noxtls_secure_zero((ctx->server_random), (size_t)(sizeof(ctx->server_random)));
    ctx->cipher_suite = 0U;
    (void)noxtls_secure_zero((ctx->premaster_secret), (size_t)(sizeof(ctx->premaster_secret)));
    ctx->premaster_secret_len = 0U;
    (void)noxtls_secure_zero((ctx->master_secret), (size_t)(sizeof(ctx->master_secret)));
    ctx->client_seq_num = 0U;
    ctx->server_seq_num = 0U;
    ctx->server_cert = NULL;
    ctx->server_cert_len = 0U;
    ctx->client_cert = NULL;
    ctx->client_cert_len = 0U;
    ctx->server_cert_chain = NULL;
    ctx->server_cert_chain_len = NULL;
    ctx->server_cert_chain_count = 0U;
    ctx->server_cert_parsed = NULL;  /* Initialize to NULL */
    ctx->client_cert_parsed = NULL;
    ctx->server_private_rsa = NULL;
    ctx->server_private_ecdsa = NULL;
    ctx->server_ecdsa_leaf_cert = NULL;
    ctx->server_ecdsa_leaf_cert_len = 0U;
    ctx->server_rsa_pss_leaf_cert = NULL;
    ctx->server_rsa_pss_leaf_cert_len = 0U;
    ctx->server_private_rsa_pss_leaf = NULL;
    ctx->server_rsa_pss_leaf_cert_parsed = NULL;
    ctx->tls12_rsa_skx_scheme_prepared = 0U;
    ctx->tls12_rsa_skx_wire_scheme = 0U;
    ctx->tls12_rsa_skx_sign_hash = NOXTLS_HASH_SHA_256;
    ctx->tls12_rsa_skx_sign_use_pss = 0U;
    ctx->tls12_rsa_skx_use_pss_leaf_identity = 0U;
    ctx->server_cipher_suites = NULL;
    ctx->server_cipher_suites_count = 0U;
    ctx->server_alpn_protocols = NULL;
    ctx->server_alpn_count = 0U;
    ctx->negotiated_alpn_len = 0U;
    (void)noxtls_secure_zero((ctx->negotiated_alpn), (size_t)(sizeof(ctx->negotiated_alpn)));
    ctx->server_session_id_len = 0U;
    (void)noxtls_secure_zero((ctx->server_session_id), (size_t)(sizeof(ctx->server_session_id)));
    ctx->session_resume = 0U;
    ctx->client_pending_record = NULL;
    ctx->client_pending_record_len = 0U;
    ctx->client_pending_record_type = 0U;
    ctx->handshake_rx_buffer = NULL;
    ctx->handshake_rx_buffer_len = 0U;
    ctx->client_certificate_status_pending = 0U;
#if NOXTLS_FEATURE_DTLS_ECJPAKE
    ctx->ecjpake = NULL;
#endif
#if NOXTLS_FEATURE_TLS12_PSK
    ctx->psk = NULL;
#endif
    ctx->client_offered_session_ticket = 0U;
    ctx->session_ticket_negotiated = 0U;
    ctx->new_session_ticket_received = 0U;
    ctx->crypto_provider = NULL;
    ctx->server_private_key_handle = NULL;
    ctx->ecdhe_ctx = NULL;
    ctx->dhe_ctx = NULL;
    ctx->transcript = NULL;
    ctx->handshake_messages_len = 0U;
    ctx->client_cv_scheme = 0U;
    ctx->client_offer_ems = 1U;
    ctx->server_name = NULL;
    ctx->server_name_len = 0U;
    ctx->server_expect_client_sni = NULL;
    ctx->server_expect_sni_fatal = 0U;
    ctx->previous_verify_data_len = 0U;
    ctx->renegotiation_in_progress = 0U;
    ctx->server_renegotiation_requested = 0U;
    ctx->client_secure_renegotiation_offered = 0U;
    ctx->client_encrypt_then_mac_offered = 0U;
    ctx->use_encrypt_then_mac = 0U;
    ctx->extended_master_secret_offered = 0U;
    ctx->extended_master_secret_negotiated = 0U;
    ctx->session_resume_ems = 0U;
    ctx->server_use_rpk = 0U;
    ctx->server_certificate_type = TLS_CERT_TYPE_X509;
    ctx->client_certificate_type = TLS_CERT_TYPE_X509;
    ctx->server_cert_is_rpk = 0U;
    ctx->client_accept_server_rpk = 0U;
    ctx->client_offer_client_rpk = 0U;
    ctx->rpk_expected_peer = NULL;
    ctx->rpk_expected_peer_len = 0U;
    ctx->request_client_auth = 0U;
    ctx->client_verify_policy = NULL;
#if NOXTLS_FEATURE_TLS_APP_CALLBACKS
    ctx->app_hooks = NULL;
#endif
    ctx->client_auth_requested = 0U;
    ctx->own_client_cert = NULL;
    ctx->own_client_cert_len = 0U;
    ctx->client_private_rsa = NULL;
    ctx->client_private_ecdsa = NULL;
    ctx->client_hello_version = 0U;
    ctx->tls12_beast_split_first_appdata = 0U;
    ctx->rfc8446_tls13_downgrade_sh_random = 0U;
    ctx->pending_app_data = NULL;
    ctx->pending_app_data_off = 0U;
    ctx->pending_app_data_len = 0U;
    ctx->max_fragment_length_code = 0U;
    ctx->max_record_payload = 0U;
    ctx->heartbeat_enabled = 0U;
    ctx->heartbeat_negotiated = 0U;
    ctx->heartbeat_peer_mode = 0U;
    ctx->client_heartbeat_mode = 0U;
    ctx->client_request_ocsp_status = 0U;
    ctx->client_offered_ocsp_status = 0U;
    ctx->status_request_negotiated = 0U;
    ctx->server_ocsp_response = NULL;
    ctx->server_ocsp_response_len = 0U;
    ctx->peer_ocsp_response = NULL;
    ctx->peer_ocsp_response_len = 0U;

    /* Zero extensions so noxtls_tls12_context_free can safely call noxtls_tls_extensions_free */
    (void)noxtls_secure_zero((&ctx->client_extensions), (size_t)(sizeof(ctx->client_extensions)));
    (void)noxtls_secure_zero((&ctx->server_extensions), (size_t)(sizeof(ctx->server_extensions)));
    
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Initialize a TLS 1.2 context
 *
 * @param[in] ctx The context to initialize
 * @param[in] role The role of the context
 * @return NOXTLS_RETURN_SUCCESS on success, error code otherwise
 */
noxtls_return_t noxtls_tls12_context_init(tls12_context_t *ctx, tls_role_t role)
{
    return noxtls_tls12_context_init_with_version(ctx, role, TLS_VERSION_1_2);
}

/**
 * @brief Initialize a DTLS 1.2 context
 *
 * @param[in] ctx The context to initialize
 * @param[in] role The role of the context
 * @return NOXTLS_RETURN_SUCCESS on success, error code otherwise
 */
noxtls_return_t noxtls_dtls12_context_init(tls12_context_t *ctx, tls_role_t role)
{
    noxtls_return_t rc = noxtls_tls12_context_init_with_version(ctx, role, TLS_VERSION_1_2);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    ctx->base.base.version = DTLS_VERSION_1_2;
#if NOXTLS_FEATURE_DTLS
    ctx->base.protect_record = tls12_dtls_protect_record_cb;
#if NOXTLS_FEATURE_DTLS12_CID
    ctx->base.open_cid_record = tls12_dtls_open_cid_cb;
#endif
#endif
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Replace TLS 1.2 internal workspaces with caller-provided buffers.
 *
 * @param[in,out] ctx TLS 1.2 context.
 * @param[in,out] record_workspace Caller-managed record workspace.
 * @param[in] record_workspace_len Record workspace length in bytes.
 * @param[in,out] handshake_workspace Caller-managed handshake workspace.
 * @param[in] handshake_workspace_len Handshake workspace length in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, error code otherwise.
 */
noxtls_return_t tls12_set_workspaces(tls12_context_t *ctx,
                                     uint8_t *record_workspace,
                                     uint32_t record_workspace_len,
                                     uint8_t *handshake_workspace,
                                     uint32_t handshake_workspace_len)
{
    if((ctx == NULL) || (record_workspace == NULL) || (handshake_workspace == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((record_workspace_len < (uint32_t)(TLS_MAX_RECORD_SIZE + TLS_RECORD_WORKSPACE_OVERHEAD)) ||
       (handshake_workspace_len < TLS_HANDSHAKE_WORKSPACE_SIZE)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    if((ctx->record_workspace != NULL) && (ctx->record_workspace_owned != 0U)) {
        (void)noxtls_free(ctx->record_workspace);
    }
    if((ctx->handshake_workspace != NULL) && (ctx->handshake_workspace_owned != 0U)) {
        (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
        (void)noxtls_free(ctx->handshake_workspace);
    }

    ctx->record_workspace = record_workspace;
    ctx->record_workspace_owned = 0U;
    ctx->handshake_workspace = handshake_workspace;
    ctx->handshake_workspace_owned = 0U;

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Determine named curve from cipher suite
 * @internal
 *
 * For ECDHE cipher suites:
 * - AES-128 cipher suites typically use secp256r1 (P-256)
 * - AES-256 cipher suites typically use secp384r1 (P-384)
 *
 * @param[in] cipher_suite TLS cipher suite identifier.
 * @param[in,out] named_group IANA TLS named group identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_cipher_suite_to_named_curve(uint16_t cipher_suite, uint16_t *named_group)
{
    if(named_group == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    
    switch(cipher_suite) {
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_CBC_SHA:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_CBC_SHA:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_GCM_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CCM:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CCM_8:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256:
            /* Prefer P-256 for AES-128 / SHA-1-MAC AES-256 ECDHE suites */
            *named_group = TLS_NAMED_GROUP_SECP256R1;
            return NOXTLS_RETURN_SUCCESS;

        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_GCM_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CCM:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CCM_8:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384:
            /* AES-256 cipher suites use secp384r1 */
            *named_group = TLS_NAMED_GROUP_SECP384R1;
            return NOXTLS_RETURN_SUCCESS;
            
        default:
#if NOXTLS_FEATURE_TLS12_PSK
            if(tls12_psk_kx(cipher_suite) == TLS12_PSK_KX_ECDHE) {
                *named_group = (tls12_psk_suite_find(cipher_suite)->key_len == 32U) ?
                    TLS_NAMED_GROUP_SECP384R1 : TLS_NAMED_GROUP_SECP256R1;
                return NOXTLS_RETURN_SUCCESS;
            }
#endif
            /* Debug: print the cipher suite value to help identify missing ones */
            (void)noxtls_debug_printf((const uint8_t *)"WARNING: Unknown ECDHE cipher suite: 0x%04X\n", cipher_suite);
            return NOXTLS_RETURN_FAILED;
    }
}

/**
 * @brief Fill the premaster secret from a shared secret
 * @internal
 *
 * @param[out] premaster The premaster secret to fill
 * @param[in] premaster_len The length of the premaster secret to fill
 * @param[in] shared The shared secret to fill the premaster secret from
 * @param[in] shared_len The length of the shared secret to fill the premaster secret from
 */
static void tls12_fill_premaster_from_shared(uint8_t *premaster, uint32_t premaster_len,
                                             const uint8_t *shared, uint32_t shared_len)
{
    if((premaster == NULL) || (shared == NULL) || (premaster_len == 0U)) {
        return;
    }
    (void)noxtls_secure_zero((premaster), (size_t)((size_t)premaster_len));
    if(shared_len > 0U) {
        uint32_t copy_len = (uint32_t)((shared_len > premaster_len) ? premaster_len : shared_len);
        /*
         * TLS ECDH premaster secret is the x-coordinate encoded as a fixed-size
         * big-endian integer (left-zero-padded). Right-align source bytes.
         */
        (void)noxtls_copy_u8(&premaster[(premaster_len - copy_len)], (size_t)((size_t)copy_len), &shared[(shared_len - copy_len)], (size_t)((size_t)copy_len));
    }
}

/**
 * @brief Increment the send sequence number for a TLS 1.2 context
 * @internal
 *
 * @param[in] ctx The context to increment the send sequence number for
 */
static void tls12_inc_send_seq(tls12_context_t *ctx)
{
    if(ctx == NULL) {
        return;
    }
    if(ctx->base.base.role == TLS_ROLE_CLIENT) {
        ctx->client_seq_num += 1U;
    } else {
        ctx->server_seq_num += 1U;
    }
}

/**
 * @brief Increment the receive sequence number for a TLS 1.2 context
 * @internal
 *
 * @param[in] ctx The context to increment the receive sequence number for
 */
static void tls12_inc_recv_seq(tls12_context_t *ctx)
{
    if(ctx == NULL) {
        return;
    }
    if(ctx->base.base.role == TLS_ROLE_CLIENT) {
        ctx->server_seq_num += 1U;
    } else {
        ctx->client_seq_num += 1U;
    }
}

#if NOXTLS_FEATURE_TLS_SERVER
/**
 * @brief Find a session cache entry by ID
 * @internal
 *
 * @param[in] id The ID to find
 * @param[in] id_len The length of the ID to find
 * @param[out] out Output buffer.
 * @return The session cache entry if found, NULL otherwise
 */
static int tls12_session_cache_lookup(const uint8_t *id, uint8_t id_len, tls12_session_cache_entry_t *out)
{
#if NOXTLS_FEATURE_TLS_SESSION_CACHE_CALLBACKS
    if(noxtls_tls_cache_active() != 0) {
        noxtls_tls_server_state_t state;

        if((id == NULL) || (id_len == 0U) || (out == NULL)) {
            return 0;
        }
        if(noxtls_tls_cache_get(NOXTLS_TLS_CACHE_TLS12_SESSION_ID, id, id_len, NOXTLS_TLS_STATE_TLS12,
                                &state) == 0) {
            return 0;
        }
        noxtls_secure_zero(out, sizeof(*out));
        (void)noxtls_copy_u8(out->master_secret, sizeof(out->master_secret), state.secret,
                             sizeof(out->master_secret));
        out->cipher_suite = state.cipher_suite;
        out->sni_present = state.sni_present;
        (void)noxtls_copy_u8(out->sni_digest, sizeof(out->sni_digest), state.sni_digest, sizeof(state.sni_digest));
        out->extended_master_secret = state.extended_master_secret;
        out->issued_at = state.issued_at;
        (void)noxtls_copy_u8(out->server_binding, sizeof(out->server_binding), state.binding, sizeof(state.binding));
        out->in_use = 1U;
        noxtls_secure_zero(&state, sizeof(state));
        return 1;
    }
#endif
#if TLS12_SESSION_CACHE_SIZE > 0U
    uint32_t i = 0U;
    int64_t now = (int64_t)noxtls_time_unix_seconds();
    int found = 0;

    if((id == NULL) || (id_len == 0U) || (out == NULL)) {
        return 0;
    }
    NOXTLS_TLS12_CACHE_LOCK();
    for(i = 0U; i < TLS12_SESSION_CACHE_SIZE; i += 1U) {
        tls12_session_cache_entry_t *e = &g_tls12_session_cache[i];
        /* Expired, or no clock / backward skew: wipe the entry and never resume it. */
        if((e->in_use != 0U) &&
           ((now < 0) || (e->issued_at < 0) || (now < e->issued_at) ||
            ((now - e->issued_at) > (int64_t)TLS12_SESSION_LIFETIME_SECONDS))) {
            (void)noxtls_secure_zero((e), (size_t)(sizeof(*e)));
        }
        if((e->in_use != 0U) &&
           (e->id_len == id_len)) {
            if(noxtls_ct_memcmp(e->id, id, (size_t)((size_t)id_len)) == 0) {
                *out = *e;
                found = 1;
                break;
            }
        }
    }
    NOXTLS_TLS12_CACHE_UNLOCK();
    return found;
#else
    (void)id;
    (void)id_len;
    (void)out;
    return 0;
#endif
}

#endif /* NOXTLS_FEATURE_TLS_SERVER */

#if NOXTLS_TLS12_SERVER_STATE
/**
 * @brief The ClientHello host_name of the current handshake, if any.
 * @internal
 *
 * @param[in] ctx The context.
 * @param[out] len The host_name length (0 when absent).
 * @return The host_name bytes or NULL.
 */
static const uint8_t *tls12_client_sni(const tls12_context_t *ctx, uint16_t *len)
{
    const tls_sni_extension_t *cli = ctx->client_extensions.sni;

    *len = 0U;
    if((cli != NULL) && (cli->hostname != NULL) && (cli->name_len > 0U) &&
       (cli->name_len <= TLS12_SESSION_SNI_MAX)) {
        *len = cli->name_len;
        return (const uint8_t *)cli->hostname;
    }
    return NULL;
}
#endif

#if NOXTLS_FEATURE_TLS_SERVER && (NOXTLS_FEATURE_TLS_STATELESS_TICKETS || NOXTLS_FEATURE_TLS_SESSION_CACHE_CALLBACKS)
/**
 * @brief Describe the session of this server handshake for a ticket or cache value.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[in,out] state State.
 * @param[in] lifetime Lifetime.
 */
static void tls12_server_state_fill(const tls12_context_t *ctx, noxtls_tls_server_state_t *state,
                                    uint32_t lifetime)
{
    uint16_t sni_len = 0U;
    const uint8_t *sni = tls12_client_sni(ctx, &sni_len);

    noxtls_secure_zero(state, sizeof(*state));
    state->kind = NOXTLS_TLS_STATE_TLS12;
    state->issued_at = (int64_t)noxtls_time_unix_seconds();
    state->lifetime = lifetime;
    state->cipher_suite = ctx->cipher_suite;
    state->secret_len = 48U;
    (void)noxtls_copy_u8(state->secret, sizeof(state->secret), ctx->master_secret, sizeof(ctx->master_secret));
    state->extended_master_secret = (ctx->extended_master_secret_negotiated != 0U) ? 1U : 0U;
    state->sni_present = tls12_name_digest(sni, (uint32_t)sni_len, state->sni_digest);
    state->alpn_present = tls12_name_digest(ctx->negotiated_alpn, (uint32_t)ctx->negotiated_alpn_len,
                                            state->alpn_digest);
    tls12_server_binding(ctx, state->binding);
}

/**
 * @brief Handle TLS 1.2 ticket entry from state.
 * @internal
 *
 * @param[in] state State.
 * @param[out] out Output buffer.
 */
static void tls12_ticket_entry_from_state(const noxtls_tls_server_state_t *state, tls12_ticket_cache_entry_t *out)
{
    noxtls_secure_zero(out, sizeof(*out));
    (void)noxtls_copy_u8(out->master_secret, sizeof(out->master_secret), state->secret, sizeof(out->master_secret));
    out->cipher_suite = state->cipher_suite;
    out->alpn_present = state->alpn_present;
    (void)noxtls_copy_u8(out->alpn_digest, sizeof(out->alpn_digest), state->alpn_digest, sizeof(state->alpn_digest));
    out->sni_present = state->sni_present;
    (void)noxtls_copy_u8(out->sni_digest, sizeof(out->sni_digest), state->sni_digest, sizeof(state->sni_digest));
    out->extended_master_secret = state->extended_master_secret;
    out->issued_at = state->issued_at;
    out->lifetime_hint = state->lifetime;
    (void)noxtls_copy_u8(out->server_binding, sizeof(out->server_binding), state->binding, sizeof(state->binding));
    out->in_use = 1U;
}
#endif

#if NOXTLS_FEATURE_TLS_SERVER
/**
 * @brief 1 when this server can issue RFC 5077 tickets.
 * @internal
 *
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_server_can_issue_tickets(void)
{
#if NOXTLS_FEATURE_TLS_STATELESS_TICKETS
    return 1;
#else
#if NOXTLS_FEATURE_TLS_SESSION_CACHE_CALLBACKS
    if(noxtls_tls_cache_active() != 0) {
        return 1;
    }
#endif
#if TLS12_TICKET_CACHE_SIZE > 0U
    return 1;
#else
    return 0;
#endif
#endif
}
#endif

#if TLS12_SESSION_CACHE_SIZE > 0U
/**
 * @brief Store a session cache entry
 * @internal
 *
 * @param[in] id The ID to store
 * @param[in] id_len The length of the ID to store
 * @param[in] master_secret The master secret to store
 * @param[in] cipher_suite The cipher suite to store
 * @param[in] extended_master_secret Whether to store the extended master secret
 * @param[in] sni_host The SNI host to store (kept as a SHA-256 digest)
 * @param[in] sni_len The length of the SNI host to store
 * @param[in] server_binding 32-byte fingerprint of the issuing server configuration
 */
static void tls12_session_cache_store(const uint8_t *id,
                                      uint8_t id_len,
                                      const uint8_t *master_secret,
                                      uint16_t cipher_suite,
                                      uint8_t extended_master_secret,
                                      const uint8_t *sni_host,
                                      uint16_t sni_len,
                                      const uint8_t *server_binding)
{
    tls12_session_cache_entry_t *slot = NULL;
    uint32_t i = 0U;
    int64_t now = (int64_t)noxtls_time_unix_seconds();
    if((id == NULL) || (id_len == 0U) || (master_secret == NULL) || (now < 0)) {
        return;
    }
    NOXTLS_TLS12_CACHE_LOCK();
    for(i = 0U; i < TLS12_SESSION_CACHE_SIZE; i += 1U) {
        tls12_session_cache_entry_t *e = &g_tls12_session_cache[i];
        if((e->in_use != 0U) &&
           ((e->issued_at < 0) || (now < e->issued_at) ||
            ((now - e->issued_at) > (int64_t)TLS12_SESSION_LIFETIME_SECONDS))) {
            (void)noxtls_secure_zero((e), (size_t)(sizeof(*e)));
        }
        if((e->in_use != 0U) && (e->id_len == id_len)) {
            if(noxtls_ct_memcmp(e->id, id, (size_t)id_len) == 0) {
                slot = e;
                break;
            }
        }
    }
    if(slot == NULL) {
        for(i = 0U; i < TLS12_SESSION_CACHE_SIZE; i += 1U) {
            if(g_tls12_session_cache[i].in_use == 0U) {
                slot = &g_tls12_session_cache[i];
                break;
            }
        }
        if(slot == NULL) {
            /* Cache full: evict oldest entry, using round-robin cursor to break same-second ties. */
            uint32_t start = g_tls12_session_cache_rr % TLS12_SESSION_CACHE_SIZE;
            uint32_t chosen_idx = start;
            slot = &g_tls12_session_cache[start];
            for(i = 1U; i < TLS12_SESSION_CACHE_SIZE; i += 1U) {
                uint32_t idx = (start + i) % TLS12_SESSION_CACHE_SIZE;
                if(g_tls12_session_cache[idx].issued_at < slot->issued_at) {
                    slot = &g_tls12_session_cache[idx];
                    chosen_idx = idx;
                }
            }
            g_tls12_session_cache_rr = (chosen_idx + 1U) % TLS12_SESSION_CACHE_SIZE;
        }
    }
    (void)noxtls_secure_zero((slot), (size_t)(sizeof(*slot)));
    slot->in_use = 1U;
    slot->issued_at = now;
    slot->id_len = id_len;
    if(server_binding != NULL) {
        (void)noxtls_copy_u8(slot->server_binding, (size_t)(sizeof(slot->server_binding)), server_binding, (size_t)(sizeof(slot->server_binding)));
    }
    (void)noxtls_copy_u8(slot->id, (size_t)((size_t)id_len), id, (size_t)((size_t)id_len));
    (void)noxtls_copy_u8(slot->master_secret, (size_t)(sizeof(slot->master_secret)), master_secret, (size_t)(sizeof(slot->master_secret)));
    slot->cipher_suite = cipher_suite;
    slot->extended_master_secret = (extended_master_secret != 0U) ? 1U : 0U;
    slot->sni_present = tls12_name_digest(sni_host, (uint32_t)sni_len, slot->sni_digest);
    NOXTLS_TLS12_CACHE_UNLOCK();
}
#endif /* TLS12_SESSION_CACHE_SIZE > 0U */

#if NOXTLS_FEATURE_TLS_SERVER
/**
 * @brief Cache the session of a completed full server handshake (session-ID resumption).
 * @internal
 *
 * @param[in] ctx The context.
 */
static void tls12_server_cache_session(const tls12_context_t *ctx)
{
#if (TLS12_SESSION_CACHE_SIZE > 0U) || NOXTLS_FEATURE_TLS_SESSION_CACHE_CALLBACKS

    /* EC-JPAKE sessions never resume (tls12_server_resumption_allowed): do not keep their secret. */
    if((ctx->server_session_id_len == 0U) || (tls12_ecjpake_is_negotiated(ctx) != 0)) {
        return;
    }
#if NOXTLS_FEATURE_TLS12_PSK
    if(tls12_psk_negotiated(ctx) != TLS12_PSK_KX_NONE) {
        return; /* PSK sessions are not resumed. */
    }
#endif

#if NOXTLS_FEATURE_TLS_SESSION_CACHE_CALLBACKS
    if(noxtls_tls_cache_active() != 0) {
        noxtls_tls_server_state_t state;

        tls12_server_state_fill(ctx, &state, TLS12_SESSION_LIFETIME_SECONDS);
        noxtls_tls_cache_put(NOXTLS_TLS_CACHE_TLS12_SESSION_ID, ctx->server_session_id,
                             ctx->server_session_id_len, &state);
        noxtls_secure_zero(&state, sizeof(state));
        return;
    }
#endif
#if TLS12_SESSION_CACHE_SIZE > 0U
    {
        uint8_t binding[32];
        uint16_t sni_len = 0U;
        const uint8_t *sni = tls12_client_sni(ctx, &sni_len);

        tls12_server_binding(ctx, binding);
        tls12_session_cache_store(ctx->server_session_id, ctx->server_session_id_len,
                                  ctx->master_secret, ctx->cipher_suite,
                                  ctx->extended_master_secret_negotiated,
                                  sni, sni_len, binding);
    }
#endif
#else
    (void)ctx;
#endif
}

/**
 * @brief Generate a session ID
 * @internal
 *
 * @param[out] id The ID to generate
 * @param[out] id_len The length of the ID generated
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the ID or id_len is NULL NOXTLS_RETURN_FAILED if the ID generation fails
 */
static noxtls_return_t tls12_session_cache_generate_id(uint8_t *id, uint8_t *id_len)
{
    drbg_state_t drbg_state;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    if((id == NULL) || (id_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    rc = drbg_instantiate(&drbg_state, DRBG_AES256, NULL, 0, NULL, 0, NULL, 0U);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = drbg_generate(&drbg_state, id, TLS_SESSION_ID_MAX_LEN * 8U, NULL, 0U);
    }
    (void)noxtls_drbg_uninstantiate(&drbg_state);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    *id_len = TLS_SESSION_ID_MAX_LEN;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Find a ticket cache entry by ticket
 * @internal
 *
 * @param[in] ticket The ticket to find
 * @param[in] ticket_len The length of the ticket to find
 * @param[out] out Output buffer.
 * @return The ticket cache entry if found, NULL otherwise
 */
static int tls12_ticket_cache_lookup(const uint8_t *ticket, uint16_t ticket_len, tls12_ticket_cache_entry_t *out)
{
#if NOXTLS_FEATURE_TLS_STATELESS_TICKETS
    {
        noxtls_tls_server_state_t state;

        if(out != NULL) {
            if(noxtls_tls_ticket_open(ticket, ticket_len, NOXTLS_TLS_STATE_TLS12, &state) != 0) {
                tls12_ticket_entry_from_state(&state, out);
                noxtls_secure_zero(&state, sizeof(state));
                return 1;
            }
        }
    }
#endif
#if NOXTLS_FEATURE_TLS_SESSION_CACHE_CALLBACKS
    if(noxtls_tls_cache_active() != 0) {
        noxtls_tls_server_state_t state;

        if((ticket == NULL) || (ticket_len != TLS12_SERVER_TICKET_LEN) || (out == NULL)) {
            return 0;
        }
        if(noxtls_tls_cache_get(NOXTLS_TLS_CACHE_TLS12_TICKET, ticket, ticket_len, NOXTLS_TLS_STATE_TLS12,
                                &state) == 0) {
            return 0;
        }
        tls12_ticket_entry_from_state(&state, out);
        noxtls_secure_zero(&state, sizeof(state));
        return 1;
    }
#endif
#if TLS12_TICKET_CACHE_SIZE > 0U
    uint32_t i = 0U;
    int64_t now = (int64_t)noxtls_time_unix_seconds();
    int found = 0;

    if((ticket == NULL) || (ticket_len == 0U) || (ticket_len > TLS12_SERVER_TICKET_LEN) || (out == NULL)) {
        return 0;
    }
    NOXTLS_TLS12_CACHE_LOCK();
    for(i = 0U; i < TLS12_TICKET_CACHE_SIZE; i += 1U) {
        tls12_ticket_cache_entry_t *e = &g_tls12_ticket_cache[i];
        int64_t max_life = 0;
        if(e->in_use == 0U) {
            continue;
        }
        max_life = (int64_t)((e->lifetime_hint > 0U) ? e->lifetime_hint : TLS12_TICKET_LIFETIME_HINT);
        /* Fail closed on missing clock (< 0), negative issued_at, backward clock skew, or expiry. */
        if((now < 0) || (e->issued_at < 0) || (now < e->issued_at) || ((now - e->issued_at) > max_life)) {
            (void)noxtls_secure_zero((e), (size_t)(sizeof(*e)));
            continue;
        }
        if(e->ticket_len == ticket_len) {
            if(noxtls_ct_memcmp(e->ticket, ticket, (size_t)((size_t)ticket_len)) == 0) {
                *out = *e;
                found = 1;
                break;
            }
        }
    }
    NOXTLS_TLS12_CACHE_UNLOCK();
    return found;
#else
    (void)ticket;
    (void)ticket_len;
    (void)out;
    return 0;
#endif
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */

/* NOLINTNEXTLINE(bugprone-easily-swappable-parameters): TLS ticket fields follow wire/order semantics. */
#if TLS12_TICKET_CACHE_SIZE > 0U
/**
 * @brief Store a ticket cache entry
 * @internal
 *
 * @param[in] ticket The ticket to store
 * @param[in] ticket_len The length of the ticket to store
 * @param[in] master_secret The master secret to store
 * @param[in] cipher_suite The cipher suite to store
 * @param[in] alpn The ALPN to store
 * @param[in] alpn_len The length of the ALPN to store
 * @param[in] lifetime_hint Lifetime hint.
 * @param[in] extended_master_secret Whether to store the extended master secret
 * @param[in] sni_host The SNI host to store
 * @param[in] sni_len The length of the SNI host to store
 * @param[in] server_binding 32-byte fingerprint of the issuing server configuration
 */
static void tls12_ticket_cache_store(const uint8_t *ticket,
                                     uint16_t ticket_len,
                                     const uint8_t *master_secret,
                                     uint16_t cipher_suite,
                                     const uint8_t *alpn,
                                     uint16_t alpn_len, /* NOLINT(bugprone-easily-swappable-parameters): grouped ticket metadata lengths */
                                     uint32_t lifetime_hint,
                                     uint8_t extended_master_secret,
                                     const uint8_t *sni_host,
                                     uint16_t sni_len,
                                     const uint8_t *server_binding)
{
    uint32_t i = 0U;
    int64_t now = (int64_t)noxtls_time_unix_seconds();
    tls12_ticket_cache_entry_t *slot = NULL;
    if((ticket == NULL) || (ticket_len == 0U) || (ticket_len > TLS12_SERVER_TICKET_LEN) ||
       (master_secret == NULL) || (now < 0)) {
        return;
    }
    NOXTLS_TLS12_CACHE_LOCK();
    for(i = 0U; i < TLS12_TICKET_CACHE_SIZE; i += 1U) {
        tls12_ticket_cache_entry_t *e = &g_tls12_ticket_cache[i];
        if(e->in_use != 0U) {
            int64_t max_life = (int64_t)((e->lifetime_hint > 0U) ? e->lifetime_hint : TLS12_TICKET_LIFETIME_HINT);
            if((e->issued_at < 0) || (now < e->issued_at) || ((now - e->issued_at) > max_life)) {
                (void)noxtls_secure_zero((e), (size_t)(sizeof(*e)));
            } else if(e->ticket_len == ticket_len) {
                if(noxtls_ct_memcmp(e->ticket, ticket, (size_t)ticket_len) == 0) {
                    slot = e;
                    break;
                }
            } else {
                /* MISRA 15.7 */
            }
        }
    }
    if(slot == NULL) {
        for(i = 0U; i < TLS12_TICKET_CACHE_SIZE; i += 1U) {
            if(g_tls12_ticket_cache[i].in_use == 0U) {
                slot = &g_tls12_ticket_cache[i];
                break;
            }
        }
        if(slot == NULL) {
            /* Cache full: evict oldest entry, using round-robin cursor to break same-second ties. */
            uint32_t start = g_tls12_ticket_cache_rr % TLS12_TICKET_CACHE_SIZE;
            uint32_t chosen_idx = start;
            slot = &g_tls12_ticket_cache[start];
            for(i = 1U; i < TLS12_TICKET_CACHE_SIZE; i += 1U) {
                uint32_t idx = (start + i) % TLS12_TICKET_CACHE_SIZE;
                if(g_tls12_ticket_cache[idx].issued_at < slot->issued_at) {
                    slot = &g_tls12_ticket_cache[idx];
                    chosen_idx = idx;
                }
            }
            g_tls12_ticket_cache_rr = (chosen_idx + 1U) % TLS12_TICKET_CACHE_SIZE;
        }
    }
    (void)noxtls_secure_zero((slot), (size_t)(sizeof(*slot)));
    slot->in_use = 1U;
    slot->ticket_len = ticket_len;
    if(server_binding != NULL) {
        (void)noxtls_copy_u8(slot->server_binding, (size_t)(sizeof(slot->server_binding)), server_binding, (size_t)(sizeof(slot->server_binding)));
    }
    (void)noxtls_copy_u8(slot->ticket, (size_t)((size_t)ticket_len), ticket, (size_t)((size_t)ticket_len));
    (void)noxtls_copy_u8(slot->master_secret, (size_t)(sizeof(slot->master_secret)), master_secret, (size_t)(sizeof(slot->master_secret)));
    slot->cipher_suite = cipher_suite;
    slot->issued_at = now;
    slot->lifetime_hint = (lifetime_hint > 0U) ? lifetime_hint : TLS12_TICKET_LIFETIME_HINT;
    slot->alpn_present = tls12_name_digest(alpn, (uint32_t)alpn_len, slot->alpn_digest);
    slot->extended_master_secret = (extended_master_secret != 0U) ? 1U : 0U;
    slot->sni_present = tls12_name_digest(sni_host, (uint32_t)sni_len, slot->sni_digest);
    NOXTLS_TLS12_CACHE_UNLOCK();
}
#endif /* TLS12_TICKET_CACHE_SIZE > 0U */

#if NOXTLS_FEATURE_TLS_SERVER
/* RFC 6066 §3: verify ClientHello server_name directly against the exact resumed cache entry. */
/**
 * @brief Handle TLS 1.2 SNI matches entry.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[in] cached_present Cached present.
 * @param[in] cached_digest Cached digest.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_sni_matches_entry(const tls12_context_t *ctx,
                                   uint8_t cached_present,
                                   const uint8_t cached_digest[32])
{
    uint16_t cur_len = 0U;
    const uint8_t *cur_ptr = NULL;
    const tls_sni_extension_t *cli = NULL;
    uint8_t cur_digest[32];
    uint8_t cur_present = 0U;

    if(ctx == NULL) {
        return 0;
    }
    cli = ctx->client_extensions.sni;
    if((cli != NULL) && (cli->hostname != NULL) && (cli->name_len > 0U)) {
        cur_len = cli->name_len;
        cur_ptr = (const uint8_t *)cli->hostname;
    }
    cur_present = tls12_name_digest(cur_ptr, (uint32_t)cur_len, cur_digest);
    if((cur_ptr != NULL) && (cur_len > 0U) && (cur_present == 0U)) {
        return 0;
    }
    if(cached_present != cur_present) {
        return 0;
    }
    if(cached_present != 0U) {
        if(noxtls_ct_memcmp(cached_digest, cur_digest, (size_t)32U) != 0) {
            return 0;
        }
    }
    return 1;
}

/**
 * @brief Check whether a resumed session's cipher suite is permitted by build policy and runtime server allowlist.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[in] cs Cs.
 * @param[in] supported_suites Supported suites.
 * @param[in] num_supported Num supported.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_server_suite_allowed_by_config(const tls12_context_t *ctx,
                                                uint16_t cs,
                                                const uint16_t *supported_suites,
                                                uint32_t num_supported)
{
    uint32_t i = 0U;

    if((ctx == NULL) || (cs == 0U) ||
       (tls12_server_suite_permitted(ctx->base.base.version, cs) == 0) ||
       (tls12_server_can_offer_cipher_suite(ctx, cs) == 0)) {
        return 0;
    }
    if((ctx->server_cipher_suites != NULL) && (ctx->server_cipher_suites_count > 0U)) {
        int found = 0;
        for(i = 0U; i < num_supported; i += 1U) {
            if(supported_suites[i] == cs) {
                found = 1;
                break;
            }
        }
        if(found == 0) {
            return 0;
        }
    }
    return 1;
}

/* NOLINTNEXTLINE(bugprone-easily-swappable-parameters): offset/count pairing mirrors parsed ClientHello fields. */
/**
 * @brief Check if a cipher suite is offered in a record
 * @internal
 *
 * @param[in] record_data The record data to check
 * @param[in] record_len The length of the record data to check
 * @param[in] cipher_suites_offset The offset of the cipher suites in the record
 * @param[in] cipher_suites_count The number of cipher suites in the record
 * @param[in] cipher_suite The cipher suite to check
 * @return 1 if the cipher suite is offered, 0 otherwise
 */
static int tls12_client_offered_cipher(const uint8_t *record_data,
                                       uint32_t record_len,
                                       uint32_t cipher_suites_offset, /* NOLINT(bugprone-easily-swappable-parameters): parsed vector offset/count/suite tuple */
                                       uint32_t cipher_suites_count,
                                       uint16_t cipher_suite)
{
    uint32_t i = 0U;
    if((record_data == NULL) || (cipher_suites_offset >= record_len)) {
        return 0;
    }
    for(i = 0U; i < cipher_suites_count; i += 1U) {
        uint32_t pos = (uint32_t)(cipher_suites_offset + (2U * i));
        if((pos + 1U) >= record_len) {
            return 0;
        }
        if((((((uint16_t)record_data[pos]) << 8U) | (uint16_t)(record_data[pos + 1U]))) == cipher_suite) {
            return 1;
        }
    }
    return 0;
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */

/**
 * @brief Encrypt one record using the active write epoch's cipher suite and EtM state.
 * @internal
 *
 * Fails closed before the initial ChangeCipherSpec has been sent (active_write_cipher_suite == 0).
 * During renegotiation, keeps encrypting under the old write epoch until our new CCS is sent,
 * even after ctx->cipher_suite / ctx->use_encrypt_then_mac hold the pending renegotiation choice.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] type Type.
 * @param[in] plaintext Plaintext.
 * @param[in] plaintext_len Plaintext length.
 * @param[in,out] ciphertext Ciphertext.
 * @param[in,out] ciphertext_len Ciphertext length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_encrypt_active_record(tls12_context_t *ctx, uint8_t type,
                                                   const uint8_t *plaintext, uint32_t plaintext_len,
                                                   uint8_t *ciphertext, uint32_t *ciphertext_len)
{
    uint16_t saved_suite = 0U;
    uint8_t saved_etm = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->active_write_cipher_suite == 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    saved_suite = ctx->cipher_suite;
    saved_etm = ctx->use_encrypt_then_mac;
    ctx->cipher_suite = ctx->active_write_cipher_suite;
    ctx->use_encrypt_then_mac = ctx->active_write_use_etm;
#if NOXTLS_FEATURE_DTLS12_CID
    if((tls12_is_dtls(ctx) != 0) && (ctx->base.cid12_negotiated != 0U) && (ctx->base.peer_connection_id_len != 0U)) {
        /* RFC 9146 4: DTLSInnerPlaintext is content || real_type. */
        uint8_t *inner = (uint8_t *)NOXTLS_MALLOC((size_t)plaintext_len + 1U);

        if(inner == NULL) {
            rc = NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        } else {
            if(plaintext_len > 0U) {
                noxtls_copy_u8(inner, (size_t)plaintext_len + 1U, plaintext, (size_t)plaintext_len);
            }
            inner[plaintext_len] = type;
            ctx->base.cid12_record = 1U;
            rc = noxtls_tls12_encrypt_record(ctx, TLS_RECORD_TLS12_CID, inner, plaintext_len + 1U,
                                             ciphertext, ciphertext_len);
            ctx->base.cid12_record = 0U;
            noxtls_secure_zero(inner, (size_t)plaintext_len + 1U);
            (void)noxtls_free(inner);
        }
    } else {
        rc = noxtls_tls12_encrypt_record(ctx, type, plaintext, plaintext_len, ciphertext, ciphertext_len);
    }
#else
    rc = noxtls_tls12_encrypt_record(ctx, type, plaintext, plaintext_len, ciphertext, ciphertext_len);
#endif
    ctx->cipher_suite = saved_suite;
    ctx->use_encrypt_then_mac = saved_etm;
    return rc;
}

static noxtls_return_t tls12_handle_alert(tls12_context_t *ctx, tls_record_t *record);

/* 1 once a fatal alert went out: nothing may follow it (RFC 5246 7.2.2), and the failure it
 * reported keeps that one alert however far up the handshake it is mapped again. */
/**
 * @brief Handle TLS 1.2 fatal alert sent.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_fatal_alert_sent(const tls12_context_t *ctx)
{
    return ((ctx->base.base.last_alert_sent.valid != 0U) &&
            (ctx->base.base.last_alert_sent.level == (uint8_t)TLS_ALERT_LEVEL_FATAL)) ? 1 : 0;
}

/* A record longer than the connection accepts (RFC 5246 6.2.1, RFC 6066 4). */
/**
 * @brief Handle TLS 1.2 reject oversize.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 */
static void tls12_reject_oversize(tls12_context_t *ctx)
{
    (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_RECORD_OVERFLOW);
    ctx->base.base.state = TLS_STATE_CLOSED;
}

/*
 * 1 when a stream record read before the peer's ChangeCipherSpec is longer than a plaintext
 * fragment may be: 2^14, or the negotiated max_fragment_length. record_size_limit does not
 * apply to unprotected records (RFC 8449 4); protected records are checked when they are
 * opened; an oversized DTLS record is discarded by the DTLS record layer (RFC 6347 4.1.2.7).
 */
/**
 * @brief Handle TLS 1.2 plaintext record too long.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[in] record Input data buffer.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_plaintext_record_too_long(const tls12_context_t *ctx, const tls_record_t *record)
{
    uint32_t limit = (ctx->max_record_payload > 0U) ? (uint32_t)ctx->max_record_payload :
                     (uint32_t)TLS_MAX_RECV_RECORD_SIZE;

#if NOXTLS_FEATURE_TLS12_RECORD_SIZE_LIMIT
    /* With record_size_limit negotiated, max_record_payload holds that limit, not an RFC 6066
     * one (the two are exclusive, RFC 8449 5). */
    if(ctx->record_size_limit_rx != 0U) {
        limit = (uint32_t)TLS_MAX_RECV_RECORD_SIZE;
    }
#endif
    return ((tls12_is_dtls(ctx) == 0) && (ctx->active_read_cipher_suite == 0U) &&
            (ctx->renegotiation_in_progress == 0U) && (record->length > limit)) ? 1 : 0;
}

/* RFC 5246 6.2.1: zero-length handshake fragments must not be sent. */
/**
 * @brief Handle TLS 1.2 reject empty handshake.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 */
static void tls12_reject_empty_handshake(tls12_context_t *ctx)
{
    (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNEXPECTED_MESSAGE);
    ctx->base.base.state = TLS_STATE_CLOSED;
}

/*
 * A TLS 1.2 server may put several handshake messages in one record, or split one over
 * records (RFC 5246 6.2.1). While the client reads the server's unprotected flight over TCP,
 * the bytes not handed out yet are kept in base.pending_server_hello (the TLS 1.3 to 1.2
 * downgrade leaves the ServerHello record there) and every step gets one whole message.
 */
/**
 * @brief Handle TLS 1.2 client joins messages.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_client_joins_messages(const tls12_context_t *ctx)
{
    return ((ctx->base.base.role == TLS_ROLE_CLIENT) && (tls12_is_dtls(ctx) == 0) &&
            (ctx->active_read_cipher_suite == 0U) && (ctx->renegotiation_in_progress == 0U)) ? 1 : 0;
}

/* Length of the handshake message that starts at @p data, or 0 while its header is incomplete. */
/**
 * @brief Handle TLS 1.2 message length.
 * @internal
 *
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t tls12_message_length(const uint8_t *data, uint32_t len)
{
    return (len < 4U) ? 0U : (4U + (((uint32_t)data[1] << 16U) | ((uint32_t)data[2] << 8U) | (uint32_t)data[3]));
}

/* 1 for a message a server sends before its ChangeCipherSpec, after its first one. */
/**
 * @brief Handle TLS 1.2 message may follow.
 * @internal
 *
 * @param[in] type Type.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_message_may_follow(uint8_t type)
{
    return ((type == TLS_HANDSHAKE_NEW_SESSION_TICKET) || (type == TLS_HANDSHAKE_CERTIFICATE) ||
            (type == TLS_HANDSHAKE_SERVER_KEY_EXCHANGE) || (type == TLS_HANDSHAKE_CERTIFICATE_REQUEST) ||
            (type == TLS_HANDSHAKE_SERVER_HELLO_DONE) || (type == TLS_HANDSHAKE_CERTIFICATE_STATUS)) ? 1 : 0;
}

/* Fail the handshake on a flight that cannot be cut into messages. */
/**
 * @brief Handle TLS 1.2 reject flight.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] alert Receives the TLS alert description code on failure.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_reject_flight(tls12_context_t *ctx, uint8_t alert)
{
    (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, alert);
    ctx->base.base.state = TLS_STATE_CLOSED;
    return NOXTLS_RETURN_BAD_DATA;
}

/* Hand out the first kept message, which is complete, as a record of its own. */
/**
 * @brief Extract TLS 1.2 client message.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in,out] record Input data buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_client_take_message(tls12_context_t *ctx, tls_record_t *record)
{
    uint8_t *kept = ctx->base.base.pending_server_hello;
    uint32_t len = ctx->base.base.pending_server_hello_len;
    uint32_t msg_len = tls12_message_length(kept, len);
    uint32_t rest = len - msg_len;

    /* What follows a message must be another one of the flight. */
    if((rest > 0U) && (tls12_message_may_follow(kept[msg_len]) == 0)) {
        return tls12_reject_flight(ctx, TLS_ALERT_DECODE_ERROR);
    }
    noxtls_secure_zero(record, sizeof(*record));
    record->data = (uint8_t *)NOXTLS_MALLOC(msg_len);
    if(record->data == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    record->type = (uint8_t)TLS_RECORD_HANDSHAKE;
    record->version = ctx->base.base.version;
    record->length = msg_len;
    noxtls_copy_u8(record->data, (size_t)msg_len, kept, (size_t)msg_len);
    if(rest > 0U) {
        noxtls_move_u8(kept, (size_t)len, &kept[msg_len], (size_t)rest);
    } else {
        (void)noxtls_free(kept);
        ctx->base.base.pending_server_hello = NULL;
    }
    ctx->base.base.pending_server_hello_len = rest;
    return NOXTLS_RETURN_SUCCESS;
}

/* Add the handshake bytes of @p record to the kept ones; the record is released. */
/**
 * @brief Handle TLS 1.2 client keep bytes.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in,out] record Input data buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_client_keep_bytes(tls12_context_t *ctx, tls_record_t *record)
{
    uint32_t len = ctx->base.base.pending_server_hello_len;
    uint32_t total = len + record->length;
    uint8_t *kept = (uint8_t *)NOXTLS_REALLOC(ctx->base.base.pending_server_hello, total);

    if(kept == NULL) {
        (void)noxtls_free(record->data);
        record->data = NULL;
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    noxtls_copy_u8(&kept[len], (size_t)record->length, record->data, (size_t)record->length);
    ctx->base.base.pending_server_hello = kept;
    ctx->base.base.pending_server_hello_len = total;
    (void)noxtls_free(record->data);
    record->data = NULL;
    if(tls12_message_length(kept, total) > (TLS_MAX_HANDSHAKE_SIZE + 4U)) {
        return tls12_reject_flight(ctx, TLS_ALERT_DECODE_ERROR);
    }
    return NOXTLS_RETURN_SUCCESS;
}

/*
 * noxtls_tls_recv_record() with the two cases every handshake step shares: an empty handshake
 * record gets its alert, and the peer's alert is consumed here so that no step answers it
 * (RFC 5246 7.2). A warning that leaves the handshake open is skipped; the handler bounds their
 * number. An unprotected DTLS alert is left to the step, which discards it or ends the
 * handshake without one (RFC 6347 4.1.2.7), and after the handshake recv() reads alerts.
 */
/**
 * @brief Receive TLS 1.2 record.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in,out] record Input data buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_recv_record(tls12_context_t *ctx, tls_record_t *record)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    for(;;) {
        const int joins = tls12_client_joins_messages(ctx);
        const uint32_t kept_len = ctx->base.base.pending_server_hello_len;

        if((joins != 0) && (kept_len > 0U)) {
            uint32_t first = tls12_message_length(ctx->base.base.pending_server_hello, kept_len);

            if((first != 0U) && (first <= kept_len)) {
                return tls12_client_take_message(ctx, record);
            }
        }
        rc = noxtls_tls_recv_record(&ctx->base.base, record);
        if(rc == NOXTLS_RETURN_TLS_EMPTY_HANDSHAKE_RECORD) {
            tls12_reject_empty_handshake(ctx);
            return NOXTLS_RETURN_BAD_DATA;
        }
        if((rc == NOXTLS_RETURN_SUCCESS) && (tls12_plaintext_record_too_long(ctx, record) != 0)) {
            (void)noxtls_free(record->data);
            record->data = NULL;
            rc = NOXTLS_RETURN_RECORD_OVERFLOW;
        }
        if(rc == NOXTLS_RETURN_RECORD_OVERFLOW) {
            tls12_reject_oversize(ctx);
            return rc;
        }
        if((rc == NOXTLS_RETURN_SUCCESS) && (joins != 0) && (record->type == (uint8_t)TLS_RECORD_HANDSHAKE) &&
           (record->data != NULL)) {
            /* One whole message with nothing kept is passed on as it came. */
            if((kept_len == 0U) && (tls12_message_length(record->data, record->length) == record->length)) {
                return rc;
            }
            rc = tls12_client_keep_bytes(ctx, record);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                return rc;
            }
            continue;
        }
        if((rc == NOXTLS_RETURN_SUCCESS) && (joins != 0) && (kept_len > 0U) &&
           (record->type != (uint8_t)TLS_RECORD_ALERT)) {
            /* Another record type may not interrupt a message (RFC 8446 5.1 says the same). */
            (void)noxtls_free(record->data);
            record->data = NULL;
            return tls12_reject_flight(ctx, TLS_ALERT_UNEXPECTED_MESSAGE);
        }
        if((rc != NOXTLS_RETURN_SUCCESS) || (record->type != (uint8_t)TLS_RECORD_ALERT) ||
           (ctx->base.base.state == TLS_STATE_CONNECTED) ||
           ((tls12_is_dtls(ctx) != 0) && (ctx->active_read_cipher_suite == 0U))) {
            return rc;
        }
        rc = tls12_handle_alert(ctx, record);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }
}

/**
 * @brief Internal: receive the next record of a TLS 1.2 handshake as the engine's own steps do (record limits and their alerts, the peer's alert consumed, messages that share a record handed out one at a time). For the public key exchange readers.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in,out] record Input data buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_recv_record_internal(tls12_context_t *ctx, tls_record_t *record)
{
    if((ctx == NULL) || (record == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    return tls12_recv_record(ctx, record);
}

/**
 * @brief Open one protected record in place using the active read epoch's cipher suite and EtM state.
 * @internal
 *
 * Fails closed before the peer's ChangeCipherSpec has been validated (active_read_cipher_suite == 0).
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] type Type.
 * @param[in,out] record_data Record data.
 * @param[in] record_len Length of the input data in bytes.
 * @param[in] max_plaintext_len Max plaintext length.
 * @param[in,out] plaintext_off Plaintext off.
 * @param[in,out] plaintext_len Plaintext length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_open_active_record(tls12_context_t *ctx, uint8_t type,
                                                uint8_t *record_data, uint32_t record_len,
                                                uint32_t max_plaintext_len,
                                                uint32_t *plaintext_off, uint32_t *plaintext_len)
{
    uint16_t saved_suite = 0U;
    uint8_t saved_etm = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->active_read_cipher_suite == 0U) {
        return NOXTLS_RETURN_FAILED;
    }
#if NOXTLS_FEATURE_DTLS12_CID
    if((record_data != NULL) && (record_data == ctx->base.cid12_opened_data)) {
        /* A tls12_cid record was authenticated and decrypted when it was received; accept
         * it once, and only as the type it carried. */
        ctx->base.cid12_opened_data = NULL;
        if((record_len != ctx->base.cid12_opened_len) || (type != ctx->base.cid12_opened_type) ||
           (record_len > max_plaintext_len)) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        *plaintext_off = 0U;
        *plaintext_len = record_len;
        if((type == (uint8_t)TLS_RECORD_HANDSHAKE) && (record_len == 0U)) {
            tls12_reject_empty_handshake(ctx);
            return NOXTLS_RETURN_BAD_DATA;
        }
        return NOXTLS_RETURN_SUCCESS;
    }
#endif
    saved_suite = ctx->cipher_suite;
    saved_etm = ctx->use_encrypt_then_mac;
    ctx->cipher_suite = ctx->active_read_cipher_suite;
    ctx->use_encrypt_then_mac = ctx->active_read_use_etm;
    rc = noxtls_tls12_open_record(ctx, type, record_data, record_len, max_plaintext_len,
                                  plaintext_off, plaintext_len);
    ctx->cipher_suite = saved_suite;
    ctx->use_encrypt_then_mac = saved_etm;
    if(rc == NOXTLS_RETURN_RECORD_OVERFLOW) {
        tls12_reject_oversize(ctx);
    }
    if((rc == NOXTLS_RETURN_SUCCESS) && (type == (uint8_t)TLS_RECORD_HANDSHAKE) && (*plaintext_len == 0U)) {
        tls12_reject_empty_handshake(ctx);
        rc = NOXTLS_RETURN_BAD_DATA;
    }
    return rc;
}

/**
 * @brief Decrypt one protected record using the active read epoch's cipher suite and EtM state.
 * @internal
 *
 * Fails closed before the peer's ChangeCipherSpec has been validated (active_read_cipher_suite == 0).
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] type Type.
 * @param[in] encrypted_record Encrypted record.
 * @param[in] encrypted_record_len Encrypted record length.
 * @param[in,out] plaintext Plaintext.
 * @param[in,out] plaintext_len Plaintext length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_decrypt_active_record(tls12_context_t *ctx, uint8_t type,
                                                   const uint8_t *encrypted_record,
                                                   uint32_t encrypted_record_len,
                                                   uint8_t *plaintext, uint32_t *plaintext_len)
{
    uint16_t saved_suite = 0U;
    uint8_t saved_etm = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->active_read_cipher_suite == 0U) {
        return NOXTLS_RETURN_FAILED;
    }
    saved_suite = ctx->cipher_suite;
    saved_etm = ctx->use_encrypt_then_mac;
    ctx->cipher_suite = ctx->active_read_cipher_suite;
    ctx->use_encrypt_then_mac = ctx->active_read_use_etm;
    rc = noxtls_tls12_decrypt_record(ctx, type, encrypted_record, encrypted_record_len,
                                     plaintext, plaintext_len);
    ctx->cipher_suite = saved_suite;
    ctx->use_encrypt_then_mac = saved_etm;
    return rc;
}

/**
 * @brief Whether a ChangeCipherSpec may be sent or received now.
 * @internal
 *
 * ChangeCipherSpec restarts the record sequence number, which is the AEAD nonce: it is a
 * handshake step, allowed once per set of keys and never on an established connection.
 *
 * @param[in] ctx The context.
 * @param[in] done The ccs_write_done or ccs_read_done flag of the direction.
 * @return 1 when allowed, else 0.
 */
static int tls12_ccs_allowed(const tls12_context_t *ctx, uint8_t done)
{
    int allowed = (done == 0U) ? 1 : 0;

    if(ctx->renegotiation_in_progress == 0U) {
        if((ctx->base.base.state == TLS_STATE_CONNECTED) || (ctx->base.base.state == TLS_STATE_CLOSED)) {
            allowed = 0;
        }
    }
    return allowed;
}

/**
 * @brief Send a TLS 1.2 alert: protected whenever write encryption is active (including renegotiation), plaintext only before our initial ChangeCipherSpec.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] level Level.
 * @param[in] desc Desc.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_send_alert_internal(tls12_context_t *ctx, uint8_t level, uint8_t desc)
{
    if((ctx == NULL) || (ctx->base.base.send_callback == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(tls12_fatal_alert_sent(ctx) != 0) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if((ctx->renegotiation_in_progress != 0U) || (ctx->active_write_cipher_suite != 0U)) {
        return tls12_send_protected_alert(ctx, level, desc);
    }
    return noxtls_tls_send_alert(&(ctx->base.base), level, desc);
}

/**
 * @brief Protect one record in the record TX buffer and send it.
 * @internal
 *
 * The record is encrypted directly behind the record header (5 bytes, or 13 for DTLS) of the
 * context's TX buffer and handed to the record layer without another copy.
 *
 * @param[in,out] ctx Context with the write keys installed.
 * @param[in] type Record content type.
 * @param[in] data Plaintext fragment (<= TLS_MAX_RECORD_SIZE bytes).
 * @param[in] len Fragment length.
 * @return SUCCESS, or an allocation, encryption or transport error.
 */
static noxtls_return_t tls12_seal_and_send(tls12_context_t *ctx, uint8_t type,
                                           const uint8_t *data, uint32_t len)
{
    uint32_t header = (tls12_is_dtls(ctx) != 0) ? (uint32_t)DTLS_RECORD_HEADER_SIZE : (uint32_t)TLS_RECORD_HEADER_LEN;
    uint32_t enc_len = (uint32_t)TLS_RECORD_TX_BUFFER_SIZE - header;
    uint8_t *tx = noxtls_tls_record_tx_buffer(&ctx->base.base, NULL);
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(tx == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    rc = tls12_encrypt_active_record(ctx, type, data, len, &tx[header], &enc_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    return noxtls_tls_send_record(&ctx->base.base, type, &tx[header], enc_len);
}

/**
 * @brief Release the pending application data.
 * @internal
 *
 * @param[in,out] ctx The context.
 */
static void tls12_pending_clear(tls12_context_t *ctx)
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
 * @brief Keep decrypted application data for noxtls_tls12_recv().
 * @internal
 *
 * @p buf (heap, consumed in every case) holds the plaintext at @p off. With nothing pending
 * the buffer is adopted without a copy; otherwise the bytes are appended. At most
 * TLS_MAX_RECORD_SIZE bytes are kept.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in,out] buf Output buffer.
 * @param[in] off Off.
 * @param[in] len Length of the input data in bytes.
 * @return SUCCESS, FAILED (bound exceeded) or NOT_ENOUGH_MEMORY.
 */
static noxtls_return_t tls12_pending_put(tls12_context_t *ctx, uint8_t *buf, uint32_t off, uint32_t len)
{
    uint8_t *grown = NULL;
    uint32_t keep = ctx->pending_app_data_len;

    if(len == 0U) {
        (void)noxtls_free(buf);
        return NOXTLS_RETURN_SUCCESS;
    }
    if((len > (uint32_t)TLS_MAX_RECORD_SIZE) || (keep > ((uint32_t)TLS_MAX_RECORD_SIZE - len))) {
        noxtls_secure_zero(&buf[off], (size_t)len);
        (void)noxtls_free(buf);
        return NOXTLS_RETURN_FAILED;
    }
    if((ctx->pending_app_data == NULL) || (keep == 0U)) {
        tls12_pending_clear(ctx);
        ctx->pending_app_data = buf;
        ctx->pending_app_data_off = off;
        ctx->pending_app_data_len = len;
        return NOXTLS_RETURN_SUCCESS;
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
 * @brief Open an application-data record in place and keep its plaintext as pending data.
 * @internal
 *
 * @param[in,out] ctx The context.
 * @param[in,out] record Received record; its buffer is consumed (record->data set to NULL).
 * @return SUCCESS or the decryption / buffering error.
 */
static noxtls_return_t tls12_pending_put_app_record(tls12_context_t *ctx, tls_record_t *record)
{
    uint32_t off = 0U;
    uint32_t len = 0U;
    noxtls_return_t rc = tls12_open_active_record(ctx, TLS_RECORD_APPLICATION_DATA, record->data, record->length,
                                                  (uint32_t)TLS_MAX_RECORD_SIZE, &off, &len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_free(record->data);
        record->data = NULL;
        return rc;
    }
    rc = tls12_pending_put(ctx, record->data, off, len);
    record->data = NULL;
    return rc;
}

/**
 * @brief Handle a TLS_RECORD_ALERT received during the handshake (or a renegotiation).
 * @internal
 *
 * Consumes record->data in all paths. Returns NOXTLS_RETURN_SUCCESS to keep
 * waiting (recoverable warning alert), or an error code on fatal/close_notify/malformed alert.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in,out] record Input data buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_handle_alert(tls12_context_t *ctx, tls_record_t *record)
{
    uint8_t alert[2] = { 0U, 0U };
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((ctx == NULL) || (record == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    /* Protected once the peer changed cipher spec, and throughout a renegotiation. */
    if((ctx->renegotiation_in_progress != 0U) || (ctx->active_read_cipher_suite != 0U)) {
        uint32_t alert_len = 0U;
        uint32_t alert_off = 0U;
        rc = tls12_open_active_record(ctx, TLS_RECORD_ALERT, record->data, record->length,
                                      (uint32_t)sizeof(alert), &alert_off, &alert_len);
        if((rc == NOXTLS_RETURN_SUCCESS) && (alert_len == 2U)) {
            noxtls_copy_u8(alert, sizeof(alert), &record->data[alert_off], 2U);
        }
        (void)noxtls_free(record->data);
        record->data = NULL;
        if(rc != NOXTLS_RETURN_SUCCESS) {
            tls12_pending_clear(ctx);
            return rc;
        }
        if(alert_len != 2U) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNEXPECTED_MESSAGE);
            tls12_pending_clear(ctx);
            return NOXTLS_RETURN_BAD_DATA;
        }
    } else {
        if((record->data == NULL) || (record->length != 2U)) {
            (void)noxtls_free(record->data);
            record->data = NULL;
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
            tls12_pending_clear(ctx);
            return NOXTLS_RETURN_BAD_DATA;
        }
        alert[0] = record->data[0];
        alert[1] = record->data[1];
        (void)noxtls_free(record->data);
        record->data = NULL;
    }

    noxtls_tls_note_alert_received(&ctx->base.base, alert[0], alert[1]);
    if(alert[0] == TLS_ALERT_LEVEL_WARNING) {
        if(alert[1] == TLS_ALERT_CLOSE_NOTIFY) {
            tls12_pending_clear(ctx);
            ctx->base.base.state = TLS_STATE_CLOSING;
            return NOXTLS_RETURN_FAILED;
        }
        ctx->warning_alert_count += 1U;
        if(ctx->warning_alert_count > TLS_MAX_WARNING_ALERTS) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNEXPECTED_MESSAGE);
            tls12_pending_clear(ctx);
            return NOXTLS_RETURN_FAILED;
        }
        return NOXTLS_RETURN_SUCCESS;
    }
    if(alert[0] == TLS_ALERT_LEVEL_FATAL) {
        tls12_pending_clear(ctx);
        ctx->base.base.state = TLS_STATE_CLOSED;
        return NOXTLS_RETURN_FAILED;
    }
    (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_ILLEGAL_PARAMETER);
    tls12_pending_clear(ctx);
    return NOXTLS_RETURN_BAD_DATA;
}

/**
 * @brief A TLS 1.2 handshake completed: release the handshake-only memory.
 * @internal
 *
 * The transcript hash states, the ephemeral ECDHE/DHE contexts (private keys wiped), the
 * premaster secret and the parsed hello extensions are not needed once both Finished
 * messages were verified; a later renegotiation rebuilds them. The owned handshake
 * workspace is freed too (handshake builders fall back to a transient allocation); DTLS
 * keeps it while its last flight may be retransmitted.
 *
 * @param[in,out] ctx The context.
 */
static void tls12_handshake_done_release(tls12_context_t *ctx)
{
    tls12_transcript_free(ctx);
    if(ctx->ecdhe_ctx != NULL) {
        (void)noxtls_tls_ecdhe_context_free((tls_ecdhe_context_t*)ctx->ecdhe_ctx);
        (void)noxtls_free(ctx->ecdhe_ctx);
        ctx->ecdhe_ctx = NULL;
    }
    if(ctx->dhe_ctx != NULL) {
        (void)noxtls_tls_dhe_context_free((tls_dhe_context_t*)ctx->dhe_ctx);
        (void)noxtls_free(ctx->dhe_ctx);
        ctx->dhe_ctx = NULL;
    }
    noxtls_secure_zero(ctx->premaster_secret, sizeof(ctx->premaster_secret));
    ctx->premaster_secret_len = 0U;
    (void)noxtls_tls_extensions_free(&ctx->client_extensions);
    (void)noxtls_tls_extensions_free(&ctx->server_extensions);
    if((tls12_is_dtls(ctx) == 0) && (ctx->handshake_workspace != NULL) && (ctx->handshake_workspace_owned != 0U)) {
        noxtls_secure_zero(ctx->handshake_workspace, (size_t)TLS_HANDSHAKE_WORKSPACE_SIZE);
        (void)noxtls_free(ctx->handshake_workspace);
        ctx->handshake_workspace = NULL;
        ctx->handshake_workspace_owned = 0U;
    }
}

/**
 * @brief Send a handshake record over a TLS 1.2 context
 * @internal
 *
 * @param[in] ctx The context to send a handshake record over
 * @param[in] msg The message to send
 * @param[in] msg_len The length of the message to send
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context or message is NULL NOXTLS_RETURN_FAILED if the handshake record sending fails
 */
static noxtls_return_t tls12_send_handshake_record(tls12_context_t *ctx, const uint8_t *msg, uint32_t msg_len)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint32_t offset = 0U;
    uint32_t maximum = 0U;
    if((ctx == NULL) || (msg == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    maximum = (ctx->max_record_payload > 0U) ?
        (uint32_t)ctx->max_record_payload : (uint32_t)TLS_MAX_RECORD_SIZE;
#if NOXTLS_FEATURE_TLS12_RECORD_SIZE_LIMIT
    /* RFC 8449 Section 4: unprotected messages are not subject to record_size_limit. */
    if((ctx->record_size_limit_rx != 0U) && (ctx->renegotiation_in_progress == 0U)) {
        maximum = (uint32_t)TLS_MAX_RECORD_SIZE;
    }
#endif
    if(tls12_is_dtls(ctx) != 0) {
        /* DTLS: the record layer fragments the whole message with DTLS handshake headers. */
        maximum = msg_len;
    }
    while(offset < msg_len) {
        uint32_t chunk = (uint32_t)(msg_len - offset);
        if(chunk > maximum) {
            chunk = maximum;
        }
        if(ctx->renegotiation_in_progress != 0U) {
            /* Protected in the record TX buffer; the encrypt path advances the write sequence. */
            rc = tls12_seal_and_send(ctx, TLS_RECORD_HANDSHAKE, &msg[offset], chunk);
        } else {
            rc = noxtls_tls_send_record(&ctx->base.base, TLS_RECORD_HANDSHAKE,
                                        &msg[offset], chunk);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                tls12_inc_send_seq(ctx);
            }
        }
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        offset += chunk;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Internal library helper: send a TLS 1.2 handshake message (plaintext initially, protected during renegotiation).
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] msg Input data buffer.
 * @param[in] msg_len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_send_handshake_record_internal(tls12_context_t *ctx, const uint8_t *msg, uint32_t msg_len)
{
    return tls12_send_handshake_record(ctx, msg, msg_len);
}

#if NOXTLS_FEATURE_TLS_SERVER
/**
 * @brief Send a change cipher spec record over a TLS 1.2 context
 * @internal
 *
 * @param[in] ctx The context to send a change cipher spec record over
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context is NULL NOXTLS_RETURN_FAILED if the change cipher spec record sending fails
 */
static noxtls_return_t tls12_send_ccs_record(tls12_context_t *ctx)
{
    uint8_t change_cipher_spec = 0x01U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(tls12_ccs_allowed(ctx, ctx->ccs_write_done) == 0) {
        return NOXTLS_RETURN_BAD_STATE;
    }
    if(ctx->renegotiation_in_progress != 0U) {
        rc = tls12_seal_and_send(ctx, TLS_RECORD_CHANGE_CIPHER_SPEC, &change_cipher_spec, 1U);
    } else {
        rc = noxtls_tls_send_record(&ctx->base.base, TLS_RECORD_CHANGE_CIPHER_SPEC, &change_cipher_spec, 1U);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        tls12_inc_send_seq(ctx);
        ctx->server_seq_num = 0U;
        ctx->active_write_cipher_suite = ctx->cipher_suite;
        ctx->active_write_use_etm = ctx->use_encrypt_then_mac;
        ctx->ccs_write_done = 1U;
        tls12_dtls_on_send_ccs(ctx);
    }
    return rc;
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */

/**
 * @brief Check if a context is a DTLS context
 * @internal
 *
 * @param[in] ctx The context to check
 * @return 1 if the context is a DTLS context, 0 otherwise
 */
static int tls12_is_dtls(const tls12_context_t *ctx)
{
#if NOXTLS_FEATURE_DTLS
    return (((ctx != NULL) && (ctx->base.base.version == DTLS_VERSION_1_2)) ? 1 : 0);
#else
    (void)ctx;
    return 0;
#endif
}

/**
 * @brief Wait budget of one blocking DTLS 1.2 handshake receive step.
 * @internal
 */
typedef struct
{
    uint64_t rx_mark;      /* ctx->base.bytes_received when progress was last seen */
    uint64_t start_ms;     /* time of the last progress (time callback) */
    uint64_t last_ms;      /* time seen at the previous check */
    uint32_t rto_mark;     /* ctx->base.retransmit_timeout_ms at the last check */
    uint32_t retransmits;  /* retransmissions since the last progress */
    uint32_t stalls;       /* consecutive checks with an unchanged clock */
} tls12_dtls_wait_t;

/** Consecutive empty receives with a clock that does not advance before a blocking DTLS 1.2
 *  wait gives up (guards against a time callback that is stuck). */
#define TLS12_DTLS_WAIT_MAX_STALLS 10000U

/**
 * @brief Start the wait budget of a blocking DTLS 1.2 receive step.
 * @internal
 *
 * @param[in] ctx TLS 1.2 context.
 * @param[out] w Wait state.
 */
static void tls12_dtls_wait_begin(const tls12_context_t *ctx, tls12_dtls_wait_t *w)
{
    noxtls_secure_zero(w, sizeof(*w));
#if NOXTLS_FEATURE_DTLS
    w->rx_mark = ctx->base.bytes_received;
    w->rto_mark = ctx->base.retransmit_timeout_ms;
    if(ctx->base.base.time_callback != NULL) {
        w->start_ms = (uint64_t)ctx->base.base.time_callback(ctx->base.base.user_data);
        w->last_ms = w->start_ms;
    }
#else
    (void)ctx;
#endif
}

/**
 * @brief Whether a blocking DTLS 1.2 handshake step that returned @p rc should be called again.
 * @internal
 *
 * With a time callback the record layer reports NOXTLS_RETURN_TIMEOUT whenever the
 * retransmission timer has not expired yet, which means "keep waiting", not failure. The
 * step is repeated (its state is kept in the context, so nothing is lost) until the peer
 * makes progress or the budget is spent: retransmit_max_attempts retransmissions without
 * progress, or, when no flight can be retransmitted, the sum of the backed-off timer values.
 * Without a time callback the record layer already retransmits on every empty read, so the
 * result is returned unchanged.
 *
 * @param[in] ctx TLS 1.2 context.
 * @param[in,out] w Wait state from tls12_dtls_wait_begin().
 * @param[in] rc Result of the step.
 * @return 1 to call the step again, 0 to return @p rc.
 */
static int tls12_dtls_wait_again(const tls12_context_t *ctx, tls12_dtls_wait_t *w, noxtls_return_t rc)
{
#if NOXTLS_FEATURE_DTLS
    uint64_t now = 0U;
    uint64_t budget = 0U;
    uint32_t i = 0U;
    uint32_t rto = 0U;

    if((rc != NOXTLS_RETURN_TIMEOUT) || (tls12_is_dtls(ctx) == 0) || (ctx->base.base.time_callback == NULL)) {
        return 0;
    }
    now = (uint64_t)ctx->base.base.time_callback(ctx->base.base.user_data);
    if(ctx->base.bytes_received != w->rx_mark) {
        /* The peer is alive: restart the budget. */
        w->rx_mark = ctx->base.bytes_received;
        w->rto_mark = ctx->base.retransmit_timeout_ms;
        w->retransmits = 0U;
        w->start_ms = now;
        w->last_ms = now;
        w->stalls = 0U;
        return 1;
    }
    if(now == w->last_ms) {
        w->stalls += 1U;
        if(w->stalls > TLS12_DTLS_WAIT_MAX_STALLS) {
            return 0;
        }
    } else {
        w->stalls = 0U;
        w->last_ms = now;
    }
    if(ctx->base.retransmit_timeout_ms != w->rto_mark) {
        /* The timer was backed off: our flight was retransmitted. */
        w->rto_mark = ctx->base.retransmit_timeout_ms;
        w->retransmits += 1U;
    }
    if(w->retransmits > ctx->base.retransmit_max_attempts) {
        return 0;
    }
    rto = (ctx->base.retransmit_base_timeout_ms == 0U) ? 1000U : ctx->base.retransmit_base_timeout_ms;
    for(i = 0U; i <= ctx->base.retransmit_max_attempts; i += 1U) {
        budget += (uint64_t)rto;
        rto = ((rto >= 30000U) ? 60000U : (uint32_t)(rto * 2U));
    }
    return ((now >= w->start_ms) && ((now - w->start_ms) <= budget)) ? 1 : 0;
#else
    (void)ctx;
    (void)w;
    (void)rc;
    return 0;
#endif
}

/**
 * @brief Handle the sending of a change cipher spec in a DTLS context
 * @internal
 *
 * @param[in] ctx The context to handle the sending of a change cipher spec in
 */
static void tls12_dtls_on_send_ccs(tls12_context_t *ctx)
{
    if((tls12_is_dtls(ctx) == 0)) {
        return;
    }
#if NOXTLS_FEATURE_DTLS
    /* RFC 6347 4.1: only the write epoch advances; reading stays in the peer's epoch until
     * its ChangeCipherSpec arrives. */
    noxtls_dtls_next_write_epoch(&ctx->base);
#endif
}

/**
 * @brief Handle the receiving of a change cipher spec in a DTLS context
 * @internal
 *
 * @param[in] ctx The context to handle the receiving of a change cipher spec in
 */
static void tls12_dtls_on_recv_ccs(tls12_context_t *ctx)
{
    if((tls12_is_dtls(ctx) == 0)) {
        return;
    }
#if NOXTLS_FEATURE_DTLS
    /* New read epoch: sequence numbers restart and the replay window is reset. */
    noxtls_dtls_next_read_epoch(&ctx->base);
#endif
}

#if NOXTLS_FEATURE_DTLS
/**
 * @brief DTLS 1.2 record protection hook (dtls_context_t.protect_record).
 * @internal
 *
 * Protects a record of the current write epoch (used for the Finished and for its
 * retransmission with a new record sequence number).
 *
 * @param[in] dctx The DTLS context (base of a tls12_context_t).
 * @param[in] type The record content type.
 * @param[in] in The plaintext.
 * @param[in] in_len The plaintext length.
 * @param[out] out The protected fragment.
 * @param[in,out] out_len Capacity in, protected length out.
 * @return The return value of noxtls_tls12_encrypt_record().
 */
static noxtls_return_t tls12_dtls_protect_record_cb(dtls_context_t *dctx, uint8_t type,
                                                    const uint8_t *in, uint32_t in_len,
                                                    uint8_t *out, uint32_t *out_len)
{
    /* dtls_context_t is the first member of tls12_context_t. */
    return tls12_encrypt_active_record((tls12_context_t *)(void *)dctx, type, in, in_len, out, out_len);
}

#if NOXTLS_FEATURE_DTLS12_CID
/**
 * @brief DTLS 1.2 tls12_cid record hook (dtls_context_t.open_cid_record).
 * @internal
 *
 * Decrypts in place with the RFC 9146 additional data, then strips the zero padding and the
 * real content type from DTLSInnerPlaintext.
 *
 * @param[in,out] dctx Dctx.
 * @param[in,out] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @param[in,out] inner_type Inner type.
 * @param[in,out] content_off Content off.
 * @param[in,out] content_len Content length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_dtls_open_cid_cb(dtls_context_t *dctx, uint8_t *data, uint32_t len,
                                              uint8_t *inner_type, uint32_t *content_off,
                                              uint32_t *content_len)
{
    tls12_context_t *ctx = (tls12_context_t *)(void *)dctx;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint32_t n = 0U;
    uint8_t type = 0U;

    ctx->base.cid12_record = 1U;
    rc = tls12_open_active_record(ctx, TLS_RECORD_TLS12_CID, data, len, (uint32_t)TLS_MAX_RECORD_SIZE + 1U,
                                  content_off, content_len);
    ctx->base.cid12_record = 0U;
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    n = *content_len;
    while((n > 0U) && (data[*content_off + n - 1U] == 0U)) {
        n -= 1U;
    }
    if(n == 0U) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    n -= 1U;
    type = data[*content_off + n];
    if((type != TLS_RECORD_HANDSHAKE) && (type != TLS_RECORD_ALERT) &&
       (type != TLS_RECORD_APPLICATION_DATA) && (type != TLS_RECORD_HEARTBEAT)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    *inner_type = type;
    *content_len = n;
    return NOXTLS_RETURN_SUCCESS;
}
#endif
#endif

#if NOXTLS_FEATURE_DTLS
#if NOXTLS_FEATURE_TLS_SERVER
/**
 * @brief Send a hello verify request over a DTLS context
 * @internal
 *
 * @param[in] ctx The context to send a hello verify request over
 * @param[in] client_hello The client hello to send
 * @param[in] client_hello_len The length of the client hello to send
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context or client hello is NULL NOXTLS_RETURN_FAILED if the hello verify request sending fails
 */
static noxtls_return_t tls12_send_hello_verify_request(tls12_context_t *ctx,
                                                       const uint8_t *client_hello,
                                                       uint32_t client_hello_len)
{
    uint8_t hvr[TLS_MAX_SECRET_LEN];
    uint32_t offset = 0U;
    uint8_t cookie[TLS_COOKIE_MAX_LEN];
    uint32_t cookie_len = (uint32_t)sizeof(cookie);
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((ctx == NULL) || (client_hello == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    rc = noxtls_dtls_generate_cookie(&ctx->base, client_hello, client_hello_len, cookie, &cookie_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    hvr[offset] = DTLS_HANDSHAKE_HELLO_VERIFY_REQUEST;
    offset += 1U;
    hvr[offset] = 0x00U;
    offset += 1U;
    hvr[offset] = 0x00U;
    offset += 1U;
    hvr[offset] = (uint8_t)(2U + 1U + cookie_len);
    offset += 1U;
    /*
     * RFC 6347 §4.2.1: HelloVerifyRequest.server_version MUST always be
     * {254,255} (DTLS 1.0) for backward compatibility. BoringSSL also expects
     * the carrying record's legacy version to be DTLS 1.0.
     */
    hvr[offset] = (uint8_t)(((uint32_t)(uint32_t)DTLS_VERSION_1_0 >> 8U) & 0xFFU);
    offset += 1U;
    hvr[offset] = (uint8_t)(DTLS_VERSION_1_0 & 0xFFU);
    offset += 1U;
    hvr[offset] = (uint8_t)cookie_len;
    offset += 1U;
    (void)noxtls_copy_u8(&hvr[offset], (size_t)((size_t)cookie_len), cookie, (size_t)((size_t)cookie_len));
    offset += cookie_len;

    {
        uint16_t saved_ver = (uint16_t)(ctx->base.base.version);
        noxtls_return_t send_rc = NOXTLS_RETURN_FAILED;

        ctx->base.base.version = DTLS_VERSION_1_0;
        send_rc = noxtls_tls_send_record(&ctx->base.base, TLS_RECORD_HANDSHAKE, hvr, offset);
        ctx->base.base.version = saved_ver;
        return send_rc;
    }
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */
#endif /* NOXTLS_FEATURE_DTLS */

/**
 * @brief Get the hash algorithm for a cipher suite
 * @internal
 *
 * @param[in] cipher_suite The cipher suite to get the hash algorithm for
 * @return The hash algorithm for the cipher suite
 */
static noxtls_hash_algos_t tls12_get_prf_hash(uint16_t cipher_suite)
{
    switch(cipher_suite) {
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_GCM_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_GCM_SHA384:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_256_GCM_SHA384:
        case TLS_CIPHER_SUITE_RSA_WITH_ARIA_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_256_GCM_SHA384:
            return NOXTLS_HASH_SHA_384;
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_GCM_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_CBC_SHA:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA256:
        case TLS_CIPHER_SUITE_RSA_WITH_ARIA_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CBC_SHA256:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_GCM_SHA256:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_128_GCM_SHA256:
        case TLS_CIPHER_SUITE_RSA_WITH_3DES_EDE_CBC_SHA:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_3DES_EDE_CBC_SHA:
            /* 3DES suites: record MAC is SHA-1; TLS 1.2 PRF uses SHA-256 (RFC 5246). */
            /* fall through */
        default:
#if NOXTLS_FEATURE_TLS12_PSK
            if((tls12_psk_kx(cipher_suite) != TLS12_PSK_KX_NONE) &&
               (tls12_psk_suite_find(cipher_suite)->sha384 != 0U)) {
                return NOXTLS_HASH_SHA_384;
            }
#endif
            return NOXTLS_HASH_SHA_256;
    }
}

/** Maximum exporter output length accepted by noxtls_tls12_export_keying_material(). */
#define TLS12_EXPORT_MAX_OUTPUT 1024U
/** Maximum exporter context length (RFC 5705 4: 16-bit length prefix). */
#define TLS12_EXPORT_MAX_CONTEXT 65535U

/**
 * @brief RFC 5705 keying material exporter for an established TLS 1.0-1.2 context.
 *
 * Output = PRF(master_secret, label, client_random || server_random [|| len16 || context]).
 * Used by EAP-TLS (RFC 5216 2.3) and EAP-TTLS (RFC 5281 8).
 *
 * @param[in] ctx Connected TLS 1.2 context.
 * @param[in] label Exporter label (not NUL-terminated), non-empty.
 * @param[in] label_len Label length.
 * @param[in] context Optional exporter context (NULL when @p use_context is 0).
 * @param[in] context_len Context length (at most 65535).
 * @param[in] use_context Non-zero to mix the context into the seed (RFC 5705 4).
 * @param[out] output Keying material buffer.
 * @param[in] output_len Requested length (1..1024).
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, NOXTLS_RETURN_INVALID_PARAM or NOXTLS_RETURN_FAILED (handshake not complete).
 */
noxtls_return_t noxtls_tls12_export_keying_material(const tls12_context_t *ctx,
                                                    const uint8_t *label, uint32_t label_len,
                                                    const uint8_t *context, uint32_t context_len,
                                                    int use_context,
                                                    uint8_t *output, uint32_t output_len)
{
    uint8_t *seed = NULL;
    uint32_t seed_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((ctx == NULL) || (label == NULL) || (output == NULL) || ((use_context != 0) && (context == NULL) && (context_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    if((label_len == 0U) || (output_len == 0U) || (output_len > TLS12_EXPORT_MAX_OUTPUT) ||
       (context_len > TLS12_EXPORT_MAX_CONTEXT)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    /* RFC 7627 §5.3: TLS 1.2 key exporters MUST require Extended Master Secret
     * to prevent triple-handshake / cross-connection exporter key collisions. */
    if((ctx->base.base.state != TLS_STATE_CONNECTED) || (ctx->base.base.version < TLS_VERSION_1_2) ||
       (ctx->extended_master_secret_negotiated == 0U)) {
        return NOXTLS_RETURN_FAILED;
    }
    seed_len = (2U * (uint32_t)TLS_RANDOM_SIZE) + ((use_context != 0) ? (2U + context_len) : 0U);
    seed = (uint8_t *)NOXTLS_MALLOC(seed_len);
    if(seed == NULL) {
        return NOXTLS_RETURN_FAILED;
    }
    (void)noxtls_copy_u8(seed, (size_t)TLS_RANDOM_SIZE, ctx->client_random, (size_t)TLS_RANDOM_SIZE);
    (void)noxtls_copy_u8(&seed[TLS_RANDOM_SIZE], (size_t)TLS_RANDOM_SIZE, ctx->server_random, (size_t)TLS_RANDOM_SIZE);
    if(use_context != 0) {
        seed[2U * TLS_RANDOM_SIZE] = (uint8_t)(context_len >> 8U);
        seed[(2U * TLS_RANDOM_SIZE) + 1U] = (uint8_t)(context_len & 0xFFU);
        if(context_len != 0U) {
            (void)noxtls_copy_u8(&seed[(2U * TLS_RANDOM_SIZE) + 2U], (size_t)context_len, context, (size_t)context_len);
        }
    }
    rc = tls12_prf(ctx->master_secret, 48U, label, label_len, seed, seed_len, output, output_len,
                   tls12_get_prf_hash(ctx->cipher_suite));
    NOXTLS_SECURE_FREE(seed, seed_len);
    return rc;
}

/**
 * @brief Get the length of the ECDHE premaster secret
 * @internal
 *
 * @param[in] named_group The named group to get the length of the ECDHE premaster secret for
 * @return The length of the ECDHE premaster secret
 */
static uint32_t tls12_get_ecdh_premaster_len(uint16_t named_group)
{
    switch(named_group) {
        case TLS_NAMED_GROUP_SECP256R1:
            return 32;
        case TLS_NAMED_GROUP_SECP384R1:
            return 48;
        case TLS_NAMED_GROUP_SECP521R1:
            return 66;
        case TLS_NAMED_GROUP_X25519:
            return 32;
        case TLS_NAMED_GROUP_X448:
            return 56;
        case TLS_NAMED_GROUP_BRAINPOOLP256R1:
            return 32;
        case TLS_NAMED_GROUP_BRAINPOOLP384R1:
            return 48;
        case TLS_NAMED_GROUP_BRAINPOOLP512R1:
            return 64;
        default:
            return 0U;
    }
}

/**
 * @brief Map a DHE-RSA cipher suite to a FFDHE named group (RFC 7919)
 * @internal
 *
 * @param[in] cipher_suite The cipher suite to map to a FFDHE named group
 * @param[out] named_group The named group to map the cipher suite to
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the named group is NULL NOXTLS_RETURN_FAILED if the cipher suite to FFDHE named group mapping fails
 */
static noxtls_return_t tls12_cipher_suite_to_ffdhe_group(uint16_t cipher_suite, uint16_t *named_group)
{
    if(named_group == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    switch(cipher_suite) {
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_3DES_EDE_CBC_SHA:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_GCM_SHA256:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CCM:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CCM_8:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_128_GCM_SHA256:
            *named_group = TLS_NAMED_GROUP_FFDHE2048;
            return NOXTLS_RETURN_SUCCESS;
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CBC_SHA:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CBC_SHA256:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_GCM_SHA384:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CCM:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CCM_8:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_256_GCM_SHA384:
            *named_group = TLS_NAMED_GROUP_FFDHE3072;
            return NOXTLS_RETURN_SUCCESS;
        default:
#if NOXTLS_FEATURE_TLS12_PSK
            if(tls12_psk_kx(cipher_suite) == TLS12_PSK_KX_DHE) {
                *named_group = (tls12_psk_suite_find(cipher_suite)->key_len == 32U) ?
                    TLS_NAMED_GROUP_FFDHE3072 : TLS_NAMED_GROUP_FFDHE2048;
                return NOXTLS_RETURN_SUCCESS;
            }
#endif
            return NOXTLS_RETURN_FAILED;
    }
}

#if NOXTLS_FEATURE_TLS_CLIENT && NOXTLS_FEATURE_DH
/* 1 when the client's supported_groups list names an FFDHE group (RFC 7919: 256..511). */
/**
 * @brief Handle TLS 1.2 client offered ffdhe.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_client_offered_ffdhe(const tls12_context_t *ctx)
{
    uint32_t i = 0U;

    if(ctx->client_groups != NULL) {
        for(i = 0U; i < ctx->client_groups_count; i += 1U) {
            if((ctx->client_groups[i] >= 256U) && (ctx->client_groups[i] <= 511U)) {
                return 1;
            }
        }
    }
    return 0;
}

/**
 * @brief Library internal. Client group policy for a TLS 1.2 ServerKeyExchange: @p group must not exceed the configured maximum and, when the client offered FFDHE groups, must be one of them.
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[in] group IANA TLS named group identifier.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL or NOXTLS_RETURN_TLS_WEAK_DHE_PARAMS.
 */
noxtls_return_t noxtls_tls12_client_check_dhe_group(const tls12_context_t *ctx, uint16_t group)
{
    const uint8_t *p = NULL;
    const uint8_t *g = NULL;
    uint32_t p_len = 0U;
    uint32_t i = 0U;
    uint32_t max_bits = 0U;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    max_bits = (ctx->client_max_dhe_bits != 0U) ? (uint32_t)ctx->client_max_dhe_bits :
               (uint32_t)NOXTLS_TLS12_CLIENT_MAX_DHE_BITS;
    if((noxtls_dh_ffdhe_params(group, &p, &g, &p_len) != NOXTLS_RETURN_SUCCESS) || ((p_len * 8U) > max_bits)) {
        return NOXTLS_RETURN_TLS_WEAK_DHE_PARAMS;
    }
    if(tls12_client_offered_ffdhe(ctx) == 0) {
        return NOXTLS_RETURN_SUCCESS;
    }
    /* A group the client offered is never larger than the largest one it offered. */
    for(i = 0U; i < ctx->client_groups_count; i += 1U) {
        if(ctx->client_groups[i] == group) {
            return NOXTLS_RETURN_SUCCESS;
        }
    }
    return NOXTLS_RETURN_TLS_WEAK_DHE_PARAMS;
}

/**
 * @brief Library internal. Fatal alert for refused ServerDHParams (@p params starts at the dh_p length): insufficient_security for a prime above the client's limit, illegal_parameter for anything else (truncated, not an offered RFC 7919 group).
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[in] params Params.
 * @param[in] len Length of the input data in bytes.
 * @return Computed value.
 */
uint8_t noxtls_tls12_client_dhe_alert(const tls12_context_t *ctx, const uint8_t *params, uint32_t len)
{
    uint32_t max_bits = 0U;
    uint32_t prime_len = 0U;
    uint32_t off = 2U;
    uint32_t bits = 0U;

    if((ctx == NULL) || (params == NULL) || (len < 2U)) {
        return (uint8_t)TLS_ALERT_ILLEGAL_PARAMETER;
    }
    prime_len = ((uint32_t)params[0] << 8U) | (uint32_t)params[1];
    if((prime_len == 0U) || (prime_len > (len - 2U))) {
        return (uint8_t)TLS_ALERT_ILLEGAL_PARAMETER;
    }
    while((prime_len > 0U) && (params[off] == 0U)) {
        off += 1U;
        prime_len -= 1U;
    }
    max_bits = (ctx->client_max_dhe_bits != 0U) ? (uint32_t)ctx->client_max_dhe_bits :
               (uint32_t)NOXTLS_TLS12_CLIENT_MAX_DHE_BITS;
    bits = prime_len * 8U;
    return (bits > max_bits) ? (uint8_t)TLS_ALERT_INSUFFICIENT_SECURITY :
           (uint8_t)TLS_ALERT_ILLEGAL_PARAMETER;
}

/**
 * @brief Client: identify the RFC 7919 group of a DHE_RSA ServerKeyExchange by its prime.
 * @internal
 *
 * The server chooses among the groups the client offered (RFC 7919), so the group does not
 * follow from the cipher suite. The group must pass noxtls_tls12_client_check_dhe_group();
 * for a client that offered no FFDHE group the group must be at least as large as the one this library pairs with the suite
 * (ffdhe2048 for AES-128, ffdhe3072 for AES-256).
 *
 * @param[in] ctx Client context (cipher suite and offered groups).
 * @param[in] msg ServerKeyExchange handshake message including its header.
 * @param[in] len Length of @p msg.
 * @param[out] named_group Group of the server's prime.
 * @param[out] alert Alert that reports a refusal.
 * @return NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_TLS_WEAK_DHE_PARAMS when the prime is not an acceptable RFC 7919 prime.
 */
static noxtls_return_t tls12_client_ffdhe_group(const tls12_context_t *ctx, const uint8_t *msg,
                                                uint32_t len, uint16_t *named_group, uint8_t *alert)
{
    uint16_t suite_group = 0U;
    uint16_t group = 0U;
    uint32_t off = 6U;
    uint32_t prime_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    const uint8_t *p = NULL;
    const uint8_t *g = NULL;
    uint32_t p_len = 0U;

    if(tls12_cipher_suite_to_ffdhe_group(ctx->cipher_suite, &suite_group) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    *alert = (uint8_t)TLS_ALERT_ILLEGAL_PARAMETER;
    if(len < off) {
        return NOXTLS_RETURN_FAILED;
    }
    *alert = noxtls_tls12_client_dhe_alert(ctx, &msg[4], len - 4U);
    prime_len = ((uint32_t)msg[4] << 8U) | (uint32_t)msg[5];
    if(prime_len > (len - off)) {
        return NOXTLS_RETURN_FAILED;
    }
    /* Leading zero octets (DER-style sign padding) do not change the integer. */
    while((prime_len > 0U) && (msg[off] == 0U)) {
        off += 1U;
        prime_len -= 1U;
    }
    for(group = TLS_NAMED_GROUP_FFDHE2048; group <= TLS_NAMED_GROUP_FFDHE8192; group += 1U) {
        /* The prime is public: the comparison need not be constant time. */
        if(noxtls_dh_ffdhe_params(group, &p, &g, &p_len) != NOXTLS_RETURN_SUCCESS) {
            continue;
        }
        if(p_len == prime_len) {
            int diff = noxtls_ct_memcmp(&msg[off], p, (size_t)p_len);

            if(diff == 0) {
                break;
            }
        }
    }
    if(group > TLS_NAMED_GROUP_FFDHE8192) {
        return NOXTLS_RETURN_TLS_WEAK_DHE_PARAMS;
    }
    rc = noxtls_tls12_client_check_dhe_group(ctx, group);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    /* A client that offered no FFDHE group keeps the floor that goes with the suite. */
    if((tls12_client_offered_ffdhe(ctx) == 0) && (group < suite_group)) {
        *alert = (uint8_t)TLS_ALERT_INSUFFICIENT_SECURITY;
        return NOXTLS_RETURN_TLS_WEAK_DHE_PARAMS;
    }
    *named_group = group;
    return NOXTLS_RETURN_SUCCESS;
}
#endif /* NOXTLS_FEATURE_TLS_CLIENT && NOXTLS_FEATURE_DH */

#if NOXTLS_FEATURE_TLS_SERVER
/**
 * @brief Check if a client supports a named group
 * @internal
 *
 * @param[in] ctx The context to check if the client supports the named group
 * @param[in] group The named group to check if the client supports
 * @return 1 if the client supports the named group, 0 otherwise
 */
static int tls12_client_supports_group(const tls12_context_t *ctx, uint16_t group)
{
    uint32_t i = 0U;

    if((ctx == NULL) || (ctx->client_extensions.supported_groups == NULL)) {
        return 0;
    }
    for(i = 0U; i < ctx->client_extensions.supported_groups->count; i += 1U) {
        if(ctx->client_extensions.supported_groups->groups[i] == group) {
            return 1;
        }
    }
    return 0;
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */

/**
 * @brief Check if a named group is a supported EC curve
 * @internal
 *
 * @param[in] group The named group to check if it is a supported EC curve
 * @return 1 if the named group is a supported EC curve, 0 otherwise
 */
static int tls12_is_supported_ec_curve(uint16_t group)
{
#if NOXTLS_TLS_ALGORITHM_FILTER
    if(noxtls_tls_named_group_is_available(group) == 0) {
        return 0;
    }
#endif
#if NOXTLS_FEATURE_TLS_ECDHE_BRAINPOOL
    /* RFC 7027 code points; the TLS 1.3 ones (RFC 8734) are not valid here. */
    if(((NOXTLS_ECC_ENABLE_BP256R1 != 0) && (group == TLS_NAMED_GROUP_BRAINPOOLP256R1)) ||
       ((NOXTLS_ECC_ENABLE_BP384R1 != 0) && (group == TLS_NAMED_GROUP_BRAINPOOLP384R1)) ||
       ((NOXTLS_ECC_ENABLE_BP512R1 != 0) && (group == TLS_NAMED_GROUP_BRAINPOOLP512R1))) {
        return 1;
    }
#endif
    return ((group == TLS_NAMED_GROUP_SECP256R1) ||
           (group == TLS_NAMED_GROUP_SECP384R1) ||
           (group == TLS_NAMED_GROUP_SECP521R1) ||
           (group == TLS_NAMED_GROUP_X25519) ||
           (group == TLS_NAMED_GROUP_X448)) ? 1 : 0;
}

#if NOXTLS_FEATURE_TLS_SERVER
/**
 * @brief Check if a named group is a supported FFDHE group
 * @internal
 *
 * @param[in] group The named group to check if it is a supported FFDHE group
 * @return 1 if the named group is a supported FFDHE group, 0 otherwise
 */
static int tls12_is_supported_ffdhe_group(uint16_t group)
{
#if NOXTLS_TLS_ALGORITHM_FILTER
    if(noxtls_tls_named_group_is_available(group) == 0) {
        return 0;
    }
#endif
    return ((group == TLS_NAMED_GROUP_FFDHE2048) ||
           (group == TLS_NAMED_GROUP_FFDHE3072) ||
           (group == TLS_NAMED_GROUP_FFDHE4096) ||
           (group == TLS_NAMED_GROUP_FFDHE6144) ||
           (group == TLS_NAMED_GROUP_FFDHE8192)) ? 1 : 0;
}

/**
 * @brief Select an ECDHE named group for a cipher suite
 * @internal
 *
 * @param[in] ctx The context to select an ECDHE named group for
 * @param[in] cipher_suite The cipher suite to select an ECDHE named group for
 * @param[out] named_group The named group to select
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the named group is NULL NOXTLS_RETURN_FAILED if the ECDHE named group selection fails
 */
static noxtls_return_t tls12_select_ecdhe_named_group(const tls12_context_t *ctx,
                                                      uint16_t cipher_suite,
                                                      uint16_t *named_group)
{
    static const uint16_t preferred_curves[] = {
        TLS_NAMED_GROUP_SECP256R1,
        TLS_NAMED_GROUP_SECP384R1,
        TLS_NAMED_GROUP_SECP521R1
    };
    uint16_t preferred = 0U;
    uint32_t i = 0U;

    if(named_group == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(tls12_cipher_suite_to_named_curve(cipher_suite, &preferred) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if(ctx->client_extensions.supported_groups == NULL) {
        *named_group = preferred;
        return NOXTLS_RETURN_SUCCESS;
    }
    if(tls12_client_supports_group(ctx, preferred) != 0) {
        *named_group = preferred;
        return NOXTLS_RETURN_SUCCESS;
    }
    for(i = 0U; i < (sizeof(preferred_curves) / sizeof(preferred_curves[0])); i += 1U) {
        if(tls12_client_supports_group(ctx, preferred_curves[i]) != 0) {
            *named_group = preferred_curves[i];
            return NOXTLS_RETURN_SUCCESS;
        }
    }
    for(i = 0U; i < ctx->client_extensions.supported_groups->count; i += 1U) {
        uint16_t group = (uint16_t)(ctx->client_extensions.supported_groups->groups[i]);
        if(tls12_is_supported_ec_curve(group) != 0) {
            *named_group = group;
            return NOXTLS_RETURN_SUCCESS;
        }
    }
    return NOXTLS_RETURN_FAILED;
}

/**
 * @brief Select an FFDHE named group for a cipher suite.
 * @internal
 *
 * @param[in] ctx The context value.
 * @param[in] cipher_suite The cipher suite value.
 * @param[out] named_group The named group value.
 * @return The return value.
 */
static noxtls_return_t tls12_select_ffdhe_named_group(const tls12_context_t *ctx,
                                                      uint16_t cipher_suite,
                                                      uint16_t *named_group)
{
    static const uint16_t preferred_groups[] = {
        TLS_NAMED_GROUP_FFDHE2048,
        TLS_NAMED_GROUP_FFDHE3072,
        TLS_NAMED_GROUP_FFDHE4096,
        TLS_NAMED_GROUP_FFDHE6144,
        TLS_NAMED_GROUP_FFDHE8192
    };
    uint16_t preferred = 0U;
    uint32_t i = 0U;

    if(named_group == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(tls12_cipher_suite_to_ffdhe_group(cipher_suite, &preferred) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    if(ctx->client_extensions.supported_groups == NULL) {
        *named_group = preferred;
        return NOXTLS_RETURN_SUCCESS;
    }
    if(tls12_client_supports_group(ctx, preferred) != 0) {
        *named_group = preferred;
        return NOXTLS_RETURN_SUCCESS;
    }
    for(i = 0U; i < (sizeof(preferred_groups) / sizeof(preferred_groups[0])); i += 1U) {
        if(tls12_client_supports_group(ctx, preferred_groups[i]) != 0) {
            *named_group = preferred_groups[i];
            return NOXTLS_RETURN_SUCCESS;
        }
    }
    for(i = 0U; i < ctx->client_extensions.supported_groups->count; i += 1U) {
        uint16_t group = (uint16_t)(ctx->client_extensions.supported_groups->groups[i]);
        if(tls12_is_supported_ffdhe_group(group) != 0) {
            *named_group = group;
            return NOXTLS_RETURN_SUCCESS;
        }
    }
    /* No mutually supported FFDHE from the client's list.
     * If the offer looks like EC/FFDHE-oriented (including obsolete EC ids we do not implement,
     * e.g. secp160k1), use suite-default FFDHE for DHE_RSA (tlsfuzzer test_unsupported_curve_fallback).
     * If the list contains high codepoints that are neither our FFDHE set nor traditional EC-range
     * ids (e.g. reserved 511), fail so ClientHello handling can RSA-fallback (RFC 7919 §4). */
    {
        int allow_suite_default_ffdhe = 1;
        for(i = 0U; i < ctx->client_extensions.supported_groups->count; i += 1U) {
            uint16_t g = (uint16_t)(ctx->client_extensions.supported_groups->groups[i]);
            {
                int is_ffdhe = tls12_is_supported_ffdhe_group(g);
                int is_ec = tls12_is_supported_ec_curve(g);
                if((is_ffdhe != 0) || (is_ec != 0)) {
                    continue;
                }
            }
            /* RFC 7919 assigns FFDHE groups 256..511; if the client named one we do not
             * implement, do not substitute suite-default FFDHE (RSA fallback may apply).
             * Unknown EC or private-use ids (e.g. 11200) still allow suite-default FFDHE
             * when the client offered a DHE_RSA cipher (tlsfuzzer test_x25519). */
            if((g >= 256u) && (g <= 511u)) {
                allow_suite_default_ffdhe = 0;
                break;
            }
        }
        if((allow_suite_default_ffdhe == 0) && (ctx->client_extensions.supported_groups->count > 0U)) {
            return NOXTLS_RETURN_FAILED;
        }
    }
    *named_group = preferred;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief If the client offered both plain RSA and DHE-RSA AES-128-CBC but did not send supported_groups, prefer DHE for forward secrecy (tlsfuzzer test_ffdhe_negotiation "Check if DHE preferred").
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] ch_buf ClientHello buffer.
 * @param[in] ch_len ClientHello length.
 * @param[in] cipher_suites_offset Cipher suites offset.
 * @param[in] cipher_suites_count Cipher suites count.
 */
static void tls12_maybe_upgrade_rsa_to_dhe_for_fs(tls12_context_t *ctx,
                                                  const uint8_t *ch_buf,
                                                  uint32_t ch_len,
                                                  uint32_t cipher_suites_offset,
                                                  uint32_t cipher_suites_count)
{
    uint16_t ng_probe = 0U;
    if((ctx == NULL) || (ch_buf == NULL) || (ctx->session_resume != 0U) || (ctx->renegotiation_in_progress != 0U)) {
        return;
    }
    if(ctx->cipher_suite != TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA) {
        return;
    }
    if(ctx->client_extensions.supported_groups != NULL) {
        return;
    }
    if((tls12_client_offered_cipher(ch_buf, ch_len, cipher_suites_offset, cipher_suites_count,
                                    TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA) == 0)) {
        return;
    }
#if NOXTLS_TLS_ALGORITHM_FILTER
    if(noxtls_tls_cipher_suite_is_available(TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA) == 0) {
        return;
    }
#endif
    ctx->cipher_suite = TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA;
    if(tls12_select_ffdhe_named_group(ctx, ctx->cipher_suite, &ng_probe) != NOXTLS_RETURN_SUCCESS) {
        ctx->cipher_suite = TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA;
    }
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */

/**
 * @brief Free TLS 1.2 context
 *
 * @param[in] ctx The TLS 1.2 context
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context is NULL
 */
noxtls_return_t noxtls_tls12_context_free(tls12_context_t *ctx)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
#if NOXTLS_FEATURE_ASYNC_PRIVATE_KEY
    tls12_async_reset(ctx);
#endif
#if NOXTLS_FEATURE_DTLS_ECJPAKE
    tls12_ecjpake_release(ctx);
#endif
#if NOXTLS_FEATURE_TLS12_PSK
    tls12_psk_release(ctx);
#endif
    
    /*
     * Ownership differs by role:
     * - Client path allocates server_cert when receiving Certificate.
     * - Server path typically points server_cert to caller-managed certificate bytes.
     * Free only for client role to avoid freeing caller-owned memory.
     */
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
    if(ctx->client_cert != NULL) {
        (void)noxtls_free(ctx->client_cert);
        ctx->client_cert = NULL;
        ctx->client_cert_len = 0U;
    }
    if(ctx->client_cert_parsed != NULL) {
        (void)noxtls_x509_certificate_free((x509_certificate_t*)ctx->client_cert_parsed);
        (void)noxtls_free(ctx->client_cert_parsed);
        ctx->client_cert_parsed = NULL;
    }
    if(ctx->peer_ocsp_response != NULL) {
        (void)noxtls_free(ctx->peer_ocsp_response);
        ctx->peer_ocsp_response = NULL;
        ctx->peer_ocsp_response_len = 0U;
    }
    if(ctx->peer_ocsp_issuer_cert != NULL) {
        (void)noxtls_free(ctx->peer_ocsp_issuer_cert);
        ctx->peer_ocsp_issuer_cert = NULL;
        ctx->peer_ocsp_issuer_cert_len = 0U;
    }
    
    tls12_transcript_free(ctx);
    (void)tls12_identity_set(&ctx->resumption_identity, &ctx->resumption_identity_len, NULL, 0U);
    (void)tls12_identity_set(&ctx->next_session_identity, &ctx->next_session_identity_len, NULL, 0U);
#if NOXTLS_FEATURE_TLS_CLIENT
    tls12_client_own_session_clear(ctx);
#endif
    /* Partial handshake state left behind when the peer stops mid-flight. */
    if(ctx->client_pending_record != NULL) {
        (void)noxtls_free(ctx->client_pending_record);
        ctx->client_pending_record = NULL;
    }
    ctx->client_pending_record_len = 0U;
    ctx->client_pending_record_type = 0U;
    if(ctx->handshake_rx_buffer != NULL) {
        (void)noxtls_free(ctx->handshake_rx_buffer);
        ctx->handshake_rx_buffer = NULL;
    }
    ctx->handshake_rx_buffer_len = 0U;
    ctx->client_certificate_status_pending = 0U;
    
    /* Free ECDHE context if it exists */
    if(ctx->ecdhe_ctx != NULL) {
        (void)noxtls_tls_ecdhe_context_free((tls_ecdhe_context_t*)ctx->ecdhe_ctx);
        (void)noxtls_free(ctx->ecdhe_ctx);
        ctx->ecdhe_ctx = NULL;
    }
    /* Free DHE context if it exists */
    if(ctx->dhe_ctx != NULL) {
        (void)noxtls_tls_dhe_context_free((tls_dhe_context_t*)ctx->dhe_ctx);
        (void)noxtls_free(ctx->dhe_ctx);
        ctx->dhe_ctx = NULL;
    }
    
    /* Free extensions */
    (void)noxtls_tls_extensions_free(&ctx->client_extensions);
    (void)noxtls_tls_extensions_free(&ctx->server_extensions);
    
    if(ctx->record_workspace != NULL) {
        if(ctx->record_workspace_owned != 0U) {
            (void)noxtls_free(ctx->record_workspace);
        }
        ctx->record_workspace = NULL;
        ctx->record_workspace_owned = 0U;
    }
    if(ctx->handshake_workspace != NULL) {
        (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
        if(ctx->handshake_workspace_owned != 0U) {
            (void)noxtls_free(ctx->handshake_workspace);
        }
        ctx->handshake_workspace = NULL;
        ctx->handshake_workspace_owned = 0U;
    }
    (void)NOXTLS_DTLS_BASE_FREE(&ctx->base);

    /* Erase in-context secrets: premaster/master secret (RFC 5246 Section 8.1),
     * traffic keys and IVs (Section 6.3), Finished data and buffered plaintext. */
    noxtls_secure_zero(ctx->premaster_secret, sizeof(ctx->premaster_secret));
    ctx->premaster_secret_len = 0U;
    noxtls_secure_zero(ctx->master_secret, sizeof(ctx->master_secret));
    noxtls_secure_zero(ctx->client_write_key, sizeof(ctx->client_write_key));
    noxtls_secure_zero(ctx->server_write_key, sizeof(ctx->server_write_key));
    noxtls_secure_zero(ctx->client_write_iv, sizeof(ctx->client_write_iv));
    noxtls_secure_zero(ctx->server_write_iv, sizeof(ctx->server_write_iv));
    noxtls_secure_zero(ctx->client_write_mac_key, sizeof(ctx->client_write_mac_key));
    noxtls_secure_zero(ctx->server_write_mac_key, sizeof(ctx->server_write_mac_key));
    noxtls_secure_zero(ctx->previous_client_verify_data, sizeof(ctx->previous_client_verify_data));
    noxtls_secure_zero(ctx->previous_server_verify_data, sizeof(ctx->previous_server_verify_data));
    noxtls_secure_zero(ctx->client_last_cipher_block, sizeof(ctx->client_last_cipher_block));
    noxtls_secure_zero(ctx->server_last_cipher_block, sizeof(ctx->server_last_cipher_block));
    tls12_pending_clear(ctx);
    /* Nothing of the freed connection (keys, verify_data, negotiated parameters) is left behind. */
    noxtls_secure_zero(ctx, sizeof(*ctx));

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Set the server private RSA key
 *
 * @param[in] ctx The TLS 1.2 context
 * @param[in] rsa_key The RSA key
 */
void noxtls_tls12_set_server_private_rsa(tls12_context_t *ctx, void *rsa_key)
{
    if(ctx != NULL) {
        ctx->server_private_rsa = rsa_key;
    }
}

/**
 * @brief Set the server private ECDSA key
 *
 * @param[in] ctx The TLS 1.2 context
 * @param[in] ecc_key The ECDSA key
 */
void noxtls_tls12_set_server_private_ecdsa(tls12_context_t *ctx, void *ecc_key)
{
    if(ctx != NULL) {
        ctx->server_private_ecdsa = ecc_key;
    }
}

/**
 * @brief Set the server ECDSA leaf certificate
 *
 * @param[in] ctx The TLS 1.2 context
 * @param[in] der The DER encoded certificate
 * @param[in] der_len The length of the DER encoded certificate
 */
void noxtls_tls12_set_server_ecdsa_leaf_certificate(tls12_context_t *ctx, const uint8_t *der, uint32_t der_len)
{
    if(ctx != NULL) {
        ctx->server_ecdsa_leaf_cert = der;
        ctx->server_ecdsa_leaf_cert_len = der_len;
    }
}

/**
 * @brief Set the server RSA PSS leaf material
 *
 * @param[in] ctx The TLS 1.2 context
 * @param[in] der The DER encoded certificate
 * @param[in] der_len The length of the DER encoded certificate
 * @param[in] rsa_key The RSA key
 * @param[in] parsed_cert The parsed certificate
 */
void noxtls_tls12_set_server_rsa_pss_leaf_material(tls12_context_t *ctx, const uint8_t *der, uint32_t der_len, void *rsa_key, void *parsed_cert)
{
    if(ctx != NULL) {
        ctx->server_rsa_pss_leaf_cert = der;
        ctx->server_rsa_pss_leaf_cert_len = der_len;
        ctx->server_private_rsa_pss_leaf = rsa_key;
        ctx->server_rsa_pss_leaf_cert_parsed = parsed_cert;
    }
}

/**
 * @brief Set the server cipher suites
 *
 * @param[in] ctx The TLS 1.2 context
 * @param[in] suites The cipher suites
 * @param[in] count The number of cipher suites
 */
void noxtls_tls12_set_server_cipher_suites(tls12_context_t *ctx, const uint16_t *suites, uint32_t count)
{
    if(ctx == NULL) {
        return;
    }
    ctx->server_cipher_suites = suites;
    ctx->server_cipher_suites_count = count;
}

/**
 * @brief Client: verify the server certificate against an explicit trust and time policy.
 *
 * Same rules as noxtls_tls13_set_server_verify_policy(): the global trust store is not
 * consulted, verification fails closed without anchors, serverAuth is always required and the
 * context CRL (noxtls_tls12_set_verify_crl) is used when the policy has none. A client with a
 * policy neither offers nor stores process-global TLS 1.2 session tickets.
 *
 * @param[in,out] ctx Client context, before connect.
 * @param[in] policy Borrowed until the context is freed; NULL restores global trust and system time.
 */
void noxtls_tls12_set_server_verify_policy(tls12_context_t *ctx,
                                           const struct noxtls_x509_verify_policy *policy)
{
    if((ctx != NULL) && (ctx->base.base.role == TLS_ROLE_CLIENT)) {
        ctx->client_verify_policy = policy;
    }
}

/**
 * @brief Client (RFC 7301): protocols to offer in the ClientHello, most preferred first.
 *
 * The server's choice must be one of them; read it with noxtls_tls12_get_alpn_protocol().
 *
 * @param[in,out] ctx Client context, before connect.
 * @param[in] protocols NUL-terminated names (not copied), or NULL with @p count 0.
 * @param[in] count Number of names; 0 offers no ALPN.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL or NOXTLS_RETURN_INVALID_PARAM (server context, empty or over-long name, list over NOXTLS_TLS_CLIENT_ALPN_MAX_LIST).
 */
noxtls_return_t noxtls_tls12_set_client_alpn_protocols(tls12_context_t *ctx,
                                                       const uint8_t **protocols, uint32_t count)
{
    uint32_t ext_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_NULL;

    if(ctx != NULL) {
        rc = (ctx->base.base.role == TLS_ROLE_CLIENT) ?
             noxtls_tls_app_client_alpn_size(protocols, count, &ext_len) : NOXTLS_RETURN_INVALID_PARAM;
        if(rc == NOXTLS_RETURN_SUCCESS) {
            ctx->server_alpn_protocols = protocols;
            ctx->server_alpn_count = count;
        }
    }
    return rc;
}

/**
 * @brief Negotiated ALPN protocol (client or server).
 *
 * @param[in] ctx Context after the handshake.
 * @param[out] protocol Protocol name (not NUL-terminated, valid with the context), or NULL.
 * @param[out] protocol_len Length; 0 when no protocol was negotiated.
 * @return NOXTLS_RETURN_SUCCESS or NOXTLS_RETURN_NULL.
 */
noxtls_return_t noxtls_tls12_get_alpn_protocol(const tls12_context_t *ctx,
                                               const uint8_t **protocol, uint16_t *protocol_len)
{
    if((ctx == NULL) || (protocol == NULL) || (protocol_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *protocol = (ctx->negotiated_alpn_len > 0U) ? ctx->negotiated_alpn : NULL;
    *protocol_len = ctx->negotiated_alpn_len;
    return NOXTLS_RETURN_SUCCESS;
}

#if NOXTLS_FEATURE_TLS_APP_CALLBACKS
/**
 * @brief Attach application callbacks (see noxtls_tls_app_hooks_t); NULL removes them. Call before the handshake.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] hooks Hooks.
 */
void noxtls_tls12_set_app_hooks(tls12_context_t *ctx, const struct noxtls_tls_app_hooks *hooks)
{
    if(ctx != NULL) {
        ctx->app_hooks = hooks;
    }
}
#endif

/**
 * @brief Set the server ALPN protocols
 *
 * @param[in] ctx The TLS 1.2 context
 * @param[in] protocols The ALPN protocols
 * @param[in] count The number of ALPN protocols
 */
void noxtls_tls12_set_server_alpn_protocols(tls12_context_t *ctx, const uint8_t **protocols, uint32_t count)
{
    if(ctx == NULL) {
        return;
    }
    ctx->server_alpn_protocols = protocols;
    ctx->server_alpn_count = count;
}

/**
 * @brief Set optional server expected client SNI.
 *
 * @param[in] ctx The context value.
 * @param[in] ascii_hostname The ascii hostname value.
 * @param[in] mismatch_fatal The mismatch fatal value.
 */
void noxtls_tls12_set_server_expected_client_sni(tls12_context_t *ctx, const uint8_t *ascii_hostname, int mismatch_fatal)
{
    if(ctx == NULL) {
        return;
    }
    ctx->server_expect_client_sni = ascii_hostname;
    ctx->server_expect_sni_fatal = (mismatch_fatal != 0) ? 1U : 0U;
}

/**
 * @brief Set optional server certificate chain.
 *
 * @param[in] ctx The context value.
 * @param[in] certs The certs value.
 * @param[in] cert_lens The cert lens value.
 * @param[in] cert_count The cert count value.
 */
void noxtls_tls12_set_server_certificate_chain(tls12_context_t *ctx,
                                               const uint8_t **certs,
                                               const uint32_t *cert_lens,
                                               uint32_t cert_count)
{
    if(ctx == NULL) {
        return;
    }
    ctx->server_cert_chain = certs;
    ctx->server_cert_chain_len = cert_lens;
    ctx->server_cert_chain_count = cert_count;
}

/**
 * @brief Set the crypto provider for the server
 *
 * @param[in] ctx The TLS 1.2 context
 * @param[in] provider The crypto provider
 * @param[in] server_key_handle The server key handle
 */
void noxtls_tls12_set_crypto_provider_server(tls12_context_t *ctx, const noxtls_crypto_provider_t *provider, noxtls_crypto_key_handle_t server_key_handle)
{
    if(ctx != NULL) {
        ctx->crypto_provider = provider;
        ctx->server_private_key_handle = server_key_handle;
    }
}

#if NOXTLS_FEATURE_ASYNC_PRIVATE_KEY
/**
 * @brief Sign the client CertificateVerify with a provider-held key.
 *
 * Call after noxtls_tls12_set_client_cert_rsa() or _ecdsa(): the key object given
 * there only selects the key type (its public part is enough). The provider's
 * rsa_sign (RSA) or ecdsa_sign (ECDSA) callback is then used with
 * NOXTLS_CRYPTO_HASH_PREHASHED; there is no software fallback.
 *
 * @param[in,out] ctx Client context.
 * @param[in] provider Crypto provider, or NULL to clear.
 * @param[in] client_key_handle Provider handle of the client private key.
 */
void noxtls_tls12_set_crypto_provider_client(tls12_context_t *ctx, const noxtls_crypto_provider_t *provider, noxtls_crypto_key_handle_t client_key_handle)
{
    if(ctx != NULL) {
        ctx->crypto_provider = provider;
        ctx->client_private_key_handle = client_key_handle;
    }
}

/**
 * @brief Drop the state of a suspended handshake (new handshake or context teardown). @internal
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 */
static void tls12_async_reset(tls12_context_t *ctx)
{
    if(ctx->async_cke != NULL) {
        (void)noxtls_free(ctx->async_cke);
        ctx->async_cke = NULL;
    }
    ctx->async_cke_len = 0U;
    ctx->async_blocking = 0U;
}

/**
 * @brief Non-zero when a pending private-key operation can be resumed (caller-polled states exist).
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_async_resumable(const tls12_context_t *ctx)
{
    return (((tls12_is_dtls(ctx) == 0) || (tls12_dtls_poll_allowed(ctx) != 0)) &&
            (ctx->renegotiation_in_progress == 0U)) ? 1 : 0;
}

/**
 * @brief Blocking connect()/accept(): remember the step the poll machine must repeat.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 context.
 * @param[out] step Client or server poll step of @p ctx.
 * @param[in] value Step that performs the pending operation.
 * @return NOXTLS_RETURN_WANT_ASYNC, or NOXTLS_RETURN_NOT_SUPPORTED when it cannot be resumed.
 */
static noxtls_return_t tls12_async_suspend(tls12_context_t *ctx, uint8_t *step, uint8_t value)
{
    if(tls12_async_resumable(ctx) == 0) {
        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_HANDSHAKE_FAILURE);
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    *step = value;
    ctx->async_blocking = 1U;
    return NOXTLS_RETURN_WANT_ASYNC;
}
#endif

/**
 * @brief Set optional CRL list for TLS 1.2 server certificate verification.
 *
 * @param[in,out] ctx TLS 1.2 context.
 * @param[in] crl Parsed CRL list head, or NULL to disable CRL checks.
 */
void noxtls_tls12_set_verify_crl(tls12_context_t *ctx, const noxtls_x509_crl_t *crl)
{
    if(ctx != NULL) {
        ctx->verify_crl = crl;
    }
}

/**
 * @brief Client: allow a certificate handshake without a server name.
 *
 * By default a client fails with NOXTLS_RETURN_SERVER_NAME_REQUIRED when the server
 * authenticates with a certificate and no server name is set, because any certificate from
 * a trusted CA would otherwise be accepted. With @p enable non-zero the handshake proceeds
 * without a name check; authenticate the peer by other means (private CA, SPKI pin).
 * A server name that is set is always checked, whatever this setting.
 *
 * @param[in,out] ctx Client context, or NULL (ignored).
 * @param[in] enable Non-zero to opt out of the requirement.
 */
void noxtls_tls12_set_no_hostname_check(tls12_context_t *ctx, int enable)
{
    if(ctx != NULL) {
        ctx->base.base.no_hostname_check = (enable != 0) ? 1U : 0U;
    }
}

/**
 * @brief Set the server use RPK
 *
 * @param[in] ctx The TLS 1.2 context
 * @param[in] use_rpk The use RPK
 */
void noxtls_tls12_set_server_use_rpk(tls12_context_t *ctx, int use_rpk)
{
    if(ctx != NULL) {
        ctx->server_use_rpk = (use_rpk != 0) ? 1U : 0U;
    }
}

/**
 * @brief Set the client accept server RPK
 *
 * @param[in] ctx The TLS 1.2 context
 * @param[in] accept The accept
 */
void noxtls_tls12_set_client_accept_server_rpk(tls12_context_t *ctx, int accept)
{
    if(ctx != NULL) {
        ctx->client_accept_server_rpk = (accept != 0) ? 1U : 0U;
    }
}

/**
 * @brief Set the client offer client RPK
 *
 * @param[in] ctx The TLS 1.2 context
 * @param[in] offer The offer
 */
void noxtls_tls12_set_client_offer_client_rpk(tls12_context_t *ctx, int offer)
{
    if(ctx != NULL) {
        ctx->client_offer_client_rpk = (offer != 0) ? 1U : 0U;
    }
}

/**
 * @brief RFC 7250: the only raw public key a TLS 1.2 / DTLS 1.2 peer is accepted with.
 *
 * Client: the server's key; takes effect with noxtls_tls12_set_client_accept_server_rpk().
 * Call before connect.
 *
 * Server: the client's key, used when client authentication is requested or required. The
 * server then selects RawPublicKey in client_certificate_type and accepts only this key in the
 * client Certificate. A client that does not offer RawPublicKey is refused with an
 * unsupported_certificate alert and NOXTLS_RETURN_NOT_SUPPORTED; another key is refused with
 * bad_certificate and NOXTLS_RETURN_CERT_VERIFY_FAILED. With certificate callbacks attached the
 * raw key is refused, since there is no certificate to hand them. Call before accept.
 *
 * @param[in,out] ctx Client or server context.
 * @param[in] spki DER SubjectPublicKeyInfo, compared exactly; not copied, keep it alive.
 * @param[in] spki_len Length of @p spki; NULL/0 clears the pinned key.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL or NOXTLS_RETURN_INVALID_PARAM.
 */
noxtls_return_t noxtls_tls12_set_expected_peer_raw_public_key(tls12_context_t *ctx, const uint8_t *spki,
                                                              uint32_t spki_len)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(((spki == NULL) && (spki_len != 0U)) || (spki_len > 0xFFFFU)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    ctx->rpk_expected_peer = (spki_len != 0U) ? spki : NULL;
    ctx->rpk_expected_peer_len = spki_len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Configure TLS 1.2 client fallback scsv.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] enable Non-zero to enable, zero to disable.
 */
void noxtls_tls12_set_client_fallback_scsv(tls12_context_t *ctx, int enable)
{
    if(ctx != NULL) {
        ctx->client_send_fallback_scsv = (enable != 0) ? 1U : 0U;
    }
}

/**
 * @brief Client: restrict the ClientHello (and what the client accepts) to allow-lists.
 *
 * The lists are not copied and must stay valid for the life of the context. A NULL list or a
 * zero count restores the built-in defaults. The ServerHello cipher suite, the ServerKeyExchange
 * named group and the ServerKeyExchange signature scheme must be in the respective list.
 * Intended for profiles such as CNSA / WPA3 192-bit (RFC 6460).
 *
 * @param[in,out] ctx Client context, before connect.
 * @param[in] suites Cipher suite wire IDs.
 * @param[in] count Number of suites.
 */
void noxtls_tls12_set_client_cipher_suites(tls12_context_t *ctx, const uint16_t *suites, uint32_t count)
{
    if(ctx != NULL) {
        ctx->client_cipher_suites = suites;
        ctx->client_cipher_suites_count = (suites != NULL) ? count : 0U;
    }
}

/**
 * @brief Client: restrict supported_groups (see noxtls_tls12_set_client_cipher_suites()).
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] groups Groups.
 * @param[in] count Count.
 */
void noxtls_tls12_set_client_groups(tls12_context_t *ctx, const uint16_t *groups, uint32_t count)
{
    if(ctx != NULL) {
        ctx->client_groups = groups;
        ctx->client_groups_count = (groups != NULL) ? count : 0U;
    }
}

/**
 * @brief Client: set the largest RFC 7919 group accepted from a DHE_RSA or DHE_PSK server.
 *
 * The default is NOXTLS_TLS12_CLIENT_MAX_DHE_BITS (3072). A ServerKeyExchange with a larger
 * group is refused before any Diffie-Hellman computation. A client that offered FFDHE groups
 * (noxtls_tls12_set_client_groups()) also refuses a group it did not offer, and offering a
 * group above this limit does not raise the limit. Call before the handshake.
 *
 * @param[in,out] ctx Client context.
 * @param[in] max_bits 2048 to 8192, or 0 for the default.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL or NOXTLS_RETURN_INVALID_PARAM.
 */
noxtls_return_t noxtls_tls12_set_client_max_dhe_bits(tls12_context_t *ctx, uint16_t max_bits)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if((max_bits != 0U) && ((max_bits < 2048U) || (max_bits > 8192U))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    ctx->client_max_dhe_bits = max_bits;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Client: restrict signature_algorithms (see noxtls_tls12_set_client_cipher_suites()).
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] algs Algs.
 * @param[in] count Count.
 */
void noxtls_tls12_set_client_signature_algorithms(tls12_context_t *ctx, const uint16_t *algs, uint32_t count)
{
    if(ctx != NULL) {
        ctx->client_sig_algs = algs;
        ctx->client_sig_algs_count = (algs != NULL) ? count : 0U;
    }
}

/**
 * @brief Client: offer (default) or omit the RFC 7627 extended_master_secret extension.
 *
 * @param[in] ctx The TLS 1.2 context
 * @param[in] enable Non-zero to offer the extension in the TLS 1.2 ClientHello
 */
void noxtls_tls12_set_client_extended_master_secret(tls12_context_t *ctx, int enable)
{
    if(ctx != NULL) {
        ctx->client_offer_ems = (enable != 0) ? 1U : 0U;
    }
}

/**
 * @brief Request client authentication
 *
 * @param[in] ctx The TLS 1.2 context
 * @param[in] request The request
 */
void noxtls_tls12_request_client_auth(tls12_context_t *ctx, int request)
{
    if(ctx != NULL) {
        ctx->request_client_auth = (request != 0) ? 1U : 0U;
        if(ctx->request_client_auth == 0U) {
            ctx->require_client_auth = 0U;
        }
    }
}

/**
 * @brief Server: require a non-empty client certificate (implies request).
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] require Require.
 */
void noxtls_tls12_require_client_auth(tls12_context_t *ctx, int require)
{
    if(ctx != NULL) {
        ctx->require_client_auth = (require != 0) ? 1U : 0U;
        if(ctx->require_client_auth != 0U) {
            ctx->request_client_auth = 1U;
        }
    }
}

/**
 * @brief Server: let a pre-shared key authenticate the client in place of a certificate.
 *
 * By default a server that requests or requires a client certificate never negotiates a
 * TLS 1.2 / DTLS 1.2 PSK suite, since those suites carry no certificate. With @p allow
 * non-zero it does, and then sends no CertificateRequest: a client that proves possession of
 * the pre-shared key is accepted without a certificate. Other suites are unaffected.
 *
 * @param[in,out] ctx Server context, or NULL (ignored).
 * @param[in] allow Non-zero to accept a pre-shared key as client authentication.
 */
void noxtls_tls12_set_psk_satisfies_client_auth(tls12_context_t *ctx, int allow)
{
    if(ctx != NULL) {
        ctx->base.base.psk_satisfies_client_auth = (allow != 0) ? 1U : 0U;
    }
}

/**
 * @brief Server: verify client certificates against an explicit policy.
 *
 * @param[in,out] ctx The TLS 1.2 context.
 * @param[in] policy Explicit policy (non-owning), or NULL for the global trust store.
 */
void noxtls_tls12_set_client_verify_policy(tls12_context_t *ctx,
                                           const struct noxtls_x509_verify_policy *policy)
{
    if(ctx != NULL) {
        ctx->client_verify_policy = policy;
    }
}

/**
 * @brief Return the library's sizeof(tls12_context_t) for configuration checks.
 *
 * @return Size in bytes of tls12_context_t in this build.
 */
uint32_t noxtls_tls12_context_size(void)
{
    return (uint32_t)sizeof(tls12_context_t);
}

/**
 * @brief Server: return the accepted client leaf certificate.
 *
 * @param[in] ctx The TLS 1.2 context.
 * @param[out] der Leaf certificate DER.
 * @param[out] der_len Length of @p der.
 * @param[out] parsed Optional parsed x509_certificate_t (opaque pointer), may be NULL.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, or NOXTLS_RETURN_FAILED when no client certificate was accepted.
 */
noxtls_return_t noxtls_tls12_get_client_certificate(const tls12_context_t *ctx,
                                                    const uint8_t **der,
                                                    uint32_t *der_len,
                                                    const void **parsed)
{
    if((ctx == NULL) || (der == NULL) || (der_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    *der = NULL;
    *der_len = 0U;
    if(parsed != NULL) {
        *parsed = NULL;
    }

    /* ctx->client_cert is kept only for a client certificate that passed parsing and chain
     * verification (tls12_recv_client_certificate drops it on every failure). */
    if((ctx->base.base.role != TLS_ROLE_SERVER) || (ctx->client_cert == NULL) ||
       (ctx->client_cert_len == 0U)) {
        return NOXTLS_RETURN_FAILED;
    }

    *der = ctx->client_cert;
    *der_len = ctx->client_cert_len;
    if(parsed != NULL) {
        *parsed = ctx->client_cert_parsed;
        if(ctx->client_cert_parsed == NULL) {
            /* Not retained (NOXTLS_TLS_RETAIN_PEER_CERT=0): the parsed view was released after
             * CertificateVerify. The DER above is valid; parse it with
             * noxtls_x509_certificate_parse_der_nocopy() if needed. */
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
    }

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Client: set RSA certificate + key for CertificateRequest response. Call before connect.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] cert_der Certificate DER.
 * @param[in] cert_len Certificate length.
 * @param[in,out] rsa_key RSA key.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_set_client_cert_rsa(tls12_context_t *ctx, const uint8_t *cert_der,
                                                uint32_t cert_len, void *rsa_key)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if((cert_der == NULL) || (cert_len == 0U) || (rsa_key == NULL)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    ctx->own_client_cert = cert_der;
    ctx->own_client_cert_len = cert_len;
    ctx->client_private_rsa = rsa_key;
    ctx->client_private_ecdsa = NULL;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Client: set ECDSA certificate + key for CertificateRequest response. Call before connect.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] cert_der Certificate DER.
 * @param[in] cert_len Certificate length.
 * @param[in,out] ecc_key ECC key.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_set_client_cert_ecdsa(tls12_context_t *ctx, const uint8_t *cert_der,
                                                  uint32_t cert_len, void *ecc_key)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if((cert_der == NULL) || (cert_len == 0U) || (ecc_key == NULL)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    ctx->own_client_cert = cert_der;
    ctx->own_client_cert_len = cert_len;
    ctx->client_private_ecdsa = ecc_key;
    ctx->client_private_rsa = NULL;
    return NOXTLS_RETURN_SUCCESS;
}

/* RFC 6066: MFL code to payload size (bytes) */    
/**
 * @brief MFL code to payload size (bytes)
 * @internal
 *
 * @param[in] code The code
 * @return The payload size
 */
static uint16_t tls12_mfl_code_to_payload(uint8_t code)
{
    switch(code) {
        case 1: return 512;
        case 2: return 1024;
        case 3: return 2048;
        case 4: return 4096;
        default: return 0U;
    }
}

/**
 * @brief Set the max fragment length
 *
 * @param[in] ctx The TLS 1.2 context
 * @param[in] code The code
 */
void noxtls_tls12_set_max_fragment_length(tls12_context_t *ctx, uint8_t code)
{
    if(ctx != NULL) {
        if((code >= 1U) && (code <= 4U)) {
            ctx->max_fragment_length_code = code;
            ctx->configured_max_fragment_length_code = code;
        } else {
            ctx->max_fragment_length_code = 0U;
            ctx->configured_max_fragment_length_code = 0U;
        }
    }
}

/**
 * @brief Set the heartbeat
 *
 * @param[in] ctx The TLS 1.2 context
 * @param[in] enable The enable
 */
void noxtls_tls12_set_heartbeat(tls12_context_t *ctx, int enable)
{
    if(ctx != NULL) {
        ctx->heartbeat_enabled = (enable != 0) ? 1U : 0U;
        if(ctx->heartbeat_enabled == 0U) {
            ctx->heartbeat_negotiated = 0U;
            ctx->heartbeat_peer_mode = 0U;
            ctx->client_heartbeat_mode = 0U;
        }
    }
}

/**
 * @brief Set the client request OCSP status
 *
 * @param[in] ctx The TLS 1.2 context
 * @param[in] enable The enable
 */
void noxtls_tls12_set_client_request_ocsp_status(tls12_context_t *ctx, int enable)
{
    if(ctx != NULL) {
        ctx->client_request_ocsp_status = (enable != 0) ? 1U : 0U;
        if(ctx->client_request_ocsp_status == 0U) {
            ctx->status_request_negotiated = 0U;
        }
    }
}

/**
 * @brief Set the server OCSP response
 *
 * @param[in] ctx The TLS 1.2 context
 * @param[in] ocsp_der The OCSP response
 * @param[in] ocsp_len The length of the OCSP response
 */
void noxtls_tls12_set_server_ocsp_response(tls12_context_t *ctx, const uint8_t *ocsp_der, uint32_t ocsp_len)
{
    if(ctx != NULL) {
        if((ocsp_der != NULL) && (ocsp_len > 0U)) {
            ctx->server_ocsp_response = ocsp_der;
            ctx->server_ocsp_response_len = ocsp_len;
        } else {
            ctx->server_ocsp_response = NULL;
            ctx->server_ocsp_response_len = 0U;
            ctx->status_request_negotiated = 0U;
        }
    }
}

/**
 * @brief Get the peer OCSP response
 *
 * @param[in] ctx The TLS 1.2 context
 * @param[out] ocsp_der The OCSP response
 * @param[out] ocsp_len The length of the OCSP response
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context is NULL, NOXTLS_RETURN_FAILED if the OCSP response is NULL
 */
noxtls_return_t noxtls_tls12_get_peer_ocsp_response(const tls12_context_t *ctx,
                                                    const uint8_t **ocsp_der,
                                                    uint32_t *ocsp_len)
{
    if((ctx == NULL) || (ocsp_der == NULL) || (ocsp_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *ocsp_der = ctx->peer_ocsp_response;
    *ocsp_len = ctx->peer_ocsp_response_len;
    if((ctx->peer_ocsp_response == NULL) || (ctx->peer_ocsp_response_len == 0U)) {
        return NOXTLS_RETURN_FAILED;
    }
    return NOXTLS_RETURN_SUCCESS;
}

#if NOXTLS_FEATURE_TLS_SERVER
/**
 * @brief Validate the client EMS extension
 * @internal
 *
 * @param[in] ctx The TLS 1.2 context
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context is NULL, NOXTLS_RETURN_BAD_DATA if the EMS extension is not valid
 */
static noxtls_return_t tls12_validate_client_ems_extension(tls12_context_t *ctx)
{
    tls_extension_t *ex = NULL;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    ctx->extended_master_secret_offered = 0U;
    if((noxtls_tls_find_extension(&ctx->client_extensions, TLS_EXTENSION_EXTENDED_MASTER_SECRET, &ex) != NOXTLS_RETURN_SUCCESS) ||
       (ex == NULL)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(ex->length != 0U) {
        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
        return NOXTLS_RETURN_BAD_DATA;
    }
    ctx->extended_master_secret_offered = 1U;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Resume the EMS policy
 * @internal
 *
 * @param[in] ctx The TLS 1.2 context
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context is NULL, NOXTLS_RETURN_NOT_SUPPORTED if the EMS policy is not supported
 */
static noxtls_return_t tls12_resume_ems_policy(tls12_context_t *ctx)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->session_resume == 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if((ctx->session_resume_ems != 0U) && (ctx->extended_master_secret_offered == 0U)) {
        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_HANDSHAKE_FAILURE);
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if((ctx->session_resume_ems == 0U) && (ctx->extended_master_secret_offered != 0U)) {
        ctx->session_resume = 0U;
        (void)noxtls_secure_zero((ctx->master_secret), (size_t)(sizeof(ctx->master_secret)));
        ctx->session_resume_ems = 0U;
        (void)tls12_identity_set(&ctx->resumption_identity, &ctx->resumption_identity_len, NULL, 0U);
        /*
         * Declining resumption while doing a full handshake: use a new session ID
         * in ServerHello so peers (e.g. tlsfuzzer) do not set abbreviated-handshake
         * state from a matching session_id while still running Certificate/CKE.
         */
        (void)tls12_session_cache_generate_id(ctx->server_session_id, &ctx->server_session_id_len);
    }
    return NOXTLS_RETURN_SUCCESS;
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */

/**
 * @brief Compute TLS 1.2 master secret from premaster secret
 * @internal
 *
 * According to RFC 5246 Section 8.1:
 * master_secret = PRF(premaster_secret, "master secret", client_random + server_random)[0..47]
 *
 * The master secret is always 48 bytes.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] premaster_secret Premaster secret.
 * @param[in] premaster_secret_len Premaster secret length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_master_secret_from_premaster(tls12_context_t *ctx, const uint8_t *premaster_secret,
                                                          uint32_t premaster_secret_len)
{
    uint8_t seed[64];  /* client_random + server_random */
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    const uint8_t *pms_ptr = NULL;
    uint32_t pms_len = 0U;
    
    if((ctx == NULL) || (premaster_secret == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    
    if(premaster_secret_len == 0U) {
        return NOXTLS_RETURN_FAILED;
    }

    pms_ptr = premaster_secret;
    pms_len = premaster_secret_len;
    {
        int is_dhe_kex = ((((ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_3DES_EDE_CBC_SHA) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CBC_SHA) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA256) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CBC_SHA256) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_GCM_SHA256) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_GCM_SHA384) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CCM) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CCM) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CCM_8) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CCM_8) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_128_CBC_SHA256) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_256_CBC_SHA384) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_128_GCM_SHA256) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_256_GCM_SHA384))) ? 1 : 0);
        if(is_dhe_kex != 0) {
            while((pms_len > 1U) && (*pms_ptr == 0x00U)) {
                pms_ptr = &pms_ptr[1];
                pms_len -= 1U;
            }
        }
    }
    
    /* Determine hash algorithm based on cipher suite */
    hash_algo = tls12_get_prf_hash(ctx->cipher_suite);

    if(ctx->extended_master_secret_negotiated != 0U) {
        static const uint8_t ems_label[] = "extended master secret";
        const uint32_t ems_label_len = (uint32_t)(sizeof(ems_label) - 1U);
        struct tls12_transcript_s *th = ctx->transcript;

        /*
         * RFC 7627 section 4: session_hash = Hash(handshake messages through ClientKeyExchange),
         * captured from the running transcript when ClientKeyExchange was added (MD5 || SHA-1
         * for TLS 1.0/1.1, else the PRF hash).
         */
        if((th == NULL) || (th->session_hash_len == 0U)) {
            return NOXTLS_RETURN_FAILED;
        }
        if(ctx->base.base.version <= TLS_VERSION_1_1) {
            rc = tls10_prf(pms_ptr, pms_len, ems_label, ems_label_len,
                           th->session_hash, (uint32_t)th->session_hash_len, ctx->master_secret, 48U);
        } else {
            rc = tls12_prf(pms_ptr, pms_len, ems_label, ems_label_len,
                           th->session_hash, (uint32_t)th->session_hash_len, ctx->master_secret, 48U, hash_algo);
        }
        noxtls_secure_zero(th->session_hash, sizeof(th->session_hash));
        th->session_hash_len = 0U;
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        (void)noxtls_debug_printf((const uint8_t *)"TLS 1.2 extended master secret computed successfully\n");
        return NOXTLS_RETURN_SUCCESS;
    }

    /* Build seed: client_random + server_random */
    (void)noxtls_copy_u8(seed, (size_t)((size_t)32), ctx->client_random, (size_t)((size_t)32));
    (void)noxtls_copy_u8(&seed[32], (size_t)((size_t)32), ctx->server_random, (size_t)((size_t)32));
    
    (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] master_secret: premaster_len=%u cipher=0x%04X\n",
                          pms_len, ctx->cipher_suite);
    /* Generate master secret using PRF (TLS 1.0/1.1 use MD5/SHA-1 PRF) */
    static const uint8_t label[] = "master secret";
    const uint32_t label_len = (uint32_t)(sizeof(label) - 1U);
    if(ctx->base.base.version <= TLS_VERSION_1_1) {
        rc = tls10_prf(pms_ptr, pms_len, label, label_len,
                       seed, 64U, ctx->master_secret, 48U);
    } else {
        rc = tls12_prf(pms_ptr, pms_len, label, label_len,
                       seed, 64U, ctx->master_secret, 48U, hash_algo);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    (void)noxtls_debug_printf((const uint8_t *)"TLS 1.2 master secret computed successfully\n");
    
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Compute TLS 1.2 master secret.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] premaster_secret Premaster secret.
 * @param[in] premaster_secret_len Premaster secret length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls12_compute_master_secret(tls12_context_t *ctx, const uint8_t *premaster_secret, uint32_t premaster_secret_len)
{
#if NOXTLS_FEATURE_TLS12_PSK
    if((ctx != NULL) && (premaster_secret != NULL) && (tls12_psk_negotiated(ctx) != TLS12_PSK_KX_NONE)) {
        /* RFC 4279 section 2: the key exchange result is only the other_secret of the premaster. */
        uint8_t *psk_pms = NULL;
        uint32_t psk_pms_len = 0U;
        noxtls_return_t rc = tls12_psk_premaster(ctx, premaster_secret, premaster_secret_len, &psk_pms,
                                                 &psk_pms_len);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = tls12_master_secret_from_premaster(ctx, psk_pms, psk_pms_len);
            noxtls_secure_zero(psk_pms, (size_t)psk_pms_len);
            (void)noxtls_free(psk_pms);
        }
        return rc;
    }
#endif
    return tls12_master_secret_from_premaster(ctx, premaster_secret, premaster_secret_len);
}

/**
 * @brief Derive TLS 1.2 keys from master secret
 *
 * According to RFC 5246 Section 6.3:
 * key_block = PRF(master_secret, "key expansion", server_random + client_random)
 *
 * The key_block is then split based on cipher suite requirements.
 * For AES-256-CBC-SHA256:
 * - client_write_MAC_key: 32 bytes (SHA-256)
 * - server_write_MAC_key: 32 bytes (SHA-256)
 * - client_write_key: 32 bytes (AES-256)
 * - server_write_key: 32 bytes (AES-256)
 * - client_write_IV: 16 bytes
 * - server_write_IV: 16 bytes
 * Total: 144 bytes
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls12_derive_keys(tls12_context_t *ctx)
{
    uint8_t *key_block = NULL;
    uint8_t seed[64];  /* server_random + client_random */
    uint32_t key_block_len = 0U;
    uint32_t offset = 0U;
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint32_t mac_key_len = 0U;
    uint32_t enc_key_len = 0U;
    uint32_t iv_len = 0U;
    
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    /* NSS key log line of this connection's master secret (full and resumed handshakes). */
    noxtls_tls_keylog(&ctx->base.base, "CLIENT_RANDOM", ctx->client_random, ctx->master_secret, 48U);
    key_block = TLS12_WORKSPACE_FOR(ctx, TLS_KEY_BLOCK_MAX_LEN);
    if(key_block == NULL) {
        key_block = (uint8_t*)NOXTLS_MALLOC(TLS_KEY_BLOCK_MAX_LEN);
        if(key_block == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
    }
    
    /* Master secret must be computed before key derivation */
    /* Check if master secret is set (not all zeros) */
    uint32_t master_secret_is_zero = 1U;
    uint32_t i = 0U;
    for(i = 0U; i < 48U; i += 1U) {
        if(ctx->master_secret[i] != 0U) {
            master_secret_is_zero = 0U;
            break;
        }
    }
    
    if(master_secret_is_zero != 0U) {
        (void)noxtls_debug_printf((const uint8_t *)"ERROR: Master secret not computed before key derivation!\n");
        if(key_block != ctx->handshake_workspace) {
            NOXTLS_SECURE_FREE(key_block, TLS_KEY_BLOCK_MAX_LEN);
        } else if(ctx->handshake_workspace != NULL) {
            (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
        } else {
            /* MISRA 15.7: no remaining alternative */
        }
        return NOXTLS_RETURN_FAILED;
    }
    
    /* Determine hash algorithm and key sizes based on cipher suite */
    uint8_t suite_supported = 1U;
    switch(ctx->cipher_suite) {
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256:
            /* RFC 7905: 32-byte keys, 12-byte fixed IV per direction (nonce = IV XOR padded seq). */
            hash_algo = NOXTLS_HASH_SHA_256;
            mac_key_len = 0U;
            enc_key_len = 32U;
            iv_len = 12U;
            key_block_len = (mac_key_len << 1U) + (enc_key_len << 1U) + (iv_len << 1U);
            break;
        case TLS_CIPHER_SUITE_RSA_WITH_3DES_EDE_CBC_SHA:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_3DES_EDE_CBC_SHA:
            hash_algo = NOXTLS_HASH_SHA_256;  /* PRF; MAC is SHA-1 */
            mac_key_len = 20U;
            enc_key_len = 24U;
            iv_len = 8U;
            key_block_len = (mac_key_len << 1U) + (enc_key_len << 1U) + (iv_len << 1U);
            break;
        case TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_CBC_SHA:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_CBC_SHA:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CBC_SHA:
            hash_algo = NOXTLS_HASH_SHA_256;  /* SHA-1 for MAC, but use SHA-256 PRF */
            mac_key_len = 20U;  /* SHA-1 MAC key */
            enc_key_len = ((ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA) ||
                           (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_CBC_SHA) ||
                           (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CBC_SHA) ||
                           (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA)) ? 16U : 32U;
            iv_len = 16U;
            key_block_len = (mac_key_len << 1U) + (enc_key_len << 1U) + (iv_len << 1U);
            break;
        case TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CCM:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CCM:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CCM_8:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CCM_8:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_GCM_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_GCM_SHA384:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_128_GCM_SHA256:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_256_GCM_SHA384:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CBC_SHA256:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_GCM_SHA256:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_GCM_SHA384:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_128_CCM:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_256_CCM:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_128_CCM_8:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_256_CCM_8:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CCM:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CCM:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CCM_8:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CCM_8:
        case TLS_CIPHER_SUITE_RSA_WITH_ARIA_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_RSA_WITH_ARIA_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_128_GCM_SHA256:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_256_GCM_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384:
            hash_algo = NOXTLS_HASH_SHA_256;
            mac_key_len = 32U;  /* SHA-256 MAC key */
            if((ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_CBC_SHA384) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_GCM_SHA384) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_GCM_SHA384) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_256_GCM_SHA384) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_ARIA_256_CBC_SHA384) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_256_CBC_SHA384) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_256_GCM_SHA384) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384)) {
                hash_algo = NOXTLS_HASH_SHA_384;
                mac_key_len = 48U;  /* SHA-384 MAC key (CBC); AEAD clears this below */
            }
            enc_key_len = ((ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA256) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_CBC_SHA256) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CCM) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CCM_8) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_GCM_SHA256) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_128_GCM_SHA256) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_ARIA_128_CBC_SHA256) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA256) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_GCM_SHA256) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CCM) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CCM_8) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CCM) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CCM_8) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_128_CBC_SHA256) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_128_GCM_SHA256) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256) ||
                          (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256)) ? 16U : 32U;
            if((ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CCM) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CCM) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CCM_8) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CCM_8) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_GCM_SHA256) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_GCM_SHA384) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_128_GCM_SHA256) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_256_GCM_SHA384) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_GCM_SHA256) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_GCM_SHA384) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CCM) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_256_CCM) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CCM_8) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_256_CCM_8) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CCM) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CCM) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CCM_8) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CCM_8) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_128_GCM_SHA256) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_256_GCM_SHA384) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256) ||
               (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384)) {
                mac_key_len = 0U;
                iv_len = 4U;
                key_block_len = (mac_key_len << 1U) + (enc_key_len << 1U) + (iv_len << 1U);
            } else {
                /* MISRA 15.7: final else path */
                iv_len = 16U;
                key_block_len = (mac_key_len << 1U) + (enc_key_len << 1U) + (iv_len << 1U);
            }
            break;
#if NOXTLS_FEATURE_DTLS_ECJPAKE
        case TLS_CIPHER_SUITE_ECJPAKE_WITH_AES_128_CCM_8:
            /* RFC 6655 section 3: AES-128-CCM-8, no MAC key, 4-octet implicit IV; SHA-256 PRF. */
            hash_algo = NOXTLS_HASH_SHA_256;
            mac_key_len = 0U;
            enc_key_len = 16U;
            iv_len = 4U;
            key_block_len = (mac_key_len << 1U) + (enc_key_len << 1U) + (iv_len << 1U);
            break;
#endif
        default:
#if NOXTLS_FEATURE_TLS12_PSK
        {
            const tls12_psk_suite_t *psk_suite = tls12_psk_suite_find(ctx->cipher_suite);
            if(psk_suite != NULL) {
                hash_algo = (psk_suite->sha384 != 0U) ? NOXTLS_HASH_SHA_384 : NOXTLS_HASH_SHA_256;
                enc_key_len = (uint32_t)psk_suite->key_len;
                if(psk_suite->bulk == TLS12_PSK_BULK_CBC) {
                    mac_key_len = (psk_suite->sha384 != 0U) ? 48U : 32U;
                    iv_len = 16U;
                } else {
                    mac_key_len = 0U;
                    iv_len = (psk_suite->bulk == TLS12_PSK_BULK_CHACHA) ? 12U : 4U;
                }
                key_block_len = (mac_key_len << 1U) + (enc_key_len << 1U) + (iv_len << 1U);
                break;
            }
        }
#endif
            /* Fail closed on unknown/unsupported cipher suite rather than silently using AES-256-CBC. */
            suite_supported = 0U;
            break;
    }
    if(suite_supported == 0U) {
        if(key_block != ctx->handshake_workspace) {
            NOXTLS_SECURE_FREE(key_block, TLS_KEY_BLOCK_MAX_LEN);
        } else if(ctx->handshake_workspace != NULL) {
            (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
        } else {
            /* MISRA 15.7: no remaining alternative */
        }
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    /* Build seed: server_random + client_random */
    (void)noxtls_copy_u8(seed, (size_t)((size_t)TLS_RANDOM_SIZE), ctx->server_random, (size_t)((size_t)TLS_RANDOM_SIZE));
    (void)noxtls_copy_u8(&seed[TLS_RANDOM_SIZE], (size_t)((size_t)TLS_RANDOM_SIZE), ctx->client_random, (size_t)((size_t)TLS_RANDOM_SIZE));
    
    /* Generate key_block using PRF (TLS 1.0/1.1 use MD5/SHA-1 PRF) */
    static const uint8_t label[] = "key expansion";
    const uint32_t label_len = (uint32_t)(sizeof(label) - 1U);
    if(ctx->base.base.version <= TLS_VERSION_1_1) {
        rc = tls10_prf(ctx->master_secret, 48U, label, label_len,
                       seed, 64U, key_block, key_block_len);
    } else {
        rc = tls12_prf(ctx->master_secret, 48U, label, label_len,
                       seed, 64U, key_block, key_block_len, hash_algo);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        if(key_block != ctx->handshake_workspace) {
            NOXTLS_SECURE_FREE(key_block, TLS_KEY_BLOCK_MAX_LEN);
        } else if(ctx->handshake_workspace != NULL) {
            (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
        } else {
            /* MISRA 15.7: no remaining alternative */
        }
        return rc;
    }
    
    /* Split key_block into individual keys */
    /* client_write_MAC_key */
    (void)noxtls_copy_u8(ctx->client_write_mac_key, (size_t)((size_t)mac_key_len), &key_block[offset], (size_t)((size_t)mac_key_len));
    offset += mac_key_len;
    
    /* server_write_MAC_key */
    (void)noxtls_copy_u8(ctx->server_write_mac_key, (size_t)((size_t)mac_key_len), &key_block[offset], (size_t)((size_t)mac_key_len));
    offset += mac_key_len;
    
    /* client_write_key */
    if(noxtls_ct_memcmp(ctx->client_write_key, &key_block[offset], (size_t)enc_key_len) != 0) {
        /* New keys: one ChangeCipherSpec per direction may activate them. */
        ctx->ccs_write_done = 0U;
        ctx->ccs_read_done = 0U;
        ctx->session_exportable = 0U;
    }
    (void)noxtls_copy_u8(ctx->client_write_key, (size_t)((size_t)enc_key_len), &key_block[offset], (size_t)((size_t)enc_key_len));
    offset += enc_key_len;
    
    /* server_write_key */
    (void)noxtls_copy_u8(ctx->server_write_key, (size_t)((size_t)enc_key_len), &key_block[offset], (size_t)((size_t)enc_key_len));
    offset += enc_key_len;
    
    /* client_write_IV */
    (void)noxtls_copy_u8(ctx->client_write_iv, (size_t)((size_t)iv_len), &key_block[offset], (size_t)((size_t)iv_len));
    offset += iv_len;
    
    /* server_write_IV */
    (void)noxtls_copy_u8(ctx->server_write_iv, (size_t)((size_t)iv_len), &key_block[offset], (size_t)((size_t)iv_len));
    offset += iv_len;
    (void)offset;
    
    (void)noxtls_debug_printf((const uint8_t *)"TLS 1.2 keys derived successfully (cipher suite: 0x%04x)\n", ctx->cipher_suite);
    (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] %s keys: ckey[0..3]=%02X%02X%02X%02X civ[0..3]=%02X%02X%02X%02X skey[0..3]=%02X%02X%02X%02X siv[0..3]=%02X%02X%02X%02X\n",
                          (ctx->base.base.role == TLS_ROLE_CLIENT) ? "client" : "server",
                          ctx->client_write_key[0], ctx->client_write_key[1], ctx->client_write_key[2], ctx->client_write_key[3],
                          ctx->client_write_iv[0], ctx->client_write_iv[1], ctx->client_write_iv[2], ctx->client_write_iv[3],
                          ctx->server_write_key[0], ctx->server_write_key[1], ctx->server_write_key[2], ctx->server_write_key[3],
                          ctx->server_write_iv[0], ctx->server_write_iv[1], ctx->server_write_iv[2], ctx->server_write_iv[3]);
    if(key_block != ctx->handshake_workspace) {
        NOXTLS_SECURE_FREE(key_block, TLS_KEY_BLOCK_MAX_LEN);
    } else if(ctx->handshake_workspace != NULL) {
        (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
    } else {
        /* MISRA 15.7: no remaining alternative */
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Transcript slot of @p algo.
 * @internal
 *
 * @param[in] algo Algorithm.
 * @param[in,out] slot Slot.
 * @return 1 and *slot set when the algorithm can be part of the transcript, else 0.
 */
static int tls12_th_slot(noxtls_hash_algos_t algo, uint32_t *slot)
{
    int found = 1;
    if(algo == NOXTLS_HASH_MD5) {
        *slot = TLS12_TH_MD5;
    } else if(algo == NOXTLS_HASH_SHA1) {
        *slot = TLS12_TH_SHA1;
    } else if(algo == NOXTLS_HASH_SHA_256) {
        *slot = TLS12_TH_SHA256;
    } else if(algo == NOXTLS_HASH_SHA_384) {
        *slot = TLS12_TH_SHA384;
    } else {
        found = 0;
    }
    return found;
}

/**
 * @brief Transcript hashes compiled into this build.
 * @internal
 *
 * @return Computed value.
 */
static uint8_t tls12_th_available_mask(void)
{
    uint8_t mask = TLS12_TH_BIT(TLS12_TH_SHA256);
#if NOXTLS_FEATURE_MD5 && NOXTLS_FEATURE_SHA1
    mask = (uint8_t)(mask | TLS12_TH_MASK_MD5_SHA1);
#endif
#if NOXTLS_FEATURE_SHA384
    mask = (uint8_t)(mask | TLS12_TH_BIT(TLS12_TH_SHA384));
#endif
    return mask;
}

/**
 * @brief Transcript hash of a TLS 1.2 SignatureScheme (CertificateVerify): its hash when it is SHA-256 or SHA-384, else 0.
 * @internal
 *
 * @param[in] scheme TLS signature scheme identifier.
 * @return Computed value.
 */
static uint8_t tls12_th_mask_for_scheme(uint16_t scheme)
{
    uint8_t mask = 0U;
    switch(scheme) {
        case 0x0401U: /* rsa_pkcs1_sha256 */
        case 0x0403U: /* ecdsa_secp256r1_sha256 */
        case 0x0804U: /* rsa_pss_rsae_sha256 */
            mask = TLS12_TH_BIT(TLS12_TH_SHA256);
            break;
        case 0x0501U: /* rsa_pkcs1_sha384 */
        case 0x0503U: /* ecdsa_secp384r1_sha384 */
        case 0x0805U: /* rsa_pss_rsae_sha384 */
            mask = TLS12_TH_BIT(TLS12_TH_SHA384);
            break;
        default:
            mask = 0U;
            break;
    }
    return mask;
}

/**
 * @brief Transcript hash(es) the PRF needs: MD5 + SHA-1 for TLS 1.0/1.1, else the suite PRF hash.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Computed value.
 */
static uint8_t tls12_th_prf_mask(const tls12_context_t *ctx)
{
    if(ctx->base.base.version <= TLS_VERSION_1_1) {
        return TLS12_TH_MASK_MD5_SHA1;
    }
    return (tls12_get_prf_hash(ctx->cipher_suite) == NOXTLS_HASH_SHA_384) ?
           TLS12_TH_BIT(TLS12_TH_SHA384) : TLS12_TH_BIT(TLS12_TH_SHA256);
}

/**
 * @brief Allocation size of a slot's hash state.
 * @internal
 *
 * @param[in] slot Slot.
 * @return Computed length or value, or 0 on error.
 */
static size_t tls12_th_state_size(uint32_t slot)
{
#if NOXTLS_FEATURE_SHA384
    if(slot == TLS12_TH_SHA384) {
        return sizeof(noxtls_sha512_ctx_t);
    }
#else
    (void)slot;
#endif
    return sizeof(noxtls_sha_ctx_t);
}

/**
 * @brief Initialise, update or finalise a slot's hash state with the algorithm's own functions.
 * @internal
 *
 * @param[in,out] st The state (tls12_th_state_size(slot) bytes).
 * @param[in] slot TLS12_TH_*.
 * @param[in] op 0 init, 1 update with @p in / @p len, 2 finish into @p out.
 * @param[in] in Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @param[out] out Output buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_th_op(void *st, uint32_t slot, uint32_t op, const uint8_t *in, uint32_t len,
                                   uint8_t *out)
{
    tls12_th_state_t *s = (tls12_th_state_t *)st;
    noxtls_return_t rc = NOXTLS_RETURN_INVALID_ALGORITHM;

    switch(slot) {
#if NOXTLS_FEATURE_MD5 && NOXTLS_FEATURE_SHA1
        case TLS12_TH_MD5:
            rc = (op == 0U) ? noxtls_md5_init(&s->md) :
                 ((op == 1U) ? noxtls_md5_update(&s->md, in, len) : noxtls_md5_finish(&s->md, out));
            break;
        case TLS12_TH_SHA1:
            rc = (op == 0U) ? noxtls_sha1_init(&s->md, NOXTLS_HASH_SHA1) :
                 ((op == 1U) ? noxtls_sha1_update(&s->md, in, len) : noxtls_sha1_finish(&s->md, out));
            break;
#endif
#if NOXTLS_FEATURE_SHA384
        case TLS12_TH_SHA384:
            rc = (op == 0U) ? noxtls_sha512_init(&s->sha384, NOXTLS_HASH_SHA_384) :
                 ((op == 1U) ? noxtls_sha512_update(&s->sha384, in, len) : noxtls_sha512_finish(&s->sha384, out));
            break;
#endif
        case TLS12_TH_SHA256:
            rc = (op == 0U) ? noxtls_sha256_init(&s->md, NOXTLS_HASH_SHA_256) :
                 ((op == 1U) ? noxtls_sha256_update(&s->md, in, len) : noxtls_sha256_finish(&s->md, out));
            break;
        default:
            rc = NOXTLS_RETURN_INVALID_ALGORITHM;
            break;
    }
    return rc;
}

/**
 * @brief Wipe and free one running hash state.
 * @internal
 *
 * @param[in,out] th Th.
 * @param[in] slot Slot.
 */
static void tls12_transcript_drop_slot(struct tls12_transcript_s *th, uint32_t slot)
{
    if(th->state[slot] != NULL) {
        noxtls_secure_zero(th->state[slot], tls12_th_state_size(slot));
        (void)noxtls_free(th->state[slot]);
        th->state[slot] = NULL;
    }
}

/**
 * @brief Release the transcript (hash states wiped).
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 */
static void tls12_transcript_free(tls12_context_t *ctx)
{
    struct tls12_transcript_s *th = ctx->transcript;
    uint32_t slot = 0U;

    if(th != NULL) {
        for(slot = 0U; slot < TLS12_TH_COUNT; slot += 1U) {
            tls12_transcript_drop_slot(th, slot);
        }
        noxtls_secure_zero(th, sizeof(*th));
        (void)noxtls_free(th);
        ctx->transcript = NULL;
    }
    ctx->handshake_messages_len = 0U;
}

/**
 * @brief Start a new transcript running the hashes in @p mask (any previous one is released).
 * @internal
 *
 * @param[in,out] ctx The TLS 1.2 context.
 * @param[in] mask TLS12_TH_BIT() set of hashes; hashes compiled out of the build are skipped.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NOT_ENOUGH_MEMORY or a hash init error.
 */
static noxtls_return_t tls12_transcript_begin(tls12_context_t *ctx, uint8_t mask)
{
    struct tls12_transcript_s *th = NULL;
    uint32_t slot = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
    const uint8_t run = (uint8_t)(mask & tls12_th_available_mask());

    tls12_transcript_free(ctx);
    th = (struct tls12_transcript_s *)NOXTLS_CALLOC(1U, sizeof(*th));
    if(th == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    ctx->transcript = th;
    for(slot = 0U; (slot < TLS12_TH_COUNT) && (rc == NOXTLS_RETURN_SUCCESS); slot += 1U) {
        if((run & TLS12_TH_BIT(slot)) != 0U) {
            th->state[slot] = NOXTLS_CALLOC(1U, tls12_th_state_size(slot));
            if(th->state[slot] == NULL) {
                rc = NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            } else {
                rc = tls12_th_op(th->state[slot], slot, 0U, NULL, 0U, NULL);
            }
        }
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        tls12_transcript_free(ctx);
    }
    return rc;
}

/**
 * @brief Stop (wipe and free) every running hash not in @p mask.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] mask Mask.
 */
static void tls12_transcript_keep(tls12_context_t *ctx, uint8_t mask)
{
    uint32_t slot = 0U;

    if((ctx == NULL) || (ctx->transcript == NULL)) {
        return;
    }
    for(slot = 0U; slot < TLS12_TH_COUNT; slot += 1U) {
        if((mask & TLS12_TH_BIT(slot)) == 0U) {
            tls12_transcript_drop_slot(ctx->transcript, slot);
        }
    }
}

/**
 * @brief Running transcript hashes (TLS12_TH_BIT() set).
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Computed value.
 */
static uint8_t tls12_transcript_running_mask(const tls12_context_t *ctx)
{
    uint8_t mask = 0U;
    uint32_t slot = 0U;

    if((ctx != NULL) && (ctx->transcript != NULL) && (ctx->transcript->failed == 0U)) {
        for(slot = 0U; slot < TLS12_TH_COUNT; slot += 1U) {
            if(ctx->transcript->state[slot] != NULL) {
                mask = (uint8_t)(mask | TLS12_TH_BIT(slot));
            }
        }
    }
    return mask;
}

/**
 * @brief Absorb handshake bytes into every running transcript hash.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_FAILED without a transcript or when a hash update failed (the transcript is then unusable: every later digest fails).
 */
static noxtls_return_t tls12_transcript_update(tls12_context_t *ctx, const uint8_t *data, uint32_t len)
{
    struct tls12_transcript_s *th = NULL;
    uint32_t slot = 0U;

    if((ctx == NULL) || (data == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(len == 0U) {
        return NOXTLS_RETURN_SUCCESS;
    }
    th = ctx->transcript;
    if(th == NULL) {
        return NOXTLS_RETURN_FAILED;
    }
    for(slot = 0U; slot < TLS12_TH_COUNT; slot += 1U) {
        if(th->state[slot] != NULL) {
            if(tls12_th_op(th->state[slot], slot, 1U, data, len, NULL) != NOXTLS_RETURN_SUCCESS) {
                th->failed = 1U;
            }
        }
    }
    ctx->handshake_messages_len = (len > (UINT32_MAX - ctx->handshake_messages_len)) ?
                                  UINT32_MAX : (ctx->handshake_messages_len + len);
    return (th->failed != 0U) ? NOXTLS_RETURN_FAILED : NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Hash of the transcript so far with @p algo (a copy of the running state is finalized; the state itself continues).
 * @internal
 *
 * @param[in] ctx The TLS 1.2 context.
 * @param[in] algo MD5, SHA-1, SHA-256 or SHA-384.
 * @param[out] out Digest (at least 48 bytes).
 * @param[out] out_len Digest length.
 * @return NOXTLS_RETURN_SUCCESS; NOXTLS_RETURN_NOT_SUPPORTED when @p algo is not running.
 */
static noxtls_return_t tls12_transcript_hash(const tls12_context_t *ctx, noxtls_hash_algos_t algo,
                                             uint8_t *out, uint32_t *out_len)
{
    tls12_th_state_t fork;
    uint32_t slot = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint32_t len = 0U;

    if((ctx == NULL) || (out == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *out_len = 0U;
    if((ctx->transcript == NULL) || (ctx->transcript->failed != 0U)) {
        return NOXTLS_RETURN_FAILED;
    }
    if((tls12_th_slot(algo, &slot) == 0) || (ctx->transcript->state[slot] == NULL)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    len = (algo == NOXTLS_HASH_MD5) ? 16U : ((algo == NOXTLS_HASH_SHA1) ? 20U :
          ((algo == NOXTLS_HASH_SHA_384) ? 48U : 32U));
    /* Fork: finalize a copy, the running state continues. */
    (void)noxtls_copy_u8((uint8_t *)&fork, sizeof(fork), (const uint8_t *)ctx->transcript->state[slot],
                         tls12_th_state_size(slot));
    rc = tls12_th_op(&fork, slot, 2U, NULL, 0U, out);
    noxtls_secure_zero(&fork, sizeof(fork));
    if(rc == NOXTLS_RETURN_SUCCESS) {
        *out_len = len;
    }
    return rc;
}

/**
 * @brief Hash(handshake_messages) for Finished and the RFC 7627 session_hash: the PRF hash (@p prf_hash) for TLS 1.2, MD5 || SHA-1 (36 bytes) for TLS 1.0/1.1.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[in] prf_hash Hash algorithm identifier.
 * @param[out] out Digest (at least 48 bytes).
 * @param[out] out_len Digest length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_transcript_handshake_hash(const tls12_context_t *ctx, noxtls_hash_algos_t prf_hash,
                                                       uint8_t *out, uint32_t *out_len)
{
    if((ctx == NULL) || (out == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->base.base.version <= TLS_VERSION_1_1) {
#if NOXTLS_FEATURE_MD5 && NOXTLS_FEATURE_SHA1
        noxtls_return_t rc = NOXTLS_RETURN_FAILED;
        uint32_t md5_len = 0U;
        uint32_t sha1_len = 0U;
        rc = tls12_transcript_hash(ctx, NOXTLS_HASH_MD5, out, &md5_len);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            /* SHA-1 is finalized directly after the 16-byte MD5 digest. */
            rc = tls12_transcript_hash(ctx, NOXTLS_HASH_SHA1, &out[16U], &sha1_len);
        }
        *out_len = ((rc == NOXTLS_RETURN_SUCCESS) && (md5_len == 16U) && (sha1_len == 20U)) ? 36U : 0U;
        return (*out_len == 36U) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_FAILED;
#else
        /* TLS 1.0/1.1 hash the transcript with MD5 || SHA-1. */
        (void)prf_hash;
        *out_len = 0U;
        return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    }
    return tls12_transcript_hash(ctx, prf_hash, out, out_len);
}

/**
 * @brief RFC 7627 section 4: capture session_hash = Hash(handshake through ClientKeyExchange).
 * @internal
 *
 * Called right after ClientKeyExchange was added to the transcript (both roles) when the
 * extended master secret was negotiated; tls12_compute_master_secret() consumes it.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_transcript_capture_session_hash(tls12_context_t *ctx)
{
    uint8_t digest[TLS_MAX_SECRET_LEN];
    uint32_t len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((ctx == NULL) || (ctx->transcript == NULL)) {
        return NOXTLS_RETURN_FAILED;
    }
    ctx->transcript->session_hash_len = 0U;
    rc = tls12_transcript_handshake_hash(ctx, tls12_get_prf_hash(ctx->cipher_suite), digest, &len);
    if((rc == NOXTLS_RETURN_SUCCESS) && ((len == 0U) || (len > TLS12_SESSION_HASH_MAX_LEN))) {
        rc = NOXTLS_RETURN_FAILED;
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_copy_u8(ctx->transcript->session_hash, sizeof(ctx->transcript->session_hash), digest, (size_t)len);
        ctx->transcript->session_hash_len = (uint8_t)len;
    }
    noxtls_secure_zero(digest, sizeof(digest));
    return rc;
}


/**
 * @brief Add a handshake message (4-byte TLS header) to the transcript.
 * @internal
 *
 * DTLS 1.2 (RFC 6347 4.2.6): the Finished / CertificateVerify / extended master secret hashes
 * cover each message with its 12-byte DTLS handshake header, as if it had been sent in a
 * single fragment: msg_type, length, message_seq, fragment_offset = 0, fragment_length = length.
 * TLS keeps the 4-byte header.
 *
 * @param[in,out] ctx The TLS 1.2 context.
 * @param[in] msg The handshake message with its 4-byte TLS header.
 * @param[in] len The message length (4 + body).
 * @param[in] message_seq The DTLS message_seq of the message (ignored for TLS).
 * @return The return value.
 */
static noxtls_return_t tls12_transcript_add_seq(tls12_context_t *ctx, const uint8_t *msg, uint32_t len, uint16_t message_seq)
{
    uint32_t body_len = 0U;
    uint8_t hdr[12];
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((ctx == NULL) || (msg == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(tls12_is_dtls(ctx) == 0) {
        return tls12_transcript_update(ctx, msg, len);
    }
    if(len < TLS_HANDSHAKE_HEADER_LEN) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    body_len = len - TLS_HANDSHAKE_HEADER_LEN;
    if(body_len > 0x00FFFFFFU) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    /* The 12-byte DTLS header is rebuilt on the stack and hashed ahead of the body. */
    hdr[0] = msg[0];
    hdr[1] = (uint8_t)((body_len >> 16U) & 0xFFU);
    hdr[2] = (uint8_t)((body_len >> 8U) & 0xFFU);
    hdr[3] = (uint8_t)(body_len & 0xFFU);
    hdr[4] = (uint8_t)(((uint32_t)message_seq >> 8U) & 0xFFU);
    hdr[5] = (uint8_t)(message_seq & 0xFFU);
    hdr[6] = 0x00U;
    hdr[7] = 0x00U;
    hdr[8] = 0x00U;
    hdr[9] = hdr[1];
    hdr[10] = hdr[2];
    hdr[11] = hdr[3];
    rc = tls12_transcript_update(ctx, hdr, (uint32_t)sizeof(hdr));
    if((rc == NOXTLS_RETURN_SUCCESS) && (body_len > 0U)) {
        rc = tls12_transcript_update(ctx, &msg[TLS_HANDSHAKE_HEADER_LEN], body_len);
    }
    return rc;
}

/**
 * @brief DTLS handshake message_seq of the next message sent (0 without DTLS support).
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Computed value.
 */
static uint16_t tls12_dtls_send_seq(const tls12_context_t *ctx)
{
#if NOXTLS_FEATURE_DTLS
    return ctx->base.send_message_seq;
#else
    (void)ctx;
    return 0U;
#endif
}

/**
 * @brief Add a message we are about to send to the transcript.
 * @internal
 *
 * Must be called before the message is handed to the record layer: in DTLS its message_seq is
 * the next send_message_seq.
 *
 * @param[in,out] ctx The TLS 1.2 context.
 * @param[in] msg The handshake message (4-byte TLS header).
 * @param[in] len The message length.
 * @return The return value.
 */
static noxtls_return_t tls12_transcript_add_tx(tls12_context_t *ctx, const uint8_t *msg, uint32_t len)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    return tls12_transcript_add_seq(ctx, msg, len, tls12_dtls_send_seq(ctx));
}

/**
 * @brief Add a received message to the transcript.
 * @internal
 *
 * In DTLS the message_seq is the one of the last handshake message delivered by the record
 * layer (noxtls_tls_recv_record), which is the message being processed.
 *
 * @param[in,out] ctx The TLS 1.2 context.
 * @param[in] msg The handshake message (4-byte TLS header).
 * @param[in] len The message length.
 * @return The return value.
 */
static noxtls_return_t tls12_transcript_add_rx(tls12_context_t *ctx, const uint8_t *msg, uint32_t len)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
#if NOXTLS_FEATURE_DTLS
    return tls12_transcript_add_seq(ctx, msg, len, ctx->base.last_rx_message_seq);
#else
    return tls12_transcript_add_seq(ctx, msg, len, 0U);
#endif
}

#if NOXTLS_FEATURE_DTLS
/**
 * @brief DTLS 1.2: send our Finished as a protected DTLS handshake message.
 * @internal
 *
 * RFC 6347 4.2.2: the Finished carries the 12-byte DTLS handshake header (next message_seq,
 * one fragment) inside the record protected under the new write epoch; it is added to the
 * transcript in that form. The record is kept (as plaintext) in the flight so a retransmission
 * is protected again with a new record sequence number.
 *
 * @param[in,out] ctx The TLS 1.2 context.
 * @param[in] finished The Finished message with its 4-byte TLS header (16 bytes).
 * @param[in] finished_len The Finished length.
 * @return The return value.
 */
static noxtls_return_t tls12_dtls_send_finished(tls12_context_t *ctx, const uint8_t *finished, uint32_t finished_len)
{
    uint8_t msg[(uint32_t)DTLS_HANDSHAKE_HEADER_SIZE + (uint32_t)TLS_FINISHED_VERIFY_DATA_LEN_12];
    uint16_t seq = 0U;
    uint32_t body_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((ctx == NULL) || (finished == NULL) ||
       (finished_len != (TLS_HANDSHAKE_HEADER_LEN + (uint32_t)TLS_FINISHED_VERIFY_DATA_LEN_12))) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    body_len = finished_len - TLS_HANDSHAKE_HEADER_LEN;
    seq = ctx->base.send_message_seq;
    msg[DTLS_HANDSHAKE_TYPE_OFFSET] = TLS_HANDSHAKE_FINISHED;
    msg[DTLS_HANDSHAKE_LENGTH_OFFSET] = 0x00U;
    msg[DTLS_HANDSHAKE_LENGTH_OFFSET + 1U] = 0x00U;
    msg[DTLS_HANDSHAKE_LENGTH_OFFSET + 2U] = (uint8_t)body_len;
    msg[DTLS_HANDSHAKE_MESSAGE_SEQ_OFFSET] = (uint8_t)(((uint32_t)seq >> 8U) & 0xFFU);
    msg[DTLS_HANDSHAKE_MESSAGE_SEQ_OFFSET + 1U] = (uint8_t)(seq & 0xFFU);
    msg[DTLS_HANDSHAKE_FRAGMENT_OFFSET] = 0x00U;
    msg[DTLS_HANDSHAKE_FRAGMENT_OFFSET + 1U] = 0x00U;
    msg[DTLS_HANDSHAKE_FRAGMENT_OFFSET + 2U] = 0x00U;
    msg[DTLS_HANDSHAKE_FRAGMENT_LEN_OFFSET] = 0x00U;
    msg[DTLS_HANDSHAKE_FRAGMENT_LEN_OFFSET + 1U] = 0x00U;
    msg[DTLS_HANDSHAKE_FRAGMENT_LEN_OFFSET + 2U] = (uint8_t)body_len;
    (void)noxtls_copy_u8(&msg[DTLS_HANDSHAKE_BODY_OFFSET], (size_t)body_len, &finished[TLS_HANDSHAKE_HEADER_LEN], (size_t)body_len);

    rc = tls12_transcript_add_seq(ctx, finished, finished_len, seq);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = noxtls_dtls_send_protected_record(&ctx->base, TLS_RECORD_HANDSHAKE, msg,
                                           DTLS_HANDSHAKE_HEADER_SIZE + body_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        ctx->base.send_message_seq = (uint16_t)(ctx->base.send_message_seq + 1U);
        /*
         * The flight ending with this Finished is the last flight of the handshake when the peer's
         * Finished was already received (server: full handshake, client: resumption). It is then
         * only resent when the peer retransmits its own last flight (RFC 6347 4.2.4).
         */
        ctx->base.flight_final = (uint8_t)((ctx->base.base.role == TLS_ROLE_SERVER) ?
                                           ((ctx->session_resume == 0U) ? 1U : 0U) :
                                           ((ctx->session_resume != 0U) ? 1U : 0U));
    }
    return rc;
}

/**
 * @brief DTLS 1.2: validate a decrypted Finished handshake message and convert it to TLS form.
 * @internal
 *
 * @param[in] ctx The TLS 1.2 context.
 * @param[in] in The decrypted record (12-byte DTLS handshake header + verify_data).
 * @param[in] in_len The decrypted length.
 * @param[out] out The Finished with a 4-byte TLS header (16 bytes, may not alias @p in).
 * @param[out] message_seq The message_seq of the Finished.
 * @return NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_BAD_DATA for a malformed or unexpected message.
 */
static noxtls_return_t tls12_dtls_finished_to_tls(const tls12_context_t *ctx, const uint8_t *in, uint32_t in_len,
                                                  uint8_t *out, uint16_t *message_seq)
{
    uint32_t length = 0U;
    uint32_t frag_off = 0U;
    uint32_t frag_len = 0U;
    uint16_t seq = 0U;

    if((ctx == NULL) || (in == NULL) || (out == NULL) || (message_seq == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(in_len != (DTLS_HANDSHAKE_HEADER_SIZE + (uint32_t)TLS_FINISHED_VERIFY_DATA_LEN_12)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    length = ((uint32_t)in[1] << 16U) | ((uint32_t)in[2] << 8U) | (uint32_t)in[3];
    seq = (uint16_t)(((uint32_t)in[4] << 8U) | (uint32_t)in[5]);
    frag_off = ((uint32_t)in[6] << 16U) | ((uint32_t)in[7] << 8U) | (uint32_t)in[8];
    frag_len = ((uint32_t)in[9] << 16U) | ((uint32_t)in[10] << 8U) | (uint32_t)in[11];
    if((in[0] != TLS_HANDSHAKE_FINISHED) || (length != (uint32_t)TLS_FINISHED_VERIFY_DATA_LEN_12) ||
       (frag_off != 0U) || (frag_len != length) || (seq != ctx->base.expected_message_seq)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    out[0] = TLS_HANDSHAKE_FINISHED;
    out[1] = 0x00U;
    out[2] = 0x00U;
    out[3] = (uint8_t)length;
    (void)noxtls_copy_u8(&out[TLS_HANDSHAKE_HEADER_LEN], (size_t)length, &in[DTLS_HANDSHAKE_BODY_OFFSET], (size_t)length);
    *message_seq = seq;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief DTLS 1.2: the peer's Finished was verified.
 * @internal
 *
 * It is the next handshake message (message_seq consumed) and shows that the peer received our
 * previous flight, which therefore needs no further retransmission.
 *
 * @param[in,out] ctx The TLS 1.2 context.
 * @param[in] message_seq The message_seq of the Finished.
 */
static void tls12_dtls_peer_finished_done(tls12_context_t *ctx, uint16_t message_seq)
{
    ctx->base.expected_message_seq = (uint16_t)(message_seq + 1U);
    ctx->base.last_rx_message_seq = message_seq;
    noxtls_dtls_flight_reset(&ctx->base);
}
#endif /* NOXTLS_FEATURE_DTLS */

/**
 * @brief Compute handshake hash for Finished noxtls_message
 * 
 * According to RFC 5246 Section 7.4.9:
 * verify_data = PRF(master_secret, label, Hash(handshake_messages))[0..11]
 * 
 * where label is "client finished" or "server finished"
 */
static const uint8_t s_tls12_label_client_finished[] = "client finished";
static const uint8_t s_tls12_label_server_finished[] = "server finished";

/**
 * @brief Compute TLS 1.2 finished verify data.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] label Label.
 * @param[in] label_len Label length.
 * @param[in,out] verify_data Verify data.
 * @param[in] hash_algo Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_compute_finished_verify_data(tls12_context_t *ctx, const uint8_t *label,
                                                               uint32_t label_len, uint8_t *verify_data,
                                                               noxtls_hash_algos_t hash_algo)
{
    uint8_t handshake_hash[TLS_MAX_SECRET_LEN];  /* PRF hash digest; TLS 1.0/1.1 use 36 (MD5||SHA1) */
    uint32_t hash_size = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((ctx == NULL) || (label == NULL) || (verify_data == NULL) || (label_len == 0U)) {
        return NOXTLS_RETURN_NULL;
    }

    /* Hash(handshake_messages) from a copy of the running transcript state. */
    rc = tls12_transcript_handshake_hash(ctx, hash_algo, handshake_hash, &hash_size);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(handshake_hash, sizeof(handshake_hash));
        return rc;
    }
    (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] finished_hash: algo=%u len=%u hs_len=%u hash[0..3]=%02X%02X%02X%02X\n",
                          (uint32_t)hash_algo, hash_size, ctx->handshake_messages_len,
                          handshake_hash[0], handshake_hash[1], handshake_hash[2], handshake_hash[3]);
    if(ctx->base.base.version <= TLS_VERSION_1_1) {
        /* TLS 1.0/1.1: verify_data = PRF(master_secret, label, MD5(handshake_messages) || SHA1(handshake_messages))[0..11] */
        rc = tls10_prf(ctx->master_secret, 48U, label, label_len,
                       handshake_hash, hash_size, verify_data, 12U);
    } else {
        /* verify_data = PRF(master_secret, label, Hash(handshake_messages))[0..11] */
        rc = tls12_prf(ctx->master_secret, 48U, label, label_len,
                       handshake_hash, hash_size, verify_data, 12U, hash_algo);
    }
    noxtls_secure_zero(handshake_hash, sizeof(handshake_hash));
    return rc;
}

#if NOXTLS_FEATURE_TLS_CLIENT
/* Client ClientHello cipher_suites. TLS 1.0/1.1: only RSA key exchange with CBC SHA suites. */
static const uint16_t tls12_client_suites_10_11[] = {
    TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA,
    TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA
#if NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES && NOXTLS_FEATURE_DES
    ,
    TLS_CIPHER_SUITE_RSA_WITH_3DES_EDE_CBC_SHA
#endif
};
/*
 * TLS 1.2 / DTLS 1.2: forward-secret AEAD suites (ECDHE-ECDSA, ECDHE-RSA, DHE-RSA with
 * AES-GCM, ChaCha20-Poly1305, AES-CCM, AES-CCM_8). CBC-mode, static-RSA key exchange and 3DES
 * suites are offered only with NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES, in the positions they
 * held before they became opt-in (a legacy build sends the same list as before).
 */
static const uint16_t tls12_client_suites_12[] = {
    TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
#if NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES
    TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
    TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
    TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
    TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,
#endif
    TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    TLS_CIPHER_SUITE_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    TLS_CIPHER_SUITE_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_GCM_SHA256,
    TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_GCM_SHA384,
#if NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES
    TLS_CIPHER_SUITE_RSA_WITH_AES_128_GCM_SHA256,
    TLS_CIPHER_SUITE_RSA_WITH_AES_256_GCM_SHA384,
    TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_CBC_SHA,
    TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_CBC_SHA,
    TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
    TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA,
    TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CBC_SHA,
    TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA256,
    TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CBC_SHA256,
    TLS_CIPHER_SUITE_DHE_RSA_WITH_3DES_EDE_CBC_SHA,
#endif
    TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CCM,
    TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CCM,
    TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CCM_8,
    TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CCM_8,
#if NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES
    TLS_CIPHER_SUITE_RSA_WITH_AES_128_CCM,
    TLS_CIPHER_SUITE_RSA_WITH_AES_256_CCM,
    TLS_CIPHER_SUITE_RSA_WITH_AES_128_CCM_8,
    TLS_CIPHER_SUITE_RSA_WITH_AES_256_CCM_8,
    TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA,
    TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA,
    TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA256,
    TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_CBC_SHA384,
#endif
    TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CCM,
    TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CCM,
    TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CCM_8,
    TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CCM_8
#if NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES
    ,
    TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA256,
    TLS_CIPHER_SUITE_RSA_WITH_3DES_EDE_CBC_SHA
#endif
};
#endif /* NOXTLS_FEATURE_TLS_CLIENT */
/* TLS 1.2 client offer; recv_server_hello accepts only suites from the list that was offered. */

#if NOXTLS_TLS_ALGORITHM_FILTER
/**
 * @brief Number of entries of @p suites whose algorithms are compiled into this build.
 * @internal
 *
 * @param[in] suites Suites.
 * @param[in] count Count.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t tls12_available_suite_count(const uint16_t *suites, uint32_t count)
{
    uint32_t available = 0U;
    uint32_t i = 0U;
    for(i = 0U; i < count; i += 1U) {
        if(noxtls_tls_cipher_suite_is_available(suites[i]) != 0) {
            available += 1U;
        }
    }
    return available;
}
#endif

#if NOXTLS_FEATURE_TLS_CLIENT
/**
 * @brief Client: transcript hashes a CertificateVerify could need (SHA-256, SHA-384), or none when no client certificate and key are configured or for TLS 1.0/1.1.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Computed value.
 */
static uint8_t tls12_client_cv_mask(const tls12_context_t *ctx)
{
    if((ctx->base.base.version <= TLS_VERSION_1_1) || (ctx->own_client_cert == NULL) ||
       (ctx->own_client_cert_len == 0U) ||
       ((ctx->client_private_rsa == NULL) && (ctx->client_private_ecdsa == NULL))) {
        return 0U;
    }
    return TLS12_TH_MASK_CV;
}

/**
 * @brief Client: transcript hashes to run from the ClientHello on (the PRF hash is not known yet): the PRF hash of every suite that can be negotiated (MD5 + SHA-1 for TLS 1.0/1.1) plus the CertificateVerify candidates.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[in] suites Suites.
 * @param[in] count Count.
 * @return Computed value.
 */
static uint8_t tls12_client_initial_transcript_mask(const tls12_context_t *ctx, const uint16_t *suites, uint32_t count)
{
    uint8_t mask = 0U;
    uint32_t i = 0U;

    if(ctx->base.base.version <= TLS_VERSION_1_1) {
        return TLS12_TH_MASK_MD5_SHA1;
    }
    for(i = 0U; i < count; i += 1U) {
        int allowed = 1;
#if NOXTLS_TLS_ALGORITHM_FILTER
        if(noxtls_tls_cipher_suite_is_available(suites[i]) == 0) {
            allowed = 0;
        }
#endif
        if((allowed != 0) && (ctx->server_cipher_suites != NULL) && (ctx->server_cipher_suites_count > 0U)) {
            uint32_t j = 0U;
            allowed = 0;
            for(j = 0U; j < ctx->server_cipher_suites_count; j += 1U) {
                if(ctx->server_cipher_suites[j] == suites[i]) {
                    allowed = 1;
                    break;
                }
            }
        }
        if(allowed != 0) {
            mask = (uint8_t)(mask | ((tls12_get_prf_hash(suites[i]) == NOXTLS_HASH_SHA_384) ?
                                     TLS12_TH_BIT(TLS12_TH_SHA384) : TLS12_TH_BIT(TLS12_TH_SHA256)));
        }
    }
    if(mask == 0U) {
        mask = TLS12_TH_BIT(TLS12_TH_SHA256);
    }
    return (uint8_t)(mask | tls12_client_cv_mask(ctx));
}

/**
 * @brief Client: CertificateVerify scheme for the configured key, chosen from the CertificateRequest supported_signature_algorithms (@p list, may be NULL).
 * @internal
 *
 * Candidates (preferred first): RSA rsa_pkcs1_sha256, rsa_pkcs1_sha384; ECDSA the hash matching
 * the key size first (P-256: SHA-256, larger curves: SHA-384), then the other one. Only schemes
 * whose hash is still running in the transcript qualify. When the server lists none of them the
 * preferred running one is used (the server then rejects it, as before this selection existed).
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[in] list List.
 * @param[in] list_len List length.
 * @return The scheme, or 0 when none can be produced.
 */
static uint16_t tls12_client_pick_cv_scheme(const tls12_context_t *ctx, const uint8_t *list, uint32_t list_len)
{
    uint16_t cands[2] = { 0U, 0U };
    const uint8_t running = tls12_transcript_running_mask(ctx);
    uint32_t i = 0U;
    uint32_t j = 0U;

    if(ctx->client_private_rsa != NULL) {
        cands[0] = 0x0401U; /* rsa_pkcs1_sha256 */
        cands[1] = 0x0501U; /* rsa_pkcs1_sha384 */
    } else if(ctx->client_private_ecdsa != NULL) {
#if NOXTLS_FEATURE_ECDSA
        const ecc_key_t *eckey = (const ecc_key_t *)ctx->client_private_ecdsa;
        if((eckey->curve != NULL) && (eckey->curve->size > 32U)) {
            cands[0] = 0x0503U; /* ecdsa_secp384r1_sha384 */
            cands[1] = 0x0403U; /* ecdsa_secp256r1_sha256 */
        } else {
            cands[0] = 0x0403U;
            cands[1] = 0x0503U;
        }
#endif
    } else {
        /* MISRA 15.7: no key, no CertificateVerify */
    }
    for(i = 0U; i < 2U; i += 1U) {
        if((cands[i] == 0U) || ((tls12_th_mask_for_scheme(cands[i]) & running) == 0U) || (list == NULL)) {
            continue;
        }
        for(j = 0U; (j + 1U) < list_len; j += 2U) {
            if((uint16_t)(((uint16_t)list[j] << 8U) | (uint16_t)list[j + 1U]) == cands[i]) {
                return cands[i];
            }
        }
    }
    for(i = 0U; i < 2U; i += 1U) {
        if((cands[i] != 0U) && ((tls12_th_mask_for_scheme(cands[i]) & running) != 0U)) {
            return cands[i];
        }
    }
    return 0U;
}

/**
 * @brief Client: CertificateRequest received (already added to the transcript).
 * @internal
 *
 * Parses supported_signature_algorithms (TLS 1.2 / DTLS 1.2), picks the CertificateVerify
 * scheme and stops every transcript hash other than the PRF hash and that scheme's hash.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] msg Input data buffer.
 * @param[in] msg_len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS or NOXTLS_RETURN_BAD_DATA for a malformed message.
 */
static noxtls_return_t tls12_client_on_certificate_request(tls12_context_t *ctx, const uint8_t *msg, uint32_t msg_len)
{
    const uint8_t *sigs = NULL;
    uint32_t sigs_len = 0U;

    ctx->client_cv_scheme = 0U;
    if(ctx->base.base.version > TLS_VERSION_1_1) {
        uint32_t o = 0U;
        uint32_t ca_len = 0U;
        /* certificate_types<1..2^8-1>, supported_signature_algorithms<2..2^16-2>,
         * certificate_authorities<0..2^16-1> (RFC 5246 7.4.4). */
        if((msg_len < 5U) || (msg[4] == 0U)) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        o = 5U + (uint32_t)msg[4];
        if((o + 2U) > msg_len) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        sigs_len = ((uint32_t)msg[o] << 8U) | (uint32_t)msg[o + 1U];
        o += 2U;
        if((sigs_len < 2U) || ((sigs_len & 1U) != 0U) || ((o + sigs_len + 2U) > msg_len)) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        sigs = &msg[o];
        o += sigs_len;
        ca_len = ((uint32_t)msg[o] << 8U) | (uint32_t)msg[o + 1U];
        o += 2U;
        if((o + ca_len) != msg_len) {
            return NOXTLS_RETURN_BAD_DATA;
        }
#if NOXTLS_FEATURE_TLS_CERTIFICATE_AUTHORITIES
        if(noxtls_tls_ca_names_valid(&msg[o], ca_len) == 0) {
            return NOXTLS_RETURN_BAD_DATA;
        }
        /* Before the CertificateVerify scheme is picked: the callback may set the key. */
        if(ctx->ca_request_cb != NULL) {
            noxtls_return_t cb_rc = ctx->ca_request_cb(ctx->ca_request_cb_data, &msg[o], ca_len, NULL, 0U);
            if(cb_rc != NOXTLS_RETURN_SUCCESS) {
                return cb_rc;
            }
        }
#endif
    }
    if(tls12_client_cv_mask(ctx) != 0U) {
        ctx->client_cv_scheme = tls12_client_pick_cv_scheme(ctx, sigs, sigs_len);
    }
    /* The CertificateVerify hash is known: keep it and the PRF hash only. */
    tls12_transcript_keep(ctx, (uint8_t)(tls12_th_prf_mask(ctx) | tls12_th_mask_for_scheme(ctx->client_cv_scheme)));
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief TLS 1.2 Client: Send Client Hello
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_send_client_hello(tls12_context_t *ctx)
{
    uint8_t *client_hello = NULL;
    uint32_t offset = 0U;
    drbg_state_t drbg_state;
    const uint16_t *cipher_suites = NULL;
    uint32_t num_cipher_suites = 0U;
    
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    tls12_client_trust_fingerprint(ctx); /* before any imported session is offered */
    if((ctx->renegotiation_in_progress == 0U) && (ctx->base.base.pending_server_hello != NULL)) {
        (void)noxtls_free(ctx->base.base.pending_server_hello);
        ctx->base.base.pending_server_hello = NULL;
        ctx->base.base.pending_server_hello_len = 0U;
    }
#if NOXTLS_FEATURE_DTLS12_CID
    /* Renegotiation is not offered on a connection that uses a Connection ID. */
    if((ctx->renegotiation_in_progress != 0U) && (ctx->base.cid12_negotiated != 0U)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
#endif

    client_hello = TLS12_WORKSPACE_FOR(ctx, TLS_CLIENT_HELLO_DEFAULT_SIZE);
    if(client_hello == NULL) {
        client_hello = (uint8_t*)NOXTLS_MALLOC(TLS_CLIENT_HELLO_DEFAULT_SIZE);
        if(client_hello == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
    }
    cipher_suites = (ctx->base.base.version <= TLS_VERSION_1_1) ? tls12_client_suites_10_11 : tls12_client_suites_12;
    num_cipher_suites = (ctx->base.base.version <= TLS_VERSION_1_1)
        ? (sizeof(tls12_client_suites_10_11) / sizeof(tls12_client_suites_10_11[0]))
        : (sizeof(tls12_client_suites_12) / sizeof(tls12_client_suites_12[0]));
    if((ctx->client_cipher_suites != NULL) && (ctx->client_cipher_suites_count > 0U)) {
        cipher_suites = ctx->client_cipher_suites;
        num_cipher_suites = ctx->client_cipher_suites_count;
    }
#if NOXTLS_FEATURE_TLS12_PSK
     else if((ctx->base.base.version > TLS_VERSION_1_1) && (tls12_psk_configured(ctx) != 0)) {
        /* A client with a PSK offers only PSK suites unless the application lists others. */
        num_cipher_suites = tls12_psk_offer(ctx, &cipher_suites);
    } else {
        /* MISRA 15.7: certificate suites */
    }
#endif
#if NOXTLS_FEATURE_DTLS_ECJPAKE
    if(tls12_ecjpake_active(ctx) != 0) {
        /* draft-cragie-tls-ecjpake-01 section 5: offer only TLS_ECJPAKE_WITH_AES_128_CCM_8. */
        static const uint16_t tls12_ecjpake_suites[] = { TLS_CIPHER_SUITE_ECJPAKE_WITH_AES_128_CCM_8 };
        cipher_suites = tls12_ecjpake_suites;
        num_cipher_suites = (uint32_t)(sizeof(tls12_ecjpake_suites) / sizeof(tls12_ecjpake_suites[0]));
    }
#endif
#if NOXTLS_TLS_ALGORITHM_FILTER
    /* No TLS 1.2 suite can run with the algorithms compiled into this build. */
    if(tls12_available_suite_count(cipher_suites, num_cipher_suites) == 0U) {
        if(client_hello != ctx->handshake_workspace) {
            NOXTLS_SECURE_FREE(client_hello, TLS_CLIENT_HELLO_DEFAULT_SIZE);
        } else if(ctx->handshake_workspace != NULL) {
            (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
        } else {
            /* MISRA 15.7: no remaining alternative */
        }
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
#endif
    
    /* Generate client random once; DTLS HelloVerifyRequest requires the same
     * Random in the cookie-bearing ClientHello (RFC 6347 §4.2.1). */
#if NOXTLS_FEATURE_DTLS
    if((tls12_is_dtls(ctx) == 0) || (ctx->base.cookie_len == 0U))
#endif
    {
        noxtls_return_t drbg_rc = drbg_instantiate(&drbg_state, DRBG_AES256, NULL, 0, NULL, 0, NULL, 0U);
        if(drbg_rc == NOXTLS_RETURN_SUCCESS) {
            drbg_rc = drbg_generate(&drbg_state, ctx->client_random, 256, NULL, 0U);
        }
        (void)noxtls_drbg_uninstantiate(&drbg_state);
        if(drbg_rc != NOXTLS_RETURN_SUCCESS) {
            if(client_hello != ctx->handshake_workspace) {
                NOXTLS_SECURE_FREE(client_hello, TLS_CLIENT_HELLO_DEFAULT_SIZE);
            } else if(ctx->handshake_workspace != NULL) {
                (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
            } else {
                /* MISRA 15.7: no remaining alternative */
            }
            return NOXTLS_RETURN_FAILED;
        }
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
    
    /* Version */
    if(tls12_is_dtls(ctx) != 0) {
        client_hello[offset] = (uint8_t)(((uint32_t)(uint32_t)DTLS_VERSION_1_2 >> 8U) & 0xFFU);
        offset += 1U;
        client_hello[offset] = (uint8_t)(DTLS_VERSION_1_2 & 0xFFU);
        offset += 1U;
    } else {
        uint16_t ver = (uint16_t)(ctx->base.base.version);
        client_hello[offset] = (uint8_t)((((uint32_t)(ver) >> 8U)) & 0xFFU);
        offset += 1U;
        client_hello[offset] = (uint8_t)(ver & 0xFFU);
        offset += 1U;
    }
    
    /* Random (32 bytes) */
    (void)noxtls_copy_u8(&client_hello[offset], (size_t)((size_t)32), ctx->client_random, (size_t)((size_t)32));
    offset += 32U;
    
    /* Session ID length (1 byte) */
    client_hello[offset] = 0x00U; /* No session ID */
    offset += 1U;

#if NOXTLS_FEATURE_DTLS
    if(tls12_is_dtls(ctx) != 0) {
        client_hello[offset] = (uint8_t)ctx->base.cookie_len;
        offset += 1U;
        if(ctx->base.cookie_len > 0U) {
            (void)noxtls_copy_u8(&client_hello[offset], (size_t)((size_t)ctx->base.cookie_len), ctx->base.cookie, (size_t)((size_t)ctx->base.cookie_len));
            offset += ctx->base.cookie_len;
        }
    }
#endif
    
    /* Cipher suites length (2 bytes) */
    uint16_t cipher_suites_len = (uint16_t)(num_cipher_suites << 1U);
#if NOXTLS_TLS_ALGORITHM_FILTER
    cipher_suites_len = (uint16_t)(tls12_available_suite_count(cipher_suites, num_cipher_suites) << 1U);
#endif
    if(ctx->client_send_fallback_scsv != 0U) {
        cipher_suites_len = (uint16_t)(cipher_suites_len + 2U);
    }
    /* RFC 5746 3.4: the initial ClientHello MUST signal secure renegotiation, either with
     * an empty renegotiation_info extension or with TLS_EMPTY_RENEGOTIATION_INFO_SCSV (used
     * here; a renegotiation ClientHello carries the renegotiation_info extension instead). */
    if(ctx->renegotiation_in_progress == 0U) {
        cipher_suites_len = (uint16_t)(cipher_suites_len + 2U);
    }
    client_hello[offset] = (uint8_t)((((uint32_t)(cipher_suites_len) >> 8U)) & 0xFFU);
    offset += 1U;
    client_hello[offset] = (uint8_t)(cipher_suites_len & 0xFFU);
    offset += 1U;
    
    /* Cipher suites (convert to network byte order) */
    for(uint32_t i = 0U; i < num_cipher_suites; i += 1U) {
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
    if(ctx->client_send_fallback_scsv != 0U) {
        client_hello[offset] = (uint8_t)((uint32_t)(uint32_t)TLS_CIPHER_SUITE_FALLBACK_SCSV >> 8U);
        offset += 1U;
        client_hello[offset] = (uint8_t)(TLS_CIPHER_SUITE_FALLBACK_SCSV & 0xFFU);
        offset += 1U;
    }
    if(ctx->renegotiation_in_progress == 0U) {
        client_hello[offset] = (uint8_t)((uint32_t)(uint32_t)TLS_CIPHER_SUITE_EMPTY_RENEGOTIATION_INFO_SCSV >> 8U);
        offset += 1U;
        client_hello[offset] = (uint8_t)(TLS_CIPHER_SUITE_EMPTY_RENEGOTIATION_INFO_SCSV & 0xFFU);
        offset += 1U;
    }
    
    /* Compression methods length (1 byte) */
    client_hello[offset] = 0x01U;
    offset += 1U;
    client_hello[offset] = 0x00U; /* NULL compression */
    offset += 1U;

    /* Extensions (TLS 1.0/1.1 do not have extensions in Client Hello) */
    ctx->client_encrypt_then_mac_offered = 0U;
    if(ctx->base.base.version >= TLS_VERSION_1_2) {
        uint8_t *ext_buf = &client_hello[TLS_CLIENT_HELLO_BASE_SIZE];  /* Use tail of workspace for extensions */
        uint32_t ext_len = 0U;
        const uint32_t ext_cap = (uint32_t)TLS_CLIENT_HELLO_EXTENSIONS_TAIL;

        /* SNI */
        if((ctx->server_name != NULL) && (ctx->server_name_len > 0U)) {
            uint16_t name_len = (uint16_t)(ctx->server_name_len);
            uint16_t list_len = (uint16_t)(1U + (uint16_t)(2U + name_len));
            uint16_t ext_data_len = (uint16_t)(2U + list_len);
            if((ext_len + 4U + (uint32_t)ext_data_len) <= ext_cap) {
                ext_buf[ext_len] = (uint8_t)((((uint32_t)TLS_EXTENSION_SERVER_NAME >> 8U)) & 0xFFU);
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)((uint32_t)TLS_EXTENSION_SERVER_NAME & 0xFFU);
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)(((uint32_t)(ext_data_len) >> 8U));
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)(ext_data_len & 0xFFU);
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)(((uint32_t)list_len) >> 8U);
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)(list_len & 0xFFU);
                ext_len += 1U;
                ext_buf[ext_len] = 0x00U; /* host_name */
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)(((uint32_t)(name_len) >> 8U));
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)(name_len & 0xFFU);
                ext_len += 1U;
                {
                    uint32_t si = 0U;
                    for(si = 0U; si < name_len; si += 1U) {
                        ext_buf[ext_len + si] = (uint8_t)ctx->server_name[si];
                    }
                }
                ext_len += name_len;
            }
        }

        /* Supported Groups from the client allow-list (profiles such as CNSA / WPA3 192-bit). */
        if((ctx->client_groups != NULL) && (ctx->client_groups_count > 0U)) {
            uint16_t group_list_len = (uint16_t)(ctx->client_groups_count * 2U);
            uint16_t ext_data_len = (uint16_t)(2U + group_list_len);

            if((ext_len + 4U + (uint32_t)ext_data_len) <= ext_cap) {
                uint32_t gi = 0U;

                ext_buf[ext_len] = (uint8_t)(((uint32_t)TLS_EXTENSION_SUPPORTED_GROUPS >> 8U));
                ext_buf[ext_len + 1U] = (uint8_t)(TLS_EXTENSION_SUPPORTED_GROUPS & 0xFFU);
                ext_buf[ext_len + 2U] = (uint8_t)(((uint32_t)ext_data_len) >> 8U);
                ext_buf[ext_len + 3U] = (uint8_t)(ext_data_len & 0xFFU);
                ext_buf[ext_len + 4U] = (uint8_t)(((uint32_t)group_list_len) >> 8U);
                ext_buf[ext_len + 5U] = (uint8_t)(group_list_len & 0xFFU);
                ext_len += 6U;
                for(gi = 0U; gi < ctx->client_groups_count; gi += 1U) {
                    ext_buf[ext_len] = (uint8_t)(((uint32_t)ctx->client_groups[gi]) >> 8U);
                    ext_buf[ext_len + 1U] = (uint8_t)(ctx->client_groups[gi] & 0xFFU);
                    ext_len += 2U;
                }
            }
        } else {
        /* Supported Groups: X25519 + NIST P-256/P-384/P-521 (BoGo prefers X25519). */
#if NOXTLS_FEATURE_TLS_ECDHE_BRAINPOOL
            static const uint16_t brainpool_groups[] = {
#if NOXTLS_ECC_ENABLE_BP256R1
                TLS_NAMED_GROUP_BRAINPOOLP256R1,
#endif
#if NOXTLS_ECC_ENABLE_BP384R1
                TLS_NAMED_GROUP_BRAINPOOLP384R1,
#endif
#if NOXTLS_ECC_ENABLE_BP512R1
                TLS_NAMED_GROUP_BRAINPOOLP512R1,
#endif
                0U
            };
            const uint32_t brainpool_count = (uint32_t)(sizeof(brainpool_groups) / sizeof(brainpool_groups[0])) - 1U;
#else
            const uint32_t brainpool_count = 0U;
#endif
#if NOXTLS_FEATURE_X25519
            uint16_t group_list_len = (uint16_t)(8U + (2U * brainpool_count));
#else
            uint16_t group_list_len = (uint16_t)(6U + (2U * brainpool_count));
#endif
            uint16_t ext_data_len = (uint16_t)(2U + group_list_len);
            if((ext_len + 4U + (uint32_t)ext_data_len) <= ext_cap) {
                ext_buf[ext_len] = (uint8_t)(((uint32_t)TLS_EXTENSION_SUPPORTED_GROUPS >> 8U));
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)(TLS_EXTENSION_SUPPORTED_GROUPS & 0xFFU);
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)(((uint32_t)ext_data_len) >> 8U);
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)(ext_data_len & 0xFFU);
                ext_len += 1U;
                ext_buf[ext_len] = 0x00U;
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)group_list_len;
                ext_len += 1U;
#if NOXTLS_FEATURE_X25519
                ext_buf[ext_len] = (uint8_t)((uint32_t)(uint32_t)TLS_NAMED_GROUP_X25519 >> 8U);
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)((uint32_t)TLS_NAMED_GROUP_X25519 & 0xFFU);
                ext_len += 1U;
#endif
                ext_buf[ext_len] = (uint8_t)(((uint32_t)(uint32_t)TLS_NAMED_GROUP_SECP256R1 >> 8U) & 0xFFU);
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)((uint32_t)TLS_NAMED_GROUP_SECP256R1 & 0xFFU);
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)(((uint32_t)(uint32_t)TLS_NAMED_GROUP_SECP384R1 >> 8U) & 0xFFU);
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)((uint32_t)TLS_NAMED_GROUP_SECP384R1 & 0xFFU);
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)(((uint32_t)(uint32_t)TLS_NAMED_GROUP_SECP521R1 >> 8U) & 0xFFU);
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)((uint32_t)TLS_NAMED_GROUP_SECP521R1 & 0xFFU);
                ext_len += 1U;
#if NOXTLS_FEATURE_TLS_ECDHE_BRAINPOOL
                for(uint32_t bp = 0U; bp < brainpool_count; bp += 1U) {
                    ext_buf[ext_len] = 0x00U;
                    ext_buf[ext_len + 1U] = (uint8_t)brainpool_groups[bp];
                    ext_len += 2U;
                }
#endif
            }
        }

        /* EC Point Formats (uncompressed) */
        {
            uint16_t ext_data_len = 2U;
            if((ext_len + 4U + (uint32_t)ext_data_len) <= ext_cap) {
                ext_buf[ext_len] = (uint8_t)((uint32_t)(uint32_t)TLS_EXTENSION_EC_POINT_FORMATS >> 8U);
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)(TLS_EXTENSION_EC_POINT_FORMATS & 0xFFU);
                ext_len += 1U;
                ext_buf[ext_len] = 0x00U;
                ext_len += 1U;
                ext_buf[ext_len] = 0x02U;
                ext_len += 1U;
                ext_buf[ext_len] = 0x01U; /* list length */
                ext_len += 1U;
                ext_buf[ext_len] = 0x00U; /* uncompressed */
                ext_len += 1U;
            }
        }

        /* Signature Algorithms */
        {
            const uint16_t *sig_tab = tls12_client_sig_schemes;
            uint32_t sig_cnt = TLS12_CLIENT_SIG_SCHEME_COUNT;
            uint16_t sig_list_len;

            if((ctx->client_sig_algs != NULL) && (ctx->client_sig_algs_count > 0U)) {
                sig_tab = ctx->client_sig_algs;
                sig_cnt = ctx->client_sig_algs_count;
            }
            sig_list_len = (uint16_t)(sig_cnt * 2U);
#if NOXTLS_TLS_ALGORITHM_FILTER
            sig_list_len = 0U;
            for(uint32_t sa = 0U; sa < sig_cnt; sa += 1U) {
                if(noxtls_tls_signature_scheme_is_available(sig_tab[sa]) != 0) {
                    sig_list_len = (uint16_t)(sig_list_len + 2U);
                }
            }
#endif
            uint16_t ext_data_len = (uint16_t)(2U + sig_list_len);
            if((ext_len + 4U + (uint32_t)ext_data_len) <= ext_cap) {
                uint32_t si = 0U;
                ext_buf[ext_len] = (uint8_t)(((uint32_t)TLS_EXTENSION_SIGNATURE_ALGORITHMS >> 8U));
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)(TLS_EXTENSION_SIGNATURE_ALGORITHMS & 0xFFU);
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)(((uint32_t)ext_data_len) >> 8U);
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)(ext_data_len & 0xFFU);
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)(((uint32_t)sig_list_len) >> 8U);
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)(sig_list_len & 0xFFU);
                ext_len += 1U;
                /* Same table gates the ServerKeyExchange scheme (tls12_client_offered_sig_scheme). */
                for(si = 0U; si < sig_cnt; si += 1U) {
#if NOXTLS_TLS_ALGORITHM_FILTER
                    if(noxtls_tls_signature_scheme_is_available(sig_tab[si]) == 0) {
                        continue;
                    }
#endif
                    ext_buf[ext_len] = (uint8_t)((((uint32_t)sig_tab[si]) >> 8U) & 0xFFU);
                    ext_len += 1U;
                    ext_buf[ext_len] = (uint8_t)(((uint32_t)sig_tab[si]) & 0xFFU);
                    ext_len += 1U;
                }
            }
        }

        /* RFC 7250: server_certificate_type (client accepts RPK from server) */
        if(ctx->client_accept_server_rpk != 0U) {
            uint16_t ext_data_len = 3U;  /* 1 byte list length + 2 types */
            if((ext_len + 4U + (uint32_t)ext_data_len) <= ext_cap) {
                ext_buf[ext_len] = (uint8_t)(((uint32_t)TLS_EXTENSION_SERVER_CERTIFICATE_TYPE >> 8U));
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)(TLS_EXTENSION_SERVER_CERTIFICATE_TYPE & 0xFFU);
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)(((uint32_t)ext_data_len) >> 8U);
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)(ext_data_len & 0xFFU);
                ext_len += 1U;
                ext_buf[ext_len] = 2U; /* list length: RawPublicKey, X.509 */
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)TLS_CERT_TYPE_RAW_PUBLIC_KEY;
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)TLS_CERT_TYPE_X509;
                ext_len += 1U;
            }
        }
        /* RFC 7250: client_certificate_type (client can send RPK for client auth) */
        if(ctx->client_offer_client_rpk != 0U) {
            uint16_t ext_data_len = 3U;
            if((ext_len + 4U + (uint32_t)ext_data_len) <= ext_cap) {
                ext_buf[ext_len] = (uint8_t)(((uint32_t)TLS_EXTENSION_CLIENT_CERTIFICATE_TYPE >> 8U));
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)(TLS_EXTENSION_CLIENT_CERTIFICATE_TYPE & 0xFFU);
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)(((uint32_t)ext_data_len) >> 8U);
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)(ext_data_len & 0xFFU);
                ext_len += 1U;
                ext_buf[ext_len] = 2U;
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)TLS_CERT_TYPE_RAW_PUBLIC_KEY;
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)TLS_CERT_TYPE_X509;
                ext_len += 1U;
            }
        }
        /* RFC 6066: max_fragment_length (1=512, 2=1024, 3=2048, 4=4096) */
        if((ctx->max_fragment_length_code >= 1U) && (ctx->max_fragment_length_code <= 4U) &&
           ((ext_len + 4U + 1U) <= ext_cap)) {
            ext_buf[ext_len] = (uint8_t)(((uint32_t)(uint32_t)TLS_EXTENSION_MAX_FRAGMENT_LENGTH >> 8U) & 0xFFU);
            ext_len += 1U;
            ext_buf[ext_len] = (uint8_t)((uint32_t)TLS_EXTENSION_MAX_FRAGMENT_LENGTH & 0xFFU);
            ext_len += 1U;
            ext_buf[ext_len] = 0x00U;
            ext_len += 1U;
            ext_buf[ext_len] = 0x01U;
            ext_len += 1U;
            ext_buf[ext_len] = ctx->max_fragment_length_code;
            ext_len += 1U;
        }
#if NOXTLS_FEATURE_DTLS_SRTP
        ctx->srtp_profile = 0U;
        if(tls12_is_dtls(ctx) != 0) {
            ext_len += tls_srtp_write_offer(ctx->srtp_profiles, ctx->srtp_profile_count, &ext_buf[ext_len],
                                            (uint32_t)(ext_cap - ext_len));
        }
#endif
#if NOXTLS_FEATURE_TLS12_RECORD_SIZE_LIMIT
        ext_len += tls12_rsl_write_client_hello(ctx, &ext_buf[ext_len], (uint32_t)(ext_cap - ext_len));
#endif
        /* RFC 6066 status_request (OCSP stapling): status_type=ocsp, empty responder_id_list, empty request_extensions. */
        if((ctx->client_request_ocsp_status != 0U) && ((ext_len + 4U + 5U) <= ext_cap)) {
            ext_buf[ext_len] = (uint8_t)(((uint32_t)(uint32_t)TLS_EXTENSION_STATUS_REQUEST >> 8U) & 0xFFU);
            ext_len += 1U;
            ext_buf[ext_len] = (uint8_t)((uint32_t)TLS_EXTENSION_STATUS_REQUEST & 0xFFU);
            ext_len += 1U;
            ext_buf[ext_len] = 0x00U;
            ext_len += 1U;
            ext_buf[ext_len] = 0x05U;
            ext_len += 1U;
            ext_buf[ext_len] = 0x01U; /* status_type = ocsp */
            ext_len += 1U;
            ext_buf[ext_len] = 0x00U; /* responder_id_list length */
            ext_len += 1U;
            ext_buf[ext_len] = 0x00U;
            ext_len += 1U;
            ext_buf[ext_len] = 0x00U; /* request_extensions length */
            ext_len += 1U;
            ext_buf[ext_len] = 0x00U;
            ext_len += 1U;
        }
        /* RFC 7301: client ALPN list. */
        ctx->negotiated_alpn_len = 0U;
        if(ctx->server_alpn_count > 0U) {
            uint32_t alpn_written = noxtls_tls_app_write_client_alpn(
                (const uint8_t * const *)ctx->server_alpn_protocols, ctx->server_alpn_count,
                &ext_buf[ext_len], ext_cap - ext_len);
            if(alpn_written == 0U) {
                if(client_hello != ctx->handshake_workspace) {
                    NOXTLS_SECURE_FREE(client_hello, TLS_CLIENT_HELLO_DEFAULT_SIZE);
                }
                return NOXTLS_RETURN_INVALID_PARAM;
            }
            ext_len += alpn_written;
        }
        /* RFC 5077: session_ticket (empty to request a ticket, or cached ticket to resume). */
#if NOXTLS_FEATURE_TLS12_PSK
        /* PSK handshakes are never resumed: every connection proves the key again. */
        if(tls12_psk_configured(ctx) != 0) {
            ctx->client_offered_session_ticket = 0U;
        } else
#endif
        {
            uint16_t tlen = 0U;
            uint8_t ticket_buf[TLS12_TICKET_MAX_LEN];
            {
                noxtls_return_t ticket_rc = NOXTLS_RETURN_FAILED;
                (void)tls12_identity_set(&ctx->resumption_identity, &ctx->resumption_identity_len, NULL, 0U);
                ticket_rc = tls12_client_ticket_offer(ctx, ticket_buf, (uint16_t)sizeof(ticket_buf), &tlen);
                if((ticket_rc == NOXTLS_RETURN_SUCCESS) && (tlen > 0U)) {
                if((ext_len + 4U + (uint32_t)tlen) <= ext_cap) {
                    ext_buf[ext_len] = (uint8_t)(((uint32_t)TLS_EXTENSION_SESSION_TICKET >> 8U));
                    ext_len += 1U;
                    ext_buf[ext_len] = (uint8_t)(TLS_EXTENSION_SESSION_TICKET & 0xFFU);
                    ext_len += 1U;
                    ext_buf[ext_len] = (uint8_t)(((uint32_t)tlen) >> 8U);
                    ext_len += 1U;
                    ext_buf[ext_len] = (uint8_t)(tlen & 0xFFU);
                    ext_len += 1U;
                    (void)noxtls_copy_u8(&ext_buf[ext_len], (size_t)((size_t)tlen), ticket_buf, (size_t)((size_t)tlen));
                    ext_len += tlen;
                    ctx->client_offered_session_ticket = 1U;
                    (void)tls12_identity_set(&ctx->resumption_identity, &ctx->resumption_identity_len,
                                             ticket_buf, tlen);
                }
            } else if((ext_len + 4U) <= ext_cap) {
                ext_buf[ext_len] = (uint8_t)((uint32_t)(uint32_t)TLS_EXTENSION_SESSION_TICKET >> 8U);
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)(TLS_EXTENSION_SESSION_TICKET & 0xFFU);
                ext_len += 1U;
                ext_buf[ext_len] = 0x00U;
                ext_len += 1U;
                ext_buf[ext_len] = 0x00U;
                ext_len += 1U;
                ctx->client_offered_session_ticket = 1U;
            } else {
                 /* MISRA 15.7: no remaining alternative */
             }
            }
        }

#if NOXTLS_FEATURE_DTLS12_CID
        /* RFC 9146 3: offer connection_id with the CID the server is to send us. */
        if((tls12_is_dtls(ctx) != 0) && (ctx->renegotiation_in_progress == 0U)) {
            uint32_t cid_len = (uint32_t)ctx->base.own_connection_id_len;

            ctx->base.cid12_negotiated = 0U;
            ctx->base.peer_connection_id_len = 0U;
            if((ctx->base.cid12_enabled != 0U) && ((ext_len + 5U + cid_len) <= ext_cap)) {
                ext_buf[ext_len] = (uint8_t)((uint32_t)TLS_EXTENSION_CONNECTION_ID >> 8U);
                ext_buf[ext_len + 1U] = (uint8_t)(TLS_EXTENSION_CONNECTION_ID & 0xFFU);
                ext_buf[ext_len + 2U] = 0x00U;
                ext_buf[ext_len + 3U] = (uint8_t)(cid_len + 1U);
                ext_buf[ext_len + 4U] = (uint8_t)cid_len;
                noxtls_copy_u8(&ext_buf[ext_len + 5U], (size_t)(ext_cap - ext_len - 5U),
                               ctx->base.own_connection_id, (size_t)cid_len);
                ext_len += 5U + cid_len;
            }
        }
#endif

        /* RFC 6520: heartbeat extension */
        if((ctx->heartbeat_enabled != 0U) && ((ext_len + 4U + 1U) <= ext_cap)) {
            ext_buf[ext_len] = (uint8_t)(((uint32_t)(uint32_t)TLS_EXTENSION_HEARTBEAT >> 8U) & 0xFFU);
            ext_len += 1U;
            ext_buf[ext_len] = (uint8_t)((uint32_t)TLS_EXTENSION_HEARTBEAT & 0xFFU);
            ext_len += 1U;
            ext_buf[ext_len] = 0x00U;
            ext_len += 1U;
            ext_buf[ext_len] = 0x01U;
            ext_len += 1U;
            ext_buf[ext_len] = (uint8_t)TLS_HEARTBEAT_MODE_PEER_ALLOWED_TO_SEND;
            ext_len += 1U;
        }

        /* RFC 7627: extended_master_secret (empty extension_data); required security extension. */
        ctx->extended_master_secret_offered = 0U;
        if(ctx->client_offer_ems != 0U) {
            if((ext_len + 4U) > ext_cap) {
                if(client_hello != ctx->handshake_workspace) {
                    NOXTLS_SECURE_FREE(client_hello, TLS_CLIENT_HELLO_DEFAULT_SIZE);
                } else if(ctx->handshake_workspace != NULL) {
                    (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
                } else {
                    /* MISRA 15.7 */
                }
                return NOXTLS_RETURN_FAILED;
            }
            ext_buf[ext_len] = (uint8_t)(((uint32_t)TLS_EXTENSION_EXTENDED_MASTER_SECRET >> 8U) & 0xFFU);
            ext_len += 1U;
            ext_buf[ext_len] = (uint8_t)((uint32_t)TLS_EXTENSION_EXTENDED_MASTER_SECRET & 0xFFU);
            ext_len += 1U;
            ext_buf[ext_len] = 0x00U;
            ext_len += 1U;
            ext_buf[ext_len] = 0x00U;
            ext_len += 1U;
            ctx->extended_master_secret_offered = 1U;
        }

        /* RFC 5746: renegotiation_info (secure renegotiation); required security extension when renegotiating. */
        if(ctx->renegotiation_in_progress != 0U) {
            if((ctx->previous_verify_data_len == 0U) || ((1U + ctx->previous_verify_data_len) > 48U) ||
               ((ext_len + 4U + 1U + (uint32_t)ctx->previous_verify_data_len) > ext_cap)) {
                if(client_hello != ctx->handshake_workspace) {
                    NOXTLS_SECURE_FREE(client_hello, TLS_CLIENT_HELLO_DEFAULT_SIZE);
                } else if(ctx->handshake_workspace != NULL) {
                    (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
                } else {
                    /* MISRA 15.7 */
                }
                return NOXTLS_RETURN_FAILED;
            }
            {
                uint16_t ext_data_len = (uint16_t)(1U + (uint16_t)(ctx->previous_verify_data_len));
                ext_buf[ext_len] = (uint8_t)(((uint32_t)TLS_EXTENSION_RENEGOTIATION_INFO >> 8U));
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)(TLS_EXTENSION_RENEGOTIATION_INFO & 0xFFU);
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)(((uint32_t)ext_data_len) >> 8U);
                ext_len += 1U;
                ext_buf[ext_len] = (uint8_t)(ext_data_len & 0xFFU);
                ext_len += 1U;
                ext_buf[ext_len] = ctx->previous_verify_data_len;
                ext_len += 1U;
                (void)noxtls_copy_u8(&ext_buf[ext_len], (size_t)((size_t)ctx->previous_verify_data_len), ctx->previous_client_verify_data, (size_t)((size_t)ctx->previous_verify_data_len));
                ext_len += ctx->previous_verify_data_len;
            }
        }

#if NOXTLS_FEATURE_DTLS_ECJPAKE
        if(tls12_ecjpake_active(ctx) != 0) {
            /* draft-cragie-tls-ecjpake-01 section 7.2: the EC-JPAKE ClientHello carries
             * supported_groups (one curve), ec_point_formats and ecjpake_key_kp_pair only;
             * no session resumption is offered. */
            noxtls_return_t ecj_rc = tls12_ecjpake_write_client_hello_extensions(ctx, ext_buf,
                                                                                 TLS_CLIENT_HELLO_EXTENSIONS_TAIL,
                                                                                 &ext_len);
            ctx->client_offered_session_ticket = 0U;
            (void)tls12_identity_set(&ctx->resumption_identity, &ctx->resumption_identity_len, NULL, 0U);
            if(ecj_rc != NOXTLS_RETURN_SUCCESS) {
                if(client_hello != ctx->handshake_workspace) {
                    NOXTLS_SECURE_FREE(client_hello, TLS_CLIENT_HELLO_DEFAULT_SIZE);
                } else if(ctx->handshake_workspace != NULL) {
                    (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
                } else {
                    /* MISRA 15.7: no remaining alternative */
                }
                return ecj_rc;
            }
        }
#endif
        if(ext_len > 0U) {
            if((offset + 2U + ext_len) > TLS_CLIENT_HELLO_DEFAULT_SIZE) {
                if(client_hello != ctx->handshake_workspace) {
                    NOXTLS_SECURE_FREE(client_hello, TLS_CLIENT_HELLO_DEFAULT_SIZE);
                } else if(ctx->handshake_workspace != NULL) {
                    (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
                } else {
                    /* MISRA 15.7 */
                }
                return NOXTLS_RETURN_FAILED;
            }
            client_hello[offset] = (uint8_t)(((uint32_t)ext_len) >> 8U);
            offset += 1U;
            client_hello[offset] = (uint8_t)(ext_len & 0xFFU);
            offset += 1U;
            noxtls_move_u8(&client_hello[offset], (size_t)(TLS_CLIENT_HELLO_DEFAULT_SIZE - offset), ext_buf, (size_t)ext_len);
            offset += ext_len;
        }
    }
    
    /* Update handshake noxtls_message length (skip extensions for TLS 1.0/1.1) */
    uint32_t handshake_len = (uint32_t)(offset - 4U);
    client_hello[1] = (uint8_t)((((uint32_t)handshake_len) >> 16U) & 0xFFU);
    client_hello[2] = (uint8_t)((((uint32_t)handshake_len) >> 8U) & 0xFFU);
    client_hello[3] = (uint8_t)(handshake_len & 0xFFU);

    (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] client_hello: len=%u cipher_suites=%u sni=%s\n",
                          offset, num_cipher_suites,
                          (ctx->server_name != NULL) ? ctx->server_name : (const uint8_t *)"(none)");
    for(uint32_t i = 0U; i < offset; i += 1U) {
        (void)noxtls_debug_printf((const uint8_t *)"%02X", client_hello[i]);
        if((((i + 1U) & 15U) == 0U) || ((i + 1U) == offset)) {
            (void)noxtls_debug_printf((const uint8_t *)"\n");
        } else {
            (void)noxtls_debug_printf((const uint8_t *)" ");
        }
    }
    /*
     * Append to handshake messages (for Finished verify_data computation). DTLS: the first
     * ClientHello belongs to the transcript unless the server answers with a HelloVerifyRequest,
     * which resets the transcript (RFC 6347 4.2.6); a server without cookie exchange answers
     * the first ClientHello directly. The PRF hash is not known yet: run every hash an offered
     * suite or a CertificateVerify can need (narrowed at ServerHello).
     */
    {
        noxtls_return_t th_rc = tls12_transcript_begin(ctx, tls12_client_initial_transcript_mask(ctx, cipher_suites,
                                                                                               num_cipher_suites));
        if(th_rc != NOXTLS_RETURN_SUCCESS) {
            if(client_hello != ctx->handshake_workspace) {
                NOXTLS_SECURE_FREE(client_hello, TLS_CLIENT_HELLO_DEFAULT_SIZE);
            } else if(ctx->handshake_workspace != NULL) {
                (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
            } else {
                /* MISRA 15.7: no remaining alternative */
            }
            return th_rc;
        }
    }
    (void)tls12_transcript_add_tx(ctx, client_hello, offset);

    /* Send via record layer.
     * RFC / BoGo: initial ClientHello record version is TLS 1.0 (0x0301) for TLS. */
    {
        uint16_t saved_ver = (uint16_t)(ctx->base.base.version);
        noxtls_return_t rc = NOXTLS_RETURN_FAILED;
        if((tls12_is_dtls(ctx) == 0)) {
            ctx->base.base.version = TLS_VERSION_1_0;
        }
        rc = noxtls_tls_send_record(&ctx->base.base, TLS_RECORD_HANDSHAKE, client_hello, offset);
        ctx->base.base.version = saved_ver;
        if(rc == NOXTLS_RETURN_SUCCESS) {
            tls12_inc_send_seq(ctx);
            NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_HANDSHAKE, NOXSIGHT_SEVERITY_INFO,
                            NOXTLS_EVT_CLIENT_HELLO_SENT, num_cipher_suites, offset);
        }
        if(client_hello != ctx->handshake_workspace) {
            NOXTLS_SECURE_FREE(client_hello, TLS_CLIENT_HELLO_DEFAULT_SIZE);
        } else if(ctx->handshake_workspace != NULL) {
            (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
        } else {
            /* MISRA 15.7: no remaining alternative */
        }
        return rc;
    }
}

/**
 * @brief Client: populate ctx from ClientHello transcript (already sent) for TLS 1.3→1.2 downgrade resume.
 * @internal
 *
 * @param[in] ctx The TLS 1.2 context
 * @param[in] d D.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, NOXTLS_RETURN_NULL if the context is NULL, NOXTLS_RETURN_BAD_DATA if the data is NULL or the length is less than 4 + 2 + 32 + 1 + 2 + 1
 */
static noxtls_return_t tls12_client_apply_handshake_client_hello_transcript(tls12_context_t *ctx,
                                                                             const uint8_t *d, uint32_t len)
{
    uint32_t o = 0U;
    uint32_t hs_body = 0U;
    uint16_t cipher_list_len = 0U;
    uint8_t sid_len = 0U;
    uint8_t comp_len = 0U;
    tls_extension_t *ex = NULL;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if((d == NULL) || (len < (4U + 2U + 32U + 1U + 2U + 1U))) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(d[0] != TLS_HANDSHAKE_CLIENT_HELLO) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    hs_body = ((uint32_t)d[1] << 16U) | ((uint32_t)d[2] << 8U) | (uint32_t)d[3];
    if(((4U + hs_body) != len) || (hs_body < (2U + 32U + 1U + 2U + 1U))) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    o = 4U;
    ctx->client_hello_version = (uint16_t)(((uint16_t)d[o] << 8U) | (uint16_t)d[o + 1U]);
    o += 2U;
    (void)noxtls_copy_u8(ctx->client_random, (size_t)((size_t)TLS_RANDOM_SIZE), &d[o], (size_t)((size_t)TLS_RANDOM_SIZE));
    o += TLS_RANDOM_SIZE;
    sid_len = d[o];
    o += 1U;
    if((o + (uint32_t)sid_len + 2U) > len) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    o += sid_len;
    cipher_list_len = (uint16_t)(((uint16_t)d[o] << 8U) | (uint16_t)d[o + 1U]);
    o += 2U;
    if(((cipher_list_len & 1U) != 0U) || ((o + cipher_list_len + 1U) > len)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    o += cipher_list_len;
    comp_len = d[o];
    o += 1U;
    if((o + comp_len) > len) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    o += comp_len;

    (void)noxtls_tls_extensions_free(&ctx->client_extensions);
    (void)noxtls_secure_zero((&ctx->client_extensions), (size_t)(sizeof(ctx->client_extensions)));
    ctx->client_offered_ocsp_status = 0U;
    ctx->client_request_ocsp_status = 0U;
    ctx->client_offered_session_ticket = 0U;
    (void)tls12_identity_set(&ctx->resumption_identity, &ctx->resumption_identity_len, NULL, 0U);
    ctx->client_heartbeat_mode = 0U;
    ctx->extended_master_secret_offered = 0U;
    ctx->client_encrypt_then_mac_offered = 0U;
    if(o < len) {
        uint32_t ext_len = (uint32_t)(len - o);
        noxtls_return_t ext_rc = noxtls_tls_parse_extensions(&d[o], ext_len, &ctx->client_extensions);
        if(ext_rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_tls_extensions_free(&ctx->client_extensions);
            (void)noxtls_secure_zero((&ctx->client_extensions), (size_t)(sizeof(ctx->client_extensions)));
            return ext_rc;
        }
        if((noxtls_tls_find_extension(&ctx->client_extensions, TLS_EXTENSION_ENCRYPT_THEN_MAC, &ex) == NOXTLS_RETURN_SUCCESS) &&
           (ex != NULL) && (ex->length == 0U)) {
            ctx->client_encrypt_then_mac_offered = 1U;
        }
        if((noxtls_tls_find_extension(&ctx->client_extensions, TLS_EXTENSION_MAX_FRAGMENT_LENGTH, &ex) == NOXTLS_RETURN_SUCCESS) &&
           (ex != NULL) && (ex->data != NULL) && (ex->length == 1U) && (ex->data[0] >= 1U) && (ex->data[0] <= 4U)) {
            ctx->max_fragment_length_code = ex->data[0];
        }
        if((noxtls_tls_find_extension(&ctx->client_extensions, TLS_EXTENSION_STATUS_REQUEST, &ex) == NOXTLS_RETURN_SUCCESS) &&
           (ex != NULL) && (ex->data != NULL) && (ex->length >= 5U) && (ex->data[0] == 0x01U)) {
            ctx->client_offered_ocsp_status = 1U;
        }
        ctx->client_request_ocsp_status = ctx->client_offered_ocsp_status;
        if(noxtls_tls_find_extension(&ctx->client_extensions, TLS_EXTENSION_SESSION_TICKET, &ex) ==
           NOXTLS_RETURN_SUCCESS) {
            /* Present in TLS 1.3 ClientHello for RFC 5077 after 1.3→1.2 downgrade. */
            ctx->client_offered_session_ticket = 1U;
            if((ex != NULL) && (ex->data != NULL) && (ex->length > 0U)) {
                /* Resumption requires the ticket this ClientHello actually offered. */
                (void)tls12_identity_set(&ctx->resumption_identity, &ctx->resumption_identity_len,
                                         ex->data, (uint16_t)ex->length);
#if NOXTLS_FEATURE_THREADING
                ctx->offered_valid = 0U;
                NOXTLS_TLS12_CACHE_LOCK();
                if(tls12_client_session_was_offered_locked(ctx) != 0) {
                    tls12_client_session_snapshot_locked(ctx);
                }
                NOXTLS_TLS12_CACHE_UNLOCK();
#endif
            }
        }
        if(noxtls_tls_find_extension(&ctx->client_extensions, TLS_EXTENSION_EXTENDED_MASTER_SECRET, &ex) ==
           NOXTLS_RETURN_SUCCESS) {
            ctx->extended_master_secret_offered = 1U;
        }
        if((noxtls_tls_find_extension(&ctx->client_extensions, TLS_EXTENSION_HEARTBEAT, &ex) == NOXTLS_RETURN_SUCCESS) &&
           (ex != NULL) && (ex->length == 1U) && (ex->data != NULL) &&
           ((ex->data[0] == TLS_HEARTBEAT_MODE_PEER_ALLOWED_TO_SEND) ||
            (ex->data[0] == TLS_HEARTBEAT_MODE_PEER_NOT_ALLOWED_TO_SEND))) {
            ctx->heartbeat_enabled = 1U;
            ctx->client_heartbeat_mode = ex->data[0];
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Client (TLS 1.3 to 1.2 downgrade): 1 when the cipher suite of ServerHello @p sh is in the cipher_suites list of the ClientHello @p ch that was sent, else 0.
 * @internal
 *
 * The TLS 1.3 ClientHello carries its own TLS 1.2 suite list; noxtls_tls12_recv_server_hello()
 * additionally requires the suite to be one this build offers for TLS 1.2.
 *
 * @param[in] ch ClientHello.
 * @param[in] ch_len ClientHello length.
 * @param[in] sh ServerHello.
 * @param[in] sh_len ServerHello length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_downgrade_suite_was_offered(const uint8_t *ch, uint32_t ch_len,
                                             const uint8_t *sh, uint32_t sh_len)
{
    /* Both messages: type(1) length(3) version(2) random(32) session_id<0..32> ... */
    uint32_t o = 4U + 2U + TLS_RANDOM_SIZE;
    uint32_t list_len = 0U;
    uint32_t i = 0U;
    uint16_t suite = 0U;
    int offered = 0;

    if(sh_len > o) {
        o += 1U + (uint32_t)sh[o];
        if((o + 2U) <= sh_len) {
            suite = (uint16_t)(((uint16_t)sh[o] << 8U) | (uint16_t)sh[o + 1U]);
        }
    }
    o = 4U + 2U + TLS_RANDOM_SIZE;
    if((suite != 0U) && (ch_len > o)) {
        o += 1U + (uint32_t)ch[o];
        if((o + 2U) <= ch_len) {
            list_len = ((uint32_t)ch[o] << 8U) | (uint32_t)ch[o + 1U];
            o += 2U;
        }
        if((o + list_len) > ch_len) {
            list_len = 0U;
        }
    }
    for(i = 0U; (i + 1U) < list_len; i += 2U) {
        if((uint16_t)(((uint16_t)ch[o + i] << 8U) | (uint16_t)ch[o + i + 1U]) == suite) {
            offered = 1;
            break;
        }
    }
    return offered;
}

/**
 * @brief Client: continue TLS 1.2 handshake after sending a TLS 1.3 ClientHello and receiving a TLS 1.2 ServerHello.
 *
 * Takes ownership of \p client_hello_transcript and \p server_hello_handshake (malloc'd buffers) on success.
 * On failure, both buffers are freed.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in,out] client_hello_transcript Client hello transcript.
 * @param[in] client_hello_transcript_len Client hello transcript length.
 * @param[in,out] server_hello_handshake Server hello handshake.
 * @param[in] server_hello_handshake_len Server hello handshake length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_client_resume_from_tls13_downgrade(tls12_context_t *ctx,
                                                                uint8_t *client_hello_transcript,
                                                                uint32_t client_hello_transcript_len,
                                                                uint8_t *server_hello_handshake,
                                                                uint32_t server_hello_handshake_len)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        if(client_hello_transcript != NULL) {
            (void)noxtls_free(client_hello_transcript);
        }
        if(server_hello_handshake != NULL) {
            (void)noxtls_free(server_hello_handshake);
        }
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->base.base.role != TLS_ROLE_CLIENT) {
        if(client_hello_transcript != NULL) {
            (void)noxtls_free(client_hello_transcript);
        }
        if(server_hello_handshake != NULL) {
            (void)noxtls_free(server_hello_handshake);
        }
        return NOXTLS_RETURN_FAILED;
    }
    if((client_hello_transcript == NULL) || (client_hello_transcript_len < 4U) ||
       (server_hello_handshake == NULL) || (server_hello_handshake_len < 4U)) {
        if(client_hello_transcript != NULL) {
            (void)noxtls_free(client_hello_transcript);
        }
        if(server_hello_handshake != NULL) {
            (void)noxtls_free(server_hello_handshake);
        }
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    tls12_client_trust_fingerprint(ctx);
#if NOXTLS_FEATURE_TLS12_RECORD_SIZE_LIMIT
    tls12_rsl_note_offered(ctx, client_hello_transcript, client_hello_transcript_len);
#endif
    /* RFC 8446 4.1.3: a TLS 1.3-capable client downgrading to TLS 1.2 MUST reject any
     * ServerHello whose server_random ends with the downgrade sentinel "DOWNGRD\x01" or "DOWNGRD\x00". */
    if(server_hello_handshake_len >= 38U) {
        static const uint8_t s_downgrd_tls12[8] = { 0x44U, 0x4FU, 0x57U, 0x4EU, 0x47U, 0x52U, 0x44U, 0x01U };
        static const uint8_t s_downgrd_tls11[8] = { 0x44U, 0x4FU, 0x57U, 0x4EU, 0x47U, 0x52U, 0x44U, 0x00U };
        const uint8_t *sr_tail = &server_hello_handshake[30U]; /* 4B header + 2B version + 24B random prefix */
        int downgrade_seen = (noxtls_ct_equal(sr_tail, s_downgrd_tls12, 8U) != 0) ? 1 : 0;
        if(downgrade_seen == 0) {
            downgrade_seen = (noxtls_ct_equal(sr_tail, s_downgrd_tls11, 8U) != 0) ? 1 : 0;
        }
        if(downgrade_seen != 0) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_ILLEGAL_PARAMETER);
            (void)noxtls_free(client_hello_transcript);
            (void)noxtls_free(server_hello_handshake);
            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        }
    }
    /* RFC 5246 7.4.1.3: the server must select a suite from this ClientHello. */
    if(tls12_downgrade_suite_was_offered(client_hello_transcript, client_hello_transcript_len,
                                         server_hello_handshake, server_hello_handshake_len) == 0) {
        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_ILLEGAL_PARAMETER);
        (void)noxtls_free(client_hello_transcript);
        (void)noxtls_free(server_hello_handshake);
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }

    if(ctx->client_pending_record != NULL) {
        (void)noxtls_free(ctx->client_pending_record);
        ctx->client_pending_record = NULL;
        ctx->client_pending_record_len = 0U;
        ctx->client_pending_record_type = 0U;
    }
    if(ctx->handshake_rx_buffer != NULL) {
        (void)noxtls_free(ctx->handshake_rx_buffer);
        ctx->handshake_rx_buffer = NULL;
        ctx->handshake_rx_buffer_len = 0U;
    }
    tls12_transcript_free(ctx);

    if(ctx->base.base.pending_server_hello != NULL) {
        (void)noxtls_free(ctx->base.base.pending_server_hello);
        ctx->base.base.pending_server_hello = NULL;
        ctx->base.base.pending_server_hello_len = 0U;
    }
    ctx->base.base.pending_server_hello = server_hello_handshake;
    ctx->base.base.pending_server_hello_len = server_hello_handshake_len;

    /* One ClientHello record was already sent on the wire. */
    ctx->client_seq_num = 1U;
    ctx->server_seq_num = 0U;

    rc = tls12_client_apply_handshake_client_hello_transcript(ctx, client_hello_transcript, client_hello_transcript_len);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        /* The ClientHello already sent starts the transcript; its buffer is not kept. */
        if((ctx->client_cipher_suites != NULL) && (ctx->client_cipher_suites_count > 0U)) {
            rc = tls12_transcript_begin(ctx, tls12_client_initial_transcript_mask(ctx, ctx->client_cipher_suites,
                ctx->client_cipher_suites_count));
        } else {
            rc = tls12_transcript_begin(ctx, tls12_client_initial_transcript_mask(ctx, tls12_client_suites_12,
                (uint32_t)(sizeof(tls12_client_suites_12) / sizeof(tls12_client_suites_12[0]))));
        }
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = tls12_transcript_update(ctx, client_hello_transcript, client_hello_transcript_len);
    }
    noxtls_secure_zero(client_hello_transcript, (size_t)client_hello_transcript_len);
    (void)noxtls_free(client_hello_transcript);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        tls12_transcript_free(ctx);
        if(ctx->base.base.pending_server_hello != NULL) {
            (void)noxtls_free(ctx->base.base.pending_server_hello);
            ctx->base.base.pending_server_hello = NULL;
            ctx->base.base.pending_server_hello_len = 0U;
        }
        (void)noxtls_tls_extensions_free(&ctx->client_extensions);
        (void)noxtls_secure_zero((&ctx->client_extensions), (size_t)(sizeof(ctx->client_extensions)));
        return rc;
    }

    ctx->base.base.state = TLS_STATE_HANDSHAKING;
    NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_START);

    if(ctx->base.base.io_mode == TLS_IO_MODE_NON_BLOCKING) {
        /*
         * Caller-polled transport: continue in the resumable client state machine from the
         * ServerHello step (the ServerHello is taken from pending_server_hello), so that a
         * WANT_READ / WANT_WRITE can be resumed later with noxtls_tls12_connect_poll().
         */
        ctx->client_handshake_step = (uint8_t)TLS12_CLIENT_POLL_RECV_SH;
        return noxtls_tls12_connect_poll(ctx);
    }

    NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_RECV_SH);
    rc = noxtls_tls12_recv_server_hello(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_RECV_SH, rc);
        return rc;
    }
    NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_RECV_SH, rc);

    {
        int did_abbr = 0;
        rc = tls12_client_maybe_abbreviated_after_sh(ctx, &did_abbr);
        if(did_abbr != 0) {
            if(rc != NOXTLS_RETURN_SUCCESS) {
                tls12_pending_clear(ctx);
            }
            return rc;
        }
        if((rc != NOXTLS_RETURN_FAILED) && (rc != NOXTLS_RETURN_SUCCESS)) {
            tls12_pending_clear(ctx);
            return rc;
        }
    }

    NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_VERIFY_CERT);
    rc = noxtls_tls12_recv_certificate(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_VERIFY_CERT, rc);
        return rc;
    }
    NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_VERIFY_CERT, rc);

    if(tls12_cipher_suite_needs_server_key_exchange(ctx->cipher_suite) != 0) {
        rc = noxtls_tls12_recv_server_key_exchange(ctx);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }

    rc = tls12_client_recv_optional_certificate_request(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    rc = noxtls_tls12_recv_server_hello_done(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    if(ctx->client_auth_requested != 0U) {
        rc = tls12_client_send_certificate(ctx);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }

    rc = noxtls_tls12_send_client_key_exchange(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_KEY_SCHEDULE);
    if(ctx->dhe_ctx != NULL) {
        tls_dhe_context_t *dhe_ctx = (tls_dhe_context_t*)ctx->dhe_ctx;
        rc = tls12_compute_master_secret(ctx, dhe_ctx->premaster_secret, dhe_ctx->premaster_secret_len);
    } else {
        rc = tls12_compute_master_secret(ctx, ctx->premaster_secret, ctx->premaster_secret_len);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_KEY_SCHEDULE, rc);
        return rc;
    }
    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_KEYSCHED, NOXSIGHT_SEVERITY_DEBUG,
                    NOXTLS_EVT_KEY_SCHEDULE_STAGE, 1U, ctx->cipher_suite);

    rc = tls12_derive_keys(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_KEY_SCHEDULE, rc);
        return rc;
    }
    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_KEYSCHED, NOXSIGHT_SEVERITY_DEBUG,
                    NOXTLS_EVT_KEY_SCHEDULE_STAGE, 2U, ctx->cipher_suite);
    NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_KEY_SCHEDULE, rc);

    if((ctx->client_auth_requested != 0U) &&
       (ctx->own_client_cert != NULL) && (ctx->own_client_cert_len > 0U)) {
        rc = tls12_client_send_certificate_verify(ctx);
#if NOXTLS_FEATURE_ASYNC_PRIVATE_KEY
        if(rc == NOXTLS_RETURN_WANT_ASYNC) {
            return tls12_async_suspend(ctx, &ctx->client_handshake_step,
                                       (uint8_t)TLS12_CLIENT_POLL_SEND_CERTIFICATE_VERIFY);
        }
#endif
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }

    NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_SEND_FINISHED);
    rc = noxtls_tls12_send_change_cipher_spec(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_SEND_FINISHED, rc);
        return rc;
    }

    rc = noxtls_tls12_send_finished(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_SEND_FINISHED, rc);
        return rc;
    }
    NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_SEND_FINISHED, rc);

    NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_RECV_FINISHED);
    rc = noxtls_tls12_recv_change_cipher_spec(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_RECV_FINISHED, rc);
        return rc;
    }

    rc = noxtls_tls12_recv_finished(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_RECV_FINISHED, rc);
        return rc;
    }
    NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_RECV_FINISHED, rc);

    ctx->base.base.state = TLS_STATE_CONNECTED;
    tls12_handshake_done_release(ctx);
#if NOXTLS_FEATURE_DTLS
    noxtls_dtls_mark_validated(&ctx->base);
#endif
    NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_CONNECTED);

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief TLS 1.2 Client: Receive Server Hello
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_recv_server_hello(tls12_context_t *ctx)
{
    tls_record_t record;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint16_t server_version = 0U;
    
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    while (1 != 0) {
        (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_server_hello: Starting...\n");
        /* After a TLS 1.3 to 1.2 downgrade the message is already kept in the context. */
        rc = tls12_recv_record(ctx, &record);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
#if NOXTLS_FEATURE_DTLS
        if((record.type != TLS_RECORD_HANDSHAKE) && (tls12_is_dtls(ctx) != 0)) {
            /*
             * RFC 6347 4.1.2.7: an unprotected record that is not the expected handshake
             * message (an early ChangeCipherSpec after a lost ServerHello, or a forged
             * epoch-0 record) is discarded; retransmission recovers the lost message.
             */
            (void)noxtls_free(record.data);
            continue;
        }
#endif /* NOXTLS_FEATURE_DTLS */
        if((record.data == NULL) || (record.length < 1U)) {
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_FAILED;
        }
        (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_server_hello: Record received - type=%u, length=%u\n",
                              record.type, record.length);
    
        /*
         * RFC 6347 4.2.1: HelloVerifyRequest { server_version, cookie<0..2^8-1> }. It is shorter
         * than any ServerHello (a 20-byte cookie gives 27 bytes), so it is recognised first.
         */
#if NOXTLS_FEATURE_DTLS
        if((record.type == TLS_RECORD_HANDSHAKE) && (tls12_is_dtls(ctx) != 0) &&
           (record.data[0] == DTLS_HANDSHAKE_HELLO_VERIFY_REQUEST)) {
            uint32_t hvr_offset = 4U;
            uint8_t cookie_len = 0U;
            uint32_t hvr_body = 0U;
            if(record.length < 7U) {
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_FAILED;
            }
            hvr_body = ((uint32_t)record.data[1] << 16U) | ((uint32_t)record.data[2] << 8U) | (uint32_t)record.data[3];
            hvr_offset += 2U; /* server_version */
            cookie_len = record.data[hvr_offset];
            hvr_offset += 1U;
            if(((4U + hvr_body) != record.length) || ((hvr_offset + cookie_len) != record.length) ||
               (cookie_len == 0U) || ((size_t)(cookie_len) > sizeof(ctx->base.cookie))) {
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_FAILED;
            }
            (void)noxtls_copy_u8(ctx->base.cookie, (size_t)((size_t)cookie_len), &record.data[hvr_offset], (size_t)((size_t)cookie_len));
            ctx->base.cookie_len = cookie_len;
            (void)noxtls_free(record.data);
            /* RFC 6347 4.2.6: the first ClientHello and the HelloVerifyRequest are not hashed:
             * the cookie-bearing ClientHello starts a new transcript. */
            tls12_transcript_free(ctx);

            /* Re-send ClientHello with cookie and wait for ServerHello */
            rc = noxtls_tls12_send_client_hello(ctx);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                return rc;
            }
            continue; /* retry after HelloVerifyRequest */
        }
#endif /* NOXTLS_FEATURE_DTLS */

        if((record.type != TLS_RECORD_HANDSHAKE) || (record.length < 38U)) {
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_FAILED;
        }

        if(record.data[0] != TLS_HANDSHAKE_SERVER_HELLO) {
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_FAILED;
        }
        tls12_inc_recv_seq(ctx);
    
    /* Parse Server Hello (after 4-byte handshake header) */
    if(record.length < (4U + 2U + 32U + 1U + 2U + 1U)) {
        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_BAD_DATA;
    }
    {
        uint32_t sh_body_len = ((uint32_t)record.data[1] << 16U) |
                               ((uint32_t)record.data[2] << 8U) |
                               (uint32_t)record.data[3];
        if((4U + sh_body_len) != record.length) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_BAD_DATA;
        }
    }
    uint32_t offset = 4U;
    /* Version (2 bytes) */
    server_version = (uint16_t)((uint16_t)(((uint16_t)record.data[offset] << 8U) | (uint16_t)record.data[offset + 1U]));
    /*
     * The client offers exactly one version (ctx->base.base.version: TLS 1.0, 1.1 or 1.2;
     * DTLS 1.2 on the wire for DTLS). Accept only that version: anything else is either
     * outside the configured range or a downgrade the client did not allow.
     */
    {
        uint16_t expected_version = (uint16_t)((tls12_is_dtls(ctx) != 0) ? (uint16_t)DTLS_VERSION_1_2
                                                                          : (uint16_t)ctx->base.base.version);
        if((server_version != expected_version) ||
           ((tls12_is_dtls(ctx) == 0) && (server_version != TLS_VERSION_1_0) &&
            (server_version != TLS_VERSION_1_1) && (server_version != TLS_VERSION_1_2))) {
            if(ctx->base.base.send_callback != NULL) {
                (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_PROTOCOL_VERSION);
            }
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_FAILED;
        }
    }
    offset += 2U;
    /* Random (32 bytes) */
    (void)noxtls_copy_u8(ctx->server_random, (size_t)((size_t)TLS_RANDOM_SIZE), &record.data[offset], (size_t)((size_t)TLS_RANDOM_SIZE));
    offset += TLS_RANDOM_SIZE;
    /*
     * RFC 8446 §4.1.3: TLS 1.3 clients that receive a TLS 1.2-or-below ServerHello
     * MUST abort if ServerHello.random ends with a downgrade canary. A TLS 1.3-capable
     * server that still negotiates <=1.2 sets the canary; seeing it means a downgrade.
     * A TLS-1.2-only peer does not set the canary — that handshake is allowed.
     */
    if((tls12_is_dtls(ctx) == 0) && (ctx->rfc8446_tls13_downgrade_sh_random != 0U)) {
        static const uint8_t tls13_downgrade_tls12_suffix[8] = {
            0x44U, 0x4FU, 0x57U, 0x4EU, 0x47U, 0x52U, 0x44U, 0x01U
        };
        static const uint8_t tls13_downgrade_pre_tls12_suffix[8] = {
            0x44U, 0x4FU, 0x57U, 0x4EU, 0x47U, 0x52U, 0x44U, 0x00U
        };
        int downgrade_seen = (noxtls_ct_memcmp(&ctx->server_random[24], tls13_downgrade_tls12_suffix, (size_t)((size_t)8)) == 0) ? 1 : 0;
        if(downgrade_seen == 0) {
            downgrade_seen = (noxtls_ct_memcmp(&ctx->server_random[24], tls13_downgrade_pre_tls12_suffix, (size_t)((size_t)8)) == 0) ? 1 : 0;
        }
        if(downgrade_seen != 0) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_ILLEGAL_PARAMETER);
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        }
    }
    /* Session ID */
    uint8_t session_id_len = record.data[offset];
    offset += 1U;
    if(((offset + session_id_len) > record.length) || (session_id_len > TLS_SESSION_ID_MAX_LEN)) {
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_FAILED;
    }
    ctx->server_session_id_len = session_id_len;
    if(session_id_len > 0U) {
        (void)noxtls_copy_u8(ctx->server_session_id, (size_t)((size_t)session_id_len), &record.data[offset], (size_t)((size_t)session_id_len));
    }
    offset += session_id_len;
    /* Cipher suite (2 bytes) */
    if((offset + 2U) > record.length) {
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_FAILED;
    }
    ctx->cipher_suite = (uint16_t)(((uint16_t)record.data[offset] << 8U) | (uint16_t)record.data[offset + 1U]);
    {
        const uint16_t *offered = (ctx->base.base.version <= TLS_VERSION_1_1) ? tls12_client_suites_10_11 : tls12_client_suites_12;
        uint32_t offered_count = (uint32_t)((ctx->base.base.version <= TLS_VERSION_1_1)
            ? (uint32_t)(sizeof(tls12_client_suites_10_11) / sizeof(tls12_client_suites_10_11[0U]))
            : (uint32_t)(sizeof(tls12_client_suites_12) / sizeof(tls12_client_suites_12[0U])));
        uint32_t i = 0U;
        uint8_t found = 0U;

        if((ctx->client_cipher_suites != NULL) && (ctx->client_cipher_suites_count > 0U)) {
            offered = ctx->client_cipher_suites;
            offered_count = ctx->client_cipher_suites_count;
        }
#if NOXTLS_FEATURE_TLS12_PSK
         else if((ctx->base.base.version > TLS_VERSION_1_1) && (tls12_psk_configured(ctx) != 0)) {
            offered_count = tls12_psk_offer(ctx, &offered);
        } else {
            /* MISRA 15.7: certificate suites */
        }
#endif
        /* The selected suite must be one this ClientHello offered (same table as send_client_hello). */
        for(i = 0U; i < offered_count; i += 1U) {
            if(ctx->cipher_suite == offered[i]) {
                found = 1U;
                break;
            }
        }
        /* A suite this build's record layer cannot protect is not accepted. */
        if((found != 0U) && (tls12_suite_record_capable(ctx->cipher_suite) == 0)) {
            found = 0U;
        }
#if NOXTLS_TLS_ALGORITHM_FILTER
        /* A suite whose algorithms are compiled out was not offered. */
        if((found != 0U) && (noxtls_tls_cipher_suite_is_available(ctx->cipher_suite) == 0)) {
            found = 0U;
        }
#endif
#if NOXTLS_FEATURE_TLS12_PSK
        /* An application list may name PSK suites; they need a configured key. */
        if((found != 0U) && (tls12_psk_kx(ctx->cipher_suite) != TLS12_PSK_KX_NONE) &&
           (tls12_psk_configured(ctx) == 0)) {
            found = 0U;
        }
#endif
#if NOXTLS_FEATURE_DTLS_ECJPAKE
        if(tls12_ecjpake_active(ctx) != 0) {
            /* The EC-JPAKE ClientHello offered exactly one suite. */
            found = (ctx->cipher_suite == TLS_CIPHER_SUITE_ECJPAKE_WITH_AES_128_CCM_8) ? 1U : 0U;
        }
#endif
        /* Optional application allowlist further restricts what the client accepts. */
        if((found != 0U) && (ctx->server_cipher_suites != NULL) && (ctx->server_cipher_suites_count > 0U)) {
            found = 0U;
            for(i = 0U; i < ctx->server_cipher_suites_count; i += 1U) {
                if(ctx->cipher_suite == ctx->server_cipher_suites[i]) {
                    found = 1U;
                    break;
                }
            }
        }
        if(found == 0U) {
            /* RFC 5246 7.4.1.3: a suite the client did not offer is illegal_parameter. */
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_ILLEGAL_PARAMETER);
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        }
    }
    ctx->use_encrypt_then_mac = 0U;
    ctx->extended_master_secret_negotiated = 0U;
    ctx->heartbeat_negotiated = 0U;
    ctx->heartbeat_peer_mode = 0U;
    ctx->status_request_negotiated = 0U;
    ctx->client_certificate_status_pending = 0U;
    ctx->session_ticket_negotiated = 0U;
    ctx->new_session_ticket_received = 0U;
    if(ctx->peer_ocsp_response != NULL) {
        (void)noxtls_free(ctx->peer_ocsp_response);
        ctx->peer_ocsp_response = NULL;
        ctx->peer_ocsp_response_len = 0U;
    }
    if(ctx->peer_ocsp_issuer_cert != NULL) {
        (void)noxtls_free(ctx->peer_ocsp_issuer_cert);
        ctx->peer_ocsp_issuer_cert = NULL;
        ctx->peer_ocsp_issuer_cert_len = 0U;
    }
    offset += 2U;
    /* Compression method (1 byte) */
    if((offset + 1U) > record.length) {
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_FAILED;
    }
    if(record.data[offset] != 0U) {
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_FAILED;
    }
    offset += 1U;
#if NOXTLS_FEATURE_DTLS_ECJPAKE
    noxtls_return_t ecjpake_rc = NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    /* Strict ServerHello extension parsing (RFC 5246 §7.4.1.4 / RFC 5746 / RFC 6066 / RFC 7366 / RFC 7250). */
    {
        int server_ri_seen = 0;
        /* RFC 7250: X.509 unless this ServerHello selects otherwise. */
        ctx->server_certificate_type = TLS_CERT_TYPE_X509;
        ctx->client_certificate_type = TLS_CERT_TYPE_X509;
        if(offset < record.length) {
            uint16_t ext_len = 0U;
            uint32_t ext_end = 0U;
            int server_etm_seen = 0;
            int server_heartbeat_seen = 0;
            uint16_t seen_exts[32];
            uint32_t seen_ext_count = 0U;

            if((offset + 2U) > record.length) {
                (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_BAD_DATA;
            }
            ext_len = (uint16_t)(((uint16_t)record.data[offset] << 8U) | (uint16_t)record.data[offset + 1U]);
            offset += 2U;
            if((offset + ext_len) != record.length) {
                (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_BAD_DATA;
            }
            ext_end = (uint32_t)(offset + ext_len);
            while(offset < ext_end) {
                uint16_t etype = 0U;
                uint16_t elen = 0U;
                uint32_t si = 0U;

                if((offset + 4U) > ext_end) {
                    (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                    (void)noxtls_free(record.data);
                    return NOXTLS_RETURN_BAD_DATA;
                }
                etype = (uint16_t)(((uint16_t)record.data[offset] << 8U) | (uint16_t)record.data[offset + 1U]);
                elen  = (uint16_t)(((uint16_t)record.data[offset + 2U] << 8U) | (uint16_t)record.data[offset + 3U]);
                offset += 4U;
                if((offset + elen) > ext_end) {
                    (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                    (void)noxtls_free(record.data);
                    return NOXTLS_RETURN_BAD_DATA;
                }
                /* RFC 5246 §7.4.1.4: duplicate extension types are forbidden. */
                for(si = 0U; si < seen_ext_count; si += 1U) {
                    if(seen_exts[si] == etype) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_BAD_DATA;
                    }
                }
                if(seen_ext_count >= 32U) {
                    (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                    (void)noxtls_free(record.data);
                    return NOXTLS_RETURN_BAD_DATA;
                }
                seen_exts[seen_ext_count] = etype;
                seen_ext_count += 1U;

                if(etype == TLS_EXTENSION_SERVER_CERTIFICATE_TYPE) {
                    if(ctx->client_accept_server_rpk == 0U) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNSUPPORTED_EXTENSION);
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_NOT_SUPPORTED;
                    }
                    if(elen != 1U) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_BAD_DATA;
                    }
                    if((record.data[offset] != TLS_CERT_TYPE_RAW_PUBLIC_KEY) && (record.data[offset] != TLS_CERT_TYPE_X509)) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNSUPPORTED_EXTENSION);
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_NOT_SUPPORTED;
                    }
                    ctx->server_certificate_type = record.data[offset];
                } else if(etype == TLS_EXTENSION_CLIENT_CERTIFICATE_TYPE) {
                    if(ctx->client_offer_client_rpk == 0U) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNSUPPORTED_EXTENSION);
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_NOT_SUPPORTED;
                    }
                    if(elen != 1U) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_BAD_DATA;
                    }
                    if((record.data[offset] != TLS_CERT_TYPE_RAW_PUBLIC_KEY) && (record.data[offset] != TLS_CERT_TYPE_X509)) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNSUPPORTED_EXTENSION);
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_NOT_SUPPORTED;
                    }
                    ctx->client_certificate_type = record.data[offset];
                } else if(etype == TLS_EXTENSION_ENCRYPT_THEN_MAC) {
                    if(elen != 0U) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_BAD_DATA;
                    }
                    if(ctx->client_encrypt_then_mac_offered == 0U) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNSUPPORTED_EXTENSION);
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_NOT_SUPPORTED;
                    }
                    if(tls12_suite_supports_encrypt_then_mac(ctx->cipher_suite) == 0) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_ILLEGAL_PARAMETER);
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
                    }
                    server_etm_seen = 1;
                } else if(etype == TLS_EXTENSION_RENEGOTIATION_INFO) {
                    /* RFC 5746 3.4 / 3.5: on the initial handshake renegotiated_connection
                     * must be empty; on a renegotiation it must be client_verify_data ||
                     * server_verify_data of the previous handshake. */
                    int ri_ok = 0;
                    if(ctx->renegotiation_in_progress == 0U) {
                        ri_ok = ((elen == 1U) && (record.data[offset] == 0U)) ? 1 : 0;
                    } else {
                        uint32_t vlen = (uint32_t)ctx->previous_verify_data_len;
                        if((vlen > 0U) && ((uint32_t)elen == (1U + (2U * vlen))) &&
                           ((uint32_t)record.data[offset] == (2U * vlen))) {
                            if(noxtls_ct_memcmp(&record.data[offset + 1U], ctx->previous_client_verify_data, (size_t)vlen) == 0) {
                                if(noxtls_ct_memcmp(&record.data[offset + 1U + vlen], ctx->previous_server_verify_data, (size_t)vlen) == 0) {
                                    ri_ok = 1;
                                }
                            }
                        }
                    }
                    if(ri_ok == 0) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_HANDSHAKE_FAILURE);
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_FAILED;
                    }
                    server_ri_seen = 1;
                } else if(etype == TLS_EXTENSION_EXTENDED_MASTER_SECRET) {
                    if(elen != 0U) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_BAD_DATA;
                    }
                    if(ctx->extended_master_secret_offered == 0U) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNSUPPORTED_EXTENSION);
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_NOT_SUPPORTED;
                    }
                    ctx->extended_master_secret_negotiated = 1U;
                } else if(etype == TLS_EXTENSION_SESSION_TICKET) {
                    if(elen != 0U) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_BAD_DATA;
                    }
                    if(ctx->client_offered_session_ticket == 0U) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNSUPPORTED_EXTENSION);
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_NOT_SUPPORTED;
                    }
                    ctx->session_ticket_negotiated = 1U;
#if NOXTLS_FEATURE_TLS12_RECORD_SIZE_LIMIT
                } else if(etype == TLS_EXTENSION_RECORD_SIZE_LIMIT) {
                    noxtls_return_t rsl_rc = NOXTLS_RETURN_NOT_SUPPORTED;
                    uint8_t rsl_alert = TLS_ALERT_UNSUPPORTED_EXTENSION;
                    if(ctx->record_size_limit != 0U) {
                        /* RFC 8449 Section 5: not together with max_fragment_length. */
                        rsl_rc = (ctx->max_record_payload != 0U) ? NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER :
                                 tls12_rsl_client_process(ctx, &record.data[offset], (uint32_t)elen);
                        rsl_alert = (rsl_rc == NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR) ? (uint8_t)TLS_ALERT_DECODE_ERROR :
                                    (uint8_t)TLS_ALERT_ILLEGAL_PARAMETER;
                    }
                    if(rsl_rc != NOXTLS_RETURN_SUCCESS) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, rsl_alert);
                        (void)noxtls_free(record.data);
                        return rsl_rc;
                    }
#endif
#if NOXTLS_FEATURE_DTLS_SRTP
                } else if(etype == TLS_EXTENSION_USE_SRTP) {
                    noxtls_return_t srtp_rc = NOXTLS_RETURN_NOT_SUPPORTED;
                    uint8_t srtp_alert = TLS_ALERT_UNSUPPORTED_EXTENSION;
                    if((tls12_is_dtls(ctx) != 0) && (ctx->srtp_profile_count != 0U)) {
                        srtp_rc = tls_srtp_accept(ctx->srtp_profiles, ctx->srtp_profile_count, &record.data[offset],
                                                  (uint32_t)elen, &ctx->srtp_profile);
                        srtp_alert = (srtp_rc == NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR) ? (uint8_t)TLS_ALERT_DECODE_ERROR :
                                     (uint8_t)TLS_ALERT_ILLEGAL_PARAMETER;
                    }
                    if(srtp_rc != NOXTLS_RETURN_SUCCESS) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, srtp_alert);
                        (void)noxtls_free(record.data);
                        return srtp_rc;
                    }
#endif
                } else if(etype == TLS_EXTENSION_MAX_FRAGMENT_LENGTH) {
#if NOXTLS_FEATURE_TLS12_RECORD_SIZE_LIMIT
                    if(ctx->record_size_limit_rx != 0U) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_ILLEGAL_PARAMETER);
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
                    }
#endif
                    if((ctx->max_fragment_length_code < 1U) || (ctx->max_fragment_length_code > 4U)) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNSUPPORTED_EXTENSION);
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_NOT_SUPPORTED;
                    }
                    if(elen != 1U) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_BAD_DATA;
                    }
                    if(record.data[offset] != ctx->max_fragment_length_code) {
                        /* RFC 6066 §4: server MUST echo the exact code requested by client. */
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_ILLEGAL_PARAMETER);
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
                    }
                    ctx->max_record_payload = tls12_mfl_code_to_payload(ctx->max_fragment_length_code);
                } else if(etype == TLS_EXTENSION_STATUS_REQUEST) {
                    if(elen != 0U) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_BAD_DATA;
                    }
                    if(ctx->client_request_ocsp_status == 0U) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNSUPPORTED_EXTENSION);
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_NOT_SUPPORTED;
                    }
                    ctx->status_request_negotiated = 1U;
                } else if(etype == TLS_EXTENSION_HEARTBEAT) {
                    if(ctx->heartbeat_enabled == 0U) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNSUPPORTED_EXTENSION);
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_NOT_SUPPORTED;
                    }
                    if(elen != 1U) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_BAD_DATA;
                    }
                    {
                        uint8_t mode = record.data[offset];
                        if((mode != TLS_HEARTBEAT_MODE_PEER_ALLOWED_TO_SEND) && (mode != TLS_HEARTBEAT_MODE_PEER_NOT_ALLOWED_TO_SEND)) {
                            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_ILLEGAL_PARAMETER);
                            (void)noxtls_free(record.data);
                            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
                        }
                        server_heartbeat_seen = 1;
                        ctx->heartbeat_peer_mode = mode;
                    }
                } else if(etype == TLS_EXTENSION_EC_POINT_FORMATS) {
                    if((ctx->base.base.version < TLS_VERSION_1_2) || (elen < 2U) ||
                       (((uint32_t)record.data[offset] + 1U) != (uint32_t)elen)) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL,
                                                               (ctx->base.base.version < TLS_VERSION_1_2) ? (uint8_t)TLS_ALERT_UNSUPPORTED_EXTENSION : (uint8_t)TLS_ALERT_DECODE_ERROR);
                        (void)noxtls_free(record.data);
                        return (ctx->base.base.version < TLS_VERSION_1_2) ? NOXTLS_RETURN_NOT_SUPPORTED : NOXTLS_RETURN_BAD_DATA;
                    }
                } else if(etype == TLS_EXTENSION_SERVER_NAME) {
                    if((ctx->server_name == NULL) || (ctx->server_name_len == 0U)) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNSUPPORTED_EXTENSION);
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_NOT_SUPPORTED;
                    }
                    if(elen != 0U) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_BAD_DATA;
                    }
                } else if((etype == TLS_EXTENSION_APPLICATION_LAYER_PROTOCOL_NEGOTIATION) &&
                          (ctx->server_alpn_count > 0U)) {
                    /* RFC 7301 3.1: one protocol, and one this client offered. */
                    noxtls_return_t alpn_rc = (ctx->negotiated_alpn_len != 0U) ?
                        NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR :
                        noxtls_tls_app_check_server_alpn(
                            (const uint8_t * const *)ctx->server_alpn_protocols, ctx->server_alpn_count,
                            &record.data[offset], elen, ctx->negotiated_alpn,
                            NOXTLS_TLS_ALPN_MAX_PROTOCOL_LEN, &ctx->negotiated_alpn_len);
                    if(alpn_rc != NOXTLS_RETURN_SUCCESS) {
                        uint8_t alpn_alert = (uint8_t)TLS_ALERT_ILLEGAL_PARAMETER;
                        if(alpn_rc == NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR) {
                            alpn_alert = (uint8_t)TLS_ALERT_DECODE_ERROR;
                        }
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, alpn_alert);
                        (void)noxtls_free(record.data);
                        return alpn_rc;
                    }
                } else if(etype == TLS_EXTENSION_APPLICATION_LAYER_PROTOCOL_NEGOTIATION) {
                    tls_extension_t *cli_alpn = NULL;
                    if((noxtls_tls_find_extension(&ctx->client_extensions, TLS_EXTENSION_APPLICATION_LAYER_PROTOCOL_NEGOTIATION, &cli_alpn) != NOXTLS_RETURN_SUCCESS) ||
                       (cli_alpn == NULL)) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNSUPPORTED_EXTENSION);
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_NOT_SUPPORTED;
                    }
                }
#if NOXTLS_FEATURE_DTLS12_CID
                else if((etype == TLS_EXTENSION_CONNECTION_ID) && (tls12_is_dtls(ctx) != 0) &&
                        (ctx->base.cid12_enabled != 0U) && (ctx->renegotiation_in_progress == 0U)) {
                    if((elen < 1U) || (((uint32_t)record.data[offset] + 1U) != (uint32_t)elen)) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_BAD_DATA;
                    }
                    /* A longer CID than this build holds, or a CBC suite (not supported here). */
                    if(((uint32_t)record.data[offset] > NOXTLS_DTLS12_CID_MAX_LEN) ||
                       (tls12_suite_supports_encrypt_then_mac(ctx->cipher_suite) != 0)) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL,
                                                               TLS_ALERT_ILLEGAL_PARAMETER);
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
                    }
                    ctx->base.peer_connection_id_len = record.data[offset];
                    noxtls_copy_u8(ctx->base.peer_connection_id, sizeof(ctx->base.peer_connection_id),
                                   &record.data[offset + 1U], (size_t)record.data[offset]);
                    ctx->base.cid12_negotiated = 1U;
                }
#endif
#if NOXTLS_FEATURE_DTLS_ECJPAKE
                else if((etype == TLS_EXTENSION_ECJPAKE_KEY_KP_PAIR) &&
                        (noxtls_tls12_ecjpake_negotiated(ctx) != 0) &&
                        (ecjpake_rc == NOXTLS_RETURN_NOT_SUPPORTED)) {
                    /* draft-cragie-tls-ecjpake-01 section 7.2.2 / 8.4.3: server round one. */
                    ecjpake_rc = tls12_ecjpake_client_read_server_hello_extension(ctx, &record.data[offset], elen);
                }
#endif
                else {
                    /* RFC 5246 §7.4.1.4: unsolicited or unknown extension in ServerHello is fatal. */
                    (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNSUPPORTED_EXTENSION);
                    (void)noxtls_free(record.data);
                    return NOXTLS_RETURN_NOT_SUPPORTED;
                }
                offset += elen;
            }
            if(server_etm_seen != 0) {
                ctx->use_encrypt_then_mac = 1U;
            }
            if(server_heartbeat_seen != 0) {
                ctx->heartbeat_negotiated = 1U;
            }
        }
        /* RFC 5746 §3.5: renegotiation_info MUST be present in ServerHello during renegotiation. */
        if((ctx->renegotiation_in_progress != 0U) && (server_ri_seen == 0)) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_HANDSHAKE_FAILURE);
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_FAILED;
        }
    }
    (void)offset;
#if NOXTLS_FEATURE_DTLS_ECJPAKE
    if((noxtls_tls12_ecjpake_negotiated(ctx) != 0) && (ecjpake_rc != NOXTLS_RETURN_SUCCESS)) {
        /* draft section 6: a missing extension or a failed ZKP aborts with a fatal alert. */
        uint8_t ecj_alert = (ecjpake_rc == NOXTLS_RETURN_NOT_SUPPORTED) ? (uint8_t)TLS_ALERT_MISSING_EXTENSION
                                                                       : tls12_ecjpake_alert_for(ecjpake_rc);
        if(ctx->base.base.send_callback != NULL) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, ecj_alert);
        }
        (void)noxtls_free(record.data);
        return ecjpake_rc;
    }
#endif

    /* The PRF hash is known: keep it and the CertificateVerify candidates only. */
    tls12_transcript_keep(ctx, (uint8_t)(tls12_th_prf_mask(ctx) | tls12_client_cv_mask(ctx)));
    /* Append to handshake messages (for Finished verify_data computation) */
    (void)tls12_transcript_add_rx(ctx, record.data, record.length);
    (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_server_hello: Completed\n");
    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_HANDSHAKE, NOXSIGHT_SEVERITY_INFO,
                    NOXTLS_EVT_SERVER_HELLO_RECV, ctx->cipher_suite, record.length);
    
    (void)noxtls_free(record.data);
    
    return NOXTLS_RETURN_SUCCESS;
    }
}

#endif /* NOXTLS_FEATURE_TLS_CLIENT */
/**
 * @brief TLS 1.2 Client: Receive Certificate
 */
/*
 * Reassemble one handshake message of @p expected_type from handshake records.
 * Bytes that follow the message in the same record are kept only when they start the
 * message the caller reads next through this helper (@p allowed_next_type, 0 = none);
 * any other trailing data is rejected instead of being silently left in the buffer.
 */
/**
 * @brief Receive TLS 1.2 handshake message.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] expected_type Expected type.
 * @param[in] allowed_next_type Allowed next type.
 * @param[out] out_msg Out message.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_recv_handshake_message(tls12_context_t *ctx,
                                                    uint8_t expected_type,
                                                    uint8_t allowed_next_type,
                                                    uint8_t **out_msg,
                                                    uint32_t *out_len)
{
    tls_record_t record;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((ctx == NULL) || (out_msg == NULL) || (out_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *out_msg = NULL;
    *out_len = 0U;
    for(;;) {
        uint32_t hs_total_len = 0U;

        if((ctx->handshake_rx_buffer_len > 0U) &&
           (ctx->handshake_rx_buffer[0] != expected_type)) {
            (void)noxtls_free(ctx->handshake_rx_buffer);
            ctx->handshake_rx_buffer = NULL;
            ctx->handshake_rx_buffer_len = 0U;
            return NOXTLS_RETURN_TLS_ERROR;
        }

        if(ctx->handshake_rx_buffer_len >= 4U) {
            uint32_t hs_body_len = ((uint32_t)ctx->handshake_rx_buffer[1] << 16U) |
                                   ((uint32_t)ctx->handshake_rx_buffer[2] << 8U) |
                                   (uint32_t)ctx->handshake_rx_buffer[3];
            hs_total_len = 4U + hs_body_len;
            if(hs_total_len > (TLS_MAX_HANDSHAKE_SIZE + 4U)) {
                (void)noxtls_free(ctx->handshake_rx_buffer);
                ctx->handshake_rx_buffer = NULL;
                ctx->handshake_rx_buffer_len = 0U;
                return NOXTLS_RETURN_BAD_DATA;
            }
            if(ctx->handshake_rx_buffer_len >= hs_total_len) {
                uint32_t remaining = (uint32_t)(ctx->handshake_rx_buffer_len - hs_total_len);
                uint8_t *msg = NULL;
                if((remaining > 0U) &&
                   ((allowed_next_type == 0U) || (ctx->handshake_rx_buffer[hs_total_len] != allowed_next_type))) {
                    /* Trailing bytes that are not the next helper-read message: inconsistent length. */
                    (void)noxtls_free(ctx->handshake_rx_buffer);
                    ctx->handshake_rx_buffer = NULL;
                    ctx->handshake_rx_buffer_len = 0U;
                    return NOXTLS_RETURN_BAD_DATA;
                }
                msg = (uint8_t *)NOXTLS_MALLOC(hs_total_len);
                if(msg == NULL) {
                    return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
                }
                (void)noxtls_copy_u8(msg, (size_t)((size_t)hs_total_len), ctx->handshake_rx_buffer, (size_t)((size_t)hs_total_len));
                if(remaining > 0U) {
                    size_t move_n = (size_t)remaining;
                    size_t buf_len = (size_t)ctx->handshake_rx_buffer_len;
                    if((move_n <= buf_len) &&
                       (((size_t)hs_total_len + move_n) <= buf_len)) {
                        noxtls_move_u8(ctx->handshake_rx_buffer, buf_len,
                                       &ctx->handshake_rx_buffer[hs_total_len], move_n);
                    }
                    ctx->handshake_rx_buffer_len = remaining;
                } else {
                    (void)noxtls_free(ctx->handshake_rx_buffer);
                    ctx->handshake_rx_buffer = NULL;
                    ctx->handshake_rx_buffer_len = 0U;
                }
                *out_msg = msg;
                *out_len = hs_total_len;
                return NOXTLS_RETURN_SUCCESS;
            }
        }

        (void)noxtls_secure_zero((&record), (size_t)(sizeof(record)));
        if(ctx->client_pending_record != NULL) {
            rc = tls12_client_take_pending_record(ctx, &record);
        } else {
            rc = tls12_recv_record(ctx, &record);
        }
        if(rc != NOXTLS_RETURN_SUCCESS) {
            /* Keep the partial handshake intact across WANT_READ polling. */
            return rc;
        }
        {
            uint32_t frag_off = 0U;
            uint32_t frag_len = record.length;
#if NOXTLS_FEATURE_DTLS
            if((tls12_is_dtls(ctx) != 0) && (record.type != TLS_RECORD_HANDSHAKE)) {
                /* RFC 6347 4.1.2.7: discard an out-of-sequence unprotected record (for example
                 * a ChangeCipherSpec that overtook a lost handshake message) and keep waiting. */
                (void)noxtls_free(record.data);
                continue;
            }
#endif
            if(ctx->renegotiation_in_progress != 0U) {
                /*
                 * Renegotiation runs under the current traffic keys: every handshake record is
                 * opened and authenticated before parsing (opening advances the read sequence),
                 * and application data is kept for recv(). A cleartext record fails to open.
                 */
                if(record.type == TLS_RECORD_APPLICATION_DATA) {
                    rc = tls12_pending_put_app_record(ctx, &record);
                    if(rc != NOXTLS_RETURN_SUCCESS) {
                        return rc;
                    }
                    continue;
                }
                int opened = ((record.type == TLS_RECORD_HANDSHAKE) && (record.data != NULL)) ? 1 : 0;
                if(opened != 0) {
                    opened = (tls12_open_active_record(ctx, TLS_RECORD_HANDSHAKE, record.data, record.length,
                                                       (uint32_t)TLS_MAX_RECORD_SIZE, &frag_off, &frag_len) == NOXTLS_RETURN_SUCCESS) ? 1 : 0;
                }
                if(opened == 0) {
                    frag_len = 0U;
                }
            }
            if((frag_len == 0U) || (record.data == NULL) ||
               (record.type != TLS_RECORD_HANDSHAKE) ||
               (frag_len > (UINT32_MAX - ctx->handshake_rx_buffer_len))) {
                (void)noxtls_free(record.data);
                (void)noxtls_free(ctx->handshake_rx_buffer);
                ctx->handshake_rx_buffer = NULL;
                ctx->handshake_rx_buffer_len = 0U;
                return NOXTLS_RETURN_TLS_ERROR;
            }
            {
                uint32_t combined_len = (uint32_t)(ctx->handshake_rx_buffer_len + frag_len);
                uint8_t *combined = (uint8_t *)NOXTLS_REALLOC(ctx->handshake_rx_buffer,
                                                              combined_len);
                if(combined == NULL) {
                    (void)noxtls_free(record.data);
                    return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
                }
                (void)noxtls_copy_u8(&combined[ctx->handshake_rx_buffer_len], (size_t)((size_t)frag_len), &record.data[frag_off], (size_t)((size_t)frag_len));
                ctx->handshake_rx_buffer = combined;
                ctx->handshake_rx_buffer_len = combined_len;
            }
            (void)noxtls_free(record.data);
            if(ctx->renegotiation_in_progress == 0U) {
                tls12_inc_recv_seq(ctx);
            }
        }
    }
}
#if NOXTLS_FEATURE_TLS_CLIENT

/**
 * @brief After ServerHello: if next record is CCS, perform abbreviated resume. Returns SUCCESS when abbreviated completed; FAILED to continue full handshake; other codes are hard errors.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_client_finish_abbreviated_resume(tls12_context_t *ctx)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    rc = tls12_client_session_load_into_ctx(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(ctx->master_secret, sizeof(ctx->master_secret));
        tls12_pending_clear(ctx);
        return rc;
    }
    /* Cipher suite & version verified against cached session; master from ticket cache. */
    rc = tls12_derive_keys(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(ctx->master_secret, sizeof(ctx->master_secret));
        tls12_pending_clear(ctx);
        return rc;
    }
    rc = noxtls_tls12_recv_change_cipher_spec(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(ctx->master_secret, sizeof(ctx->master_secret));
        tls12_pending_clear(ctx);
        return rc;
    }
    rc = noxtls_tls12_recv_finished(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(ctx->master_secret, sizeof(ctx->master_secret));
        tls12_pending_clear(ctx);
        return rc;
    }
    rc = noxtls_tls12_send_change_cipher_spec(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(ctx->master_secret, sizeof(ctx->master_secret));
        tls12_pending_clear(ctx);
        return rc;
    }
    rc = noxtls_tls12_send_finished(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        noxtls_secure_zero(ctx->master_secret, sizeof(ctx->master_secret));
        tls12_pending_clear(ctx);
        return rc;
    }
    ctx->base.base.state = TLS_STATE_CONNECTED;
    tls12_handshake_done_release(ctx);
#if NOXTLS_FEATURE_DTLS
    noxtls_dtls_mark_validated(&ctx->base);
#endif
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Handle TLS 1.2 client maybe abbreviated after ServerHello.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in,out] did_abbreviated Did abbreviated.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_client_maybe_abbreviated_after_sh(tls12_context_t *ctx, int *did_abbreviated)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    if(did_abbreviated != NULL) {
        *did_abbreviated = 0;
    }
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
#if NOXTLS_FEATURE_DTLS_ECJPAKE
    if(tls12_ecjpake_active(ctx) != 0) {
        return NOXTLS_RETURN_FAILED; /* EC-JPAKE never resumes: full handshake */
    }
#endif
    if(tls12_client_session_was_offered(ctx) == 0) {
        return NOXTLS_RETURN_FAILED; /* signal: do full handshake */
    }
    rc = tls12_client_peek_after_server_hello(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    if((ctx->client_pending_record_type == TLS_RECORD_CHANGE_CIPHER_SPEC) ||
       ((ctx->client_pending_record_type == TLS_RECORD_HANDSHAKE) &&
        (ctx->client_pending_record_len > 0U) &&
        (ctx->client_pending_record[0] == TLS_HANDSHAKE_NEW_SESSION_TICKET))) {
        /* Commit to abbreviated resumption immediately: any subsequent failure
         * (suite/version/EMS mismatch, bad CCS, or bad Finished) is fatal and
         * must never fall through into full-handshake Certificate parsing. */
        if(did_abbreviated != NULL) {
            *did_abbreviated = 1;
        }
        return tls12_client_finish_abbreviated_resume(ctx);
    }
    /* Ticket rejected or full handshake: leave pending Certificate for recv_certificate. */
    return NOXTLS_RETURN_FAILED;
}

/**
 * @brief Client: chain (and, with callbacks, host name and pin) checks of the server certificate.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] leaf Leaf X.509 certificate.
 * @param[in] presented Presented.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_client_verify_server_chain(tls12_context_t *ctx,
                                                        const x509_certificate_t *leaf,
                                                        const x509_certificate_chain_t *presented)
{
    noxtls_x509_verify_policy_t effective;
    const noxtls_x509_verify_policy_t *policy = NULL;

    if(ctx->client_verify_policy != NULL) {
        effective = *ctx->client_verify_policy;
        /* A TLS server leaf must allow serverAuth whatever purpose the caller selected. */
        effective.required_eku |= X509_EKU_SERVER_AUTH;
        if((effective.required_eku != X509_EKU_SERVER_AUTH) ||
           ((ctx->verify_crl != NULL) && (effective.crl != NULL) && (ctx->verify_crl != effective.crl))) {
            return NOXTLS_RETURN_INVALID_PARAM;
        }
        if(effective.crl == NULL) {
            effective.crl = ctx->verify_crl;
        }
        policy = &effective;
    }
#if NOXTLS_FEATURE_TLS_APP_CALLBACKS
    if(tls12_verify_hooks(ctx) != 0) {
        noxtls_tls_app_verify_t in;

        noxtls_secure_zero(&in, sizeof(in));
        in.connection = &ctx->base.base;
        in.leaf = leaf;
        in.presented = presented;
        in.policy = policy;
        in.required_eku = X509_EKU_SERVER_AUTH;
        in.crl = ctx->verify_crl;
        in.hostname = ctx->server_name;
        in.hostname_len = (uint32_t)ctx->server_name_len;
        return noxtls_tls_app_verify_peer(ctx->app_hooks, &in);
    }
#endif
    if(policy != NULL) {
        return noxtls_x509_verify_cert_with_policy(leaf, presented, policy, NULL);
    }
    return noxtls_x509_verify_server_cert_trust_ex(leaf, presented, ctx->verify_crl, NULL);
}

/**
 * @brief Receive TLS 1.2 certificate.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_recv_certificate(tls12_context_t *ctx)
{
    uint8_t *hs_msg = NULL;
    uint32_t hs_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint32_t cert_list_len = 0U;
    uint32_t cert_len = 0U;
    uint32_t cert_off = 10U;
    x509_certificate_chain_t presented_chain;
    uint8_t presented_chain_ready = 0U;
    
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
#if NOXTLS_FEATURE_DTLS_ECJPAKE
    if(noxtls_tls12_ecjpake_negotiated(ctx) != 0) {
        /* draft-cragie-tls-ecjpake-01 section 5: no Certificate message. */
        return NOXTLS_RETURN_SUCCESS;
    }
#endif
#if NOXTLS_FEATURE_TLS12_PSK
    if((tls12_psk_negotiated(ctx) != TLS12_PSK_KX_NONE) && (tls12_psk_negotiated(ctx) != TLS12_PSK_KX_RSA)) {
        return NOXTLS_RETURN_SUCCESS; /* RFC 4279 section 2: no Certificate message. */
    }
#endif
    hs_msg = NULL;
    hs_len = 0U;
    /* A certificate proves nothing without a name to match it against. A raw public key
     * has no name: the application verifies the key itself. */
    if((ctx->base.base.role == TLS_ROLE_CLIENT) && (ctx->base.base.no_hostname_check == 0U) &&
       (ctx->server_certificate_type != TLS_CERT_TYPE_RAW_PUBLIC_KEY) &&
       ((ctx->server_name == NULL) || (ctx->server_name_len == 0U))) {
        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_INTERNAL_ERROR);
        return NOXTLS_RETURN_SERVER_NAME_REQUIRED;
    }
    /* Re-entry after WANT_READ/WANT_WRITE while waiting for CertificateStatus: the
     * Certificate message was already consumed, verified and added to the transcript. */
    if(ctx->client_certificate_status_pending != 0U) {
        return tls12_client_recv_pending_certificate_status(ctx);
    }
    
    (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_certificate: Starting...\n");
    rc = tls12_recv_handshake_message(ctx, TLS_HANDSHAKE_CERTIFICATE,
                                      (ctx->status_request_negotiated != 0U) ? (uint8_t)TLS_HANDSHAKE_CERTIFICATE_STATUS : 0U,
                                      &hs_msg, &hs_len);
    (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_certificate: tls12_recv_handshake_message returned %d\n", rc);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_IO, NOXSIGHT_SEVERITY_ERROR,
                        NOXTLS_EVT_INTERNAL_ERROR, NOXTLS_EVT_CERTIFICATE_RECV, rc);
        return rc;
    }
    
    (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_certificate: Record received - type=%u, length=%u\n",
                        TLS_RECORD_HANDSHAKE, hs_len);
    (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_certificate: hs_type=0x%02X\n",
                          (hs_len > 0U) ? hs_msg[0] : 0U);

    if(hs_len < 7U) {
        (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_certificate: Invalid record type or length\n");
        NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_X509, NOXSIGHT_SEVERITY_ERROR,
                        NOXTLS_EVT_CERT_PARSE_FAIL, TLS_RECORD_HANDSHAKE, hs_len);
        (void)noxtls_free(hs_msg);
        return NOXTLS_RETURN_TLS_ERROR;
    }
    
    if(hs_msg[0] != TLS_HANDSHAKE_CERTIFICATE) {
        (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_certificate: Not a certificate noxtls_message (got %u)\n",
                            hs_msg[0]);
        NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_X509, NOXSIGHT_SEVERITY_ERROR,
                        NOXTLS_EVT_CERT_PARSE_FAIL, hs_msg[0], hs_len);
        (void)noxtls_free(hs_msg);
        return NOXTLS_RETURN_TLS_ERROR;
    }
    
    (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_certificate: Parsing certificate noxtls_message...\n");
    
    /* Parse Certificate noxtls_message */
    /* Certificate list length at offset 4-6 (after handshake header). */
    cert_list_len = ((uint32_t)hs_msg[4] << 16U) | ((uint32_t)hs_msg[5] << 8U) | (uint32_t)hs_msg[6];
    (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_certificate: Certificate list length: %u\n", cert_list_len);
    
    if(ctx->server_certificate_type == TLS_CERT_TYPE_RAW_PUBLIC_KEY) {
        /* RFC 7250 section 3: the body is one ASN.1_subjectPublicKeyInfo<1..2^24-1>, without
         * the certificate list of the X.509 form. */
        if((cert_list_len == 0U) || (cert_list_len != (hs_len - 7U))) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
            (void)noxtls_free(hs_msg);
            return NOXTLS_RETURN_FAILED;
        }
        cert_len = cert_list_len;
        cert_off = 7U;
        /* Fail closed: only the pinned key is accepted. */
        int reject = ((ctx->rpk_expected_peer == NULL) ||
                      (cert_len != ctx->rpk_expected_peer_len)) ? 1 : 0;
        if(reject == 0) {
            reject = (noxtls_ct_equal(&hs_msg[cert_off], ctx->rpk_expected_peer, (size_t)cert_len) == 0) ? 1 : 0;
        }
        if(reject != 0) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_BAD_CERTIFICATE);
            (void)noxtls_free(hs_msg);
            return NOXTLS_RETURN_CERT_VERIFY_FAILED;
        }
    } else {
        if((cert_list_len < 3U) || (cert_list_len > (hs_len - 7U))) {
            (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_certificate: Invalid certificate list length\n");
            (void)noxtls_free(hs_msg);
            return NOXTLS_RETURN_FAILED;
        }
        /* First certificate length at offset 7-9 */
        cert_len = ((uint32_t)hs_msg[7] << 16U) | ((uint32_t)hs_msg[8] << 8U) | (uint32_t)hs_msg[9];
        (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_certificate: First certificate length: %u\n", cert_len);
        if(cert_len > (cert_list_len - 3U)) {
            (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_certificate: Certificate length exceeds list length\n");
            (void)noxtls_free(hs_msg);
            return NOXTLS_RETURN_FAILED;
        }
    }
    
    (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_certificate: Allocating %u bytes for server certificate...\n", cert_len);
    
    /* Store server certificate. The parsed leaf borrows ctx->server_cert: release it first. */
    tls12_release_peer_cert_parsed(ctx, 0);
    if(ctx->server_cert != NULL) {
        (void)noxtls_free(ctx->server_cert);
    }
    ctx->server_cert = (uint8_t*)NOXTLS_MALLOC(cert_len);
    if(ctx->server_cert == NULL) {
        (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_certificate: Memory allocation failed\n");
        (void)noxtls_free(hs_msg);
        return NOXTLS_RETURN_FAILED;
    }
    
    (void)noxtls_copy_u8(ctx->server_cert, (size_t)((size_t)cert_len), &hs_msg[cert_off], (size_t)((size_t)cert_len));
    ctx->server_cert_len = cert_len;
    (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_certificate: Certificate stored (%u bytes)\n", cert_len);
    /* RFC 7250: If server chose Raw Public Key, payload is SubjectPublicKeyInfo; do not parse as X.509. Verify out-of-band. */
    if(ctx->server_certificate_type == TLS_CERT_TYPE_RAW_PUBLIC_KEY) {
        if(tls12_verify_hooks(ctx) != 0) {
            /* No certificate to hand to the callbacks or pins: fail closed. */
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_BAD_CERTIFICATE);
            (void)noxtls_free(hs_msg);
            return NOXTLS_RETURN_CERT_VERIFY_FAILED;
        }
        ctx->server_cert_is_rpk = 1U;
        /* Public key view of the SPKI (borrows ctx->server_cert) for the ServerKeyExchange
         * signature; the application decides whether the key is the expected one. */
        x509_certificate_t *spki_view = (x509_certificate_t *)NOXTLS_MALLOC(sizeof(x509_certificate_t));
        if(spki_view == NULL) {
            (void)noxtls_free(hs_msg);
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        (void)noxtls_x509_certificate_init(spki_view);
        rc = noxtls_x509_certificate_parse_spki(spki_view, ctx->server_cert, ctx->server_cert_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_BAD_CERTIFICATE);
            (void)noxtls_x509_certificate_free(spki_view);
            (void)noxtls_free(spki_view);
            (void)noxtls_free(hs_msg);
            return rc;
        }
        ctx->server_cert_parsed = spki_view;
    } else {
        ctx->server_cert_is_rpk = 0U;
        uint32_t chain_pos = (uint32_t)(10U + cert_len);
        uint32_t chain_end = (uint32_t)(7U + cert_list_len);
        (void)noxtls_x509_certificate_chain_init(&presented_chain);  /* allocates nothing */
        presented_chain_ready = 1U;

        /* Parse the certificate as X.509 (server_cert_parsed was released above) */
        x509_certificate_t *parsed_cert = (x509_certificate_t *)NOXTLS_MALLOC(sizeof(x509_certificate_t));
        if(parsed_cert != NULL) {
            (void)noxtls_x509_certificate_init(parsed_cert);
            /* The leaf borrows ctx->server_cert (kept for the connection): no second DER copy. */
            noxtls_return_t parse_rc = noxtls_x509_certificate_parse_der_nocopy(parsed_cert, ctx->server_cert, ctx->server_cert_len);
            if(parse_rc == NOXTLS_RETURN_SUCCESS) {
                ctx->server_cert_parsed = parsed_cert;
                /* Client: verify server cert is valid for the requested hostname (SAN or CN) */
                if((tls12_verify_hooks(ctx) == 0) &&
                   (ctx->server_name != NULL) && (ctx->server_name_len > 0U)) {
                    noxtls_return_t hr = noxtls_x509_certificate_matches_hostname((x509_certificate_t*)ctx->server_cert_parsed,
                        ctx->server_name, ctx->server_name_len);
                    if(hr != NOXTLS_RETURN_SUCCESS) {
                        NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_X509, NOXSIGHT_SEVERITY_ERROR,
                                        NOXTLS_EVT_CERT_VERIFY_FAIL, hr, ctx->server_name_len);
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL,
                                                               TLS_ALERT_BAD_CERTIFICATE);
                        (void)noxtls_x509_certificate_free(parsed_cert);
                        (void)noxtls_free(parsed_cert);
                        ctx->server_cert_parsed = NULL;
                        (void)noxtls_x509_certificate_chain_free(&presented_chain);
                        (void)noxtls_free(hs_msg);
                        return hr;
                    }
                }

                /* Intermediates: borrow-mode chain slots over hs_msg (no stack certificate, no
                 * copy); the chain is always released before hs_msg. */
                while((chain_pos + 3U) <= chain_end) {
                    uint32_t issuer_len = ((uint32_t)hs_msg[chain_pos] << 16U) |
                                          ((uint32_t)hs_msg[chain_pos + 1U] << 8U) |
                                          (uint32_t)hs_msg[chain_pos + 2U];
                    chain_pos += 3U;
                    if((issuer_len == 0U) || ((chain_pos + issuer_len) > chain_end)) {
                        (void)noxtls_x509_certificate_chain_free(&presented_chain);
                        (void)noxtls_free(hs_msg);
                        return NOXTLS_RETURN_FAILED;
                    }

                    rc = noxtls_x509_certificate_chain_add_presented_der_nocopy(&presented_chain,
                                                                                &hs_msg[chain_pos], issuer_len);
                    if(rc != NOXTLS_RETURN_SUCCESS) {
                        (void)noxtls_x509_certificate_chain_free(&presented_chain);
                        (void)noxtls_free(hs_msg);
                        return rc;
                    }
                    chain_pos += issuer_len;
                }

                if(chain_pos != chain_end) {
                    (void)noxtls_x509_certificate_chain_free(&presented_chain);
                    (void)noxtls_free(hs_msg);
                    return NOXTLS_RETURN_FAILED;
                }

                rc = tls12_client_verify_server_chain(ctx, parsed_cert, &presented_chain);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL,
                                                           tls12_cert_alert_for(rc));
                    (void)noxtls_x509_certificate_chain_free(&presented_chain);
                    (void)noxtls_x509_certificate_free(parsed_cert);
                    (void)noxtls_free(parsed_cert);
                    ctx->server_cert_parsed = NULL;
                    (void)noxtls_free(hs_msg);
                    return rc;
                }
                /* If OCSP stapling was negotiated, keep a transient copy of the leaf's direct
                 * issuer DER from the presented chain so tls12_recv_certificate_status() can
                 * verify CertID hashes and BasicOCSPResponse signatures (even after WANT_READ). */
                if(ctx->peer_ocsp_issuer_cert != NULL) {
                    (void)noxtls_free(ctx->peer_ocsp_issuer_cert);
                    ctx->peer_ocsp_issuer_cert = NULL;
                    ctx->peer_ocsp_issuer_cert_len = 0U;
                }
                if(ctx->status_request_negotiated != 0U) {
                    uint32_t ci = 0U;
                    for(ci = 0U; ci < presented_chain.count; ci += 1U) {
                        const x509_certificate_t *cand = &presented_chain.certs[ci];
                        if((cand->parsed != 0U) && (cand->raw_data != NULL) && (cand->raw_data_len > 0U) &&
                           (cand->subject != NULL) && (parsed_cert->issuer != NULL) &&
                           (cand->subject_len == parsed_cert->issuer_len)) {
                            if(noxtls_ct_memcmp(cand->subject, parsed_cert->issuer, (size_t)cand->subject_len) == 0) {
                                if(noxtls_x509_certificate_verify_signature(parsed_cert, cand) == NOXTLS_RETURN_SUCCESS) {
                                    ctx->peer_ocsp_issuer_cert = (uint8_t *)NOXTLS_MALLOC(cand->raw_data_len);
                                    if(ctx->peer_ocsp_issuer_cert != NULL) {
                                        (void)noxtls_copy_u8(ctx->peer_ocsp_issuer_cert, (size_t)cand->raw_data_len,
                                                             cand->raw_data, (size_t)cand->raw_data_len);
                                        ctx->peer_ocsp_issuer_cert_len = cand->raw_data_len;
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }
            } else {
                NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_X509, NOXSIGHT_SEVERITY_ERROR,
                                NOXTLS_EVT_CERT_PARSE_FAIL, ctx->server_cert_len, cert_list_len);
                (void)noxtls_x509_certificate_free(parsed_cert);
                (void)noxtls_free(parsed_cert);
                (void)noxtls_x509_certificate_chain_free(&presented_chain);
                (void)noxtls_free(hs_msg);
                return parse_rc;
            }
        } else {
            /* MISRA 15.7: final else path */
            (void)noxtls_x509_certificate_chain_free(&presented_chain);
            (void)noxtls_free(hs_msg);
            return NOXTLS_RETURN_FAILED;
        }
    }
    
    /* Append to handshake messages (for Finished verify_data computation) */
    (void)tls12_transcript_add_rx(ctx, hs_msg, hs_len);
    if(presented_chain_ready != 0U) {
        /* Borrowed intermediates point into hs_msg: release them first. */
        (void)noxtls_x509_certificate_chain_free(&presented_chain);
    }
    (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_certificate: Freeing record data...\n");
    (void)noxtls_free(hs_msg);
    (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_certificate: Record data freed\n");
    if(ctx->status_request_negotiated != 0U) {
        ctx->client_certificate_status_pending = 1U;
        rc = tls12_client_recv_pending_certificate_status(ctx);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }

    (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_certificate: Completed successfully\n");
    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_X509, NOXSIGHT_SEVERITY_INFO,
                    NOXTLS_EVT_CERTIFICATE_RECV, cert_len, cert_list_len);
    
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief True if @p sig_scheme is in the client's ClientHello signature_algorithms offer.
 * @internal
 *
 * The TLS 1.2 table is what a TLS 1.2 ClientHello lists. After a TLS 1.3 to 1.2 downgrade the
 * ClientHello that was sent (its extensions are in ctx->client_extensions) listed the TLS 1.3
 * schemes, so the scheme must also be in that list.
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[in] sent signature_algorithms of the ClientHello that was sent when it is not the TLS 1.2 table (TLS 1.3 to 1.2 downgrade), else NULL.
 * @param[in] sig_scheme SignatureAndHashAlgorithm / SignatureScheme code point.
 * @return 1 if offered, 0 otherwise.
 */
static int tls12_client_offered_sig_scheme(const tls12_context_t *ctx, const tls_signature_algorithms_extension_t *sent, uint16_t sig_scheme)
{
    uint32_t i = 0U;
    int found = 0;

    if((ctx != NULL) && (ctx->client_sig_algs != NULL) && (ctx->client_sig_algs_count > 0U)) {
        for(i = 0U; i < ctx->client_sig_algs_count; i += 1U) {
            if(ctx->client_sig_algs[i] == sig_scheme) {
                found = 1;
                break;
            }
        }
    } else {
        for(i = 0U; i < TLS12_CLIENT_SIG_SCHEME_COUNT; i += 1U) {
            if(tls12_client_sig_schemes[i] == sig_scheme) {
                found = 1;
                break;
            }
        }
    }
#if NOXTLS_TLS_ALGORITHM_FILTER
    /* Schemes this build cannot verify are not part of the offer. */
    if((found != 0) && (noxtls_tls_signature_scheme_is_available(sig_scheme) == 0)) {
        found = 0;
    }
#endif
    if((found != 0) && (sent != NULL) && (sent->algorithms != NULL) && (sent->count > 0U)) {
        found = 0;
        for(i = 0U; i < sent->count; i += 1U) {
            if(sent->algorithms[i] == sig_scheme) {
                found = 1;
                break;
            }
        }
    }
    return found;
}

#endif /* NOXTLS_FEATURE_TLS_CLIENT */
/* Used by both roles: the server checks the client certificate with it. */
/**
 * @brief Check that a parsed peer certificate allows a Key Usage purpose
 * @internal
 *
 * RFC 5280 4.2.1.3 / RFC 5246 7.4.2: when the Key Usage extension is present it must assert
 * the bit for the operation (digitalSignature for handshake signatures, keyEncipherment for
 * static RSA key transport). A peer known only by raw public key (no parsed certificate)
 * has no Key Usage to check.
 *
 * @param[in] parsed Parsed peer leaf (x509_certificate_t *) or NULL.
 * @param[in] usage_bit X509_KEY_USAGE_* bit required.
 * @return 1 if the operation is allowed, 0 otherwise.
 */
static int tls12_peer_cert_allows_usage(const void *parsed, uint32_t usage_bit)
{
    int allowed = 1;
    const x509_certificate_t *cert = (const x509_certificate_t *)parsed;

    if((cert != NULL) && ((cert->ext_flags & X509_EXT_FLAG_KEY_USAGE) != 0U) &&
       ((((uint32_t)cert->key_usage_bits) & usage_bit) == 0U)) {
        allowed = 0;
    }
    return allowed;
}
#if NOXTLS_FEATURE_TLS_CLIENT

/* Report a refused ServerKeyExchange with one fatal alert. */
/**
 * @brief Handle TLS 1.2 client ServerKeyExchange fail.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] alert Receives the TLS alert description code on failure.
 * @param[in] rc Rc.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_client_ske_fail(tls12_context_t *ctx, uint8_t alert, noxtls_return_t rc)
{
    (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, alert);
    return rc;
}

/**
 * @brief Verify TLS 1.2 ECDHE/DHE ServerKeyExchange signature over client_random || server_random || params. params are hs_msg[4 .. params_end). SignatureAndHashAlgorithm + signature follow at params_end. Shared by the ECDHE path below and noxtls_tls12_dhe_recv_server_key_exchange().
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] hs_msg Hs message.
 * @param[in] hs_len Hs length.
 * @param[in] params_end Params end.
 * @param[out] alert Receives the TLS alert description code on failure.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_client_ske_signature_check(tls12_context_t *ctx, const uint8_t *hs_msg,
                                                        uint32_t hs_len, uint32_t params_end,
                                                        uint8_t *alert)
{
    uint32_t offset = 0U;
    uint16_t sig_scheme = 0U;
    uint16_t sig_len = 0U;
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint8_t *to_verify = NULL;
    uint32_t params_len = 0U;
    uint32_t to_verify_len = 0U;
    int own_buf = 0;

    if((ctx == NULL) || (hs_msg == NULL) || (params_end < 4U) || ((params_end + 4U) > hs_len)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    *alert = (uint8_t)TLS_ALERT_DECODE_ERROR;
    offset = params_end;
    sig_scheme = (uint16_t)(((uint16_t)hs_msg[offset] << 8U) | (uint16_t)hs_msg[offset + 1U]);
    sig_len = (uint16_t)(((uint16_t)hs_msg[offset + 2U] << 8U) | (uint16_t)hs_msg[offset + 3U]);
    offset += 4U;
    if((sig_len == 0U) || ((offset + sig_len) > hs_len)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    if((offset + sig_len) != hs_len) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    *alert = (uint8_t)TLS_ALERT_UNSUPPORTED_CERTIFICATE;
    if(tls12_peer_cert_allows_usage(ctx->server_cert_parsed, X509_KEY_USAGE_DIGITAL_SIGNATURE) == 0) {
        return NOXTLS_RETURN_CERT_VERIFY_FAILED;
    }
    /* RFC 5246 §7.4.1.4.1: the server must use a pair the client offered (SHA-1 pairs are
     * offered only with NOXTLS_TLS12_ENABLE_SHA1_SIGNATURES, MD5 never). */
    *alert = (uint8_t)TLS_ALERT_ILLEGAL_PARAMETER;
    if(tls12_client_offered_sig_scheme(ctx, ctx->client_extensions.signature_algorithms, sig_scheme) == 0) {
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }
    /* Bind ServerKeyExchange signature algorithm to the negotiated cipher suite's auth type. */
    {
        int suite_expects_ecdsa = 0;
        int sig_is_rsa = (((sig_scheme == TLS_SIGSCHEME_RSA_PSS_RSAE_SHA256) ||
                           (sig_scheme == 0x0805u) || (sig_scheme == 0x0806u) ||
                           ((sig_scheme & 0x00FFu) == 0x01u)) ? 1 : 0);
        int sig_is_ecdsa = (((sig_scheme & 0x00FFu) == 0x03u) ? 1 : 0);
        if((ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CBC_SHA) ||
           (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CBC_SHA) ||
           (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256) ||
           (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384) ||
           (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256) ||
           (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384) ||
           (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256) ||
           (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CCM) ||
           (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CCM) ||
           (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CCM_8) ||
           (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CCM_8) ||
           (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256) ||
           (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384) ||
           (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256) ||
           (ctx->cipher_suite == TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384)) {
            suite_expects_ecdsa = 1;
        }
        if(((suite_expects_ecdsa != 0) && (sig_is_ecdsa == 0)) ||
           ((suite_expects_ecdsa == 0) && (sig_is_rsa == 0))) {
            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        }
    }
    params_len = params_end - 4U;
    to_verify_len = (uint32_t)(TLS_RANDOM_SIZE + TLS_RANDOM_SIZE + params_len);
    if((ctx->handshake_workspace != NULL) && (to_verify_len <= TLS_HANDSHAKE_WORKSPACE_SIZE)) {
        to_verify = ctx->handshake_workspace;
    } else {
        to_verify = (uint8_t *)NOXTLS_MALLOC(to_verify_len);
        own_buf = 1;
    }
    if(to_verify == NULL) {
        *alert = (uint8_t)TLS_ALERT_INTERNAL_ERROR;
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    (void)noxtls_copy_u8(to_verify, (size_t)((size_t)TLS_RANDOM_SIZE), ctx->client_random, (size_t)((size_t)TLS_RANDOM_SIZE));
    (void)noxtls_copy_u8(&to_verify[TLS_RANDOM_SIZE], (size_t)((size_t)TLS_RANDOM_SIZE), ctx->server_random, (size_t)((size_t)TLS_RANDOM_SIZE));
    (void)noxtls_copy_u8(&to_verify[((size_t)TLS_RANDOM_SIZE * 2U)], (size_t)((size_t)params_len), &hs_msg[4U], (size_t)((size_t)params_len));

    if((sig_scheme == TLS_SIGSCHEME_RSA_PSS_RSAE_SHA256) ||
       (sig_scheme == 0x0805u) ||
       (sig_scheme == 0x0806u) ||
       ((sig_scheme & 0x00FFu) == 0x01u)) {
#if NOXTLS_FEATURE_RSA
        const x509_certificate_t *cert = NULL;
        const uint8_t *mod_ptr = NULL;
        const uint8_t *exp_ptr = NULL;
        uint32_t mod_len = 0U;
        uint32_t exp_len = 0U;
        rsa_key_size_t key_size = RSA_2048_BIT;
        rsa_key_t rsa_key;
        int use_pss = ((((sig_scheme == TLS_SIGSCHEME_RSA_PSS_RSAE_SHA256) ||
                       (sig_scheme == 0x0805u) ||
                       (sig_scheme == 0x0806u))) ? 1 : 0);

        if(use_pss != 0) {
            if(sig_scheme == 0x0805u) {
                hash_algo = NOXTLS_HASH_SHA_384;
            } else if(sig_scheme == 0x0806u) {
                hash_algo = NOXTLS_HASH_SHA_512;
            } else {
                hash_algo = NOXTLS_HASH_SHA_256;
            }
        } else {
            rc = tls12_sig_hash_to_noxtls((uint8_t)(((uint32_t)(sig_scheme) >> 8U)), &hash_algo);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                if(own_buf != 0) {
                    (void)noxtls_free(to_verify);
                }
                return rc;
            }
        }
        if(ctx->server_cert_parsed == NULL) {
            if(own_buf != 0) {
                (void)noxtls_free(to_verify);
            }
            return NOXTLS_RETURN_FAILED;
        }
        cert = (const x509_certificate_t *)ctx->server_cert_parsed;
        if((cert->rsa_modulus == NULL) || (cert->rsa_exponent == NULL)) {
            if(own_buf != 0) {
                (void)noxtls_free(to_verify);
            }
            return NOXTLS_RETURN_FAILED;
        }
        mod_ptr = cert->rsa_modulus;
        mod_len = cert->rsa_modulus_len;
        exp_ptr = cert->rsa_exponent;
        exp_len = cert->rsa_exponent_len;
        /* Strip DER INTEGER sign / padding octets so lengths reflect the key size. */
        while((mod_len > 0U) && (mod_ptr[0] == 0x00u)) {
            mod_ptr = &mod_ptr[1];
            mod_len--;
        }
        while((exp_len > 0U) && (exp_ptr[0] == 0x00u)) {
            exp_ptr = &exp_ptr[1];
            exp_len--;
        }
        if((exp_len == 0U) || (exp_len > mod_len)) {
            if(own_buf != 0) {
                (void)noxtls_free(to_verify);
            }
            return NOXTLS_RETURN_FAILED;
        }
        if(noxtls_tls12_rsa_key_size(mod_len, &key_size) != NOXTLS_RETURN_SUCCESS) {
            if(own_buf != 0) {
                (void)noxtls_free(to_verify);
            }
            return NOXTLS_RETURN_FAILED;
        }
        /* Public key only: n and e at their significant length (no d/CRT buffers). */
        rc = noxtls_rsa_key_init_public(&rsa_key, key_size, mod_ptr, mod_len, exp_ptr, exp_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            if(own_buf != 0) {
                (void)noxtls_free(to_verify);
            }
            return rc;
        }
        *alert = (uint8_t)TLS_ALERT_DECRYPT_ERROR;
        if(use_pss != 0) {
            rc = noxtls_rsa_verify_pss(&rsa_key, to_verify, to_verify_len,
                                      &hs_msg[offset], sig_len, hash_algo);
        } else {
            rc = noxtls_rsa_verify(&rsa_key, to_verify, to_verify_len,
                                  &hs_msg[offset], sig_len, hash_algo);
        }
        (void)noxtls_rsa_key_free(&rsa_key);
#else
        (void)hash_algo;
        *alert = (uint8_t)TLS_ALERT_INTERNAL_ERROR;
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    } else if((sig_scheme & 0x00FFu) == 0x03u) {
#if NOXTLS_FEATURE_ECDSA
        void *pubkey = NULL;
        uint32_t key_type = 0U;
        ecc_key_t *ecc_key;
        ecdsa_signature_t ecdsa_sig;
        uint32_t coord_size = 0U;
        const x509_certificate_t *cert = NULL;

        rc = tls12_sig_hash_to_noxtls((uint8_t)(((uint32_t)(sig_scheme) >> 8U)), &hash_algo);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            if(own_buf != 0) {
                (void)noxtls_free(to_verify);
            }
            return rc;
        }
        if(ctx->server_cert_parsed == NULL) {
            if(own_buf != 0) {
                (void)noxtls_free(to_verify);
            }
            return NOXTLS_RETURN_FAILED;
        }
        cert = (const x509_certificate_t *)ctx->server_cert_parsed;
        rc = noxtls_x509_certificate_get_public_key(cert, &pubkey, &key_type);
        if((rc != NOXTLS_RETURN_SUCCESS) || (pubkey == NULL) || (key_type != 2U)) {
            if(pubkey != NULL) {
                (void)noxtls_free(pubkey);
            }
            if(own_buf != 0) {
                (void)noxtls_free(to_verify);
            }
            return NOXTLS_RETURN_FAILED;
        }
        ecc_key = (ecc_key_t *)pubkey;
        coord_size = (ecc_key->curve != NULL) ? ecc_key->curve->size : 0U;
        if(coord_size == 0U) {
            (void)noxtls_ecc_key_free(ecc_key);
            (void)noxtls_free(ecc_key);
            if(own_buf != 0) {
                (void)noxtls_free(to_verify);
            }
            return NOXTLS_RETURN_FAILED;
        }
        rc = noxtls_ecdsa_signature_init(&ecdsa_sig, coord_size);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_ecc_key_free(ecc_key);
            (void)noxtls_free(ecc_key);
            if(own_buf != 0) {
                (void)noxtls_free(to_verify);
            }
            return rc;
        }
        *alert = (uint8_t)TLS_ALERT_DECRYPT_ERROR;
        rc = noxtls_ecdsa_signature_parse_der(&hs_msg[offset], sig_len, &ecdsa_sig, coord_size);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_ecdsa_verify(ecc_key, to_verify, to_verify_len, &ecdsa_sig, hash_algo);
        }
        (void)noxtls_ecdsa_signature_free(&ecdsa_sig);
        (void)noxtls_ecc_key_free(ecc_key);
        (void)noxtls_free(ecc_key);
#else
        (void)hash_algo;
        *alert = (uint8_t)TLS_ALERT_INTERNAL_ERROR;
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    } else {
        rc = NOXTLS_RETURN_FAILED;
    }

    if(own_buf != 0) {
        (void)noxtls_free(to_verify);
    } else if(ctx->handshake_workspace != NULL) {
        (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
    } else {
         /* MISRA 15.7: no remaining alternative */
     }
    if(rc == NOXTLS_RETURN_NOT_ENOUGH_MEMORY) {
        *alert = (uint8_t)TLS_ALERT_INTERNAL_ERROR;
    }
    return (rc == NOXTLS_RETURN_SUCCESS) ? NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_FAILED;
}

/**
 * @brief TLS 1.2 client: verify the ServerKeyExchange signature (ECDHE and DHE).
 *
 * Verifies the signature over client_random || server_random || params using the
 * SignatureAndHashAlgorithm carried in the message (RSA PKCS#1 v1.5, RSA-PSS rsae or
 * ECDSA) and the key in the parsed server certificate. The scheme must be one the
 * client advertised in its ClientHello \c signature_algorithms extension.
 *
 * @param[in,out] ctx TLS 1.2 client context (randoms, parsed server certificate, workspace).
 * @param[in] hs_msg Full handshake message including the 4-byte header.
 * @param[in] hs_len Length of @p hs_msg.
 * @param[in] params_end Offset in @p hs_msg where the signed params end (signature header starts).
 * @return `NOXTLS_RETURN_SUCCESS` if the signature verifies; `NOXTLS_RETURN_BAD_DATA` on framing errors; `NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER` if the scheme was not offered; `NOXTLS_RETURN_NOT_ENOUGH_MEMORY` on allocation failure; `NOXTLS_RETURN_FAILED` otherwise.
 */
noxtls_return_t noxtls_tls12_client_verify_ske_signature(tls12_context_t *ctx,
                                                        const uint8_t *hs_msg,
                                                        uint32_t hs_len,
                                                        uint32_t params_end)
{
    uint8_t alert = (uint8_t)TLS_ALERT_DECODE_ERROR;
    noxtls_return_t rc = tls12_client_ske_signature_check(ctx, hs_msg, hs_len, params_end, &alert);

    if((rc != NOXTLS_RETURN_SUCCESS) && (ctx != NULL)) {
        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, alert);
    }
    return rc;
}


/**
 * @brief Receive TLS 1.2 server key exchange.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_recv_server_key_exchange(tls12_context_t *ctx)
{
    tls_record_t record;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    
    (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_server_key_exchange: Starting...\n");
    (void)noxtls_secure_zero((&record), (size_t)(sizeof(record)));
    if(ctx->client_pending_record != NULL) {
        /* Read ahead while looking for an (omitted) CertificateStatus. */
        rc = tls12_client_take_pending_record(ctx, &record);
    } else {
        rc = tls12_recv_record(ctx, &record);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    if((record.data == NULL) || (record.length < 1U)) {
        (void)noxtls_free(record.data);
        return tls12_client_ske_fail(ctx, TLS_ALERT_DECODE_ERROR, NOXTLS_RETURN_FAILED);
    }
    (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_server_key_exchange: Record received - type=%u, length=%u\n",
                          record.type, record.length);
    
    if(record.type != TLS_RECORD_HANDSHAKE) {
        const uint8_t type = (uint8_t)record.type;

        (void)noxtls_free(record.data);
        if(type == (uint8_t)TLS_RECORD_ALERT) {
            return NOXTLS_RETURN_FAILED; /* The peer's alert is not answered. */
        }
        return tls12_client_ske_fail(ctx, TLS_ALERT_UNEXPECTED_MESSAGE, NOXTLS_RETURN_FAILED);
    }
    (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_server_key_exchange: hs_type=0x%02X\n",
                          (record.length > 0U) ? record.data[0] : 0U);
    
#if NOXTLS_FEATURE_TLS12_PSK
    if(tls12_psk_negotiated(ctx) != TLS12_PSK_KX_NONE) {
        return tls12_psk_client_recv_ske(ctx, &record);
    }
#endif
    if(record.data[0] != TLS_HANDSHAKE_SERVER_KEY_EXCHANGE) {
        (void)noxtls_free(record.data);
        return tls12_client_ske_fail(ctx, TLS_ALERT_UNEXPECTED_MESSAGE, NOXTLS_RETURN_FAILED);
    }
    tls12_inc_recv_seq(ctx);
#if NOXTLS_FEATURE_DTLS_ECJPAKE
    if(noxtls_tls12_ecjpake_negotiated(ctx) != 0) {
        /* draft-cragie-tls-ecjpake-01 section 7.3: ServerECJPAKEParams, no signature. */
        uint32_t ske_body_len = 0U;
        rc = NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
        if(record.length >= 4U) {
            /* The handshake header is read only once the record is known to hold it. */
            ske_body_len = ((uint32_t)record.data[1] << 16U) | ((uint32_t)record.data[2] << 8U) |
                           (uint32_t)record.data[3];
            if((4U + ske_body_len) == record.length) {
                rc = tls12_ecjpake_client_read_server_key_exchange(ctx, &record.data[4], ske_body_len);
            }
        }
        if(rc == NOXTLS_RETURN_SUCCESS) {
            (void)tls12_transcript_add_rx(ctx, record.data, record.length);
        } else if(ctx->base.base.send_callback != NULL) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, tls12_ecjpake_alert_for(rc));
        } else {
            /* MISRA 15.7: no transport to report the failure on */
        }
        (void)noxtls_free(record.data);
        return rc;
    }
#endif

    /* Check key exchange type */
    int is_rsa_kex = ((((ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_3DES_EDE_CBC_SHA) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA256) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA256) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_ARIA_128_CBC_SHA256) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_ARIA_256_CBC_SHA384) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CCM) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_256_CCM) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CCM_8) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_256_CCM_8) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_128_GCM_SHA256) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_256_GCM_SHA384))) ? 1 : 0);
    int is_dhe_kex = ((((ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_3DES_EDE_CBC_SHA) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CBC_SHA) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA256) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CBC_SHA256) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_GCM_SHA256) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_GCM_SHA384) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CCM) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CCM) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CCM_8) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CCM_8) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_128_CBC_SHA256) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_256_CBC_SHA384) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_128_GCM_SHA256) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_256_GCM_SHA384))) ? 1 : 0);
    
    if(is_dhe_kex != 0) {
        /* DHE: Parse Server Key Exchange and compute premaster */
        uint16_t named_group = 0U;
#if NOXTLS_FEATURE_DH
        uint8_t group_alert = 0U;

        rc = tls12_client_ffdhe_group(ctx, record.data, record.length, &named_group, &group_alert);
        if((rc != NOXTLS_RETURN_SUCCESS) && (ctx->base.base.send_callback != NULL)) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, group_alert);
        }
#else
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
#endif
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(record.data);
            return rc;
        }
        tls_dhe_context_t *dhe_ctx = (tls_dhe_context_t*)NOXTLS_MALLOC(sizeof(tls_dhe_context_t));
        if(dhe_ctx == NULL) {
            (void)noxtls_free(record.data);
            return tls12_client_ske_fail(ctx, TLS_ALERT_INTERNAL_ERROR, NOXTLS_RETURN_FAILED);
        }
        rc = noxtls_tls_dhe_context_init(dhe_ctx, named_group);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(dhe_ctx);
            (void)noxtls_free(record.data);
            return tls12_client_ske_fail(ctx, TLS_ALERT_INTERNAL_ERROR, rc);
        }
        ctx->dhe_ctx = dhe_ctx;
        rc = noxtls_tls12_dhe_recv_server_key_exchange(ctx, dhe_ctx, record.data, record.length);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            /* The alert has been sent. */
            (void)noxtls_tls_dhe_context_free(dhe_ctx);
            (void)noxtls_free(dhe_ctx);
            ctx->dhe_ctx = NULL;
            (void)noxtls_free(record.data);
            return rc;
        }
        (void)tls12_transcript_add_rx(ctx, record.data, record.length);
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_SUCCESS;
    }
    
    if(is_rsa_kex == 0) {
        /* ECDHE: Parse Server Key Exchange noxtls_message first to get server's chosen curve */
        uint32_t msg_offset = 4U;  /* Skip handshake header */
        uint8_t curve_type = 0U;
        uint16_t named_curve = 0U;
        uint8_t public_key_len = 0U;
        ecc_point_t peer_public_key;
        uint8_t ske_alert = (uint8_t)TLS_ALERT_DECODE_ERROR; /* What a failure here reports. */
        
        if(msg_offset >= record.length) {
            (void)noxtls_free(record.data);
            return tls12_client_ske_fail(ctx, ske_alert, NOXTLS_RETURN_FAILED);
        }
        curve_type = record.data[msg_offset];
        msg_offset += 1U;
        (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_server_key_exchange: curve_type=0x%02X\n", curve_type);
        ske_alert = (uint8_t)TLS_ALERT_ILLEGAL_PARAMETER;
        if(curve_type != TLS_EC_CURVE_TYPE_NAMED) {  /* Must be named_curve */
            (void)noxtls_free(record.data);
            return tls12_client_ske_fail(ctx, ske_alert, NOXTLS_RETURN_FAILED);
        }
        
        ske_alert = (uint8_t)TLS_ALERT_DECODE_ERROR;
        if((msg_offset + 2U) > record.length) {
            (void)noxtls_free(record.data);
            return tls12_client_ske_fail(ctx, ske_alert, NOXTLS_RETURN_FAILED);
        }
        named_curve = (uint16_t)(((uint16_t)record.data[msg_offset] << 8U) | (uint16_t)record.data[msg_offset + 1U]);
        msg_offset += 2U;
        (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_server_key_exchange: named_curve=0x%04X\n", named_curve);
        ske_alert = (uint8_t)TLS_ALERT_ILLEGAL_PARAMETER;
        /* Accept NIST curves and X25519/X448 (BoGo / modern peers prefer X25519). */
        if((tls12_is_supported_ec_curve(named_curve) == 0)) {
            (void)noxtls_free(record.data);
            return tls12_client_ske_fail(ctx, ske_alert, NOXTLS_RETURN_FAILED);
        }
        if((ctx->client_groups != NULL) && (ctx->client_groups_count > 0U)) {
            /* The server must pick a group the client offered (allow-list profiles). */
            uint32_t gi = 0U;
            uint32_t group_ok = 0U;

            for(gi = 0U; gi < ctx->client_groups_count; gi += 1U) {
                if(ctx->client_groups[gi] == named_curve) {
                    group_ok = 1U;
                }
            }
            if(group_ok == 0U) {
                (void)noxtls_free(record.data);
                return tls12_client_ske_fail(ctx, ske_alert, NOXTLS_RETURN_FAILED);
            }
        }
        
        ske_alert = (uint8_t)TLS_ALERT_INTERNAL_ERROR;
        tls_ecdhe_context_t *ecdhe_ctx = (tls_ecdhe_context_t*)ctx->ecdhe_ctx;
        if((ecdhe_ctx == NULL) || (ecdhe_ctx->named_group != named_curve)) {
            /* Create or replace ECDHE context with the curve from the server's noxtls_message */
            if(ecdhe_ctx != NULL) {
                (void)noxtls_tls_ecdhe_context_free(ecdhe_ctx);
                (void)noxtls_free(ecdhe_ctx);
                ctx->ecdhe_ctx = NULL;
            }
            (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_server_key_exchange: init ecdhe ctx (group=0x%04X)\n", named_curve);
            ecdhe_ctx = (tls_ecdhe_context_t*)NOXTLS_MALLOC(sizeof(tls_ecdhe_context_t));
            if(ecdhe_ctx == NULL) {
                (void)noxtls_free(record.data);
                return tls12_client_ske_fail(ctx, ske_alert, NOXTLS_RETURN_FAILED);
            }
            rc = noxtls_tls_ecdhe_context_init(ecdhe_ctx, named_curve);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_free(ecdhe_ctx);
                (void)noxtls_free(record.data);
                return tls12_client_ske_fail(ctx, ske_alert, rc);
            }
            (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_server_key_exchange: noxtls_tls_ecdhe_generate_ephemeral_key...\n");
            rc = noxtls_tls_ecdhe_generate_ephemeral_key(ecdhe_ctx);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_tls_ecdhe_context_free(ecdhe_ctx);
                (void)noxtls_free(ecdhe_ctx);
                (void)noxtls_free(record.data);
                return tls12_client_ske_fail(ctx, ske_alert, rc);
            }
            (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_server_key_exchange: local ephemeral key ready\n");
            ctx->ecdhe_ctx = ecdhe_ctx;
        }
        
        /* Public key length */
        ske_alert = (uint8_t)TLS_ALERT_DECODE_ERROR;
        (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_server_key_exchange: reading public_key_len at offset=%u\n", msg_offset);
        if(msg_offset >= record.length) {
            (void)noxtls_free(record.data);
            return tls12_client_ske_fail(ctx, ske_alert, NOXTLS_RETURN_FAILED);
        }
        public_key_len = record.data[msg_offset];
        msg_offset += 1U;
        (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_server_key_exchange: public_key_len=%u\n",
                              public_key_len);
        /* Public key */
        if((msg_offset + public_key_len) > record.length) {
            (void)noxtls_free(record.data);
            return tls12_client_ske_fail(ctx, ske_alert, NOXTLS_RETURN_FAILED);
        }
        
        ske_alert = (uint8_t)TLS_ALERT_ILLEGAL_PARAMETER;
        /* Decode peer public key / raw key share (X25519/X448 are not ECPoint). */
        (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_server_key_exchange: Decoding peer public key...\n");
        if(named_curve == TLS_NAMED_GROUP_X25519) {
            if(public_key_len != 32U) {
                (void)noxtls_free(record.data);
                return tls12_client_ske_fail(ctx, ske_alert, NOXTLS_RETURN_FAILED);
            }
            rc = noxtls_tls_ecdhe_compute_shared_secret_x25519(ecdhe_ctx, &record.data[msg_offset]);
        } else if(named_curve == TLS_NAMED_GROUP_X448) {
            if(public_key_len != 56U) {
                (void)noxtls_free(record.data);
                return tls12_client_ske_fail(ctx, ske_alert, NOXTLS_RETURN_FAILED);
            }
            rc = noxtls_tls_ecdhe_compute_shared_secret_x448(ecdhe_ctx, &record.data[msg_offset]);
        } else {
            rc = noxtls_tls_decode_ecc_point_uncompressed(&record.data[msg_offset], public_key_len,
                                                         &peer_public_key, ecdhe_ctx->curve_type);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_free(record.data);
                return tls12_client_ske_fail(ctx, ske_alert, rc);
            }
            rc = noxtls_tls_ecdhe_compute_shared_secret(ecdhe_ctx, &peer_public_key);
        }
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(record.data);
            return tls12_client_ske_fail(ctx, ske_alert, rc);
        }
        msg_offset += public_key_len;
        rc = noxtls_tls12_client_verify_ske_signature(ctx, record.data, record.length, msg_offset);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(record.data);
            return rc;
        }
        ske_alert = (uint8_t)TLS_ALERT_INTERNAL_ERROR;
        (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_server_key_exchange: Shared secret computed\n");
        /* Create premaster secret from shared secret for TLS 1.2 */
        if((ecdhe_ctx->shared_secret != NULL) && (ecdhe_ctx->shared_secret_len > 0U)) {
            uint32_t premaster_len = (uint32_t)(tls12_get_ecdh_premaster_len(ecdhe_ctx->named_group));
            if((premaster_len == 0U) || (ecdhe_ctx->shared_secret_len < premaster_len) ||
               ((size_t)(premaster_len) > sizeof(ctx->premaster_secret))) {
                (void)noxtls_free(record.data);
                return tls12_client_ske_fail(ctx, ske_alert, NOXTLS_RETURN_FAILED);
            }
            (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] ecdhe premaster_len=%u (group=0x%04X) shared_len=%u\n",
                                  premaster_len, ecdhe_ctx->named_group, ecdhe_ctx->shared_secret_len);
            tls12_fill_premaster_from_shared(ctx->premaster_secret, premaster_len,
                                             ecdhe_ctx->shared_secret, premaster_len);
            ctx->premaster_secret_len = premaster_len;
        } else {
            /* MISRA 15.7: final else path */
            (void)noxtls_debug_printf((const uint8_t *)"ERROR: ECDHE shared secret not available after Server Key Exchange\n");
            (void)noxtls_free(record.data);
            return tls12_client_ske_fail(ctx, ske_alert, NOXTLS_RETURN_FAILED);
        }
    }
    
    /* Append to handshake messages (for Finished verify_data computation) */
    (void)tls12_transcript_add_rx(ctx, record.data, record.length);
    (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_server_key_exchange: Completed\n");
    
    (void)noxtls_free(record.data);
    
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief TLS 1.2 Client: Receive Server Hello Done
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_recv_server_hello_done(tls12_context_t *ctx)
{
    tls_record_t record;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    
    (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_server_hello_done: Starting...\n");
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    
    (void)noxtls_secure_zero((&record), (size_t)(sizeof(record)));
    if(ctx->client_pending_record != NULL) {
        rc = tls12_client_take_pending_record(ctx, &record);
    } else {
        /* MISRA 15.7: final else path */
        rc = tls12_recv_record(ctx, &record);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    if((record.data == NULL) || (record.length < 1U)) {
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_FAILED;
    }
    (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv_server_hello_done: Record received - type=%u, length=%u, hs_type=0x%02X\n",
                          record.type, record.length, (record.length > 0U) ? record.data[0] : 0U);
    
    if((record.type != TLS_RECORD_HANDSHAKE) || (record.length != 4U)) {
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_FAILED;
    }
    
    if(record.data[0] != TLS_HANDSHAKE_SERVER_HELLO_DONE) {
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_FAILED;
    }
    tls12_inc_recv_seq(ctx);
    
    /* Append to handshake messages (for Finished verify_data computation) */
    (void)tls12_transcript_add_rx(ctx, record.data, record.length);
    (void)noxtls_free(record.data);
    
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Client: after ServerKeyExchange (or Certificate), optionally receive CertificateRequest. If the next message is ServerHelloDone, stash it for recv_server_hello_done.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_client_recv_optional_certificate_request(tls12_context_t *ctx)
{
    tls_record_t record;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    ctx->client_auth_requested = 0U;
    (void)noxtls_secure_zero((&record), (size_t)(sizeof(record)));
    if(ctx->client_pending_record != NULL) {
        rc = tls12_client_take_pending_record(ctx, &record);
    } else {
        /* MISRA 15.7: final else path */
        rc = tls12_recv_record(ctx, &record);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    if((record.data == NULL) || (record.length < 4U) || (record.type != TLS_RECORD_HANDSHAKE)) {
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_FAILED;
    }
#if NOXTLS_FEATURE_TLS12_PSK
    if((record.data[0] == TLS_HANDSHAKE_CERTIFICATE_REQUEST) &&
       (tls12_psk_negotiated(ctx) != TLS12_PSK_KX_NONE) && (tls12_psk_negotiated(ctx) != TLS12_PSK_KX_RSA)) {
        /* RFC 4279: a PSK server sends no CertificateRequest. */
        (void)noxtls_free(record.data);
        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNEXPECTED_MESSAGE);
        return NOXTLS_RETURN_TLS_ERROR;
    }
#endif
    if(record.data[0] == TLS_HANDSHAKE_CERTIFICATE_REQUEST) {
        uint32_t hs_body_len = 0U;
        uint32_t hs_total = 0U;
        hs_body_len = ((uint32_t)record.data[1] << 16U) | ((uint32_t)record.data[2] << 8U) |
                      (uint32_t)record.data[3];
        hs_total = 4U + hs_body_len;
        if(hs_total > record.length) {
            /* Fragmented CertificateRequest: fall back to full message recv. */
            ctx->client_pending_record = record.data;
            ctx->client_pending_record_len = record.length;
            ctx->client_pending_record_type = record.type;
            {
                uint8_t *msg = NULL;
                uint32_t msg_len = 0U;
                rc = tls12_recv_handshake_message(ctx, TLS_HANDSHAKE_CERTIFICATE_REQUEST, 0U, &msg, &msg_len);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                (void)tls12_transcript_add_rx(ctx, msg, msg_len);
                rc = tls12_client_on_certificate_request(ctx, msg, msg_len);
                (void)noxtls_free(msg);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
            }
            ctx->client_auth_requested = 1U;
            return NOXTLS_RETURN_SUCCESS;
        }
        tls12_inc_recv_seq(ctx);
        (void)tls12_transcript_add_rx(ctx, record.data, hs_total);
        rc = tls12_client_on_certificate_request(ctx, record.data, hs_total);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(record.data);
            return rc;
        }
        ctx->client_auth_requested = 1U;
        if(record.length > hs_total) {
            uint32_t rem = (uint32_t)(record.length - hs_total);
            uint8_t *stash = (uint8_t *)NOXTLS_MALLOC(rem);
            if(stash == NULL) {
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            }
            (void)noxtls_copy_u8(stash, (size_t)((size_t)rem), &record.data[hs_total], (size_t)((size_t)rem));
            (void)noxtls_free(record.data);
            ctx->client_pending_record = stash;
            ctx->client_pending_record_len = rem;
            ctx->client_pending_record_type = TLS_RECORD_HANDSHAKE;
            return NOXTLS_RETURN_SUCCESS;
        }
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_SUCCESS;
    }
    if(record.data[0] == TLS_HANDSHAKE_SERVER_HELLO_DONE) {
        /* No client authentication: only the PRF hash is needed from here on. */
        tls12_transcript_keep(ctx, tls12_th_prf_mask(ctx));
        ctx->client_pending_record = record.data;
        ctx->client_pending_record_len = record.length;
        ctx->client_pending_record_type = record.type;
        return NOXTLS_RETURN_SUCCESS;
    }
    (void)noxtls_free(record.data);
    return NOXTLS_RETURN_FAILED;
}

/**
 * @brief Send TLS 1.2 client certificate.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_client_send_certificate(tls12_context_t *ctx)
{
    uint8_t *msg = NULL;
    uint32_t offset = 0U;
    uint32_t cert_list_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    msg = ctx->handshake_workspace;
    if(msg == NULL) {
        msg = (uint8_t *)NOXTLS_MALLOC(TLS_HANDSHAKE_WORKSPACE_SIZE);
        if(msg == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
    }

    msg[offset] = TLS_HANDSHAKE_CERTIFICATE;
    offset += 1U;
    msg[offset] = 0;
    offset += 1U;
    msg[offset] = 0;
    offset += 1U;
    msg[offset] = 0;
    offset += 1U;

    if((ctx->client_certificate_type == TLS_CERT_TYPE_RAW_PUBLIC_KEY) &&
       (ctx->own_client_cert != NULL) && (ctx->own_client_cert_len > 0U)) {
        /* RFC 7250 section 3: the configured SubjectPublicKeyInfo, without the certificate
         * list of the X.509 form. */
        if((offset + 3U + ctx->own_client_cert_len) > TLS_HANDSHAKE_WORKSPACE_SIZE) {
            if(msg != ctx->handshake_workspace) {
                NOXTLS_SECURE_FREE(msg, TLS_HANDSHAKE_WORKSPACE_SIZE);
            }
            return NOXTLS_RETURN_FAILED;
        }
        msg[offset] = (uint8_t)((ctx->own_client_cert_len >> 16U) & 0xffu);
        offset += 1U;
        msg[offset] = (uint8_t)((ctx->own_client_cert_len >> 8U) & 0xffu);
        offset += 1U;
        msg[offset] = (uint8_t)(ctx->own_client_cert_len & 0xffu);
        offset += 1U;
        (void)noxtls_copy_u8(&msg[offset], (size_t)ctx->own_client_cert_len, ctx->own_client_cert,
                             (size_t)ctx->own_client_cert_len);
        offset += ctx->own_client_cert_len;
    } else if((ctx->own_client_cert != NULL) && (ctx->own_client_cert_len > 0U)) {
        cert_list_len = 3U + ctx->own_client_cert_len;
        msg[offset] = (uint8_t)((((uint32_t)cert_list_len) >> 16U) & 0xffu);
        offset += 1U;
        msg[offset] = (uint8_t)((((uint32_t)cert_list_len) >> 8U) & 0xffu);
        offset += 1U;
        msg[offset] = (uint8_t)(cert_list_len & 0xffu);
        offset += 1U;
        msg[offset] = (uint8_t)((ctx->own_client_cert_len >> 16U) & 0xffu);
        offset += 1U;
        msg[offset] = (uint8_t)((ctx->own_client_cert_len >> 8U) & 0xffu);
        offset += 1U;
        msg[offset] = (uint8_t)(ctx->own_client_cert_len & 0xffu);
        offset += 1U;
        if((offset + ctx->own_client_cert_len) > TLS_HANDSHAKE_WORKSPACE_SIZE) {
            if(msg != ctx->handshake_workspace) {
                NOXTLS_SECURE_FREE(msg, TLS_HANDSHAKE_WORKSPACE_SIZE);
            }
            return NOXTLS_RETURN_FAILED;
        }
        (void)noxtls_copy_u8(&msg[offset], (size_t)((size_t)ctx->own_client_cert_len), ctx->own_client_cert, (size_t)((size_t)ctx->own_client_cert_len));
        offset += ctx->own_client_cert_len;
    } else {
        /* Empty certificate_list (optional client auth). */
        msg[offset] = 0;
        offset += 1U;
        msg[offset] = 0;
        offset += 1U;
        msg[offset] = 0;
        offset += 1U;
    }

    {
        uint32_t hs_len = (uint32_t)(offset - 4U);
        msg[1] = (uint8_t)((((uint32_t)hs_len) >> 16U) & 0xffu);
        msg[2] = (uint8_t)((((uint32_t)hs_len) >> 8U) & 0xffu);
        msg[3] = (uint8_t)(hs_len & 0xffu);
    }
    (void)tls12_transcript_add_tx(ctx, msg, offset);
    rc = tls12_send_handshake_record(ctx, msg, offset);
    if(msg != ctx->handshake_workspace) {
        NOXTLS_SECURE_FREE(msg, TLS_HANDSHAKE_WORKSPACE_SIZE);
    } else if(ctx->handshake_workspace != NULL) {
        (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
    } else {
         /* MISRA 15.7: no remaining alternative */
     }
    return rc;
}

/**
 * @brief Send TLS 1.2 client certificate verify.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_client_send_certificate_verify(tls12_context_t *ctx)
{
    uint8_t *msg = NULL;
    uint32_t offset = 0U;
    uint8_t sig_buf[NOXTLS_TLS12_RSA_SIG_MAX];
    uint32_t sig_len = (uint32_t)sizeof(sig_buf);
    uint16_t sig_scheme = 0U;
    uint8_t digest[TLS_MAX_SECRET_LEN];
    uint32_t digest_len = 0U;
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if((ctx->own_client_cert == NULL) || (ctx->own_client_cert_len == 0U)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    /* Scheme chosen from the CertificateRequest; none for TLS 1.0/1.1 (not supported). */
    sig_scheme = ctx->client_cv_scheme;
    if(tls12_th_mask_for_scheme(sig_scheme) == 0U) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    hash_algo = (tls12_th_mask_for_scheme(sig_scheme) == TLS12_TH_BIT(TLS12_TH_SHA384)) ?
                NOXTLS_HASH_SHA_384 : NOXTLS_HASH_SHA_256;
    /* RFC 5246 7.4.8: the signature covers Hash(handshake_messages) through ClientKeyExchange. */
    rc = tls12_transcript_hash(ctx, hash_algo, digest, &digest_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
#if NOXTLS_FEATURE_ASYNC_PRIVATE_KEY
    if((ctx->client_private_key_handle != NULL) &&
       ((ctx->client_private_rsa != NULL) || (ctx->client_private_ecdsa != NULL))) {
        const noxtls_crypto_provider_t *prov = ctx->crypto_provider;
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
        if((prov != NULL) && (prov->ops != NULL)) {
            if((ctx->client_private_rsa != NULL) && (prov->ops->rsa_sign != NULL)) {
                rc = prov->ops->rsa_sign(prov->ctx, ctx->client_private_key_handle, digest, digest_len,
                                         sig_buf, &sig_len, NOXTLS_CRYPTO_HASH_PREHASHED);
            } else if((ctx->client_private_ecdsa != NULL) && (prov->ops->ecdsa_sign != NULL)) {
                rc = prov->ops->ecdsa_sign(prov->ctx, ctx->client_private_key_handle, digest, digest_len,
                                           sig_buf, &sig_len, NOXTLS_CRYPTO_HASH_PREHASHED);
            } else {
                /* MISRA 15.7: no operation for this key type */
            }
        }
        if((rc == NOXTLS_RETURN_SUCCESS) && ((sig_len == 0U) || (sig_len > (uint32_t)sizeof(sig_buf)))) {
            rc = NOXTLS_RETURN_FAILED;
        }
    } else
#endif
    if(ctx->client_private_rsa != NULL) {
#if NOXTLS_FEATURE_RSA
        rc = noxtls_rsa_sign_digest((rsa_key_t *)ctx->client_private_rsa, digest, digest_len,
                                    sig_buf, &sig_len, hash_algo);
#else
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    } else if(ctx->client_private_ecdsa != NULL) {
#if NOXTLS_FEATURE_ECDSA
        ecdsa_signature_t esig;
        uint32_t der_len = 0U;
        const ecc_key_t *eckey = (const ecc_key_t *)ctx->client_private_ecdsa;
        uint32_t coord_size = (eckey->curve != NULL) ? eckey->curve->size : 32U;
        rc = noxtls_ecdsa_signature_init(&esig, coord_size);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            noxtls_secure_zero(digest, sizeof(digest));
            return rc;
        }
        rc = noxtls_ecdsa_sign_digest(eckey, digest, digest_len, &esig);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            der_len = tls12_ecdsa_signature_to_der(&esig, sig_buf, (uint32_t)sizeof(sig_buf));
            if(der_len == 0U) {
                rc = NOXTLS_RETURN_FAILED;
            } else {
                sig_len = der_len;
            }
        }
        (void)noxtls_ecdsa_signature_free(&esig);
#else
        rc = NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    } else {
        /* MISRA 15.7: final else path */
        rc = NOXTLS_RETURN_FAILED;
    }
    noxtls_secure_zero(digest, sizeof(digest));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    /* Signed: from here on only the PRF hash is needed (CertificateVerify is hashed with it). */
    tls12_transcript_keep(ctx, tls12_th_prf_mask(ctx));

    msg = ctx->handshake_workspace;
    if(msg == NULL) {
        msg = (uint8_t *)NOXTLS_MALLOC(TLS_HANDSHAKE_WORKSPACE_SIZE);
        if(msg == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
    }
    msg[offset] = TLS_HANDSHAKE_CERTIFICATE_VERIFY;
    offset += 1U;
    msg[offset] = 0;
    offset += 1U;
    msg[offset] = 0;
    offset += 1U;
    msg[offset] = 0;
    offset += 1U;
    msg[offset] = (uint8_t)((((uint32_t)(sig_scheme) >> 8U)) & 0xffu);
    offset += 1U;
    msg[offset] = (uint8_t)(sig_scheme & 0xffu);
    offset += 1U;
    msg[offset] = (uint8_t)((((uint32_t)sig_len) >> 8U) & 0xffu);
    offset += 1U;
    msg[offset] = (uint8_t)(sig_len & 0xffu);
    offset += 1U;
    if((offset + sig_len) > TLS_HANDSHAKE_WORKSPACE_SIZE) {
        if(msg != ctx->handshake_workspace) {
            NOXTLS_SECURE_FREE(msg, TLS_HANDSHAKE_WORKSPACE_SIZE);
        }
        return NOXTLS_RETURN_FAILED;
    }
    (void)noxtls_copy_u8(&msg[offset], (size_t)((size_t)sig_len), sig_buf, (size_t)((size_t)sig_len));
    offset += sig_len;
    {
        uint32_t hs_len = (uint32_t)(offset - 4U);
        msg[1] = (uint8_t)((((uint32_t)hs_len) >> 16U) & 0xffu);
        msg[2] = (uint8_t)((((uint32_t)hs_len) >> 8U) & 0xffu);
        msg[3] = (uint8_t)(hs_len & 0xffu);
    }
    (void)tls12_transcript_add_tx(ctx, msg, offset);
    rc = tls12_send_handshake_record(ctx, msg, offset);
    if(msg != ctx->handshake_workspace) {
        NOXTLS_SECURE_FREE(msg, TLS_HANDSHAKE_WORKSPACE_SIZE);
    } else if(ctx->handshake_workspace != NULL) {
        (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
    } else {
         /* MISRA 15.7: no remaining alternative */
     }
    return rc;
}

/**
 * @brief TLS 1.2 Client: Send Client Key Exchange
 *
 * For RSA key exchange:
 * - Generate premaster secret (48 bytes: 2 bytes version + 46 bytes random)
 * - Encrypt with server's public key
 * - Send encrypted premaster secret
 *
 * For ECDHE:
 * - Send client's ephemeral public key
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_send_client_key_exchange(tls12_context_t *ctx)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
#if NOXTLS_FEATURE_DTLS_ECJPAKE
    if(noxtls_tls12_ecjpake_negotiated(ctx) != 0) {
        return tls12_ecjpake_send_client_key_exchange(ctx);
    }
#endif
#if NOXTLS_FEATURE_TLS12_PSK
    if(tls12_psk_negotiated(ctx) != TLS12_PSK_KX_NONE) {
        return tls12_psk_send_key_exchange(ctx, (uint8_t)TLS_HANDSHAKE_CLIENT_KEY_EXCHANGE);
    }
#endif
    uint8_t *client_key_exchange = ctx->handshake_workspace;
    if(client_key_exchange == NULL) {
        client_key_exchange = (uint8_t*)NOXTLS_MALLOC(TLS_CLIENT_KEY_EXCHANGE_MAX_LEN);
        if(client_key_exchange == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
    }
    uint32_t offset = 0U;
#if NOXTLS_FEATURE_RSA && TLS12_STATIC_RSA_KEX_REACHABLE
    drbg_state_t drbg_state;
#endif
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    
    /* Build Client Key Exchange noxtls_message */
    client_key_exchange[offset] = TLS_HANDSHAKE_CLIENT_KEY_EXCHANGE;
    offset += 1U;
    client_key_exchange[offset] = 0x00U; /* Length (3 bytes) - placeholder */
    offset += 1U;
    client_key_exchange[offset] = 0x00U;
    offset += 1U;
    client_key_exchange[offset] = 0x00U;
    offset += 1U;
    
    /* Determine key exchange method based on cipher suite */
    /* Check if cipher suite uses RSA key exchange */
    int is_rsa_kex = ((((ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_3DES_EDE_CBC_SHA) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA256) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA256) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_ARIA_128_CBC_SHA256) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_ARIA_256_CBC_SHA384) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CCM) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_256_CCM) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CCM_8) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_256_CCM_8) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_128_GCM_SHA256) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_256_GCM_SHA384))) ? 1 : 0);
    
    if(is_rsa_kex != 0) {
#if NOXTLS_FEATURE_RSA && TLS12_STATIC_RSA_KEX_REACHABLE
        /* RFC 5246 7.4.2: static RSA key transport needs keyEncipherment in the server Key Usage.
         * Use a disjoint workspace slice (offset TLS_CLIENT_KEY_EXCHANGE_MAX_LEN) so copying
         * encrypted_premaster into client_key_exchange[6..] never overlaps for RSA-2048/3072/4096. */
        int encrypted_premaster_owned = 0;
        uint8_t *encrypted_premaster = NULL;
        if(tls12_peer_cert_allows_usage(ctx->server_cert_parsed, X509_KEY_USAGE_KEY_ENCIPHERMENT) == 0) {
            if(client_key_exchange != ctx->handshake_workspace) {
                NOXTLS_SECURE_FREE(client_key_exchange, TLS_CLIENT_KEY_EXCHANGE_MAX_LEN);
            } else if(ctx->handshake_workspace != NULL) {
                (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
            } else {
                       /* MISRA 15.7: no remaining alternative */
                   }
            return NOXTLS_RETURN_CERT_VERIFY_FAILED;
        }
        if((ctx->handshake_workspace != NULL) &&
           ((uint32_t)TLS_HANDSHAKE_WORKSPACE_SIZE >= ((uint32_t)TLS_CLIENT_KEY_EXCHANGE_MAX_LEN * 2U))) {
            encrypted_premaster = &ctx->handshake_workspace[TLS_CLIENT_KEY_EXCHANGE_MAX_LEN];
        } else {
            encrypted_premaster = (uint8_t*)NOXTLS_MALLOC(TLS_CLIENT_KEY_EXCHANGE_MAX_LEN);
            encrypted_premaster_owned = 1;
        }
        if(encrypted_premaster == NULL) {
            if(client_key_exchange != ctx->handshake_workspace) {
                NOXTLS_SECURE_FREE(client_key_exchange, TLS_CLIENT_KEY_EXCHANGE_MAX_LEN);
            } else if(ctx->handshake_workspace != NULL) {
                (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
            } else {
                       /* MISRA 15.7: no remaining alternative */
                   }
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        uint32_t encrypted_premaster_len = 0U;
        /* RSA Key Exchange: Generate and encrypt premaster secret */
        /* Generate premaster secret: 2 bytes version + 46 bytes random */
        /* The premaster secret starts with ClientHello.client_version (RFC 5246 7.4.7.1),
         * which is the context version: {254, 253} for DTLS 1.2 (RFC 6347). */
        uint16_t ver = (uint16_t)ctx->base.base.version;
        ctx->premaster_secret[0] = (uint8_t)((((uint32_t)(ver) >> 8U)) & 0xFFU);
        ctx->premaster_secret[1] = (uint8_t)(ver & 0xFFU);
        
        /* Generate 46 random bytes */
        {
            noxtls_return_t drbg_rc = drbg_instantiate(&drbg_state, DRBG_AES256, NULL, 0, NULL, 0, NULL, 0U);
            if(drbg_rc == NOXTLS_RETURN_SUCCESS) {
                drbg_rc = drbg_generate(&drbg_state, &ctx->premaster_secret[2], 46 * 8, NULL, 0U);
            }
            (void)noxtls_drbg_uninstantiate(&drbg_state);
            rc = drbg_rc;
        }
        if(rc != NOXTLS_RETURN_SUCCESS) {
            if(encrypted_premaster_owned != 0) {
                NOXTLS_SECURE_FREE(encrypted_premaster, TLS_CLIENT_KEY_EXCHANGE_MAX_LEN);
            }
            if(client_key_exchange != ctx->handshake_workspace) {
                NOXTLS_SECURE_FREE(client_key_exchange, TLS_CLIENT_KEY_EXCHANGE_MAX_LEN);
            } else if(ctx->handshake_workspace != NULL) {
                (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
            } else {
                       /* MISRA 15.7: no remaining alternative */
                   }
            return NOXTLS_RETURN_FAILED;
        }
        ctx->premaster_secret_len = 48U;

        if(ctx->server_cert_parsed == NULL) {
            (void)noxtls_debug_printf((const uint8_t *)"ERROR: RSA key exchange requires server certificate to be parsed\n");
            if(encrypted_premaster_owned != 0) {
                NOXTLS_SECURE_FREE(encrypted_premaster, TLS_CLIENT_KEY_EXCHANGE_MAX_LEN);
            }
            if(client_key_exchange != ctx->handshake_workspace) {
                NOXTLS_SECURE_FREE(client_key_exchange, TLS_CLIENT_KEY_EXCHANGE_MAX_LEN);
            } else if(ctx->handshake_workspace != NULL) {
                (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
            } else {
                       /* MISRA 15.7: no remaining alternative */
                   }
            return NOXTLS_RETURN_FAILED;
        }
        {
            x509_certificate_t *cert = (x509_certificate_t *)ctx->server_cert_parsed;
            const uint8_t *mod_ptr = NULL;
            const uint8_t *exp_ptr = NULL;
            uint32_t mod_len = 0U;
            uint32_t exp_len = 0U;
            if((cert->rsa_modulus == NULL) || (cert->rsa_exponent == NULL)) {
                (void)noxtls_debug_printf((const uint8_t *)"ERROR: Server certificate has no RSA public key\n");
                if(encrypted_premaster_owned != 0) {
                    NOXTLS_SECURE_FREE(encrypted_premaster, TLS_CLIENT_KEY_EXCHANGE_MAX_LEN);
                }
                if(client_key_exchange != ctx->handshake_workspace) {
                    NOXTLS_SECURE_FREE(client_key_exchange, TLS_CLIENT_KEY_EXCHANGE_MAX_LEN);
                } else if(ctx->handshake_workspace != NULL) {
                    (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
                } else {
                           /* MISRA 15.7: no remaining alternative */
                       }
                return NOXTLS_RETURN_FAILED;
            }
            mod_ptr = cert->rsa_modulus;
            mod_len = cert->rsa_modulus_len;
            exp_ptr = cert->rsa_exponent;
            exp_len = cert->rsa_exponent_len;
            /* DER INTEGER may include a leading 0x00 when the high bit is set. */
            if((mod_len > 0U) && (mod_ptr[0] == 0x00u)) {
                mod_ptr = &mod_ptr[1];
                mod_len -= 1U;
            }
            if((exp_len > 0U) && (exp_ptr[0] == 0x00u)) {
                exp_ptr = &exp_ptr[1];
                exp_len -= 1U;
            }
            {
                rsa_key_size_t key_size = RSA_2048_BIT;
                if(noxtls_tls12_rsa_key_size(mod_len, &key_size) != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_debug_printf((const uint8_t *)"ERROR: Unsupported RSA key size %u\n", mod_len);
                    if(encrypted_premaster_owned != 0) {
                        NOXTLS_SECURE_FREE(encrypted_premaster, TLS_CLIENT_KEY_EXCHANGE_MAX_LEN);
                    }
                    if(client_key_exchange != ctx->handshake_workspace) {
                        NOXTLS_SECURE_FREE(client_key_exchange, TLS_CLIENT_KEY_EXCHANGE_MAX_LEN);
                    } else if(ctx->handshake_workspace != NULL) {
                        (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
                    } else {
                         /* MISRA 15.7: no remaining alternative */
                     }
                    return NOXTLS_RETURN_FAILED;
                }
                {
                    rsa_key_t rsa_pub;
                    /* Public key only: n and e at their significant length (no d/CRT buffers). */
                    rc = noxtls_rsa_key_init_public(&rsa_pub, key_size, mod_ptr, mod_len, exp_ptr, exp_len);
                    if(rc != NOXTLS_RETURN_SUCCESS) {
                        if(encrypted_premaster_owned != 0) {
                            NOXTLS_SECURE_FREE(encrypted_premaster, TLS_CLIENT_KEY_EXCHANGE_MAX_LEN);
                        }
                        if(client_key_exchange != ctx->handshake_workspace) {
                            NOXTLS_SECURE_FREE(client_key_exchange, TLS_CLIENT_KEY_EXCHANGE_MAX_LEN);
                        } else if(ctx->handshake_workspace != NULL) {
                            (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
                        } else {
                             /* MISRA 15.7: no remaining alternative */
                         }
                        return rc;
                    }
                    encrypted_premaster_len = TLS_CLIENT_KEY_EXCHANGE_MAX_LEN;
                    rc = noxtls_rsa_encrypt(&rsa_pub, ctx->premaster_secret, 48, encrypted_premaster, &encrypted_premaster_len);
                    (void)noxtls_rsa_key_free(&rsa_pub);
                    if(rc != NOXTLS_RETURN_SUCCESS) {
                        (void)noxtls_debug_printf((const uint8_t *)"ERROR: RSA encrypt premaster failed: %d\n", rc);
                        if(encrypted_premaster_owned != 0) {
                            NOXTLS_SECURE_FREE(encrypted_premaster, TLS_CLIENT_KEY_EXCHANGE_MAX_LEN);
                        }
                        if(client_key_exchange != ctx->handshake_workspace) {
                            NOXTLS_SECURE_FREE(client_key_exchange, TLS_CLIENT_KEY_EXCHANGE_MAX_LEN);
                        } else if(ctx->handshake_workspace != NULL) {
                            (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
                        } else {
                             /* MISRA 15.7: no remaining alternative */
                         }
                        return rc;
                    }
                }
            }
        }

        /* Encrypted premaster secret length (2 bytes) */
        client_key_exchange[offset] = (uint8_t)((((uint32_t)encrypted_premaster_len) >> 8U) & 0xFFU);
        offset += 1U;
        client_key_exchange[offset] = (uint8_t)(encrypted_premaster_len & 0xFFU);
        offset += 1U;
        
        /* Encrypted premaster secret */
        if((offset + encrypted_premaster_len) > TLS_CLIENT_KEY_EXCHANGE_MAX_LEN) {
            if(encrypted_premaster_owned != 0) {
                NOXTLS_SECURE_FREE(encrypted_premaster, TLS_CLIENT_KEY_EXCHANGE_MAX_LEN);
            }
            if(client_key_exchange != ctx->handshake_workspace) {
                NOXTLS_SECURE_FREE(client_key_exchange, TLS_CLIENT_KEY_EXCHANGE_MAX_LEN);
            } else if(ctx->handshake_workspace != NULL) {
                (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
            } else {
                       /* MISRA 15.7: no remaining alternative */
                   }
            return NOXTLS_RETURN_FAILED;
        }
        (void)noxtls_copy_u8(&client_key_exchange[offset], (size_t)((size_t)encrypted_premaster_len), encrypted_premaster, (size_t)((size_t)encrypted_premaster_len));
        offset += encrypted_premaster_len;
        if(encrypted_premaster_owned != 0) {
            NOXTLS_SECURE_FREE(encrypted_premaster, TLS_CLIENT_KEY_EXCHANGE_MAX_LEN);
        }
#else
        if(client_key_exchange != ctx->handshake_workspace) {
            NOXTLS_SECURE_FREE(client_key_exchange, TLS_CLIENT_KEY_EXCHANGE_MAX_LEN);
        } else if(ctx->handshake_workspace != NULL) {
            (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
        } else {
            /* MISRA 15.7: no remaining alternative */
        }
        return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    } else if(ctx->dhe_ctx != NULL) {
        /* DHE: Send client's ephemeral public key */
        tls_dhe_context_t *dhe_ctx = (tls_dhe_context_t*)ctx->dhe_ctx;
        client_key_exchange[offset] = (uint8_t)((dhe_ctx->p_len >> 8U) & 0xFFU);
        offset += 1U;
        client_key_exchange[offset] = (uint8_t)(dhe_ctx->p_len & 0xFFU);
        offset += 1U;
        if((offset + dhe_ctx->p_len) > TLS_CLIENT_KEY_EXCHANGE_MAX_LEN) {
            if(client_key_exchange != ctx->handshake_workspace) {
                NOXTLS_SECURE_FREE(client_key_exchange, TLS_CLIENT_KEY_EXCHANGE_MAX_LEN);
            } else if(ctx->handshake_workspace != NULL) {
                (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
            } else {
                       /* MISRA 15.7: no remaining alternative */
                   }
            return NOXTLS_RETURN_FAILED;
        }
        (void)noxtls_copy_u8(&client_key_exchange[offset], (size_t)((size_t)dhe_ctx->p_len), dhe_ctx->client_public, (size_t)((size_t)dhe_ctx->p_len));
        offset += dhe_ctx->p_len;
    } else {
        /* ECDHE: Send client's ephemeral public key */
        tls_ecdhe_context_t *ecdhe_ctx = (tls_ecdhe_context_t*)ctx->ecdhe_ctx;
        
        if(ecdhe_ctx == NULL) {
            /* Initialize ECDHE context if not already done */
            uint16_t named_group = 0U;
            if(tls12_cipher_suite_to_named_curve(ctx->cipher_suite, &named_group) != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_debug_printf((const uint8_t *)"ERROR: Failed to determine named curve for cipher suite 0x%04X\n", ctx->cipher_suite);
                if(client_key_exchange != ctx->handshake_workspace) {
                    NOXTLS_SECURE_FREE(client_key_exchange, TLS_CLIENT_KEY_EXCHANGE_MAX_LEN);
                } else if(ctx->handshake_workspace != NULL) {
                    (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
                } else {
                           /* MISRA 15.7: no remaining alternative */
                       }
                return NOXTLS_RETURN_FAILED;
            }
            
            ecdhe_ctx = (tls_ecdhe_context_t*)NOXTLS_MALLOC(sizeof(tls_ecdhe_context_t));
            if(ecdhe_ctx == NULL) {
                if(client_key_exchange != ctx->handshake_workspace) {
                    NOXTLS_SECURE_FREE(client_key_exchange, TLS_CLIENT_KEY_EXCHANGE_MAX_LEN);
                } else if(ctx->handshake_workspace != NULL) {
                    (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
                } else {
                           /* MISRA 15.7: no remaining alternative */
                       }
                return NOXTLS_RETURN_FAILED;
            }
            
            rc = noxtls_tls_ecdhe_context_init(ecdhe_ctx, named_group);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_free(ecdhe_ctx);
                if(client_key_exchange != ctx->handshake_workspace) {
                    NOXTLS_SECURE_FREE(client_key_exchange, TLS_CLIENT_KEY_EXCHANGE_MAX_LEN);
                } else if(ctx->handshake_workspace != NULL) {
                    (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
                } else {
                           /* MISRA 15.7: no remaining alternative */
                       }
                return rc;
            }
            
            /* Generate ephemeral key pair */
            rc = noxtls_tls_ecdhe_generate_ephemeral_key(ecdhe_ctx);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_tls_ecdhe_context_free(ecdhe_ctx);
                (void)noxtls_free(ecdhe_ctx);
                if(client_key_exchange != ctx->handshake_workspace) {
                    NOXTLS_SECURE_FREE(client_key_exchange, TLS_CLIENT_KEY_EXCHANGE_MAX_LEN);
                } else if(ctx->handshake_workspace != NULL) {
                    (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
                } else {
                           /* MISRA 15.7: no remaining alternative */
                       }
                return rc;
            }
            
            ctx->ecdhe_ctx = ecdhe_ctx;
        }
        
        /* Get encoded public key */
        uint8_t public_key_encoded[133];  /* Max: 1 + 2*66 for P-521 */
        uint32_t public_key_len = (uint32_t)sizeof(public_key_encoded);
        rc = noxtls_tls_ecdhe_get_public_key_encoded(ecdhe_ctx, public_key_encoded, &public_key_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            if(client_key_exchange != ctx->handshake_workspace) {
                NOXTLS_SECURE_FREE(client_key_exchange, TLS_CLIENT_KEY_EXCHANGE_MAX_LEN);
            } else if(ctx->handshake_workspace != NULL) {
                (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
            } else {
                       /* MISRA 15.7: no remaining alternative */
                   }
            return rc;
        }
        
        /* Public key length */
        client_key_exchange[offset] = (uint8_t)(public_key_len & 0xFFU);
        offset += 1U;
        
        /* Public key */
        if((offset + public_key_len) > TLS_CLIENT_KEY_EXCHANGE_MAX_LEN) {
            if(client_key_exchange != ctx->handshake_workspace) {
                NOXTLS_SECURE_FREE(client_key_exchange, TLS_CLIENT_KEY_EXCHANGE_MAX_LEN);
            } else if(ctx->handshake_workspace != NULL) {
                (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
            } else {
                       /* MISRA 15.7: no remaining alternative */
                   }
            return NOXTLS_RETURN_FAILED;
        }
        (void)noxtls_copy_u8(&client_key_exchange[offset], (size_t)((size_t)public_key_len), public_key_encoded, (size_t)((size_t)public_key_len));
        offset += public_key_len;
        
        /* Extract premaster secret from ECDHE context (should be computed after receiving server's key) */
        /* For now, we'll compute it after receiving Server Key Exchange */
    }
    
    /* Update handshake noxtls_message length */
    uint32_t handshake_len = (uint32_t)(offset - 4U);
    client_key_exchange[1] = (uint8_t)((((uint32_t)handshake_len) >> 16U) & 0xFFU);
    client_key_exchange[2] = (uint8_t)((((uint32_t)handshake_len) >> 8U) & 0xFFU);
    client_key_exchange[3] = (uint8_t)(handshake_len & 0xFFU);
    
    /* Append to handshake messages (for Finished verify_data computation) */
    (void)tls12_transcript_add_tx(ctx, client_key_exchange, offset);
    if(ctx->extended_master_secret_negotiated != 0U) {
        (void)tls12_transcript_capture_session_hash(ctx);
    }
    
    /* Send via record layer */
    rc = noxtls_tls_send_record(&ctx->base.base, TLS_RECORD_HANDSHAKE, client_key_exchange, offset);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        tls12_inc_send_seq(ctx);
#if !NOXTLS_TLS_RETAIN_PEER_CERT
        /* Last use of the server certificate key (RSA key transport); chain, hostname and the
         * ServerKeyExchange signature were verified earlier: keep only the DER. */
        tls12_release_peer_cert_parsed(ctx, 0);
#endif
    }
    if(client_key_exchange != ctx->handshake_workspace) {
        NOXTLS_SECURE_FREE(client_key_exchange, TLS_CLIENT_KEY_EXCHANGE_MAX_LEN);
    } else if(ctx->handshake_workspace != NULL) {
        (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
    } else {
               /* MISRA 15.7: no remaining alternative */
           }
    return rc;
}

/**
 * @brief TLS 1.2 Client: Send Change Cipher Spec
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_BAD_STATE on an established or closed connection, or when the ChangeCipherSpec of the current keys was already sent (or received).
 */
noxtls_return_t noxtls_tls12_send_change_cipher_spec(tls12_context_t *ctx)
{
    uint8_t change_cipher_spec = 0x01U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(tls12_ccs_allowed(ctx, ctx->ccs_write_done) == 0) {
        return NOXTLS_RETURN_BAD_STATE;
    }
    
    if(ctx->renegotiation_in_progress != 0U) {
        rc = tls12_seal_and_send(ctx, TLS_RECORD_CHANGE_CIPHER_SPEC, &change_cipher_spec, 1U);
    } else {
        rc = noxtls_tls_send_record(&ctx->base.base, TLS_RECORD_CHANGE_CIPHER_SPEC, &change_cipher_spec, 1U);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        tls12_inc_send_seq(ctx);
        /* Reset sequence number for new cipher state */
        if(ctx->base.base.role == TLS_ROLE_CLIENT) {
            ctx->client_seq_num = 0U;
        } else {
            ctx->server_seq_num = 0U;
        }
        ctx->active_write_cipher_suite = ctx->cipher_suite;
        ctx->active_write_use_etm = ctx->use_encrypt_then_mac;
        ctx->ccs_write_done = 1U;
        tls12_dtls_on_send_ccs(ctx);
    }
    return rc;
}

/**
 * @brief TLS 1.2 Client: Send Finished
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_send_finished(tls12_context_t *ctx)
{
    uint8_t finished[TLS_MAX_SECRET_LEN];
    uint32_t offset = 0U;
    
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    
    /* Build Finished noxtls_message */
    finished[offset] = TLS_HANDSHAKE_FINISHED;
    offset += 1U;
    finished[offset] = 0x00U; /* Length (3 bytes) */
    offset += 1U;
    finished[offset] = 0x00U;
    offset += 1U;
    finished[offset] = (uint8_t)TLS_FINISHED_VERIFY_DATA_LEN_12; /* verify_data length */
    offset += 1U;
    
    /* Determine hash algorithm based on cipher suite */
    noxtls_hash_algos_t hash_algo = tls12_get_prf_hash(ctx->cipher_suite);
    
    /* Compute verify_data using PRF */
    /* verify_data = PRF(master_secret, "client finished", Hash(handshake_messages))[0..11] */
    if(tls12_compute_finished_verify_data(ctx, s_tls12_label_client_finished, (uint32_t)(sizeof(s_tls12_label_client_finished) - 1U), &finished[offset], hash_algo) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    /* Save for RFC 5746 renegotiation_info in next handshake */
    (void)noxtls_copy_u8(ctx->previous_client_verify_data, (size_t)((size_t)12), &finished[offset], (size_t)((size_t)12));
    ctx->previous_verify_data_len = 12U;
    (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] send_finished: verify_data=%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X\n",
                          finished[offset + 0U], finished[offset + 1U], finished[offset + 2U], finished[offset + 3U],
                          finished[offset + 4U], finished[offset + 5U], finished[offset + 6U], finished[offset + 7U],
                          finished[offset + 8U], finished[offset + 9U], finished[offset + 10U], finished[offset + 11U]);
    offset += 12U;
    
#if NOXTLS_FEATURE_DTLS
    if(tls12_is_dtls(ctx) != 0) {
        return tls12_dtls_send_finished(ctx, finished, offset);
    }
#endif
    /* Append our Finished to transcript for server Finished verification */
    (void)tls12_transcript_update(ctx, finished, offset);
    /*
     * Finished follows ChangeCipherSpec and is always protected under the new write keys
     * (RFC 5246 7.4.9). There is no plaintext fallback.
     */
    /* Encrypt the Finished noxtls_message in the record TX buffer and send it */
    noxtls_return_t rc = tls12_seal_and_send(ctx, TLS_RECORD_HANDSHAKE, finished, offset);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_debug_printf((const uint8_t *)"ERROR: Failed to send Finished noxtls_message: %d\n", rc);
    }
    return rc;
}

/**
 * @brief TLS 1.2 Client: Receive Change Cipher Spec
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_recv_change_cipher_spec(tls12_context_t *ctx)
{
    tls_record_t record;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint8_t ccs_plain[8];
    uint32_t ccs_len = (uint32_t)sizeof(ccs_plain);
    
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(tls12_ccs_allowed(ctx, ctx->ccs_read_done) == 0) {
        return NOXTLS_RETURN_BAD_STATE;
    }
    
    /* cppcheck-suppress duplicateExpression ; MISRA C:2025 Rule 14.3 infinite-loop idiom */
    while(1U == 1U) {
        if(ctx->client_pending_record != NULL) {
            rc = tls12_client_take_pending_record(ctx, &record);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                return rc;
            }
        } else {
            /* MISRA 15.7: final else path */
            rc = tls12_recv_record(ctx, &record);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                return rc;
            }
        }
        if(record.type == TLS_RECORD_CHANGE_CIPHER_SPEC) {
            /*
             * When session tickets were negotiated, NewSessionTicket must
             * arrive before CCS (RFC 5077 / BoringSSL SkipNewSessionTicket).
             */
            if((ctx->base.base.role == TLS_ROLE_CLIENT) &&
               (ctx->session_ticket_negotiated != 0U) &&
               (ctx->new_session_ticket_received == 0U)) {
                (void)noxtls_free(record.data);
#if NOXTLS_FEATURE_DTLS
                if(tls12_is_dtls(ctx) != 0) {
                    /* RFC 6347 4.1.2.7: the NewSessionTicket was lost or reordered; discard
                     * this ChangeCipherSpec and wait for the retransmitted flight. */
                    continue;
                }
#endif
                (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL,
                                                       TLS_ALERT_UNEXPECTED_MESSAGE);
                tls12_pending_clear(ctx);
                return NOXTLS_RETURN_TLS_ERROR;
            }
            break;
        }
        if((record.type == TLS_RECORD_HANDSHAKE) && (record.data != NULL) && (record.length >= 1U) &&
           (record.data[0] == TLS_HANDSHAKE_NEW_SESSION_TICKET) &&
           (ctx->base.base.role == TLS_ROLE_CLIENT)) {
#if NOXTLS_FEATURE_DTLS
            if((tls12_is_dtls(ctx) != 0) && (ctx->new_session_ticket_received != 0U)) {
                /* A retransmitted flight repeats the NewSessionTicket: keep the first one. */
                (void)noxtls_free(record.data);
                continue;
            }
#endif
            /* RFC 5077 3.3: only when the ServerHello carried SessionTicket, and only once. */
            if((ctx->session_ticket_negotiated == 0U) || (ctx->new_session_ticket_received != 0U)) {
                (void)noxtls_free(record.data);
                (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL,
                                                       TLS_ALERT_UNEXPECTED_MESSAGE);
                tls12_pending_clear(ctx);
                return NOXTLS_RETURN_TLS_ERROR;
            }
            rc = tls12_client_parse_new_session_ticket(ctx, record.data, record.length);
            (void)noxtls_free(record.data);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                tls12_pending_clear(ctx);
                return rc;
            }
            ctx->new_session_ticket_received = 1U;
            tls12_inc_recv_seq(ctx);
            continue;
        }
#if NOXTLS_FEATURE_DTLS
        if((tls12_is_dtls(ctx) != 0) && (ctx->renegotiation_in_progress == 0U)) {
            /* RFC 6347 4.1.2.7: discard any other unprotected record while waiting for CCS. */
            (void)noxtls_free(record.data);
            continue;
        }
#endif
        if(record.type == TLS_RECORD_ALERT) {
            rc = tls12_handle_alert(ctx, &record);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                return rc;
            }
            continue;
        }
        if((ctx->renegotiation_in_progress == 0U) || (record.type != TLS_RECORD_APPLICATION_DATA)) {
            (void)noxtls_free(record.data);
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNEXPECTED_MESSAGE);
            tls12_pending_clear(ctx);
            return NOXTLS_RETURN_BAD_DATA;
        }
        /* Application data during renegotiation: opened in place and kept for recv(). */
        rc = tls12_pending_put_app_record(ctx, &record);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            tls12_pending_clear(ctx);
            return rc;
        }
    }
    if(ctx->renegotiation_in_progress != 0U) {
        rc = tls12_decrypt_active_record(ctx, TLS_RECORD_CHANGE_CIPHER_SPEC,
                                         record.data, record.length,
                                         ccs_plain, &ccs_len);
        (void)noxtls_free(record.data);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            tls12_pending_clear(ctx);
            return rc;
        }
        if((ccs_len != 1U) || (ccs_plain[0] != TLS_RECORD_CCS_PAYLOAD)) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNEXPECTED_MESSAGE);
            tls12_pending_clear(ctx);
            return NOXTLS_RETURN_FAILED;
        }
    } else {
        /* MISRA 15.7: final else path */
        if((record.length != 1U) || (record.data == NULL) || (record.data[0] != TLS_RECORD_CCS_PAYLOAD)) {
            (void)noxtls_free(record.data);
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNEXPECTED_MESSAGE);
            tls12_pending_clear(ctx);
            return NOXTLS_RETURN_FAILED;
        }
        tls12_inc_recv_seq(ctx);
        (void)noxtls_free(record.data);
    }
    /* Reset sequence number and activate new read epoch only after CCS is validated. */
    if(ctx->base.base.role == TLS_ROLE_CLIENT) {
        ctx->server_seq_num = 0U;
    } else {
        ctx->client_seq_num = 0U;
    }
    ctx->active_read_cipher_suite = ctx->cipher_suite;
    ctx->active_read_use_etm = ctx->use_encrypt_then_mac;
    ctx->ccs_read_done = 1U;
    tls12_dtls_on_recv_ccs(ctx);
    
    return NOXTLS_RETURN_SUCCESS;
}

static noxtls_return_t tls12_client_recv_finished_verify(tls12_context_t *ctx);

/**
 * @brief TLS 1.2 Client: Receive Finished
 *
 * Commits session state only once the server Finished verifies: a NewSessionTicket
 * received in this handshake is stored for resumption (RFC 5077 3.3). When an
 * abbreviated handshake fails here, the stored session it offered is discarded so the
 * next connection performs a full handshake.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_recv_finished(tls12_context_t *ctx)
{
    noxtls_return_t rc;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->base.base.role != TLS_ROLE_CLIENT) {
        return NOXTLS_RETURN_FAILED;
    }
    rc = tls12_client_recv_finished_verify(ctx);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        ctx->session_exportable = 1U;
        /* A session verified under this context's own trust rules, or kept per connection,
         * never enters the process-global store. */
        if((ctx->new_session_ticket_received != 0U) && (ctx->next_session_identity != NULL) &&
           (ctx->next_session_identity_len > 0U) && (tls12_client_uses_global_session(ctx) != 0)) {
            tls12_client_session_store(ctx->next_session_identity, ctx->next_session_identity_len,
                                       ctx->master_secret, ctx->cipher_suite,
                                       ctx->base.base.version,
                                       ctx->extended_master_secret_negotiated,
                                       ctx->server_name, ctx->server_name_len);
        }
    } else if((rc != NOXTLS_RETURN_WANT_READ) && (rc != NOXTLS_RETURN_WANT_WRITE) &&
              (rc != NOXTLS_RETURN_TIMEOUT)) {
        (void)tls12_identity_set(&ctx->next_session_identity, &ctx->next_session_identity_len, NULL, 0U);
        if(ctx->session_resume != 0U) {
            if(ctx->own_session != NULL) {
                tls12_client_own_session_clear(ctx);
            } else if(tls12_client_session_was_offered(ctx) != 0) {
                NOXTLS_TLS12_CACHE_LOCK();
                /* Another connection may have stored a newer session in the meantime. */
                if(tls12_client_session_was_offered_locked(ctx) != 0) {
                    noxtls_secure_zero(&g_tls12_client_session, sizeof(g_tls12_client_session));
                }
                NOXTLS_TLS12_CACHE_UNLOCK();
            } else {
                /* MISRA 15.7: the session this connection resumed is not stored here */
            }
        }
    } else {
        /* MISRA 15.7: retryable result, nothing to commit or discard yet */
    }
    return rc;
}

/**
 * @brief Receive and verify the server Finished (RFC 5246 7.4.9).
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 client context.
 * @return NOXTLS_RETURN_SUCCESS when the Finished verifies, else an error code.
 */
static noxtls_return_t tls12_client_recv_finished_verify(tls12_context_t *ctx)
{
    tls_record_t record;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    
    rc = tls12_recv_record(ctx, &record);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    
    (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] recv_finished: record type=%u len=%u\n", record.type, record.length);
    if(record.type != TLS_RECORD_HANDSHAKE) {
        /* An alert in this place is the peer ending the handshake: it is not answered. */
        if(record.type != TLS_RECORD_ALERT) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNEXPECTED_MESSAGE);
        }
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_FAILED;
    }

    uint8_t *finished_msg = NULL;   /* set to the decrypted Finished below */
    uint32_t finished_len = 0U;
    uint32_t decrypted_len = 0U;
    uint32_t decrypted_off = 0U;
#if NOXTLS_FEATURE_DTLS
    uint8_t dtls_finished[(uint32_t)TLS_HANDSHAKE_HEADER_LEN + (uint32_t)TLS_FINISHED_VERIFY_DATA_LEN_12];
    uint16_t dtls_finished_seq = 0U;
#endif
    /* Opened in place in the received record buffer (freed on every exit below). */
    uint8_t *decrypted = record.data;

    /*
     * Finished is only valid after ChangeCipherSpec, under the new read keys: always decrypt
     * and authenticate. A plaintext Finished record is rejected (decryption fails).
     */
    {
        noxtls_return_t dec_rc = tls12_open_active_record(ctx, TLS_RECORD_HANDSHAKE,
                                                          record.data, record.length,
                                                          (uint32_t)TLS_MAX_RECORD_SIZE + TLS_MAX_SECRET_LEN,
                                                          &decrypted_off, &decrypted_len);
        (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] recv_finished: decrypt rc=%d dec_len=%u\n", (int)dec_rc, decrypted_len);
        if(dec_rc != NOXTLS_RETURN_SUCCESS) {
            NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_CRYPTO, NOXSIGHT_SEVERITY_ERROR,
                            NOXTLS_EVT_DECRYPT_FAIL, dec_rc, record.length);
            if(dec_rc != NOXTLS_RETURN_NOT_ENOUGH_MEMORY) {
                (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_BAD_RECORD_MAC);
            }
            (void)noxtls_free(decrypted);
            return dec_rc;
        }
        finished_msg = &decrypted[decrypted_off];
        finished_len = decrypted_len;
    }
#if NOXTLS_FEATURE_DTLS
    /* DTLS 1.2: the protected Finished carries a 12-byte DTLS handshake header. */
    if(tls12_is_dtls(ctx) != 0) {
        if(tls12_dtls_finished_to_tls(ctx, finished_msg, finished_len, dtls_finished, &dtls_finished_seq) != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNEXPECTED_MESSAGE);
            (void)noxtls_free(decrypted);
            return NOXTLS_RETURN_FAILED;
        }
        finished_msg = dtls_finished;
        finished_len = (uint32_t)sizeof(dtls_finished);
    }
#endif

    if((finished_len != 16U) || (finished_msg[0] != TLS_HANDSHAKE_FINISHED)) {
        (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] recv_finished: bad decrypted header type=%u len=%u\n",
                              finished_msg[0], finished_len);
        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNEXPECTED_MESSAGE);
        (void)noxtls_free(decrypted);
        return NOXTLS_RETURN_FAILED;
    }
    
    /* Verify finished noxtls_message */
    /* verify_data = PRF(master_secret, "server finished", Hash(handshake_messages))[0..11] */
    noxtls_hash_algos_t hash_algo = tls12_get_prf_hash(ctx->cipher_suite);
    
    uint8_t computed_verify_data[12];
    if(tls12_compute_finished_verify_data(ctx, s_tls12_label_server_finished, (uint32_t)(sizeof(s_tls12_label_server_finished) - 1U), computed_verify_data, hash_algo) != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_free(decrypted);
        return NOXTLS_RETURN_FAILED;
    }
    
    /* Save server verify_data for RFC 5746 renegotiation_info */
    (void)noxtls_copy_u8(ctx->previous_server_verify_data, (size_t)((size_t)12), &finished_msg[4], (size_t)((size_t)12));
    /* Compare verify_data (starts at offset 4 in Finished noxtls_message) */
    if(noxtls_secret_memcmp(&finished_msg[4], computed_verify_data, (size_t)(12)) != 0) {
        (void)noxtls_debug_printf((const uint8_t *)"ERROR: Finished noxtls_message verification failed!\n");
        (void)noxtls_debug_printf((const uint8_t *)"  received: ");
        for(uint32_t i = 0U; i < 12U; i += 1U) {
            (void)noxtls_debug_printf((const uint8_t *)"%02X ", finished_msg[4U + i]);
        }
        (void)noxtls_debug_printf((const uint8_t *)"\n  expected: ");
        for(uint32_t i = 0U; i < 12U; i += 1U) {
            (void)noxtls_debug_printf((const uint8_t *)"%02X ", computed_verify_data[i]);
        }
        (void)noxtls_debug_printf((const uint8_t *)"\n");
        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECRYPT_ERROR);
        (void)noxtls_free(decrypted);
        return NOXTLS_RETURN_FAILED;
    }

    /* Append peer Finished to transcript for any subsequent verify */
#if NOXTLS_FEATURE_DTLS
    if(tls12_is_dtls(ctx) != 0) {
        (void)tls12_transcript_add_seq(ctx, finished_msg, finished_len, dtls_finished_seq);
        tls12_dtls_peer_finished_done(ctx, dtls_finished_seq);
    } else
#endif
    {
        (void)tls12_transcript_update(ctx, finished_msg, finished_len);
    }
    (void)noxtls_free(decrypted);
    return NOXTLS_RETURN_SUCCESS;
}

#endif /* NOXTLS_FEATURE_TLS_CLIENT */
#if NOXTLS_FEATURE_TLS_SERVER
/**
 * @brief TLS 1.2 Server: Send HelloRequest to ask client to renegotiate (RFC 5746).
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_send_hello_request(tls12_context_t *ctx)
{
    uint8_t hello_request[4];
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if((ctx->base.base.role != TLS_ROLE_SERVER) || (ctx->base.base.state != TLS_STATE_CONNECTED)) {
        return NOXTLS_RETURN_FAILED;
    }
#if NOXTLS_FEATURE_DTLS12_CID
    if(ctx->base.cid12_negotiated != 0U) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
#endif
    /* RFC 5746 4.4: do not renegotiate with a client that did not signal secure renegotiation. */
    if((ctx->client_secure_renegotiation_offered == 0U) || (ctx->previous_verify_data_len == 0U)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    hello_request[0] = TLS_HANDSHAKE_HELLO_REQUEST;
    hello_request[1] = 0x00U;
    hello_request[2] = 0x00U;
    hello_request[3] = 0x00U;
    rc = tls12_seal_and_send(ctx, TLS_RECORD_HANDSHAKE, hello_request, (uint32_t)sizeof(hello_request));
    if(rc == NOXTLS_RETURN_SUCCESS) {
        ctx->server_renegotiation_requested = 1U;
    }
    return rc;
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */
#if NOXTLS_FEATURE_TLS_CLIENT

/**
 * @brief TLS 1.2 Client: Connect
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_connect(tls12_context_t *ctx)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    tls12_dtls_wait_t dtls_wait;
    
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    
    if(ctx->base.base.role != TLS_ROLE_CLIENT) {
        return NOXTLS_RETURN_FAILED;
    }
#if NOXTLS_FEATURE_ASYNC_PRIVATE_KEY
    if((ctx->async_blocking != 0U) && (ctx->base.base.state == TLS_STATE_HANDSHAKING) &&
       (ctx->client_handshake_step != (uint8_t)TLS12_CLIENT_POLL_NONE)) {
        return noxtls_tls12_connect_poll(ctx);
    }
    tls12_async_reset(ctx);
#endif
    
    ctx->base.base.state = TLS_STATE_HANDSHAKING;
    NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_START);
    
    /* Send Client Hello */
    NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_SEND_CH);
    rc = noxtls_tls12_send_client_hello(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_SEND_CH, rc);
        return rc;
    }
    NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_SEND_CH, rc);
    
    /* Receive Server Hello */
    NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_RECV_SH);
    tls12_dtls_wait_begin(ctx, &dtls_wait);
    do {
        rc = noxtls_tls12_recv_server_hello(ctx);
    } while(tls12_dtls_wait_again(ctx, &dtls_wait, rc) != 0);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_RECV_SH, rc);
        return rc;
    }
    NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_RECV_SH, rc);

    {
        int did_abbr = 0;
        rc = tls12_client_maybe_abbreviated_after_sh(ctx, &did_abbr);
        if(did_abbr != 0) {
            if(rc != NOXTLS_RETURN_SUCCESS) {
                tls12_pending_clear(ctx);
            }
            return rc;
        }
        if((rc != NOXTLS_RETURN_FAILED) && (rc != NOXTLS_RETURN_SUCCESS)) {
            tls12_pending_clear(ctx);
            return rc;
        }
    }
    
    /* Receive Certificate */
    NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_VERIFY_CERT);
    tls12_dtls_wait_begin(ctx, &dtls_wait);
    do {
        rc = noxtls_tls12_recv_certificate(ctx);
    } while(tls12_dtls_wait_again(ctx, &dtls_wait, rc) != 0);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_VERIFY_CERT, rc);
        return rc;
    }
    NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_VERIFY_CERT, rc);
    
    /* Receive Server Key Exchange */
    if(tls12_cipher_suite_needs_server_key_exchange(ctx->cipher_suite) != 0) {
        tls12_dtls_wait_begin(ctx, &dtls_wait);
        do {
            rc = noxtls_tls12_recv_server_key_exchange(ctx);
        } while(tls12_dtls_wait_again(ctx, &dtls_wait, rc) != 0);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }

    /* Optional CertificateRequest (before ServerHelloDone). */
    tls12_dtls_wait_begin(ctx, &dtls_wait);
    do {
        rc = tls12_client_recv_optional_certificate_request(ctx);
    } while(tls12_dtls_wait_again(ctx, &dtls_wait, rc) != 0);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    
    /* Receive Server Hello Done */
    tls12_dtls_wait_begin(ctx, &dtls_wait);
    do {
        rc = noxtls_tls12_recv_server_hello_done(ctx);
    } while(tls12_dtls_wait_again(ctx, &dtls_wait, rc) != 0);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    if(ctx->client_auth_requested != 0U) {
        rc = tls12_client_send_certificate(ctx);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }
    
    /* Send Client Key Exchange */
    rc = noxtls_tls12_send_client_key_exchange(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    
    /* Compute master secret from premaster secret */
    NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_KEY_SCHEDULE);
    if(ctx->dhe_ctx != NULL) {
        tls_dhe_context_t *dhe_ctx = (tls_dhe_context_t*)ctx->dhe_ctx;
        rc = tls12_compute_master_secret(ctx, dhe_ctx->premaster_secret, dhe_ctx->premaster_secret_len);
    } else {
        rc = tls12_compute_master_secret(ctx, ctx->premaster_secret, ctx->premaster_secret_len);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_KEY_SCHEDULE, rc);
        return rc;
    }
    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_KEYSCHED, NOXSIGHT_SEVERITY_DEBUG,
                    NOXTLS_EVT_KEY_SCHEDULE_STAGE, 1U, ctx->cipher_suite);
    
    /* Derive keys from master secret */
    rc = tls12_derive_keys(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_KEY_SCHEDULE, rc);
        return rc;
    }
    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_KEYSCHED, NOXSIGHT_SEVERITY_DEBUG,
                    NOXTLS_EVT_KEY_SCHEDULE_STAGE, 2U, ctx->cipher_suite);
    NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_KEY_SCHEDULE, rc);

    if((ctx->client_auth_requested != 0U) &&
       (ctx->own_client_cert != NULL) && (ctx->own_client_cert_len > 0U)) {
        rc = tls12_client_send_certificate_verify(ctx);
#if NOXTLS_FEATURE_ASYNC_PRIVATE_KEY
        if(rc == NOXTLS_RETURN_WANT_ASYNC) {
            return tls12_async_suspend(ctx, &ctx->client_handshake_step,
                                       (uint8_t)TLS12_CLIENT_POLL_SEND_CERTIFICATE_VERIFY);
        }
#endif
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }
    
    /* Send Change Cipher Spec */
    NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_SEND_FINISHED);
    rc = noxtls_tls12_send_change_cipher_spec(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_SEND_FINISHED, rc);
        return rc;
    }
    
    /* Send Finished */
    rc = noxtls_tls12_send_finished(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_SEND_FINISHED, rc);
        return rc;
    }
    NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_SEND_FINISHED, rc);
    
    /* Receive Change Cipher Spec */
    NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_RECV_FINISHED);
    tls12_dtls_wait_begin(ctx, &dtls_wait);
    do {
        rc = noxtls_tls12_recv_change_cipher_spec(ctx);
    } while(tls12_dtls_wait_again(ctx, &dtls_wait, rc) != 0);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        tls12_pending_clear(ctx);
        NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_RECV_FINISHED, rc);
        return rc;
    }
    
    /* Receive Finished */
    tls12_dtls_wait_begin(ctx, &dtls_wait);
    do {
        rc = noxtls_tls12_recv_finished(ctx);
    } while(tls12_dtls_wait_again(ctx, &dtls_wait, rc) != 0);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        tls12_pending_clear(ctx);
        NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_RECV_FINISHED, rc);
        return rc;
    }
    NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_RECV_FINISHED, rc);
    
    ctx->base.base.state = TLS_STATE_CONNECTED;
    tls12_handshake_done_release(ctx);
#if NOXTLS_FEATURE_DTLS
    noxtls_dtls_mark_validated(&ctx->base);
#endif
    NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_CONNECTED);
    
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Advance an initial TLS 1.2 client handshake one caller-polled I/O boundary at a time. Handshake steps advance only after their complete record has been accepted by the bounded record queue, so retrying after WANT_READ/WANT_WRITE cannot duplicate transcript entries or wire records.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_connect_poll_steps(tls12_context_t *ctx)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->base.base.role != TLS_ROLE_CLIENT) {
        return NOXTLS_RETURN_FAILED;
    }
    if(((tls12_is_dtls(ctx) != 0) && (tls12_dtls_poll_allowed(ctx) == 0)) ||
       (ctx->renegotiation_in_progress != 0U)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    /* Polling again after completion (e.g. after WANT_WRITE) must not restart the handshake. */
    if((ctx->base.base.state == TLS_STATE_CONNECTED) &&
       (ctx->client_handshake_step == (uint8_t)TLS12_CLIENT_POLL_NONE)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if((ctx->client_handshake_step == (uint8_t)TLS12_CLIENT_POLL_NONE) || (ctx->base.base.state != TLS_STATE_HANDSHAKING)) {
        ctx->base.base.state = TLS_STATE_HANDSHAKING;
        ctx->client_handshake_step = (uint8_t)TLS12_CLIENT_POLL_SEND_CH;
#if NOXTLS_FEATURE_ASYNC_PRIVATE_KEY
        tls12_async_reset(ctx);
#endif
        NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_START);
    }

    /* cppcheck-suppress duplicateExpression ; MISRA C:2025 Rule 14.3 infinite-loop idiom */
    while(1U == 1U) {
        switch(ctx->client_handshake_step) {
            case (uint8_t)TLS12_CLIENT_POLL_SEND_CH:
                rc = noxtls_tls12_send_client_hello(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                ctx->client_handshake_step = (uint8_t)TLS12_CLIENT_POLL_RECV_SH;
                if(noxtls_tls_has_pending_output(&ctx->base.base) != 0) {
                    return NOXTLS_RETURN_WANT_WRITE;
                }
                break;

            case (uint8_t)TLS12_CLIENT_POLL_RECV_SH:
                rc = noxtls_tls12_recv_server_hello(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                ctx->client_handshake_step = (uint8_t)TLS12_CLIENT_POLL_PEEK_RESUME;
                break;

            case (uint8_t)TLS12_CLIENT_POLL_PEEK_RESUME:
                if((tls12_client_session_was_offered(ctx) == 0) || (tls12_ecjpake_is_active(ctx) != 0)) {
                    ctx->client_handshake_step = (uint8_t)TLS12_CLIENT_POLL_RECV_CERTIFICATE;
                    break;
                }
                rc = tls12_client_peek_after_server_hello(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                if((ctx->client_pending_record_type == TLS_RECORD_CHANGE_CIPHER_SPEC) ||
                   ((ctx->client_pending_record_type == TLS_RECORD_HANDSHAKE) &&
                    (ctx->client_pending_record_len > 0U) &&
                    (ctx->client_pending_record[0] == TLS_HANDSHAKE_NEW_SESSION_TICKET))) {
                    rc = tls12_client_session_load_into_ctx(ctx);
                    if(rc != NOXTLS_RETURN_SUCCESS) {
                        return rc;
                    }
                    ctx->client_handshake_step = (uint8_t)TLS12_CLIENT_POLL_RESUME_DERIVE;
                } else {
                    /* MISRA 15.7: final else path */
                    ctx->client_handshake_step = (uint8_t)TLS12_CLIENT_POLL_RECV_CERTIFICATE;
                }
                break;

            case (uint8_t)TLS12_CLIENT_POLL_RESUME_DERIVE:
                rc = tls12_derive_keys(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                ctx->client_handshake_step = (uint8_t)TLS12_CLIENT_POLL_RESUME_RECV_CCS;
                break;

            case (uint8_t)TLS12_CLIENT_POLL_RESUME_RECV_CCS:
                rc = noxtls_tls12_recv_change_cipher_spec(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                ctx->client_handshake_step = (uint8_t)TLS12_CLIENT_POLL_RESUME_RECV_FINISHED;
                break;

            case (uint8_t)TLS12_CLIENT_POLL_RESUME_RECV_FINISHED:
                rc = noxtls_tls12_recv_finished(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                ctx->client_handshake_step = (uint8_t)TLS12_CLIENT_POLL_RESUME_SEND_CCS;
                break;

            case (uint8_t)TLS12_CLIENT_POLL_RESUME_SEND_CCS:
                rc = noxtls_tls12_send_change_cipher_spec(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                ctx->client_handshake_step = (uint8_t)TLS12_CLIENT_POLL_RESUME_SEND_FINISHED;
                if(noxtls_tls_has_pending_output(&ctx->base.base) != 0) {
                    return NOXTLS_RETURN_WANT_WRITE;
                }
                break;

            case (uint8_t)TLS12_CLIENT_POLL_RESUME_SEND_FINISHED:
                rc = noxtls_tls12_send_finished(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                ctx->client_handshake_step = (uint8_t)TLS12_CLIENT_POLL_COMPLETE;
                if(noxtls_tls_has_pending_output(&ctx->base.base) != 0) {
                    return NOXTLS_RETURN_WANT_WRITE;
                }
                break;

            case (uint8_t)TLS12_CLIENT_POLL_RECV_CERTIFICATE:
                rc = noxtls_tls12_recv_certificate(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                ctx->client_handshake_step = (uint8_t)TLS12_CLIENT_POLL_RECV_SERVER_KEY_EXCHANGE;
                break;

            case (uint8_t)TLS12_CLIENT_POLL_RECV_SERVER_KEY_EXCHANGE:
                if(tls12_cipher_suite_needs_server_key_exchange(ctx->cipher_suite) != 0) {
                    rc = noxtls_tls12_recv_server_key_exchange(ctx);
                    if(rc != NOXTLS_RETURN_SUCCESS) {
                        return rc;
                    }
                }
                ctx->client_handshake_step = (uint8_t)TLS12_CLIENT_POLL_RECV_CERTIFICATE_REQUEST;
                break;

            case (uint8_t)TLS12_CLIENT_POLL_RECV_CERTIFICATE_REQUEST:
                rc = tls12_client_recv_optional_certificate_request(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                ctx->client_handshake_step = (uint8_t)TLS12_CLIENT_POLL_RECV_SERVER_HELLO_DONE;
                break;

            case (uint8_t)TLS12_CLIENT_POLL_RECV_SERVER_HELLO_DONE:
                rc = noxtls_tls12_recv_server_hello_done(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                ctx->client_handshake_step = (uint8_t)TLS12_CLIENT_POLL_SEND_CERTIFICATE;
                break;

            case (uint8_t)TLS12_CLIENT_POLL_SEND_CERTIFICATE:
                if(ctx->client_auth_requested != 0U) {
                    rc = tls12_client_send_certificate(ctx);
                    if(rc != NOXTLS_RETURN_SUCCESS) {
                        return rc;
                    }
                }
                ctx->client_handshake_step = (uint8_t)TLS12_CLIENT_POLL_SEND_CLIENT_KEY_EXCHANGE;
                if(noxtls_tls_has_pending_output(&ctx->base.base) != 0) {
                    return NOXTLS_RETURN_WANT_WRITE;
                }
                break;

            case (uint8_t)TLS12_CLIENT_POLL_SEND_CLIENT_KEY_EXCHANGE:
                rc = noxtls_tls12_send_client_key_exchange(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                ctx->client_handshake_step = (uint8_t)TLS12_CLIENT_POLL_COMPUTE_MASTER_SECRET;
                if(noxtls_tls_has_pending_output(&ctx->base.base) != 0) {
                    return NOXTLS_RETURN_WANT_WRITE;
                }
                break;

            case (uint8_t)TLS12_CLIENT_POLL_COMPUTE_MASTER_SECRET:
                if(ctx->dhe_ctx != NULL) {
                    tls_dhe_context_t *dhe = (tls_dhe_context_t *)ctx->dhe_ctx;
                    rc = tls12_compute_master_secret(ctx, dhe->premaster_secret,
                                                     dhe->premaster_secret_len);
                } else {
                    rc = tls12_compute_master_secret(ctx, ctx->premaster_secret,
                                                     ctx->premaster_secret_len);
                }
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                ctx->client_handshake_step = (uint8_t)TLS12_CLIENT_POLL_DERIVE_KEYS;
                break;

            case (uint8_t)TLS12_CLIENT_POLL_DERIVE_KEYS:
                rc = tls12_derive_keys(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                ctx->client_handshake_step = (uint8_t)TLS12_CLIENT_POLL_SEND_CERTIFICATE_VERIFY;
                break;

            case (uint8_t)TLS12_CLIENT_POLL_SEND_CERTIFICATE_VERIFY:
                if((ctx->client_auth_requested != 0U) && (ctx->own_client_cert != NULL) &&
                   (ctx->own_client_cert_len > 0U)) {
                    rc = tls12_client_send_certificate_verify(ctx);
                    if(rc != NOXTLS_RETURN_SUCCESS) {
                        return rc;
                    }
                }
                ctx->client_handshake_step = (uint8_t)TLS12_CLIENT_POLL_SEND_CCS;
                if(noxtls_tls_has_pending_output(&ctx->base.base) != 0) {
                    return NOXTLS_RETURN_WANT_WRITE;
                }
                break;

            case (uint8_t)TLS12_CLIENT_POLL_SEND_CCS:
                rc = noxtls_tls12_send_change_cipher_spec(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                ctx->client_handshake_step = (uint8_t)TLS12_CLIENT_POLL_SEND_FINISHED;
                if(noxtls_tls_has_pending_output(&ctx->base.base) != 0) {
                    return NOXTLS_RETURN_WANT_WRITE;
                }
                break;

            case (uint8_t)TLS12_CLIENT_POLL_SEND_FINISHED:
                rc = noxtls_tls12_send_finished(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                ctx->client_handshake_step = (uint8_t)TLS12_CLIENT_POLL_RECV_CCS;
                if(noxtls_tls_has_pending_output(&ctx->base.base) != 0) {
                    return NOXTLS_RETURN_WANT_WRITE;
                }
                break;

            case (uint8_t)TLS12_CLIENT_POLL_RECV_CCS:
                rc = noxtls_tls12_recv_change_cipher_spec(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                ctx->client_handshake_step = (uint8_t)TLS12_CLIENT_POLL_RECV_FINISHED;
                break;

            case (uint8_t)TLS12_CLIENT_POLL_RECV_FINISHED:
                rc = noxtls_tls12_recv_finished(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                ctx->client_handshake_step = (uint8_t)TLS12_CLIENT_POLL_COMPLETE;
                break;

            case (uint8_t)TLS12_CLIENT_POLL_COMPLETE:
                ctx->base.base.state = TLS_STATE_CONNECTED;
                tls12_handshake_done_release(ctx);
                ctx->client_handshake_step = (uint8_t)TLS12_CLIENT_POLL_NONE;
                NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_CONNECTED);
                return NOXTLS_RETURN_SUCCESS;
                break;

            case (uint8_t)TLS12_CLIENT_POLL_NONE:
            default:
                ctx->client_handshake_step = (uint8_t)TLS12_CLIENT_POLL_SEND_CH;
                break;
        }
    }
}

#endif /* NOXTLS_FEATURE_TLS_CLIENT */
/**
 * @brief Map a DTLS "no datagram yet" result of a polled handshake to WANT_READ.
 * @internal
 *
 * DTLS 1.2 polling is enabled for EC-JPAKE contexts (Thread MeshCoP). The DTLS
 * record layer reports an empty receive as NOXTLS_RETURN_TIMEOUT after it has
 * handled flight retransmission (RFC 6347 section 4.2.4); the handshake step
 * is retained, so the caller simply polls again.
 *
 * @param[in] ctx TLS 1.2 context.
 * @param[in] rc Result of the poll step machine.
 * @return NOXTLS_RETURN_WANT_READ for a DTLS timeout, otherwise rc.
 */
static noxtls_return_t tls12_poll_map_dtls_timeout(const tls12_context_t *ctx, noxtls_return_t rc)
{
    if((rc == NOXTLS_RETURN_TIMEOUT) && (ctx != NULL) && (tls12_is_dtls(ctx) != 0) &&
       (tls12_dtls_poll_allowed(ctx) != 0)) {
        return NOXTLS_RETURN_WANT_READ;
    }
    return rc;
}
#if NOXTLS_FEATURE_TLS_CLIENT

/**
 * @brief Advance an initial TLS 1.2 (or EC-JPAKE DTLS 1.2) client handshake without blocking.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_connect_poll(tls12_context_t *ctx)
{
    noxtls_return_t rc = tls12_poll_map_dtls_timeout(ctx, tls12_connect_poll_steps(ctx));
    if((ctx != NULL) && (rc != NOXTLS_RETURN_SUCCESS) &&
       (rc != NOXTLS_RETURN_WANT_READ) && (rc != NOXTLS_RETURN_WANT_WRITE) &&
       (rc != NOXTLS_RETURN_TIMEOUT) && !NOXTLS_ASYNC_PENDING(rc)) {
        tls12_pending_clear(ctx);
    }
    return rc;
}
#else /* !NOXTLS_FEATURE_TLS_CLIENT */
/* Server-only build: the client handshake is not available. */
/**
 * @brief Connect TLS 1.2 state.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_connect(tls12_context_t *ctx)
{
    (void)ctx;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

/**
 * @brief Advance an initial TLS 1.2 client handshake without blocking.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_connect_poll(tls12_context_t *ctx)
{
    (void)ctx;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

/**
 * @brief Client: resume TLS 1.2 after TLS 1.3 ClientHello + TLS 1.2 ServerHello (takes ownership of both buffers on success).
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in,out] client_hello_transcript Client hello transcript.
 * @param[in] client_hello_transcript_len Client hello transcript length.
 * @param[in,out] server_hello_handshake Server hello handshake.
 * @param[in] server_hello_handshake_len Server hello handshake length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_client_resume_from_tls13_downgrade(tls12_context_t *ctx,
                                                                uint8_t *client_hello_transcript,
                                                                uint32_t client_hello_transcript_len,
                                                                uint8_t *server_hello_handshake,
                                                                uint32_t server_hello_handshake_len)
{
    (void)ctx;
    (void)client_hello_transcript;
    (void)client_hello_transcript_len;
    (void)server_hello_handshake;
    (void)server_hello_handshake_len;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}
#endif /* NOXTLS_FEATURE_TLS_CLIENT */

#if NOXTLS_FEATURE_TLS_SERVER
/* Process ALPN after ClientHello extension parse; sends fatal alerts on failure. */
/**
 * @brief Process ALPN after ClientHello extension parse; sends fatal alerts on failure.
 * @internal
 *
 * @param[in] ctx The TLS 1.2 context.
 * @return The return value.
 */
static noxtls_return_t tls12_process_alpn_negotiation(tls12_context_t *ctx)
{
    noxtls_tls_alpn_status_t alpn_status;
    uint16_t selected_len = 0U;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    ctx->negotiated_alpn_len = 0U;
    (void)noxtls_secure_zero((ctx->negotiated_alpn), (size_t)(sizeof(ctx->negotiated_alpn)));

#if NOXTLS_FEATURE_TLS_APP_CALLBACKS
    alpn_status = noxtls_tls_app_alpn_server(ctx->app_hooks, &ctx->client_extensions,
#else
    alpn_status = noxtls_tls_alpn_server_process(&ctx->client_extensions,
#endif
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
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
        }
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(alpn_status == NOXTLS_TLS_ALPN_STATUS_NO_OVERLAP) {
        if(ctx->base.base.send_callback != NULL) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_NO_APPLICATION_PROTOCOL);
        }
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    ctx->negotiated_alpn_len = selected_len;
    return NOXTLS_RETURN_SUCCESS;
}

/* RFC 7919 / tlsfuzzer: RSA vs DHE cipher helpers and RSA fallback when no FFDHE overlap (ClientHello paths). */
/**
 * @brief Check if the cipher suite is a pure RSA key exchange suite.
 * @internal
 *
 * @param[in] cs The cipher suite value.
 * @return The return value.
 */
static int tls12_suite_is_pure_rsa_key_exchange(uint16_t cs)
{
    return (((cs == TLS_CIPHER_SUITE_RSA_WITH_3DES_EDE_CBC_SHA) ||
            (cs == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA) ||
            (cs == TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA) ||
            (cs == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA256) ||
            (cs == TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA256) ||
            (cs == TLS_CIPHER_SUITE_RSA_WITH_ARIA_128_CBC_SHA256) ||
            (cs == TLS_CIPHER_SUITE_RSA_WITH_ARIA_256_CBC_SHA384) ||
            (cs == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CCM) ||
            (cs == TLS_CIPHER_SUITE_RSA_WITH_AES_256_CCM) ||
            (cs == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CCM_8) ||
            (cs == TLS_CIPHER_SUITE_RSA_WITH_AES_256_CCM_8) ||
            (cs == TLS_CIPHER_SUITE_RSA_WITH_AES_128_GCM_SHA256) ||
            (cs == TLS_CIPHER_SUITE_RSA_WITH_AES_256_GCM_SHA384))) ? 1 : 0;
}

/* TLS 1.3 cipher suite IDs (RFC 8446, IANA 0x1300–0x13FF) may appear in ClientHello for
 * compatibility but must not be selected for a TLS 1.2 handshake. */
/**
 * @brief Check if the cipher suite is a TLS 1.3 range.
 * @internal
 *
 * @param[in] cs The cipher suite value.
 * @return The return value.
 */
static int tls12_cipher_suite_wire_is_tls13_range(uint16_t cs)
{
    return ((cs >= 0x1300U) && (cs <= 0x13FFU)) ? 1 : 0;
}

/**
 * @brief Check if the cipher suite requires FFDHE server key exchange.
 * @internal
 *
 * @param[in] cs The cipher suite value.
 * @return The return value.
 */
static int tls12_suite_requires_ffdhe_server_key_exchange(uint16_t cs)
{
    return (((cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_3DES_EDE_CBC_SHA) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CBC_SHA) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA256) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CBC_SHA256) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_GCM_SHA256) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_GCM_SHA384) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CCM) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CCM) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CCM_8) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CCM_8) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_128_CBC_SHA256) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_256_CBC_SHA384) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_128_GCM_SHA256) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_256_GCM_SHA384))) ? 1 : 0;
}

/**
 * @brief Select RSA fallback from client
 * @internal
 *
 * @param[in] ch_buf The client hello buffer
 * @param[in] cipher_suites_offset The cipher suites offset
 * @param[in] cipher_suites_count The cipher suites count
 * @param[in] supported_suites The supported suites
 * @param[in] num_supported The number of supported suites
 * @return The selected suite
 */
/* NOLINTNEXTLINE(bugprone-easily-swappable-parameters): parser inputs are intentionally grouped by ClientHello layout. */
static uint16_t tls12_select_rsa_fallback_from_client(
    const uint8_t *ch_buf,
    uint32_t cipher_suites_offset, /* NOLINT(bugprone-easily-swappable-parameters): client list bounds are paired protocol fields */
    uint32_t cipher_suites_count,
    const uint16_t *supported_suites,
    uint32_t num_supported)
{
    uint32_t j = 0U;
    uint32_t i = 0U;
    for(j = 0U; j < num_supported; j += 1U) {
        uint16_t srv = supported_suites[j];
        if(tls12_cipher_suite_wire_is_tls13_range(srv) != 0) {
            continue;
        }
        if((tls12_suite_is_pure_rsa_key_exchange(srv) == 0)) {
            continue;
        }
#if NOXTLS_TLS_ALGORITHM_FILTER
        if(noxtls_tls_cipher_suite_is_available(srv) == 0) {
            continue;
        }
#endif
        for(i = 0U; i < cipher_suites_count; i += 1U) {
            uint16_t cs = (uint16_t)((uint16_t)(((uint16_t)ch_buf[cipher_suites_offset + (i * 2U)] << 8U) | (uint16_t)ch_buf[cipher_suites_offset + (i * 2U) + 1U]));
            if(cs == srv) {
                return srv;
            }
        }
    }
    return 0U;
}

/**
 * @brief Select the DHE_RSA fallback from the client
 * @internal
 *
 * @details Pick first client-offered DHE_RSA suite that the server policy allows (client order wins).
 *
 * @param[in] ch_buf The client hello buffer.
 * @param[in] cipher_suites_offset The cipher suites offset.
 * @param[in] cipher_suites_count The cipher suites count.
 * @param[in] supported_suites The supported suites.
 * @param[in] num_supported The number of supported suites.
 * @return The selected suite.
 */
static uint16_t tls12_select_dhe_rsa_fallback_from_client(
    const uint8_t *ch_buf,
    uint32_t cipher_suites_offset,
    uint32_t cipher_suites_count,
    const uint16_t *supported_suites,
    uint32_t num_supported)
{
    uint32_t i = 0U;
    uint32_t j = 0U;
    for(i = 0U; i < cipher_suites_count; i += 1U) {
        uint16_t cs = (uint16_t)((uint16_t)(((uint16_t)ch_buf[cipher_suites_offset + (i * 2U)] << 8U) | (uint16_t)ch_buf[cipher_suites_offset + (i * 2U) + 1U]));
        if((tls12_suite_requires_ffdhe_server_key_exchange(cs) == 0)) {
            continue;
        }
#if NOXTLS_TLS_ALGORITHM_FILTER
        if(noxtls_tls_cipher_suite_is_available(cs) == 0) {
            continue;
        }
#endif
        for(j = 0U; j < num_supported; j += 1U) {
            if(tls12_cipher_suite_wire_is_tls13_range(supported_suites[j]) != 0) {
                continue;
            }
            if(supported_suites[j] == cs) {
                return cs;
            }
        }
    }
    return 0U;
}

/**
 * @brief If the negotiated cipher needs ECDHE but no mutually supported curve exists for the ClientHello supported_groups offer, fall back to a client-offered DHE_RSA suite or fail with fatal handshake_failure before ServerHello (tlsfuzzer test_x25519 expectations).
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] ch_buf ClientHello buffer.
 * @param[in] cipher_suites_offset Cipher suites offset.
 * @param[in] cipher_suites_count Cipher suites count.
 * @param[in] supported_suites Supported suites.
 * @param[in] num_supported Num supported.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_maybe_ecdhe_group_downgrade_cipher(
    tls12_context_t *ctx,
    const uint8_t *ch_buf,
    uint32_t cipher_suites_offset,
    uint32_t cipher_suites_count,
    const uint16_t *supported_suites,
    uint32_t num_supported)
{
    uint16_t ng_probe = 0U;

    if((ctx == NULL) || (ch_buf == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if((ctx->session_resume != 0U) || (ctx->renegotiation_in_progress != 0U) ||
       (tls12_ecjpake_is_negotiated(ctx) != 0)) {
        return NOXTLS_RETURN_SUCCESS;
    }
#if NOXTLS_FEATURE_TLS12_PSK
    if(tls12_psk_kx(ctx->cipher_suite) != TLS12_PSK_KX_NONE) {
        return NOXTLS_RETURN_SUCCESS;
    }
#endif
    if((tls12_suite_is_pure_rsa_key_exchange(ctx->cipher_suite) != 0) ||
       (tls12_suite_requires_ffdhe_server_key_exchange(ctx->cipher_suite) != 0)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(tls12_select_ecdhe_named_group(ctx, ctx->cipher_suite, &ng_probe) == NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_SUCCESS;
    }
    {
        uint16_t fb = tls12_select_dhe_rsa_fallback_from_client(ch_buf, cipher_suites_offset,
                                                                cipher_suites_count,
                                                                supported_suites, num_supported);
        if((fb != 0U) && (tls12_server_suite_permitted(ctx->base.base.version, fb) != 0) &&
           (tls12_suite_record_capable(fb) != 0)) {
            if(ctx->ecdhe_ctx != NULL) {
                (void)noxtls_tls_ecdhe_context_free((tls_ecdhe_context_t*)ctx->ecdhe_ctx);
                (void)noxtls_free(ctx->ecdhe_ctx);
                ctx->ecdhe_ctx = NULL;
            }
            ctx->cipher_suite = fb;
            return NOXTLS_RETURN_SUCCESS;
        }
    }
    if(ctx->base.base.send_callback != NULL) {
        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_HANDSHAKE_FAILURE);
    }
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

/**
 * @brief Check if the cipher suite is a RSA key exchange suite.
 * @internal
 *
 * @param[in] cs The cipher suite value.
 * @return The return value.
 */
static int tls12_cs_is_rsa_key_exchange_suite(uint16_t cs)
{
    return (((cs == TLS_CIPHER_SUITE_RSA_WITH_3DES_EDE_CBC_SHA) ||
            (cs == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA) ||
            (cs == TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA) ||
            (cs == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA256) ||
            (cs == TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA256) ||
            (cs == TLS_CIPHER_SUITE_RSA_WITH_ARIA_128_CBC_SHA256) ||
            (cs == TLS_CIPHER_SUITE_RSA_WITH_ARIA_256_CBC_SHA384) ||
            (cs == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CCM) ||
            (cs == TLS_CIPHER_SUITE_RSA_WITH_AES_256_CCM) ||
            (cs == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CCM_8) ||
            (cs == TLS_CIPHER_SUITE_RSA_WITH_AES_256_CCM_8) ||
            (cs == TLS_CIPHER_SUITE_RSA_WITH_AES_128_GCM_SHA256) ||
            (cs == TLS_CIPHER_SUITE_RSA_WITH_AES_256_GCM_SHA384))) ? 1 : 0;
}

/**
 * @brief Check if the cipher suite is a DHE_RSA suite.
 * @internal
 *
 * @param[in] cs The cipher suite value.
 * @return The return value.
 */
static int tls12_cs_is_dhe_rsa_suite(uint16_t cs)
{
    return (((cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_3DES_EDE_CBC_SHA) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CBC_SHA) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA256) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CBC_SHA256) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_GCM_SHA256) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_GCM_SHA384) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CCM) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CCM) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CCM_8) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CCM_8) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_128_CBC_SHA256) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_256_CBC_SHA384) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_128_GCM_SHA256) ||
            (cs == TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_256_GCM_SHA384))) ? 1 : 0;
}

/**
 * @brief Check if the server needs RSA SKX signature prepare.
 * @internal
 *
 * @param[in] ctx The TLS 1.2 context
 * @return The return value.
 */
static int tls12_server_needs_rsa_skx_sig_prepare(const tls12_context_t *ctx)
{
    uint16_t cs = 0U;
    if((ctx == NULL) || (ctx->session_resume != 0U)) {
        return 0;
    }
    cs = ctx->cipher_suite;
    if((tls12_cipher_suite_is_ecdhe_ecdsa(cs) != 0) || (tls12_ecjpake_is_negotiated(ctx) != 0)) {
        return 0;
    }
    if(tls12_cs_is_rsa_key_exchange_suite(cs) != 0) {
        return 0;
    }
#if NOXTLS_FEATURE_TLS12_PSK
    if(tls12_psk_kx(cs) != TLS12_PSK_KX_NONE) {
        return 0; /* No signed ServerKeyExchange. */
    }
#endif
    if(tls12_cs_is_dhe_rsa_suite(cs) != 0) {
        return 1;
    }
    /* ECDHE_RSA (ECDHE without ECDSA suite id). */
    return 1;
}

/**
 * @brief Whether the server has RSA material usable for TLS 1.2 RSA-authenticated suites.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_server_has_rsa_auth(const tls12_context_t *ctx)
{
    if(ctx == NULL) {
        return 0;
    }
    if(ctx->server_private_rsa != NULL) {
        return 1;
    }
    if((ctx->crypto_provider != NULL) && (ctx->crypto_provider->ops != NULL) &&
       ((ctx->crypto_provider->ops->rsa_sign != NULL) || (ctx->crypto_provider->ops->rsa_sign_pss != NULL)) &&
       (ctx->server_private_key_handle != NULL)) {
        return 1;
    }
    return 0;
}

/**
 * @brief Skip cipher suites whose authentication key type is not configured.
 *
 * Broad allowlists (e.g. tlsfuzzer) often advertise ECDHE_ECDSA ahead of ECDHE_RSA.
 * Selecting ECDHE_ECDSA with only an RSA leaf produces an empty/invalid SKE signature.
 */
/**
 * @brief Server: whether a session may be resumed for this context.
 *
 * Session and ticket caches keep only the master secret, not the peer
 * certificate. A server bound to an explicit client-certificate policy must
 * therefore run a full handshake so every connection re-authenticates the
 * client (RFC 5246 Section 7.4.6; RFC 5077 Section 3.4 allows declining).
 *
 * @param[in] ctx The TLS 1.2 context.
 * @return 1 when resumption may be attempted, 0 otherwise.
 */
/*
 * Server: abbreviated handshakes skip Certificate/CertificateVerify, so a cached session cannot
 * prove the client's identity. Never resume when this server verifies clients (explicit policy)
 * or requests/requires client authentication; the client must run a full handshake instead.
 */
/**
 * @brief Handle TLS 1.2 server resumption allowed.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_server_resumption_allowed(const tls12_context_t *ctx)
{
    return ((ctx->client_verify_policy == NULL) &&
            (ctx->request_client_auth == 0U) &&
            (ctx->require_client_auth == 0U) &&
            (tls12_ecjpake_is_active(ctx) == 0)) ? 1 : 0;
}

/**
 * @brief Fingerprint the server configuration that issues / resumes a TLS 1.2 session.
 * @internal
 *
 * Session and ticket caches are process-global; binding entries to SHA-256 over the
 * negotiated version, the certificate type and the server leaf certificates prevents a
 * session issued by one server configuration from being resumed by another. (Client
 * authentication is enforced separately: tls12_server_resumption_allowed() refuses to
 * resume whenever the resuming server verifies clients.)
 *
 * @param[in] ctx Server context.
 * @param[out] out 32-byte fingerprint.
 */
static void tls12_server_binding(const tls12_context_t *ctx, uint8_t *out)
{
    noxtls_sha_ctx_t sha_ctx;
    uint8_t hdr[3];

    (void)noxtls_secure_zero(out, (size_t)32U);
    hdr[0] = (uint8_t)((((uint32_t)ctx->base.base.version) >> 8U) & 0xFFU);
    hdr[1] = (uint8_t)(((uint32_t)ctx->base.base.version) & 0xFFU);
    hdr[2] = ctx->server_use_rpk;
    if(noxtls_sha256_init(&sha_ctx, NOXTLS_HASH_SHA_256) != NOXTLS_RETURN_SUCCESS) {
        return;
    }
    (void)noxtls_sha256_update(&sha_ctx, hdr, (uint32_t)sizeof(hdr));
    if((ctx->server_cert != NULL) && (ctx->server_cert_len > 0U)) {
        (void)noxtls_sha256_update(&sha_ctx, ctx->server_cert, ctx->server_cert_len);
    }
    if((ctx->server_ecdsa_leaf_cert != NULL) && (ctx->server_ecdsa_leaf_cert_len > 0U)) {
        (void)noxtls_sha256_update(&sha_ctx, ctx->server_ecdsa_leaf_cert, ctx->server_ecdsa_leaf_cert_len);
    }
    if((ctx->server_rsa_pss_leaf_cert != NULL) && (ctx->server_rsa_pss_leaf_cert_len > 0U)) {
        (void)noxtls_sha256_update(&sha_ctx, ctx->server_rsa_pss_leaf_cert, ctx->server_rsa_pss_leaf_cert_len);
    }
    (void)noxtls_sha256_finish(&sha_ctx, out);
}

/**
 * @brief True if a cached session fingerprint matches this server's configuration.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[in] cached Cached.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_server_binding_matches(const tls12_context_t *ctx, const uint8_t *cached)
{
    uint8_t cur[32];
    int match = 0;
    tls12_server_binding(ctx, cur);
    match = (noxtls_ct_memcmp(cur, cached, (size_t)32U) == 0) ? 1 : 0;
    (void)noxtls_secure_zero(cur, sizeof(cur));
    return match;
}

#if !NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES
/**
 * @brief 1 for a legacy suite: CBC-mode record protection (AES-CBC, ARIA-CBC, 3DES) or static-RSA key exchange (no forward secrecy; this includes the RSA AES-GCM / AES-CCM suites).
 * @internal
 *
 * @param[in] cs Cs.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_cipher_suite_is_legacy(uint16_t cs)
{
    int legacy = 0;

    switch(cs) {
        /* CBC-mode record protection (AES-CBC, ARIA-CBC, 3DES), any key exchange */
        case TLS_CIPHER_SUITE_RSA_WITH_3DES_EDE_CBC_SHA:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA256:
        case TLS_CIPHER_SUITE_RSA_WITH_ARIA_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_RSA_WITH_ARIA_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_3DES_EDE_CBC_SHA:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CBC_SHA:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CBC_SHA256:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_CBC_SHA:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_CBC_SHA:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384:
        /* static-RSA key exchange with an AEAD (no forward secrecy) */
        case TLS_CIPHER_SUITE_RSA_WITH_AES_128_GCM_SHA256:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_256_GCM_SHA384:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_128_CCM:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_256_CCM:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_128_CCM_8:
        case TLS_CIPHER_SUITE_RSA_WITH_AES_256_CCM_8:
            legacy = 1;
            break;
        default:
            /* MISRA 16.4: forward-secret AEAD (or unknown) suite */
            break;
    }
#if NOXTLS_FEATURE_TLS12_PSK
    if((tls12_psk_kx(cs) != TLS12_PSK_KX_NONE) && (tls12_psk_suite_find(cs)->bulk == TLS12_PSK_BULK_CBC)) {
        legacy = 1;
    }
#endif
    return legacy;
}

/**
 * @brief 1 when @p version is TLS 1.0 or TLS 1.1 and that version is built.
 * @internal
 *
 * @param[in] version Version.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_version_is_tls10_or_tls11(uint16_t version)
{
    int pre_tls12 = 0;
#if NOXTLS_FEATURE_TLS10
    if(version == TLS_VERSION_1_0) {
        pre_tls12 = 1;
    }
#endif
#if NOXTLS_FEATURE_TLS11
    if(version == TLS_VERSION_1_1) {
        pre_tls12 = 1;
    }
#endif
    (void)version;
    return pre_tls12;
}
#endif /* !NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES */

/**
 * @brief Server: 1 when the policy of this build lets a connection of protocol @p version (the context version: TLS 1.0 / 1.1 / 1.2 or DTLS 1.2) negotiate @p cs.
 * @internal
 *
 * TLS 1.2 and DTLS 1.2 negotiate CBC-mode, static-RSA key exchange and 3DES suites only with
 * NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES. TLS 1.0 / 1.1 connections (NOXTLS_FEATURE_TLS10 /
 * NOXTLS_FEATURE_TLS11) have nothing but such suites and keep them, except 3DES, which the
 * record layer only protects with the legacy option (tls12_suite_record_capable()).
 *
 * @param[in] version Version.
 * @param[in] cs Cs.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_server_suite_permitted(uint16_t version, uint16_t cs)
{
#if NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES
    (void)version;
    (void)cs;
    return 1;
#else
    int permitted = 1;
    if(tls12_cipher_suite_is_legacy(cs) != 0) {
        permitted = tls12_version_is_tls10_or_tls11(version);
    }
    return permitted;
#endif
}

/**
 * @brief Handle TLS 1.2 server can offer cipher suite.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[in] cs Cs.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_server_can_offer_cipher_suite(const tls12_context_t *ctx, uint16_t cs)
{
    if(ctx == NULL) {
        return 0;
    }
    if((tls12_server_suite_permitted(ctx->base.base.version, cs) == 0) ||
       (tls12_suite_record_capable(cs) == 0)) {
        return 0;
    }
#if NOXTLS_TLS_ALGORITHM_FILTER
    /* Never select a suite whose algorithms are compiled out of this build. */
    if(noxtls_tls_cipher_suite_is_available(cs) == 0) {
        return 0;
    }
#endif
#if NOXTLS_FEATURE_DTLS_ECJPAKE
    if((cs == TLS_CIPHER_SUITE_ECJPAKE_WITH_AES_128_CCM_8) || (tls12_ecjpake_active(ctx) != 0)) {
        /* The password-only suite is offered exactly when a password is configured. */
        return ((cs == TLS_CIPHER_SUITE_ECJPAKE_WITH_AES_128_CCM_8) && (tls12_ecjpake_active(ctx) != 0)) ? 1 : 0;
    }
#endif
#if NOXTLS_FEATURE_TLS12_PSK
    if(tls12_psk_kx(cs) != TLS12_PSK_KX_NONE) {
        return tls12_psk_server_allows(ctx, cs);
    }
#endif
    if(tls12_cipher_suite_is_ecdhe_ecdsa(cs) != 0) {
        return (((ctx->server_private_ecdsa != NULL) &&
               (ctx->server_ecdsa_leaf_cert != NULL) &&
               (ctx->server_ecdsa_leaf_cert_len > 0U)) ? 1 : 0);
    }
    /* Remaining TLS 1.2 suites implemented here authenticate with RSA. */
    return tls12_server_has_rsa_auth(ctx);
}

/**
 * @brief Server: check the ClientHello's secure renegotiation signal (RFC 5746).
 * @internal
 *
 * Initial handshake (3.6): renegotiation_info, when present, must be empty.
 * Renegotiation (3.7): TLS_EMPTY_RENEGOTIATION_INFO_SCSV must be absent and
 * renegotiation_info must carry exactly the client_verify_data of the previous
 * handshake, compared in constant time.
 *
 * @param[in] ctx Server context with the ClientHello extensions parsed.
 * @param[in] saw_scsv 1 when the cipher suite list holds the SCSV.
 * @return 1 when the ClientHello is acceptable, else 0.
 */
static int tls12_server_check_renegotiation_info(tls12_context_t *ctx, uint8_t saw_scsv)
{
    tls_extension_t *ri = NULL;
    int ri_present = 0;
    int ok = 1;

    if((noxtls_tls_find_extension(&ctx->client_extensions, TLS_EXTENSION_RENEGOTIATION_INFO, &ri) == NOXTLS_RETURN_SUCCESS) &&
       (ri != NULL)) {
        ri_present = 1;
    }
    if(ctx->renegotiation_in_progress != 0U) {
        uint32_t vlen = (uint32_t)ctx->previous_verify_data_len;
        ok = 0;
        if((saw_scsv == 0U) && (ri_present != 0) && (vlen > 0U) &&
           (vlen <= (uint32_t)sizeof(ctx->previous_client_verify_data)) &&
           (ri->data != NULL) && ((uint32_t)ri->length == (1U + vlen)) && ((uint32_t)ri->data[0] == vlen)) {
            if(noxtls_ct_memcmp(&ri->data[1], ctx->previous_client_verify_data, (size_t)vlen) == 0) {
                ok = 1;
            }
        }
    } else if(ri_present != 0) {
        ok = ((ri->length == 1U) && (ri->data != NULL) && (ri->data[0] == 0U)) ? 1 : 0;
    } else {
        /* MISRA 15.7: no signal on an initial handshake is allowed */
    }
    return ok;
}

#if NOXTLS_FEATURE_TLS_APP_CALLBACKS
/**
 * @brief Server: run the certificate selection callback for this ClientHello and apply it.
 * @internal
 *
 * @param[in,out] ctx Server context.
 * @param[in] hello ClientHello handshake message.
 * @param[in] hello_len Length of @p hello.
 * @param[in] pos Offset of the compression_methods vector.
 * @return NOXTLS_RETURN_SUCCESS, or NOXTLS_RETURN_TLS_ERROR after sending unrecognized_name.
 */
static noxtls_return_t tls12_server_select_identity(tls12_context_t *ctx, const uint8_t *hello,
                                                    uint32_t hello_len, uint32_t pos)
{
    tls_extensions_t extensions;
    noxtls_tls_server_identity_t identity;
    const uint8_t *ocsp = ctx->server_ocsp_response;
    uint32_t ext_pos = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if((ctx->app_hooks == NULL) || (ctx->app_hooks->cert_select_callback == NULL)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    noxtls_secure_zero(&extensions, sizeof(extensions));
    if(pos < hello_len) {
        ext_pos = pos + 1U + (uint32_t)hello[pos];
        /* A malformed block is reported by the ClientHello parser that follows. */
        if((ext_pos < hello_len) && ((hello_len - ext_pos) >= 2U)) {
            rc = noxtls_tls_parse_extensions(&hello[ext_pos], hello_len - ext_pos, &extensions);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_tls_extensions_free(&extensions);
                noxtls_secure_zero(&extensions, sizeof(extensions));
            }
        }
    }
    rc = noxtls_tls_app_select_identity(ctx->app_hooks, &ctx->base.base, ctx->base.base.version,
                                        &extensions, &identity);
    (void)noxtls_tls_extensions_free(&extensions);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNRECOGNIZED_NAME);
        return NOXTLS_RETURN_TLS_ERROR;
    }
    if(identity.cert_der != NULL) {
        ctx->server_cert = identity.cert_der;
        ctx->server_cert_len = identity.cert_len;
        noxtls_tls12_set_server_certificate_chain(ctx, identity.chain, identity.chain_lens,
                                                  identity.chain_count);
        ctx->server_private_rsa = identity.rsa_key;
        ctx->server_private_ecdsa = identity.ecdsa_key;
        /* TLS 1.2 offers ECDHE_ECDSA suites only with an ECDSA leaf. */
        noxtls_tls12_set_server_ecdsa_leaf_certificate(ctx,
                                                       (identity.ecdsa_key != NULL) ? identity.cert_der : NULL,
                                                       (identity.ecdsa_key != NULL) ? identity.cert_len : 0U);
        noxtls_tls12_set_server_rsa_pss_leaf_material(ctx, NULL, 0U, NULL, NULL);
        ctx->server_private_key_handle = NULL;
        /* A staple configured for the previous certificate does not apply to this one. */
        if(ctx->server_ocsp_response == ocsp) {
            noxtls_tls12_set_server_ocsp_response(ctx, NULL, 0U);
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}
#endif

/**
 * @brief TLS 1.2 Server: Receive Client Hello
 * @internal
 *
 * @param[in] ctx The TLS 1.2 context
 * @return The return value
 */
static noxtls_return_t tls12_recv_client_hello_body(tls12_context_t *ctx)
{
    tls_record_t record;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint32_t offset = 0U;
    uint16_t version = 0U;
    uint8_t session_id_len = 0U;
    const uint8_t *client_session_id = NULL;
    uint16_t cipher_suites_len = 0U;
    uint32_t cipher_suites_offset = 0U;
    uint8_t compression_methods_len = 0U;
    uint8_t use_pending = 0U;
    (void)use_pending;
    
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
#if NOXTLS_FEATURE_DTLS12_CID
    /* Renegotiation is not offered on a connection that uses a Connection ID. */
    if((ctx->renegotiation_in_progress != 0U) && (ctx->base.cid12_negotiated != 0U)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
#endif
    
    if(ctx->base.base.role != TLS_ROLE_SERVER) {
        return NOXTLS_RETURN_FAILED;
    }
    
    /* Check if we have a pending Client Hello from version negotiation */
    if((ctx->base.base.pending_client_hello != NULL) && (ctx->base.base.pending_client_hello_len > 0U)) {
        record.type = TLS_RECORD_HANDSHAKE;
        record.version = TLS_VERSION_1_2;  /* Legacy version for TLS 1.2 */
        (void)record.version;
        if(ctx->base.base.pending_client_hello_len > TLS_MAX_CLIENT_HELLO_BYTES) {
            if(ctx->base.base.send_callback != NULL) {
                (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
            }
            return NOXTLS_RETURN_FAILED;
        }
        record.length = ctx->base.base.pending_client_hello_len;
        record.data = (uint8_t*)NOXTLS_MALLOC((size_t)record.length);
        if((record.length > 0U) && (record.data == NULL)) {
            return NOXTLS_RETURN_FAILED;
        }
        (void)noxtls_copy_u8(record.data, (size_t)((size_t)record.length), ctx->base.base.pending_client_hello, (size_t)((size_t)record.length));
        use_pending = 1U;
    } else {
        tls_record_t next_record;
        uint32_t assembled_len = 0U;
        uint32_t client_hello_total_len = 0U;

        rc = tls12_recv_record(ctx, &record);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        if((record.length > 0U) && (record.data == NULL)) {
            return NOXTLS_RETURN_FAILED;
        }
        if(record.type != TLS_RECORD_HANDSHAKE) {
            if(ctx->base.base.send_callback != NULL) {
                (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNEXPECTED_MESSAGE);
            }
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_FAILED;
        }
        if(record.length < 1U) {
            if(ctx->base.base.send_callback != NULL) {
                (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
            }
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_FAILED;
        }
        if(record.data[0] != TLS_HANDSHAKE_CLIENT_HELLO) {
            if(ctx->base.base.send_callback != NULL) {
                (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNEXPECTED_MESSAGE);
            }
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_FAILED;
        }
        tls12_inc_recv_seq(ctx);
        assembled_len = record.length;
        while(assembled_len < 4U) {
            rc = tls12_recv_record(ctx, &next_record);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_free(record.data);
                return rc;
            }
            if((next_record.length > 0U) && (next_record.data == NULL)) {
                if(ctx->base.base.send_callback != NULL) {
                    (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                }
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_FAILED;
            }
            if(next_record.type != TLS_RECORD_HANDSHAKE) {
                (void)noxtls_free(next_record.data);
                if(ctx->base.base.send_callback != NULL) {
                    (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNEXPECTED_MESSAGE);
                }
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_FAILED;
            }
            if(next_record.length > (UINT32_MAX - assembled_len)) {
                (void)noxtls_free(next_record.data);
                if(ctx->base.base.send_callback != NULL) {
                    (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                }
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_FAILED;
            }
            {
                uint8_t *new_buf = (uint8_t*)NOXTLS_REALLOC(record.data, assembled_len + next_record.length);
                if(new_buf == NULL) {
                    (void)noxtls_free(next_record.data);
                    (void)noxtls_free(record.data);
                    return NOXTLS_RETURN_FAILED;
                }
                record.data = new_buf;
            }
            if((next_record.length > 0U) && (next_record.data != NULL)) {
                (void)noxtls_copy_u8(&record.data[assembled_len], (size_t)((size_t)next_record.length), next_record.data, (size_t)((size_t)next_record.length));
            }
            assembled_len += next_record.length;
            (void)noxtls_free(next_record.data);
            tls12_inc_recv_seq(ctx);
        }
        client_hello_total_len = 4U + (((uint32_t)record.data[1] << 16U) |
                                       ((uint32_t)record.data[2] << 8U) |
                                       (uint32_t)record.data[3]);
        if((client_hello_total_len > TLS_MAX_CLIENT_HELLO_BYTES) || (client_hello_total_len < 38U)) {
            if(ctx->base.base.send_callback != NULL) {
                (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
            }
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_FAILED;
        }
        while(assembled_len < client_hello_total_len) {
            rc = tls12_recv_record(ctx, &next_record);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_free(record.data);
                return rc;
            }
            if((next_record.length > 0U) && (next_record.data == NULL)) {
                if(ctx->base.base.send_callback != NULL) {
                    (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                }
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_FAILED;
            }
            if(next_record.type != TLS_RECORD_HANDSHAKE) {
                (void)noxtls_free(next_record.data);
                if(ctx->base.base.send_callback != NULL) {
                    (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNEXPECTED_MESSAGE);
                }
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_FAILED;
            }
            if(next_record.length > (UINT32_MAX - assembled_len)) {
                (void)noxtls_free(next_record.data);
                if(ctx->base.base.send_callback != NULL) {
                    (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                }
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_FAILED;
            }
            {
                uint8_t *new_buf = (uint8_t*)NOXTLS_REALLOC(record.data, assembled_len + next_record.length);
                if(new_buf == NULL) {
                    (void)noxtls_free(next_record.data);
                    (void)noxtls_free(record.data);
                    return NOXTLS_RETURN_FAILED;
                }
                record.data = new_buf;
            }
            if((next_record.length > 0U) && (next_record.data != NULL)) {
                (void)noxtls_copy_u8(&record.data[assembled_len], (size_t)((size_t)next_record.length), next_record.data, (size_t)((size_t)next_record.length));
            }
            assembled_len += next_record.length;
            (void)noxtls_free(next_record.data);
            tls12_inc_recv_seq(ctx);
        }
        if(assembled_len != client_hello_total_len) {
            if(ctx->base.base.send_callback != NULL) {
                (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
            }
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_FAILED;
        }
        record.length = client_hello_total_len;
    }
    if((use_pending != 0U) && (ctx->base.base.pending_client_hello != NULL)) {
        (void)noxtls_free(ctx->base.base.pending_client_hello);
        ctx->base.base.pending_client_hello = NULL;
        ctx->base.base.pending_client_hello_len = 0U;
    }

    if(record.data == NULL) {
        if(ctx->base.base.send_callback != NULL) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
        }
        return NOXTLS_RETURN_FAILED;
    }

    if(record.type != TLS_RECORD_HANDSHAKE) {
        if(ctx->base.base.send_callback != NULL) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNEXPECTED_MESSAGE);
        }
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_FAILED;
    }
    if(record.length < 38U) {
        if(ctx->base.base.send_callback != NULL) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
        }
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_FAILED;
    }

    if(record.data[0] != TLS_HANDSHAKE_CLIENT_HELLO) {
        if(ctx->base.base.send_callback != NULL) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNEXPECTED_MESSAGE);
        }
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_FAILED;
    }
    if(use_pending != 0U) {
        uint32_t pending_tot = (uint32_t)(4U + (((uint32_t)record.data[1U] << 16U) |
                                     ((uint32_t)record.data[2U] << 8U) |
                                     (uint32_t)record.data[3U]));
        if((record.length != pending_tot) || (pending_tot < 38U) || (pending_tot > TLS_MAX_CLIENT_HELLO_BYTES)) {
            if(ctx->base.base.send_callback != NULL) {
                (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
            }
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_FAILED;
        }
    }

    offset = 4U;  /* Skip handshake header */
    
    (void)noxtls_tls_extensions_free(&ctx->client_extensions);
    (void)noxtls_secure_zero((&ctx->client_extensions), (size_t)(sizeof(ctx->client_extensions)));
    ctx->client_secure_renegotiation_offered = 0U;
    ctx->client_encrypt_then_mac_offered = 0U;
    ctx->use_encrypt_then_mac = 0U;
    ctx->client_heartbeat_mode = 0U;
    ctx->heartbeat_negotiated = 0U;
    ctx->heartbeat_peer_mode = 0U;
    ctx->session_resume = 0U;
    ctx->session_resume_ems = 0U;
    ctx->server_session_id_len = 0U;
    ctx->extended_master_secret_offered = 0U;
    ctx->extended_master_secret_negotiated = 0U;

    /* Version */
    if((offset + 2U) > record.length) {
        if(ctx->base.base.send_callback != NULL) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
        }
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_FAILED;
    }
    version = (uint16_t)(((uint16_t)record.data[offset] << 8U) | (uint16_t)record.data[offset + 1U]);
    ctx->client_hello_version = version;
    offset += 2U;
    
    /* Client Random (32 bytes) */
    if((offset + 32U) > record.length) {
        if(ctx->base.base.send_callback != NULL) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
        }
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_FAILED;
    }
    (void)noxtls_copy_u8(ctx->client_random, (size_t)((size_t)32), &record.data[offset], (size_t)((size_t)32));
    offset += 32U;
    
    /* Session ID length */
    if(offset >= record.length) {
        if(ctx->base.base.send_callback != NULL) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
        }
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_FAILED;
    }
    session_id_len = record.data[offset];
    offset += 1U;
    if((session_id_len > TLS_SESSION_ID_MAX_LEN) || ((offset + session_id_len) > record.length)) {
        if(ctx->base.base.send_callback != NULL) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
        }
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_FAILED;
    }
    client_session_id = &record.data[offset];
    offset += session_id_len;
    
#if NOXTLS_FEATURE_DTLS
    if(tls12_is_dtls(ctx) != 0) {
        uint8_t cookie_len = 0U;
        if(offset >= record.length) {
            if(ctx->base.base.send_callback != NULL) {
                (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
            }
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_FAILED;
        }
        cookie_len = record.data[offset];
        offset += 1U;
        if((offset + cookie_len) > record.length) {
            if(ctx->base.base.send_callback != NULL) {
                (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
            }
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_FAILED;
        }
        int cookie_ok = 0;
        if(cookie_len != 0U) {
            cookie_ok = (noxtls_dtls_verify_cookie(&ctx->base, &record.data[offset], cookie_len) == NOXTLS_RETURN_SUCCESS) ? 1 : 0;
        }
        if(cookie_ok == 0) {
            rc = tls12_send_hello_verify_request(ctx, record.data, record.length);
            /* RFC 6347 4.2.1: a HelloVerifyRequest is not retransmitted on a timer. It stays
             * buffered as a final flight, resent only when the client retransmits its ClientHello. */
            ctx->base.flight_final = 1U;
            (void)noxtls_free(record.data);
            return (rc == NOXTLS_RETURN_SUCCESS) ? NOXTLS_RETURN_TIMEOUT : rc;
        }
        /* RFC 6347 4.2.1: the returned cookie proves the client receives at its address, so the
         * anti-amplification limit no longer applies to the server flight. */
        noxtls_dtls_mark_validated(&ctx->base);
        offset += cookie_len;
    }
#endif /* NOXTLS_FEATURE_DTLS */
    
    /* Cipher suites length */
    if((offset + 2U) > record.length) {
        if(ctx->base.base.send_callback != NULL) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
        }
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_FAILED;
    }
    cipher_suites_len = (uint16_t)(((uint16_t)record.data[offset] << 8U) | (uint16_t)record.data[offset + 1U]);
    offset += 2U;
    if((cipher_suites_len == 0U) ||
       ((cipher_suites_len & 1U) != 0U) ||
       ((offset + cipher_suites_len) > record.length)) {
        if(ctx->base.base.send_callback != NULL) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
        }
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_FAILED;
    }
    cipher_suites_offset = offset;
    /*
     * Cipher-suite list for ClientHello.version < TLS 1.2 is the small RSA/3DES
     * set used only when TLS 1.0/1.1 are enabled. ClientHello.version 0x0300
     * (SSL 3.0) is still seen as a legacy wire marker with TLS 1.2 suites
     * (tlsfuzzer default record version, middleboxes). Treat 0x0300 like TLS 1.2
     * for suite matching; we do not implement SSL 3.0 or TLS 1.0/1.1 handshakes.
     * ctx->client_hello_version stays the on-wire value (e.g. BEAST split logic).
     */
    int legacy_client_hello_cipher_matrix =
        ((((version < TLS_VERSION_1_2) && (version != (uint16_t)0x0300U))) ? 1 : 0);
    
    /* Parse and select cipher suite from client's list */
    uint16_t selected_suite = 0U;
    uint16_t supported_suites_10_11[] = {
        TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA,
        TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA,
        TLS_CIPHER_SUITE_RSA_WITH_3DES_EDE_CBC_SHA
    };
    /*
     * When the application does not set server_cipher_suites: forward-secret AEAD only. The
     * static-RSA, CBC-mode and 3DES suites are selectable only with
     * NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES (tls12_server_can_offer_cipher_suite() also
     * enforces this for an application allowlist).
     */
    uint16_t supported_suites_12[] = {
        TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        TLS_CIPHER_SUITE_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        TLS_CIPHER_SUITE_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_GCM_SHA256,
        TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_GCM_SHA384,
        TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CCM,
        TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CCM,
        TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CCM_8,
        TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CCM_8,
#if NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES
        TLS_CIPHER_SUITE_RSA_WITH_AES_128_CCM,
        TLS_CIPHER_SUITE_RSA_WITH_AES_256_CCM,
        TLS_CIPHER_SUITE_RSA_WITH_AES_128_CCM_8,
        TLS_CIPHER_SUITE_RSA_WITH_AES_256_CCM_8,
#endif
        TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CCM,
        TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CCM,
        TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CCM_8,
        TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CCM_8
#if NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES
        ,
        TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA,
        TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA,
        TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA256,
        TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_CBC_SHA384,
        TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
        TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
        TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
        TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,
        TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_CBC_SHA,
        TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_256_CBC_SHA,
        TLS_CIPHER_SUITE_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
        TLS_CIPHER_SUITE_RSA_WITH_AES_128_GCM_SHA256,
        TLS_CIPHER_SUITE_RSA_WITH_AES_256_GCM_SHA384,
        TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA,
        TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CBC_SHA,
        TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA256,
        TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CBC_SHA256,
        TLS_CIPHER_SUITE_DHE_RSA_WITH_3DES_EDE_CBC_SHA,
        TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256,
        TLS_CIPHER_SUITE_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384,
        TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_128_CBC_SHA256,
        TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_256_CBC_SHA384,
        TLS_CIPHER_SUITE_RSA_WITH_3DES_EDE_CBC_SHA
#endif
    };
    uint16_t *default_suites = (legacy_client_hello_cipher_matrix != 0) ? supported_suites_10_11 : supported_suites_12;
    uint32_t default_count = (uint32_t)((legacy_client_hello_cipher_matrix != 0)
        ? (sizeof(supported_suites_10_11) / sizeof(supported_suites_10_11[0]))
        : (sizeof(supported_suites_12) / sizeof(supported_suites_12[0])));
    const uint16_t *supported_suites = default_suites;
    uint32_t num_supported = default_count;
    uint16_t legacy_allow[96];
    uint32_t legacy_allow_count = 0U;

    if(legacy_client_hello_cipher_matrix != 0) {
        if((ctx->server_cipher_suites != NULL) && (ctx->server_cipher_suites_count > 0U)) {
            for(uint32_t k = 0U;
                (k < ctx->server_cipher_suites_count) &&
                (legacy_allow_count < (sizeof(legacy_allow) / sizeof(legacy_allow[0])));
                k += 1U) {
                uint16_t srv = (uint16_t)(ctx->server_cipher_suites[k]);
                if(tls12_cipher_suite_wire_is_tls13_range(srv) != 0) {
                    continue;
                }
                for(uint32_t z = 0U; z < default_count; z += 1U) {
                    if(srv == default_suites[z]) {
                        legacy_allow[legacy_allow_count] = srv;
                        legacy_allow_count += 1U;
                        break;
                    }
                }
            }
            supported_suites = legacy_allow;
            num_supported = legacy_allow_count;
        }
    } else if((ctx->server_cipher_suites != NULL) && (ctx->server_cipher_suites_count > 0U)) {
        supported_suites = ctx->server_cipher_suites;
        num_supported = ctx->server_cipher_suites_count;
    } else {
         /* MISRA 15.7: no remaining alternative */
     }
#if NOXTLS_FEATURE_DTLS_ECJPAKE
    if(tls12_ecjpake_active(ctx) != 0) {
        /* draft-cragie-tls-ecjpake-01 section 2: select only TLS_ECJPAKE_WITH_AES_128_CCM_8. */
        static const uint16_t tls12_ecjpake_server_suites[] = { TLS_CIPHER_SUITE_ECJPAKE_WITH_AES_128_CCM_8 };
        supported_suites = tls12_ecjpake_server_suites;
        num_supported = (uint32_t)(sizeof(tls12_ecjpake_server_suites) / sizeof(tls12_ecjpake_server_suites[0]));
    }
#endif
    uint32_t cipher_suites_count = (uint32_t)(uint32_t)cipher_suites_len >> 1U;

    uint8_t saw_reneg_scsv = 0U;
    {
        uint32_t cs0 = offset;
        int saw_fallback_scsv = 0;
        for(uint32_t si = 0U; si < cipher_suites_count; si += 1U) {
            uint16_t cs = (uint16_t)(((uint16_t)record.data[cs0 + (si * 2U)] << 8U) | (uint16_t)record.data[cs0 + (si * 2U) + 1U]);
            if(cs == TLS_CIPHER_SUITE_EMPTY_RENEGOTIATION_INFO_SCSV) {
                ctx->client_secure_renegotiation_offered = 1U;
                saw_reneg_scsv = 1U;
            } else if(cs == TLS_CIPHER_SUITE_FALLBACK_SCSV) {
                saw_fallback_scsv = 1;
            } else {
                 /* MISRA 15.7: no remaining alternative */
             }
        }
        /*
         * RFC 7507: TLS_FALLBACK_SCSV means the client is intentionally
         * falling back. If the server supports a higher version than
         * ClientHello.client_version, reject with inappropriate_fallback.
         */
        if(saw_fallback_scsv != 0) {
            uint16_t server_max_version = TLS_VERSION_1_2;
            uint16_t effective_client_version = version;
            if(ctx->rfc8446_tls13_downgrade_sh_random != 0U) {
                server_max_version = TLS_VERSION_1_3;
            }
            /*
             * This is the TLS 1.2 accept path. ClientHello.legacy_version values
             * above TLS 1.2 (e.g. 0x0304 without supported_versions) are clamped
             * to TLS 1.2 for negotiation, so FALLBACK_SCSV still means the client
             * intentionally avoided the server's higher supported version.
             */
            if(effective_client_version > TLS_VERSION_1_2) {
                effective_client_version = TLS_VERSION_1_2;
            }
            if(effective_client_version < server_max_version) {
                if(ctx->base.base.send_callback != NULL) {
                    (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL,
                                                TLS_ALERT_INAPPROPRIATE_FALLBACK);
                }
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_FAILED;
            }
        }
    }

    (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] Client offered %u cipher suite(s):\n", (uint32_t)cipher_suites_count);
#if NOXTLS_DEBUG_PRINTF_ENABLED
    for(uint32_t i = 0U; i < cipher_suites_count; i += 1U) {
        uint16_t offered_suite = (uint16_t)(((uint16_t)record.data[offset + (i*2U)] << 8U) | (uint16_t)record.data[offset + (i*2U) + 1U]);
        (void)noxtls_debug_printf((const uint8_t *)"  [TLS12_DEBUG] offered[%u] = 0x%04X\n", (uint32_t)i, (uint32_t)offered_suite);
    }
#endif
#if NOXTLS_FEATURE_TLS_APP_CALLBACKS
    /* Choose the identity before the cipher suite: the suite depends on the key type. */
    rc = tls12_server_select_identity(ctx, record.data, record.length, offset + (uint32_t)cipher_suites_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_free(record.data);
        return rc;
    }
#endif
#if NOXTLS_FEATURE_TLS12_PSK
    /* Without an application list, a server with a PSK prefers PSK suites. */
    if((ctx->server_cipher_suites == NULL) || (ctx->server_cipher_suites_count == 0U)) {
        selected_suite = tls12_psk_server_select(ctx, &record.data[offset], cipher_suites_count);
    }
#endif
    for(uint32_t j = 0U; (j < num_supported) && (selected_suite == 0U); j += 1U) {
        uint16_t srv = supported_suites[j];
        if(tls12_cipher_suite_wire_is_tls13_range(srv) != 0) {
            continue;
        }
        if((tls12_server_can_offer_cipher_suite(ctx, srv) == 0)) {
            continue;
        }
        for(uint32_t i = 0U; i < cipher_suites_count; i += 1U) {
            uint16_t client_suite = (uint16_t)(((uint16_t)record.data[offset + (i * 2U)] << 8U) | (uint16_t)record.data[offset + (i * 2U) + 1U]);
            if(client_suite == srv) {
                selected_suite = client_suite;
                break;
            }
        }
        if(selected_suite != 0U) {
            break;
        }
    }

    /* Suite chosen from this ClientHello and the server's allowlist; updated after
     * FFDHE/ECDHE/FS checks and used if resumption is not accepted or cancelled by EMS. */
    uint16_t fresh_selected_suite = selected_suite;

    ctx->cipher_suite = selected_suite;
    (void)noxtls_debug_printf((const uint8_t *)"Selected cipher suite: 0x%04X\n", ctx->cipher_suite);
    offset += cipher_suites_len;
    
    /* Compression methods length */
    if(offset >= record.length) {
        if(ctx->base.base.send_callback != NULL) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
        }
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_FAILED;
    }
    compression_methods_len = record.data[offset];
    offset += 1U;
    if((compression_methods_len == 0U) || ((offset + compression_methods_len) > record.length)) {
        if(ctx->base.base.send_callback != NULL) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
        }
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_FAILED;
    }
    {
        uint32_t ci = 0U;
        int have_null = 0;
        for(ci = 0U; ci < (uint32_t)compression_methods_len; ci += 1U) {
            if(record.data[offset + ci] == 0U) {
                have_null = 1;
                break;
            }
        }
        if(have_null == 0) {
            if(ctx->base.base.send_callback != NULL) {
                (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_ILLEGAL_PARAMETER);
            }
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        }
    }
    offset += compression_methods_len;
    
    /* Parse extensions if present */
    if(offset < record.length) {
        uint32_t extensions_len = (uint32_t)(record.length - offset);
        if(extensions_len >= 2U) {
            noxtls_return_t ext_rc = noxtls_tls_parse_extensions(&record.data[offset], extensions_len, &ctx->client_extensions);
            if(ext_rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_tls_extensions_free(&ctx->client_extensions);
                (void)noxtls_secure_zero((&ctx->client_extensions), (size_t)(sizeof(ctx->client_extensions)));
                if(ctx->base.base.send_callback != NULL) {
                    if(ext_rc == NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_ILLEGAL_PARAMETER);
                    } else {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                    }
                }
                (void)noxtls_free(record.data);
                return ext_rc;
            }
            {
                tls_extension_t *ext_reneg = NULL;
                tls_extension_t *ext_etm = NULL;
                tls_extension_t *ext_hb = NULL;
                tls_extension_t *ext_status = NULL;
                if((noxtls_tls_find_extension(&ctx->client_extensions, TLS_EXTENSION_RENEGOTIATION_INFO, &ext_reneg) == NOXTLS_RETURN_SUCCESS) &&
                   (ext_reneg != NULL)) {
                    ctx->client_secure_renegotiation_offered = 1U;
                }
                if((noxtls_tls_find_extension(&ctx->client_extensions, TLS_EXTENSION_ENCRYPT_THEN_MAC, &ext_etm) == NOXTLS_RETURN_SUCCESS) &&
                   (ext_etm != NULL) && (ext_etm->length == 0U)) {
                    ctx->client_encrypt_then_mac_offered = 1U;
                }
                if((noxtls_tls_find_extension(&ctx->client_extensions, TLS_EXTENSION_HEARTBEAT, &ext_hb) == NOXTLS_RETURN_SUCCESS) &&
                   (ext_hb != NULL)) {
                    if((ext_hb->length != 1U) || (ext_hb->data == NULL)) {
                        if(ctx->base.base.send_callback != NULL) {
                            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                        }
                        (void)noxtls_tls_extensions_free(&ctx->client_extensions);
                        (void)noxtls_secure_zero((&ctx->client_extensions), (size_t)(sizeof(ctx->client_extensions)));
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
                    }
                    if((ext_hb->data[0] != TLS_HEARTBEAT_MODE_PEER_ALLOWED_TO_SEND) &&
                       (ext_hb->data[0] != TLS_HEARTBEAT_MODE_PEER_NOT_ALLOWED_TO_SEND)) {
                        if(ctx->base.base.send_callback != NULL) {
                            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_ILLEGAL_PARAMETER);
                        }
                        (void)noxtls_tls_extensions_free(&ctx->client_extensions);
                        (void)noxtls_secure_zero((&ctx->client_extensions), (size_t)(sizeof(ctx->client_extensions)));
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
                    }
                    ctx->client_heartbeat_mode = ext_hb->data[0];
                }
                {
                    tls_extension_t *ext_epf = NULL;
                    if((noxtls_tls_find_extension(&ctx->client_extensions, TLS_EXTENSION_EC_POINT_FORMATS, &ext_epf) == NOXTLS_RETURN_SUCCESS) &&
                       (ext_epf != NULL)) {
                        uint8_t list_len = 0U;
                        uint8_t has_uncompressed = 0U;
                        uint32_t pi = 0U;
                        if((ext_epf->data == NULL) || (ext_epf->length < 1U)) {
                            if(ctx->base.base.send_callback != NULL) {
                                (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                            }
                            (void)noxtls_tls_extensions_free(&ctx->client_extensions);
                            (void)noxtls_secure_zero((&ctx->client_extensions), (size_t)(sizeof(ctx->client_extensions)));
                            (void)noxtls_free(record.data);
                            return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
                        }
                        list_len = ext_epf->data[0];
                        if((list_len == 0U) || (((uint32_t)list_len + 1U) != ext_epf->length)) {
                            if(ctx->base.base.send_callback != NULL) {
                                (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                            }
                            (void)noxtls_tls_extensions_free(&ctx->client_extensions);
                            (void)noxtls_secure_zero((&ctx->client_extensions), (size_t)(sizeof(ctx->client_extensions)));
                            (void)noxtls_free(record.data);
                            return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
                        }
                        for(pi = 0U; pi < list_len; pi += 1U) {
                            /* RFC 8422 ECPointFormat.uncompressed = 0 */
                            if(ext_epf->data[1U + pi] == 0U) {
                                has_uncompressed = 1U;
                                break;
                            }
                        }
                        if(has_uncompressed == 0U) {
                            if(ctx->base.base.send_callback != NULL) {
                                (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_ILLEGAL_PARAMETER);
                            }
                            (void)noxtls_tls_extensions_free(&ctx->client_extensions);
                            (void)noxtls_secure_zero((&ctx->client_extensions), (size_t)(sizeof(ctx->client_extensions)));
                            (void)noxtls_free(record.data);
                            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
                        }
                    }
                }
                if((noxtls_tls_find_extension(&ctx->client_extensions, TLS_EXTENSION_STATUS_REQUEST, &ext_status) == NOXTLS_RETURN_SUCCESS) &&
                   (ext_status != NULL)) {
                    if((ext_status->data == NULL) || (ext_status->length < 5U)) {
                        if(ctx->base.base.send_callback != NULL) {
                            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                        }
                        (void)noxtls_tls_extensions_free(&ctx->client_extensions);
                        (void)noxtls_secure_zero((&ctx->client_extensions), (size_t)(sizeof(ctx->client_extensions)));
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
                    }
                    if(ext_status->data[0] == 0x01U) { /* ocsp */
                        uint16_t responder_id_list_len = (uint16_t)(((uint16_t)ext_status->data[1U] << 8U) | (uint16_t)ext_status->data[2U]);
                        uint32_t pos = 3U;
                        uint16_t request_extensions_len = 0U;
                        if((pos + responder_id_list_len + 2U) > ext_status->length) {
                            if(ctx->base.base.send_callback != NULL) {
                                (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                            }
                            (void)noxtls_tls_extensions_free(&ctx->client_extensions);
                            (void)noxtls_secure_zero((&ctx->client_extensions), (size_t)(sizeof(ctx->client_extensions)));
                            (void)noxtls_free(record.data);
                            return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
                        }
                        pos += responder_id_list_len;
                        request_extensions_len = (uint16_t)(((uint16_t)ext_status->data[pos] << 8U) | (uint16_t)ext_status->data[pos + 1U]);
                        pos += 2U;
                        if((pos + request_extensions_len) != ext_status->length) {
                            if(ctx->base.base.send_callback != NULL) {
                                (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                            }
                            (void)noxtls_tls_extensions_free(&ctx->client_extensions);
                            (void)noxtls_secure_zero((&ctx->client_extensions), (size_t)(sizeof(ctx->client_extensions)));
                            (void)noxtls_free(record.data);
                            return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
                        }
                        ctx->client_offered_ocsp_status = 1U;
                    }
                }
            }
            /* RFC 6066: accept client's max_fragment_length if present and valid */
            {
                tls_extension_t *ext_mfl = NULL;
                ctx->max_fragment_length_code = 0U;
                ctx->max_record_payload = 0U;
                if((noxtls_tls_find_extension(&ctx->client_extensions, TLS_EXTENSION_MAX_FRAGMENT_LENGTH, &ext_mfl) == NOXTLS_RETURN_SUCCESS) &&
                   (ext_mfl != NULL) && (ext_mfl->data != NULL) && (ext_mfl->length >= 1U)) {
                    uint8_t mfl = (uint8_t)(ext_mfl->data[0U]);
                    if((mfl >= 1U) && (mfl <= 4U) &&
                       ((ctx->configured_max_fragment_length_code == 0U) ||
                        (mfl == ctx->configured_max_fragment_length_code))) {
                        ctx->max_fragment_length_code = mfl;
                        ctx->max_record_payload = tls12_mfl_code_to_payload(mfl);
                    }
                }
            }
#if NOXTLS_FEATURE_DTLS_SRTP
            {
                tls_extension_t *ext_srtp = NULL;
                ctx->srtp_profile = 0U;
                int matched = ((tls12_is_dtls(ctx) != 0) &&
                               (ctx->srtp_profile_count != 0U)) ? 1 : 0;
                if(matched != 0) {
                    matched = ((noxtls_tls_find_extension(&ctx->client_extensions, TLS_EXTENSION_USE_SRTP, &ext_srtp) ==
                                NOXTLS_RETURN_SUCCESS) &&
                               (ext_srtp != NULL)) ? 1 : 0;
                }
                if(matched != 0) {
                    noxtls_return_t srtp_rc = tls_srtp_select(ctx->srtp_profiles, ctx->srtp_profile_count,
                        ext_srtp->data, (uint32_t)ext_srtp->length, &ctx->srtp_profile);
                    if(srtp_rc != NOXTLS_RETURN_SUCCESS) {
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                        (void)noxtls_free(record.data);
                        return srtp_rc;
                    }
                }
            }
#endif
#if NOXTLS_FEATURE_TLS12_RECORD_SIZE_LIMIT
            {
                noxtls_return_t rsl_rc = tls12_rsl_server_process(ctx);
                if(rsl_rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL,
                        (rsl_rc == NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR) ? (uint8_t)TLS_ALERT_DECODE_ERROR :
                        (uint8_t)TLS_ALERT_ILLEGAL_PARAMETER);
                    (void)noxtls_free(record.data);
                    return rsl_rc;
                }
            }
#endif
            {
                noxtls_return_t alpn_rc = tls12_process_alpn_negotiation(ctx);
                if(alpn_rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_free(record.data);
                    return alpn_rc;
                }
            }
            if((selected_suite != 0U) &&
               (ctx->session_resume == 0U) && (ctx->renegotiation_in_progress == 0U) &&
               (tls12_suite_requires_ffdhe_server_key_exchange(ctx->cipher_suite) != 0)) {
                uint16_t ng_probe = 0U;
                if(tls12_select_ffdhe_named_group(ctx, ctx->cipher_suite, &ng_probe) != NOXTLS_RETURN_SUCCESS) {
                    uint16_t fb = tls12_select_rsa_fallback_from_client(record.data, cipher_suites_offset,
                                                                        cipher_suites_count,
                                                                        supported_suites, num_supported);
                    /* Static-RSA fallback only where this build permits RSA key exchange. */
                    if((fb != 0U) && (tls12_server_suite_permitted(ctx->base.base.version, fb) != 0) &&
                       (tls12_suite_record_capable(fb) != 0)) {
                        ctx->cipher_suite = fb;
                    } else {
                        if(ctx->base.base.send_callback != NULL) {
                            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL,
                                                        TLS_ALERT_INSUFFICIENT_SECURITY);
                        }
                        (void)noxtls_tls_extensions_free(&ctx->client_extensions);
                        (void)noxtls_secure_zero((&ctx->client_extensions), (size_t)(sizeof(ctx->client_extensions)));
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_NOT_SUPPORTED;
                    }
                }
            }
            if((selected_suite != 0U) && (ctx->session_resume == 0U) && (ctx->renegotiation_in_progress == 0U)) {
                noxtls_return_t ecdhe_down_rc = tls12_maybe_ecdhe_group_downgrade_cipher(
                    ctx, record.data, cipher_suites_offset, cipher_suites_count,
                    supported_suites, num_supported);
                if(ecdhe_down_rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_free(record.data);
                    return ecdhe_down_rc;
                }
            }
            if((selected_suite != 0U) && (ctx->session_resume == 0U) && (ctx->renegotiation_in_progress == 0U)) {
                tls12_maybe_upgrade_rsa_to_dhe_for_fs(ctx, record.data, record.length,
                                                        cipher_suites_offset, cipher_suites_count);
            }
            /* Save final full-handshake suite after FFDHE/ECDHE/FS adjustments. */
            fresh_selected_suite = ctx->cipher_suite;
            {
                noxtls_return_t ems_rc = tls12_validate_client_ems_extension(ctx);
                if(ems_rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_free(record.data);
                    return ems_rc;
                }
            }
        } else {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
            (void)noxtls_free(record.data);
            return NOXTLS_RETURN_BAD_DATA;
        }
    }
    /*
     * Session resumption (session-ID or session ticket): validate SNI, server_binding,
     * runtime server_cipher_suites allowlist, ALPN (for tickets), and offered cipher suite
     * directly against the exact resumed cache entry.
     */
    if((ctx->renegotiation_in_progress == 0U) && (tls12_server_resumption_allowed(ctx) != 0)) {
        if(session_id_len > 0U) {
            tls12_session_cache_entry_t sess_entry;
            noxtls_secure_zero(&sess_entry, sizeof(sess_entry));
            if(tls12_session_cache_lookup(client_session_id, session_id_len, &sess_entry) != 0) {
                int entry_ok = ((tls12_server_binding_matches(ctx, sess_entry.server_binding) != 0) &&
                                (tls12_server_suite_allowed_by_config(ctx, sess_entry.cipher_suite,
                                                                      supported_suites, num_supported) != 0)) ? 1 : 0;
                if(entry_ok != 0) {
                    entry_ok = (tls12_sni_matches_entry(ctx, sess_entry.sni_present, sess_entry.sni_digest) != 0) ? 1 : 0;
                }
                if(entry_ok != 0) {
                    /* CVE-2010-4180: cached suite must appear in ClientHello.cipher_suites. */
                    if(tls12_client_offered_cipher(record.data, record.length,
                                                   cipher_suites_offset, cipher_suites_count,
                                                   sess_entry.cipher_suite) == 0) {
                        noxtls_secure_zero(&sess_entry, sizeof(sess_entry));
                        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL,
                                                               TLS_ALERT_ILLEGAL_PARAMETER);
                        (void)noxtls_free(record.data);
                        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
                    }
                    ctx->session_resume = 1U;
                    ctx->server_session_id_len = session_id_len;
                    (void)noxtls_copy_u8(ctx->server_session_id, (size_t)session_id_len,
                                         client_session_id, (size_t)session_id_len);
                    (void)noxtls_copy_u8(ctx->master_secret, sizeof(ctx->master_secret),
                                         sess_entry.master_secret, sizeof(ctx->master_secret));
                    ctx->session_resume_ems = sess_entry.extended_master_secret;
                    ctx->cipher_suite = sess_entry.cipher_suite;
                    selected_suite = sess_entry.cipher_suite;
                }
                noxtls_secure_zero(&sess_entry, sizeof(sess_entry));
            }
        }
        if(ctx->session_resume == 0U) {
            tls_extension_t *ext_st = NULL;
            if((noxtls_tls_find_extension(&ctx->client_extensions, TLS_EXTENSION_SESSION_TICKET, &ext_st) == NOXTLS_RETURN_SUCCESS) &&
               (ext_st != NULL) && (ext_st->data != NULL) && (ext_st->length > 0U)) {
                tls12_ticket_cache_entry_t ticket_entry;
                noxtls_secure_zero(&ticket_entry, sizeof(ticket_entry));
                if(tls12_ticket_cache_lookup(ext_st->data, ext_st->length, &ticket_entry) != 0) {
                    uint8_t alpn_now[32];
                    uint8_t alpn_now_present = tls12_name_digest(ctx->negotiated_alpn,
                                                                 (uint32_t)ctx->negotiated_alpn_len, alpn_now);
                    int entry_ok = ((tls12_server_binding_matches(ctx, ticket_entry.server_binding) != 0) &&
                                    (tls12_server_suite_allowed_by_config(ctx, ticket_entry.cipher_suite,
                                                                          supported_suites, num_supported) != 0)) ? 1 : 0;
                    if(entry_ok != 0) {
                        entry_ok = ((tls12_sni_matches_entry(ctx, ticket_entry.sni_present, ticket_entry.sni_digest) != 0) &&
                                    (ticket_entry.alpn_present == alpn_now_present)) ? 1 : 0;
                    }
                    if(entry_ok != 0) {
                        entry_ok = ((noxtls_ct_memcmp(ticket_entry.alpn_digest, alpn_now, (size_t)32U) == 0) &&
                                    (tls12_client_offered_cipher(record.data, record.length,
                                                                 cipher_suites_offset, cipher_suites_count,
                                                                 ticket_entry.cipher_suite) != 0)) ? 1 : 0;
                    }
                    if(entry_ok != 0) {
                        ctx->session_resume = 1U;
                        (void)tls12_identity_set(&ctx->resumption_identity, &ctx->resumption_identity_len,
                                                 ext_st->data, (uint16_t)ext_st->length);
                        ctx->cipher_suite = ticket_entry.cipher_suite;
                        selected_suite = ticket_entry.cipher_suite;
                        (void)noxtls_copy_u8(ctx->master_secret, sizeof(ctx->master_secret),
                                             ticket_entry.master_secret, sizeof(ctx->master_secret));
                        ctx->session_resume_ems = ticket_entry.extended_master_secret;
                        if((session_id_len > 0U) && (session_id_len <= TLS_SESSION_ID_MAX_LEN)) {
                            ctx->server_session_id_len = session_id_len;
                            (void)noxtls_copy_u8(ctx->server_session_id, (size_t)session_id_len,
                                                 client_session_id, (size_t)session_id_len);
                        } else {
                            ctx->server_session_id_len = 0U;
                        }
                    }
                    noxtls_secure_zero(&ticket_entry, sizeof(ticket_entry));
                }
            }
        }
    }
    if(tls12_server_check_renegotiation_info(ctx, saw_reneg_scsv) == 0) {
        /* RFC 5746 3.6 / 3.7: handshake_failure, under the current keys when renegotiating. */
        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_HANDSHAKE_FAILURE);
        if(ctx->renegotiation_in_progress != 0U) {
            ctx->base.base.state = TLS_STATE_CLOSED;
        }
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_TLS_ERROR;
    }
    /* Run RFC 7627 EMS resumption policy BEFORE fresh_selected_suite / EtM / ALPN fallback. */
    {
        uint8_t was_resume = ctx->session_resume;
        noxtls_return_t ems_rc = tls12_resume_ems_policy(ctx);
        if(ems_rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(record.data);
            return ems_rc;
        }
        if((was_resume != 0U) && (ctx->session_resume == 0U)) {
            noxtls_return_t alpn_rc = NOXTLS_RETURN_SUCCESS;
            if(fresh_selected_suite == 0U) {
                (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_HANDSHAKE_FAILURE);
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_NOT_SUPPORTED;
            }
            ctx->cipher_suite = fresh_selected_suite;
            selected_suite = fresh_selected_suite;
            alpn_rc = tls12_process_alpn_negotiation(ctx);
            if(alpn_rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_free(record.data);
                return alpn_rc;
            }
        }
    }
    if((selected_suite == 0U) && (ctx->session_resume == 0U)) {
        (void)noxtls_debug_printf((const uint8_t *)"ERROR: No supported cipher suite found in client's list\n");
        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_HANDSHAKE_FAILURE);
        (void)noxtls_free(record.data);
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
#if NOXTLS_FEATURE_DTLS_ECJPAKE
    if(noxtls_tls12_ecjpake_negotiated(ctx) != 0) {
        rc = tls12_ecjpake_server_process_client_hello(ctx);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(record.data);
            return rc;
        }
    }
#endif
    if(ctx->client_encrypt_then_mac_offered != 0U) {
        if(tls12_suite_supports_encrypt_then_mac(ctx->cipher_suite) != 0) {
            ctx->use_encrypt_then_mac = 1U;
        }
    }
    if((ctx->session_resume == 0U) && (ctx->renegotiation_in_progress == 0U) && (ctx->server_session_id_len == 0U)) {
        (void)tls12_session_cache_generate_id(ctx->server_session_id, &ctx->server_session_id_len);
    }

    /* TLS 1.2: require a usable signature_algorithms entry for ECDHE-ECDSA before ServerHello (tlsfuzzer brainpool-only probes). */
    if(ctx->session_resume == 0U) {
        if(tls12_cipher_suite_is_ecdhe_ecdsa(ctx->cipher_suite) != 0) {
            uint8_t skx_probe_wire = 0U;
            noxtls_hash_algos_t skx_probe_hash = NOXTLS_HASH_SHA_256;
            if(noxtls_tls12_pick_ecdsa_skx_sig_hash(ctx, &skx_probe_wire, &skx_probe_hash) != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_HANDSHAKE_FAILURE);
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_NOT_SUPPORTED;
            }
        }
    }

    /* TLS 1.2: require a usable RSA/DHE-RSA/ECDHE-RSA ServerKeyExchange signature scheme before ServerHello. */
    if(ctx->session_resume == 0U) {
        if(tls12_server_needs_rsa_skx_sig_prepare(ctx) != 0) {
            if(noxtls_tls12_prepare_rsa_server_key_exchange_scheme(ctx) != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_HANDSHAKE_FAILURE);
                (void)noxtls_free(record.data);
                return NOXTLS_RETURN_NOT_SUPPORTED;
            }
        }
    }
    
    /*
     * The suite (PRF hash) and the resumption decision are known: the transcript runs the PRF
     * hash, plus SHA-256 and SHA-384 when a client CertificateVerify can follow (full handshake
     * with client authentication requested); CertificateRequest lists only those hashes.
     */
    {
        uint8_t th_mask = tls12_th_prf_mask(ctx);
        noxtls_return_t th_rc = NOXTLS_RETURN_FAILED;
        if((ctx->request_client_auth != 0U) && (ctx->session_resume == 0U) &&
           (ctx->base.base.version > TLS_VERSION_1_1)) {
            th_mask = (uint8_t)(th_mask | TLS12_TH_MASK_CV);
        }
        th_rc = tls12_transcript_begin(ctx, th_mask);
        if(th_rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(record.data);
            return th_rc;
        }
    }
    /* Append to handshake messages (for Finished verify_data computation) */
    (void)tls12_transcript_add_rx(ctx, record.data, record.length);
    (void)noxtls_free(record.data);

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief TLS 1.2 Server Handshake Functions
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_recv_client_hello(tls12_context_t *ctx)
{
#if NOXTLS_FEATURE_DTLS
    if((ctx != NULL) && (tls12_is_dtls(ctx) != 0) && (ctx->renegotiation_in_progress == 0U)) {
        noxtls_dtls_hello_guard_t guard;
        noxtls_return_t rc;

        noxtls_dtls_hello_guard_begin(&ctx->base, &guard);
        rc = tls12_recv_client_hello_body(ctx);
        return (noxtls_dtls_hello_guard_end(&ctx->base, &guard, rc) != 0) ? NOXTLS_RETURN_TIMEOUT : rc;
    }
#endif
    return tls12_recv_client_hello_body(ctx);
}

/**
 * @brief TLS 1.2 Server: Send Server Hello
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_send_server_hello(tls12_context_t *ctx)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->base.base.role != TLS_ROLE_SERVER) {
        return NOXTLS_RETURN_FAILED;
    }
    uint8_t *server_hello = TLS12_WORKSPACE_FOR(ctx, TLS_SERVER_HELLO_DEFAULT_SIZE);
    if(server_hello == NULL) {
        server_hello = (uint8_t*)NOXTLS_MALLOC(TLS_SERVER_HELLO_DEFAULT_SIZE);
        if(server_hello == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
    }
    uint32_t offset = 0U;
    drbg_state_t drbg_state;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    
    /* Generate server random */
    rc = drbg_instantiate(&drbg_state, DRBG_AES256, NULL, 0, NULL, 0, NULL, 0U);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        rc = drbg_generate(&drbg_state, ctx->server_random, 256, NULL, 0U);
    }
    (void)noxtls_drbg_uninstantiate(&drbg_state);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        if(server_hello != ctx->handshake_workspace) {
            NOXTLS_SECURE_FREE(server_hello, TLS_SERVER_HELLO_DEFAULT_SIZE);
        } else if(ctx->handshake_workspace != NULL) {
            (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
        } else {
                   /* MISRA 15.7: no remaining alternative */
               }
        return NOXTLS_RETURN_FAILED;
    }
    /* RFC 8446 §4.1.3: TLS 1.3-capable servers negotiating TLS 1.2 or lower set ServerHello.random suffix. */
    if((ctx->rfc8446_tls13_downgrade_sh_random != 0U) &&
       (ctx->base.base.role == TLS_ROLE_SERVER) &&
       (tls12_is_dtls(ctx) == 0)) {
        static const uint8_t tls13_downgrade_tls12_suffix[8] = {
            0x44U, 0x4FU, 0x57U, 0x4EU, 0x47U, 0x52U, 0x44U, 0x01U
        };
        static const uint8_t tls13_downgrade_pre_tls12_suffix[8] = {
            0x44U, 0x4FU, 0x57U, 0x4EU, 0x47U, 0x52U, 0x44U, 0x00U
        };
        const uint8_t *suffix = NULL;
        if(ctx->base.base.version == TLS_VERSION_1_2) {
            suffix = tls13_downgrade_tls12_suffix;
        } else if((ctx->base.base.version == TLS_VERSION_1_1) || (ctx->base.base.version == TLS_VERSION_1_0)) {
            suffix = tls13_downgrade_pre_tls12_suffix;
        } else {
             /* MISRA 15.7: no remaining alternative */
         }
        if(suffix != NULL) {
            (void)noxtls_copy_u8(&ctx->server_random[24], (size_t)((size_t)8), suffix, (size_t)((size_t)8));
        }
    }

    /* Build Server Hello noxtls_message */
    server_hello[offset] = TLS_HANDSHAKE_SERVER_HELLO;
    offset += 1U;
    server_hello[offset] = 0x00U; /* Length (3 bytes) - placeholder */
    offset += 1U;
    server_hello[offset] = 0x00U;
    offset += 1U;
    server_hello[offset] = 0x00U;
    offset += 1U;
    
    /* Version (negotiated; TLS 1.0/1.1 or 1.2) */
    uint16_t ver = (uint16_t)((tls12_is_dtls(ctx) != 0) ? (uint16_t)DTLS_VERSION_1_2 : ctx->base.base.version);
    server_hello[offset] = (uint8_t)((((uint32_t)(ver) >> 8U)) & 0xFFU);
    offset += 1U;
    server_hello[offset] = (uint8_t)(ver & 0xFFU);
    offset += 1U;
    
    /* Random (32 bytes) */
    (void)noxtls_copy_u8(&server_hello[offset], (size_t)((size_t)TLS_RANDOM_SIZE), ctx->server_random, (size_t)((size_t)TLS_RANDOM_SIZE));
    offset += TLS_RANDOM_SIZE;
    
    /* Session ID length (1 byte) */
    if(ctx->server_session_id_len > 0U) {
        server_hello[offset] = ctx->server_session_id_len;
        offset += 1U;
        (void)noxtls_copy_u8(&server_hello[offset], (size_t)((size_t)ctx->server_session_id_len), ctx->server_session_id, (size_t)((size_t)ctx->server_session_id_len));
        offset += ctx->server_session_id_len;
    } else {
        server_hello[offset] = 0x00U; /* No session ID */
        offset += 1U;
    }
    
    /* Cipher suite (2 bytes) */
    server_hello[offset] = (uint8_t)(((uint32_t)ctx->cipher_suite >> 8U) & 0xFFU);
    offset += 1U;
    server_hello[offset] = (uint8_t)(ctx->cipher_suite & 0xFFU);
    offset += 1U;
    
    /* Compression method (1 byte) */
    server_hello[offset] = 0x00U; /* NULL compression */
    offset += 1U;
    /* Extensions: include RFC 5746 renegotiation_info (and others when applicable). */
    {
        uint16_t ext_block_len = 0U;
        /*
         * RFC 5746: include renegotiation_info in ServerHello only if the client
         * signaled secure renegotiation (TLS_EMPTY_RENEGOTIATION_INFO_SCSV and/or
         * renegotiation_info extension). Otherwise omit it (interoperability with
         * strict peers and tlsfuzzer).
         */
        int have_reneg = ((ctx->client_secure_renegotiation_offered != 0U) ? 1 : 0);
        int have_etm = (((ctx->use_encrypt_then_mac != 0U) &&
                       (tls12_suite_supports_encrypt_then_mac(ctx->cipher_suite) != 0)) ? 1 : 0);
        int have_rpk = 0;
        int have_mfl = ((((ctx->max_fragment_length_code >= 1U) && (ctx->max_fragment_length_code <= 4U))) ? 1 : 0);
        int have_heartbeat = ((((ctx->heartbeat_enabled != 0U) && (ctx->client_heartbeat_mode != 0U))) ? 1 : 0);
        int have_alpn = ((ctx->negotiated_alpn_len > 0U) ? 1 : 0);
        int have_status_request = ((((ctx->client_offered_ocsp_status != 0U) &&
                                   (ctx->server_ocsp_response != NULL) &&
                                   (ctx->server_ocsp_response_len > 0U) &&
                                   (ctx->session_resume == 0U))) ? 1 : 0);
        int have_session_ticket = 0;
#if NOXTLS_FEATURE_TLS12_PSK
        if((tls12_psk_negotiated(ctx) != TLS12_PSK_KX_NONE) && (tls12_psk_negotiated(ctx) != TLS12_PSK_KX_RSA)) {
            have_status_request = 0; /* No certificate, no CertificateStatus. */
        }
#endif
        {
#if NOXTLS_TLS12_SERVER_STATE
            tls_extension_t *ext_st = NULL;
            if((noxtls_tls_find_extension(&ctx->client_extensions, TLS_EXTENSION_SESSION_TICKET, &ext_st) == NOXTLS_RETURN_SUCCESS) &&
               (ext_st != NULL) && (tls12_ecjpake_is_negotiated(ctx) == 0) && (tls12_server_can_issue_tickets() != 0)
#if NOXTLS_FEATURE_TLS12_PSK
               && (tls12_psk_negotiated(ctx) == TLS12_PSK_KX_NONE)
#endif
               ) {
                /* RFC 5077: echo empty session_ticket extension in ServerHello when accepted. */
                have_session_ticket = 1;
            }
#endif
        }
        int have_ec_point_formats = 0;
        {
            tls_extension_t *epf = NULL;
            uint16_t ng_unused = 0U;
            noxtls_return_t epf_rc = noxtls_tls_find_extension(&ctx->client_extensions,
                                                              TLS_EXTENSION_EC_POINT_FORMATS, &epf);
            noxtls_return_t curve_rc = NOXTLS_RETURN_FAILED;
            if((epf_rc == NOXTLS_RETURN_SUCCESS) && (epf != NULL)) {
                curve_rc = tls12_cipher_suite_to_named_curve(ctx->cipher_suite, &ng_unused);
            }
            if((curve_rc == NOXTLS_RETURN_SUCCESS) ||
               ((epf_rc == NOXTLS_RETURN_SUCCESS) && (epf != NULL) && (tls12_ecjpake_is_negotiated(ctx) != 0))) {
                have_ec_point_formats = 1;
            }
        }
        int include_ems_sh = 0;
        {
            tls_extension_t *ems_ex = NULL;
            int client_ems = 0;
            if((noxtls_tls_find_extension(&ctx->client_extensions, TLS_EXTENSION_EXTENDED_MASTER_SECRET, &ems_ex) == NOXTLS_RETURN_SUCCESS) &&
               (ems_ex != NULL) && (ems_ex->length == 0U)) {
                client_ems = 1;
            }
            include_ems_sh = (((client_ems != 0) && ((ctx->session_resume == 0U) || (ctx->session_resume_ems != 0U))) ? 1 : 0);
        }
        ctx->extended_master_secret_negotiated = (uint8_t)((include_ems_sh != 0) ? 1U : 0U);
#if NOXTLS_FEATURE_DTLS12_CID
        int have_cid = 0;
        if((tls12_is_dtls(ctx) != 0) && (ctx->renegotiation_in_progress == 0U)) {
            tls_extension_t *cid_ex = NULL;

            ctx->base.cid12_negotiated = 0U;
            ctx->base.peer_connection_id_len = 0U;
            int matched = (ctx->base.cid12_enabled != 0U) ? 1 : 0;
            if(matched != 0) {
                matched = ((noxtls_tls_find_extension(&ctx->client_extensions, TLS_EXTENSION_CONNECTION_ID,
                             &cid_ex) == NOXTLS_RETURN_SUCCESS) &&
                           (cid_ex != NULL)) ? 1 : 0;
            }
            if(matched != 0) {
                if((cid_ex->data == NULL) || (cid_ex->length < 1U) ||
                   (((uint32_t)cid_ex->data[0] + 1U) != (uint32_t)cid_ex->length)) {
                    (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                    return NOXTLS_RETURN_BAD_DATA;
                }
                /* A CID too long to hold, or a CBC suite, leaves the extension unanswered. */
                if(((uint32_t)cid_ex->data[0] <= NOXTLS_DTLS12_CID_MAX_LEN) &&
                   (tls12_suite_supports_encrypt_then_mac(ctx->cipher_suite) == 0)) {
                    ctx->base.peer_connection_id_len = cid_ex->data[0];
                    noxtls_copy_u8(ctx->base.peer_connection_id, sizeof(ctx->base.peer_connection_id),
                                   &cid_ex->data[1], (size_t)cid_ex->data[0]);
                    ctx->base.cid12_negotiated = 1U;
                    have_cid = 1;
                }
            }
        }
#endif
        ctx->server_certificate_type = TLS_CERT_TYPE_X509;
        if((ctx->server_use_rpk != 0U) && (ctx->base.base.version >= TLS_VERSION_1_2)) {
            tls_extension_t *ext20 = NULL;
            if((noxtls_tls_find_extension(&ctx->client_extensions, TLS_EXTENSION_SERVER_CERTIFICATE_TYPE, &ext20) == NOXTLS_RETURN_SUCCESS) &&
               (ext20 != NULL) && (ext20->data != NULL) && (ext20->length >= 1U)) {
                uint8_t list_len = (uint8_t)(ext20->data[0U]);
                for(uint8_t i = 0U; (i < list_len) && ((1U + (uint32_t)i) < ext20->length); i += 1U) {
                    if(ext20->data[1U + i] == TLS_CERT_TYPE_RAW_PUBLIC_KEY) {
                        have_rpk = 1;
                        ctx->server_certificate_type = TLS_CERT_TYPE_RAW_PUBLIC_KEY;
                        break;
                    }
                }
            }
        }
        /* RFC 7250 section 4.2: the client's certificate type is answered only when a
         * CertificateRequest follows. A raw key carries no name or chain, so it is accepted
         * only when the application pinned the client's SubjectPublicKeyInfo; with a pinned
         * key the client must send that key, as for TLS 1.3. */
        int have_client_rpk = 0;
        ctx->client_certificate_type = TLS_CERT_TYPE_X509;
        if((ctx->rpk_expected_peer != NULL) && (ctx->base.base.version >= TLS_VERSION_1_2) &&
           (ctx->session_resume == 0U) && (tls12_server_wants_client_cert(ctx) != 0)) {
            int client_rpk = tls12_server_client_offers_rpk(ctx);
            if(client_rpk < 0) {
                (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                return NOXTLS_RETURN_BAD_DATA;
            }
            if(client_rpk == 0) {
                (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL,
                                                       TLS_ALERT_UNSUPPORTED_CERTIFICATE);
                return NOXTLS_RETURN_NOT_SUPPORTED;
            }
            have_client_rpk = 1;
            ctx->client_certificate_type = TLS_CERT_TYPE_RAW_PUBLIC_KEY;
        }
        if(have_reneg != 0) {
            uint8_t reneg_data_len = 0U;
            if((ctx->renegotiation_in_progress != 0U) && (ctx->previous_verify_data_len > 0U)) {
                reneg_data_len = (uint8_t)(2U * ctx->previous_verify_data_len);
            }
            uint16_t elen = (uint16_t)(1U + (uint16_t)(reneg_data_len));
            ext_block_len += (uint16_t)(4U + elen);
        }
        if(include_ems_sh != 0) {
            ext_block_len += 4U;
        }
        if(have_etm != 0) {
            ext_block_len += 4U;
        }
        if(have_rpk != 0) {
            ext_block_len += 4U + 1U;  /* type(2)+len(2)+cert_type(1) */
        }
        if(have_client_rpk != 0) {
            ext_block_len += 4U + 1U;  /* client_certificate_type: type(2)+len(2)+cert_type(1) */
        }
        if(have_mfl != 0) {
            ext_block_len += 4U + 1U;  /* RFC 6066: max_fragment_length type(2)+len(2)+code(1) */
        }
#if NOXTLS_FEATURE_TLS12_RECORD_SIZE_LIMIT
        if(ctx->record_size_limit_rx != 0U) {
            ext_block_len += TLS12_RSL_EXT_LEN;
        }
#endif
#if NOXTLS_FEATURE_DTLS_SRTP
        if(ctx->srtp_profile != 0U) {
            ext_block_len += 9U; /* use_srtp with one profile and no MKI */
        }
#endif
        if(have_heartbeat != 0) {
            ext_block_len += 4U + 1U; /* RFC 6520: heartbeat type(2)+len(2)+mode(1) */
        }
        if(have_alpn != 0) {
            ext_block_len += (uint16_t)(4U + 2U + 1U + (uint32_t)ctx->negotiated_alpn_len);
        }
        if(have_status_request != 0) {
            ext_block_len += 4U; /* RFC 6066: status_request in ServerHello has empty extension_data. */
        }
        if(have_session_ticket != 0) {
            ext_block_len += 4U; /* type(2)+len(2), empty extension_data */
        }
        if(have_ec_point_formats != 0) {
            ext_block_len += 6U; /* type(2)+len(2)+1 list len + format(1) */
        }
#if NOXTLS_FEATURE_DTLS12_CID
        if(have_cid != 0) {
            ext_block_len += (uint16_t)(5U + (uint32_t)ctx->base.own_connection_id_len);
        }
#endif
#if NOXTLS_FEATURE_DTLS_ECJPAKE
        uint32_t ecjpake_ext_len_pos = offset;
#endif
        if((ext_block_len > 0U) && ((offset + 2U + ext_block_len) <= TLS_SERVER_HELLO_DEFAULT_SIZE)) {
            server_hello[offset] = (uint8_t)(((uint32_t)(ext_block_len) >> 8U));
            offset += 1U;
            server_hello[offset] = (uint8_t)(ext_block_len & 0xFFU);
            offset += 1U;
            if(have_reneg != 0) {
                uint8_t reneg_data_len = 0U;
                if((ctx->renegotiation_in_progress != 0U) && (ctx->previous_verify_data_len > 0U)) {
                    reneg_data_len = (uint8_t)(2U * ctx->previous_verify_data_len);
                }
                uint16_t elen = (uint16_t)(1U + (uint16_t)(reneg_data_len));
                server_hello[offset] = (uint8_t)(((uint32_t)TLS_EXTENSION_RENEGOTIATION_INFO >> 8U));
                offset += 1U;
                server_hello[offset] = (uint8_t)(TLS_EXTENSION_RENEGOTIATION_INFO & 0xFFU);
                offset += 1U;
                server_hello[offset] = (uint8_t)(((uint32_t)elen) >> 8U);
                offset += 1U;
                server_hello[offset] = (uint8_t)(elen & 0xFFU);
                offset += 1U;
                server_hello[offset] = reneg_data_len;
                offset += 1U;
                if(reneg_data_len > 0U) {
                    (void)noxtls_copy_u8(&server_hello[offset], (size_t)((size_t)ctx->previous_verify_data_len), ctx->previous_client_verify_data, (size_t)((size_t)ctx->previous_verify_data_len));
                    offset += ctx->previous_verify_data_len;
                    (void)noxtls_copy_u8(&server_hello[offset], (size_t)((size_t)ctx->previous_verify_data_len), ctx->previous_server_verify_data, (size_t)((size_t)ctx->previous_verify_data_len));
                    offset += ctx->previous_verify_data_len;
                }
            }
            if(include_ems_sh != 0) {
                server_hello[offset] = (uint8_t)((uint32_t)(uint32_t)TLS_EXTENSION_EXTENDED_MASTER_SECRET >> 8U);
                offset += 1U;
                server_hello[offset] = (uint8_t)(TLS_EXTENSION_EXTENDED_MASTER_SECRET & 0xFFU);
                offset += 1U;
                server_hello[offset] = 0x00U;
                offset += 1U;
                server_hello[offset] = 0x00U;
                offset += 1U;
            }
            if(have_etm != 0) {
                server_hello[offset] = (uint8_t)((uint32_t)(uint32_t)TLS_EXTENSION_ENCRYPT_THEN_MAC >> 8U);
                offset += 1U;
                server_hello[offset] = (uint8_t)(TLS_EXTENSION_ENCRYPT_THEN_MAC & 0xFFU);
                offset += 1U;
                server_hello[offset] = 0x00U;
                offset += 1U;
                server_hello[offset] = 0x00U;
                offset += 1U;
            }
            if(have_rpk != 0) {
                server_hello[offset] = (uint8_t)((uint32_t)(uint32_t)TLS_EXTENSION_SERVER_CERTIFICATE_TYPE >> 8U);
                offset += 1U;
                server_hello[offset] = (uint8_t)(TLS_EXTENSION_SERVER_CERTIFICATE_TYPE & 0xFFU);
                offset += 1U;
                server_hello[offset] = 0x00U;
                offset += 1U;
                server_hello[offset] = 0x01U;
                offset += 1U;
                server_hello[offset] = TLS_CERT_TYPE_RAW_PUBLIC_KEY;
                offset += 1U;
            }
            if(have_client_rpk != 0) {
                server_hello[offset] = (uint8_t)((uint32_t)TLS_EXTENSION_CLIENT_CERTIFICATE_TYPE >> 8U);
                offset += 1U;
                server_hello[offset] = (uint8_t)(TLS_EXTENSION_CLIENT_CERTIFICATE_TYPE & 0xFFU);
                offset += 1U;
                server_hello[offset] = 0x00U;
                offset += 1U;
                server_hello[offset] = 0x01U;
                offset += 1U;
                server_hello[offset] = TLS_CERT_TYPE_RAW_PUBLIC_KEY;
                offset += 1U;
            }
            if(have_mfl != 0) {
                server_hello[offset] = 0x00U;
                offset += 1U;
                server_hello[offset] = (uint8_t)(TLS_EXTENSION_MAX_FRAGMENT_LENGTH & 0xFFU);
                offset += 1U;
                server_hello[offset] = 0x00U;
                offset += 1U;
                server_hello[offset] = 0x01U;
                offset += 1U;
                server_hello[offset] = ctx->max_fragment_length_code;
                offset += 1U;
            }
#if NOXTLS_FEATURE_TLS12_RECORD_SIZE_LIMIT
            if(ctx->record_size_limit_rx != 0U) {
                tls12_rsl_write_server_hello(ctx, &server_hello[offset]);
                offset += TLS12_RSL_EXT_LEN;
            }
#endif
#if NOXTLS_FEATURE_DTLS_SRTP
            offset += tls_srtp_write_selected(ctx->srtp_profile, &server_hello[offset], 9U);
#endif
            if(have_heartbeat != 0) {
                server_hello[offset] = 0x00U;
                offset += 1U;
                server_hello[offset] = (uint8_t)(TLS_EXTENSION_HEARTBEAT & 0xFFU);
                offset += 1U;
                server_hello[offset] = 0x00U;
                offset += 1U;
                server_hello[offset] = 0x01U;
                offset += 1U;
                server_hello[offset] = TLS_HEARTBEAT_MODE_PEER_ALLOWED_TO_SEND;
                offset += 1U;
            }
            if(have_alpn != 0) {
                uint32_t alpn_written = (uint32_t)(noxtls_tls_alpn_write_selected_extension(
                    (const uint8_t *)ctx->negotiated_alpn,
                    ctx->negotiated_alpn_len,
                    &server_hello[offset],
                    TLS_SERVER_HELLO_DEFAULT_SIZE - offset));
                if(alpn_written == 0U) {
                    if(server_hello != ctx->handshake_workspace) {
                        NOXTLS_SECURE_FREE(server_hello, TLS_SERVER_HELLO_DEFAULT_SIZE);
                    } else if(ctx->handshake_workspace != NULL) {
                        (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
                    } else {
                         /* MISRA 15.7: no remaining alternative */
                     }
                    return NOXTLS_RETURN_FAILED;
                }
                offset += alpn_written;
            }
            if(have_status_request != 0) {
                server_hello[offset] = (uint8_t)((uint32_t)(uint32_t)TLS_EXTENSION_STATUS_REQUEST >> 8U);
                offset += 1U;
                server_hello[offset] = (uint8_t)(TLS_EXTENSION_STATUS_REQUEST & 0xFFU);
                offset += 1U;
                server_hello[offset] = 0x00U;
                offset += 1U;
                server_hello[offset] = 0x00U;
                offset += 1U;
            }
            if(have_session_ticket != 0) {
                server_hello[offset] = (uint8_t)((uint32_t)(uint32_t)TLS_EXTENSION_SESSION_TICKET >> 8U);
                offset += 1U;
                server_hello[offset] = (uint8_t)(TLS_EXTENSION_SESSION_TICKET & 0xFFU);
                offset += 1U;
                server_hello[offset] = 0x00U;
                offset += 1U;
                server_hello[offset] = 0x00U;
                offset += 1U;
            }
            if(have_ec_point_formats != 0) {
                server_hello[offset] = (uint8_t)((uint32_t)(uint32_t)TLS_EXTENSION_EC_POINT_FORMATS >> 8U);
                offset += 1U;
                server_hello[offset] = (uint8_t)(TLS_EXTENSION_EC_POINT_FORMATS & 0xFFU);
                offset += 1U;
                server_hello[offset] = 0x00U;
                offset += 1U;
                server_hello[offset] = 0x02U;
                offset += 1U;
                server_hello[offset] = 0x01U; /* ECPointFormatList length */
                offset += 1U;
                server_hello[offset] = 0x00U; /* uncompressed */
                offset += 1U;
            }
#if NOXTLS_FEATURE_DTLS12_CID
            if(have_cid != 0) {
                server_hello[offset] = (uint8_t)((uint32_t)TLS_EXTENSION_CONNECTION_ID >> 8U);
                server_hello[offset + 1U] = (uint8_t)(TLS_EXTENSION_CONNECTION_ID & 0xFFU);
                server_hello[offset + 2U] = 0x00U;
                server_hello[offset + 3U] = (uint8_t)(ctx->base.own_connection_id_len + 1U);
                server_hello[offset + 4U] = ctx->base.own_connection_id_len;
                noxtls_copy_u8(&server_hello[offset + 5U],
                               (size_t)(TLS_SERVER_HELLO_DEFAULT_SIZE - offset - 5U),
                               ctx->base.own_connection_id, (size_t)ctx->base.own_connection_id_len);
                offset += 5U + (uint32_t)ctx->base.own_connection_id_len;
            }
#endif
            ctx->heartbeat_negotiated = (uint8_t)((have_heartbeat != 0) ? 1U : 0U);
            ctx->heartbeat_peer_mode = (uint8_t)((have_heartbeat != 0) ? ((ctx->client_heartbeat_mode != 0U) ? 1U : 0U) : 0U);
            ctx->status_request_negotiated = (uint8_t)((have_status_request != 0) ? 1U : 0U);
        } else {
            server_hello[offset] = 0x00U;
            offset += 1U;
            server_hello[offset] = 0x00U;
            offset += 1U;
            ctx->heartbeat_negotiated = 0U;
            ctx->heartbeat_peer_mode = 0U;
            ctx->status_request_negotiated = 0U;
        }
#if NOXTLS_FEATURE_DTLS_ECJPAKE
        if(noxtls_tls12_ecjpake_negotiated(ctx) != 0) {
            /* draft-cragie-tls-ecjpake-01 section 7.2.2: append ecjpake_key_kp_pair (server
             * round one) last and patch the extensions length written above. */
            uint32_t ecj_len = 0U;
            uint32_t total_ext = 0U;
            rc = tls12_ecjpake_write_server_hello_extension(ctx, &server_hello[offset],
                                                            TLS_SERVER_HELLO_DEFAULT_SIZE - offset, &ecj_len);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                if(server_hello != ctx->handshake_workspace) {
                    NOXTLS_SECURE_FREE(server_hello, TLS_SERVER_HELLO_DEFAULT_SIZE);
                } else if(ctx->handshake_workspace != NULL) {
                    (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
                } else {
                           /* MISRA 15.7: no remaining alternative */
                       }
                return rc;
            }
            offset += ecj_len;
            total_ext = offset - (ecjpake_ext_len_pos + 2U);
            server_hello[ecjpake_ext_len_pos] = (uint8_t)((total_ext >> 8U) & 0xFFU);
            server_hello[ecjpake_ext_len_pos + 1U] = (uint8_t)(total_ext & 0xFFU);
        }
#endif
    }
    /* Update handshake noxtls_message length */
    uint32_t handshake_len = (uint32_t)(offset - 4U);
    server_hello[1] = (uint8_t)((((uint32_t)handshake_len) >> 16U) & 0xFFU);
    server_hello[2] = (uint8_t)((((uint32_t)handshake_len) >> 8U) & 0xFFU);
    server_hello[3] = (uint8_t)(handshake_len & 0xFFU);
    
    /* Append to handshake messages (for Finished verify_data computation) */
    (void)tls12_transcript_add_tx(ctx, server_hello, offset);
    /* Send via record layer */
    rc = tls12_send_handshake_record(ctx, server_hello, offset);
    if(server_hello != ctx->handshake_workspace) {
        NOXTLS_SECURE_FREE(server_hello, TLS_SERVER_HELLO_DEFAULT_SIZE);
    } else if(ctx->handshake_workspace != NULL) {
        (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
    } else {
               /* MISRA 15.7: no remaining alternative */
           }
    return rc;
}

/**
 * @brief TLS 1.2 Server: Send Certificate
 * @internal
 *
 * @param[in] cs Cs.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_cipher_suite_is_ecdhe_ecdsa(uint16_t cs)
{
    switch(cs) {
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CCM:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CCM:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_128_CCM_8:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_AES_256_CCM_8:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384:
        case TLS_CIPHER_SUITE_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:
            return 1;
        default:
            return 0;
    }
}

/**
 * @brief Send the certificate
 *
 * @param[in] ctx The context.
 * @return The return value.
 */
noxtls_return_t noxtls_tls12_send_certificate(tls12_context_t *ctx)
{
    uint32_t cert_list_len = 0U;
    uint32_t i = 0U;
    const uint8_t *leaf_der = NULL;
    uint32_t leaf_len = 0U;
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->base.base.role != TLS_ROLE_SERVER) {
        return NOXTLS_RETURN_FAILED;
    }
#if NOXTLS_FEATURE_DTLS_ECJPAKE
    if(noxtls_tls12_ecjpake_negotiated(ctx) != 0) {
        /* draft-cragie-tls-ecjpake-01 section 5: no Certificate message. */
        return NOXTLS_RETURN_SUCCESS;
    }
#endif
#if NOXTLS_FEATURE_TLS12_PSK
    if((tls12_psk_negotiated(ctx) != TLS12_PSK_KX_NONE) && (tls12_psk_negotiated(ctx) != TLS12_PSK_KX_RSA)) {
        return NOXTLS_RETURN_SUCCESS; /* RFC 4279 section 2: no Certificate message. */
    }
#endif
    leaf_der = ctx->server_cert;
    leaf_len = ctx->server_cert_len;
    if((tls12_cipher_suite_is_ecdhe_ecdsa(ctx->cipher_suite) != 0) &&
       (ctx->server_ecdsa_leaf_cert != NULL) && (ctx->server_ecdsa_leaf_cert_len > 0U)) {
        leaf_der = ctx->server_ecdsa_leaf_cert;
        leaf_len = ctx->server_ecdsa_leaf_cert_len;
    } else if((ctx->tls12_rsa_skx_scheme_prepared != 0U) && (ctx->tls12_rsa_skx_use_pss_leaf_identity != 0U) &&
              (ctx->server_rsa_pss_leaf_cert != NULL) && (ctx->server_rsa_pss_leaf_cert_len > 0U)) {
        leaf_der = ctx->server_rsa_pss_leaf_cert;
        leaf_len = ctx->server_rsa_pss_leaf_cert_len;
    } else {
         /* MISRA 15.7: no remaining alternative */
     }
    if((leaf_der == NULL) || (leaf_len == 0U)) {
        if(ctx->base.base.send_callback != NULL) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_HANDSHAKE_FAILURE);
        }
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    uint8_t *certificate = ctx->handshake_workspace;
    if(certificate == NULL) {
        certificate = (uint8_t*)NOXTLS_MALLOC(TLS_HANDSHAKE_WORKSPACE_SIZE);
        if(certificate == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
    }
    uint32_t offset = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    
    /* Build Certificate noxtls_message */
    certificate[offset] = TLS_HANDSHAKE_CERTIFICATE;
    offset += 1U;
    certificate[offset] = 0x00U; /* Length (3 bytes) - placeholder */
    offset += 1U;
    certificate[offset] = 0x00U;
    offset += 1U;
    certificate[offset] = 0x00U;
    offset += 1U;
    
    if(ctx->server_certificate_type == TLS_CERT_TYPE_RAW_PUBLIC_KEY) {
        /* RFC 7250 section 3: one length-prefixed SubjectPublicKeyInfo, no list and no chain. */
        if((leaf_len > (TLS_HANDSHAKE_WORKSPACE_SIZE - 7U))) {
            if(certificate != ctx->handshake_workspace) {
                NOXTLS_SECURE_FREE(certificate, TLS_HANDSHAKE_WORKSPACE_SIZE);
            }
            return NOXTLS_RETURN_FAILED;
        }
        certificate[offset] = (uint8_t)((leaf_len >> 16U) & 0xFFU);
        certificate[offset + 1U] = (uint8_t)((leaf_len >> 8U) & 0xFFU);
        certificate[offset + 2U] = (uint8_t)(leaf_len & 0xFFU);
        offset += 3U;
        (void)noxtls_copy_u8(&certificate[offset], (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE - offset), leaf_der,
                             (size_t)leaf_len);
        offset += leaf_len;
    } else {
        /* Certificate list length (3 bytes): leaf + optional intermediates */
        cert_list_len = leaf_len + 3U;  /* +3 for cert length field */
        for(i = 0U; i < ctx->server_cert_chain_count; i += 1U) {
            if((ctx->server_cert_chain == NULL) || (ctx->server_cert_chain_len == NULL)) {
                if(certificate != ctx->handshake_workspace) {
                    NOXTLS_SECURE_FREE(certificate, TLS_HANDSHAKE_WORKSPACE_SIZE);
                } else if(ctx->handshake_workspace != NULL) {
                    (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
                } else {
                           /* MISRA 15.7: no remaining alternative */
                       }
                return NOXTLS_RETURN_FAILED;
            }
            if((ctx->server_cert_chain[i] == NULL) || (ctx->server_cert_chain_len[i] == 0U)) {
                if(certificate != ctx->handshake_workspace) {
                    NOXTLS_SECURE_FREE(certificate, TLS_HANDSHAKE_WORKSPACE_SIZE);
                } else if(ctx->handshake_workspace != NULL) {
                    (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
                } else {
                           /* MISRA 15.7: no remaining alternative */
                       }
                return NOXTLS_RETURN_FAILED;
            }
            cert_list_len += 3U + ctx->server_cert_chain_len[i];
        }
        certificate[offset] = (uint8_t)((((uint32_t)cert_list_len) >> 16U) & 0xFFU);
        offset += 1U;
        certificate[offset] = (uint8_t)((((uint32_t)cert_list_len) >> 8U) & 0xFFU);
        offset += 1U;
        certificate[offset] = (uint8_t)(cert_list_len & 0xFFU);
        offset += 1U;
    
        /* Certificate length (3 bytes) */
        certificate[offset] = (uint8_t)((((uint32_t)leaf_len) >> 16U) & 0xFFU);
        offset += 1U;
        certificate[offset] = (uint8_t)((((uint32_t)leaf_len) >> 8U) & 0xFFU);
        offset += 1U;
        certificate[offset] = (uint8_t)(leaf_len & 0xFFU);
        offset += 1U;
    
        /* Certificate data */
        if((offset + leaf_len) > TLS_HANDSHAKE_WORKSPACE_SIZE) {
            if(certificate != ctx->handshake_workspace) {
                NOXTLS_SECURE_FREE(certificate, TLS_HANDSHAKE_WORKSPACE_SIZE);
            } else if(ctx->handshake_workspace != NULL) {
                (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
            } else {
                       /* MISRA 15.7: no remaining alternative */
                   }
            return NOXTLS_RETURN_FAILED;
        }
        (void)noxtls_copy_u8(&certificate[offset], (size_t)((size_t)leaf_len), leaf_der, (size_t)((size_t)leaf_len));
        offset += leaf_len;

        for(i = 0U; i < ctx->server_cert_chain_count; i += 1U) {
            uint32_t chain_len = (uint32_t)(ctx->server_cert_chain_len[i]);
            certificate[offset] = (uint8_t)((((uint32_t)chain_len) >> 16U) & 0xFFU);
            offset += 1U;
            certificate[offset] = (uint8_t)((((uint32_t)chain_len) >> 8U) & 0xFFU);
            offset += 1U;
            certificate[offset] = (uint8_t)(chain_len & 0xFFU);
            offset += 1U;
            if((offset + chain_len) > TLS_HANDSHAKE_WORKSPACE_SIZE) {
                if(certificate != ctx->handshake_workspace) {
                    NOXTLS_SECURE_FREE(certificate, TLS_HANDSHAKE_WORKSPACE_SIZE);
                } else if(ctx->handshake_workspace != NULL) {
                    (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
                } else {
                           /* MISRA 15.7: no remaining alternative */
                       }
                return NOXTLS_RETURN_FAILED;
            }
            (void)noxtls_copy_u8(&certificate[offset], (size_t)((size_t)chain_len), ctx->server_cert_chain[i], (size_t)((size_t)chain_len));
            offset += chain_len;
        }
    }
    
    /* Update handshake noxtls_message length */
    uint32_t handshake_len = (uint32_t)(offset - 4U);
    certificate[1] = (uint8_t)((((uint32_t)handshake_len) >> 16U) & 0xFFU);
    certificate[2] = (uint8_t)((((uint32_t)handshake_len) >> 8U) & 0xFFU);
    certificate[3] = (uint8_t)(handshake_len & 0xFFU);
    
    /* Append to handshake messages (for Finished verify_data computation) */
    (void)tls12_transcript_add_tx(ctx, certificate, offset);
    /* Send via record layer */
    rc = tls12_send_handshake_record(ctx, certificate, offset);
    if(certificate != ctx->handshake_workspace) {
        NOXTLS_SECURE_FREE(certificate, TLS_HANDSHAKE_WORKSPACE_SIZE);
    } else if(ctx->handshake_workspace != NULL) {
        (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
    } else {
               /* MISRA 15.7: no remaining alternative */
           }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    if(ctx->status_request_negotiated != 0U) {
        rc = tls12_send_certificate_status(ctx);
    }
    return rc;
}

/* RFC 6066 status_request: send CertificateStatus (ocsp). Called only when status_request was negotiated. */
/**
 * @brief Send the certificate status
 * @internal
 *
 * @param[in] ctx The context.
 * @return The return value.
 */
static noxtls_return_t tls12_send_certificate_status(tls12_context_t *ctx)
{
    uint8_t *msg = NULL;
    uint32_t offset = 0U;
    uint32_t body_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if((ctx->server_ocsp_response == NULL) || (ctx->server_ocsp_response_len == 0U)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    if(ctx->server_ocsp_response_len > 0xFFFFFFU) {
        return NOXTLS_RETURN_BAD_DATA;
    }

    msg = ctx->handshake_workspace;
    if(msg == NULL) {
        msg = (uint8_t*)NOXTLS_MALLOC(TLS_HANDSHAKE_WORKSPACE_SIZE);
        if(msg == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
    }

    /* Handshake header */
    msg[offset] = TLS_HANDSHAKE_CERTIFICATE_STATUS;
    offset += 1U;
    msg[offset] = 0x00U;
    offset += 1U;
    msg[offset] = 0x00U;
    offset += 1U;
    msg[offset] = 0x00U;
    offset += 1U;

    /* Body: CertificateStatus */
    body_len = 1U + 3U + ctx->server_ocsp_response_len;
    if((offset + body_len) > TLS_HANDSHAKE_WORKSPACE_SIZE) {
        if(msg != ctx->handshake_workspace) {
            NOXTLS_SECURE_FREE(msg, TLS_HANDSHAKE_WORKSPACE_SIZE);
        } else if(ctx->handshake_workspace != NULL) {
            (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
        } else {
             /* MISRA 15.7: no remaining alternative */
         }
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    msg[offset] = 0x01U; /* status_type = ocsp */
    offset += 1U;
    msg[offset] = (uint8_t)(ctx->server_ocsp_response_len >> 16U);
    offset += 1U;
    msg[offset] = (uint8_t)(ctx->server_ocsp_response_len >> 8U);
    offset += 1U;
    msg[offset] = (uint8_t)(ctx->server_ocsp_response_len);
    offset += 1U;
    (void)noxtls_copy_u8(&msg[offset], (size_t)((size_t)ctx->server_ocsp_response_len), ctx->server_ocsp_response, (size_t)((size_t)ctx->server_ocsp_response_len));
    offset += ctx->server_ocsp_response_len;

    msg[1] = (uint8_t)(((uint32_t)body_len) >> 16U);
    msg[2] = (uint8_t)(((uint32_t)body_len) >> 8U);
    msg[3] = (uint8_t)body_len;

    (void)tls12_transcript_add_tx(ctx, msg, offset);
    rc = tls12_send_handshake_record(ctx, msg, offset);

    if(msg != ctx->handshake_workspace) {
        NOXTLS_SECURE_FREE(msg, TLS_HANDSHAKE_WORKSPACE_SIZE);
    } else if(ctx->handshake_workspace != NULL) {
        (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
    } else {
         /* MISRA 15.7: no remaining alternative */
     }
    return rc;
}

#endif /* NOXTLS_FEATURE_TLS_SERVER */
#if NOXTLS_FEATURE_TLS_CLIENT
/**
 * @brief Verify a stapled OCSPResponse against ctx->server_cert_parsed (noxtls_ocsp.c).
 * @internal
 *
 * The issuer saved from the presented chain is used when available, otherwise it is taken from
 * the response. Sets *alert_desc_out on failure.
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[in] ocsp_der OCSP DER.
 * @param[in] ocsp_len OCSP length.
 * @param[out] alert_desc_out Alert desc out.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_verify_ocsp_response(const tls12_context_t *ctx,
                                                  const uint8_t *ocsp_der, uint32_t ocsp_len,
                                                  uint8_t *alert_desc_out)
{
    const x509_certificate_t *leaf = NULL;
    x509_certificate_t saved_issuer;
    int have_saved_issuer = 0;
    noxtls_ocsp_result_t result;
    noxtls_return_t rc = NOXTLS_RETURN_CERT_VERIFY_FAILED;

    if(alert_desc_out != NULL) {
        *alert_desc_out = TLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE;
    }
    if((ctx == NULL) || (ocsp_der == NULL) || (ocsp_len == 0U)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    leaf = (const x509_certificate_t *)ctx->server_cert_parsed;
    if((leaf == NULL) || (leaf->parsed == 0U) || (ctx->server_cert_is_rpk != 0U)) {
        return NOXTLS_RETURN_CERT_VERIFY_FAILED;
    }
    noxtls_secure_zero(&saved_issuer, sizeof(saved_issuer));
    if((ctx->peer_ocsp_issuer_cert != NULL) && (ctx->peer_ocsp_issuer_cert_len > 0U)) {
        (void)noxtls_x509_certificate_init(&saved_issuer);
        if(noxtls_x509_certificate_parse_der_nocopy(&saved_issuer, ctx->peer_ocsp_issuer_cert,
                                                    ctx->peer_ocsp_issuer_cert_len) == NOXTLS_RETURN_SUCCESS) {
            have_saved_issuer = 1;
        }
    }
    rc = noxtls_ocsp_verify_response_find_issuer(ocsp_der, ocsp_len, leaf,
                                                 (have_saved_issuer != 0) ? &saved_issuer : NULL,
                                                 NULL, &result);
    if(have_saved_issuer != 0) {
        (void)noxtls_x509_certificate_free(&saved_issuer);
    }
    if(rc == NOXTLS_RETURN_CERT_REVOKED) {
        if(alert_desc_out != NULL) {
            *alert_desc_out = TLS_ALERT_CERTIFICATE_REVOKED;
        }
        rc = NOXTLS_RETURN_CERT_VERIFY_FAILED;
    }
    return rc;
}

/* RFC 6066 status_request: receive, verify (RFC 6960), and store stapled OCSP response from CertificateStatus. */
/**
 * @brief Receive, verify, and store stapled OCSP response from CertificateStatus.
 * @internal
 *
 * @param[in] ctx The TLS 1.2 context.
 * @return The return value.
 */
static noxtls_return_t tls12_recv_certificate_status(tls12_context_t *ctx)
{
    uint8_t *msg = NULL;
    uint32_t msg_len = 0U;
    uint32_t ocsp_len = 0U;
    uint8_t ocsp_alert = TLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    rc = tls12_recv_handshake_message(ctx, TLS_HANDSHAKE_CERTIFICATE_STATUS, 0U, &msg, &msg_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    if((msg == NULL) || (msg_len < 8U)) {
        (void)noxtls_free(msg);
        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(msg[4] != 0x01U) { /* only ocsp supported */
        (void)noxtls_free(msg);
        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE);
        return NOXTLS_RETURN_BAD_DATA;
    }
    ocsp_len = ((uint32_t)msg[5] << 16U) | ((uint32_t)msg[6] << 8U) | (uint32_t)msg[7];
    if((ocsp_len == 0U) || ((8U + ocsp_len) != msg_len)) {
        (void)noxtls_free(msg);
        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
        return NOXTLS_RETURN_BAD_DATA;
    }

    /* RFC 6960 verification BEFORE accepting or exposing peer_ocsp_response. */
    rc = tls12_verify_ocsp_response(ctx, &msg[8], ocsp_len, &ocsp_alert);
    if(ctx->peer_ocsp_issuer_cert != NULL) {
        (void)noxtls_free(ctx->peer_ocsp_issuer_cert);
        ctx->peer_ocsp_issuer_cert = NULL;
        ctx->peer_ocsp_issuer_cert_len = 0U;
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_free(msg);
        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, ocsp_alert);
        return rc;
    }

    if(ctx->peer_ocsp_response != NULL) {
        (void)noxtls_free(ctx->peer_ocsp_response);
        ctx->peer_ocsp_response = NULL;
        ctx->peer_ocsp_response_len = 0U;
    }
    ctx->peer_ocsp_response = (uint8_t*)NOXTLS_MALLOC(ocsp_len);
    if(ctx->peer_ocsp_response == NULL) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    (void)noxtls_copy_u8(ctx->peer_ocsp_response, (size_t)((size_t)ocsp_len), &msg[8], (size_t)((size_t)ocsp_len));
    ctx->peer_ocsp_response_len = ocsp_len;

    (void)tls12_transcript_add_rx(ctx, msg, msg_len);
    (void)noxtls_free(msg);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Client: read the CertificateStatus that may follow a processed Certificate.
 * @internal
 *
 * RFC 6066 section 8: a server that negotiated status_request MAY still omit the
 * CertificateStatus message. The next handshake message is examined first: a CertificateStatus
 * is consumed here; any other message (ServerKeyExchange, CertificateRequest, ServerHelloDone)
 * is kept in client_pending_record for the next handshake step and the status is treated as
 * absent (noxtls_tls12_get_peer_ocsp_response() then reports no response).
 *
 * Keeps ctx->client_certificate_status_pending set while the transport reports
 * WANT_READ/WANT_WRITE so a re-entered noxtls_tls12_recv_certificate() resumes
 * here instead of expecting a second Certificate message; clears it otherwise.
 *
 * @param[in,out] ctx The TLS 1.2 client context.
 * @return NOXTLS_RETURN_SUCCESS when the status was read or omitted, otherwise the error.
 */
static noxtls_return_t tls12_client_recv_pending_certificate_status(tls12_context_t *ctx)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint8_t next_type = TLS_HANDSHAKE_CERTIFICATE_STATUS;

    if((ctx->handshake_rx_buffer_len == 0U) && (ctx->client_pending_record == NULL)) {
        tls_record_t record;
        (void)noxtls_secure_zero((&record), (size_t)(sizeof(record)));
        rc = tls12_recv_record(ctx, &record);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            if((rc != NOXTLS_RETURN_WANT_READ) && (rc != NOXTLS_RETURN_WANT_WRITE)) {
                ctx->client_certificate_status_pending = 0U;
            }
            return rc;
        }
        if((record.data == NULL) || (record.length == 0U)) {
            (void)noxtls_free(record.data);
            ctx->client_certificate_status_pending = 0U;
            return NOXTLS_RETURN_TLS_ERROR;
        }
        ctx->client_pending_record = record.data;
        ctx->client_pending_record_len = record.length;
        ctx->client_pending_record_type = record.type;
    }
    if(ctx->handshake_rx_buffer_len > 0U) {
        next_type = ctx->handshake_rx_buffer[0];
    } else if((ctx->client_pending_record_type == TLS_RECORD_HANDSHAKE) && (ctx->client_pending_record_len > 0U)) {
        next_type = ctx->client_pending_record[0];
    } else {
        next_type = 0xFFU; /* not a handshake record: left to the next step to reject */
    }
    if(next_type != TLS_HANDSHAKE_CERTIFICATE_STATUS) {
        /* CertificateStatus omitted (RFC 6066 section 8): the message is for the next step. */
        ctx->client_certificate_status_pending = 0U;
        if(ctx->peer_ocsp_issuer_cert != NULL) {
            (void)noxtls_free(ctx->peer_ocsp_issuer_cert);
            ctx->peer_ocsp_issuer_cert = NULL;
            ctx->peer_ocsp_issuer_cert_len = 0U;
        }
        return NOXTLS_RETURN_SUCCESS;
    }
    rc = tls12_recv_certificate_status(ctx);
    if((rc != NOXTLS_RETURN_WANT_READ) && (rc != NOXTLS_RETURN_WANT_WRITE)) {
        ctx->client_certificate_status_pending = 0U;
        if(ctx->peer_ocsp_issuer_cert != NULL) {
            (void)noxtls_free(ctx->peer_ocsp_issuer_cert);
            ctx->peer_ocsp_issuer_cert = NULL;
            ctx->peer_ocsp_issuer_cert_len = 0U;
        }
    }
    return rc;
}
#endif /* NOXTLS_FEATURE_TLS_CLIENT */
#if NOXTLS_FEATURE_TLS_SERVER

/* Encode ECDSA signature (r, s) to DER for TLS 1.2 ServerKeyExchange (same structure as TLS 1.3 CertificateVerify). */

/**
 * @brief Encode ECDSA signature (r, s) to DER for TLS 1.2 ServerKeyExchange (same structure as TLS 1.3 CertificateVerify).
 * 
 * @param[in] sig The ECDSA signature.
 * @param[out] der The DER encoded signature.
 * @param[in] der_max The maximum length of the DER encoded signature.
 * @return The length of the DER encoded signature.
 */
#endif /* NOXTLS_FEATURE_TLS_SERVER */
#if NOXTLS_FEATURE_ECDSA
/**
 * @brief Handle TLS 1.2 ECDSA signature to DER.
 * @internal
 *
 * @param[in] sig Signature.
 * @param[out] der Input data buffer.
 * @param[in] der_max DER max.
 * @return Computed length or value, or 0 on error.
 */
static uint32_t tls12_ecdsa_signature_to_der(const ecdsa_signature_t *sig, uint8_t *der, uint32_t der_max)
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
            (void)noxtls_copy_u8(&r_buf[1], (size_t)((size_t)r_len), &r[r_off], (size_t)((size_t)r_len));
            r_len += 1U;
        } else {
            (void)noxtls_copy_u8(r_buf, (size_t)((size_t)r_len), &r[r_off], (size_t)((size_t)r_len));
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
            (void)noxtls_copy_u8(&s_buf[1], (size_t)((size_t)s_len), &s[s_off], (size_t)((size_t)s_len));
            s_len += 1U;
        } else {
            (void)noxtls_copy_u8(s_buf, (size_t)((size_t)s_len), &s[s_off], (size_t)((size_t)s_len));
        }
    }
    content_len = 2U + r_len + 2U + s_len;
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
    (void)noxtls_copy_u8(&der[pos], (size_t)((size_t)r_len), r_buf, (size_t)((size_t)r_len));
    pos += r_len;
    der[pos] = 0x02U;
    pos += 1U;
    der[pos] = (uint8_t)s_len;
    pos += 1U;
    (void)noxtls_copy_u8(&der[pos], (size_t)((size_t)s_len), s_buf, (size_t)((size_t)s_len));
    pos += s_len;
    return pos;
}
#endif /* NOXTLS_FEATURE_ECDSA */
#if NOXTLS_FEATURE_TLS_SERVER

#if NOXTLS_FEATURE_ECDSA
/**
 * @brief Internal: 1 when the ServerKeyExchange of @p ctx is signed with its ECDSA key.
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_tls12_skx_uses_ecdsa(const tls12_context_t *ctx)
{
    int use = 0;

    if((ctx != NULL) && (ctx->server_private_ecdsa != NULL)) {
        /* A context without a negotiated suite or RSA signer also signs with ECDSA. */
        use = ((tls12_cipher_suite_is_ecdhe_ecdsa(ctx->cipher_suite) != 0) ||
               (tls12_server_has_rsa_auth(ctx) == 0)) ? 1 : 0;
    }
    return use;
}

/**
 * @brief Internal: sign the ServerKeyExchange digest input with the ECDSA key of @p ctx.
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[in] tbs To-be-signed.
 * @param[in] tbs_len To-be-signed length.
 * @param[out] sig_alg SignatureAndHashAlgorithm (2 octets).
 * @param[out] der Input data buffer.
 * @param[in,out] der_len Capacity of @p der on input, DER signature length on output.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_skx_sign_ecdsa(const tls12_context_t *ctx, const uint8_t *tbs, uint32_t tbs_len,
                                            uint8_t *sig_alg, uint8_t *der, uint32_t *der_len)
{
    const ecc_key_t *eckey = NULL;
    const tls_signature_algorithms_extension_t *offered = NULL;
    ecdsa_signature_t esig;
    noxtls_hash_algos_t hash = NOXTLS_HASH_SHA_256;
    uint8_t hash_wire = 4U; /* SHA-256 */
    uint32_t len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if((ctx == NULL) || (ctx->server_private_ecdsa == NULL) || (tbs == NULL) || (sig_alg == NULL) ||
       (der == NULL) || (der_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    eckey = (const ecc_key_t *)ctx->server_private_ecdsa;
    offered = ctx->client_extensions.signature_algorithms;
    if((offered != NULL) && (offered->algorithms != NULL) && (offered->count > 0U)) {
        rc = noxtls_tls12_pick_ecdsa_skx_sig_hash(ctx, &hash_wire, &hash);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }
    (void)noxtls_secure_zero(&esig, sizeof(esig));
    rc = noxtls_ecdsa_signature_init(&esig, (eckey->curve != NULL) ? eckey->curve->size : 32U);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    rc = noxtls_ecdsa_sign(eckey, tbs, tbs_len, &esig, hash);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        len = tls12_ecdsa_signature_to_der(&esig, der, *der_len);
        if(len == 0U) {
            rc = NOXTLS_RETURN_FAILED;
        } else {
            sig_alg[0] = hash_wire;
            sig_alg[1] = 0x03U; /* SignatureAlgorithm.ecdsa */
            *der_len = len;
        }
    }
    (void)noxtls_ecdsa_signature_free(&esig);
    return rc;
}
#endif /* NOXTLS_FEATURE_ECDSA */

/**
 * @brief TLS 1.2 Server: Send Server Key Exchange
 *
 * @param[in] ctx The TLS 1.2 context.
 * @return NOXTLS_RETURN_NULL if the context is NULL, NOXTLS_RETURN_FAILED if the role is not server, NOXTLS_RETURN_SUCCESS if the Server Key Exchange is sent.
 */
noxtls_return_t noxtls_tls12_send_server_key_exchange(tls12_context_t *ctx)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    if(ctx->base.base.role != TLS_ROLE_SERVER) {
        return NOXTLS_RETURN_FAILED;
    }
#if NOXTLS_FEATURE_DTLS_ECJPAKE
    if(noxtls_tls12_ecjpake_negotiated(ctx) != 0) {
        return tls12_ecjpake_send_server_key_exchange(ctx);
    }
#endif
#if NOXTLS_FEATURE_TLS12_PSK
    if(tls12_psk_negotiated(ctx) != TLS12_PSK_KX_NONE) {
        return tls12_psk_send_server_key_exchange(ctx);
    }
#endif
    
    /* Check key exchange type */
    int is_rsa_kex = ((((ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_3DES_EDE_CBC_SHA) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA256) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA256) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_ARIA_128_CBC_SHA256) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_ARIA_256_CBC_SHA384) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CCM) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_256_CCM) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CCM_8) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_256_CCM_8) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_128_GCM_SHA256) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_256_GCM_SHA384))) ? 1 : 0);
    int is_dhe_kex = ((((ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_3DES_EDE_CBC_SHA) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CBC_SHA) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CBC_SHA256) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CBC_SHA256) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_GCM_SHA256) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_GCM_SHA384) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CCM) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CCM) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_128_CCM_8) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_AES_256_CCM_8) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_128_CBC_SHA256) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_256_CBC_SHA384) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_128_GCM_SHA256) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_DHE_RSA_WITH_ARIA_256_GCM_SHA384))) ? 1 : 0);
    
    if(is_rsa_kex != 0) {
        /* RSA key exchange: Server Key Exchange is not sent */
        return NOXTLS_RETURN_SUCCESS;
    }
    if(is_dhe_kex != 0) {
        uint16_t named_group = 0U;
        uint8_t *skx_buf = TLS12_WORKSPACE_FOR(ctx, NOXTLS_TLS12_DHE_SKX_MSG_MAX);
        if(skx_buf == NULL) {
            skx_buf = (uint8_t*)NOXTLS_MALLOC(NOXTLS_TLS12_DHE_SKX_MSG_MAX);
        }
        uint32_t skx_len = 0U;
        noxtls_return_t rc = NOXTLS_RETURN_FAILED;
        if(skx_buf == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        if(tls12_select_ffdhe_named_group(ctx, ctx->cipher_suite, &named_group) != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL,
                                                   TLS_ALERT_INSUFFICIENT_SECURITY);
            if(skx_buf != ctx->handshake_workspace) {
                (void)noxtls_free(skx_buf);
            }
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
        tls_dhe_context_t *dhe_ctx = (tls_dhe_context_t*)NOXTLS_MALLOC(sizeof(tls_dhe_context_t));
        if(dhe_ctx == NULL) {
            if(skx_buf != ctx->handshake_workspace) {
                (void)noxtls_free(skx_buf);
            }
            return NOXTLS_RETURN_FAILED;
        }
        rc = noxtls_tls_dhe_context_init(dhe_ctx, named_group);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(dhe_ctx);
            if(skx_buf != ctx->handshake_workspace) {
                (void)noxtls_free(skx_buf);
            }
            return rc;
        }
        ctx->dhe_ctx = dhe_ctx;
        rc = noxtls_tls12_dhe_send_server_key_exchange(ctx, dhe_ctx, skx_buf, NOXTLS_TLS12_DHE_SKX_MSG_MAX, &skx_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_tls_dhe_context_free(dhe_ctx);
            (void)noxtls_free(dhe_ctx);
            ctx->dhe_ctx = NULL;
            if(skx_buf != ctx->handshake_workspace) {
                (void)noxtls_free(skx_buf);
            }
            return rc;
        }
        (void)tls12_transcript_add_seq(ctx, skx_buf, skx_len, (uint16_t)(tls12_dtls_send_seq(ctx) - 1U)) /* already sent */;
        if(skx_buf != ctx->handshake_workspace) {
            (void)noxtls_free(skx_buf);
        } else if(ctx->handshake_workspace != NULL) {
            (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
        } else {
             /* MISRA 15.7: no remaining alternative */
         }
        return rc;
    }
    {
        noxtls_return_t rc = NOXTLS_RETURN_FAILED;
        /* ECDHE: Send server's ephemeral public key */
        tls_ecdhe_context_t *ecdhe_ctx = (tls_ecdhe_context_t*)ctx->ecdhe_ctx;
        
        if(ecdhe_ctx == NULL) {
            /* Initialize ECDHE context if not already done */
            uint16_t named_group = 0U;
            if(tls12_select_ecdhe_named_group(ctx, ctx->cipher_suite, &named_group) != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_debug_printf((const uint8_t *)"ERROR: Failed to determine named curve for cipher suite 0x%04X\n", ctx->cipher_suite);
                (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_HANDSHAKE_FAILURE);
                return NOXTLS_RETURN_NOT_SUPPORTED;
            }
            
            (void)noxtls_debug_printf((const uint8_t *)"Initializing ECDHE context with named group: %d\n", named_group);
            ecdhe_ctx = (tls_ecdhe_context_t*)NOXTLS_MALLOC(sizeof(tls_ecdhe_context_t));
            if(ecdhe_ctx == NULL) {
                return NOXTLS_RETURN_FAILED;
            }
            
            rc = noxtls_tls_ecdhe_context_init(ecdhe_ctx, named_group);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_debug_printf((const uint8_t *)"ERROR: Failed to initialize ECDHE context: %d\n", rc);
                (void)noxtls_free(ecdhe_ctx);
                return rc;
            }
            
            (void)noxtls_debug_printf((const uint8_t *)"Generating server ephemeral key pair (this may take a moment)...\n");
            /* Generate ephemeral key pair */
            rc = noxtls_tls_ecdhe_generate_ephemeral_key(ecdhe_ctx);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_debug_printf((const uint8_t *)"ERROR: Failed to generate ephemeral key: %d\n", rc);
                (void)noxtls_tls_ecdhe_context_free(ecdhe_ctx);
                (void)noxtls_free(ecdhe_ctx);
                return rc;
            }
            
            (void)noxtls_debug_printf((const uint8_t *)"Server ephemeral key generated successfully\n");
            ctx->ecdhe_ctx = ecdhe_ctx;
        }
        
        /* Build Server Key Exchange noxtls_message ourselves to have control over handshake noxtls_message accumulation */
        /* workspace layout: server_key_exchange, to_sign (320), sig_buf */
        uint8_t *server_key_exchange = TLS12_WORKSPACE_FOR(ctx, TLS_SERVER_KEY_EXCHANGE_WORKSPACE);
        uint8_t *to_sign = (ctx->handshake_workspace != NULL) ? (&ctx->handshake_workspace[NOXTLS_TLS12_SKX_MSG_CAP]) : NULL;
        uint8_t *sig_buf = (ctx->handshake_workspace != NULL) ? (&ctx->handshake_workspace[NOXTLS_TLS12_SKX_MSG_CAP + 320U]) : NULL;
        if(server_key_exchange == NULL) {
            server_key_exchange = (uint8_t*)NOXTLS_MALLOC(TLS_SERVER_KEY_EXCHANGE_WORKSPACE);
            if(server_key_exchange == NULL) {
                return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            }
            to_sign = &server_key_exchange[NOXTLS_TLS12_SKX_MSG_CAP];
            sig_buf = &server_key_exchange[NOXTLS_TLS12_SKX_MSG_CAP + 320U];
        }
        uint32_t offset = 0U;
        uint8_t public_key_encoded[133];
        uint32_t public_key_len = (uint32_t)sizeof(public_key_encoded);
        
        /* Build Server Key Exchange noxtls_message */
        server_key_exchange[offset] = TLS_HANDSHAKE_SERVER_KEY_EXCHANGE;
        offset += 1U;
        server_key_exchange[offset] = 0x00U; /* Length (3 bytes) - placeholder */
        offset += 1U;
        server_key_exchange[offset] = 0x00U;
        offset += 1U;
        server_key_exchange[offset] = 0x00U;
        offset += 1U;
        
        /* Curve type: named_curve (0x03) */
        server_key_exchange[offset] = 0x03U;
        offset += 1U;
        
        /* Named curve */
        server_key_exchange[offset] = (uint8_t)(((uint32_t)ecdhe_ctx->named_group >> 8U) & 0xFFU);
        offset += 1U;
        server_key_exchange[offset] = (uint8_t)(ecdhe_ctx->named_group & 0xFFU);
        offset += 1U;
        
        /* Get encoded public key */
        rc = noxtls_tls_ecdhe_get_public_key_encoded(ecdhe_ctx, public_key_encoded, &public_key_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            if(server_key_exchange != ctx->handshake_workspace) {
                NOXTLS_SECURE_FREE(server_key_exchange, TLS_SERVER_KEY_EXCHANGE_WORKSPACE);
            } else if(ctx->handshake_workspace != NULL) {
                (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
            } else {
                       /* MISRA 15.7: no remaining alternative */
                   }
            return rc;
        }

        /* Public key length */
        server_key_exchange[offset] = (uint8_t)(public_key_len & 0xFFU);
        offset += 1U;
        
        /* Public key */
        (void)noxtls_copy_u8(&server_key_exchange[offset], (size_t)((size_t)public_key_len), public_key_encoded, (size_t)((size_t)public_key_len));
        offset += public_key_len;
        uint32_t params_start = 4U;  /* Server Key Exchange body starts after handshake header */
        uint32_t params_len = (uint32_t)(offset - params_start);

        uint8_t rsa_skx_hi = 0U;
        uint8_t rsa_skx_lo = 0U;
        uint8_t ecdsa_skx_hash_wire = 0U;
        noxtls_hash_algos_t skx_sign_hash = NOXTLS_HASH_SHA_256;
        int sig_written = 0;
        noxtls_return_t pre_rc = NOXTLS_RETURN_SUCCESS;

        if(tls12_cipher_suite_is_ecdhe_ecdsa(ctx->cipher_suite) != 0) {
            pre_rc = noxtls_tls12_pick_ecdsa_skx_sig_hash(ctx, &ecdsa_skx_hash_wire, &skx_sign_hash);
        } else {
            if(ctx->tls12_rsa_skx_scheme_prepared != 0U) {
                rsa_skx_hi = (uint8_t)(((uint32_t)ctx->tls12_rsa_skx_wire_scheme >> 8U) & 0xFFU);
                rsa_skx_lo = (uint8_t)(ctx->tls12_rsa_skx_wire_scheme & 0xFFU);
                skx_sign_hash = ctx->tls12_rsa_skx_sign_hash;
            } else {
                pre_rc = noxtls_tls12_pick_rsa_pkcs1_skx_sig_hash(ctx, &rsa_skx_hi, &skx_sign_hash);
                rsa_skx_lo = 0x01U;
            }
        }
        if(pre_rc != NOXTLS_RETURN_SUCCESS) {
            if(server_key_exchange != ctx->handshake_workspace) {
                NOXTLS_SECURE_FREE(server_key_exchange, TLS_SERVER_KEY_EXCHANGE_WORKSPACE);
            } else if(ctx->handshake_workspace != NULL) {
                (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
            } else {
                 /* MISRA 15.7: no remaining alternative */
             }
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_HANDSHAKE_FAILURE);
            return pre_rc;
        }

        {
            uint32_t to_sign_len = (uint32_t)(TLS_RANDOM_SIZE + TLS_RANDOM_SIZE + params_len);
            if(to_sign_len <= 320U) {
                (void)noxtls_copy_u8(to_sign, (size_t)((size_t)TLS_RANDOM_SIZE), ctx->client_random, (size_t)((size_t)TLS_RANDOM_SIZE));
                (void)noxtls_copy_u8(&to_sign[TLS_RANDOM_SIZE], (size_t)((size_t)TLS_RANDOM_SIZE), ctx->server_random, (size_t)((size_t)TLS_RANDOM_SIZE));
                (void)noxtls_copy_u8(&to_sign[((size_t)TLS_RANDOM_SIZE * 2U)], (size_t)((size_t)params_len), &server_key_exchange[params_start], (size_t)((size_t)params_len));
            }

            if((tls12_cipher_suite_is_ecdhe_ecdsa(ctx->cipher_suite) != 0) && (ctx->server_private_ecdsa != NULL) &&
               (to_sign_len <= 320U)) {
#if NOXTLS_FEATURE_ECDSA
                const ecc_key_t *eckey = (const ecc_key_t *)ctx->server_private_ecdsa;
                uint32_t coord_size = (uint32_t)((eckey->curve != NULL) ? eckey->curve->size : 32U);
                ecdsa_signature_t esig;
                uint32_t der_len = 0U;
                (void)noxtls_secure_zero((&esig), (size_t)(sizeof(esig)));
                rc = noxtls_ecdsa_signature_init(&esig, coord_size);
                if(rc == NOXTLS_RETURN_SUCCESS) {
                    rc = noxtls_ecdsa_sign(eckey, to_sign, to_sign_len, &esig, skx_sign_hash);
                    if(rc == NOXTLS_RETURN_SUCCESS) {
                        der_len = tls12_ecdsa_signature_to_der(&esig, sig_buf, 512);
                        if((der_len > 0U) && ((offset + 4U + der_len) <= NOXTLS_TLS12_SKX_MSG_CAP)) {
                            server_key_exchange[offset] = ecdsa_skx_hash_wire;
                            offset += 1U;
                            server_key_exchange[offset] = 0x03U; /* SignatureAlgorithm.ecdsa */
                            offset += 1U;
                            server_key_exchange[offset] = (uint8_t)((((uint32_t)der_len) >> 8U) & 0xFFU);
                            offset += 1U;
                            server_key_exchange[offset] = (uint8_t)(der_len & 0xFFU);
                            offset += 1U;
                            (void)noxtls_copy_u8(&server_key_exchange[offset], (size_t)((size_t)der_len), sig_buf, (size_t)((size_t)der_len));
                            offset += der_len;
                            sig_written = 1;
                        }
                    }
                    (void)noxtls_ecdsa_signature_free(&esig);
                }
#else
                rc = NOXTLS_RETURN_NOT_SUPPORTED;
#endif
            } else if((tls12_cipher_suite_is_ecdhe_ecdsa(ctx->cipher_suite) == 0) &&
                      (ctx->crypto_provider != NULL) && (ctx->crypto_provider->ops != NULL) &&
                      ((ctx->crypto_provider->ops->rsa_sign != NULL) || (ctx->crypto_provider->ops->rsa_sign_pss != NULL)) &&
                      (ctx->server_private_key_handle != NULL) && (to_sign_len <= 320U)) {
                uint32_t sig_len = NOXTLS_TLS12_RSA_SIG_MAX;
                /* Provider-held key: PSS goes through rsa_sign_pss, never a loaded software key. */
                if((ctx->tls12_rsa_skx_scheme_prepared != 0U) && (ctx->tls12_rsa_skx_sign_use_pss != 0U)) {
                    rc = (ctx->crypto_provider->ops->rsa_sign_pss != NULL)
                        ? ctx->crypto_provider->ops->rsa_sign_pss(ctx->crypto_provider->ctx, ctx->server_private_key_handle,
                              to_sign, to_sign_len, sig_buf, &sig_len, (noxtls_crypto_hash_algo_t)skx_sign_hash)
                        : NOXTLS_RETURN_NOT_SUPPORTED;
                } else {
                    rc = (ctx->crypto_provider->ops->rsa_sign != NULL)
                        ? ctx->crypto_provider->ops->rsa_sign(ctx->crypto_provider->ctx, ctx->server_private_key_handle,
                              to_sign, to_sign_len, sig_buf, &sig_len, (noxtls_crypto_hash_algo_t)skx_sign_hash)
                        : NOXTLS_RETURN_NOT_SUPPORTED;
                }
                if((rc == NOXTLS_RETURN_SUCCESS) && ((offset + 4U + sig_len) <= NOXTLS_TLS12_SKX_MSG_CAP)) {
                    server_key_exchange[offset] = rsa_skx_hi;
                    offset += 1U;
                    server_key_exchange[offset] = rsa_skx_lo;
                    offset += 1U;
                    server_key_exchange[offset] = (uint8_t)((((uint32_t)sig_len) >> 8U) & 0xFFU);
                    offset += 1U;
                    server_key_exchange[offset] = (uint8_t)(sig_len & 0xFFU);
                    offset += 1U;
                    (void)noxtls_copy_u8(&server_key_exchange[offset], (size_t)((size_t)sig_len), sig_buf, (size_t)((size_t)sig_len));
                    offset += sig_len;
                    sig_written = 1;
                }
            } else if((tls12_cipher_suite_is_ecdhe_ecdsa(ctx->cipher_suite) == 0) && (ctx->server_private_rsa != NULL) &&
                      (to_sign_len <= 320U)) {
                const rsa_key_t *sk_rsa = (const rsa_key_t *)ctx->server_private_rsa;
                if((ctx->tls12_rsa_skx_scheme_prepared != 0U) && (ctx->tls12_rsa_skx_use_pss_leaf_identity != 0U) &&
                   (ctx->server_private_rsa_pss_leaf != NULL)) {
                    sk_rsa = (const rsa_key_t *)ctx->server_private_rsa_pss_leaf;
                }
                uint32_t sig_len = NOXTLS_TLS12_RSA_SIG_MAX;
#if NOXTLS_FEATURE_RSA
                if((ctx->tls12_rsa_skx_scheme_prepared != 0U) && (ctx->tls12_rsa_skx_sign_use_pss != 0U)) {
                    rc = noxtls_rsa_sign_pss(sk_rsa, to_sign, to_sign_len, sig_buf, &sig_len, skx_sign_hash);
                } else {
                    rc = noxtls_rsa_sign(sk_rsa, to_sign, to_sign_len, sig_buf, &sig_len, skx_sign_hash);
                }
#else
                (void)sk_rsa;
                rc = NOXTLS_RETURN_NOT_SUPPORTED;
#endif
                if((rc == NOXTLS_RETURN_SUCCESS) && ((offset + 4U + sig_len) <= NOXTLS_TLS12_SKX_MSG_CAP)) {
                    server_key_exchange[offset] = rsa_skx_hi;
                    offset += 1U;
                    server_key_exchange[offset] = rsa_skx_lo;
                    offset += 1U;
                    server_key_exchange[offset] = (uint8_t)((((uint32_t)sig_len) >> 8U) & 0xFFU);
                    offset += 1U;
                    server_key_exchange[offset] = (uint8_t)(sig_len & 0xFFU);
                    offset += 1U;
                    (void)noxtls_copy_u8(&server_key_exchange[offset], (size_t)((size_t)sig_len), sig_buf, (size_t)((size_t)sig_len));
                    offset += sig_len;
                    sig_written = 1;
                }
            } else {
                 /* MISRA 15.7: no remaining alternative */
             }
        }

#if NOXTLS_FEATURE_ASYNC_PRIVATE_KEY
        if(rc == NOXTLS_RETURN_WANT_ASYNC) {
            /* Nothing was sent or hashed: the next call rebuilds the same message and signs again. */
            if(server_key_exchange != ctx->handshake_workspace) {
                NOXTLS_SECURE_FREE(server_key_exchange, TLS_SERVER_KEY_EXCHANGE_WORKSPACE);
            } else if(ctx->handshake_workspace != NULL) {
                (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
            } else {
                /* MISRA 15.7: no remaining alternative */
            }
            return rc;
        }
#endif

        if(sig_written == 0) {
            if(server_key_exchange != ctx->handshake_workspace) {
                NOXTLS_SECURE_FREE(server_key_exchange, TLS_SERVER_KEY_EXCHANGE_WORKSPACE);
            } else if(ctx->handshake_workspace != NULL) {
                (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
            } else {
                 /* MISRA 15.7: no remaining alternative */
             }
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_HANDSHAKE_FAILURE);
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
        uint32_t handshake_len = (uint32_t)(offset - 4U);
        server_key_exchange[1] = (uint8_t)((((uint32_t)handshake_len) >> 16U) & 0xFFU);
        server_key_exchange[2] = (uint8_t)((((uint32_t)handshake_len) >> 8U) & 0xFFU);
        server_key_exchange[3] = (uint8_t)(handshake_len & 0xFFU);
        (void)noxtls_debug_printf((const uint8_t *)"Sending Server Key Exchange (ECDHE), noxtls_message length: %u bytes\n", offset);
        /* Append to handshake messages (for Finished verify_data computation) */
        (void)tls12_transcript_add_tx(ctx, server_key_exchange, offset);
        /* Send via record layer */
        rc = tls12_send_handshake_record(ctx, server_key_exchange, offset);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_debug_printf((const uint8_t *)"Server Key Exchange sent successfully\n");
        } else {
            (void)noxtls_debug_printf((const uint8_t *)"ERROR: Failed to send Server Key Exchange: %d\n", rc);
        }
        if(server_key_exchange != ctx->handshake_workspace) {
            NOXTLS_SECURE_FREE(server_key_exchange, TLS_SERVER_KEY_EXCHANGE_WORKSPACE);
        } else if(ctx->handshake_workspace != NULL) {
            (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
        } else {
                   /* MISRA 15.7: no remaining alternative */
               }
        return rc;
    }
}

/*
 * TLS 1.2 CertificateRequest supported_signature_algorithms, server preference order. The server
 * learns the client's CertificateVerify hash only when the CertificateVerify arrives, so it lists
 * only schemes whose hash it runs in the transcript: SHA-256 and SHA-384 (both run whenever client
 * authentication is requested, see noxtls_tls12_recv_client_hello()). SHA-1 (RFC 9155), SHA-224,
 * SHA-512, EdDSA (signs the raw transcript) and rsa_pss_pss_* (not verified) are not offered.
 */
static const uint16_t tls12_cert_request_schemes[] = {
    0x0503U, /* ecdsa_secp384r1_sha384 */
    0x0403U, /* ecdsa_secp256r1_sha256 */
    0x0805U, /* rsa_pss_rsae_sha384 */
    0x0804U, /* rsa_pss_rsae_sha256 */
    0x0501U, /* rsa_pkcs1_sha384 */
    0x0401U  /* rsa_pkcs1_sha256 */
};

/**
 * @brief 1 when @p sigalg is listed in this server's CertificateRequest (compiled in and its hash running in the transcript), else 0.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[in] sigalg Sigalg.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_server_cert_request_lists(const tls12_context_t *ctx, uint16_t sigalg)
{
    uint32_t i = 0U;
#if NOXTLS_TLS_ALGORITHM_FILTER
    if(noxtls_tls_signature_scheme_is_available(sigalg) == 0) {
        return 0;
    }
#endif
    if((tls12_th_mask_for_scheme(sigalg) & tls12_transcript_running_mask(ctx)) == 0U) {
        return 0;
    }
    for(i = 0U; i < (uint32_t)(sizeof(tls12_cert_request_schemes) / sizeof(tls12_cert_request_schemes[0])); i += 1U) {
        if(tls12_cert_request_schemes[i] == sigalg) {
            return 1;
        }
    }
    return 0;
}

/**
 * @brief Build the certificate request signature algorithms.
 * @internal
 *
 * @param[in] ctx The context value.
 * @param[out] out The output value.
 * @param[in] out_cap The output capacity value.
 * @return The return value.
 */
static uint32_t tls12_build_cert_request_sigalgs(const tls12_context_t *ctx, uint8_t *out, uint32_t out_cap)
{
    const uint16_t *defaults = tls12_cert_request_schemes;
    uint32_t out_len = 0U;
    uint32_t i = 0U;

    if((ctx == NULL) || (out == NULL)) {
        return 0U;
    }
    for(i = 0U; i < (uint32_t)(sizeof(tls12_cert_request_schemes) / sizeof(tls12_cert_request_schemes[0])); i += 1U) {
        if(tls12_server_cert_request_lists(ctx, defaults[i]) == 0) {
            continue;
        }
        if((out_len + 2U) > out_cap) {
            return 0U;
        }
        out[out_len] = (uint8_t)(((uint32_t)defaults[(uint32_t)i]) >> 8U);
        out_len += 1U;
        out[out_len] = (uint8_t)(defaults[i] & 0xFFU);
        out_len += 1U;
    }
    return out_len;
}

#if NOXTLS_FEATURE_TLS_CERTIFICATE_AUTHORITIES
/**
 * @brief Server: name the accepted certificate authorities in the TLS 1.2 / DTLS 1.2 CertificateRequest (RFC 5246 7.4.4).
 *
 * @param[in,out] ctx Server context.
 * @param[in] names DistinguishedName entries, each a 16-bit big-endian length followed by the DER Name. The caller keeps the buffer. NULL with @p len 0 removes the list.
 * @param[in] len Length of @p names, at most NOXTLS_TLS_CA_LIST_MAX; the message also has to fit the handshake workspace.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL or NOXTLS_RETURN_INVALID_PARAM.
 */
noxtls_return_t noxtls_tls12_set_certificate_authorities(tls12_context_t *ctx, const uint8_t *names, uint32_t len)
{
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(((names == NULL) && (len != 0U)) || (len > (uint32_t)NOXTLS_TLS_CA_LIST_MAX) ||
       (noxtls_tls_ca_names_valid(names, len) == 0)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    ctx->ca_names = (len != 0U) ? names : NULL;
    ctx->ca_names_len = len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Client: receive the CertificateRequest CA list; NULL removes the callback.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] cb Callback.
 * @param[in,out] user_data User data.
 */
void noxtls_tls12_set_certificate_authorities_callback(tls12_context_t *ctx, noxtls_tls_cert_authorities_cb_t cb,
                                                       void *user_data)
{
    if(ctx != NULL) {
        ctx->ca_request_cb = cb;
        ctx->ca_request_cb_data = user_data;
    }
}
#endif

/**
 * @brief Send the certificate request
 *
 * @param[in] ctx The context.
 * @return The return value.
 */
noxtls_return_t noxtls_tls12_send_certificate_request(tls12_context_t *ctx)
{
    uint8_t *msg = NULL;
    uint32_t offset = 0U;
    uint32_t sigalgs_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->base.base.role != TLS_ROLE_SERVER) {
        return NOXTLS_RETURN_FAILED;
    }
    if((ctx->base.base.version == TLS_VERSION_1_0) || (ctx->base.base.version == TLS_VERSION_1_1)) {
        /* Client authentication is not implemented for TLS 1.0/1.1 (no MD5||SHA-1
         * CertificateVerify): fail the handshake explicitly instead of leaving the client
         * waiting for a CertificateRequest that is never sent. */
        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_HANDSHAKE_FAILURE);
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    msg = ctx->handshake_workspace;
    if(msg == NULL) {
        msg = (uint8_t*)NOXTLS_MALLOC(TLS_HANDSHAKE_WORKSPACE_SIZE);
        if(msg == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
    }

    msg[offset] = TLS_HANDSHAKE_CERTIFICATE_REQUEST;
    offset += 1U;
    msg[offset] = 0x00U;
    offset += 1U;
    msg[offset] = 0x00U;
    offset += 1U;
    msg[offset] = 0x00U;
    offset += 1U;

    /* certificate_types<1..2^8-1>: rsa_sign + ecdsa_sign */
    msg[offset] = 2U;
    offset += 1U;
    msg[offset] = 1U;
    offset += 1U;
    msg[offset] = 64U;
    offset += 1U;

    /* supported_signature_algorithms<2..2^16-1> */
    msg[offset] = 0x00U;
    offset += 1U;
    msg[offset] = 0x00U;
    offset += 1U;
    sigalgs_len = tls12_build_cert_request_sigalgs(ctx, &msg[offset], TLS_HANDSHAKE_WORKSPACE_SIZE - offset);
    if((sigalgs_len == 0U) || ((sigalgs_len & 1U) != 0U)) {
        if(msg != ctx->handshake_workspace) {
            NOXTLS_SECURE_FREE(msg, TLS_HANDSHAKE_WORKSPACE_SIZE);
        } else if(ctx->handshake_workspace != NULL) {
            (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
        } else {
             /* MISRA 15.7: no remaining alternative */
         }
        return NOXTLS_RETURN_FAILED;
    }
    msg[offset - 2U] = (uint8_t)(((uint32_t)sigalgs_len) >> 8U);
    msg[offset - 1U] = (uint8_t)(sigalgs_len & 0xFFU);
    offset += sigalgs_len;

    /* certificate_authorities<0..2^16-1> */
#if NOXTLS_FEATURE_TLS_CERTIFICATE_AUTHORITIES
    if((ctx->ca_names_len + 2U) > (TLS_HANDSHAKE_WORKSPACE_SIZE - offset)) {
        if(msg != ctx->handshake_workspace) {
            NOXTLS_SECURE_FREE(msg, TLS_HANDSHAKE_WORKSPACE_SIZE);
        }
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    msg[offset] = (uint8_t)(ctx->ca_names_len >> 8U);
    msg[offset + 1U] = (uint8_t)(ctx->ca_names_len & 0xFFU);
    offset += 2U;
    if(ctx->ca_names_len != 0U) {
        noxtls_copy_u8(&msg[offset], (size_t)(TLS_HANDSHAKE_WORKSPACE_SIZE - offset), ctx->ca_names,
                       (size_t)ctx->ca_names_len);
        offset += ctx->ca_names_len;
    }
#else
    msg[offset] = 0x00U;
    offset += 1U;
    msg[offset] = 0x00U;
    offset += 1U;
#endif

    {
        uint32_t hs_len = (uint32_t)(offset - 4U);
        msg[1] = (uint8_t)(((uint32_t)hs_len) >> 16U);
        msg[2] = (uint8_t)(((uint32_t)hs_len) >> 8U);
        msg[3] = (uint8_t)(hs_len & 0xFFU);
    }

    (void)tls12_transcript_add_tx(ctx, msg, offset);
    rc = tls12_send_handshake_record(ctx, msg, offset);
    if(msg != ctx->handshake_workspace) {
        NOXTLS_SECURE_FREE(msg, TLS_HANDSHAKE_WORKSPACE_SIZE);
    } else if(ctx->handshake_workspace != NULL) {
        (void)noxtls_secure_zero((ctx->handshake_workspace), (size_t)((size_t)TLS_HANDSHAKE_WORKSPACE_SIZE));
    } else {
         /* MISRA 15.7: no remaining alternative */
     }
    return rc;
}

/**
 * @brief TLS 1.2 Server: Send Server Hello Done
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_send_server_hello_done(tls12_context_t *ctx)
{
    uint8_t server_hello_done[4];
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    
    if(ctx->base.base.role != TLS_ROLE_SERVER) {
        return NOXTLS_RETURN_FAILED;
    }
    
    /* Build Server Hello Done noxtls_message */
    server_hello_done[0] = TLS_HANDSHAKE_SERVER_HELLO_DONE;
    server_hello_done[1] = 0x00U;
    server_hello_done[2] = 0x00U;
    server_hello_done[3] = 0x00U;  /* Length is 0 */
    
    /* Append to handshake messages (for Finished verify_data computation) */
    (void)tls12_transcript_add_tx(ctx, server_hello_done, 4);
    /* Send via record layer */
    rc = tls12_send_handshake_record(ctx, server_hello_done, 4);
    return rc;
}

/**
 * @brief Server: take the client's raw public key (RFC 7250 section 3) from a Certificate message whose body is one SubjectPublicKeyInfo of @p spki_len bytes at offset 7.
 * @internal
 *
 * Only the pinned key (noxtls_tls12_set_expected_peer_raw_public_key()) is accepted. On
 * success ctx->client_cert holds the key and ctx->client_cert_parsed a public key view of it
 * for the CertificateVerify check; on failure both are empty.
 *
 * @param[in,out] ctx TLS 1.2 server context.
 * @param[in] msg Certificate handshake message (header included).
 * @param[in] spki_len Length of the SubjectPublicKeyInfo.
 * @param[out] alert Alert for a key that is refused.
 * @return NOXTLS_RETURN_SUCCESS, or an error code.
 */
static noxtls_return_t tls12_recv_client_raw_public_key(tls12_context_t *ctx, const uint8_t *msg,
                                                        uint32_t spki_len, uint8_t *alert)
{
    x509_certificate_t *view = NULL;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;
    int reject = ((ctx->rpk_expected_peer == NULL) || (spki_len != ctx->rpk_expected_peer_len)) ? 1 : 0;

    /* The parsed view borrows ctx->client_cert: release it before the key. */
    tls12_release_peer_cert_parsed(ctx, 1);
    (void)noxtls_free(ctx->client_cert);
    ctx->client_cert = NULL;
    ctx->client_cert_len = 0U;
    if(reject == 0) {
        reject = (noxtls_ct_equal(&msg[7], ctx->rpk_expected_peer, (size_t)spki_len) == 0) ? 1 : 0;
    }
    /* No certificate to hand to the application callbacks: fail closed. */
    if((reject != 0) || (tls12_verify_hooks(ctx) != 0)) {
        *alert = TLS_ALERT_BAD_CERTIFICATE;
        rc = NOXTLS_RETURN_CERT_VERIFY_FAILED;
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        ctx->client_cert = (uint8_t *)NOXTLS_MALLOC(spki_len);
        view = (x509_certificate_t *)NOXTLS_MALLOC(sizeof(x509_certificate_t));
        if((ctx->client_cert == NULL) || (view == NULL)) {
            rc = NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_copy_u8(ctx->client_cert, (size_t)spki_len, &msg[7], (size_t)spki_len);
        ctx->client_cert_len = spki_len;
        (void)noxtls_x509_certificate_init(view);
        rc = noxtls_x509_certificate_parse_spki(view, ctx->client_cert, ctx->client_cert_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_x509_certificate_free(view); /* before the key it borrows */
            *alert = TLS_ALERT_BAD_CERTIFICATE;
        }
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        ctx->client_cert_parsed = view;
    } else {
        /* A stored client key always means the pinned key (see noxtls_tls12_get_client_certificate). */
        (void)noxtls_free(view);
        (void)noxtls_free(ctx->client_cert);
        ctx->client_cert = NULL;
        ctx->client_cert_len = 0U;
    }
    return rc;
}

/**
 * @brief Receive the client certificate.
 * @internal
 *
 * @param[in] ctx The context value.
 * @param[out] cert_present The certificate present value.
 * @param[out] alert Receives the TLS alert description code on failure.
 * @return The return value.
 */
static noxtls_return_t tls12_recv_client_certificate(tls12_context_t *ctx, int *cert_present, uint8_t *alert)
{
    uint8_t *msg = NULL;
    uint32_t msg_len = 0U;
    uint32_t cert_list_len = 0U;
    uint32_t cert_len = 0U;
    uint32_t chain_pos = 0U;
    uint32_t chain_end = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    x509_certificate_chain_t presented_chain;

    if((ctx == NULL) || (cert_present == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *cert_present = 0;

    rc = tls12_recv_handshake_message(ctx, TLS_HANDSHAKE_CERTIFICATE, (uint8_t)TLS_HANDSHAKE_CLIENT_KEY_EXCHANGE, &msg, &msg_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    if(msg == NULL) {
        return NOXTLS_RETURN_FAILED;
    }
    if((msg_len < 7U) || (msg[0] != TLS_HANDSHAKE_CERTIFICATE)) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_TLS_ERROR;
    }

    cert_list_len = ((uint32_t)msg[4] << 16U) | ((uint32_t)msg[5] << 8U) | (uint32_t)msg[6];
    /* RFC 5246: certificate_list must exactly fill the Certificate handshake body. */
    if(cert_list_len != (msg_len - 7U)) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(cert_list_len == 0U) {
        /* No client certificate, so no CertificateVerify: only the PRF hash is needed. */
        tls12_transcript_keep(ctx, tls12_th_prf_mask(ctx));
        (void)tls12_transcript_add_rx(ctx, msg, msg_len);
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_SUCCESS;
    }
    if(ctx->client_certificate_type == TLS_CERT_TYPE_RAW_PUBLIC_KEY) {
        rc = tls12_recv_client_raw_public_key(ctx, msg, cert_list_len, alert);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            (void)tls12_transcript_add_rx(ctx, msg, msg_len);
            *cert_present = 1;
        }
        (void)noxtls_free(msg);
        return rc;
    }
    if((cert_list_len < 3U) || (msg_len < 10U)) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_BAD_DATA;
    }

    cert_len = ((uint32_t)msg[7] << 16U) | ((uint32_t)msg[8] << 8U) | (uint32_t)msg[9];
    if((cert_len == 0U) || (cert_len > (cert_list_len - 3U))) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_BAD_DATA;
    }

    /* The parsed client leaf borrows ctx->client_cert: release it before the DER. */
    tls12_release_peer_cert_parsed(ctx, 1);
    if(ctx->client_cert != NULL) {
        (void)noxtls_free(ctx->client_cert);
        ctx->client_cert = NULL;
        ctx->client_cert_len = 0U;
    }

    ctx->client_cert = (uint8_t*)NOXTLS_MALLOC(cert_len);
    if(ctx->client_cert == NULL) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    (void)noxtls_copy_u8(ctx->client_cert, (size_t)((size_t)cert_len), &msg[10U], (size_t)((size_t)cert_len));
    ctx->client_cert_len = cert_len;

    {
        /* Every failure below also drops ctx->client_cert, so a stored client DER always means
         * a certificate that passed parsing and chain verification (the parsed view may be
         * released after CertificateVerify, see NOXTLS_TLS_RETAIN_PEER_CERT). */
        x509_certificate_t *parsed = (x509_certificate_t*)NOXTLS_MALLOC(sizeof(x509_certificate_t));
        noxtls_return_t fail_rc = NOXTLS_RETURN_SUCCESS;
        if(parsed == NULL) {
            noxtls_free(ctx->client_cert);
            ctx->client_cert = NULL;
            ctx->client_cert_len = 0U;
            (void)noxtls_free(msg);
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        (void)noxtls_x509_certificate_chain_init(&presented_chain);  /* allocates nothing */
        (void)noxtls_x509_certificate_init(parsed);
        /* The leaf borrows ctx->client_cert (kept for the connection): no second DER copy. */
        rc = noxtls_x509_certificate_parse_der_nocopy(parsed, ctx->client_cert, ctx->client_cert_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            /* Structurally sized but unparsable DER → bad_certificate. */
            fail_rc = NOXTLS_RETURN_FAILED;
        }

        chain_pos = 10U + cert_len;
        chain_end = 7U + cert_list_len;
        /* Intermediates: borrow-mode chain slots over msg (released before msg). */
        while((fail_rc == NOXTLS_RETURN_SUCCESS) && ((chain_pos + 3U) <= chain_end)) {
            uint32_t issuer_len = ((uint32_t)msg[chain_pos] << 16U) |
                                  ((uint32_t)msg[chain_pos + 1U] << 8U) |
                                  (uint32_t)msg[chain_pos + 2U];
            chain_pos += 3U;
            if((issuer_len == 0U) || ((chain_pos + issuer_len) > chain_end)) {
                fail_rc = NOXTLS_RETURN_BAD_DATA;
            } else {
                rc = noxtls_x509_certificate_chain_add_presented_der_nocopy(&presented_chain,
                                                                            &msg[chain_pos], issuer_len);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    fail_rc = rc;
                }
                chain_pos += issuer_len;
            }
        }
        if((fail_rc == NOXTLS_RETURN_SUCCESS) && (chain_pos != chain_end)) {
            fail_rc = NOXTLS_RETURN_BAD_DATA;
        }
        if(fail_rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_x509_certificate_chain_free(&presented_chain);
            (void)noxtls_x509_certificate_free(parsed);  /* before the DER it borrows */
            (void)noxtls_free(parsed);
            noxtls_free(ctx->client_cert);
            ctx->client_cert = NULL;
            ctx->client_cert_len = 0U;
            (void)noxtls_free(msg);
            return fail_rc;
        }

#if NOXTLS_FEATURE_TLS_APP_CALLBACKS
        if(tls12_verify_hooks(ctx) != 0) {
            noxtls_tls_app_verify_t in;
            noxtls_x509_verify_policy_t effective;

            noxtls_secure_zero(&in, sizeof(in));
            in.connection = &ctx->base.base;
            in.leaf = parsed;
            in.presented = &presented_chain;
            in.required_eku = X509_EKU_CLIENT_AUTH;
            in.crl = ctx->verify_crl;
            rc = NOXTLS_RETURN_SUCCESS;
            if(ctx->client_verify_policy != NULL) {
                effective = *ctx->client_verify_policy;
                if((effective.required_eku != 0U) && (effective.required_eku != X509_EKU_CLIENT_AUTH)) {
                    rc = NOXTLS_RETURN_INVALID_PARAM;
                }
                effective.required_eku = X509_EKU_CLIENT_AUTH;
                if(effective.crl == NULL) {
                    effective.crl = ctx->verify_crl;
                }
                in.policy = &effective;
            }
            if(rc == NOXTLS_RETURN_SUCCESS) {
                rc = noxtls_tls_app_verify_peer(ctx->app_hooks, &in);
            }
        } else
#endif
        if(ctx->client_verify_policy != NULL) {
            /* Explicit per-context policy: never falls back to the global store and
             * fails closed when no anchors are configured. Client authentication
             * always requires id-kp-clientAuth; reject incompatible caller purposes
             * instead of treating a multi-purpose EKU mask as any-of. */
            noxtls_x509_verify_policy_t effective = *ctx->client_verify_policy;
            if((effective.required_eku != 0U) &&
               (effective.required_eku != X509_EKU_CLIENT_AUTH)) {
                rc = NOXTLS_RETURN_INVALID_PARAM;
            } else {
                effective.required_eku = X509_EKU_CLIENT_AUTH;
                if(effective.crl == NULL) {
                    effective.crl = ctx->verify_crl;
                }
                rc = noxtls_x509_verify_cert_with_policy(parsed, &presented_chain,
                                                         &effective, NULL);
            }
        } else {
            /* Global trust store; fails closed when it has no anchors. */
            rc = noxtls_x509_verify_client_cert_trust_ex(parsed, &presented_chain,
                                                         ctx->verify_crl, NULL);
        }
        (void)noxtls_x509_certificate_chain_free(&presented_chain);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_x509_certificate_free(parsed);  /* before the DER it borrows */
            (void)noxtls_free(parsed);
            (void)noxtls_free(msg);
            noxtls_free(ctx->client_cert);
            ctx->client_cert = NULL;
            ctx->client_cert_len = 0U;
            /* The alert names the reason; the returned code stays the general one. */
            if((rc != NOXTLS_RETURN_INVALID_PARAM) && (rc != NOXTLS_RETURN_NOT_ENOUGH_MEMORY)) {
                *alert = tls12_cert_alert_for(rc);
            }
            return NOXTLS_RETURN_FAILED;
        }
        ctx->client_cert_parsed = parsed;
    }

    (void)tls12_transcript_add_rx(ctx, msg, msg_len);
    *cert_present = 1;
    (void)noxtls_free(msg);
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Convert the signature hash to NoxTLS hash algorithm.
 *
 * @param[in] hash_id The hash id value.
 * @param[out] hash_algo The hash algorithm value.
 * @return The return value.
 */
#endif /* NOXTLS_FEATURE_TLS_SERVER */
#if (NOXTLS_FEATURE_RSA || NOXTLS_FEATURE_ECDSA) && NOXTLS_FEATURE_TLS_CLIENT
/**
 * @brief Handle TLS 1.2 signature hash to noxtls.
 * @internal
 *
 * @param[in] hash_id Hash id.
 * @param[in,out] hash_algo Hash algorithm identifier.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_sig_hash_to_noxtls(uint8_t hash_id, noxtls_hash_algos_t *hash_algo)
{
    if(hash_algo == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    switch(hash_id) {
#if NOXTLS_FEATURE_MD5
        case 1: *hash_algo = NOXTLS_HASH_MD5; return NOXTLS_RETURN_SUCCESS;
#endif
#if NOXTLS_FEATURE_SHA1
        case 2: *hash_algo = NOXTLS_HASH_SHA1; return NOXTLS_RETURN_SUCCESS;
#endif
#if NOXTLS_FEATURE_SHA224
        case 3: *hash_algo = NOXTLS_HASH_SHA_224; return NOXTLS_RETURN_SUCCESS;
#endif
        case 4: *hash_algo = NOXTLS_HASH_SHA_256; return NOXTLS_RETURN_SUCCESS;
#if NOXTLS_FEATURE_SHA384
        case 5: *hash_algo = NOXTLS_HASH_SHA_384; return NOXTLS_RETURN_SUCCESS;
#endif
#if NOXTLS_FEATURE_SHA512
        case 6: *hash_algo = NOXTLS_HASH_SHA_512; return NOXTLS_RETURN_SUCCESS;
#endif
        default: return NOXTLS_RETURN_INVALID_ALGORITHM;
    }
}
#endif /* (NOXTLS_FEATURE_RSA || NOXTLS_FEATURE_ECDSA) && NOXTLS_FEATURE_TLS_CLIENT */

/* 1 once an alert already ended this handshake: ours, or a fatal or close_notify from the peer. */
/**
 * @brief Handle TLS 1.2 handshake is over.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_handshake_is_over(const tls12_context_t *ctx)
{
    return ((ctx->base.base.state == TLS_STATE_CLOSED) || (ctx->base.base.state == TLS_STATE_CLOSING)) ? 1 : 0;
}

#if NOXTLS_FEATURE_TLS_SERVER

#if NOXTLS_FEATURE_RSA
/**
 * @brief RSASSA-PKCS1-v1_5 verification primitive with an exact encoded-message comparison.
 * @internal
 *
 * RFC 8017 8.2.2: s must be smaller than n, m = s^e mod n, and EM = I2OSP(m, k) must equal
 * 0x00 || 0x01 || PS (0xFF, at least 8 bytes) || 0x00 || T for the expected T. The whole EM is
 * compared in constant time, so a signature whose EM merely contains T somewhere, has a
 * different padding or trailing data never verifies.
 *
 * @param[in] key RSA public key (noxtls_rsa_key_init_public: e at its significant length).
 * @param[in] signature The signature (exactly key_bytes long).
 * @param[in] signature_len The signature length.
 * @param[in] t The expected T (DigestInfo || hash, or the TLS 1.0/1.1 MD5 || SHA-1 value).
 * @param[in] t_len The length of T.
 * @return 1 when EM is exactly the expected encoding, 0 otherwise (including errors).
 */
static int tls12_rsa_pkcs1_em_matches(const rsa_key_t *key,
                                      const uint8_t *signature,
                                      uint32_t signature_len,
                                      const uint8_t *t,
                                      uint32_t t_len)
{
    uint8_t *em = NULL;
    uint8_t *expected = NULL;
    uint32_t k = 0U;
    uint32_t ps_len = 0U;
    int match = 0;

    if((key == NULL) || (signature == NULL) || (t == NULL) || (key->n == NULL) || (key->e == NULL)) {
        return 0;
    }
    k = key->key_bytes;
    if((k == 0U) || (signature_len != k) || (t_len > k) || ((k - t_len) < 11U)) {
        return 0;
    }
    /* RFC 8017 5.2.2 (RSAVP1): signature representative out of range. */
    if(noxtls_bn_cmp(signature, key->n, k) >= 0) {
        return 0;
    }
    em = (uint8_t *)NOXTLS_MALLOC(k);
    expected = (uint8_t *)NOXTLS_MALLOC(k);
    if((em == NULL) || (expected == NULL)) {
        if(em != NULL) {
            (void)noxtls_free(em);
        }
        if(expected != NULL) {
            (void)noxtls_free(expected);
        }
        return 0;
    }
    /* Public exponent at its own length: no windowed private-exponent tables. */
    if(noxtls_bn_mod_exp_public(em, signature, key->e,
                                ((key->e_len != 0U) && (key->e_len <= k)) ? key->e_len : k,
                                key->n, k) == NOXTLS_RETURN_SUCCESS) {
        ps_len = k - t_len - 3U;
        expected[0] = 0x00U;
        expected[1] = 0x01U;
        noxtls_fill_u8(&expected[2], (size_t)ps_len, 0xFFU, (size_t)ps_len);
        expected[2U + ps_len] = 0x00U;
        (void)noxtls_copy_u8(&expected[3U + ps_len], (size_t)t_len, t, (size_t)t_len);
        match = (noxtls_ct_memcmp(em, expected, (size_t)k) == 0) ? 1 : 0;
    }
    (void)noxtls_secure_zero(em, (size_t)k);
    (void)noxtls_free(em);
    (void)noxtls_free(expected);
    return match;
}

/**
 * @brief Verify a TLS 1.2 RSASSA-PKCS1-v1_5 CertificateVerify signature over a transcript digest.
 * @internal
 *
 * T = DigestInfo(@p hash_algo) || @p digest, and the full EM is compared exactly
 * (tls12_rsa_pkcs1_em_matches()). Rejects TLS 1.0/1.1 MD5 || SHA-1 blobs, a DigestInfo of
 * another hash, wrong padding and a signature representative >= n.
 *
 * @param[in] key The RSA public key.
 * @param[in] digest Hash(handshake_messages) with @p hash_algo.
 * @param[in] digest_len The digest length.
 * @param[in] signature The signature.
 * @param[in] signature_len The signature length.
 * @param[in] hash_algo The hash of the negotiated signature scheme.
 * @return 1 if the signature is valid, 0 otherwise.
 */
static int tls12_rsa_pkcs1_verify_exact(const rsa_key_t *key,
                                        const uint8_t *digest,
                                        uint32_t digest_len,
                                        const uint8_t *signature,
                                        uint32_t signature_len,
                                        noxtls_hash_algos_t hash_algo)
{
    static const uint8_t di_sha1[] = {
        0x30U, 0x21U, 0x30U, 0x09U, 0x06U, 0x05U, 0x2bU, 0x0eU,
        0x03U, 0x02U, 0x1aU, 0x05U, 0x00U, 0x04U, 0x14U
    };
    static const uint8_t di_sha224[] = {
        0x30U, 0x2dU, 0x30U, 0x0dU, 0x06U, 0x09U, 0x60U, 0x86U,
        0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x02U, 0x04U, 0x05U,
        0x00U, 0x04U, 0x1cU
    };
    static const uint8_t di_sha256[] = {
        0x30U, 0x31U, 0x30U, 0x0dU, 0x06U, 0x09U, 0x60U, 0x86U,
        0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x02U, 0x01U, 0x05U,
        0x00U, 0x04U, 0x20U
    };
    static const uint8_t di_sha384[] = {
        0x30U, 0x41U, 0x30U, 0x0dU, 0x06U, 0x09U, 0x60U, 0x86U,
        0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x02U, 0x02U, 0x05U,
        0x00U, 0x04U, 0x30U
    };
    static const uint8_t di_sha512[] = {
        0x30U, 0x51U, 0x30U, 0x0dU, 0x06U, 0x09U, 0x60U, 0x86U,
        0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x02U, 0x03U, 0x05U,
        0x00U, 0x04U, 0x40U
    };
    uint8_t t[19U + 64U];
    const uint8_t *prefix = NULL;
    uint32_t prefix_len = 0U;
    int ok = 0;

    if((key == NULL) || (digest == NULL) || (signature == NULL)) {
        return 0;
    }
    switch(hash_algo) {
        case NOXTLS_HASH_SHA1: prefix = di_sha1; prefix_len = (uint32_t)sizeof(di_sha1); break;
        case NOXTLS_HASH_SHA_224: prefix = di_sha224; prefix_len = (uint32_t)sizeof(di_sha224); break;
        case NOXTLS_HASH_SHA_256: prefix = di_sha256; prefix_len = (uint32_t)sizeof(di_sha256); break;
        case NOXTLS_HASH_SHA_384: prefix = di_sha384; prefix_len = (uint32_t)sizeof(di_sha384); break;
        case NOXTLS_HASH_SHA_512: prefix = di_sha512; prefix_len = (uint32_t)sizeof(di_sha512); break;
        default: return 0;
    }
    /* The DigestInfo prefix ends with the digest length. */
    if((digest_len != (uint32_t)prefix[prefix_len - 1U]) || ((prefix_len + digest_len) > (uint32_t)sizeof(t))) {
        return 0;
    }
    (void)noxtls_copy_u8(t, sizeof(t), prefix, (size_t)prefix_len);
    (void)noxtls_copy_u8(&t[prefix_len], sizeof(t) - (size_t)prefix_len, digest, (size_t)digest_len);
    ok = tls12_rsa_pkcs1_em_matches(key, signature, signature_len, t, prefix_len + digest_len);
    (void)noxtls_secure_zero(t, sizeof(t));
    return ok;
}

#endif /* NOXTLS_FEATURE_RSA */

/**
 * @brief Receive the client certificate verify.
 * @internal
 *
 * @param[in] ctx The context value.
 * @return The return value.
 */
static noxtls_return_t tls12_recv_client_certificate_verify(tls12_context_t *ctx)
{
    uint8_t *msg = NULL;
    uint32_t msg_len = 0U;
    uint16_t sig_scheme = 0U;
    uint16_t sig_len = 0U;
    uint8_t digest[TLS_MAX_SECRET_LEN];
    uint32_t digest_len = 0U;
    noxtls_hash_algos_t hash_algo = NOXTLS_HASH_SHA_256;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    x509_certificate_t *cert = NULL;

    if((ctx == NULL) || (ctx->client_cert_parsed == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    rc = tls12_recv_handshake_message(ctx, TLS_HANDSHAKE_CERTIFICATE_VERIFY, 0U, &msg, &msg_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    if(msg == NULL) {
        return NOXTLS_RETURN_FAILED;
    }
    if((msg_len < 8U) || (msg[0] != TLS_HANDSHAKE_CERTIFICATE_VERIFY)) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_BAD_DATA;
    }
    sig_scheme = (uint16_t)(((uint16_t)msg[4] << 8U) | (uint16_t)msg[5]);
    sig_len = (uint16_t)(((uint16_t)msg[6] << 8U) | (uint16_t)msg[7]);
    if(((uint32_t)8U + (uint32_t)sig_len) != msg_len) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_BAD_DATA;
    }
    if(tls12_peer_cert_allows_usage(ctx->client_cert_parsed, X509_KEY_USAGE_DIGITAL_SIGNATURE) == 0) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_CERT_VERIFY_FAILED;
    }

    /* Reject MD5 CertificateVerify signatures (SLOTH / CVE-2015-7575). */
    if((uint8_t)(((uint32_t)(sig_scheme) >> 8U)) == 1u) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }

    /* Brainpool TLS 1.3 schemes are not valid in TLS 1.2 CertificateVerify. */
    if((sig_scheme == 0x081Au) || (sig_scheme == 0x081Bu) || (sig_scheme == 0x081Cu)) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }
#if NOXTLS_TLS_ALGORITHM_FILTER
    /* Not requested in CertificateRequest: the algorithm is compiled out of this build. */
    if(noxtls_tls_signature_scheme_is_available(sig_scheme) == 0) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }
#endif

    /*
     * RFC 5246 7.4.8: the scheme must be one listed in our CertificateRequest, i.e. one whose
     * hash the transcript is still running (tls12_build_cert_request_sigalgs()).
     */
    if(tls12_server_cert_request_lists(ctx, sig_scheme) == 0) {
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
    }
    hash_algo = (tls12_th_mask_for_scheme(sig_scheme) == TLS12_TH_BIT(TLS12_TH_SHA384)) ?
                NOXTLS_HASH_SHA_384 : NOXTLS_HASH_SHA_256;
    /* Hash(handshake_messages) up to (not including) this CertificateVerify. */
    rc = tls12_transcript_hash(ctx, hash_algo, digest, &digest_len);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        (void)noxtls_free(msg);
        return rc;
    }

    cert = (x509_certificate_t*)ctx->client_cert_parsed;

    if((sig_scheme & 0x00FFU) == 0x01U) {
#if NOXTLS_FEATURE_RSA
        rsa_key_t rsa_key;
        uint32_t mod_len = 0U;
        uint32_t exp_len = 0U;
        const uint8_t *mod_ptr = NULL;
        const uint8_t *exp_ptr = NULL;
        rsa_key_size_t key_size = RSA_2048_BIT;

        if((cert->rsa_modulus == NULL) || (cert->rsa_exponent == NULL) ||
           (cert->rsa_modulus_len == 0U) || (cert->rsa_exponent_len == 0U)) {
            (void)noxtls_free(msg);
            return NOXTLS_RETURN_FAILED;
        }
        mod_ptr = cert->rsa_modulus;
        mod_len = cert->rsa_modulus_len;
        exp_ptr = cert->rsa_exponent;
        exp_len = cert->rsa_exponent_len;
        if(mod_ptr[0] == 0x00U) {
            mod_ptr = &mod_ptr[1];
            mod_len--;
        }
        if(exp_ptr[0] == 0x00U) {
            exp_ptr = &exp_ptr[1];
            exp_len--;
        }
        if(noxtls_tls12_rsa_key_size(mod_len, &key_size) != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(msg);
            return NOXTLS_RETURN_FAILED;
        }
        /* Public key only: n and e at their significant length (no d/CRT buffers). */
        rc = noxtls_rsa_key_init_public(&rsa_key, key_size, mod_ptr, mod_len, exp_ptr, exp_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(msg);
            return rc;
        }
        /*
         * RSASSA-PKCS1-v1_5 (RFC 8017 8.2.2): s < n, and the full EM must equal
         * 0x00 01 FF..FF 00 || DigestInfo(hash_algo) || Hash(handshake_messages). A TLS 1.0/1.1
         * MD5||SHA1 blob, a DigestInfo of another length/hash, bad padding or an EM that
         * merely contains the digest all fail the exact comparison.
         */
        rc = (tls12_rsa_pkcs1_verify_exact(&rsa_key, digest, digest_len,
                                           &msg[8U], sig_len, hash_algo) != 0) ?
             NOXTLS_RETURN_SUCCESS : NOXTLS_RETURN_FAILED;
        (void)noxtls_rsa_key_free(&rsa_key);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(msg);
            return NOXTLS_RETURN_FAILED;
        }
#else
        (void)cert;
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    } else if((sig_scheme & 0x00FFU) == 0x03U) {
#if NOXTLS_FEATURE_ECDSA
        void *pubkey = NULL;
        uint32_t key_type = 0U;
        ecc_key_t *ecc_key;
        ecdsa_signature_t ecdsa_sig;
        uint32_t coord_size = 0U;

        rc = noxtls_x509_certificate_get_public_key(cert, &pubkey, &key_type);
        if((rc != NOXTLS_RETURN_SUCCESS) || (pubkey == NULL) || (key_type != 2U)) {
            if(pubkey != NULL) {
                (void)noxtls_free(pubkey);
            }
            (void)noxtls_free(msg);
            return NOXTLS_RETURN_FAILED;
        }
        ecc_key = (ecc_key_t*)pubkey;
        coord_size = (ecc_key->curve != NULL) ? ecc_key->curve->size : 0U;
        if(coord_size == 0U) {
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
            return rc;
        }
        rc = noxtls_ecdsa_signature_parse_der(&msg[8U], sig_len, &ecdsa_sig, coord_size);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_ecdsa_verify_digest(ecc_key, digest, digest_len, &ecdsa_sig);
        }
        (void)noxtls_ecdsa_signature_free(&ecdsa_sig);
        (void)noxtls_ecc_key_free(ecc_key);
        (void)noxtls_free(ecc_key);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(msg);
            return NOXTLS_RETURN_FAILED;
        }
#else
        (void)cert;
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    } else if((sig_scheme == TLS_SIGSCHEME_RSA_PSS_RSAE_SHA256) ||
              (sig_scheme == 0x0805U)) {
#if NOXTLS_FEATURE_RSA
        rsa_key_t rsa_key;
        uint32_t mod_len = 0U;
        uint32_t exp_len = 0U;
        const uint8_t *mod_ptr = NULL;
        const uint8_t *exp_ptr = NULL;
        rsa_key_size_t key_size = RSA_2048_BIT;

        if((cert->rsa_modulus == NULL) || (cert->rsa_exponent == NULL) ||
           (cert->rsa_modulus_len == 0U) || (cert->rsa_exponent_len == 0U)) {
            (void)noxtls_free(msg);
            return NOXTLS_RETURN_FAILED;
        }
        mod_ptr = cert->rsa_modulus;
        mod_len = cert->rsa_modulus_len;
        exp_ptr = cert->rsa_exponent;
        exp_len = cert->rsa_exponent_len;
        if(mod_ptr[0] == 0x00U) {
            mod_ptr = &mod_ptr[1];
            mod_len--;
        }
        if(exp_ptr[0] == 0x00U) {
            exp_ptr = &exp_ptr[1];
            exp_len--;
        }
        if(noxtls_tls12_rsa_key_size(mod_len, &key_size) != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(msg);
            return NOXTLS_RETURN_FAILED;
        }
        /* Public key only: n and e at their significant length (no d/CRT buffers). */
        rc = noxtls_rsa_key_init_public(&rsa_key, key_size, mod_ptr, mod_len, exp_ptr, exp_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(msg);
            return rc;
        }
        rc = noxtls_rsa_verify_pss_digest(&rsa_key, digest, digest_len, &msg[8U], sig_len, hash_algo);
        (void)noxtls_rsa_key_free(&rsa_key);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(msg);
            return NOXTLS_RETURN_FAILED;
        }
#else
        (void)cert;
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_NOT_SUPPORTED;
#endif
    } else {
        /* MISRA 15.7: final else path */
        (void)noxtls_free(msg);
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    /* Verified: only the PRF hash is needed from here on (CertificateVerify is hashed with it). */
    tls12_transcript_keep(ctx, tls12_th_prf_mask(ctx));
    (void)tls12_transcript_add_rx(ctx, msg, msg_len);
    (void)noxtls_free(msg);
#if !NOXTLS_TLS_RETAIN_PEER_CERT
    /* Client leaf verified (chain + CertificateVerify): keep only its DER (ctx->client_cert). */
    tls12_release_peer_cert_parsed(ctx, 1);
#endif
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief TLS 1.2 Server: Receive Client Key Exchange
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_recv_client_key_exchange(tls12_context_t *ctx)
{
    tls_record_t record;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint8_t *reasm = NULL;
    uint8_t *frag = NULL;
    const uint8_t *cke_data = NULL;
    uint32_t cke_len = 0U;
    
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    
    if(ctx->base.base.role != TLS_ROLE_SERVER) {
        return NOXTLS_RETURN_FAILED;
    }
    
    (void)noxtls_secure_zero((&record), (size_t)(sizeof(record)));
#if NOXTLS_FEATURE_ASYNC_PRIVATE_KEY
    if(ctx->async_cke != NULL) {
        /* Resuming a pending rsa_decrypt: the message was received by the earlier call. */
        reasm = ctx->async_cke;
        cke_data = reasm;
        cke_len = ctx->async_cke_len;
        ctx->async_cke = NULL;
        ctx->async_cke_len = 0U;
    } else
#endif
    if(ctx->renegotiation_in_progress == 0U) {
        uint8_t *hs_msg = NULL;
        uint32_t hs_len = 0U;
        /*
         * ClientKeyExchange may arrive as 1-byte record fragments (tlsfuzzer
         * SetMaxRecordSize(1)). Reassemble via the shared handshake helper.
         */
        rc = tls12_recv_handshake_message(ctx, TLS_HANDSHAKE_CLIENT_KEY_EXCHANGE,
                                          (ctx->client_cert_parsed != NULL) ? (uint8_t)TLS_HANDSHAKE_CERTIFICATE_VERIFY : 0U,
                                          &hs_msg, &hs_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return (rc == NOXTLS_RETURN_TLS_ERROR) ? NOXTLS_RETURN_BAD_DATA : rc;
        }
        if((hs_len < 6U) || (hs_len > TLS_MAX_RECORD_SIZE)) {
            (void)noxtls_free(hs_msg);
            return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
        }
        reasm = hs_msg;
        cke_data = hs_msg;
        cke_len = hs_len;
    } else {
        uint32_t want_len = 0U;
        reasm = (uint8_t*)NOXTLS_MALLOC(TLS_MAX_RECORD_SIZE);
        if(reasm == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        /* cppcheck-suppress duplicateExpression ; MISRA C:2025 Rule 14.3 infinite-loop idiom */
        while(1U == 1U) {
            uint32_t frag_off = 0U;
            uint32_t frag_len = 0U;
            rc = tls12_recv_record(ctx, &record);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_free(reasm);
                return (rc == NOXTLS_RETURN_FAILED) ? NOXTLS_RETURN_BAD_DATA : rc;
            }
            if(record.type == TLS_RECORD_HANDSHAKE) {
                /* Each fragment is opened in place in its record buffer. */
                rc = tls12_open_active_record(ctx, TLS_RECORD_HANDSHAKE, record.data, record.length,
                                              (uint32_t)TLS_MAX_RECORD_SIZE, &frag_off, &frag_len);
                frag = (record.data != NULL) ? &record.data[frag_off] : NULL;
                if((rc != NOXTLS_RETURN_SUCCESS) || (frag == NULL) || (frag_len == 0U)) {
                    (void)noxtls_free(record.data);
                    (void)noxtls_free(reasm);
                    return (rc == NOXTLS_RETURN_SUCCESS) ? NOXTLS_RETURN_FAILED : rc;
                }
                if(cke_len == 0U) {
                    if((frag_len < 4U) || (frag[0] != TLS_HANDSHAKE_CLIENT_KEY_EXCHANGE)) {
                        (void)noxtls_free(record.data);
                        (void)noxtls_free(reasm);
                        return NOXTLS_RETURN_FAILED;
                    }
                    want_len = 4U + ((uint32_t)frag[1] << 16U) + ((uint32_t)frag[2] << 8U) + (uint32_t)frag[3];
                    if((want_len < 6U) || (want_len > TLS_MAX_RECORD_SIZE)) {
                        (void)noxtls_free(record.data);
                        (void)noxtls_free(reasm);
                        return NOXTLS_RETURN_FAILED;
                    }
                }
                if((cke_len + frag_len) > want_len) {
                    (void)noxtls_free(record.data);
                    (void)noxtls_free(reasm);
                    return NOXTLS_RETURN_FAILED;
                }
                (void)noxtls_copy_u8(&reasm[cke_len], (size_t)((size_t)frag_len), frag, (size_t)((size_t)frag_len));
                (void)noxtls_free(record.data);
                record.data = NULL;
                frag = NULL;
                cke_len += frag_len;
                if(cke_len == want_len) {
                    break;
                }
                continue;
            }
            if(record.type == TLS_RECORD_APPLICATION_DATA) {
                rc = tls12_pending_put_app_record(ctx, &record);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    (void)noxtls_free(reasm);
                    return rc;
                }
                continue;
            }
            (void)noxtls_free(record.data);
            (void)noxtls_free(reasm);
            return NOXTLS_RETURN_FAILED;
        }
        cke_data = reasm;
    }
    
#if NOXTLS_FEATURE_DTLS_ECJPAKE
    if(noxtls_tls12_ecjpake_negotiated(ctx) != 0) {
        /* draft-cragie-tls-ecjpake-01 section 7.4: ClientECJPAKEParams. */
        rc = tls12_ecjpake_server_read_client_key_exchange(ctx, &cke_data[4], cke_len - 4U);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            (void)tls12_transcript_add_rx(ctx, cke_data, cke_len);
            if(ctx->extended_master_secret_negotiated != 0U) {
                (void)tls12_transcript_capture_session_hash(ctx);
            }
        }
        (void)noxtls_free(record.data);
        if(reasm != NULL) {
            (void)noxtls_free(reasm);
        }
        return rc;
    }
#endif
#if NOXTLS_FEATURE_TLS12_PSK
    if(tls12_psk_negotiated(ctx) != TLS12_PSK_KX_NONE) {
        rc = tls12_psk_server_read_cke(ctx, &cke_data[4], cke_len - 4U);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            (void)tls12_transcript_add_rx(ctx, cke_data, cke_len);
            if(ctx->extended_master_secret_negotiated != 0U) {
                (void)tls12_transcript_capture_session_hash(ctx);
            }
        } else if(tls12_psk_alert(ctx) != 0U) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, tls12_psk_alert(ctx));
        } else {
            /* MISRA 15.7: local failure, the caller reports it */
        }
        (void)noxtls_free(record.data);
        if(reasm != NULL) {
            (void)noxtls_free(reasm);
        }
        return rc;
    }
#endif
    /* Parse Client Key Exchange noxtls_message */
    
    /* Determine key exchange method based on cipher suite */
    int is_rsa_kex = ((((ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_3DES_EDE_CBC_SHA) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CBC_SHA256) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_256_CBC_SHA256) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_ARIA_128_CBC_SHA256) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_ARIA_256_CBC_SHA384) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CCM) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_256_CCM) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_128_CCM_8) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_256_CCM_8) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_128_GCM_SHA256) ||
                      (ctx->cipher_suite == TLS_CIPHER_SUITE_RSA_WITH_AES_256_GCM_SHA384))) ? 1 : 0);
    
    if(is_rsa_kex != 0) {
#if !TLS12_STATIC_RSA_KEX_REACHABLE
        /* Static-RSA suites are never negotiated in this build. */
        (void)noxtls_free(record.data);
        if(reasm != NULL) {
            (void)noxtls_free(reasm);
        }
        return NOXTLS_RETURN_FAILED;
#else
        uint32_t msg_offset = 4U;  /* Skip handshake header */
        /* RSA Key Exchange: Extract encrypted premaster secret */
        if((msg_offset + 2U) > cke_len) {
            (void)noxtls_free(record.data);
            if(reasm != NULL) {
                (void)noxtls_free(reasm);
            }
            return NOXTLS_RETURN_FAILED;
        }
        
        uint16_t encrypted_premaster_len = (uint16_t)(((uint16_t)cke_data[msg_offset] << 8U) | (uint16_t)cke_data[msg_offset + 1U]);
        msg_offset += 2U;
        
        if(((msg_offset + encrypted_premaster_len) > cke_len) || (encrypted_premaster_len > TLS_CLIENT_KEY_EXCHANGE_MAX_LEN)) {
            (void)noxtls_free(record.data);
            if(reasm != NULL) {
                (void)noxtls_free(reasm);
            }
            return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
        }
        /* Trailing bytes after the encrypted PMS vector are a malformed CKE (tlsfuzzer pad_handshake). */
        if((msg_offset + encrypted_premaster_len) != cke_len) {
            (void)noxtls_free(record.data);
            if(reasm != NULL) {
                (void)noxtls_free(reasm);
            }
            return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
        }
        
        if((ctx->server_private_rsa == NULL) &&
           (!((ctx->crypto_provider != NULL) && (ctx->crypto_provider->ops != NULL) && (ctx->crypto_provider->ops->rsa_decrypt != NULL) && (ctx->server_private_key_handle != NULL)))) {
            (void)noxtls_debug_printf((const uint8_t *)"ERROR: RSA key exchange requires server private key\n");
            (void)noxtls_free(record.data);
            if(reasm != NULL) {
                (void)noxtls_free(reasm);
            }
            return NOXTLS_RETURN_FAILED;
        }

        /*
         * ROBOT/Bleichenbacher mitigation (implicit rejection):
         * - always derive a 48-byte premaster secret
         * - on RSA/PKCS#1/version validation failure, use random fallback
         * - continue handshake and fail uniformly at Finished verification
         */
        {
            uint8_t decrypted_pms[48];
            uint8_t fallback_pms[48];
            uint32_t decrypted_len = (uint32_t)sizeof(decrypted_pms);
            uint32_t use_decrypted = 0U;
            uint8_t mask = 0U;
            uint16_t expected_pms_version = (uint16_t)(ctx->base.base.version);
            drbg_state_t drbg_state;

            if(ctx->client_hello_version != 0U) {
                expected_pms_version = ctx->client_hello_version;
            }
            fallback_pms[0] = (uint8_t)(((uint32_t)(expected_pms_version) >> 8U));
            fallback_pms[1] = (uint8_t)(expected_pms_version & 0xFFU);
            rc = drbg_instantiate(&drbg_state, DRBG_AES256, NULL, 0, NULL, 0, NULL, 0U);
            if(rc == NOXTLS_RETURN_SUCCESS) {
                rc = drbg_generate(&drbg_state, &fallback_pms[2], 46U * 8U, NULL, 0U);
            }
            (void)noxtls_drbg_uninstantiate(&drbg_state);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_free(record.data);
                if(reasm != NULL) {
                    (void)noxtls_free(reasm);
                }
                noxtls_secure_zero(decrypted_pms, sizeof(decrypted_pms));
                noxtls_secure_zero(fallback_pms, sizeof(fallback_pms));
                return NOXTLS_RETURN_FAILED;
            }
            (void)noxtls_secure_zero((decrypted_pms), (size_t)(sizeof(decrypted_pms)));

        if((ctx->crypto_provider != NULL) && (ctx->crypto_provider->ops != NULL) && (ctx->crypto_provider->ops->rsa_decrypt != NULL) && (ctx->server_private_key_handle != NULL)) {
            rc = ctx->crypto_provider->ops->rsa_decrypt(ctx->crypto_provider->ctx, ctx->server_private_key_handle,
                    &cke_data[msg_offset], encrypted_premaster_len, decrypted_pms, &decrypted_len);
        } else {
#if NOXTLS_FEATURE_RSA
            rc = noxtls_rsa_decrypt((const rsa_key_t *)ctx->server_private_rsa,
                                    &cke_data[msg_offset], encrypted_premaster_len,
                                    decrypted_pms, &decrypted_len);
#else
            rc = NOXTLS_RETURN_NOT_SUPPORTED;
#endif
        }

#if NOXTLS_FEATURE_ASYNC_PRIVATE_KEY
            if(rc == NOXTLS_RETURN_WANT_ASYNC) {
                /* Pending is reported before any padding result exists, so this branch leaks nothing. */
                noxtls_secure_zero(decrypted_pms, sizeof(decrypted_pms));
                noxtls_secure_zero(fallback_pms, sizeof(fallback_pms));
                if(ctx->renegotiation_in_progress != 0U) {
                    (void)noxtls_free(reasm);
                    return NOXTLS_RETURN_NOT_SUPPORTED;
                }
                ctx->async_cke = reasm;
                ctx->async_cke_len = cke_len;
                return rc;
            }
#endif
            /*
             * Branchless selection: every check is folded into one word (0 only when all pass)
             * so neither control flow nor a debug message depends on the padding or version
             * result (RFC 5246 7.4.7.1).
             */
            {
                uint32_t diff = (uint32_t)rc;
                diff |= (uint32_t)(decrypted_len ^ (uint32_t)sizeof(decrypted_pms));
                diff |= (uint32_t)decrypted_pms[0] ^ (((uint32_t)expected_pms_version >> 8U) & 0xFFU);
                diff |= (uint32_t)decrypted_pms[1] ^ ((uint32_t)expected_pms_version & 0xFFU);
                use_decrypted = (uint32_t)(((diff | (uint32_t)(0U - diff)) >> 31U) ^ 1U);
            }

            mask = (uint8_t)(0U - (uint8_t)use_decrypted);
            for(uint32_t i = 0U; i < sizeof(decrypted_pms); i += 1U) {
                ctx->premaster_secret[i] = (uint8_t)((decrypted_pms[i] & mask) | (fallback_pms[i] & (uint8_t)~mask));
            }
            ctx->premaster_secret_len = 48U;
            noxtls_secure_zero(decrypted_pms, sizeof(decrypted_pms));
            noxtls_secure_zero(fallback_pms, sizeof(fallback_pms));
        }
#endif /* TLS12_STATIC_RSA_KEX_REACHABLE */
    } else if(ctx->dhe_ctx != NULL) {
        /* DHE: Parse client's ephemeral public key and compute shared secret */
        tls_dhe_context_t *dhe_ctx = (tls_dhe_context_t*)ctx->dhe_ctx;
        rc = noxtls_tls12_dhe_recv_client_key_exchange(ctx, dhe_ctx, cke_data, cke_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(record.data);
            if(reasm != NULL) {
                (void)noxtls_free(reasm);
            }
            return rc;
        }
        (void)tls12_transcript_add_rx(ctx, cke_data, cke_len);
        if(ctx->extended_master_secret_negotiated != 0U) {
            (void)tls12_transcript_capture_session_hash(ctx);
        }
        (void)noxtls_free(record.data);
        if(reasm != NULL) {
            (void)noxtls_free(reasm);
        }
        return NOXTLS_RETURN_SUCCESS;
    } else {
        /* ECDHE: Extract client's ephemeral public key and compute shared secret */
        tls_ecdhe_context_t *ecdhe_ctx = (tls_ecdhe_context_t*)ctx->ecdhe_ctx;
        
        if(ecdhe_ctx == NULL) {
            (void)noxtls_free(record.data);
            if(reasm != NULL) {
                (void)noxtls_free(reasm);
            }
            (void)noxtls_debug_printf((const uint8_t *)"ERROR: ECDHE context not initialized\n");
            return NOXTLS_RETURN_FAILED;
        }
        
        /* Parse Client Key Exchange noxtls_message (record already received) */
        uint32_t ecdhe_msg_offset = 4U;  /* Skip handshake header */
        uint8_t public_key_len = 0U;
        ecc_point_t peer_public_key;
        
        /* Public key length */
        if(ecdhe_msg_offset >= cke_len) {
            (void)noxtls_free(record.data);
            if(reasm != NULL) {
                (void)noxtls_free(reasm);
            }
            return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
        }
        public_key_len = cke_data[ecdhe_msg_offset];
        ecdhe_msg_offset += 1U;
        
        /* Public key */
        if((ecdhe_msg_offset + public_key_len) > cke_len) {
            (void)noxtls_free(record.data);
            if(reasm != NULL) {
                (void)noxtls_free(reasm);
            }
            return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
        }

        /* Decode peer's public key / raw key share (X25519/X448 are not ECPoint) */
        if(ecdhe_ctx->named_group == TLS_NAMED_GROUP_X25519) {
            if(public_key_len != 32U) {
                (void)noxtls_free(record.data);
                if(reasm != NULL) {
                    (void)noxtls_free(reasm);
                }
                return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
            }
            rc = noxtls_tls_ecdhe_compute_shared_secret_x25519(ecdhe_ctx, &cke_data[ecdhe_msg_offset]);
        } else if(ecdhe_ctx->named_group == TLS_NAMED_GROUP_X448) {
            if(public_key_len != 56U) {
                (void)noxtls_free(record.data);
                if(reasm != NULL) {
                    (void)noxtls_free(reasm);
                }
                return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
            }
            rc = noxtls_tls_ecdhe_compute_shared_secret_x448(ecdhe_ctx, &cke_data[ecdhe_msg_offset]);
        } else {
            rc = noxtls_tls_decode_ecc_point_uncompressed(&cke_data[ecdhe_msg_offset], public_key_len, &peer_public_key, ecdhe_ctx->curve_type);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_free(record.data);
                if(reasm != NULL) {
                    (void)noxtls_free(reasm);
                }
                return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
            }
            rc = noxtls_tls_ecdhe_compute_shared_secret(ecdhe_ctx, &peer_public_key);
        }
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(record.data);
            if(reasm != NULL) {
                (void)noxtls_free(reasm);
            }
            return NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER;
        }
        /* Exact ClientKeyExchange body: one length byte + key/point; reject padding or length/body mismatch (tlsfuzzer). */
        if((4U + 1U + (uint32_t)public_key_len) != cke_len) {
            (void)noxtls_free(record.data);
            if(reasm != NULL) {
                (void)noxtls_free(reasm);
            }
            return NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;
        }

        /* Create premaster secret from shared secret for TLS 1.2 */
        if((ecdhe_ctx->shared_secret != NULL) && (ecdhe_ctx->shared_secret_len > 0U)) {
            uint32_t premaster_len = (uint32_t)(tls12_get_ecdh_premaster_len(ecdhe_ctx->named_group));
            if((premaster_len == 0U) || (ecdhe_ctx->shared_secret_len < premaster_len) ||
               ((size_t)(premaster_len) > sizeof(ctx->premaster_secret))) {
                (void)noxtls_free(record.data);
                if(reasm != NULL) {
                    (void)noxtls_free(reasm);
                }
                return NOXTLS_RETURN_FAILED;
            }
            (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] ecdhe premaster_len=%u (group=0x%04X) shared_len=%u\n",
                                  premaster_len, ecdhe_ctx->named_group, ecdhe_ctx->shared_secret_len);
            tls12_fill_premaster_from_shared(ctx->premaster_secret, premaster_len,
                                             ecdhe_ctx->shared_secret, premaster_len);
            ctx->premaster_secret_len = premaster_len;
        } else {
            /* MISRA 15.7: final else path */
            (void)noxtls_debug_printf((const uint8_t *)"ERROR: ECDHE shared secret not available after Client Key Exchange\n");
            (void)noxtls_free(record.data);
            if(reasm != NULL) {
                (void)noxtls_free(reasm);
            }
            return NOXTLS_RETURN_FAILED;
        }
    }
    
    /* Append to handshake messages (for Finished verify_data computation) */
    (void)tls12_transcript_add_rx(ctx, cke_data, cke_len);
    if(ctx->extended_master_secret_negotiated != 0U) {
        (void)tls12_transcript_capture_session_hash(ctx);
    }
    
    (void)noxtls_free(record.data);
    if(reasm != NULL) {
        (void)noxtls_free(reasm);
    }
    
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief TLS 1.2 Server: Receive Change Cipher Spec from Client
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_recv_change_cipher_spec_client(tls12_context_t *ctx)
{
    tls_record_t record;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint8_t ccs_plain[8];
    uint32_t ccs_len = (uint32_t)sizeof(ccs_plain);
    
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(tls12_ccs_allowed(ctx, ctx->ccs_read_done) == 0) {
        return NOXTLS_RETURN_BAD_STATE;
    }
    
    if(ctx->base.base.role != TLS_ROLE_SERVER) {
        return NOXTLS_RETURN_FAILED;
    }
    
    /* cppcheck-suppress duplicateExpression ; MISRA C:2025 Rule 14.3 infinite-loop idiom */
    while(1U == 1U) {
        rc = tls12_recv_record(ctx, &record);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        if(record.type == TLS_RECORD_CHANGE_CIPHER_SPEC) {
            break;
        }
        if(record.type == TLS_RECORD_ALERT) {
            rc = tls12_handle_alert(ctx, &record);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                return rc;
            }
            continue;
        }
        if((ctx->renegotiation_in_progress == 0U) || (record.type != TLS_RECORD_APPLICATION_DATA)) {
            (void)noxtls_free(record.data);
            tls12_pending_clear(ctx);
            /* Wrong content type while awaiting CCS → unexpected_message. */
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNEXPECTED_MESSAGE);
            ctx->base.base.state = TLS_STATE_CLOSED;
            return NOXTLS_RETURN_BAD_DATA;
        }
        /* Application data during renegotiation: opened in place and kept for recv(). */
        rc = tls12_pending_put_app_record(ctx, &record);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            tls12_pending_clear(ctx);
            return rc;
        }
    }
    if(ctx->renegotiation_in_progress != 0U) {
        rc = tls12_decrypt_active_record(ctx, TLS_RECORD_CHANGE_CIPHER_SPEC,
                                         record.data, record.length,
                                         ccs_plain, &ccs_len);
        (void)noxtls_free(record.data);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            tls12_pending_clear(ctx);
            return rc;
        }
        if((ccs_len != 1U) || (ccs_plain[0] != TLS_RECORD_CCS_PAYLOAD)) {
            tls12_pending_clear(ctx);
            return NOXTLS_RETURN_BAD_DATA;
        }
    } else {
        /* MISRA 15.7: final else path */
        if((record.length != 1U) || (record.data == NULL) || (record.data[0] != TLS_RECORD_CCS_PAYLOAD)) {
            (void)noxtls_free(record.data);
            tls12_pending_clear(ctx);
            /* Malformed CCS length/payload → unexpected_message (not bad_record_mac). */
            return NOXTLS_RETURN_BAD_DATA;
        }
        tls12_inc_recv_seq(ctx);
        (void)noxtls_free(record.data);
    }
    if(ctx->base.base.role == TLS_ROLE_SERVER) {
        ctx->client_seq_num = 0U;
    } else {
        ctx->server_seq_num = 0U;
    }
    ctx->active_read_cipher_suite = ctx->cipher_suite;
    ctx->active_read_use_etm = ctx->use_encrypt_then_mac;
    ctx->ccs_read_done = 1U;
    tls12_dtls_on_recv_ccs(ctx);
    
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief TLS 1.2 Server: Receive Finished from Client
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_recv_finished_client(tls12_context_t *ctx)
{
    tls_record_t record;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint8_t assembled[64];
    uint32_t assembled_len = 0U;
    uint32_t want_len = 0U;
    uint8_t *finished_msg = NULL;
    uint32_t finished_len = 0U;
    uint8_t *decrypted = NULL;
    uint32_t decrypted_cap = 0U;
    int own_decrypted = 0;
#if NOXTLS_FEATURE_DTLS
    uint16_t dtls_finished_seq = 0U;
#endif

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    if(ctx->base.base.role != TLS_ROLE_SERVER) {
        return NOXTLS_RETURN_FAILED;
    }

    decrypted_cap = TLS_MAX_RECORD_SIZE + TLS_MAX_SECRET_LEN;
    /* Each record is opened in place in its receive buffer (decrypted, freed per record). */

    /*
     * Finished may be split across multiple encrypted records when the peer
     * uses a tiny max fragment length (tlsfuzzer SetMaxRecordSize(1)).
     */
    while((want_len == 0U) || (assembled_len < want_len)) {
        uint32_t piece_len = 0U;
        uint32_t piece_off = 0U;
        if(own_decrypted != 0) {
            (void)noxtls_free(decrypted);
            decrypted = NULL;
            own_decrypted = 0;
        }
        rc = tls12_recv_record(ctx, &record);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            if(own_decrypted != 0) {
                (void)noxtls_free(decrypted);
            }
            return rc;
        }
        (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] recv_finished_client: record type=%u len=%u\n", record.type, record.length);
        if(record.type != TLS_RECORD_HANDSHAKE) {
            (void)noxtls_free(record.data);
            if(own_decrypted != 0) {
                (void)noxtls_free(decrypted);
            }
            /* CCS/app-data/etc. while awaiting Finished → unexpected_message. */
            return NOXTLS_RETURN_BAD_DATA;
        }

        /*
         * Finished is only valid after ChangeCipherSpec, under the new read keys: every
         * fragment must decrypt and authenticate (no plaintext Finished is accepted).
         */
        rc = tls12_open_active_record(ctx, TLS_RECORD_HANDSHAKE,
                                      record.data, record.length, decrypted_cap,
                                      &piece_off, &piece_len);
        decrypted = record.data;
        own_decrypted = 1;
        record.data = NULL;
        if((rc == NOXTLS_RETURN_SUCCESS) && (piece_off > 0U)) {
            noxtls_move_u8(decrypted, (size_t)piece_len, &decrypted[piece_off], (size_t)piece_len);
        }
        if(rc != NOXTLS_RETURN_SUCCESS) {
            NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_CRYPTO, NOXSIGHT_SEVERITY_ERROR,
                            NOXTLS_EVT_DECRYPT_FAIL, rc, 0U);
            if(own_decrypted != 0) {
                (void)noxtls_free(decrypted);
            }
            /*
             * Record decrypt/auth failures map to RECORD_AUTH_FAILED so accept
             * sends bad_record_mac (RFC 5246), not unexpected_message.
             */
            if((ctx->base.base.state != TLS_STATE_CLOSED) &&
               ((rc == NOXTLS_RETURN_BAD_DATA) || (rc == NOXTLS_RETURN_FAILED))) {
                return NOXTLS_RETURN_TLS_RECORD_AUTH_FAILED;
            }
            return rc;
        }
#if NOXTLS_FEATURE_DTLS
        /* DTLS 1.2: one protected record holding the Finished with its 12-byte DTLS header. */
        if(tls12_is_dtls(ctx) != 0) {
            if(tls12_dtls_finished_to_tls(ctx, decrypted, piece_len, assembled, &dtls_finished_seq) != NOXTLS_RETURN_SUCCESS) {
                if(own_decrypted != 0) {
                    (void)noxtls_free(decrypted);
                }
                return NOXTLS_RETURN_BAD_DATA;
            }
            assembled_len = TLS_HANDSHAKE_HEADER_LEN + (uint32_t)TLS_FINISHED_VERIFY_DATA_LEN_12;
            break;  /* complete: the loop is left directly, want_len is not consulted again */
        }
#endif
        if((piece_len == 0U) || ((assembled_len + piece_len) > sizeof(assembled))) {
            if(own_decrypted != 0) {
                (void)noxtls_free(decrypted);
            }
            return NOXTLS_RETURN_BAD_DATA;
        }
        (void)noxtls_copy_u8(&assembled[assembled_len], (size_t)((size_t)piece_len), decrypted, (size_t)((size_t)piece_len));
        assembled_len += piece_len;
        if((want_len == 0U) && (assembled_len >= 4U)) {
            uint32_t body = ((uint32_t)assembled[1] << 16U) |
                            ((uint32_t)assembled[2] << 8U) |
                            (uint32_t)assembled[3];
            want_len = 4U + body;
            if((want_len < 16U) || ((size_t)(want_len) > sizeof(assembled))) {
                if(own_decrypted != 0) {
                    (void)noxtls_free(decrypted);
                }
                return NOXTLS_RETURN_BAD_DATA;
            }
        }
    }

    finished_msg = assembled;
    finished_len = assembled_len;

    (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] recv_finished_client: post-decrypt header type=%u len=%u\n",
                          ((finished_len > 0U) ? finished_msg[0] : 0U), finished_len);
    if((finished_len != 16U) || (finished_msg[0] != TLS_HANDSHAKE_FINISHED)) {
        (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] recv_finished_client: bad decrypted header type=%u len=%u\n",
                              finished_msg[0], finished_len);
        if(own_decrypted != 0) {
            (void)noxtls_free(decrypted);
        }
        /* Decrypted but wrong handshake type → unexpected_message. */
        return NOXTLS_RETURN_BAD_DATA;
    }

    /* verify_data = PRF(master_secret, "client finished", Hash(handshake_messages))[0..11] */
    noxtls_hash_algos_t hash_algo = tls12_get_prf_hash(ctx->cipher_suite);

    uint8_t computed_verify_data[12];
    if(tls12_compute_finished_verify_data(ctx, s_tls12_label_client_finished, (uint32_t)(sizeof(s_tls12_label_client_finished) - 1U), computed_verify_data, hash_algo) != NOXTLS_RETURN_SUCCESS) {
        if(own_decrypted != 0) {
            (void)noxtls_free(decrypted);
        }
        return NOXTLS_RETURN_FAILED;
    }
    (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] recv_finished_client: verify_data computed\n");
    if(noxtls_secret_memcmp(&finished_msg[4], computed_verify_data, (size_t)(12)) != 0) {
        (void)noxtls_debug_printf((const uint8_t *)"ERROR: Client Finished noxtls_message verification failed!\n");
        if(own_decrypted != 0) {
            (void)noxtls_free(decrypted);
        }
        return NOXTLS_RETURN_TLS_FINISHED_VERIFY_FAILED;
    }
    (void)noxtls_copy_u8(ctx->previous_client_verify_data, (size_t)((size_t)12), &finished_msg[4], (size_t)((size_t)12));
    (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] recv_finished_client: verify_data match\n");
    /* Include verified client Finished in transcript before computing server Finished. */
#if NOXTLS_FEATURE_DTLS
    if(tls12_is_dtls(ctx) != 0) {
        (void)tls12_transcript_add_seq(ctx, finished_msg, finished_len, dtls_finished_seq);
        tls12_dtls_peer_finished_done(ctx, dtls_finished_seq);
    } else
#endif
    {
        (void)tls12_transcript_update(ctx, finished_msg, finished_len);
    }
    if(own_decrypted != 0) {
        (void)noxtls_free(decrypted);
    }

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief TLS 1.2 Server: Send Change Cipher Spec
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_send_change_cipher_spec_server(tls12_context_t *ctx)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    
    if(ctx->base.base.role != TLS_ROLE_SERVER) {
        return NOXTLS_RETURN_FAILED;
    }
    
    rc = tls12_send_ccs_record(ctx);
    return rc;
}

/**
 * @brief TLS 1.2 Server: Send Finished
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_send_finished_server(tls12_context_t *ctx)
{
    uint8_t finished[TLS_MAX_SECRET_LEN];
    uint32_t offset = 0U;
    
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    
    if(ctx->base.base.role != TLS_ROLE_SERVER) {
        return NOXTLS_RETURN_FAILED;
    }
    
    /* Build Finished noxtls_message */
    finished[offset] = TLS_HANDSHAKE_FINISHED;
    offset += 1U;
    finished[offset] = 0x00U; /* Length (3 bytes) */
    offset += 1U;
    finished[offset] = 0x00U;
    offset += 1U;
    finished[offset] = (uint8_t)TLS_FINISHED_VERIFY_DATA_LEN_12; /* verify_data length */
    offset += 1U;
    
    /* Determine hash algorithm based on cipher suite */
    noxtls_hash_algos_t hash_algo = tls12_get_prf_hash(ctx->cipher_suite);
    
    /* Compute verify_data using PRF */
    /* verify_data = PRF(master_secret, "server finished", Hash(handshake_messages))[0..11] */
    if(tls12_compute_finished_verify_data(ctx, s_tls12_label_server_finished, (uint32_t)(sizeof(s_tls12_label_server_finished) - 1U), &finished[offset], hash_algo) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    /* Save for RFC 5746 renegotiation_info in next handshake */
    (void)noxtls_copy_u8(ctx->previous_server_verify_data, (size_t)((size_t)12), &finished[offset], (size_t)((size_t)12));
    ctx->previous_verify_data_len = 12U;
    offset += 12U;
#if NOXTLS_FEATURE_DTLS
    if(tls12_is_dtls(ctx) != 0) {
        return tls12_dtls_send_finished(ctx, finished, offset);
    }
#endif

    /*
     * Finished follows ChangeCipherSpec and is always protected under the new write keys
     * (RFC 5246 7.4.9). There is no plaintext fallback.
     */
    /* Encrypt the Finished noxtls_message in the record TX buffer and send it */
    noxtls_return_t rc = tls12_seal_and_send(ctx, TLS_RECORD_HANDSHAKE, finished, offset);
    if(rc == NOXTLS_RETURN_SUCCESS) {
        /* Encrypt path already advances write sequence internally. */
        (void)tls12_transcript_update(ctx, finished, offset);
    }
    return rc;
}

/**
 * @brief Send the new session ticket
 * @internal
 *
 * @param[in] ctx The context.
 * @return The return value.
 */
static noxtls_return_t tls12_send_new_session_ticket(tls12_context_t *ctx)
{
#if !NOXTLS_TLS12_SERVER_STATE
    /* No ticket support: the session_ticket extension was not echoed, no ticket is sent. */
    (void)ctx;
    return NOXTLS_RETURN_SUCCESS;
#else
#if NOXTLS_FEATURE_TLS_STATELESS_TICKETS
    uint8_t msg[4U +4U +2U +NOXTLS_TLS_STATELESS_TICKET_LEN];
    uint8_t ticket[NOXTLS_TLS_STATELESS_TICKET_LEN] = {0U};
#else
    uint8_t msg[4U +4U +2U +TLS12_SERVER_TICKET_LEN];
    uint8_t ticket[TLS12_SERVER_TICKET_LEN] = {0U};
#endif
    uint16_t ticket_len = TLS12_SERVER_TICKET_LEN;
    uint32_t payload_len = 0U;
    uint32_t lifetime_hint = TLS12_TICKET_LIFETIME_HINT;
    int stateless = 0;
    drbg_state_t drbg_state;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->base.base.role != TLS_ROLE_SERVER) {
        return NOXTLS_RETURN_FAILED;
    }
    if(tls12_ecjpake_is_negotiated(ctx) != 0) {
        /* The session_ticket extension is not echoed for EC-JPAKE: no ticket. */
        return NOXTLS_RETURN_SUCCESS;
    }
#if NOXTLS_FEATURE_TLS12_PSK
    if(tls12_psk_negotiated(ctx) != TLS12_PSK_KX_NONE) {
        return NOXTLS_RETURN_SUCCESS;
    }
#endif
    if(tls12_server_can_issue_tickets() == 0) {
        return NOXTLS_RETURN_SUCCESS;
    }

#if NOXTLS_FEATURE_TLS_STATELESS_TICKETS
    {
        noxtls_tls_server_state_t state;

        tls12_server_state_fill(ctx, &state, lifetime_hint);
        /* Without a clock a sealed ticket could never expire: use the stored form then. */
        if(state.issued_at >= 0) {
            if(noxtls_tls_ticket_seal(&state, ticket) == NOXTLS_RETURN_SUCCESS) {
                ticket_len = (uint16_t)NOXTLS_TLS_STATELESS_TICKET_LEN;
                stateless = 1;
            }
        }
        noxtls_secure_zero(&state, sizeof(state));
    }
#endif
    if(stateless == 0) {
        rc = drbg_instantiate(&drbg_state, DRBG_AES256, NULL, 0, NULL, 0, NULL, 0U);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = drbg_generate(&drbg_state, ticket, (uint32_t)ticket_len * 8U, NULL, 0U);
        }
        (void)noxtls_drbg_uninstantiate(&drbg_state);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return NOXTLS_RETURN_FAILED;
        }
    }
    payload_len = (uint32_t)(4U + 2U + (uint32_t)ticket_len);

    msg[0] = TLS_HANDSHAKE_NEW_SESSION_TICKET;
    msg[1] = (uint8_t)((((uint32_t)payload_len) >> 16U) & 0xFFU);
    msg[2] = (uint8_t)((((uint32_t)payload_len) >> 8U) & 0xFFU);
    msg[3] = (uint8_t)(payload_len & 0xFFU);
    msg[4] = (uint8_t)((((uint32_t)(lifetime_hint) >> 24U)) & 0xFFU);
    msg[5] = (uint8_t)((((uint32_t)lifetime_hint) >> 16U) & 0xFFU);
    msg[6] = (uint8_t)((((uint32_t)lifetime_hint) >> 8U) & 0xFFU);
    msg[7] = (uint8_t)(lifetime_hint & 0xFFU);
    msg[8] = (uint8_t)(((uint32_t)ticket_len) >> 8U);
    msg[9] = (uint8_t)(ticket_len & 0xFFU);
    (void)noxtls_copy_u8(&msg[10], (size_t)((size_t)ticket_len), ticket, (size_t)((size_t)ticket_len));
    (void)tls12_identity_set(&ctx->next_session_identity, &ctx->next_session_identity_len, ticket, ticket_len);

#if NOXTLS_FEATURE_TLS_SESSION_CACHE_CALLBACKS
    if(stateless == 0) {
        if(noxtls_tls_cache_active() != 0) {
            noxtls_tls_server_state_t state;

            tls12_server_state_fill(ctx, &state, lifetime_hint);
            noxtls_tls_cache_put(NOXTLS_TLS_CACHE_TLS12_TICKET, ticket, ticket_len, &state);
            noxtls_secure_zero(&state, sizeof(state));
            stateless = 1; /* Stored by the application: not in the built-in table. */
        }
    }
#endif
#if TLS12_TICKET_CACHE_SIZE > 0U
    if(stateless == 0) {
        uint8_t binding[32];
        uint16_t sni_sl = 0U;
        const uint8_t *sni = tls12_client_sni(ctx, &sni_sl);
        tls12_server_binding(ctx, binding);
        tls12_ticket_cache_store(ticket, ticket_len, ctx->master_secret, ctx->cipher_suite,
                                 ctx->negotiated_alpn, ctx->negotiated_alpn_len, lifetime_hint,
                                 ctx->extended_master_secret_negotiated,
                                 sni, sni_sl, binding);
    }
#endif

    (void)tls12_transcript_add_tx(ctx, msg, 4U + payload_len);
    rc = tls12_send_handshake_record(ctx, msg, 4U + payload_len);
    return rc;
#endif
}

/**
 * @brief ASCII fold lowercase.
 * @internal
 *
 * @param[in] c The c value.
 * @return The return value.
 */
static uint8_t tls12_sni_ascii_fold_lc(uint8_t c)
{
    if((c >= (uint8_t)'A') && (c <= (uint8_t)'Z')) {
        return (uint8_t)(c + 32U);
    }
    return c;
}

/**
 * @brief Check if the SNI is equal to the expected DNS name case-insensitively.
 * @internal
 *
 * @param[in] expect The expected value.
 * @param[in] client The client value.
 * @param[in] client_len The client length value.
 * @return The return value.
 */
static int tls12_sni_eq_dns_case_insensitive(const uint8_t *expect, const uint8_t *client, uint16_t client_len)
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
        if(tls12_sni_ascii_fold_lc((uint8_t)expect[i]) != tls12_sni_ascii_fold_lc((uint8_t)client[i])) {
            return 0;
        }
    }
    return 1;
}

/**
 * @brief Check if the SNI is unrecognized
 * @internal
 *
 * @param[in] ctx The context.
 * @return The return value.
 */
static noxtls_return_t tls12_server_maybe_alert_unrecognized_sni(tls12_context_t *ctx)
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
    if((ctx->client_extensions.sni == NULL) ||
       (ctx->client_extensions.sni->hostname == NULL) ||
       (ctx->client_extensions.sni->name_len == 0U)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if(tls12_sni_eq_dns_case_insensitive(exp,
                                         ctx->client_extensions.sni->hostname,
                                         ctx->client_extensions.sni->name_len) != 0) {
        return NOXTLS_RETURN_SUCCESS;
    }
    {
        uint8_t lvl = (uint8_t)((ctx->server_expect_sni_fatal != 0U) ? TLS_ALERT_LEVEL_FATAL : TLS_ALERT_LEVEL_WARNING);
        noxtls_return_t arc = noxtls_tls12_send_alert_internal(ctx, lvl, TLS_ALERT_UNRECOGNIZED_NAME);
        if(arc != NOXTLS_RETURN_SUCCESS) {
            return arc;
        }
        if(ctx->server_expect_sni_fatal != 0U) {
            return NOXTLS_RETURN_TLS_ERROR;
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Server: arm 1/n-1 style first application record split for TLS 1.0 legacy ClientHello on TLS 1.2 (tlsfuzzer downgrade).
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 */
static void tls12_server_arm_beast_split_if_needed(tls12_context_t *ctx)
{
    if(ctx == NULL) {
        return;
    }
    if((ctx->base.base.role == TLS_ROLE_SERVER) &&
       (ctx->client_hello_version == TLS_VERSION_1_0) &&
       (ctx->base.base.version == TLS_VERSION_1_2)) {
        ctx->tls12_beast_split_first_appdata = 1U;
    } else {
        ctx->tls12_beast_split_first_appdata = 0U;
    }
}

/**
 * @brief 1 when the handshake asks the client for a certificate. A PSK suite has none (RFC 4279): one is negotiated with client authentication configured only when the pre-shared key satisfies it.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_server_wants_client_cert(const tls12_context_t *ctx)
{
    int wanted = (ctx->request_client_auth != 0U) ? 1 : 0;

#if NOXTLS_FEATURE_TLS12_PSK
    if(tls12_psk_negotiated(ctx) != TLS12_PSK_KX_NONE) {
        wanted = 0;
    }
#endif
    return wanted;
}

/**
 * @brief 1 when @p rc only says that the peer's message has not arrived yet (non-blocking transport or DTLS timeout): nothing failed, so no alert may be sent.
 * @internal
 *
 * @param[in] rc Rc.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_rc_is_waiting(noxtls_return_t rc)
{
    return ((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE) ||
            (rc == NOXTLS_RETURN_TIMEOUT)) ? 1 : 0;
}

/**
 * @brief Send the fatal alert for a rejected client CertificateVerify (RFC 5246 7.2.2).
 * @internal
 *
 * Shared by the blocking and the caller-polled accept paths; would-block results are not
 * failures and send nothing.
 *
 * @param[in] ctx TLS 1.2 server context.
 * @param[in] rc Result of tls12_recv_client_certificate_verify().
 */
static void tls12_client_cv_failure_alert(tls12_context_t *ctx, noxtls_return_t rc)
{
    uint8_t alert_desc = TLS_ALERT_DECODE_ERROR;

    if((rc == NOXTLS_RETURN_SUCCESS) || (tls12_rc_is_waiting(rc) != 0) ||
       (tls12_handshake_is_over(ctx) != 0)) {
        return;
    }
    if((rc == NOXTLS_RETURN_TLS_ERROR) || (rc == NOXTLS_RETURN_BAD_DATA)) {
        /* CCS/Finished (or other) while awaiting CertificateVerify. */
        alert_desc = TLS_ALERT_UNEXPECTED_MESSAGE;
    } else if(rc == NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR) {
        alert_desc = TLS_ALERT_DECODE_ERROR;
    } else if(rc == NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER) {
        alert_desc = TLS_ALERT_ILLEGAL_PARAMETER;
    } else if((rc == NOXTLS_RETURN_FAILED) || (rc == NOXTLS_RETURN_NOT_SUPPORTED)) {
        /* Signature verification failure or unsupported scheme. */
        alert_desc = TLS_ALERT_DECRYPT_ERROR;
    } else {
        /* MISRA 15.7: no remaining alternative */
    }
    (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, alert_desc);
}

/*
 * The fatal alerts for a rejected client flight, shared by the blocking and the caller-polled
 * accept paths. A message that has not arrived yet is not a failure and sends nothing.
 */
/**
 * @brief Handle TLS 1.2 client certificate failure alert.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] rc Rc.
 * @param[in] cert_alert Certificate alert.
 */
static void tls12_client_certificate_failure_alert(tls12_context_t *ctx, noxtls_return_t rc, uint8_t cert_alert)
{
    uint8_t alert_desc = TLS_ALERT_DECODE_ERROR;

    if((rc == NOXTLS_RETURN_SUCCESS) || (tls12_rc_is_waiting(rc) != 0) ||
       (tls12_handshake_is_over(ctx) != 0)) {
        return;
    }
    if(cert_alert != 0U) {
        alert_desc = cert_alert; /* the certificate parsed but did not verify */
    } else if((rc == NOXTLS_RETURN_FAILED) || (rc == NOXTLS_RETURN_TLS_ERROR)) {
        /* Malformed DER or structurally invalid certificate payload. */
        alert_desc = TLS_ALERT_BAD_CERTIFICATE;
    } else if(rc == NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER) {
        alert_desc = TLS_ALERT_ILLEGAL_PARAMETER;
    } else {
        /* MISRA 15.7: decode_error */
    }
    (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, alert_desc);
}

/* RFC 5246: a malformed or interleaved ClientKeyExchange leads to a fatal alert. */
/**
 * @brief Handle TLS 1.2 client kx failure alert.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] rc Rc.
 */
static void tls12_client_kx_failure_alert(tls12_context_t *ctx, noxtls_return_t rc)
{
    uint8_t alert_desc = TLS_ALERT_BAD_RECORD_MAC;

    if((rc == NOXTLS_RETURN_SUCCESS) || (tls12_rc_is_waiting(rc) != 0) || NOXTLS_ASYNC_PENDING(rc) ||
       (tls12_handshake_is_over(ctx) != 0)) {
        return;
    }
#if NOXTLS_FEATURE_TLS12_PSK
    if(tls12_psk_alert(ctx) != 0U) {
        return; /* already sent */
    }
#endif
    if(rc == NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR) {
        alert_desc = TLS_ALERT_DECODE_ERROR;
    } else if(rc == NOXTLS_RETURN_TLS_ALERT_ILLEGAL_PARAMETER) {
        alert_desc = TLS_ALERT_ILLEGAL_PARAMETER;
    } else if((rc == NOXTLS_RETURN_BAD_DATA) || (rc == NOXTLS_RETURN_FAILED)) {
        alert_desc = TLS_ALERT_UNEXPECTED_MESSAGE;
    } else {
        /* MISRA 15.7: bad_record_mac */
    }
    (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, alert_desc);
}

/**
 * @brief Handle TLS 1.2 client ChangeCipherSpec failure alert.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] rc Rc.
 */
static void tls12_client_ccs_failure_alert(tls12_context_t *ctx, noxtls_return_t rc)
{
    if((rc == NOXTLS_RETURN_SUCCESS) || (tls12_rc_is_waiting(rc) != 0) ||
       (tls12_handshake_is_over(ctx) != 0)) {
        return;
    }
    (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL,
        (rc == NOXTLS_RETURN_BAD_DATA) ? (uint8_t)TLS_ALERT_UNEXPECTED_MESSAGE : (uint8_t)TLS_ALERT_BAD_RECORD_MAC);
}

/*
 * The server has not sent its ChangeCipherSpec yet, so the alert goes out in the current write
 * state. tlsfuzzer (test_fuzzed_finished) expects decrypt_error when the record decrypts but
 * verify_data is wrong (RFC 5246 interop practice).
 */
/**
 * @brief Handle TLS 1.2 client finished failure alert.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] rc Rc.
 */
static void tls12_client_finished_failure_alert(tls12_context_t *ctx, noxtls_return_t rc)
{
    uint8_t alert_desc = TLS_ALERT_BAD_RECORD_MAC;

    if((rc == NOXTLS_RETURN_SUCCESS) || (tls12_rc_is_waiting(rc) != 0) ||
       (tls12_handshake_is_over(ctx) != 0)) {
        return;
    }
    if(rc == NOXTLS_RETURN_TLS_FINISHED_VERIFY_FAILED) {
        alert_desc = TLS_ALERT_DECRYPT_ERROR;
    } else if(rc == NOXTLS_RETURN_BAD_DATA) {
        alert_desc = TLS_ALERT_UNEXPECTED_MESSAGE;
    } else {
        /* MISRA 15.7: bad_record_mac */
    }
    (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, alert_desc);
}

/**
 * @brief Copies of the old and new traffic keys held while a renegotiation switches keys.
 * @internal
 *
 * Sizes match the tls12_context_t key fields.
 */
typedef struct
{
    uint8_t old_server_write_key[32];
    uint8_t old_server_write_iv[16];
    uint8_t old_server_write_mac_key[64];
    uint8_t old_client_write_key[32];
    uint8_t old_client_write_iv[16];
    uint8_t old_client_write_mac_key[64];
    uint8_t new_server_write_key[32];
    uint8_t new_server_write_iv[16];
    uint8_t new_server_write_mac_key[64];
    uint8_t new_client_write_key[32];
    uint8_t new_client_write_iv[16];
    uint8_t new_client_write_mac_key[64];
} tls12_reneg_key_copies_t;

static noxtls_return_t tls12_accept_blocking(tls12_context_t *ctx, tls12_reneg_key_copies_t *keys);

/**
 * @brief TLS 1.2 Server: Accept connection
 *
 * The renegotiation key copies live in one structure that is wiped on every exit.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_accept(tls12_context_t *ctx)
{
    tls12_reneg_key_copies_t keys;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

#if NOXTLS_FEATURE_ASYNC_PRIVATE_KEY
    if((ctx != NULL) && (ctx->async_blocking != 0U) && (ctx->base.base.state == TLS_STATE_HANDSHAKING) &&
       (ctx->server_handshake_step != (uint8_t)TLS12_SERVER_POLL_NONE)) {
        return noxtls_tls12_accept_poll(ctx);
    }
    if(ctx != NULL) {
        tls12_async_reset(ctx);
    }
#endif
    noxtls_secure_zero(&keys, sizeof(keys));
    rc = tls12_accept_blocking(ctx, &keys);
    noxtls_secure_zero(&keys, sizeof(keys));
    if((ctx != NULL) && (rc != NOXTLS_RETURN_SUCCESS) &&
       (rc != NOXTLS_RETURN_WANT_READ) && (rc != NOXTLS_RETURN_WANT_WRITE) && !NOXTLS_ASYNC_PENDING(rc)) {
        tls12_pending_clear(ctx);
    }
    return rc;
}

/**
 * @brief Blocking TLS 1.2 server handshake (initial or renegotiation).
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 server context.
 * @param[out] keys Scratch for the renegotiation key switch; the caller wipes it.
 * @return NOXTLS_RETURN_SUCCESS or an error code.
 */
static noxtls_return_t tls12_accept_blocking(tls12_context_t *ctx, tls12_reneg_key_copies_t *keys)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    tls12_dtls_wait_t dtls_wait;
    int client_cert_present = 0;
    uint8_t cert_alert = 0U;
    int reneg_key_stage = 0;
    
    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    
    if(ctx->base.base.role != TLS_ROLE_SERVER) {
        return NOXTLS_RETURN_FAILED;
    }
    
    ctx->base.base.state = TLS_STATE_HANDSHAKING;
    NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_START);
    
    /* Receive Client Hello */
    NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_ACCEPT_RECV_CH);
    do {
#if NOXTLS_FEATURE_DTLS
        uint64_t rx_before = ctx->base.bytes_received;
#endif
        rc = noxtls_tls12_recv_client_hello(ctx);
#if NOXTLS_FEATURE_DTLS
        /*
         * DTLS: keep waiting only after a datagram was processed (a cookie-less ClientHello
         * answered with HelloVerifyRequest, or a discarded record). An idle receive returns
         * NOXTLS_RETURN_TIMEOUT to the caller, as noxtls_tls13_accept() does; nothing is lost,
         * since the server keeps no state before a cookie-bearing ClientHello.
         */
        if((tls12_is_dtls(ctx) != 0) && (rc == NOXTLS_RETURN_TIMEOUT) &&
           (ctx->base.bytes_received != rx_before)) {
            continue;
        }
#endif
        if(rc != NOXTLS_RETURN_SUCCESS) {
            NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_ACCEPT_RECV_CH, rc);
            return rc;
        }
        break;
    /* cppcheck-suppress duplicateExpression ; MISRA C:2025 Rule 14.3 infinite-loop idiom */
    } while(1U == 1U);
    NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_ACCEPT_RECV_CH, rc);
    
    rc = tls12_server_maybe_alert_unrecognized_sni(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    /* Send Server Hello */
    NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_ACCEPT_SEND_SH);
    rc = noxtls_tls12_send_server_hello(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_ACCEPT_SEND_SH, rc);
        return rc;
    }
    NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_ACCEPT_SEND_SH, rc);
    
    if(ctx->session_resume != 0U) {
        NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_KEY_SCHEDULE);
        rc = tls12_derive_keys(ctx);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_KEY_SCHEDULE, rc);
            return rc;
        }
        NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_KEY_SCHEDULE, rc);

        NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_ACCEPT_SEND_FINISHED);
        {
            tls_extension_t *ext_st = NULL;
            if((noxtls_tls_find_extension(&ctx->client_extensions, TLS_EXTENSION_SESSION_TICKET, &ext_st) == NOXTLS_RETURN_SUCCESS) &&
               (ext_st != NULL)) {
                rc = tls12_send_new_session_ticket(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_ACCEPT_SEND_FINISHED, rc);
                    return rc;
                }
            }
        }
        rc = noxtls_tls12_send_change_cipher_spec_server(ctx);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_ACCEPT_SEND_FINISHED, rc);
            return rc;
        }
        rc = noxtls_tls12_send_finished_server(ctx);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_ACCEPT_SEND_FINISHED, rc);
            return rc;
        }
        NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_ACCEPT_SEND_FINISHED, rc);

        NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_ACCEPT_RECV_FINISHED);
        tls12_dtls_wait_begin(ctx, &dtls_wait);
        do {
            rc = noxtls_tls12_recv_change_cipher_spec_client(ctx);
        } while(tls12_dtls_wait_again(ctx, &dtls_wait, rc) != 0);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_ACCEPT_RECV_FINISHED, rc);
            tls12_client_ccs_failure_alert(ctx, rc);
            return rc;
        }
        tls12_dtls_wait_begin(ctx, &dtls_wait);
        do {
            rc = noxtls_tls12_recv_finished_client(ctx);
        } while(tls12_dtls_wait_again(ctx, &dtls_wait, rc) != 0);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_ACCEPT_RECV_FINISHED, rc);
            tls12_client_finished_failure_alert(ctx, rc);
            return rc;
        }
        NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_ACCEPT_RECV_FINISHED, rc);

        tls12_server_cache_session(ctx);
        tls12_server_arm_beast_split_if_needed(ctx);
        ctx->base.base.state = TLS_STATE_CONNECTED;
        tls12_handshake_done_release(ctx);
#if NOXTLS_FEATURE_DTLS
        noxtls_dtls_mark_validated(&ctx->base);
#endif
        NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_CONNECTED);
        return NOXTLS_RETURN_SUCCESS;
    }

    /* Send Certificate */
    NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_ACCEPT_SEND_CERT);
    rc = noxtls_tls12_send_certificate(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_ACCEPT_SEND_CERT, rc);
        return rc;
    }
    NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_ACCEPT_SEND_CERT, rc);
    
    /* Send Server Key Exchange (if needed for selected cipher suite) */
    rc = noxtls_tls12_send_server_key_exchange(ctx);
#if NOXTLS_FEATURE_ASYNC_PRIVATE_KEY
    if(rc == NOXTLS_RETURN_WANT_ASYNC) {
        return tls12_async_suspend(ctx, &ctx->server_handshake_step,
                                   (uint8_t)TLS12_SERVER_POLL_SEND_SERVER_KEY_EXCHANGE);
    }
#endif
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    if(tls12_server_wants_client_cert(ctx) != 0) {
        rc = noxtls_tls12_send_certificate_request(ctx);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
    }
    
    /* Send Server Hello Done */
    rc = noxtls_tls12_send_server_hello_done(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }

    if(tls12_server_wants_client_cert(ctx) != 0) {
        tls12_dtls_wait_begin(ctx, &dtls_wait);
        do {
            rc = tls12_recv_client_certificate(ctx, &client_cert_present, &cert_alert);
        } while(tls12_dtls_wait_again(ctx, &dtls_wait, rc) != 0);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            tls12_client_certificate_failure_alert(ctx, rc, cert_alert);
            return rc;
        }
        if((ctx->require_client_auth != 0U) && (client_cert_present == 0)) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL,
                                                   TLS_ALERT_CERTIFICATE_REQUIRED);
            return NOXTLS_RETURN_CERT_REQUIRED;
        }
    }
    
    /* Receive Client Key Exchange */
    tls12_dtls_wait_begin(ctx, &dtls_wait);
    do {
        rc = noxtls_tls12_recv_client_key_exchange(ctx);
    } while(tls12_dtls_wait_again(ctx, &dtls_wait, rc) != 0);
#if NOXTLS_FEATURE_ASYNC_PRIVATE_KEY
    if(rc == NOXTLS_RETURN_WANT_ASYNC) {
        ctx->handshake_client_cert_present = (uint8_t)((client_cert_present != 0) ? 1 : 0);
        return tls12_async_suspend(ctx, &ctx->server_handshake_step,
                                   (uint8_t)TLS12_SERVER_POLL_RECV_CLIENT_KEY_EXCHANGE);
    }
#endif
    if(rc != NOXTLS_RETURN_SUCCESS) {
        tls12_client_kx_failure_alert(ctx, rc);
        return rc;
    }

    if(ctx->renegotiation_in_progress != 0U) {
        (void)noxtls_copy_u8(keys->old_server_write_key, (size_t)(sizeof(keys->old_server_write_key)), ctx->server_write_key, (size_t)(sizeof(keys->old_server_write_key)));
        (void)noxtls_copy_u8(keys->old_server_write_iv, (size_t)(sizeof(keys->old_server_write_iv)), ctx->server_write_iv, (size_t)(sizeof(keys->old_server_write_iv)));
        (void)noxtls_copy_u8(keys->old_server_write_mac_key, (size_t)(sizeof(keys->old_server_write_mac_key)), ctx->server_write_mac_key, (size_t)(sizeof(keys->old_server_write_mac_key)));
        (void)noxtls_copy_u8(keys->old_client_write_key, (size_t)(sizeof(keys->old_client_write_key)), ctx->client_write_key, (size_t)(sizeof(keys->old_client_write_key)));
        (void)noxtls_copy_u8(keys->old_client_write_iv, (size_t)(sizeof(keys->old_client_write_iv)), ctx->client_write_iv, (size_t)(sizeof(keys->old_client_write_iv)));
        (void)noxtls_copy_u8(keys->old_client_write_mac_key, (size_t)(sizeof(keys->old_client_write_mac_key)), ctx->client_write_mac_key, (size_t)(sizeof(keys->old_client_write_mac_key)));
        reneg_key_stage = 1;
    }
    
    /* Compute master secret from premaster secret */
    NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_KEY_SCHEDULE);
    if(ctx->dhe_ctx != NULL) {
        tls_dhe_context_t *dhe_ctx = (tls_dhe_context_t*)ctx->dhe_ctx;
        rc = tls12_compute_master_secret(ctx, dhe_ctx->premaster_secret, dhe_ctx->premaster_secret_len);
    } else {
        rc = tls12_compute_master_secret(ctx, ctx->premaster_secret, ctx->premaster_secret_len);
    }
    if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_KEY_SCHEDULE, rc);
        return rc;
    }
    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_KEYSCHED, NOXSIGHT_SEVERITY_DEBUG,
                    NOXTLS_EVT_KEY_SCHEDULE_STAGE, 1U, ctx->cipher_suite);
    
    /* Derive keys from master secret */
    rc = tls12_derive_keys(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_KEY_SCHEDULE, rc);
        return rc;
    }
    if(reneg_key_stage != 0) {
        (void)noxtls_copy_u8(keys->new_server_write_key, (size_t)(sizeof(keys->new_server_write_key)), ctx->server_write_key, (size_t)(sizeof(keys->new_server_write_key)));
        (void)noxtls_copy_u8(keys->new_server_write_iv, (size_t)(sizeof(keys->new_server_write_iv)), ctx->server_write_iv, (size_t)(sizeof(keys->new_server_write_iv)));
        (void)noxtls_copy_u8(keys->new_server_write_mac_key, (size_t)(sizeof(keys->new_server_write_mac_key)), ctx->server_write_mac_key, (size_t)(sizeof(keys->new_server_write_mac_key)));
        (void)noxtls_copy_u8(keys->new_client_write_key, (size_t)(sizeof(keys->new_client_write_key)), ctx->client_write_key, (size_t)(sizeof(keys->new_client_write_key)));
        (void)noxtls_copy_u8(keys->new_client_write_iv, (size_t)(sizeof(keys->new_client_write_iv)), ctx->client_write_iv, (size_t)(sizeof(keys->new_client_write_iv)));
        (void)noxtls_copy_u8(keys->new_client_write_mac_key, (size_t)(sizeof(keys->new_client_write_mac_key)), ctx->client_write_mac_key, (size_t)(sizeof(keys->new_client_write_mac_key)));
        /*
         * During renegotiation, keep decrypting peer pre-CCS handshake
         * messages with old keys. We'll switch to new client keys after
         * receiving peer CCS, and to new server keys after sending ours.
         */
        (void)noxtls_copy_u8(ctx->server_write_key, (size_t)(sizeof(ctx->server_write_key)), keys->old_server_write_key, (size_t)(sizeof(ctx->server_write_key)));
        (void)noxtls_copy_u8(ctx->server_write_iv, (size_t)(sizeof(ctx->server_write_iv)), keys->old_server_write_iv, (size_t)(sizeof(ctx->server_write_iv)));
        (void)noxtls_copy_u8(ctx->server_write_mac_key, (size_t)(sizeof(ctx->server_write_mac_key)), keys->old_server_write_mac_key, (size_t)(sizeof(ctx->server_write_mac_key)));
        (void)noxtls_copy_u8(ctx->client_write_key, (size_t)(sizeof(ctx->client_write_key)), keys->old_client_write_key, (size_t)(sizeof(ctx->client_write_key)));
        (void)noxtls_copy_u8(ctx->client_write_iv, (size_t)(sizeof(ctx->client_write_iv)), keys->old_client_write_iv, (size_t)(sizeof(ctx->client_write_iv)));
        (void)noxtls_copy_u8(ctx->client_write_mac_key, (size_t)(sizeof(ctx->client_write_mac_key)), keys->old_client_write_mac_key, (size_t)(sizeof(ctx->client_write_mac_key)));
    } else {
         /* MISRA 15.7: no remaining alternative */
     }
    NOXTLS_NS_EVENT(ctx, NOXTLS_NS_MOD_KEYSCHED, NOXSIGHT_SEVERITY_DEBUG,
                    NOXTLS_EVT_KEY_SCHEDULE_STAGE, 2U, ctx->cipher_suite);
    NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_KEY_SCHEDULE, rc);

    if((tls12_server_wants_client_cert(ctx) != 0) && (client_cert_present != 0)) {
        tls12_dtls_wait_begin(ctx, &dtls_wait);
        do {
            rc = tls12_recv_client_certificate_verify(ctx);
        } while(tls12_dtls_wait_again(ctx, &dtls_wait, rc) != 0);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            tls12_client_cv_failure_alert(ctx, rc);
            return rc;
        }
    }
    
    /* Receive Change Cipher Spec */
    NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_ACCEPT_RECV_FINISHED);
    tls12_dtls_wait_begin(ctx, &dtls_wait);
    do {
        rc = noxtls_tls12_recv_change_cipher_spec_client(ctx);
    } while(tls12_dtls_wait_again(ctx, &dtls_wait, rc) != 0);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_ACCEPT_RECV_FINISHED, rc);
        tls12_client_ccs_failure_alert(ctx, rc);
        return rc;
    }
    if(reneg_key_stage != 0) {
        (void)noxtls_copy_u8(ctx->client_write_key, (size_t)(sizeof(ctx->client_write_key)), keys->new_client_write_key, (size_t)(sizeof(ctx->client_write_key)));
        (void)noxtls_copy_u8(ctx->client_write_iv, (size_t)(sizeof(ctx->client_write_iv)), keys->new_client_write_iv, (size_t)(sizeof(ctx->client_write_iv)));
        (void)noxtls_copy_u8(ctx->client_write_mac_key, (size_t)(sizeof(ctx->client_write_mac_key)), keys->new_client_write_mac_key, (size_t)(sizeof(ctx->client_write_mac_key)));
    }
    
    /* Receive Finished */
    tls12_dtls_wait_begin(ctx, &dtls_wait);
    do {
        rc = noxtls_tls12_recv_finished_client(ctx);
    } while(tls12_dtls_wait_again(ctx, &dtls_wait, rc) != 0);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_ACCEPT_RECV_FINISHED, rc);
        tls12_client_finished_failure_alert(ctx, rc);
        return rc;
    }
    NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_ACCEPT_RECV_FINISHED, rc);
    
    /* Send Change Cipher Spec */
    NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_ACCEPT_SEND_FINISHED);
    {
        tls_extension_t *ext_st = NULL;
        if((noxtls_tls_find_extension(&ctx->client_extensions, TLS_EXTENSION_SESSION_TICKET, &ext_st) == NOXTLS_RETURN_SUCCESS) &&
           (ext_st != NULL)) {
            rc = tls12_send_new_session_ticket(ctx);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_ACCEPT_SEND_FINISHED, rc);
                return rc;
            }
        }
    }
    rc = noxtls_tls12_send_change_cipher_spec_server(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_ACCEPT_SEND_FINISHED, rc);
        return rc;
    }
    if(reneg_key_stage != 0) {
        (void)noxtls_copy_u8(ctx->server_write_key, (size_t)(sizeof(ctx->server_write_key)), keys->new_server_write_key, (size_t)(sizeof(ctx->server_write_key)));
        (void)noxtls_copy_u8(ctx->server_write_iv, (size_t)(sizeof(ctx->server_write_iv)), keys->new_server_write_iv, (size_t)(sizeof(ctx->server_write_iv)));
        (void)noxtls_copy_u8(ctx->server_write_mac_key, (size_t)(sizeof(ctx->server_write_mac_key)), keys->new_server_write_mac_key, (size_t)(sizeof(ctx->server_write_mac_key)));
    }
    
    /* Send Finished */
    rc = noxtls_tls12_send_finished_server(ctx);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_ACCEPT_SEND_FINISHED, rc);
        return rc;
    }
    NOXTLS_STATE_EXIT(ctx, NOXTLS_STATE_ACCEPT_SEND_FINISHED, rc);
    
    if(ctx->session_resume == 0U) {
        tls12_server_cache_session(ctx);
    }

    tls12_server_arm_beast_split_if_needed(ctx);
    ctx->base.base.state = TLS_STATE_CONNECTED;
    tls12_handshake_done_release(ctx);
#if NOXTLS_FEATURE_DTLS
    noxtls_dtls_mark_validated(&ctx->base);
#endif
    NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_CONNECTED);
    
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Handle TLS 1.2 poll cache server session.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 */
static void tls12_poll_cache_server_session(tls12_context_t *ctx)
{
    tls12_server_cache_session(ctx);
}

/**
 * @brief Handle TLS 1.2 poll client offered ticket.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_poll_client_offered_ticket(tls12_context_t *ctx)
{
#if NOXTLS_TLS12_SERVER_STATE
    tls_extension_t *extension = NULL;
    return (((noxtls_tls_find_extension(&ctx->client_extensions,
                                        TLS_EXTENSION_SESSION_TICKET,
                                        &extension) == NOXTLS_RETURN_SUCCESS) &&
             (extension != NULL)) ? 1 : 0);
#else
    (void)ctx;
    return 0;
#endif
}

/**
 * @brief Advance an initial TLS 1.2 server handshake using caller-polled I/O.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_accept_poll_steps(tls12_context_t *ctx)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(ctx->base.base.role != TLS_ROLE_SERVER) {
        return NOXTLS_RETURN_FAILED;
    }
    if(((tls12_is_dtls(ctx) != 0) && (tls12_dtls_poll_allowed(ctx) == 0)) ||
       (ctx->renegotiation_in_progress != 0U)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    /* Polling again after completion (e.g. after WANT_WRITE) must not restart the handshake. */
    if((ctx->base.base.state == TLS_STATE_CONNECTED) &&
       (ctx->server_handshake_step == (uint8_t)TLS12_SERVER_POLL_NONE)) {
        return NOXTLS_RETURN_SUCCESS;
    }
    if((ctx->server_handshake_step == (uint8_t)TLS12_SERVER_POLL_NONE) || (ctx->base.base.state != TLS_STATE_HANDSHAKING)) {
        ctx->base.base.state = TLS_STATE_HANDSHAKING;
        ctx->handshake_client_cert_present = 0U;
        ctx->server_handshake_step = (uint8_t)TLS12_SERVER_POLL_RECV_CH;
#if NOXTLS_FEATURE_ASYNC_PRIVATE_KEY
        tls12_async_reset(ctx);
#endif
        NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_START);
    }

    /* cppcheck-suppress duplicateExpression ; MISRA C:2025 Rule 14.3 infinite-loop idiom */
    while(1U == 1U) {
        switch(ctx->server_handshake_step) {
            case (uint8_t)TLS12_SERVER_POLL_RECV_CH:
                rc = noxtls_tls12_recv_client_hello(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                if(ctx->renegotiation_in_progress != 0U) {
                    return NOXTLS_RETURN_NOT_SUPPORTED;
                }
                ctx->server_handshake_step = (uint8_t)TLS12_SERVER_POLL_CHECK_SNI;
                break;

            case (uint8_t)TLS12_SERVER_POLL_CHECK_SNI:
                rc = tls12_server_maybe_alert_unrecognized_sni(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                ctx->server_handshake_step = (uint8_t)TLS12_SERVER_POLL_SEND_SH;
                break;

            case (uint8_t)TLS12_SERVER_POLL_SEND_SH:
                rc = noxtls_tls12_send_server_hello(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                ctx->server_handshake_step = (uint8_t)((ctx->session_resume != 0U) ?
                    TLS12_SERVER_POLL_RESUME_DERIVE :
                    TLS12_SERVER_POLL_SEND_CERTIFICATE);
                if(noxtls_tls_has_pending_output(&ctx->base.base) != 0) {
                    return NOXTLS_RETURN_WANT_WRITE;
                }
                break;

            case (uint8_t)TLS12_SERVER_POLL_RESUME_DERIVE:
                rc = tls12_derive_keys(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                ctx->server_handshake_step = (uint8_t)TLS12_SERVER_POLL_RESUME_SEND_TICKET;
                break;

            case (uint8_t)TLS12_SERVER_POLL_RESUME_SEND_TICKET:
                if(tls12_poll_client_offered_ticket(ctx) != 0) {
                    rc = tls12_send_new_session_ticket(ctx);
                    if(rc != NOXTLS_RETURN_SUCCESS) {
                        return rc;
                    }
                }
                ctx->server_handshake_step = (uint8_t)TLS12_SERVER_POLL_RESUME_SEND_CCS;
                if(noxtls_tls_has_pending_output(&ctx->base.base) != 0) {
                    return NOXTLS_RETURN_WANT_WRITE;
                }
                break;

            case (uint8_t)TLS12_SERVER_POLL_RESUME_SEND_CCS:
                rc = noxtls_tls12_send_change_cipher_spec_server(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                ctx->server_handshake_step = (uint8_t)TLS12_SERVER_POLL_RESUME_SEND_FINISHED;
                if(noxtls_tls_has_pending_output(&ctx->base.base) != 0) {
                    return NOXTLS_RETURN_WANT_WRITE;
                }
                break;

            case (uint8_t)TLS12_SERVER_POLL_RESUME_SEND_FINISHED:
                rc = noxtls_tls12_send_finished_server(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                ctx->server_handshake_step = (uint8_t)TLS12_SERVER_POLL_RESUME_RECV_CCS;
                if(noxtls_tls_has_pending_output(&ctx->base.base) != 0) {
                    return NOXTLS_RETURN_WANT_WRITE;
                }
                break;

            case (uint8_t)TLS12_SERVER_POLL_RESUME_RECV_CCS:
                rc = noxtls_tls12_recv_change_cipher_spec_client(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    tls12_client_ccs_failure_alert(ctx, rc);
                    return rc;
                }
                ctx->server_handshake_step = (uint8_t)TLS12_SERVER_POLL_RESUME_RECV_FINISHED;
                break;

            case (uint8_t)TLS12_SERVER_POLL_RESUME_RECV_FINISHED:
                rc = noxtls_tls12_recv_finished_client(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    tls12_client_finished_failure_alert(ctx, rc);
                    return rc;
                }
                tls12_poll_cache_server_session(ctx);
                ctx->server_handshake_step = (uint8_t)TLS12_SERVER_POLL_COMPLETE;
                break;

            case (uint8_t)TLS12_SERVER_POLL_SEND_CERTIFICATE:
                rc = noxtls_tls12_send_certificate(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                ctx->server_handshake_step = (uint8_t)TLS12_SERVER_POLL_SEND_SERVER_KEY_EXCHANGE;
                if(noxtls_tls_has_pending_output(&ctx->base.base) != 0) {
                    return NOXTLS_RETURN_WANT_WRITE;
                }
                break;

            case (uint8_t)TLS12_SERVER_POLL_SEND_SERVER_KEY_EXCHANGE:
                rc = noxtls_tls12_send_server_key_exchange(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                ctx->server_handshake_step = (uint8_t)TLS12_SERVER_POLL_SEND_CERTIFICATE_REQUEST;
                if(noxtls_tls_has_pending_output(&ctx->base.base) != 0) {
                    return NOXTLS_RETURN_WANT_WRITE;
                }
                break;

            case (uint8_t)TLS12_SERVER_POLL_SEND_CERTIFICATE_REQUEST:
                if(tls12_server_wants_client_cert(ctx) != 0) {
                    rc = noxtls_tls12_send_certificate_request(ctx);
                    if(rc != NOXTLS_RETURN_SUCCESS) {
                        return rc;
                    }
                }
                ctx->server_handshake_step = (uint8_t)TLS12_SERVER_POLL_SEND_SERVER_HELLO_DONE;
                if(noxtls_tls_has_pending_output(&ctx->base.base) != 0) {
                    return NOXTLS_RETURN_WANT_WRITE;
                }
                break;

            case (uint8_t)TLS12_SERVER_POLL_SEND_SERVER_HELLO_DONE:
                rc = noxtls_tls12_send_server_hello_done(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                ctx->server_handshake_step = (uint8_t)((tls12_server_wants_client_cert(ctx) != 0) ?
                    TLS12_SERVER_POLL_RECV_CERTIFICATE :
                    TLS12_SERVER_POLL_RECV_CLIENT_KEY_EXCHANGE);
                if(noxtls_tls_has_pending_output(&ctx->base.base) != 0) {
                    return NOXTLS_RETURN_WANT_WRITE;
                }
                break;

            case (uint8_t)TLS12_SERVER_POLL_RECV_CERTIFICATE:
                {
                    int present = 0;
                    uint8_t cert_alert = 0U;
                    rc = tls12_recv_client_certificate(ctx, &present, &cert_alert);
                    if(rc != NOXTLS_RETURN_SUCCESS) {
                        tls12_client_certificate_failure_alert(ctx, rc, cert_alert);
                        return rc;
                    }
                    ctx->handshake_client_cert_present = (uint8_t)((present != 0) ? 1 : 0);
                    if((ctx->require_client_auth != 0U) && (present == 0)) {
                        (void)noxtls_tls12_send_alert_internal(ctx,
                                                    TLS_ALERT_LEVEL_FATAL,
                                                    TLS_ALERT_CERTIFICATE_REQUIRED);
                        return NOXTLS_RETURN_CERT_REQUIRED;
                    }
                }
                ctx->server_handshake_step = (uint8_t)TLS12_SERVER_POLL_RECV_CLIENT_KEY_EXCHANGE;
                break;

            case (uint8_t)TLS12_SERVER_POLL_RECV_CLIENT_KEY_EXCHANGE:
                rc = noxtls_tls12_recv_client_key_exchange(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    tls12_client_kx_failure_alert(ctx, rc);
                    return rc;
                }
                ctx->server_handshake_step = (uint8_t)TLS12_SERVER_POLL_COMPUTE_MASTER_SECRET;
                break;

            case (uint8_t)TLS12_SERVER_POLL_COMPUTE_MASTER_SECRET:
                if(ctx->dhe_ctx != NULL) {
                    tls_dhe_context_t *dhe = (tls_dhe_context_t *)ctx->dhe_ctx;
                    rc = tls12_compute_master_secret(ctx, dhe->premaster_secret,
                                                     dhe->premaster_secret_len);
                } else {
                    rc = tls12_compute_master_secret(ctx, ctx->premaster_secret,
                                                     ctx->premaster_secret_len);
                }
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                ctx->server_handshake_step = (uint8_t)TLS12_SERVER_POLL_DERIVE_KEYS;
                break;

            case (uint8_t)TLS12_SERVER_POLL_DERIVE_KEYS:
                rc = tls12_derive_keys(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                ctx->server_handshake_step = (uint8_t)TLS12_SERVER_POLL_RECV_CERTIFICATE_VERIFY;
                break;

            case (uint8_t)TLS12_SERVER_POLL_RECV_CERTIFICATE_VERIFY:
                if((tls12_server_wants_client_cert(ctx) != 0) && (ctx->handshake_client_cert_present != 0U)) {
                    rc = tls12_recv_client_certificate_verify(ctx);
                    if(rc != NOXTLS_RETURN_SUCCESS) {
                        tls12_client_cv_failure_alert(ctx, rc);
                        return rc;
                    }
                }
                ctx->server_handshake_step = (uint8_t)TLS12_SERVER_POLL_RECV_CCS;
                break;

            case (uint8_t)TLS12_SERVER_POLL_RECV_CCS:
                rc = noxtls_tls12_recv_change_cipher_spec_client(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    tls12_client_ccs_failure_alert(ctx, rc);
                    return rc;
                }
                ctx->server_handshake_step = (uint8_t)TLS12_SERVER_POLL_RECV_FINISHED;
                break;

            case (uint8_t)TLS12_SERVER_POLL_RECV_FINISHED:
                rc = noxtls_tls12_recv_finished_client(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    tls12_client_finished_failure_alert(ctx, rc);
                    return rc;
                }
                ctx->server_handshake_step = (uint8_t)TLS12_SERVER_POLL_SEND_TICKET;
                break;

            case (uint8_t)TLS12_SERVER_POLL_SEND_TICKET:
                if(tls12_poll_client_offered_ticket(ctx) != 0) {
                    rc = tls12_send_new_session_ticket(ctx);
                    if(rc != NOXTLS_RETURN_SUCCESS) {
                        return rc;
                    }
                }
                ctx->server_handshake_step = (uint8_t)TLS12_SERVER_POLL_SEND_CCS;
                if(noxtls_tls_has_pending_output(&ctx->base.base) != 0) {
                    return NOXTLS_RETURN_WANT_WRITE;
                }
                break;

            case (uint8_t)TLS12_SERVER_POLL_SEND_CCS:
                rc = noxtls_tls12_send_change_cipher_spec_server(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                ctx->server_handshake_step = (uint8_t)TLS12_SERVER_POLL_SEND_FINISHED;
                if(noxtls_tls_has_pending_output(&ctx->base.base) != 0) {
                    return NOXTLS_RETURN_WANT_WRITE;
                }
                break;

            case (uint8_t)TLS12_SERVER_POLL_SEND_FINISHED:
                rc = noxtls_tls12_send_finished_server(ctx);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                ctx->server_handshake_step = (uint8_t)TLS12_SERVER_POLL_CACHE_SESSION;
                if(noxtls_tls_has_pending_output(&ctx->base.base) != 0) {
                    return NOXTLS_RETURN_WANT_WRITE;
                }
                break;

            case (uint8_t)TLS12_SERVER_POLL_CACHE_SESSION:
                tls12_poll_cache_server_session(ctx);
                ctx->server_handshake_step = (uint8_t)TLS12_SERVER_POLL_COMPLETE;
                break;

            case (uint8_t)TLS12_SERVER_POLL_COMPLETE:
                tls12_server_arm_beast_split_if_needed(ctx);
                ctx->base.base.state = TLS_STATE_CONNECTED;
                tls12_handshake_done_release(ctx);
                ctx->server_handshake_step = (uint8_t)TLS12_SERVER_POLL_NONE;
                NOXTLS_STATE_ENTER(ctx, NOXTLS_STATE_CONNECTED);
                return NOXTLS_RETURN_SUCCESS;
                break;

            case (uint8_t)TLS12_SERVER_POLL_NONE:
            default:
                ctx->server_handshake_step = (uint8_t)TLS12_SERVER_POLL_RECV_CH;
                break;
        }
    }
}

/**
 * @brief Advance an initial TLS 1.2 (or EC-JPAKE DTLS 1.2) server handshake using caller-polled I/O.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_accept_poll(tls12_context_t *ctx)
{
    noxtls_return_t rc = tls12_accept_poll_steps(ctx);

    rc = tls12_poll_map_dtls_timeout(ctx, rc);
    if((ctx != NULL) && (rc != NOXTLS_RETURN_SUCCESS) &&
       (rc != NOXTLS_RETURN_WANT_READ) && (rc != NOXTLS_RETURN_WANT_WRITE) &&
       (rc != NOXTLS_RETURN_TIMEOUT) && !NOXTLS_ASYNC_PENDING(rc)) {
        tls12_pending_clear(ctx);
    }
    return rc;
}
#else /* !NOXTLS_FEATURE_TLS_SERVER */
/* Client-only build: the server handshake is not available. */
/**
 * @brief Accept TLS 1.2 state.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_accept(tls12_context_t *ctx)
{
    (void)ctx;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}

/**
 * @brief Advance an initial TLS 1.2 server handshake without blocking.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_accept_poll(tls12_context_t *ctx)
{
    (void)ctx;
    return NOXTLS_RETURN_NOT_SUPPORTED;
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */

/**
 * @brief TLS 1.2: Send application data
 *
 * @param[in] ctx The TLS 1.2 context
 * @param[in] data The data to send
 * @param[in] len The length of the data to send
 * @return The return value
 */
noxtls_return_t noxtls_tls12_send(tls12_context_t *ctx, const uint8_t *data, uint32_t len)
{
    uint32_t max_payload = 0U;

    if((ctx == NULL) || (data == NULL)) {
        return NOXTLS_RETURN_NULL;
    }

    max_payload = (ctx->max_record_payload > 0U) ? ctx->max_record_payload : (uint32_t)TLS_MAX_RECORD_SIZE;
#if NOXTLS_FEATURE_DTLS12_CID && NOXTLS_FEATURE_TLS12_RECORD_SIZE_LIMIT
    /* RFC 8449 Section 4 counts the content type octet of an inner plaintext, which a
     * tls12_cid record carries: leave room for it within the peer's record_size_limit. */
    if((ctx->record_size_limit_rx != 0U) && (ctx->base.cid12_negotiated != 0U) &&
       (ctx->base.peer_connection_id_len != 0U)) {
        max_payload -= 1U;
    }
#endif

    if(ctx->base.base.state != TLS_STATE_CONNECTED) {
        return NOXTLS_RETURN_FAILED;
    }

    if(len > TLS_MAX_RECORD_SIZE) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }

    /* RFC 6066: send in chunks not exceeding max_record_payload */
    uint32_t sent = 0U;
    while(sent < len) {
        uint32_t chunk = (uint32_t)(len - sent);
        if((ctx->base.base.role == TLS_ROLE_SERVER) &&
           (ctx->tls12_beast_split_first_appdata != 0U) &&
           (ctx->base.base.version == TLS_VERSION_1_2) &&
           (ctx->client_hello_version == TLS_VERSION_1_0) &&
           (sent == 0U) && (len > 1U)) {
            chunk = 1U;
        }
        /* TLS 1.0 CBC uses the previous record's last ciphertext block as IV, which the peer
         * and any observer know in advance (BEAST). 1/n-1 split of every write, both roles:
         * the first record holds one byte, so the chosen-plaintext block that follows is
         * encrypted under an IV that depends on that record's secret MAC. */
        if((ctx->base.base.version == TLS_VERSION_1_0) && (sent == 0U) && (len > 1U)) {
            chunk = 1U;
        }
        if(chunk > max_payload) {
            chunk = max_payload;
        }
        noxtls_return_t rc = tls12_seal_and_send(ctx, TLS_RECORD_APPLICATION_DATA, &data[sent], chunk);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        sent += chunk;
        if((ctx->tls12_beast_split_first_appdata != 0U) && (sent == 1U) &&
           (ctx->client_hello_version == TLS_VERSION_1_0)) {
            ctx->tls12_beast_split_first_appdata = 0U;
        }
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Send alert encrypted with negotiated keys (TLS 1.2 post-ChangeCipherSpec).
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] level Level.
 * @param[in] desc Desc.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
/* NOLINTNEXTLINE(bugprone-easily-swappable-parameters): alert uses RFC level/description tuple order. */
static noxtls_return_t tls12_send_protected_alert(tls12_context_t *ctx, uint8_t level, uint8_t desc)
{
    uint8_t plain[2];
    plain[0] = level;
    plain[1] = desc;
    if(tls12_fatal_alert_sent(ctx) != 0) {
        return NOXTLS_RETURN_SUCCESS;
    }
    noxtls_tls_note_alert_sent(&ctx->base.base, level, desc);
    return tls12_seal_and_send(ctx, TLS_RECORD_ALERT, plain, (uint32_t)sizeof(plain));
}

/**
 * @brief Handle the heartbeat record.
 * @internal
 *
 * The record is opened in place, so on return @p record_data may hold heartbeat plaintext;
 * the caller wipes it before release.
 *
 * @param[in] ctx The context value.
 * @param[in,out] record_data The protected record, opened in place.
 * @param[in] record_len The record length value.
 * @return The return value.
 */
static noxtls_return_t tls12_handle_heartbeat_record(tls12_context_t *ctx, uint8_t *record_data, uint32_t record_len)
{
    const uint8_t *heartbeat = NULL;
    uint32_t heartbeat_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }
    if(record_len == 0U) {
        /*
         * Empty records still consume one record sequence number. Keep sequence
         * state aligned even when we ignore malformed heartbeat traffic.
         */
        tls12_inc_recv_seq(ctx);
        if((ctx->heartbeat_enabled == 0U) || (ctx->heartbeat_negotiated == 0U)) {
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
        return NOXTLS_RETURN_SUCCESS;
    }
    if(record_data == NULL) {
        return NOXTLS_RETURN_BAD_DATA;
    }

    /*
     * Opened in place under the heartbeat content type only: the wire type must equal the
     * authenticated type (RFC 5246 6.2.3), so a record that fails here is fatal. The caller
     * wipes and frees the record buffer, which then holds the plaintext.
     */
    {
        uint32_t hb_off = 0U;
        rc = tls12_open_active_record(ctx, TLS_RECORD_HEARTBEAT, record_data, record_len,
                                      (uint32_t)TLS_MAX_RECORD_SIZE, &hb_off, &heartbeat_len);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            return rc;
        }
        heartbeat = &record_data[hb_off];
    }

    if((ctx->heartbeat_enabled == 0U) || (ctx->heartbeat_negotiated == 0U)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }

    {
        uint32_t max_pl = (uint32_t)((ctx->max_record_payload > 0U)
            ? (uint32_t)ctx->max_record_payload
            : (uint32_t)TLS_MAX_RECORD_SIZE);
        if(heartbeat_len > max_pl) {
            return NOXTLS_RETURN_RECORD_OVERFLOW;
        }
    }

    if(heartbeat_len < 3U) {
        return NOXTLS_RETURN_SUCCESS;
    }

    {
        uint8_t hb_type = heartbeat[0];
        uint16_t payload_len = (uint16_t)(((uint16_t)heartbeat[1] << 8U) | (uint16_t)heartbeat[2]);
        uint32_t body_len = (uint32_t)(3U + (uint32_t)payload_len);
        uint32_t min_len = (uint32_t)(body_len + TLS_HEARTBEAT_MIN_PADDING_LEN);

        /* RFC 6520: malformed messages are silently discarded. */
        if(min_len > heartbeat_len) {
            return NOXTLS_RETURN_SUCCESS;
        }

        if(hb_type == TLS_HEARTBEAT_MESSAGE_REQUEST) {
            uint32_t response_len = (uint32_t)(body_len + TLS_HEARTBEAT_MIN_PADDING_LEN);
            uint8_t *response_plain = NULL;

            response_plain = (uint8_t*)NOXTLS_MALLOC(response_len);
            if(response_plain == NULL) {
                return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
            }

            response_plain[0] = TLS_HEARTBEAT_MESSAGE_RESPONSE;
            response_plain[1] = (uint8_t)(((uint32_t)(payload_len) >> 8U));
            response_plain[2] = (uint8_t)(payload_len & 0xFFU);
            if(payload_len > 0U) {
                (void)noxtls_copy_u8(&response_plain[3U], (size_t)((size_t)payload_len), &heartbeat[3U], (size_t)((size_t)payload_len));
            }
            {
                drbg_state_t drbg_state;
                uint32_t pad_offset = (uint32_t)(3U + (uint32_t)payload_len);
                {
                    noxtls_return_t drbg_rc = drbg_instantiate(&drbg_state, DRBG_AES256, NULL, 0, NULL, 0, NULL, 0U);
                    if(drbg_rc == NOXTLS_RETURN_SUCCESS) {
                        drbg_rc = drbg_generate(&drbg_state, &response_plain[pad_offset],
                                                 TLS_HEARTBEAT_MIN_PADDING_LEN * 8U,
                                                 NULL, 0);
                    }
                    (void)noxtls_drbg_uninstantiate(&drbg_state);
                    if(drbg_rc != NOXTLS_RETURN_SUCCESS) {
                        (void)noxtls_secure_zero((&response_plain[pad_offset]), (size_t)((size_t)TLS_HEARTBEAT_MIN_PADDING_LEN));
                    }
                }
            }

            rc = tls12_seal_and_send(ctx, TLS_RECORD_HEARTBEAT, response_plain, response_len);
            noxtls_secure_zero(response_plain, (size_t)response_len);
            (void)noxtls_free(response_plain);
            return rc;
        }
    }

    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Apply the record-protection failure policy of noxtls_tls12_recv().
 * @internal
 *
 * TLS (RFC 5246 6.2.3, 7.2.2): a protected record that fails to open is a fatal
 * bad_record_mac (record_overflow for an oversized one) and the connection is closed.
 * DTLS (RFC 6347 4.1.2.7): the invalid record is discarded and the connection continues.
 *
 * @param[in,out] ctx TLS 1.2 context.
 * @param[in] rc Result of opening the record.
 * @return 1 when the caller must return @p rc, 0 when it should read the next record.
 */
static int tls12_recv_open_failed(tls12_context_t *ctx, noxtls_return_t rc)
{
    uint8_t desc = (uint8_t)TLS_ALERT_BAD_RECORD_MAC;
    if(ctx->base.base.state == TLS_STATE_CLOSED) {
        return 1; /* already alerted: an authenticated record with an empty handshake fragment */
    }
    if(tls12_is_dtls(ctx) != 0) {
        return 0;
    }
    if(rc == NOXTLS_RETURN_RECORD_OVERFLOW) {
        desc = (uint8_t)TLS_ALERT_RECORD_OVERFLOW;
    }
    (void)tls12_send_protected_alert(ctx, TLS_ALERT_LEVEL_FATAL, desc);
    ctx->base.base.state = TLS_STATE_CLOSED;
    return 1;
}

/**
 * @brief TLS 1.2: Receive application data
 *
 * @param[in] ctx The context value.
 * @param[out] data The data value.
 * @param[in,out] len The length value.
 * @return The return value.
 */
noxtls_return_t noxtls_tls12_recv(tls12_context_t *ctx, uint8_t *data, uint32_t *len)
{
    tls_record_t record;
    uint32_t out_capacity = 0U;
#if NOXTLS_FEATURE_DTLS
    uint32_t dtls_auth_discards = 0U;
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
        uint32_t take = out_capacity;
        if(take > ctx->pending_app_data_len) {
            take = ctx->pending_app_data_len;
        }
        (void)noxtls_copy_u8(data, (size_t)((size_t)take), &ctx->pending_app_data[ctx->pending_app_data_off], (size_t)((size_t)take));
        if(take < ctx->pending_app_data_len) {
            ctx->pending_app_data_off += take;
            ctx->pending_app_data_len -= take;
        } else {
            tls12_pending_clear(ctx);
        }
        *len = take;
        return NOXTLS_RETURN_SUCCESS;
    }

    /* cppcheck-suppress duplicateExpression ; MISRA C:2025 Rule 14.3 infinite-loop idiom */
    while(1U == 1U) {
        noxtls_return_t rc = tls12_recv_record(ctx, &record);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            if(rc == NOXTLS_RETURN_RECORD_OVERFLOW) {
                (void)tls12_send_protected_alert(ctx, TLS_ALERT_LEVEL_FATAL,
                                                 TLS_ALERT_RECORD_OVERFLOW);
                ctx->base.base.state = TLS_STATE_CLOSED;
            } else if((rc == NOXTLS_RETURN_BAD_DATA) && (tls12_is_dtls(ctx) == 0)) {
                /* A malformed stream record (for example an empty heartbeat) is fatal:
                 * the byte stream can no longer be trusted (RFC 5246 7.2.2). */
                (void)tls12_send_protected_alert(ctx, TLS_ALERT_LEVEL_FATAL,
                                                 TLS_ALERT_DECODE_ERROR);
                ctx->base.base.state = TLS_STATE_CLOSED;
            } else {
                /* MISRA 15.7: other errors are returned unchanged */
            }
            return rc;
        }
        if((record.length > 0U) && (record.data == NULL)) {
            return NOXTLS_RETURN_FAILED;
        }
        if(record.type == TLS_RECORD_ALERT) {
            uint8_t alert[2] = {0};
            uint32_t alert_len = 0U;
            uint32_t alert_off = 0U;
            rc = tls12_open_active_record(ctx, TLS_RECORD_ALERT, record.data, record.length,
                                          (uint32_t)sizeof(alert), &alert_off, &alert_len);
            if((rc == NOXTLS_RETURN_SUCCESS) && (alert_len > 0U)) {
                noxtls_copy_u8(alert, sizeof(alert), &record.data[alert_off], (size_t)alert_len);
            }
            (void)noxtls_free(record.data);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv: alert decrypt failed rc=%d\n", rc);
                if(tls12_recv_open_failed(ctx, rc) == 0) {
                    continue; /* DTLS: RFC 6347 4.1.2.7, invalid records are discarded */
                }
                return rc;
            }
            if(alert_len != 2U) {
                (void)tls12_send_protected_alert(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNEXPECTED_MESSAGE);
                ctx->base.base.state = TLS_STATE_CLOSED;
                return NOXTLS_RETURN_FAILED;
            }

            /* RFC 5246 7.2: keep the peer's alert for noxtls_tls_get_last_alert_received(). */
            noxtls_tls_note_alert_received(&ctx->base.base, alert[0], alert[1]);
            if(alert[0] == TLS_ALERT_LEVEL_WARNING) {
                if(alert[1] == TLS_ALERT_CLOSE_NOTIFY) {
                    ctx->base.base.state = TLS_STATE_CLOSING;
                    *len = 0;
                    return NOXTLS_RETURN_SUCCESS;
                }
                ctx->warning_alert_count += 1U;
                if(ctx->warning_alert_count > TLS_MAX_WARNING_ALERTS) {
                    (void)tls12_send_protected_alert(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNEXPECTED_MESSAGE);
                    ctx->base.base.state = TLS_STATE_CLOSED;
                    return NOXTLS_RETURN_FAILED;
                }
                continue;
            }
            if(alert[0] == TLS_ALERT_LEVEL_FATAL) {
                ctx->base.base.state = TLS_STATE_CLOSED;
                return NOXTLS_RETURN_FAILED;
            }
            (void)tls12_send_protected_alert(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_ILLEGAL_PARAMETER);
            ctx->base.base.state = TLS_STATE_CLOSED;
            return NOXTLS_RETURN_FAILED;
        }

        if(record.type == TLS_RECORD_HANDSHAKE) {
            uint32_t handshake_len = 0U;
            uint32_t handshake_off = 0U;
            /* Opened in place: hs_owned is the record buffer (or a reassembly buffer below). */
            uint8_t *hs_owned = record.data;
            uint8_t *handshake_buf = NULL;
            rc = tls12_open_active_record(ctx, TLS_RECORD_HANDSHAKE, record.data, record.length,
                                          (uint32_t)TLS_MAX_RECORD_SIZE, &handshake_off, &handshake_len);
            record.data = NULL;
            if(rc != NOXTLS_RETURN_SUCCESS) {
                (void)noxtls_free(hs_owned);
                if(tls12_recv_open_failed(ctx, rc) == 0) {
                    continue; /* DTLS: RFC 6347 4.1.2.7, invalid records are discarded */
                }
                return rc;
            }
            handshake_buf = &hs_owned[handshake_off];
#if NOXTLS_FEATURE_DTLS
            if(tls12_is_dtls(ctx) != 0) {
                uint32_t dtls_len = 0U;
                uint16_t dtls_seq = 0U;
                if(handshake_len < DTLS_HANDSHAKE_HEADER_SIZE) {
                    (void)noxtls_free(hs_owned);
                    continue; /* RFC 6347 4.1.2.7: invalid records are discarded */
                }
                dtls_len = ((uint32_t)handshake_buf[1] << 16U) | ((uint32_t)handshake_buf[2] << 8U) | (uint32_t)handshake_buf[3];
                dtls_seq = (uint16_t)(((uint32_t)handshake_buf[4] << 8U) | (uint32_t)handshake_buf[5]);
                if(dtls_seq < ctx->base.expected_message_seq) {
                    /*
                     * RFC 6347 4.2.4: a retransmitted Finished means the peer did not get our last
                     * flight (it ends with our Finished): send it again, ignore the duplicate.
                     */
                    if(handshake_buf[0] == TLS_HANDSHAKE_FINISHED) {
                        (void)noxtls_dtls_retransmit_flight(&ctx->base);
                    }
                    (void)noxtls_free(hs_owned);
                    continue;
                }
                /* A complete single-fragment message: continue with its 4-byte TLS form. */
                if((((uint32_t)handshake_buf[6] | (uint32_t)handshake_buf[7] | (uint32_t)handshake_buf[8]) != 0U) ||
                   ((((uint32_t)handshake_buf[9] << 16U) | ((uint32_t)handshake_buf[10] << 8U) | (uint32_t)handshake_buf[11]) != dtls_len) ||
                   ((DTLS_HANDSHAKE_HEADER_SIZE + dtls_len) != handshake_len)) {
                    (void)noxtls_free(hs_owned);
                    continue;
                }
                ctx->base.expected_message_seq = (uint16_t)(dtls_seq + 1U);
                noxtls_move_u8(&handshake_buf[TLS_HANDSHAKE_HEADER_LEN], (size_t)(handshake_len - TLS_HANDSHAKE_HEADER_LEN),
                               &handshake_buf[DTLS_HANDSHAKE_HEADER_SIZE], (size_t)dtls_len);
                handshake_len = TLS_HANDSHAKE_HEADER_LEN + dtls_len;
            }
#endif
            /*
             * Client: renegotiation is not supported. A well-formed HelloRequest is declined
             * with a warning-level no_renegotiation alert (RFC 5246 7.2.2 / 7.4.1.1) and the
             * connection continues under the current keys; a malformed one is a decode error.
             */
            if((ctx->base.base.role == TLS_ROLE_CLIENT) && (handshake_len >= 1U) &&
               (handshake_buf[0] == TLS_HANDSHAKE_HELLO_REQUEST)) {
                if((handshake_len != 4U) || (handshake_buf[1] != 0U) || (handshake_buf[2] != 0U) ||
                   (handshake_buf[3] != 0U)) {
                    (void)tls12_send_protected_alert(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                    (void)noxtls_free(hs_owned);
                    ctx->base.base.state = TLS_STATE_CLOSED;
                    return NOXTLS_RETURN_BAD_DATA;
                }
                rc = tls12_send_protected_alert(ctx, TLS_ALERT_LEVEL_WARNING, TLS_ALERT_NO_RENEGOTIATION);
                (void)noxtls_free(hs_owned);
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
                continue; /* Read next record (application data or another HelloRequest) */
            }
            /* Server: permit only server-requested renegotiation. */
            if((ctx->base.base.role == TLS_ROLE_SERVER) && (handshake_len >= 1U) &&
               (handshake_buf[0] == TLS_HANDSHAKE_CLIENT_HELLO)) {
                if(ctx->server_renegotiation_requested == 0U) {
                    rc = tls12_send_protected_alert(ctx, TLS_ALERT_LEVEL_WARNING,
                                                    TLS_ALERT_NO_RENEGOTIATION);
                    if(rc != NOXTLS_RETURN_SUCCESS) {
                        (void)noxtls_free(hs_owned);
                        return rc;
                    }
                    (void)noxtls_free(hs_owned);
                    continue;
                }
                ctx->server_renegotiation_requested = 0U;
                if(handshake_len < 4U) {
                    (void)noxtls_free(hs_owned);
                    (void)tls12_send_protected_alert(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                    tls12_pending_clear(ctx);
                    ctx->base.base.state = TLS_STATE_CLOSED;
                    return NOXTLS_RETURN_FAILED;
                }
                {
                    uint32_t want_len = (uint32_t)(4U + ((uint32_t)handshake_buf[1U] << 16U) +
                                        ((uint32_t)handshake_buf[2U] << 8U) + (uint32_t)handshake_buf[3U]);
                    if(want_len > TLS_MAX_RECORD_SIZE) {
                        (void)noxtls_free(hs_owned);
                        (void)tls12_send_protected_alert(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                        tls12_pending_clear(ctx);
                        ctx->base.base.state = TLS_STATE_CLOSED;
                        return NOXTLS_RETURN_FAILED;
                    }
                    if(handshake_len < want_len) {
                        /* Fragmented renegotiation ClientHello: reassemble in a buffer of the
                         * announced size; every fragment record is opened in place. */
                        uint8_t *reasm = (uint8_t*)NOXTLS_MALLOC(want_len);
                        if(reasm == NULL) {
                            (void)noxtls_free(hs_owned);
                            tls12_pending_clear(ctx);
                            ctx->base.base.state = TLS_STATE_CLOSED;
                            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
                        }
                        (void)noxtls_copy_u8(reasm, (size_t)want_len, handshake_buf, (size_t)handshake_len);
                        (void)noxtls_free(hs_owned);
                        hs_owned = reasm;
                        handshake_buf = reasm;
                        while(handshake_len < want_len) {
                            uint32_t frag_len = 0U;
                            uint32_t frag_off = 0U;
                            rc = tls12_recv_record(ctx, &record);
                            if(rc != NOXTLS_RETURN_SUCCESS) {
                                (void)noxtls_free(hs_owned);
                                tls12_pending_clear(ctx);
                                ctx->base.base.state = TLS_STATE_CLOSED;
                                return rc;
                            }
                            if(record.type == TLS_RECORD_HANDSHAKE) {
                                rc = tls12_open_active_record(ctx, TLS_RECORD_HANDSHAKE,
                                                              record.data, record.length,
                                                              (uint32_t)TLS_MAX_RECORD_SIZE, &frag_off, &frag_len);
                                if((rc != NOXTLS_RETURN_SUCCESS) || (frag_len == 0U) || ((handshake_len + frag_len) > want_len)) {
                                    (void)noxtls_free(record.data);
                                    (void)noxtls_free(hs_owned);
                                    (void)tls12_send_protected_alert(ctx, TLS_ALERT_LEVEL_FATAL,
                                                                     (rc == NOXTLS_RETURN_SUCCESS) ? (uint8_t)TLS_ALERT_DECODE_ERROR : (uint8_t)TLS_ALERT_BAD_RECORD_MAC);
                                    tls12_pending_clear(ctx);
                                    ctx->base.base.state = TLS_STATE_CLOSED;
                                    return (rc == NOXTLS_RETURN_SUCCESS) ? NOXTLS_RETURN_FAILED : rc;
                                }
                                (void)noxtls_copy_u8(&handshake_buf[handshake_len], (size_t)((size_t)frag_len), &record.data[frag_off], (size_t)((size_t)frag_len));
                                (void)noxtls_free(record.data);
                                handshake_len += frag_len;
                                continue;
                            }
                            if(record.type == TLS_RECORD_APPLICATION_DATA) {
                                rc = tls12_pending_put_app_record(ctx, &record);
                                if(rc != NOXTLS_RETURN_SUCCESS) {
                                    (void)noxtls_free(hs_owned);
                                    tls12_pending_clear(ctx);
                                    ctx->base.base.state = TLS_STATE_CLOSED;
                                    return rc;
                                }
                                continue;
                            }
                            if(record.type == TLS_RECORD_ALERT) {
                                /* The client's alert is consumed, never answered (RFC 5246 7.2). */
                                rc = tls12_handle_alert(ctx, &record);
                                if(rc == NOXTLS_RETURN_SUCCESS) {
                                    continue; /* a warning that leaves the connection open */
                                }
                                if(tls12_handshake_is_over(ctx) == 0) {
                                    /* It did not authenticate. */
                                    (void)tls12_send_protected_alert(ctx, TLS_ALERT_LEVEL_FATAL,
                                                                     TLS_ALERT_BAD_RECORD_MAC);
                                    ctx->base.base.state = TLS_STATE_CLOSED;
                                }
                                (void)noxtls_free(hs_owned);
                                tls12_pending_clear(ctx);
                                return rc;
                            }
                            (void)noxtls_free(record.data);
                            (void)noxtls_free(hs_owned);
                            (void)tls12_send_protected_alert(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNEXPECTED_MESSAGE);
                            tls12_pending_clear(ctx);
                            ctx->base.base.state = TLS_STATE_CLOSED;
                            return NOXTLS_RETURN_FAILED;
                        }
                    }
                    if(handshake_len != want_len) {
                        (void)noxtls_free(hs_owned);
                        (void)tls12_send_protected_alert(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_DECODE_ERROR);
                        tls12_pending_clear(ctx);
                        ctx->base.base.state = TLS_STATE_CLOSED;
                        return NOXTLS_RETURN_FAILED;
                    }
                }
                tls12_transcript_free(ctx);
                ctx->renegotiation_in_progress = 1U;
                if(ctx->base.base.pending_client_hello != NULL) {
                    (void)noxtls_free(ctx->base.base.pending_client_hello);
                    ctx->base.base.pending_client_hello = NULL;
                    ctx->base.base.pending_client_hello_len = 0U;
                }
                ctx->base.base.pending_client_hello = (uint8_t*)NOXTLS_MALLOC(handshake_len);
                if(ctx->base.base.pending_client_hello == NULL) {
                    (void)noxtls_free(hs_owned);
                    ctx->renegotiation_in_progress = 0U;
                    tls12_pending_clear(ctx);
                    ctx->base.base.state = TLS_STATE_CLOSED;
                    return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
                }
                (void)noxtls_copy_u8(ctx->base.base.pending_client_hello, (size_t)((size_t)handshake_len), handshake_buf, (size_t)((size_t)handshake_len));
                ctx->base.base.pending_client_hello_len = (uint16_t)handshake_len;
                rc = noxtls_tls12_accept(ctx);
                ctx->renegotiation_in_progress = 0U;
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    tls12_pending_clear(ctx);
                    ctx->base.base.state = TLS_STATE_CLOSED;
                    (void)noxtls_free(hs_owned);
                    return rc;
                }
                (void)noxtls_free(hs_owned);
                *len = 0U;
                return NOXTLS_RETURN_SUCCESS;
            }
            /* Unexpected post-handshake HANDSHAKE message on either server or client (RFC 5246). */
            (void)noxtls_free(hs_owned);
            (void)tls12_send_protected_alert(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNEXPECTED_MESSAGE);
            ctx->base.base.state = TLS_STATE_CLOSED;
            return NOXTLS_RETURN_BAD_DATA;
        }

        if(record.type == TLS_RECORD_CHANGE_CIPHER_SPEC) {
            (void)noxtls_free(record.data);
            (void)tls12_send_protected_alert(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNEXPECTED_MESSAGE);
            ctx->base.base.state = TLS_STATE_CLOSED;
            return NOXTLS_RETURN_BAD_DATA;
        }

        if(record.type == TLS_RECORD_HEARTBEAT) {
            rc = tls12_handle_heartbeat_record(ctx, record.data, record.length);
            if(record.data != NULL) {
                noxtls_secure_zero(record.data, (size_t)record.length);
            }
            (void)noxtls_free(record.data);
            if(rc != NOXTLS_RETURN_SUCCESS) {
                uint8_t ad = 0U;
                if(rc == NOXTLS_RETURN_NOT_SUPPORTED) {
                    ad = TLS_ALERT_UNEXPECTED_MESSAGE;
                } else if(rc == NOXTLS_RETURN_RECORD_OVERFLOW) {
                    ad = TLS_ALERT_RECORD_OVERFLOW;
                } else {
                    ad = TLS_ALERT_BAD_RECORD_MAC;
                }
                (void)tls12_send_protected_alert(ctx, TLS_ALERT_LEVEL_FATAL, ad);
                ctx->base.base.state = TLS_STATE_CLOSED;
                return rc;
            }
            continue;
        }

        if(record.type != TLS_RECORD_APPLICATION_DATA) {
            (void)noxtls_free(record.data);
            (void)tls12_send_protected_alert(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNEXPECTED_MESSAGE);
            ctx->base.base.state = TLS_STATE_CLOSED;
            return NOXTLS_RETURN_FAILED;
        }

        /* Decrypt application data into a full-size buffer, then return a
         * partial read if the caller buffer is smaller than the record. */
        {
            uint8_t *plain = NULL;
            uint32_t plain_len = 0U;
            uint32_t plain_off = 0U;
            /* The record is opened in place; its buffer holds any unread remainder. */
            uint8_t *owned_plain = record.data;
            uint32_t take = 0U;

            rc = tls12_open_active_record(ctx, TLS_RECORD_APPLICATION_DATA,
                                          record.data, record.length,
                                          (uint32_t)TLS_MAX_RECORD_SIZE + TLS_RECORD_WORKSPACE_OVERHEAD,
                                          &plain_off, &plain_len);
            record.data = NULL;
            if(owned_plain != NULL) {
                plain = &owned_plain[plain_off];
            }
            if((rc != NOXTLS_RETURN_SUCCESS) || ((plain_len != 0U) && (plain == NULL))) {
                if(rc == NOXTLS_RETURN_SUCCESS) {
                    rc = NOXTLS_RETURN_FAILED;
                }
                (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv: app decrypt failed rc=%d\n", rc);
                if(owned_plain != NULL) {
                    (void)noxtls_free(owned_plain);
                }
#if NOXTLS_FEATURE_DTLS
                if((tls12_is_dtls(ctx) != 0) && (rc != NOXTLS_RETURN_RECORD_OVERFLOW)) {
                    /* RFC 6347 4.1.2.7: a DTLS record that fails to authenticate is discarded
                     * silently (one spoofed datagram must not close the connection). */
                    dtls_auth_discards += 1U;
                    if(dtls_auth_discards >= DTLS12_MAX_RECORDS_PER_READ) {
                        *len = 0U;
                        return NOXTLS_RETURN_TIMEOUT;
                    }
                    continue;
                }
#endif
                if(rc == NOXTLS_RETURN_RECORD_OVERFLOW) {
                    (void)tls12_send_protected_alert(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_RECORD_OVERFLOW);
                } else {
                    /* MISRA 15.7: final else path */
                    (void)tls12_send_protected_alert(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_BAD_RECORD_MAC);
                }
                ctx->base.base.state = TLS_STATE_CLOSED;
                return NOXTLS_RETURN_FAILED;
            }

#if NOXTLS_FEATURE_DTLS
            if((tls12_is_dtls(ctx) != 0) && (ctx->base.flight_final != 0U)) {
                /* The peer sends application data only after it received our last flight. */
                noxtls_dtls_flight_reset(&ctx->base);
            }
#endif
            if(plain_len == 0U) {
                if(owned_plain != NULL) {
                    (void)noxtls_free(owned_plain);
                }
                ctx->empty_record_count += 1U;
                if(ctx->empty_record_count > TLS_MAX_EMPTY_RECORDS) {
                    (void)tls12_send_protected_alert(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNEXPECTED_MESSAGE);
                    ctx->base.base.state = TLS_STATE_CLOSED;
                    return NOXTLS_RETURN_FAILED;
                }
                continue;
            }
            ctx->empty_record_count = 0U;
            ctx->warning_alert_count = 0U;

            take = out_capacity;
            if(take > plain_len) {
                take = plain_len;
            }
            (void)noxtls_copy_u8(data, (size_t)((size_t)take), plain, (size_t)((size_t)take));
            *len = take;
            if(plain_len > take) {
                /* Keep the record buffer as the pending data (no copy). */
                rc = tls12_pending_put(ctx, owned_plain, plain_off + take, (uint32_t)(plain_len - take));
                owned_plain = NULL;
                if(rc != NOXTLS_RETURN_SUCCESS) {
                    return rc;
                }
            }
            if(owned_plain != NULL) {
                noxtls_secure_zero(plain, (size_t)plain_len);
                (void)noxtls_free(owned_plain);
            }
            (void)noxtls_debug_printf((const uint8_t *)"[TLS12_DEBUG] noxtls_tls12_recv: app decrypt ok len=%u\n", *len);
            return NOXTLS_RETURN_SUCCESS;
        }
    }
}

/**
 * @brief TLS 1.2: Close connection
 *
 * @param[in] ctx The context value.
 * @return The return value.
 */
noxtls_return_t noxtls_tls12_close(tls12_context_t *ctx)
{
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;
    uint8_t alert[2];

    if(ctx == NULL) {
        return NOXTLS_RETURN_NULL;
    }

    if(ctx->base.base.state == TLS_STATE_CLOSED) {
        return NOXTLS_RETURN_SUCCESS;
    }

    alert[0] = TLS_ALERT_LEVEL_WARNING;
    alert[1] = TLS_ALERT_CLOSE_NOTIFY;

    /*
     * After handshake, TLS 1.2 alerts are protected with the negotiated
     * record-layer keys. CLOSING means the peer already sent close_notify;
     * we still owe a reciprocal alert on the write side.
     */
    if((ctx->base.base.state == TLS_STATE_CONNECTED) || (ctx->base.base.state == TLS_STATE_CLOSING)) {
        noxtls_tls_note_alert_sent(&ctx->base.base, TLS_ALERT_LEVEL_WARNING, TLS_ALERT_CLOSE_NOTIFY);
        rc = tls12_seal_and_send(ctx, TLS_RECORD_ALERT, alert, (uint32_t)sizeof(alert));
        if(rc == NOXTLS_RETURN_NOT_ENOUGH_MEMORY) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_WARNING, TLS_ALERT_CLOSE_NOTIFY);
        }
    } else {
        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_WARNING, TLS_ALERT_CLOSE_NOTIFY);
    }
    
    ctx->base.base.state = TLS_STATE_CLOSED;
    
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Report whether EC-JPAKE is configured (0 when the suite is compiled out).
 * @internal
 *
 * @param[in] ctx TLS 1.2 context.
 * @return 1 when a password is configured, 0 otherwise.
 */
static int tls12_ecjpake_is_active(const tls12_context_t *ctx)
{
#if NOXTLS_FEATURE_DTLS_ECJPAKE
    return tls12_ecjpake_active(ctx);
#else
    (void)ctx;
    return 0;
#endif
}

#if NOXTLS_FEATURE_TLS_SERVER
/**
 * @brief Report whether the EC-JPAKE suite was selected (0 when compiled out).
 * @internal
 *
 * @param[in] ctx TLS 1.2 context.
 * @return 1 when TLS_ECJPAKE_WITH_AES_128_CCM_8 is the selected suite, 0 otherwise.
 */
static int tls12_ecjpake_is_negotiated(const tls12_context_t *ctx)
{
#if NOXTLS_FEATURE_DTLS_ECJPAKE
    return noxtls_tls12_ecjpake_negotiated(ctx);
#else
    (void)ctx;
    return 0;
#endif
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */

#if NOXTLS_FEATURE_DTLS_ECJPAKE
/**
 * @brief Build, hash and send an EC-JPAKE ServerKeyExchange or ClientKeyExchange.
 * @internal
 *
 * draft-cragie-tls-ecjpake-01 sections 7.3 and 7.4; handshake header per
 * RFC 5246 section 7.4.
 *
 * @param[in,out] ctx TLS 1.2 context that negotiated EC-JPAKE.
 * @param[in] hs_type TLS_HANDSHAKE_SERVER_KEY_EXCHANGE or TLS_HANDSHAKE_CLIENT_KEY_EXCHANGE.
 * @return NOXTLS_RETURN_SUCCESS or an error code.
 */
static noxtls_return_t tls12_ecjpake_send_key_exchange(tls12_context_t *ctx, uint8_t hs_type)
{
    const uint32_t cap = NOXTLS_TLS12_ECJPAKE_HS_HEADER_SIZE + NOXTLS_ECJPAKE_ROUND_TWO_MAX_SIZE;
    uint8_t *msg = TLS12_WORKSPACE_FOR(ctx, cap);
    uint32_t body_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    /* TLS 1.2 / DTLS 1.2 contexts always own a handshake workspace (context init). */
    if(msg == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    if(hs_type == (uint8_t)TLS_HANDSHAKE_SERVER_KEY_EXCHANGE) {
        rc = tls12_ecjpake_server_write_key_exchange(ctx, &msg[NOXTLS_TLS12_ECJPAKE_HS_HEADER_SIZE],
                                                     cap - NOXTLS_TLS12_ECJPAKE_HS_HEADER_SIZE, &body_len);
    } else {
        rc = tls12_ecjpake_client_write_key_exchange(ctx, &msg[NOXTLS_TLS12_ECJPAKE_HS_HEADER_SIZE],
                                                     cap - NOXTLS_TLS12_ECJPAKE_HS_HEADER_SIZE, &body_len);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        uint32_t msg_len = NOXTLS_TLS12_ECJPAKE_HS_HEADER_SIZE + body_len;

        msg[0] = hs_type;
        msg[1] = (uint8_t)((body_len >> 16U) & 0xFFU);
        msg[2] = (uint8_t)((body_len >> 8U) & 0xFFU);
        msg[3] = (uint8_t)(body_len & 0xFFU);
        (void)tls12_transcript_add_tx(ctx, msg, msg_len);
        if((hs_type == (uint8_t)TLS_HANDSHAKE_CLIENT_KEY_EXCHANGE) && (ctx->extended_master_secret_negotiated != 0U)) {
            /* RFC 7627 section 3: session_hash covers the handshake through ClientKeyExchange. */
            (void)tls12_transcript_capture_session_hash(ctx);
        }
        rc = tls12_send_handshake_record(ctx, msg, msg_len);
    }
    (void)noxtls_secure_zero(msg, (size_t)cap);
    return rc;
}

#if NOXTLS_FEATURE_TLS_CLIENT
/**
 * @brief Client: send the EC-JPAKE ClientKeyExchange (draft section 7.4).
 * @internal
 *
 * @param[in,out] ctx Client context.
 * @return NOXTLS_RETURN_SUCCESS or an error code.
 */
static noxtls_return_t tls12_ecjpake_send_client_key_exchange(tls12_context_t *ctx)
{
    return tls12_ecjpake_send_key_exchange(ctx, (uint8_t)TLS_HANDSHAKE_CLIENT_KEY_EXCHANGE);
}
#endif /* NOXTLS_FEATURE_TLS_CLIENT */

#if NOXTLS_FEATURE_TLS_SERVER
/**
 * @brief Server: send the EC-JPAKE ServerKeyExchange (draft section 7.3).
 * @internal
 *
 * @param[in,out] ctx Server context.
 * @return NOXTLS_RETURN_SUCCESS or an error code.
 */
static noxtls_return_t tls12_ecjpake_send_server_key_exchange(tls12_context_t *ctx)
{
    return tls12_ecjpake_send_key_exchange(ctx, (uint8_t)TLS_HANDSHAKE_SERVER_KEY_EXCHANGE);
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */
#endif

#if NOXTLS_FEATURE_TLS12_PSK
/* ---- PSK key exchange (RFC 4279, RFC 5489): record I/O and transcript ------ */

/* Largest PSK ServerKeyExchange (identity hint and FFDHE-8192 parameters) or ClientKeyExchange. */
#define TLS12_PSK_DHE_FIELD_MAX   (2U + (uint32_t)TLS_DHE_MAX_P_BYTES)
#define TLS12_PSK_DHE_PARAMS_MAX  (3U * TLS12_PSK_DHE_FIELD_MAX)
#define TLS12_PSK_ID_HEADER_MAX   (6U + (uint32_t)NOXTLS_TLS_PSK_MAX_IDENTITY_LEN)
#define TLS12_PSK_HS_MSG_MAX      (TLS12_PSK_ID_HEADER_MAX + TLS12_PSK_DHE_PARAMS_MAX)

/* Build and send a PSK ServerKeyExchange or ClientKeyExchange. */
/**
 * @brief Send TLS 1.2 PSK key exchange.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] hs_type Hs type.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_psk_send_key_exchange(tls12_context_t *ctx, uint8_t hs_type)
{
    uint8_t *msg = (uint8_t *)NOXTLS_MALLOC(TLS12_PSK_HS_MSG_MAX);
    uint32_t body_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_NOT_SUPPORTED;

    if(msg == NULL) {
        return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
    }
    if(ctx->psk == NULL) {
        rc = NOXTLS_RETURN_BAD_STATE;
    } else if(hs_type == (uint8_t)TLS_HANDSHAKE_SERVER_KEY_EXCHANGE) {
#if NOXTLS_FEATURE_TLS_SERVER
        rc = tls12_psk_server_write_ske(ctx, &msg[4], TLS12_PSK_HS_MSG_MAX - 4U, &body_len);
#endif
    } else {
#if NOXTLS_FEATURE_TLS_CLIENT
        /* RSA_PSK key transport needs keyEncipherment in the server Key Usage (RFC 5246 7.4.2). */
        if((tls12_psk_negotiated(ctx) == TLS12_PSK_KX_RSA) &&
           (tls12_peer_cert_allows_usage(ctx->server_cert_parsed, X509_KEY_USAGE_KEY_ENCIPHERMENT) == 0)) {
            rc = NOXTLS_RETURN_CERT_VERIFY_FAILED;
        } else {
            rc = tls12_psk_client_write_cke(ctx, &msg[4], TLS12_PSK_HS_MSG_MAX - 4U, &body_len);
        }
        if((rc != NOXTLS_RETURN_SUCCESS) && (tls12_psk_alert(ctx) != 0U)) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, tls12_psk_alert(ctx));
        }
#endif
    }
    /* A PSK / RSA_PSK server without an identity hint sends no ServerKeyExchange. */
    if((rc == NOXTLS_RETURN_SUCCESS) &&
       ((body_len > 0U) || (hs_type == (uint8_t)TLS_HANDSHAKE_CLIENT_KEY_EXCHANGE))) {
        uint32_t msg_len = 4U + body_len;

        msg[0] = hs_type;
        msg[1] = (uint8_t)((body_len >> 16U) & 0xFFU);
        msg[2] = (uint8_t)((body_len >> 8U) & 0xFFU);
        msg[3] = (uint8_t)(body_len & 0xFFU);
        (void)tls12_transcript_add_tx(ctx, msg, msg_len);
        if((hs_type == (uint8_t)TLS_HANDSHAKE_CLIENT_KEY_EXCHANGE) && (ctx->extended_master_secret_negotiated != 0U)) {
            (void)tls12_transcript_capture_session_hash(ctx);
        }
        rc = tls12_send_handshake_record(ctx, msg, msg_len);
#if NOXTLS_FEATURE_TLS_CLIENT && !NOXTLS_TLS_RETAIN_PEER_CERT
        if((rc == NOXTLS_RETURN_SUCCESS) && (hs_type == (uint8_t)TLS_HANDSHAKE_CLIENT_KEY_EXCHANGE)) {
            tls12_release_peer_cert_parsed(ctx, 0);
        }
#endif
    }
    noxtls_secure_zero(msg, (size_t)TLS12_PSK_HS_MSG_MAX);
    (void)noxtls_free(msg);
    return rc;
}

#if NOXTLS_FEATURE_TLS_CLIENT
/*
 * Client: the record that follows ServerHello (PSK) or Certificate (RSA_PSK). PSK and RSA_PSK
 * servers may omit ServerKeyExchange; the record is then kept for the next step. Frees or
 * takes over record->data.
 */
/**
 * @brief Receive TLS 1.2 PSK client ServerKeyExchange.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in,out] record Input data buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_psk_client_recv_ske(tls12_context_t *ctx, tls_record_t *record)
{
    uint8_t kx = tls12_psk_negotiated(ctx);
    noxtls_return_t rc = NOXTLS_RETURN_TLS_ALERT_DECODE_ERROR;

    if((ctx->psk == NULL) || (record->type != TLS_RECORD_HANDSHAKE)) {
        (void)noxtls_free(record->data);
        return NOXTLS_RETURN_FAILED;
    }
    tls12_psk_client_reset_hint(ctx);
    if(record->data[0] != TLS_HANDSHAKE_SERVER_KEY_EXCHANGE) {
        if(((kx == TLS12_PSK_KX_PSK) || (kx == TLS12_PSK_KX_RSA)) &&
           ((record->data[0] == TLS_HANDSHAKE_SERVER_HELLO_DONE) ||
            (record->data[0] == TLS_HANDSHAKE_CERTIFICATE_REQUEST))) {
            ctx->client_pending_record = record->data;
            ctx->client_pending_record_len = record->length;
            ctx->client_pending_record_type = record->type;
            record->data = NULL;
            return NOXTLS_RETURN_SUCCESS;
        }
        (void)noxtls_free(record->data);
        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_UNEXPECTED_MESSAGE);
        return NOXTLS_RETURN_TLS_ERROR;
    }
    tls12_inc_recv_seq(ctx);
    if((record->length >= 4U) &&
       ((4U + (((uint32_t)record->data[1] << 16U) | ((uint32_t)record->data[2] << 8U) |
               (uint32_t)record->data[3])) == record->length)) {
        rc = tls12_psk_client_read_ske(ctx, &record->data[4], record->length - 4U);
    }
    if(rc == NOXTLS_RETURN_SUCCESS) {
        (void)tls12_transcript_add_rx(ctx, record->data, record->length);
    } else {
        (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL,
            (tls12_psk_alert(ctx) != 0U) ? tls12_psk_alert(ctx) : (uint8_t)TLS_ALERT_DECODE_ERROR);
    }
    (void)noxtls_free(record->data);
    record->data = NULL;
    return rc;
}
#endif /* NOXTLS_FEATURE_TLS_CLIENT */

#if NOXTLS_FEATURE_TLS_SERVER
/*
 * Server: whether this context may negotiate the PSK suite @p cs. PSK suites carry no client
 * certificate, so a server that requests one selects them only when the application accepts
 * a pre-shared key as client authentication.
 */
/**
 * @brief Handle TLS 1.2 PSK server allows.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[in] cs Cs.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_psk_server_allows(const tls12_context_t *ctx, uint16_t cs)
{
    int ok = ((ctx->base.base.version > TLS_VERSION_1_1) && (tls12_psk_configured(ctx) != 0) &&
              ((ctx->base.base.psk_satisfies_client_auth != 0U) ||
               ((ctx->request_client_auth == 0U) && (ctx->require_client_auth == 0U)))) ? 1 : 0;

    if((ok != 0) && (tls12_psk_kx(cs) == TLS12_PSK_KX_RSA)) {
        ok = ((tls12_server_has_rsa_auth(ctx) != 0) && (ctx->server_cert != NULL) &&
              (ctx->server_cert_len > 0U)) ? 1 : 0;
    }
    return ok;
}

/* First PSK suite, in this library's preference order, that the client offered; 0 if none. */
/**
 * @brief Select TLS 1.2 PSK server state.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[in] offered Offered.
 * @param[in] count Count.
 * @return Computed value.
 */
static uint16_t tls12_psk_server_select(const tls12_context_t *ctx, const uint8_t *offered, uint32_t count)
{
    uint16_t selected = 0U;
    uint32_t i = 0U;
    uint32_t j = 0U;

    for(j = 0U; (tls12_psk_suite_id(j) != 0U) && (selected == 0U); j += 1U) {
        uint16_t suite = tls12_psk_suite_id(j);
        if(tls12_server_can_offer_cipher_suite(ctx, suite) == 0) {
            continue;
        }
        for(i = 0U; i < count; i += 1U) {
            if((uint16_t)(((uint16_t)offered[i * 2U] << 8U) | (uint16_t)offered[(i * 2U) + 1U]) == suite) {
                selected = suite;
                break;
            }
        }
    }
    return selected;
}

/* Server: create the ephemeral (EC)DH state if needed and send the ServerKeyExchange. */
/**
 * @brief Send TLS 1.2 PSK server key exchange.
 * @internal
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_psk_send_server_key_exchange(tls12_context_t *ctx)
{
    uint8_t kx = tls12_psk_negotiated(ctx);
    uint16_t group = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_SUCCESS;

    if(kx == TLS12_PSK_KX_DHE) {
        tls_dhe_context_t *dhe = NULL;
        if(tls12_select_ffdhe_named_group(ctx, ctx->cipher_suite, &group) != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_INSUFFICIENT_SECURITY);
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
        if(ctx->dhe_ctx != NULL) {
            (void)noxtls_tls_dhe_context_free((tls_dhe_context_t *)ctx->dhe_ctx);
            (void)noxtls_free(ctx->dhe_ctx);
            ctx->dhe_ctx = NULL;
        }
        dhe = (tls_dhe_context_t *)NOXTLS_MALLOC(sizeof(*dhe));
        if(dhe == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        rc = noxtls_tls_dhe_context_init(dhe, group);
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_free(dhe);
            return rc;
        }
        ctx->dhe_ctx = dhe;
    } else if(kx == TLS12_PSK_KX_ECDHE) {
        tls_ecdhe_context_t *ecdhe = NULL;
        if(tls12_select_ecdhe_named_group(ctx, ctx->cipher_suite, &group) != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_tls12_send_alert_internal(ctx, TLS_ALERT_LEVEL_FATAL, TLS_ALERT_HANDSHAKE_FAILURE);
            return NOXTLS_RETURN_NOT_SUPPORTED;
        }
        if(ctx->ecdhe_ctx != NULL) {
            (void)noxtls_tls_ecdhe_context_free((tls_ecdhe_context_t *)ctx->ecdhe_ctx);
            (void)noxtls_free(ctx->ecdhe_ctx);
            ctx->ecdhe_ctx = NULL;
        }
        ecdhe = (tls_ecdhe_context_t *)NOXTLS_MALLOC(sizeof(*ecdhe));
        if(ecdhe == NULL) {
            return NOXTLS_RETURN_NOT_ENOUGH_MEMORY;
        }
        rc = noxtls_tls_ecdhe_context_init(ecdhe, group);
        if(rc == NOXTLS_RETURN_SUCCESS) {
            rc = noxtls_tls_ecdhe_generate_ephemeral_key(ecdhe);
        }
        if(rc != NOXTLS_RETURN_SUCCESS) {
            (void)noxtls_tls_ecdhe_context_free(ecdhe);
            (void)noxtls_free(ecdhe);
            return rc;
        }
        ctx->ecdhe_ctx = ecdhe;
    } else {
        /* MISRA 15.7: PSK / RSA_PSK have no ephemeral parameters */
    }
    return tls12_psk_send_key_exchange(ctx, (uint8_t)TLS_HANDSHAKE_SERVER_KEY_EXCHANGE);
}
#endif /* NOXTLS_FEATURE_TLS_SERVER */
#endif /* NOXTLS_FEATURE_TLS12_PSK */

#if NOXTLS_FEATURE_TLS_CONTEXT_SERIALIZATION
#define TLS12_BLOB_MAGIC_LEN  4U
#define TLS12_BLOB_PLAIN_MAX  (NOXTLS_TLS12_CONTEXT_BLOB_MAX - (TLS12_BLOB_MAGIC_LEN + NOXTLS_TLS_SEAL_OVERHEAD))

static const uint8_t s_tls12_blob_magic[TLS12_BLOB_MAGIC_LEN] = { 0x4EU, 0x58U, 0x43U, 0x02U };

/** Cursor of one serialization pass; the same field list saves and loads. */
typedef struct
{
    uint8_t *buf;
    uint32_t cap;
    uint32_t pos;
    uint8_t load;
    uint8_t failed;
} tls12_xfer_t;

/**
 * @brief Handle TLS 1.2 xfer bytes.
 * @internal
 *
 * @param[in,out] x X.
 * @param[in,out] field Field.
 * @param[in] len Length of the input data in bytes.
 */
static void tls12_xfer_bytes(tls12_xfer_t *x, uint8_t *field, uint32_t len)
{
    if((x->failed != 0U) || (len > (x->cap - x->pos))) {
        x->failed = 1U;
        return;
    }
    if(x->load != 0U) {
        noxtls_copy_u8(field, (size_t)len, &x->buf[x->pos], (size_t)len);
    } else {
        noxtls_copy_u8(&x->buf[x->pos], (size_t)len, field, (size_t)len);
    }
    x->pos += len;
}

/**
 * @brief Handle TLS 1.2 xfer 64-bit.
 * @internal
 *
 * @param[in,out] x X.
 * @param[in,out] value Value.
 */
static void tls12_xfer_u64(tls12_xfer_t *x, uint64_t *value)
{
    uint8_t be[8];
    uint32_t i = 0U;

    for(i = 0U; i < 8U; i += 1U) {
        be[i] = (uint8_t)((*value >> (8U * (7U - i))) & 0xFFU);
    }
    tls12_xfer_bytes(x, be, 8U);
    if((x->load != 0U) && (x->failed == 0U)) {
        *value = 0U;
        for(i = 0U; i < 8U; i += 1U) {
            *value = (*value << 8U) | (uint64_t)be[i];
        }
    }
}

#if NOXTLS_FEATURE_DTLS
/**
 * @brief Handle TLS 1.2 xfer 32-bit.
 * @internal
 *
 * @param[in,out] x X.
 * @param[in,out] value Value.
 */
static void tls12_xfer_u32(tls12_xfer_t *x, uint32_t *value)
{
    uint64_t wide = (uint64_t)*value;

    tls12_xfer_u64(x, &wide);
    *value = (uint32_t)wide;
}
#endif

/**
 * @brief Handle TLS 1.2 xfer 16-bit.
 * @internal
 *
 * @param[in,out] x X.
 * @param[in,out] value Value.
 */
static void tls12_xfer_u16(tls12_xfer_t *x, uint16_t *value)
{
    uint64_t wide = (uint64_t)*value;

    tls12_xfer_u64(x, &wide);
    *value = (uint16_t)wide;
}

/**
 * @brief Handle TLS 1.2 xfer 8-bit.
 * @internal
 *
 * @param[in,out] x X.
 * @param[in,out] value Value.
 */
static void tls12_xfer_u8(tls12_xfer_t *x, uint8_t *value)
{
    tls12_xfer_bytes(x, value, 1U);
}

/**
 * @brief The connection state of an established TLS 1.2 / DTLS 1.2 context.
 * @internal
 *
 * @param[in,out] x X.
 * @param[in,out] ctx TLS 1.2 connection context.
 */
static void tls12_xfer_state(tls12_xfer_t *x, tls12_context_t *ctx)
{
    tls12_xfer_u16(x, &ctx->cipher_suite);
    tls12_xfer_bytes(x, ctx->client_random, (uint32_t)sizeof(ctx->client_random));
    tls12_xfer_bytes(x, ctx->server_random, (uint32_t)sizeof(ctx->server_random));
    tls12_xfer_bytes(x, ctx->master_secret, (uint32_t)sizeof(ctx->master_secret));
    tls12_xfer_bytes(x, ctx->client_write_key, (uint32_t)sizeof(ctx->client_write_key));
    tls12_xfer_bytes(x, ctx->server_write_key, (uint32_t)sizeof(ctx->server_write_key));
    tls12_xfer_bytes(x, ctx->client_write_iv, (uint32_t)sizeof(ctx->client_write_iv));
    tls12_xfer_bytes(x, ctx->server_write_iv, (uint32_t)sizeof(ctx->server_write_iv));
    tls12_xfer_u64(x, &ctx->client_seq_num);
    tls12_xfer_u64(x, &ctx->server_seq_num);
    tls12_xfer_u8(x, &ctx->extended_master_secret_negotiated);
    tls12_xfer_u8(x, &ctx->session_resume);
    tls12_xfer_u8(x, &ctx->previous_verify_data_len);
    tls12_xfer_bytes(x, ctx->previous_client_verify_data, 12U);
    tls12_xfer_bytes(x, ctx->previous_server_verify_data, 12U);
    tls12_xfer_u8(x, &ctx->client_secure_renegotiation_offered);
    tls12_xfer_u8(x, &ctx->max_fragment_length_code);
    tls12_xfer_u16(x, &ctx->max_record_payload);
#if NOXTLS_FEATURE_TLS12_RECORD_SIZE_LIMIT
    /* The receive limit; without it the peer's limit would be applied to both directions. */
    tls12_xfer_u16(x, &ctx->record_size_limit_rx);
#endif
#if NOXTLS_FEATURE_DTLS_SRTP
    /* The keying material is derived from the saved secrets for this profile. */
    tls12_xfer_u16(x, &ctx->srtp_profile);
#endif
    tls12_xfer_u16(x, &ctx->negotiated_alpn_len);
    if(ctx->negotiated_alpn_len > (uint16_t)NOXTLS_TLS_ALPN_MAX_PROTOCOL_LEN) {
        x->failed = 1U;
    } else {
        tls12_xfer_bytes(x, ctx->negotiated_alpn, (uint32_t)ctx->negotiated_alpn_len);
    }
#if NOXTLS_FEATURE_DTLS
    if(tls12_is_dtls(ctx) != 0) {
        tls12_xfer_u16(x, &ctx->base.epoch);
        tls12_xfer_u16(x, &ctx->base.read_epoch);
        tls12_xfer_u64(x, &ctx->base.read_seq_num);
        tls12_xfer_u64(x, &ctx->base.write_seq_num);
        tls12_xfer_u64(x, &ctx->base.replay_window.window_bitmap);
        tls12_xfer_u64(x, &ctx->base.replay_window.last_seq);
        tls12_xfer_u16(x, &ctx->base.send_message_seq);
        tls12_xfer_u16(x, &ctx->base.expected_message_seq);
        tls12_xfer_u16(x, &ctx->base.mtu);
        tls12_xfer_u32(x, &ctx->base.max_fragment);
        tls12_xfer_u8(x, &ctx->base.validated);
#if NOXTLS_FEATURE_DTLS12_CID
        tls12_xfer_u8(x, &ctx->base.cid12_negotiated);
        tls12_xfer_u8(x, &ctx->base.own_connection_id_len);
        tls12_xfer_u8(x, &ctx->base.peer_connection_id_len);
        if((ctx->base.own_connection_id_len > NOXTLS_DTLS12_CID_MAX_LEN) ||
           (ctx->base.peer_connection_id_len > NOXTLS_DTLS12_CID_MAX_LEN)) {
            x->failed = 1U;
        } else {
            tls12_xfer_bytes(x, ctx->base.own_connection_id, (uint32_t)ctx->base.own_connection_id_len);
            tls12_xfer_bytes(x, ctx->base.peer_connection_id, (uint32_t)ctx->base.peer_connection_id_len);
        }
        tls12_xfer_u8(x, &ctx->base.cid12_newest_valid);
        tls12_xfer_u64(x, &ctx->base.cid12_newest_seq);
#endif
    }
#endif
}

/**
 * @brief Fingerprint of everything a blob must agree with: bound to it as additional data.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[in] generation Generation.
 * @param[in,out] aad Aad.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
static noxtls_return_t tls12_blob_aad(const tls12_context_t *ctx, uint64_t generation, uint8_t aad[36])
{
    static const uint8_t label[] = "noxtls tls12 context v2 " NOXTLS_VERSION_STRING;
    noxtls_sha_ctx_t sha_ctx;
    uint32_t config[6];
    uint8_t generation_be[8];
    uint32_t i = 0U;

    uint64_t remaining = generation;

    for(i = 8U; i > 0U; i -= 1U) {
        generation_be[i - 1U] = (uint8_t)(remaining & 0xFFU);
        remaining >>= 8U;
    }

    noxtls_copy_u8(aad, 36U, s_tls12_blob_magic, TLS12_BLOB_MAGIC_LEN);
    config[0] = (uint32_t)ctx->base.base.role;
    config[1] = (uint32_t)ctx->base.base.version;
    config[2] = (uint32_t)sizeof(tls12_context_t);
    config[3] = (uint32_t)TLS_MAX_RECORD_SIZE;
    config[4] = (uint32_t)NOXTLS_FEATURE_DTLS;
    config[5] = (uint32_t)NOXTLS_FEATURE_DTLS12_CID;
    int reject = (noxtls_sha256_init(&sha_ctx, NOXTLS_HASH_SHA_256) != NOXTLS_RETURN_SUCCESS) ? 1 : 0;
    if(reject == 0) {
        reject = (noxtls_sha256_update(&sha_ctx, label, (uint32_t)sizeof(label)) != NOXTLS_RETURN_SUCCESS) ? 1 : 0;
    }
    if(reject == 0) {
        reject = (noxtls_sha256_update(&sha_ctx, (const uint8_t *)(const void *)config,
                   (uint32_t)sizeof(config)) != NOXTLS_RETURN_SUCCESS) ? 1 : 0;
    }
    if(reject == 0) {
        reject = (noxtls_sha256_update(&sha_ctx, generation_be,
                   (uint32_t)sizeof(generation_be)) != NOXTLS_RETURN_SUCCESS) ? 1 : 0;
    }
    if(reject == 0) {
        reject = (noxtls_sha256_finish(&sha_ctx, &aad[TLS12_BLOB_MAGIC_LEN]) != NOXTLS_RETURN_SUCCESS) ? 1 : 0;
    }
    if(reject != 0) {
        return NOXTLS_RETURN_FAILED;
    }
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief 1 when nothing of the connection lives outside the saved fields.
 * @internal
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
static int tls12_context_is_idle(const tls12_context_t *ctx)
{
    int idle = ((ctx->renegotiation_in_progress == 0U) && (ctx->pending_app_data_len == 0U) &&
                (ctx->client_pending_record == NULL) && (ctx->handshake_rx_buffer_len == 0U) &&
                (ctx->base.base.io_rx_header_len == 0U) && (ctx->base.base.io_rx_payload == NULL) &&
                (noxtls_tls_has_pending_output(&ctx->base.base) == 0)) ? 1 : 0;
#if NOXTLS_FEATURE_DTLS
    if((tls12_is_dtls(ctx) != 0) && (ctx->base.rx_datagram_len != 0U)) {
        idle = 0;
    }
#endif
    return idle;
}

/**
 * @brief Save an established TLS 1.2 / DTLS 1.2 connection and close this context.
 *
 * The blob is encrypted and authenticated with @p key and can be loaded into another
 * context, after a restart or in another process of the same build. It holds the traffic
 * keys, sequence numbers, replay window, master secret, ALPN and (DTLS) Connection IDs;
 * certificates, callbacks and the I/O configuration are not part of it.
 *
 * On success the secrets of @p ctx are wiped and the context is closed: free it. This keeps
 * the connection in one place, because two users of one state repeat AEAD nonces.
 *
 * Anti-replay contract (the application's duty). A blob that is loaded twice, or an older
 * blob loaded after a newer save, resumes with an AEAD key and sequence number that were
 * already used: GCM nonces repeat, which breaks confidentiality and integrity. The library
 * keeps no state across contexts or restarts and cannot detect this by itself. The
 * application must:
 * - keep a 64-bit generation counter for each saved connection in storage that survives a
 * restart and cannot be rolled back together with the blob;
 * - increment the counter and make the new value durable before every save, and pass it
 * as @p generation; never pass the same value to two saves under one key;
 * - load each blob at most once: before using a loaded connection (before its first send),
 * durably advance the counter so that the same blob is refused from then on.
 * The generation is bound into the authenticated data of the blob.
 *
 * Only AEAD cipher suites are supported, with no unread application data, buffered input or
 * unsent output and no renegotiation in progress. DTLS: the retransmission buffer is not
 * saved, so save only after the peer has sent application data (its proof that it received
 * the last handshake flight).
 *
 * @param[in,out] ctx Connected context.
 * @param[in] key Secret key of NOXTLS_TLS12_CONTEXT_KEY_LEN random bytes.
 * @param[in] key_len Must be NOXTLS_TLS12_CONTEXT_KEY_LEN.
 * @param[in] generation Generation counter value of this save (see above).
 * @param[out] blob Destination.
 * @param[in] blob_cap Capacity of @p blob.
 * @param[out] blob_len Bytes written; on NOXTLS_RETURN_BUFFER_TOO_SMALL the size needed.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, NOXTLS_RETURN_INVALID_PARAM, NOXTLS_RETURN_BAD_STATE, NOXTLS_RETURN_NOT_SUPPORTED (cipher suite), NOXTLS_RETURN_BUFFER_TOO_SMALL or NOXTLS_RETURN_FAILED. Except on success the context is unchanged.
 */
noxtls_return_t noxtls_tls12_context_save(tls12_context_t *ctx, const uint8_t *key, uint32_t key_len,
                                          uint64_t generation, uint8_t *blob, uint32_t blob_cap,
                                          uint32_t *blob_len)
{
    uint8_t plain[TLS12_BLOB_PLAIN_MAX];
    uint8_t aad[36];
    tls12_xfer_t x;
    uint32_t needed = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((ctx == NULL) || (key == NULL) || (blob == NULL) || (blob_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *blob_len = 0U;
    if(key_len != NOXTLS_TLS12_CONTEXT_KEY_LEN) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((ctx->base.base.state != TLS_STATE_CONNECTED) || (ctx->active_read_cipher_suite != ctx->cipher_suite) ||
       (ctx->active_write_cipher_suite != ctx->cipher_suite) || (tls12_context_is_idle(ctx) == 0)) {
        return NOXTLS_RETURN_BAD_STATE;
    }
    if(((ctx->base.base.version != TLS_VERSION_1_2) && (ctx->base.base.version != DTLS_VERSION_1_2)) ||
       (tls12_suite_supports_encrypt_then_mac(ctx->cipher_suite) != 0)) {
        return NOXTLS_RETURN_NOT_SUPPORTED;
    }
    x.buf = plain;
    x.cap = (uint32_t)sizeof(plain);
    x.pos = 0U;
    x.load = 0U;
    x.failed = 0U;
    tls12_xfer_state(&x, ctx);
    needed = TLS12_BLOB_MAGIC_LEN + x.pos + NOXTLS_TLS_SEAL_OVERHEAD;
    if(x.failed != 0U) {
        rc = NOXTLS_RETURN_FAILED;
    } else if(blob_cap < needed) {
        *blob_len = needed;
        rc = NOXTLS_RETURN_BUFFER_TOO_SMALL;
    } else if(tls12_blob_aad(ctx, generation, aad) != NOXTLS_RETURN_SUCCESS) {
        rc = NOXTLS_RETURN_FAILED;
    } else {
        noxtls_copy_u8(blob, (size_t)blob_cap, s_tls12_blob_magic, TLS12_BLOB_MAGIC_LEN);
        rc = noxtls_tls_seal(key, aad, (uint32_t)sizeof(aad), plain, x.pos, &blob[TLS12_BLOB_MAGIC_LEN]);
    }
    noxtls_secure_zero(plain, sizeof(plain));
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return rc;
    }
    *blob_len = needed;
    /* The connection now lives in the blob only. */
    noxtls_secure_zero(ctx->master_secret, sizeof(ctx->master_secret));
    noxtls_secure_zero(ctx->client_write_key, sizeof(ctx->client_write_key));
    noxtls_secure_zero(ctx->server_write_key, sizeof(ctx->server_write_key));
    noxtls_secure_zero(ctx->client_write_iv, sizeof(ctx->client_write_iv));
    noxtls_secure_zero(ctx->server_write_iv, sizeof(ctx->server_write_iv));
    ctx->active_read_cipher_suite = 0U;
    ctx->active_write_cipher_suite = 0U;
    ctx->session_exportable = 0U;
    ctx->base.base.state = TLS_STATE_CLOSED;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief Load a saved connection into a freshly initialized context.
 *
 * Initialize @p ctx with the same role and the same TLS or DTLS version as the saved one,
 * set the I/O callbacks, then load. A blob from another role, version, library version or
 * layout configuration is refused, and so is a blob saved with a generation other than
 * @p expected_generation.
 *
 * Pass the current value of the application's stored counter, not a value kept beside the
 * blob, and advance the stored counter before the loaded connection is used. A successful
 * load does not make the blob unusable by itself: see noxtls_tls12_context_save().
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] key Key.
 * @param[in] key_len Key length.
 * @param[in] expected_generation Expected generation.
 * @param[in] blob Blob.
 * @param[in] blob_len Blob length.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, NOXTLS_RETURN_INVALID_PARAM, NOXTLS_RETURN_BAD_STATE (context already used) or NOXTLS_RETURN_BAD_DATA (modified blob, wrong key, wrong generation or different configuration). Except on success the context is unchanged.
 */
noxtls_return_t noxtls_tls12_context_load(tls12_context_t *ctx, const uint8_t *key, uint32_t key_len,
                                          uint64_t expected_generation, const uint8_t *blob,
                                          uint32_t blob_len)
{
    uint8_t plain[TLS12_BLOB_PLAIN_MAX];
    uint8_t aad[36];
    tls12_xfer_t x;
    uint32_t plain_len = 0U;
    noxtls_return_t rc = NOXTLS_RETURN_FAILED;

    if((ctx == NULL) || (key == NULL) || (blob == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    if(key_len != NOXTLS_TLS12_CONTEXT_KEY_LEN) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if((ctx->base.base.state != TLS_STATE_INIT) || (ctx->active_write_cipher_suite != 0U)) {
        return NOXTLS_RETURN_BAD_STATE;
    }
    int reject = ((blob_len <= (TLS12_BLOB_MAGIC_LEN + NOXTLS_TLS_SEAL_OVERHEAD)) ||
                  (blob_len > NOXTLS_TLS12_CONTEXT_BLOB_MAX)) ? 1 : 0;
    if(reject == 0) {
        reject = (noxtls_ct_memcmp(blob, s_tls12_blob_magic, TLS12_BLOB_MAGIC_LEN) != 0) ? 1 : 0;
    }
    if(reject != 0) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    plain_len = blob_len - TLS12_BLOB_MAGIC_LEN - NOXTLS_TLS_SEAL_OVERHEAD;
    if(tls12_blob_aad(ctx, expected_generation, aad) != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_FAILED;
    }
    rc = noxtls_tls_open(key, aad, (uint32_t)sizeof(aad), &blob[TLS12_BLOB_MAGIC_LEN],
                         blob_len - TLS12_BLOB_MAGIC_LEN, plain);
    if(rc != NOXTLS_RETURN_SUCCESS) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    x.buf = plain;
    x.cap = plain_len;
    x.pos = 0U;
    x.load = 1U;
    x.failed = 0U;
    /* The blob authenticated: it was written by this function's counterpart in this build. */
    tls12_xfer_state(&x, ctx);
    noxtls_secure_zero(plain, sizeof(plain));
    if((x.failed != 0U) || (x.pos != plain_len)) {
        noxtls_secure_zero(ctx->master_secret, sizeof(ctx->master_secret));
        noxtls_secure_zero(ctx->client_write_key, sizeof(ctx->client_write_key));
        noxtls_secure_zero(ctx->server_write_key, sizeof(ctx->server_write_key));
        return NOXTLS_RETURN_BAD_DATA;
    }
    ctx->active_read_cipher_suite = ctx->cipher_suite;
    ctx->active_write_cipher_suite = ctx->cipher_suite;
    ctx->ccs_read_done = 1U;
    ctx->ccs_write_done = 1U;
    ctx->base.base.state = TLS_STATE_CONNECTED;
    return NOXTLS_RETURN_SUCCESS;
}
#endif /* NOXTLS_FEATURE_TLS_CONTEXT_SERIALIZATION */

#if NOXTLS_FEATURE_DTLS12_CID
/**
 * @brief DTLS 1.2: use the connection_id extension (RFC 9146). Call before the handshake.
 *
 * A client offers the extension; a server answers it. @p cid is what the peer puts in the
 * records it sends here; an empty CID only agrees to send the peer's. When negotiated,
 * protected records use the tls12_cid format in each direction that has a non-empty CID.
 * Only AEAD cipher suites use it: with a CBC suite it is not negotiated. A connection that
 * negotiated it does not renegotiate.
 *
 * @param[in,out] ctx DTLS 1.2 context in its initial state.
 * @param[in] cid Connection ID (NULL with @p cid_len 0).
 * @param[in] cid_len 0 to NOXTLS_DTLS12_CID_MAX_LEN.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, NOXTLS_RETURN_INVALID_PARAM or NOXTLS_RETURN_BAD_STATE.
 */
noxtls_return_t noxtls_dtls12_set_connection_id(tls12_context_t *ctx, const uint8_t *cid, uint8_t cid_len)
{
    if((ctx == NULL) || ((cid == NULL) && (cid_len != 0U))) {
        return NOXTLS_RETURN_NULL;
    }
    if((ctx->base.base.version != DTLS_VERSION_1_2) || ((uint32_t)cid_len > NOXTLS_DTLS12_CID_MAX_LEN)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if(ctx->base.base.state != TLS_STATE_INIT) {
        return NOXTLS_RETURN_BAD_STATE;
    }
    if(cid_len != 0U) {
        noxtls_copy_u8(ctx->base.own_connection_id, sizeof(ctx->base.own_connection_id), cid, (size_t)cid_len);
    }
    ctx->base.own_connection_id_len = cid_len;
    ctx->base.cid12_enabled = 1U;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief The Connection ID this endpoint puts in its records.
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[out] cid Connection ID.
 * @param[in,out] cid_len Connection ID length.
 * @return NOXTLS_RETURN_BAD_STATE when connection_id was not negotiated.
 */
noxtls_return_t noxtls_dtls12_get_peer_connection_id(const tls12_context_t *ctx, const uint8_t **cid,
                                                     uint8_t *cid_len)
{
    if((ctx == NULL) || (cid == NULL) || (cid_len == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *cid = NULL;
    *cid_len = 0U;
    if(ctx->base.cid12_negotiated == 0U) {
        return NOXTLS_RETURN_BAD_STATE;
    }
    *cid = ctx->base.peer_connection_id;
    *cid_len = ctx->base.peer_connection_id_len;
    return NOXTLS_RETURN_SUCCESS;
}

/**
 * @brief RFC 9146 6: whether the peer address may follow the last received datagram.
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return 1 when the last record the latest library call received is a tls12_cid record that authenticated and is newer than every one before it, else 0. Update the stored peer address only after this returns 1; never from an unauthenticated datagram.
 */
int noxtls_dtls12_last_record_is_newest(const tls12_context_t *ctx)
{
    return ((ctx != NULL) && (ctx->base.cid12_last_newest != 0U)) ? 1 : 0;
}

/**
 * @brief Read the Connection ID of a datagram's first record to select the connection.
 *
 * The value is unauthenticated: use it only to pick the context that then processes the
 * datagram. A server that routes by CID gives every connection a CID of the same length.
 *
 * @param[in] datagram Datagram.
 * @param[in] len Length of the input data in bytes.
 * @param[in] cid_len Connection ID length.
 * @param[out] cid Connection ID.
 * @return NOXTLS_RETURN_SUCCESS with @p cid pointing into @p datagram, or NOXTLS_RETURN_BAD_DATA when it does not start with a tls12_cid record.
 */
noxtls_return_t noxtls_dtls12_datagram_connection_id(const uint8_t *datagram, uint32_t len, uint8_t cid_len,
                                                     const uint8_t **cid)
{
    if((datagram == NULL) || (cid == NULL)) {
        return NOXTLS_RETURN_NULL;
    }
    *cid = NULL;
    if((cid_len == 0U) || (len < (DTLS_RECORD_HEADER_SIZE + (uint32_t)cid_len)) ||
       (datagram[DTLS_RECORD_TYPE_OFFSET] != TLS_RECORD_TLS12_CID)) {
        return NOXTLS_RETURN_BAD_DATA;
    }
    /* The CID sits where the length field of a classic record header starts. */
    *cid = &datagram[DTLS_RECORD_LENGTH_OFFSET];
    return NOXTLS_RETURN_SUCCESS;
}
#endif /* NOXTLS_FEATURE_DTLS12_CID */
