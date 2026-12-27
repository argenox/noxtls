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

#ifndef NOXTLS_TLS12_H_
#define NOXTLS_TLS12_H_

#include <stdint.h>

#include "noxtls_common.h"
#include "noxtls_hash.h"
#include "noxtls_tls_common.h"
#include "noxtls_dtls_common.h"
#include "noxtls_crypto_provider.h"

#ifdef __cplusplus
extern "C" {
#endif

#include "certs/noxtls_x509_crl_fwd.h"
struct noxtls_x509_verify_policy;
#if NOXTLS_FEATURE_DTLS_ECJPAKE
/* EC-JPAKE exchange state (pake/noxtls_ecjpake.h). */
struct noxtls_ecjpake_ctx_s;
#endif
/* Running handshake transcript hashes (private to noxtls_tls12.c). */
struct tls12_transcript_s;

#if NOXTLS_FEATURE_TLS_SERVER
#define TLS12_SESSION_CACHE_SIZE   NOXTLS_TLS12_SESSION_CACHE_SIZE
#define TLS12_TICKET_CACHE_SIZE    NOXTLS_TLS12_TICKET_CACHE_SIZE
#else
/* Client-only build: no server caches. */
#define TLS12_SESSION_CACHE_SIZE   0U
#define TLS12_TICKET_CACHE_SIZE    0U
#endif
#define TLS12_SESSION_SNI_MAX      255u
/** Largest ticket a client stores (NewSessionTicket). */
#define TLS12_TICKET_MAX_LEN       NOXTLS_TLS12_TICKET_MAX_LEN
/** Length of the opaque tickets this server issues (random cache lookup keys). */
#define TLS12_SERVER_TICKET_LEN    48U
#define TLS12_TICKET_LIFETIME_HINT 86400u
/**
 * Lifetime of a server session-ID cache entry in seconds (RFC 5246 F.1.4 recommends at most
 * 24 hours). An entry older than this is wiped and not resumed. Without a working clock
 * (noxtls_time_unix_seconds() fails) session-ID resumption is refused.
 */
#ifndef TLS12_SESSION_LIFETIME_SECONDS
#define TLS12_SESSION_LIFETIME_SECONDS TLS12_TICKET_LIFETIME_HINT
#endif
#if TLS12_TICKET_MAX_LEN < TLS12_SERVER_TICKET_LEN
#error "NOXTLS_TLS12_TICKET_MAX_LEN must be >= 48"
#endif

/*
 * TLS 1.2 / DTLS 1.2 legacy opt-ins (noxtls_config.h). Both default to 0: a TLS 1.2
 * handshake then negotiates only forward-secret AEAD suites and never signs or accepts a
 * SHA-1 signature. TLS 1.0 / 1.1 connections (NOXTLS_FEATURE_TLS10 / _TLS11) have only
 * CBC suites and MD5 / SHA-1 signatures and are not affected by these switches.
 */
#ifndef NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES
#define NOXTLS_TLS12_ENABLE_LEGACY_CIPHER_SUITES 0
#endif
#ifndef NOXTLS_TLS12_ENABLE_SHA1_SIGNATURES
#define NOXTLS_TLS12_ENABLE_SHA1_SIGNATURES 0
#endif
/** 1 when TLS 1.2 may offer, sign with or accept rsa_pkcs1_sha1 / ecdsa_sha1 (needs SHA-1). */
#if (NOXTLS_TLS12_ENABLE_SHA1_SIGNATURES != 0) && (NOXTLS_FEATURE_SHA1 != 0)
#define NOXTLS_TLS12_SHA1_SIGNATURES 1
#else
#define NOXTLS_TLS12_SHA1_SIGNATURES 0
#endif

/* TLS 1.2 Context */
NOXTLS_MSVC_WARNING_PUSH
NOXTLS_MSVC_DISABLE_PADDING
struct tls12_context_s
{
    dtls_context_t base;            /* Base TLS/DTLS context */
    
    /* Handshake state */
    /** Resumable caller-polled client handshake progress. Internal. */
    uint8_t client_handshake_step;
    /** Resumable caller-polled server handshake progress. Internal. */
    uint8_t server_handshake_step;
    /** Server: whether a client certificate was present in the current handshake. */
    uint8_t handshake_client_cert_present;
    uint8_t client_random[32];      /* Client random */
    uint8_t server_random[32];      /* Server random */
    uint16_t cipher_suite;          /* Selected cipher suite */
    
    /* Keys */
    uint8_t client_write_key[32];   /* Client write key */
    uint8_t server_write_key[32];   /* Server write key */
    uint8_t client_write_iv[16];     /* Client write IV */
    uint8_t server_write_iv[16];    /* Server write IV */
    uint8_t client_write_mac_key[64]; /* Client write MAC key (max: SHA-512/SHA-384 families) */
    uint8_t server_write_mac_key[64]; /* Server write MAC key (max: SHA-512/SHA-384 families) */
    
    /* Sequence numbers */
    uint64_t client_seq_num;        /* Client sequence number */
    uint64_t server_seq_num;        /* Server sequence number */
    
    /* Certificate */
    uint8_t *server_cert;           /* Server certificate (DER); owned on client path */
    uint32_t server_cert_len;       /* Server certificate length */
    const uint8_t **server_cert_chain;      /* Optional intermediate certificates (DER, non-owning) */
    const uint32_t *server_cert_chain_len;  /* Lengths for server_cert_chain entries */
    uint32_t server_cert_chain_count;       /* Number of intermediate certs */
    void *server_cert_parsed;       /* Parsed X.509 view borrowing server_cert (x509_certificate_t*); released after the handshake unless NOXTLS_TLS_RETAIN_PEER_CERT */
    uint8_t *client_cert;           /* Server: received client certificate (DER, leaf only) */
    uint32_t client_cert_len;       /* Server: received client certificate length */
    void *client_cert_parsed;       /* Server: parsed view borrowing client_cert (x509_certificate_t*); released after CertificateVerify unless NOXTLS_TLS_RETAIN_PEER_CERT */

    /** Optional server RSA private key (rsa_key_t*) for Server Key Exchange signature. If set, SKX is signed. */
    void *server_private_rsa;
    /** Optional server ECDSA private key (ecc_key_t*) for ECDHE_ECDSA Server Key Exchange signatures. */
    void *server_private_ecdsa;
    /** Optional ECDSA leaf certificate (DER) for TLS 1.2 when \a server_cert is an RSA fallback (ECDSA-primary servers). */
    const uint8_t *server_ecdsa_leaf_cert;
    uint32_t server_ecdsa_leaf_cert_len;
    /** Optional RSASSA-PSS leaf (DER) + key for TLS 1.2 when the client selects rsa_pss_pss_* only (non-owning pointers). */
    const uint8_t *server_rsa_pss_leaf_cert;
    uint32_t server_rsa_pss_leaf_cert_len;
    void *server_private_rsa_pss_leaf;       /**< rsa_key_t* */
    void *server_rsa_pss_leaf_cert_parsed;   /**< x509_certificate_t*; application-owned (not freed by the library). */
    /** Server: populated by \ref noxtls_tls12_prepare_rsa_server_key_exchange_scheme after ClientHello when RSA SKX signing applies. */
    uint8_t tls12_rsa_skx_scheme_prepared;
    uint16_t tls12_rsa_skx_wire_scheme;
    noxtls_hash_algos_t tls12_rsa_skx_sign_hash;
    uint8_t tls12_rsa_skx_sign_use_pss;           /**< 1: \c noxtls_rsa_sign_pss; 0: PKCS#1 v1.5 \c noxtls_rsa_sign */
    uint8_t tls12_rsa_skx_use_pss_leaf_identity;  /**< 1: send \a server_rsa_pss_leaf_cert and sign with \a server_private_rsa_pss_leaf */
    /** Optional server cipher-suite allowlist (wire IDs). If set, server selects only from this list. */
    const uint16_t *server_cipher_suites;
    /** Number of entries in server_cipher_suites. */
    uint32_t server_cipher_suites_count;
    /** Optional server ALPN protocol list (non-owning pointers). */
    const uint8_t **server_alpn_protocols;
    /** Number of entries in server_alpn_protocols. */
    uint32_t server_alpn_count;
    /** Negotiated ALPN protocol from last handshake (owned buffer). */
    uint8_t negotiated_alpn[NOXTLS_TLS_ALPN_MAX_PROTOCOL_LEN + 1U];
    /** Length of negotiated_alpn; 0 when ALPN was not negotiated. */
    uint16_t negotiated_alpn_len;
    /** Server-issued session ID for TLS 1.2 resumption. */
    uint8_t server_session_id[TLS_SESSION_ID_MAX_LEN];
    uint8_t server_session_id_len;
    /** 1 when resuming a previously established session. */
    uint8_t session_resume;
    /** Optional: crypto provider (PKCS#11/TPM/hardware). When set with server_private_key_handle, server sign uses provider instead of server_private_rsa. */
    const noxtls_crypto_provider_t *crypto_provider;
    /** Provider's handle for server RSA private key. Used when crypto_provider is set for Server Key Exchange / Certificate Verify. */
    noxtls_crypto_key_handle_t server_private_key_handle;

    /* Key exchange */
    uint8_t premaster_secret[66];     /* Premaster secret (RSA 48 bytes, ECDHE up to P-521) */
    uint32_t premaster_secret_len;    /* Premaster secret length */
    uint8_t master_secret[48];        /* Master secret */
    void *ecdhe_ctx;                  /* ECDHE context (tls_ecdhe_context_t*) - for ECDHE key exchange */
    void *dhe_ctx;                     /* DHE context (tls_dhe_context_t*) - for DHE-RSA (FFDHE) key exchange */
    
    /* Handshake transcript: running hash states only (no raw copy of the messages), heap,
     * allocated for the handshake and released when it completes (noxtls_tls12.c). */
    struct tls12_transcript_s *transcript;
    uint32_t handshake_messages_len; /* Handshake bytes absorbed into the transcript (diagnostics) */
    /** Decrypted application data not yet returned by noxtls_tls12_recv (unread remainder of a
     *  record opened in place, or app data seen during a renegotiation handshake). Owned, on demand. */
    uint8_t *pending_app_data;
    uint32_t pending_app_data_off;   /* Read offset into pending_app_data */
    uint32_t pending_app_data_len;   /* Unread bytes at pending_app_data_off */
    
    /* Extensions */
    tls_extensions_t client_extensions;  /* Client Hello extensions */
    tls_extensions_t server_extensions;   /* Server Hello extensions */
    /* RFC 6066 status_request (OCSP stapling) */
    uint8_t client_request_ocsp_status;   /* Client: send status_request extension in ClientHello. */
    uint8_t client_offered_ocsp_status;   /* Server: parsed client status_request(ocsp) extension. */
    uint8_t status_request_negotiated;    /* ServerHello carried status_request (client expects CertificateStatus). */
    uint8_t client_certificate_status_pending; /* Client: Certificate processed, CertificateStatus not yet read (re-entry after WANT_READ). */
    const uint8_t *server_ocsp_response;  /* Server: configured stapled OCSP response DER (non-owning). */
    uint32_t server_ocsp_response_len;    /* Server stapled OCSP response length. */
    uint8_t *peer_ocsp_response;          /* Client: received stapled OCSP response DER (owned). */
    uint32_t peer_ocsp_response_len;      /* Client received stapled OCSP response length. */
    uint8_t *peer_ocsp_issuer_cert;       /* Client: direct issuer DER saved during recv_certificate for OCSP verification (owned, transient). */
    uint32_t peer_ocsp_issuer_cert_len;   /* Client: length of peer_ocsp_issuer_cert. */

    /* Client configuration */
    const uint8_t *server_name;             /* SNI hostname (optional) */
    uint16_t server_name_len;            /* SNI hostname length */
    /** Server (RFC 6066): if non-NULL, ClientHello host_name must match (ASCII, case-insensitive). */
    const uint8_t *server_expect_client_sni;
    /** Server: with \a server_expect_client_sni, send fatal unrecognized_name when set; else warning then continue. */
    uint8_t server_expect_sni_fatal;
    const noxtls_x509_crl_t *verify_crl; /* Optional CRL list for server cert verification (non-owning). */

    /* Renegotiation (RFC 5746): verify_data from previous handshake for renegotiation_info extension */
    uint8_t previous_client_verify_data[48];
    uint8_t previous_server_verify_data[48];
    uint8_t previous_verify_data_len;
    uint8_t renegotiation_in_progress;   /* 1 when handling HelloRequest or received ClientHello (server) */
    uint8_t server_renegotiation_requested; /* 1 after server sent HelloRequest; allows next ClientHello renegotiation */
    uint8_t client_secure_renegotiation_offered; /* RFC 5746: ClientHello included SCSV and/or renegotiation_info */
    uint8_t client_encrypt_then_mac_offered;     /* RFC 7366: ClientHello included encrypt_then_mac extension */
    uint8_t use_encrypt_then_mac;                /* RFC 7366 negotiated for pending/current handshake */
    uint8_t active_read_use_etm;                 /* Active read-epoch EtM flag (switched only on peer CCS) */
    uint8_t active_write_use_etm;                /* Active write-epoch EtM flag (switched only on local CCS) */
    uint16_t active_read_cipher_suite;           /* Active read-epoch suite (0 until peer CCS validated) */
    uint16_t active_write_cipher_suite;          /* Active write-epoch suite (0 until local CCS sent) */
    /** RFC 7627: ClientHello included valid (empty) extended_master_secret extension. */
    uint8_t extended_master_secret_offered;
    /** RFC 7627: ServerHello echoed EMS; master secret uses the session hash through ClientKeyExchange. */
    uint8_t extended_master_secret_negotiated;
    /** Client (RFC 7627): offer extended_master_secret in the TLS 1.2 ClientHello (default 1). */
    uint8_t client_offer_ems;
    /** When session_resume: EMS flag from session/ticket cache entry (for resume policy). */
    uint8_t session_resume_ems;

    /* TLS 1.0 implicit IV: last cipher block of previous record (per direction) */
    uint8_t client_last_cipher_block[16];
    uint8_t server_last_cipher_block[16];

    /* Optional caller-supplied record workspace (tls12_set_workspaces). Records are protected in
     * the record TX buffer and opened in place in their receive buffer, so none is allocated. */
    uint8_t *record_workspace;
    uint8_t record_workspace_owned;    /* 1 if allocated by context init, 0 if supplied by caller */
    /* Reusable handshake workspace: build/parse client_hello, certificate, server_key_exchange, etc. (one at a time). Size TLS_HANDSHAKE_WORKSPACE_SIZE. */
    uint8_t *handshake_workspace;
    uint8_t handshake_workspace_owned; /* 1 if allocated by context init, 0 if supplied by caller */

    /* RFC 7250 Raw Public Keys (RPK): certificate type negotiation and result */
    uint8_t server_use_rpk;              /* Server: 1 = send SubjectPublicKeyInfo in Certificate (server_cert holds SPKI DER) */
    uint8_t server_certificate_type;     /* Client: negotiated type from ServerHello ext 20; Server: type we chose (e.g. TLS_CERT_TYPE_RAW_PUBLIC_KEY) */
    uint8_t client_certificate_type;     /* Client: negotiated type from ServerHello ext 19 (for client auth); Server: type we request */
    uint8_t server_cert_is_rpk;          /* Client: 1 after recv_certificate when server sent RPK (server_cert = SubjectPublicKeyInfo; verify out-of-band) */
    uint8_t client_accept_server_rpk;    /* Client: 1 = send server_certificate_type ext with RPK in ClientHello */
    uint8_t client_offer_client_rpk;     /* Client: 1 = send client_certificate_type ext with RPK in ClientHello (for client auth) */
    uint8_t request_client_auth;         /* Server: 1 = send CertificateRequest and process client Certificate/CertificateVerify */
    uint8_t require_client_auth;         /* Server: fail when the client sends an empty Certificate */
    uint8_t client_auth_requested;       /* Client: 1 after CertificateRequest received */
    uint16_t client_cv_scheme;           /* Client: CertificateVerify scheme chosen from CertificateRequest (0 = none) */
    const uint8_t *own_client_cert;      /* Client: DER leaf to send (non-owning); NULL = empty Certificate */
    uint32_t own_client_cert_len;
    void *client_private_rsa;            /* Client: rsa_key_t* for CertificateVerify */
    void *client_private_ecdsa;          /* Client: ecc_key_t* for CertificateVerify */
    uint16_t client_hello_version;       /* Server: raw ClientHello legacy_version from peer. */
    /** Server: 1 until first application record is sent as 1 byte then remainder (BEAST interop when
     *  ClientHello legacy_version is TLS 1.0 but the connection negotiates TLS 1.2). */
    uint8_t tls12_beast_split_first_appdata;
    /** Client (RFC 7507): include TLS_FALLBACK_SCSV in ClientHello cipher suites. */
    uint8_t client_send_fallback_scsv;
    /** Client: optional allow-list of cipher suites offered (non-owning); NULL offers the defaults. */
    const uint16_t *client_cipher_suites;
    uint32_t client_cipher_suites_count;
    /** Client: optional allow-list of named groups (supported_groups; also enforced on ServerKeyExchange). */
    const uint16_t *client_groups;
    uint32_t client_groups_count;
    /** Client: optional signature_algorithms list (also enforced on ServerKeyExchange). */
    const uint16_t *client_sig_algs;
    uint32_t client_sig_algs_count;

    /* RFC 8446 §4.1.3: when 1, ServerHello.random last 8 bytes are fixed for TLS-1.3-capable server negotiating TLS 1.2 (unified API sets this). */
    uint8_t rfc8446_tls13_downgrade_sh_random;

    /* RFC 6066 Maximum Fragment Length: 0 = not used; 1=512, 2=1024, 3=2048, 4=4096 (code). Negotiated max plaintext record payload in bytes. */
    uint8_t max_fragment_length_code;    /* Client: requested code (1-4). Server: selected code echoed in ServerHello. */
    uint8_t configured_max_fragment_length_code; /* Local policy retained while a server parses ClientHello. */
    uint16_t max_record_payload;         /* Negotiated max record payload (plaintext). 0 = use TLS_MAX_RECORD_SIZE. */

    /* RFC 6520 Heartbeat */
    uint8_t heartbeat_enabled;           /* Runtime toggle; default 0 after init. 1 = advertise/process RFC 6520 heartbeat. */
    uint8_t heartbeat_negotiated;        /* 1 when heartbeat extension is negotiated for current connection. */
    uint8_t heartbeat_peer_mode;         /* Mode received from peer extension (1 or 2). */
    uint8_t client_heartbeat_mode;       /* Server-side: mode offered by client in ClientHello extension. */

    /* Client: record peeked after ServerHello to distinguish full vs abbreviated resume. */
    uint8_t *client_pending_record;
    uint32_t client_pending_record_len;
    uint8_t client_pending_record_type;
    /* Persistent handshake stream reassembly for caller-polled transports. */
    uint8_t *handshake_rx_buffer;
    uint32_t handshake_rx_buffer_len;
    /* Client: 1 if ClientHello included session_ticket (empty or with ticket). */
    uint8_t client_offered_session_ticket;
    /** Opaque ticket used to resume this handshake (cache lookup key); owned, exact length. */
    uint8_t *resumption_identity;
    uint16_t resumption_identity_len;
    /** Most recently issued/received ticket for a future connection; owned, exact length. */
    uint8_t *next_session_identity;
    uint16_t next_session_identity_len;
    /** Client: ServerHello echoed session_ticket; expect NewSessionTicket before CCS. */
    uint8_t session_ticket_negotiated;
    /** Client: 1 after a NewSessionTicket was received in this handshake. */
    uint8_t new_session_ticket_received;

    /* Consecutive empty app-data records / warning alerts (BoringSSL-compatible limits). */
    uint8_t empty_record_count;
    uint8_t warning_alert_count;

    /** Server: optional explicit client-certificate policy (non-owning); overrides the global trust store. */
    const struct noxtls_x509_verify_policy *client_verify_policy;
#if NOXTLS_FEATURE_DTLS_ECJPAKE
    /** EC-JPAKE state (draft-cragie-tls-ecjpake-01); non-NULL after noxtls_tls12_set_ecjpake_password(). Owned. */
    struct noxtls_ecjpake_ctx_s *ecjpake;
#endif
};
#ifndef NOXTLS_TLS12_CONTEXT_T_DEFINED
#define NOXTLS_TLS12_CONTEXT_T_DEFINED
typedef struct tls12_context_s tls12_context_t;
#endif
NOXTLS_MSVC_WARNING_POP

/* Server resumption cache entries. The ClientHello host_name and the negotiated ALPN protocol
 * are only compared on resumption, so they are kept as SHA-256 digests. */
typedef struct {
    uint8_t id[TLS_SESSION_ID_MAX_LEN];
    uint8_t id_len;
    uint8_t master_secret[48];
    uint16_t cipher_suite;
    uint8_t sni_digest[32];         /* SHA-256 of the ClientHello host_name (sni_present != 0) */
    uint8_t sni_present;
    uint8_t extended_master_secret; /* RFC 7627: session established with EMS */
    uint8_t server_binding[32];     /* SHA-256 of issuing server config (leaf certs, version, cert type) */
    int64_t issued_at;              /* Unix seconds when cached (TLS12_SESSION_LIFETIME_SECONDS) */
    uint8_t in_use;
} tls12_session_cache_entry_t;

typedef struct {
    uint8_t ticket[TLS12_SERVER_TICKET_LEN];
    uint16_t ticket_len;
    uint8_t master_secret[48];
    uint16_t cipher_suite;
    uint8_t alpn_digest[32];        /* SHA-256 of the negotiated ALPN protocol (alpn_present != 0) */
    uint8_t alpn_present;
    uint8_t sni_digest[32];         /* SHA-256 of the ClientHello host_name (sni_present != 0) */
    uint8_t sni_present;
    uint8_t extended_master_secret;
    int64_t issued_at;              /* Unix seconds when cached (fail closed on < 0 / backward skew) */
    uint32_t lifetime_hint;
    uint8_t server_binding[32];     /* SHA-256 of issuing server config (leaf certs, version, cert type) */
    uint8_t in_use;
} tls12_ticket_cache_entry_t;

/* TLS 1.2 Functions */
noxtls_return_t noxtls_tls12_context_init(tls12_context_t *ctx, tls_role_t role);
/** Initialize context for a specific TLS version (e.g. TLS_VERSION_1_0, TLS_VERSION_1_1, TLS_VERSION_1_2). */
noxtls_return_t noxtls_tls12_context_init_with_version(tls12_context_t *ctx, tls_role_t role, uint16_t version);
noxtls_return_t noxtls_dtls12_context_init(tls12_context_t *ctx, tls_role_t role);
noxtls_return_t noxtls_tls12_context_free(tls12_context_t *ctx);
/**
 * Replace internally allocated TLS 1.2 workspaces with caller-provided buffers.
 * Call after context_init and before connect/accept.
 */
noxtls_return_t tls12_set_workspaces(tls12_context_t *ctx,
                                     uint8_t *record_workspace,
                                     uint32_t record_workspace_len,
                                     uint8_t *handshake_workspace,
                                     uint32_t handshake_workspace_len);
noxtls_return_t noxtls_tls12_connect(tls12_context_t *ctx);
/** Advance an initial TLS 1.2 client handshake without blocking. */
noxtls_return_t noxtls_tls12_connect_poll(tls12_context_t *ctx);
/** Client: resume TLS 1.2 after TLS 1.3 ClientHello + TLS 1.2 ServerHello (takes ownership of both buffers on success). */
noxtls_return_t noxtls_tls12_client_resume_from_tls13_downgrade(tls12_context_t *ctx,
                                                                uint8_t *client_hello_transcript,
                                                                uint32_t client_hello_transcript_len,
                                                                uint8_t *server_hello_handshake,
                                                                uint32_t server_hello_handshake_len);
noxtls_return_t noxtls_tls12_accept(tls12_context_t *ctx);
/** Advance an initial TLS 1.2 server handshake without blocking. */
noxtls_return_t noxtls_tls12_accept_poll(tls12_context_t *ctx);
noxtls_return_t tls12_compute_master_secret(tls12_context_t *ctx, const uint8_t *premaster_secret, uint32_t premaster_secret_len);  /* Compute master secret from premaster secret */
noxtls_return_t tls12_derive_keys(tls12_context_t *ctx);  /* Derive keys from master secret */
noxtls_return_t noxtls_tls12_send(tls12_context_t *ctx, const uint8_t *data, uint32_t len);
noxtls_return_t noxtls_tls12_recv(tls12_context_t *ctx, uint8_t *data, uint32_t *len);
noxtls_return_t noxtls_tls12_close(tls12_context_t *ctx);
/**
 * @brief Wipe the process-global TLS 1.2 resumption state.
 *
 * Clears the server session-ID cache, the server ticket cache and the client session (ticket
 * and master secret). Master secrets otherwise stay in static memory until their slot is
 * reused. Not synchronised: call when no TLS 1.2 handshake is in progress.
 */
void noxtls_tls12_session_stores_clear(void);
/** Client-side TLS 1.2 session ticket cache (for BoGo/multi-connection resume). */
int noxtls_tls12_client_session_has_ticket(void);
uint16_t noxtls_tls12_client_session_ticket_len(void);
/** Returns 1 when a ticket is cached for exactly this server_name (NULL/0 matches only an unnamed session). */
int noxtls_tls12_client_session_matches_name(const uint8_t *server_name, uint16_t server_name_len);
noxtls_return_t noxtls_tls12_client_session_copy_ticket(uint8_t *out, uint16_t out_cap, uint16_t *out_len);

/** Server: send HelloRequest to ask client to renegotiate (RFC 5746). */
noxtls_return_t noxtls_tls12_send_hello_request(tls12_context_t *ctx);

/* TLS 1.2 Client Handshake Functions */
noxtls_return_t noxtls_tls12_send_client_hello(tls12_context_t *ctx);
noxtls_return_t noxtls_tls12_recv_server_hello(tls12_context_t *ctx);
noxtls_return_t noxtls_tls12_recv_certificate(tls12_context_t *ctx);
noxtls_return_t noxtls_tls12_recv_server_key_exchange(tls12_context_t *ctx);
noxtls_return_t noxtls_tls12_recv_server_hello_done(tls12_context_t *ctx);
noxtls_return_t noxtls_tls12_send_client_key_exchange(tls12_context_t *ctx);
noxtls_return_t noxtls_tls12_send_change_cipher_spec(tls12_context_t *ctx);
noxtls_return_t noxtls_tls12_send_finished(tls12_context_t *ctx);
noxtls_return_t noxtls_tls12_recv_change_cipher_spec(tls12_context_t *ctx);
noxtls_return_t noxtls_tls12_recv_finished(tls12_context_t *ctx);

/* TLS 1.2 Server Handshake Functions */
noxtls_return_t noxtls_tls12_recv_client_hello(tls12_context_t *ctx);
noxtls_return_t noxtls_tls12_send_server_hello(tls12_context_t *ctx);
noxtls_return_t noxtls_tls12_send_certificate(tls12_context_t *ctx);
noxtls_return_t noxtls_tls12_send_server_key_exchange(tls12_context_t *ctx);
noxtls_return_t noxtls_tls12_send_certificate_request(tls12_context_t *ctx);
noxtls_return_t noxtls_tls12_send_server_hello_done(tls12_context_t *ctx);
noxtls_return_t noxtls_tls12_recv_client_key_exchange(tls12_context_t *ctx);
noxtls_return_t noxtls_tls12_recv_change_cipher_spec_client(tls12_context_t *ctx);
noxtls_return_t noxtls_tls12_recv_finished_client(tls12_context_t *ctx);
noxtls_return_t noxtls_tls12_send_change_cipher_spec_server(tls12_context_t *ctx);
noxtls_return_t noxtls_tls12_send_finished_server(tls12_context_t *ctx);

/** Internal library helper: send a TLS 1.2 handshake message (plaintext initially, protected during renegotiation). */
noxtls_return_t noxtls_tls12_send_handshake_record_internal(tls12_context_t *ctx, const uint8_t *msg, uint32_t msg_len);
/** Internal library helper: send a TLS 1.2 alert (protected whenever write keys are active / renegotiating). */
noxtls_return_t noxtls_tls12_send_alert_internal(tls12_context_t *ctx, uint8_t level, uint8_t desc);

/** Optional synchronization hooks for process-global TLS 1.2 session/ticket caches. */
#ifndef NOXTLS_TLS12_CACHE_LOCK
#define NOXTLS_TLS12_CACHE_LOCK()   ((void)0)
#endif
#ifndef NOXTLS_TLS12_CACHE_UNLOCK
#define NOXTLS_TLS12_CACHE_UNLOCK() ((void)0)
#endif

/** Set server RSA private key (rsa_key_t*) for Server Key Exchange signature. Call before handshake if using ECDHE_RSA. */
void noxtls_tls12_set_server_private_rsa(tls12_context_t *ctx, void *rsa_key);
/** Set server ECDSA private key (ecc_key_t*) for ECDHE_ECDSA Server Key Exchange / CertificateVerify. */
void noxtls_tls12_set_server_private_ecdsa(tls12_context_t *ctx, void *ecc_key);
/** Set optional ECDSA leaf certificate (DER) for Certificate when negotiating ECDHE_ECDSA cipher suites. */
void noxtls_tls12_set_server_ecdsa_leaf_certificate(tls12_context_t *ctx, const uint8_t *der, uint32_t der_len);
/** Optional TLS 1.2 RSASSA-PSS leaf + key for rsa_pss_pss_*-only clients (tlsfuzzer); \a parsed_cert is optional, non-owning. */
void noxtls_tls12_set_server_rsa_pss_leaf_material(tls12_context_t *ctx, const uint8_t *der, uint32_t der_len, void *rsa_key, void *parsed_cert);
/** Server: choose RSA SKX signature scheme from ClientHello \c signature_algorithms (RFC 5246 / PSS code points). */
noxtls_return_t noxtls_tls12_prepare_rsa_server_key_exchange_scheme(tls12_context_t *ctx);
/** Set server cipher-suite allowlist (wire IDs). Call before handshake. */
void noxtls_tls12_set_server_cipher_suites(tls12_context_t *ctx, const uint16_t *suites, uint32_t count);
/** Server: set supported ALPN protocol names (non-owning). */
void noxtls_tls12_set_server_alpn_protocols(tls12_context_t *ctx, const uint8_t **protocols, uint32_t count);
/** Server (RFC 6066): require ClientHello SNI host_name to match \a ascii_hostname (case-insensitive). NULL disables. */
void noxtls_tls12_set_server_expected_client_sni(tls12_context_t *ctx, const uint8_t *ascii_hostname, int mismatch_fatal);
/** Set optional server certificate chain (intermediate certs only, DER). */
void noxtls_tls12_set_server_certificate_chain(tls12_context_t *ctx,
                                               const uint8_t **certs,
                                               const uint32_t *cert_lens,
                                               uint32_t cert_count);
/** Set optional crypto provider and server key handle for server sign (SKX) and decrypt (Client Key Exchange). Use instead of server_private_rsa when key is in HSM/TPM. */
void noxtls_tls12_set_crypto_provider_server(tls12_context_t *ctx, const noxtls_crypto_provider_t *provider, noxtls_crypto_key_handle_t server_key_handle);
/** Set optional CRL chain for certificate revocation checks during peer cert verification. */
void noxtls_tls12_set_verify_crl(tls12_context_t *ctx, const noxtls_x509_crl_t *crl);
/** RFC 7250: Server uses Raw Public Key. Set server_cert/server_cert_len to SubjectPublicKeyInfo (DER). Call before handshake. */
void noxtls_tls12_set_server_use_rpk(tls12_context_t *ctx, int use_rpk);
/** RFC 7250: Client accepts server RPK (sends server_certificate_type extension). Call before connect. */
void noxtls_tls12_set_client_accept_server_rpk(tls12_context_t *ctx, int accept);
/** RFC 7250: Client can send RPK for client auth (sends client_certificate_type extension). Call before connect. */
void noxtls_tls12_set_client_offer_client_rpk(tls12_context_t *ctx, int offer);
void noxtls_tls12_set_client_fallback_scsv(tls12_context_t *ctx, int enable);
/** Client (RFC 7627): offer extended_master_secret in the TLS 1.2 ClientHello (on by default). Call before connect. */
void noxtls_tls12_set_client_extended_master_secret(tls12_context_t *ctx, int enable);
/** Server: request client certificate authentication (TLS 1.2 CertificateRequest). Call before accept. */
void noxtls_tls12_request_client_auth(tls12_context_t *ctx, int request);
/** Server: require a non-empty client certificate (implies request). */
void noxtls_tls12_require_client_auth(tls12_context_t *ctx, int require);
/**
 * Server: verify client certificates against an explicit policy (trust anchors,
 * key usage, EKU, time source) instead of the global trust store. When set,
 * verification fails closed if the policy has no anchors. The policy must stay
 * valid for the lifetime of the handshake. required_eku must be zero or exactly
 * X509_EKU_CLIENT_AUTH; clientAuth is mandatory in either case. NULL restores
 * the global behavior.
 */
void noxtls_tls12_set_client_verify_policy(tls12_context_t *ctx,
                                           const struct noxtls_x509_verify_policy *policy);
/**
 * Return sizeof(tls12_context_t) as compiled into the library. Consumers compare
 * it with their own sizeof to detect a noxtls_config.h mismatch (for example a
 * different NOXTLS_TLS_MAX_RECORD_SIZE) before using a context.
 */
uint32_t noxtls_tls12_context_size(void);
/**
 * Server: return the verified client leaf certificate after the handshake.
 * \p der / \p der_len receive the leaf DER; it stays valid until the context is freed
 * (or a renegotiation replaces it). \p parsed (optional) receives the parsed
 * x509_certificate_t as an opaque pointer. With NOXTLS_TLS_RETAIN_PEER_CERT=0 (default)
 * the parsed view is released after the client CertificateVerify: *parsed is then NULL
 * and the call returns NOXTLS_RETURN_NOT_SUPPORTED ("not retained") although \p der is
 * filled; parse the DER with noxtls_x509_certificate_parse_der_nocopy() instead. With
 * NOXTLS_TLS_RETAIN_PEER_CERT=1 the parsed pointer stays valid until the context is freed.
 * Returns NOXTLS_RETURN_FAILED when no client certificate was accepted.
 */
noxtls_return_t noxtls_tls12_get_client_certificate(const tls12_context_t *ctx,
                                                    const uint8_t **der,
                                                    uint32_t *der_len,
                                                    const void **parsed);
/** Client: set RSA certificate + key for CertificateRequest response. Call before connect. */
noxtls_return_t noxtls_tls12_set_client_cert_rsa(tls12_context_t *ctx, const uint8_t *cert_der,
                                                uint32_t cert_len, void *rsa_key);
/** Client: set ECDSA certificate + key for CertificateRequest response. Call before connect. */
noxtls_return_t noxtls_tls12_set_client_cert_ecdsa(tls12_context_t *ctx, const uint8_t *cert_der,
                                                  uint32_t cert_len, void *ecc_key);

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
void noxtls_tls12_set_client_cipher_suites(tls12_context_t *ctx, const uint16_t *suites, uint32_t count);
/** @brief Client: restrict supported_groups (see noxtls_tls12_set_client_cipher_suites()). */
void noxtls_tls12_set_client_groups(tls12_context_t *ctx, const uint16_t *groups, uint32_t count);
/** @brief Client: restrict signature_algorithms (see noxtls_tls12_set_client_cipher_suites()). */
void noxtls_tls12_set_client_signature_algorithms(tls12_context_t *ctx, const uint16_t *algs, uint32_t count);

/** RFC 6066: Set max fragment length (client or server). code: 0 = disabled, 1=512, 2=1024, 3=2048, 4=4096 bytes. Call before handshake. */
void noxtls_tls12_set_max_fragment_length(tls12_context_t *ctx, uint8_t code);
/** RFC 6520: Enable/disable heartbeat extension and record handling (TLS 1.2). */
void noxtls_tls12_set_heartbeat(tls12_context_t *ctx, int enable);
/** RFC 6066 status_request: Client advertises OCSP stapling request (CertificateStatus). */
void noxtls_tls12_set_client_request_ocsp_status(tls12_context_t *ctx, int enable);
/** RFC 6066 status_request: Server configures stapled OCSP response (DER, non-owning). */
void noxtls_tls12_set_server_ocsp_response(tls12_context_t *ctx, const uint8_t *ocsp_der, uint32_t ocsp_len);
/** RFC 6066 status_request: Client retrieves stapled OCSP response received from peer. */
noxtls_return_t noxtls_tls12_get_peer_ocsp_response(const tls12_context_t *ctx,
                                                    const uint8_t **ocsp_der,
                                                    uint32_t *ocsp_len);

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
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, NOXTLS_RETURN_INVALID_PARAM or NOXTLS_RETURN_FAILED
 *         (handshake not complete).
 */
noxtls_return_t noxtls_tls12_export_keying_material(const tls12_context_t *ctx,
                                                    const uint8_t *label, uint32_t label_len,
                                                    const uint8_t *context, uint32_t context_len,
                                                    int use_context,
                                                    uint8_t *output, uint32_t output_len);

#ifdef __cplusplus
}
#endif

#endif /* NOXTLS_TLS12_H_ */

