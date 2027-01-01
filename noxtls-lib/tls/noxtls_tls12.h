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
* File:    noxtls_tls12.h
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
#include "noxtls_tls_app.h"
#include "common/noxtls_threading.h"
#include "noxtls_dtls_common.h"
#include "noxtls_crypto_provider.h"
#include "noxtls_tls_psk.h"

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
/* Server role keeps (or seals) resumption state: built-in tables, stateless tickets or an
 * application session cache. */
#if NOXTLS_FEATURE_TLS_SERVER && ((NOXTLS_TLS12_SESSION_CACHE_SIZE > 0U) || (NOXTLS_TLS12_TICKET_CACHE_SIZE > 0U) || \
    NOXTLS_FEATURE_TLS_STATELESS_TICKETS || NOXTLS_FEATURE_TLS_SESSION_CACHE_CALLBACKS)
#define NOXTLS_TLS12_SERVER_STATE 1
#else
#define NOXTLS_TLS12_SERVER_STATE 0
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

/**
 * Client-side state needed to resume a TLS 1.2 / DTLS 1.2 session by ticket (RFC 5077).
 * It holds the master secret: protect stored copies and wipe them when done.
 */
typedef struct
{
    uint8_t ticket[TLS12_TICKET_MAX_LEN];
    uint16_t ticket_len;
    uint8_t master_secret[48];
    uint16_t cipher_suite;
    uint16_t version;
    uint8_t extended_master_secret;
    uint8_t server_name_present;    /* 1 when the session was verified for a server_name */
    uint8_t server_name_digest[32]; /* SHA-256 of that name */
    /* SHA-256 of the client's raw public key pin and verify policy (noxtls_tls12_session_import()). */
    uint8_t trust_fingerprint[32];
} noxtls_tls12_session_t;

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
    /** Number of entries in server_alpn_protocols. A client keeps its offered list in the same two fields. */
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
    uint8_t client_certificate_type;     /* Client: negotiated type from ServerHello ext 19 (for client auth); Server: type we selected for the client (RPK only with a pinned client key) */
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
#if NOXTLS_FEATURE_TLS_CERTIFICATE_AUTHORITIES
    /* Server: caller-owned CA list of the CertificateRequest. */
    const uint8_t *ca_names;
    uint32_t ca_names_len;
    noxtls_tls_cert_authorities_cb_t ca_request_cb;
    void *ca_request_cb_data;
#endif
    /** Client: ServerHello echoed session_ticket; expect NewSessionTicket before CCS. */
    uint8_t session_ticket_negotiated;
    /** Client: 1 after a NewSessionTicket was received in this handshake. */
    uint8_t new_session_ticket_received;

    /* Consecutive empty app-data records / warning alerts (BoringSSL-compatible limits). */
    uint8_t empty_record_count;
    uint8_t warning_alert_count;

    /** Optional explicit peer-certificate policy (non-owning); overrides the global trust store.
     *  Server: client certificates. Client: the server certificate. */
    const struct noxtls_x509_verify_policy *client_verify_policy;
#if NOXTLS_FEATURE_DTLS_ECJPAKE
    /** EC-JPAKE state (draft-cragie-tls-ecjpake-01); non-NULL after noxtls_tls12_set_ecjpake_password(). Owned. */
    struct noxtls_ecjpake_ctx_s *ecjpake;
#endif
#if NOXTLS_FEATURE_TLS_APP_CALLBACKS
    /** Application callbacks (non-owning), see noxtls_tls12_set_app_hooks(). */
    const struct noxtls_tls_app_hooks *app_hooks;
#endif
#if NOXTLS_FEATURE_THREADING
    /* Client: the session offered in this ClientHello, copied from the process-global client
     * session so that another connection replacing it cannot break this resumption. */
    uint8_t offered_master_secret[48];
    uint16_t offered_cipher_suite;
    uint16_t offered_version;
    uint8_t offered_ems;
    uint8_t offered_valid;
#endif
#if NOXTLS_FEATURE_TLS12_PSK
    /** PSK configuration and handshake state (private to noxtls_tls12_psk.c). Owned. */
    struct noxtls_tls12_psk_s *psk;
#endif
    /* 1 once the ChangeCipherSpec of the current keys was sent / received. Cleared when
     * new keys are derived: a second ChangeCipherSpec would restart the record sequence
     * number under the same key. */
    uint8_t ccs_write_done;
    uint8_t ccs_read_done;
    /* Client: per-connection session (noxtls_tls12_session_import()), owned. */
    noxtls_tls12_session_t *own_session;
    uint8_t session_isolated;    /* 1: neither offer nor store the process-global client session */
    uint8_t session_exportable;  /* 1 once the server Finished of the current keys verified */
    uint8_t trust_fingerprint[32]; /* Client: trust configuration of the current handshake */
    uint8_t trust_fingerprint_valid;
#if NOXTLS_FEATURE_TLS12_RECORD_SIZE_LIMIT
    uint16_t record_size_limit;           /* Configured record_size_limit (0: client does not offer). */
    uint16_t record_size_limit_rx;        /* Negotiated: largest plaintext the peer may send (0: none). */
#endif
#if NOXTLS_FEATURE_DTLS_SRTP
    uint16_t srtp_profiles[NOXTLS_SRTP_PROFILES_MAX]; /* RFC 5764 profiles to offer / accept. */
    uint8_t srtp_profile_count;
    uint16_t srtp_profile;                /* Negotiated profile (0: none). */
#endif
#if NOXTLS_FEATURE_ASYNC_PRIVATE_KEY
    noxtls_crypto_key_handle_t client_private_key_handle; /* Provider-held client key. */
    uint8_t *async_cke;                   /* ClientKeyExchange kept while rsa_decrypt is pending. */
    uint32_t async_cke_len;
    uint8_t async_blocking;               /* connect()/accept() suspended: continue in the poll machine. */
#endif
    /* SubjectPublicKeyInfo the peer's raw public key must equal (non-owning): the server's for a
     * client, the client's for a server. */
    const uint8_t *rpk_expected_peer;
    uint32_t rpk_expected_peer_len;
    /** Client: largest FFDHE group accepted, in bits; 0 = NOXTLS_TLS12_CLIENT_MAX_DHE_BITS. */
    uint16_t client_max_dhe_bits;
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

/**
 * @brief TLS 1.2 Functions
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] role TLS endpoint role (client or server).
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_context_init(tls12_context_t *ctx, tls_role_t role);
/**
 * @brief Initialize context for a specific TLS version (e.g. TLS_VERSION_1_0, TLS_VERSION_1_1, TLS_VERSION_1_2).
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] role TLS endpoint role (client or server).
 * @param[in] version Version.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_context_init_with_version(tls12_context_t *ctx, tls_role_t role, uint16_t version);
/**
 * @brief Handle DTLS 1.2 context Initialize.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] role TLS endpoint role (client or server).
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_dtls12_context_init(tls12_context_t *ctx, tls_role_t role);
/**
 * @brief Handle TLS 1.2 context Release.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_context_free(tls12_context_t *ctx);
/**
 * @brief Replace internally allocated TLS 1.2 workspaces with caller-provided buffers. Call after context_init and before connect/accept.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in,out] record_workspace Record workspace.
 * @param[in] record_workspace_len Record workspace length.
 * @param[in,out] handshake_workspace Handshake workspace.
 * @param[in] handshake_workspace_len Handshake workspace length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls12_set_workspaces(tls12_context_t *ctx,
                                     uint8_t *record_workspace,
                                     uint32_t record_workspace_len,
                                     uint8_t *handshake_workspace,
                                     uint32_t handshake_workspace_len);
/**
 * @brief Connect TLS 1.2 state.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_connect(tls12_context_t *ctx);
/**
 * @brief Advance an initial TLS 1.2 client handshake without blocking.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_connect_poll(tls12_context_t *ctx);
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
                                                                uint32_t server_hello_handshake_len);
/**
 * @brief Accept TLS 1.2 state.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_accept(tls12_context_t *ctx);
/**
 * @brief Advance an initial TLS 1.2 server handshake without blocking.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_accept_poll(tls12_context_t *ctx);
/**
 * @brief Compute TLS 1.2 master secret.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] premaster_secret Premaster secret.
 * @param[in] premaster_secret_len Premaster secret length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls12_compute_master_secret(tls12_context_t *ctx, const uint8_t *premaster_secret, uint32_t premaster_secret_len);  /* Compute master secret from premaster secret */
/**
 * @brief Derive TLS 1.2 keys.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t tls12_derive_keys(tls12_context_t *ctx);  /* Derive keys from master secret */
/**
 * @brief Send TLS 1.2 state.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] data Input data buffer.
 * @param[in] len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_send(tls12_context_t *ctx, const uint8_t *data, uint32_t len);
/**
 * @brief Receive TLS 1.2 state.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in,out] data Input data buffer.
 * @param[in,out] len Length of the buffer in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_recv(tls12_context_t *ctx, uint8_t *data, uint32_t *len);
#if NOXTLS_FEATURE_TLS_PEEK
/**
 * @brief Decrypted application bytes buffered in the connection: a receive or peek of up to this many bytes completes without reading the transport. Records that are still in the transport, or only partly received, are not counted (NOXTLS_FEATURE_TLS_PEEK).
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_tls12_pending(const tls12_context_t *ctx);
/**
 * @brief Like noxtls_tls12_recv() but the data stays buffered for the next receive. When nothing is buffered one record is received first, which needs a temporary record-sized allocation; the same return codes as receive apply. A *len of 0 with success means the peer closed the connection (NOXTLS_FEATURE_TLS_PEEK).
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in,out] data Input data buffer.
 * @param[in,out] len Length of the buffer in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_peek(tls12_context_t *ctx, uint8_t *data, uint32_t *len);
#endif
/**
 * @brief Close TLS 1.2 state.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_close(tls12_context_t *ctx);
/**
 * @brief Wipe the process-global TLS 1.2 resumption state.
 *
 * Clears the server session-ID cache, the server ticket cache and the client session (ticket
 * and master secret). Master secrets otherwise stay in static memory until their slot is
 * reused. Not synchronised: call when no TLS 1.2 handshake is in progress.
 */
void noxtls_tls12_session_stores_clear(void);
/**
 * @brief Client: copy the resumable session of this connection into caller storage.
 *
 * Valid once the server Finished has verified, also after the connection is closed.
 *
 * @param[in] ctx Client context.
 * @param[out] session Destination; wiped first, left empty on failure.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, NOXTLS_RETURN_BAD_STATE (no completed client handshake) or NOXTLS_RETURN_FAILED (the server issued no usable ticket).
 */
noxtls_return_t noxtls_tls12_session_export(const tls12_context_t *ctx, noxtls_tls12_session_t *session);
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
noxtls_return_t noxtls_tls12_session_import(tls12_context_t *ctx, const noxtls_tls12_session_t *session);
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
noxtls_return_t noxtls_tls12_set_global_session_cache(tls12_context_t *ctx, int enable);

/**
 * @brief Client-side TLS 1.2 session ticket cache (for BoGo/multi-connection resume).
 *
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_tls12_client_session_has_ticket(void);
/**
 * @brief Handle TLS 1.2 client session ticket length.
 *
 * @return Computed value.
 */
uint16_t noxtls_tls12_client_session_ticket_len(void);
/**
 * @brief Returns 1 when a ticket is cached for exactly this server_name (NULL/0 matches only an unnamed session).
 *
 * @param[in] server_name Server name.
 * @param[in] server_name_len Server name length.
 * @return Non-zero / status value on success, or 0 / negative on failure.
 */
int noxtls_tls12_client_session_matches_name(const uint8_t *server_name, uint16_t server_name_len);
/**
 * @brief Handle TLS 1.2 client session copy ticket.
 *
 * @param[out] out Output buffer.
 * @param[in] out_cap Out capacity.
 * @param[out] out_len Receives the number of bytes written.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_client_session_copy_ticket(uint8_t *out, uint16_t out_cap, uint16_t *out_len);

/**
 * @brief Server: send HelloRequest to ask client to renegotiate (RFC 5746).
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_send_hello_request(tls12_context_t *ctx);

/**
 * @brief TLS 1.2 Client Handshake Functions
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_send_client_hello(tls12_context_t *ctx);
/**
 * @brief Receive TLS 1.2 server hello.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_recv_server_hello(tls12_context_t *ctx);
/**
 * @brief Receive TLS 1.2 certificate.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_recv_certificate(tls12_context_t *ctx);
/**
 * @brief Receive TLS 1.2 server key exchange.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_recv_server_key_exchange(tls12_context_t *ctx);
/**
 * @brief Receive TLS 1.2 server hello done.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_recv_server_hello_done(tls12_context_t *ctx);
/**
 * @brief Send TLS 1.2 client key exchange.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_send_client_key_exchange(tls12_context_t *ctx);
/**
 * @brief The ChangeCipherSpec functions (this one and the recv and _server / _client variants) are handshake steps: each switches to the new keys and restarts the record sequence number. They are allowed only during a handshake and once per set of keys.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_BAD_STATE on an established or closed connection, or when the ChangeCipherSpec of the current keys was already sent (or received).
 */
noxtls_return_t noxtls_tls12_send_change_cipher_spec(tls12_context_t *ctx);
/**
 * @brief Send TLS 1.2 finished.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_send_finished(tls12_context_t *ctx);
/**
 * @brief Receive TLS 1.2 change cipher spec.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_recv_change_cipher_spec(tls12_context_t *ctx);
/**
 * @brief Receive TLS 1.2 finished.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_recv_finished(tls12_context_t *ctx);

#if NOXTLS_FEATURE_TLS_CERTIFICATE_AUTHORITIES
/**
 * @brief Server: name the accepted certificate authorities in the TLS 1.2 / DTLS 1.2 CertificateRequest (RFC 5246 7.4.4).
 *
 * @param[in,out] ctx Server context.
 * @param[in] names DistinguishedName entries, each a 16-bit big-endian length followed by the DER Name. The caller keeps the buffer. NULL with @p len 0 removes the list.
 * @param[in] len Length of @p names, at most NOXTLS_TLS_CA_LIST_MAX; the message also has to fit the handshake workspace.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL or NOXTLS_RETURN_INVALID_PARAM.
 */
noxtls_return_t noxtls_tls12_set_certificate_authorities(tls12_context_t *ctx, const uint8_t *names, uint32_t len);
/**
 * @brief Client: receive the CertificateRequest CA list; NULL removes the callback.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] cb Callback.
 * @param[in,out] user_data User data.
 */
void noxtls_tls12_set_certificate_authorities_callback(tls12_context_t *ctx, noxtls_tls_cert_authorities_cb_t cb,
                                                       void *user_data);
#endif

/**
 * @brief TLS 1.2 Server Handshake Functions
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_recv_client_hello(tls12_context_t *ctx);
/**
 * @brief Send TLS 1.2 server hello.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_send_server_hello(tls12_context_t *ctx);
/**
 * @brief Send TLS 1.2 certificate.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_send_certificate(tls12_context_t *ctx);
/**
 * @brief Send TLS 1.2 server key exchange.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_send_server_key_exchange(tls12_context_t *ctx);
/**
 * @brief Send TLS 1.2 certificate request.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_send_certificate_request(tls12_context_t *ctx);
/**
 * @brief Send TLS 1.2 server hello done.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_send_server_hello_done(tls12_context_t *ctx);
/**
 * @brief Receive TLS 1.2 client key exchange.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_recv_client_key_exchange(tls12_context_t *ctx);
/**
 * @brief Receive TLS 1.2 change cipher spec client.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_recv_change_cipher_spec_client(tls12_context_t *ctx);
/**
 * @brief Receive TLS 1.2 finished client.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_recv_finished_client(tls12_context_t *ctx);
/**
 * @brief Send TLS 1.2 change cipher spec server.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_send_change_cipher_spec_server(tls12_context_t *ctx);
/**
 * @brief Send TLS 1.2 finished server.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_send_finished_server(tls12_context_t *ctx);

/**
 * @brief Internal library helper: send a TLS 1.2 handshake message (plaintext initially, protected during renegotiation).
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] msg Input data buffer.
 * @param[in] msg_len Length of the input data in bytes.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_send_handshake_record_internal(tls12_context_t *ctx, const uint8_t *msg, uint32_t msg_len);
/**
 * @brief Internal library helper: send a TLS 1.2 alert (protected whenever write keys are active / renegotiating).
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] level Level.
 * @param[in] desc Desc.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_send_alert_internal(tls12_context_t *ctx, uint8_t level, uint8_t desc);
/**
 * @brief Internal: receive the next record of a TLS 1.2 handshake as the engine's own steps do (record limits and their alerts, the peer's alert consumed, messages that share a record handed out one at a time). For the public key exchange readers.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in,out] record Input data buffer.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_recv_record_internal(tls12_context_t *ctx, tls_record_t *record);

/** Synchronization of the process-global TLS 1.2 session/ticket caches
 *  (noxtls_threading.h); the macros may be overridden. */
#ifndef NOXTLS_TLS12_CACHE_LOCK
#define NOXTLS_TLS12_CACHE_LOCK()   NOXTLS_GLOBAL_LOCK(NOXTLS_LOCK_TLS12_CACHE)
#endif
#ifndef NOXTLS_TLS12_CACHE_UNLOCK
#define NOXTLS_TLS12_CACHE_UNLOCK() NOXTLS_GLOBAL_UNLOCK(NOXTLS_LOCK_TLS12_CACHE)
#endif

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
noxtls_return_t noxtls_dtls12_set_connection_id(tls12_context_t *ctx, const uint8_t *cid, uint8_t cid_len);
/**
 * @brief The Connection ID this endpoint puts in its records.
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[out] cid Connection ID.
 * @param[in,out] cid_len Connection ID length.
 * @return NOXTLS_RETURN_BAD_STATE when connection_id was not negotiated.
 */
noxtls_return_t noxtls_dtls12_get_peer_connection_id(const tls12_context_t *ctx, const uint8_t **cid,
                                                     uint8_t *cid_len);
/**
 * @brief RFC 9146 6: whether the peer address may follow the last received datagram.
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return 1 when the last record the latest library call received is a tls12_cid record that authenticated and is newer than every one before it, else 0. Update the stored peer address only after this returns 1; never from an unauthenticated datagram.
 */
int noxtls_dtls12_last_record_is_newest(const tls12_context_t *ctx);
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
                                                     const uint8_t **cid);
#endif /* NOXTLS_FEATURE_DTLS12_CID */

#if NOXTLS_FEATURE_TLS_CONTEXT_SERIALIZATION
/** Application key that protects a saved connection (AES-256-GCM, or ChaCha20-Poly1305). */
#define NOXTLS_TLS12_CONTEXT_KEY_LEN   32U
/** A buffer of this size holds any saved connection. */
#define NOXTLS_TLS12_CONTEXT_BLOB_MAX  1280U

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
                                          uint32_t *blob_len);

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
                                          uint32_t blob_len);
#endif /* NOXTLS_FEATURE_TLS_CONTEXT_SERIALIZATION */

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
noxtls_return_t noxtls_tls12_set_client_max_dhe_bits(tls12_context_t *ctx, uint16_t max_bits);
/**
 * @brief Set server RSA private key (rsa_key_t*) for Server Key Exchange signature. Call before handshake if using ECDHE_RSA.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in,out] rsa_key RSA key.
 */
void noxtls_tls12_set_server_private_rsa(tls12_context_t *ctx, void *rsa_key);
/**
 * @brief Set server ECDSA private key (ecc_key_t*) for ECDHE_ECDSA Server Key Exchange / CertificateVerify.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in,out] ecc_key ECC key.
 */
void noxtls_tls12_set_server_private_ecdsa(tls12_context_t *ctx, void *ecc_key);
/**
 * @brief Set optional ECDSA leaf certificate (DER) for Certificate when negotiating ECDHE_ECDSA cipher suites.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] der Input data buffer.
 * @param[in] der_len Length in bytes.
 */
void noxtls_tls12_set_server_ecdsa_leaf_certificate(tls12_context_t *ctx, const uint8_t *der, uint32_t der_len);
/**
 * @brief Optional TLS 1.2 RSASSA-PSS leaf + key for rsa_pss_pss_*-only clients (tlsfuzzer); \a parsed_cert is optional, non-owning.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] der Input data buffer.
 * @param[in] der_len Length in bytes.
 * @param[in,out] rsa_key RSA key.
 * @param[in,out] parsed_cert Parsed certificate.
 */
void noxtls_tls12_set_server_rsa_pss_leaf_material(tls12_context_t *ctx, const uint8_t *der, uint32_t der_len, void *rsa_key, void *parsed_cert);
/**
 * @brief Server: choose RSA SKX signature scheme from ClientHello \c signature_algorithms (RFC 5246 / PSS code points).
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_prepare_rsa_server_key_exchange_scheme(tls12_context_t *ctx);
/**
 * @brief Set server cipher-suite allowlist (wire IDs). Call before handshake.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] suites Suites.
 * @param[in] count Count.
 */
void noxtls_tls12_set_server_cipher_suites(tls12_context_t *ctx, const uint16_t *suites, uint32_t count);
/**
 * @brief Server: set supported ALPN protocol names (non-owning).
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in,out] protocols Protocols.
 * @param[in] count Count.
 */
void noxtls_tls12_set_server_alpn_protocols(tls12_context_t *ctx, const uint8_t **protocols, uint32_t count);
/**
 * @brief Server (RFC 6066): require ClientHello SNI host_name to match \a ascii_hostname (case-insensitive). NULL disables.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] ascii_hostname Ascii hostname.
 * @param[in] mismatch_fatal Mismatch fatal.
 */
void noxtls_tls12_set_server_expected_client_sni(tls12_context_t *ctx, const uint8_t *ascii_hostname, int mismatch_fatal);
/**
 * @brief Set optional server certificate chain (intermediate certs only, DER).
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[out] certs Certificates.
 * @param[in] cert_lens Certificate lens.
 * @param[in] cert_count Certificate count.
 */
void noxtls_tls12_set_server_certificate_chain(tls12_context_t *ctx,
                                               const uint8_t **certs,
                                               const uint32_t *cert_lens,
                                               uint32_t cert_count);
/**
 * @brief Set optional crypto provider and server key handle for server sign (SKX) and decrypt (Client Key Exchange). Use instead of server_private_rsa when key is in HSM/TPM.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] provider Provider.
 * @param[in] server_key_handle Server key handle.
 */
void noxtls_tls12_set_crypto_provider_server(tls12_context_t *ctx, const noxtls_crypto_provider_t *provider, noxtls_crypto_key_handle_t server_key_handle);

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
void noxtls_tls12_set_crypto_provider_client(tls12_context_t *ctx, const noxtls_crypto_provider_t *provider,
                                             noxtls_crypto_key_handle_t client_key_handle);
#endif
/** Set optional CRL chain for certificate revocation checks during peer cert verification. */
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
void noxtls_tls12_set_no_hostname_check(tls12_context_t *ctx, int enable);
/**
 * @brief Configure TLS 1.2 verify CRL.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] crl X.509 Certificate Revocation List.
 */
void noxtls_tls12_set_verify_crl(tls12_context_t *ctx, const noxtls_x509_crl_t *crl);
/**
 * @brief RFC 7250: Server uses Raw Public Key. Set server_cert/server_cert_len to SubjectPublicKeyInfo (DER). Call before handshake.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] use_rpk Use RPK.
 */
void noxtls_tls12_set_server_use_rpk(tls12_context_t *ctx, int use_rpk);
/**
 * @brief RFC 7250: Client accepts server RPK (sends server_certificate_type extension). Call before connect. No chain or name is checked for a raw public key, so the client accepts one only when it equals the key pinned with noxtls_tls12_set_expected_peer_raw_public_key(). Without a pinned key, or with a different key, the handshake fails with a bad_certificate alert and NOXTLS_RETURN_CERT_VERIFY_FAILED. A server that answers with an X.509 certificate is verified as usual. A client that accepts raw public keys does not use the process-global session cache.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] accept Accept.
 */
void noxtls_tls12_set_client_accept_server_rpk(tls12_context_t *ctx, int accept);
/**
 * @brief RFC 7250: Client can send RPK for client auth (sends client_certificate_type extension). Call before connect. When the server selects RawPublicKey, the client sends the credential set with noxtls_tls12_set_client_cert_rsa() / noxtls_tls12_set_client_cert_ecdsa() as a bare SubjectPublicKeyInfo, so that credential must then be the SubjectPublicKeyInfo DER.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] offer Offer.
 */
void noxtls_tls12_set_client_offer_client_rpk(tls12_context_t *ctx, int offer);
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
                                                              uint32_t spki_len);
/**
 * @brief Configure TLS 1.2 client fallback scsv.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] enable Non-zero to enable, zero to disable.
 */
void noxtls_tls12_set_client_fallback_scsv(tls12_context_t *ctx, int enable);
/**
 * @brief Client (RFC 7627): offer extended_master_secret in the TLS 1.2 ClientHello (on by default). Call before connect.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] enable Non-zero to enable, zero to disable.
 */
void noxtls_tls12_set_client_extended_master_secret(tls12_context_t *ctx, int enable);
/**
 * @brief Server: request client certificate authentication (TLS 1.2 CertificateRequest). Call before accept.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] request Request.
 */
void noxtls_tls12_request_client_auth(tls12_context_t *ctx, int request);
/**
 * @brief Server: require a non-empty client certificate (implies request).
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] require Require.
 */
void noxtls_tls12_require_client_auth(tls12_context_t *ctx, int require);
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
void noxtls_tls12_set_psk_satisfies_client_auth(tls12_context_t *ctx, int allow);
/**
 * @brief Server: verify client certificates against an explicit policy (trust anchors, key usage, EKU, time source) instead of the global trust store. When set, verification fails closed if the policy has no anchors. The policy must stay valid for the lifetime of the handshake. required_eku must be zero or exactly X509_EKU_CLIENT_AUTH; clientAuth is mandatory in either case. NULL restores the global behavior.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] policy X.509 certificate verification policy.
 */
void noxtls_tls12_set_client_verify_policy(tls12_context_t *ctx,
                                           const struct noxtls_x509_verify_policy *policy);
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
                                           const struct noxtls_x509_verify_policy *policy);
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
                                                       const uint8_t **protocols, uint32_t count);
/**
 * @brief Negotiated ALPN protocol (client or server).
 *
 * @param[in] ctx Context after the handshake.
 * @param[out] protocol Protocol name (not NUL-terminated, valid with the context), or NULL.
 * @param[out] protocol_len Length; 0 when no protocol was negotiated.
 * @return NOXTLS_RETURN_SUCCESS or NOXTLS_RETURN_NULL.
 */
noxtls_return_t noxtls_tls12_get_alpn_protocol(const tls12_context_t *ctx,
                                               const uint8_t **protocol, uint16_t *protocol_len);
#if NOXTLS_FEATURE_TLS_APP_CALLBACKS
/**
 * @brief Attach application callbacks (see noxtls_tls_app_hooks_t); NULL removes them. Call before the handshake.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] hooks Hooks.
 */
void noxtls_tls12_set_app_hooks(tls12_context_t *ctx, const struct noxtls_tls_app_hooks *hooks);
#endif
/**
 * @brief Return sizeof(tls12_context_t) as compiled into the library. Consumers compare it with their own sizeof to detect a noxtls_config.h mismatch (for example a different NOXTLS_TLS_MAX_RECORD_SIZE) before using a context.
 *
 * @return Computed length or value, or 0 on error.
 */
uint32_t noxtls_tls12_context_size(void);

#if NOXTLS_FEATURE_TLS12_PSK
/*
 * Pre-shared key suites for TLS 1.2 and DTLS 1.2 (RFC 4279, 5487, 5489, 6655, 7905, 8442):
 * PSK, DHE_PSK, ECDHE_PSK and, with NOXTLS_FEATURE_TLS12_RSA_PSK, RSA_PSK. Call before the
 * handshake. Identities, hints and keys are copied into the context and wiped by
 * noxtls_tls12_context_free().
 *
 * A client with a PSK and no noxtls_tls12_set_client_cipher_suites() list offers PSK
 * suites only. A server with a PSK and no noxtls_tls12_set_server_cipher_suites() list
 * prefers PSK suites and still accepts certificate suites when a certificate is configured.
 * PSK suites are not negotiated by a server that requests a client certificate, and PSK
 * handshakes are never resumed.
 */

/**
 * @brief Set one static identity and key.
 *
 * Client: the identity sent in ClientKeyExchange. Server: the one identity accepted without
 * consulting a server callback.
 *
 * @param[in,out] ctx TLS 1.2 or DTLS 1.2 context.
 * @param[in] identity PSK identity (binary).
 * @param[in] identity_len 1..NOXTLS_TLS_PSK_MAX_IDENTITY_LEN.
 * @param[in] key Pre-shared key.
 * @param[in] key_len 1..NOXTLS_TLS_PSK_MAX_KEY_LEN.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, NOXTLS_RETURN_INVALID_PARAM or NOXTLS_RETURN_NOT_ENOUGH_MEMORY.
 */
noxtls_return_t noxtls_tls12_set_psk(tls12_context_t *ctx, const uint8_t *identity, uint16_t identity_len,
                                     const uint8_t *key, uint16_t key_len);

/**
 * @brief Server: set the psk_identity_hint sent in ServerKeyExchange.
 *
 * Length 0 (default) sends an empty hint with DHE_PSK / ECDHE_PSK and no ServerKeyExchange
 * with PSK / RSA_PSK.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] hint Hint.
 * @param[in] hint_len Hint length.
 * @return As noxtls_tls12_set_psk(); NOXTLS_RETURN_INVALID_PARAM above NOXTLS_TLS_PSK_MAX_IDENTITY_LEN.
 */
noxtls_return_t noxtls_tls12_set_psk_identity_hint(tls12_context_t *ctx, const uint8_t *hint, uint16_t hint_len);

/**
 * @brief Client: choose identity and key per connection; replaces the static pair. NULL removes.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] callback Callback.
 * @param[in,out] user_data User data.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_set_psk_client_callback(tls12_context_t *ctx, noxtls_tls_psk_client_callback_t callback,
                                                     void *user_data);

/**
 * @brief Server: look up keys for identities other than the static one. NULL removes.
 *
 * A rejected identity ends the handshake with the unknown_psk_identity alert.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] callback Callback.
 * @param[in,out] user_data User data.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_set_psk_server_callback(tls12_context_t *ctx, noxtls_tls_psk_server_callback_t callback,
                                                     void *user_data);

/**
 * @brief PSK identity of an established connection (sent by a client, accepted by a server).
 *
 * The pointer refers to context memory and is valid until the context is freed.
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[out] identity Identity.
 * @param[in,out] identity_len Identity length.
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, or NOXTLS_RETURN_BAD_STATE when the connection is not established or did not use a PSK suite.
 */
noxtls_return_t noxtls_tls12_get_psk_identity(const tls12_context_t *ctx, const uint8_t **identity,
                                              uint16_t *identity_len);
#endif /* NOXTLS_FEATURE_TLS12_PSK */
/**
 * @brief Server: return the verified client leaf certificate after the handshake. \p der / \p der_len receive the leaf DER; it stays valid until the context is freed (or a renegotiation replaces it). \p parsed (optional) receives the parsed x509_certificate_t as an opaque pointer. With NOXTLS_TLS_RETAIN_PEER_CERT=0 (default) the parsed view is released after the client CertificateVerify: *parsed is then NULL and the call returns NOXTLS_RETURN_NOT_SUPPORTED ("not retained") although \p der is filled; parse the DER with noxtls_x509_certificate_parse_der_nocopy() instead. With NOXTLS_TLS_RETAIN_PEER_CERT=1 the parsed pointer stays valid until the context is freed. Returns NOXTLS_RETURN_FAILED when no client certificate was accepted. When the client authenticated with a raw public key (client_certificate_type is TLS_CERT_TYPE_RAW_PUBLIC_KEY), \p der is the pinned SubjectPublicKeyInfo and \p parsed a public key view of it.
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[out] der Input data buffer.
 * @param[in,out] der_len Receives the number of bytes written.
 * @param[in,out] parsed Parsed.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
noxtls_return_t noxtls_tls12_get_client_certificate(const tls12_context_t *ctx,
                                                    const uint8_t **der,
                                                    uint32_t *der_len,
                                                    const void **parsed);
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
                                                uint32_t cert_len, void *rsa_key);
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
/**
 * @brief Client: restrict supported_groups (see noxtls_tls12_set_client_cipher_suites()).
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] groups Groups.
 * @param[in] count Count.
 */
void noxtls_tls12_set_client_groups(tls12_context_t *ctx, const uint16_t *groups, uint32_t count);
/**
 * @brief Client: restrict signature_algorithms (see noxtls_tls12_set_client_cipher_suites()).
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] algs Algs.
 * @param[in] count Count.
 */
void noxtls_tls12_set_client_signature_algorithms(tls12_context_t *ctx, const uint16_t *algs, uint32_t count);

/**
 * @brief RFC 6066: Set max fragment length (client or server). code: 0 = disabled, 1=512, 2=1024, 3=2048, 4=4096 bytes. Call before handshake.
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] code Code.
 */
void noxtls_tls12_set_max_fragment_length(tls12_context_t *ctx, uint8_t code);
#if NOXTLS_FEATURE_TLS12_RECORD_SIZE_LIMIT
/**
 * @brief RFC 8449 record_size_limit for TLS 1.2 / DTLS 1.2: largest plaintext this endpoint wants to receive (64..16384). A client offers the extension when the limit is set (0 disables). A server built with NOXTLS_FEATURE_TLS12_RECORD_SIZE_LIMIT answers every offer, with this value or the largest record it can receive, and then ignores max_fragment_length (RFC 8449 Section 5).
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] limit Limit.
 * @return NOXTLS_RETURN_INVALID_PARAM for a value out of range.
 */
noxtls_return_t noxtls_tls12_set_record_size_limit(tls12_context_t *ctx, uint16_t limit);
/**
 * @brief 1 when record_size_limit was negotiated on the connection, else 0.
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @return Computed value.
 */
uint8_t noxtls_tls12_record_size_limit_negotiated(const tls12_context_t *ctx);
#endif
/**
 * @brief RFC 6520: Enable/disable heartbeat extension and record handling (TLS 1.2).
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] enable Non-zero to enable, zero to disable.
 */
void noxtls_tls12_set_heartbeat(tls12_context_t *ctx, int enable);
/**
 * @brief RFC 6066 status_request: Client advertises OCSP stapling request (CertificateStatus).
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] enable Non-zero to enable, zero to disable.
 */
void noxtls_tls12_set_client_request_ocsp_status(tls12_context_t *ctx, int enable);
/**
 * @brief RFC 6066 status_request: Server configures stapled OCSP response (DER, non-owning).
 *
 * @param[in,out] ctx TLS 1.2 connection context.
 * @param[in] ocsp_der OCSP DER.
 * @param[in] ocsp_len OCSP length.
 */
void noxtls_tls12_set_server_ocsp_response(tls12_context_t *ctx, const uint8_t *ocsp_der, uint32_t ocsp_len);
/**
 * @brief RFC 6066 status_request: Client retrieves stapled OCSP response received from peer.
 *
 * @param[in] ctx TLS 1.2 connection context.
 * @param[in,out] ocsp_der OCSP DER.
 * @param[in,out] ocsp_len OCSP length.
 * @return NOXTLS_RETURN_SUCCESS on success, or an error code on failure.
 */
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
 * @return NOXTLS_RETURN_SUCCESS, NOXTLS_RETURN_NULL, NOXTLS_RETURN_INVALID_PARAM or NOXTLS_RETURN_FAILED (handshake not complete).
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

