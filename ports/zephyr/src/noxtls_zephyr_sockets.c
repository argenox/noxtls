/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
*
* This file is part of the NoxTLS Library.
*
* File:    noxtls_zephyr_sockets.c
* Summary: Zephyr TLS sockets (SOL_TLS) backed by NoxTLS.
*
*****************************************************************************/

/**
 * @file noxtls_zephyr_sockets.c
 * @brief Zephyr TLS stream sockets backed by NoxTLS.
 *
 * Registers a socket provider for @c IPPROTO_TLS_1_2 (TLS 1.2 or later) and
 * @c IPPROTO_TLS_1_3, ahead of the native Mbed TLS provider. Credentials come
 * from the Zephyr TLS credentials store.
 *
 * Socket options of level @c SOL_TLS: @c TLS_SEC_TAG_LIST, @c TLS_HOSTNAME
 * (NULL turns the name check off), @c TLS_PEER_VERIFY, @c TLS_ALPN_LIST,
 * @c TLS_CIPHERSUITE_USED (read only), @c TLS_SESSION_CACHE,
 * @c TLS_SESSION_CACHE_PURGE and @c TLS_CERT_VERIFY_RESULT (read only). Anything
 * else, including DTLS, fails with an error; options are never silently ignored.
 *
 * Verification is on by default. @c TLS_PEER_VERIFY_OPTIONAL and
 * @c TLS_PEER_VERIFY_NONE on a client need CONFIG_NOXTLS_FEATURE_TLS_APP_CALLBACKS,
 * as does OPTIONAL on a server.
 *
 * A security tag may hold a PSK and its identity (@c TLS_CREDENTIAL_PSK and
 * @c TLS_CREDENTIAL_PSK_ID). A client whose only credential is a PSK uses TLS 1.2
 * on an IPPROTO_TLS_1_2 socket when CONFIG_NOXTLS_FEATURE_TLS12_PSK is set, and
 * TLS 1.3 otherwise.
 *
 * The handshake runs inside connect() or accept() and uses the caller's stack.
 */

#include <errno.h>
#include <stdarg.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/net/socket.h>
#include <zephyr/net/tls_credentials.h>
#include <zephyr/sys/fdtable.h>

#include "sockets_internal.h"

#include "noxtls_port_tls.h"
#include "common/noxtls_memory.h"
#include "common/noxtls_memory_compat.h"

#define NOX_MAX_CONTEXTS CONFIG_NOXTLS_ZEPHYR_SOCKETS_MAX_CONTEXTS
#define NOX_MAX_TAGS     CONFIG_NOXTLS_ZEPHYR_SOCKETS_MAX_SEC_TAGS
#define NOX_MAX_ALPN     4
#define NOX_SESSIONS     CONFIG_NOXTLS_ZEPHYR_SOCKETS_SESSION_CACHE

#if NOXTLS_FEATURE_TLS13 && (CONFIG_NOXTLS_ZEPHYR_SOCKETS_SESSION_CACHE > 0)
#define NOX_SESSION_CACHE 1
#else
#define NOX_SESSION_CACHE 0
#endif

struct nox_tls_options {
    sec_tag_t tags[NOX_MAX_TAGS];
    uint8_t tag_count;
    char hostname[NOXTLS_PORT_TLS_HOSTNAME_MAX + 1U];
    bool no_hostname;          /* TLS_HOSTNAME was set to NULL */
    int peer_verify;           /* -1 when not set */
    const char *alpn[NOX_MAX_ALPN];
    uint8_t alpn_count;
    bool session_cache;        /* TLS_SESSION_CACHE */
    k_timeout_t rx_timeout;
    k_timeout_t tx_timeout;
};

struct nox_tls_ctx {
    bool in_use;
    uint32_t generation;       /* detects close() while a call was waiting */
    int sock;                  /* underlying TCP socket */
    struct k_mutex *lock;      /* fdtable lock of this descriptor */
    bool fixed_tls13;
    bool is_listening;
    bool session_ready;
    struct net_sockaddr peer;  /* connect() address, the session cache key */
    net_socklen_t peer_len;
    struct nox_tls_options options;
    noxtls_port_tls_config_t config;
    noxtls_port_tls_t tls;
};

static struct nox_tls_ctx nox_contexts[NOX_MAX_CONTEXTS];
static K_MUTEX_DEFINE(nox_contexts_lock);
static K_MUTEX_DEFINE(nox_trust_lock);

static const struct socket_op_vtable nox_tls_op_vtable;

/**
 * @brief Nox trust lock fn.
 * @internal
 * @param arg Parameter arg.
 */
static void nox_trust_lock_fn(void *arg)
{
    ARG_UNUSED(arg);
    (void)k_mutex_lock(&nox_trust_lock, K_FOREVER);
}

/**
 * @brief Nox trust unlock fn.
 * @internal
 * @param arg Parameter arg.
 */
static void nox_trust_unlock_fn(void *arg)
{
    ARG_UNUSED(arg);
    (void)k_mutex_unlock(&nox_trust_lock);
}

#if NOX_SESSION_CACHE
struct nox_session {
    bool used;
    struct net_sockaddr peer;
    net_socklen_t peer_len;
    sec_tag_t tags[NOX_MAX_TAGS]; /* other anchors must not resume this session */
    uint8_t tag_count;
    noxtls_port_tls_session_t saved;
};

static struct nox_session nox_sessions[NOX_SESSIONS];
static unsigned int nox_session_next;
static K_MUTEX_DEFINE(nox_sessions_lock);

/**
 * @brief Nox session matches.
 * @internal
 * @param entry Parameter entry.
 * @param ctx Parameter ctx.
 * @return Operation result or status value.
 */
static bool nox_session_matches(const struct nox_session *entry, const struct nox_tls_ctx *ctx)
{
    return entry->used && entry->peer_len == ctx->peer_len &&
           memcmp(&entry->peer, &ctx->peer, ctx->peer_len) == 0 &&
           entry->tag_count == ctx->options.tag_count &&
           memcmp(entry->tags, ctx->options.tags, ctx->options.tag_count * sizeof(sec_tag_t)) == 0;
}

/**
 * @brief Nox session offer.
 * @internal
 * @param ctx Parameter ctx.
 */
static void nox_session_offer(struct nox_tls_ctx *ctx)
{
    if (!ctx->options.session_cache) {
        return;
    }
    (void)k_mutex_lock(&nox_sessions_lock, K_FOREVER);
    for (int i = 0; i < NOX_SESSIONS; i++) {
        if (nox_session_matches(&nox_sessions[i], ctx)) {
            /* A rejected or mismatching session only costs a full handshake. */
            (void)noxtls_port_tls_set_session(&ctx->tls, &nox_sessions[i].saved);
            break;
        }
    }
    (void)k_mutex_unlock(&nox_sessions_lock);
}

/* The ticket arrives after the handshake, so it is saved when the socket closes. */
/**
 * @brief Nox session save.
 * @internal
 * @param ctx Parameter ctx.
 */
static void nox_session_save(struct nox_tls_ctx *ctx)
{
    struct nox_session *entry = NULL;

    if (!ctx->options.session_cache || ctx->peer_len == 0U) {
        return;
    }
    (void)k_mutex_lock(&nox_sessions_lock, K_FOREVER);
    for (int i = 0; i < NOX_SESSIONS && entry == NULL; i++) {
        if (nox_session_matches(&nox_sessions[i], ctx)) {
            entry = &nox_sessions[i];
        }
    }
    if (entry == NULL) {
        entry = &nox_sessions[nox_session_next];
        nox_session_next = (nox_session_next + 1U) % NOX_SESSIONS;
    }
    if (noxtls_port_tls_get_session(&ctx->tls, &entry->saved) == NOXTLS_RETURN_SUCCESS) {
        entry->used = true;
        entry->peer = ctx->peer;
        entry->peer_len = ctx->peer_len;
        entry->tag_count = ctx->options.tag_count;
        (void)memcpy(entry->tags, ctx->options.tags, sizeof(entry->tags));
    }
    (void)k_mutex_unlock(&nox_sessions_lock);
}

/**
 * @brief Nox session purge.
 * @internal
 */
static void nox_session_purge(void)
{
    (void)k_mutex_lock(&nox_sessions_lock, K_FOREVER);
    noxtls_secure_zero(nox_sessions, sizeof(nox_sessions));
    (void)k_mutex_unlock(&nox_sessions_lock);
}
#endif /* NOX_SESSION_CACHE */

/**
 * @brief Nox ctx alloc.
 * @internal
 * @return Operation result or status value.
 */
static struct nox_tls_ctx *nox_ctx_alloc(void)
{
    struct nox_tls_ctx *ctx = NULL;

    (void)k_mutex_lock(&nox_contexts_lock, K_FOREVER);
    noxtls_port_tls_set_lock(nox_trust_lock_fn, nox_trust_unlock_fn, NULL);
    for (int i = 0; i < NOX_MAX_CONTEXTS; i++) {
        if (!nox_contexts[i].in_use) {
            uint32_t generation = nox_contexts[i].generation;

            ctx = &nox_contexts[i];
            (void)memset(ctx, 0, sizeof(*ctx));
            ctx->generation = generation + 1U;
            ctx->in_use = true;
            ctx->sock = -1;
            ctx->options.peer_verify = -1;
            ctx->options.rx_timeout = K_FOREVER;
            ctx->options.tx_timeout = K_FOREVER;
            break;
        }
    }
    (void)k_mutex_unlock(&nox_contexts_lock);
    return ctx;
}

/**
 * @brief Nox session release.
 * @internal
 * @param ctx Parameter ctx.
 */
static void nox_session_release(struct nox_tls_ctx *ctx)
{
    if (ctx->session_ready) {
        noxtls_port_tls_free(&ctx->tls);
        noxtls_port_tls_config_free(&ctx->config);
        ctx->session_ready = false;
    }
}

/**
 * @brief Nox ctx free.
 * @internal
 * @param ctx Parameter ctx.
 */
static void nox_ctx_free(struct nox_tls_ctx *ctx)
{
    nox_session_release(ctx);
    (void)k_mutex_lock(&nox_contexts_lock, K_FOREVER);
    ctx->generation++;
    ctx->in_use = false;
    (void)k_mutex_unlock(&nox_contexts_lock);
}

/* ------------------------------------------------------- transport and I/O */

/**
 * @brief Nox bio result.
 * @internal
 * @param ret Parameter ret.
 * @return Operation result or status value.
 */
static int32_t nox_bio_result(ssize_t ret)
{
    if (ret > 0) {
        return (int32_t)ret;
    }
    if (ret < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
        return TLS_IO_WOULD_BLOCK;
    }
    return -1;
}

/**
 * @brief Nox bio send.
 * @internal
 * @param arg Parameter arg.
 * @param data Parameter data.
 * @param len Parameter len.
 * @return Operation result or status value.
 */
static int32_t nox_bio_send(void *arg, const uint8_t *data, uint32_t len)
{
    struct nox_tls_ctx *ctx = arg;

    return nox_bio_result(zsock_send(ctx->sock, data, len, ZSOCK_MSG_DONTWAIT));
}

/**
 * @brief Nox bio recv.
 * @internal
 * @param arg Parameter arg.
 * @param data Parameter data.
 * @param len Parameter len.
 * @return Operation result or status value.
 */
static int32_t nox_bio_recv(void *arg, uint8_t *data, uint32_t len)
{
    struct nox_tls_ctx *ctx = arg;

    return nox_bio_result(zsock_recv(ctx->sock, data, len, ZSOCK_MSG_DONTWAIT));
}

/**
 * @brief Nox is nonblocking.
 * @internal
 * @param ctx Parameter ctx.
 * @param flags Parameter flags.
 * @return Operation result or status value.
 */
static bool nox_is_nonblocking(const struct nox_tls_ctx *ctx, int flags)
{
    int sock_flags;

    if ((flags & ZSOCK_MSG_DONTWAIT) != 0) {
        return true;
    }
    sock_flags = zsock_fcntl(ctx->sock, ZVFS_F_GETFL, 0);
    return sock_flags >= 0 && (sock_flags & ZVFS_O_NONBLOCK) != 0;
}

/*
 * Wait for the transport, releasing the descriptor lock so another thread can use
 * the socket. Returns 0, -EAGAIN on timeout, or -EBADF when closed meanwhile.
 */
/**
 * @brief Nox wait.
 * @internal
 * @param ctx Parameter ctx.
 * @param want Parameter want.
 * @param end Parameter end.
 * @return Operation result or status value.
 */
static int nox_wait(struct nox_tls_ctx *ctx, noxtls_return_t want, k_timepoint_t end)
{
    struct zsock_pollfd pfd = {
        .fd = ctx->sock,
        .events = (want == NOXTLS_RETURN_WANT_WRITE) ? ZSOCK_POLLOUT : ZSOCK_POLLIN,
    };
    k_timeout_t left = sys_timepoint_timeout(end);
    int timeout_ms = K_TIMEOUT_EQ(left, K_FOREVER) ? -1 : (int)k_ticks_to_ms_ceil32(left.ticks);
    uint32_t generation = ctx->generation;
    struct k_mutex *lock = ctx->lock;
    int ret;

    if (sys_timepoint_expired(end)) {
        return -EAGAIN;
    }
    if (lock != NULL) {
        (void)k_mutex_unlock(lock);
    }
    ret = zsock_poll(&pfd, 1, timeout_ms);
    if (lock != NULL) {
        (void)k_mutex_lock(lock, K_FOREVER);
    }
    if (ctx->generation != generation) {
        return -EBADF;
    }
    if (ret < 0) {
        return -errno;
    }
    return ret == 0 ? -EAGAIN : 0;
}

/**
 * @brief Nox errno from tls.
 * @internal
 * @param rc Parameter rc.
 * @return Operation result or status value.
 */
static int nox_errno_from_tls(noxtls_return_t rc)
{
    switch (rc) {
    case NOXTLS_RETURN_WANT_READ:
    case NOXTLS_RETURN_WANT_WRITE:
        return EAGAIN;
    case NOXTLS_RETURN_NOT_ENOUGH_MEMORY:
        return ENOMEM;
    case NOXTLS_RETURN_TIMEOUT:
        return ETIMEDOUT;
    case NOXTLS_RETURN_NOT_SUPPORTED:
        return ENOTSUP;
    default:
        return ECONNABORTED;
    }
}

/* -------------------------------------------------------------- handshake */

/**
 * @brief Nox load tag.
 * @internal
 * @param ctx Parameter ctx.
 * @param tag Parameter tag.
 * @param buf Parameter buf.
 * @param key_buf Parameter key_buf.
 * @param found Parameter found.
 * @return Operation result or status value.
 */
static int nox_load_tag(struct nox_tls_ctx *ctx, sec_tag_t tag, uint8_t *buf, uint8_t *key_buf,
            bool *found)
{
    size_t len = CONFIG_NOXTLS_ZEPHYR_SOCKETS_CRED_BUF_SIZE;
    size_t key_len = CONFIG_NOXTLS_ZEPHYR_SOCKETS_CRED_BUF_SIZE;
    int ret;

    ret = tls_credential_get(tag, TLS_CREDENTIAL_CA_CERTIFICATE, buf, &len);
    if (ret == 0) {
        if (noxtls_port_tls_config_add_ca(&ctx->config, buf, (uint32_t)len) !=
            NOXTLS_RETURN_SUCCESS) {
            return -EINVAL;
        }
        *found = true;
    } else if (ret != -ENOENT) {
        return ret;
    }

    len = CONFIG_NOXTLS_ZEPHYR_SOCKETS_CRED_BUF_SIZE;
    ret = tls_credential_get(tag, TLS_CREDENTIAL_PUBLIC_CERTIFICATE, buf, &len);
    if (ret == 0) {
        ret = tls_credential_get(tag, TLS_CREDENTIAL_PRIVATE_KEY, key_buf, &key_len);
        if (ret != 0) {
            return ret;
        }
        if (noxtls_port_tls_config_set_own_cert(&ctx->config, buf, (uint32_t)len, key_buf,
                            (uint32_t)key_len, NULL, 0U) !=
            NOXTLS_RETURN_SUCCESS) {
            return -EINVAL;
        }
        *found = true;
    } else if (ret != -ENOENT) {
        return ret;
    }

    len = CONFIG_NOXTLS_ZEPHYR_SOCKETS_CRED_BUF_SIZE;
    key_len = CONFIG_NOXTLS_ZEPHYR_SOCKETS_CRED_BUF_SIZE;
    ret = tls_credential_get(tag, TLS_CREDENTIAL_PSK, key_buf, &key_len);
    if (ret == 0) {
        ret = tls_credential_get(tag, TLS_CREDENTIAL_PSK_ID, buf, &len);
        if (ret != 0) {
            return ret;
        }
        switch (noxtls_port_tls_config_set_psk(&ctx->config, buf, (uint32_t)len, key_buf,
                               (uint32_t)key_len)) {
        case NOXTLS_RETURN_SUCCESS:
            *found = true;
            break;
        case NOXTLS_RETURN_NOT_SUPPORTED:
            return -ENOTSUP;
        default:
            return -EINVAL;
        }
    } else if (ret != -ENOENT) {
        return ret;
    }
    return 0;
}

/**
 * @brief Nox load credentials.
 * @internal
 * @param ctx Parameter ctx.
 * @return Operation result or status value.
 */
static int nox_load_credentials(struct nox_tls_ctx *ctx)
{
    uint8_t *buf = NOXTLS_MALLOC(CONFIG_NOXTLS_ZEPHYR_SOCKETS_CRED_BUF_SIZE);
    uint8_t *key_buf = NOXTLS_MALLOC(CONFIG_NOXTLS_ZEPHYR_SOCKETS_CRED_BUF_SIZE);
    int ret = 0;

    if (buf == NULL || key_buf == NULL) {
        ret = -ENOMEM;
    }
    for (int i = 0; ret == 0 && i < ctx->options.tag_count; i++) {
        bool found = false;

        ret = nox_load_tag(ctx, ctx->options.tags[i], buf, key_buf, &found);
        if (ret == 0 && !found) {
            ret = -ENOENT;
        }
    }
    if (key_buf != NULL) {
        noxtls_secure_zero(key_buf, CONFIG_NOXTLS_ZEPHYR_SOCKETS_CRED_BUF_SIZE);
        noxtls_free(key_buf);
    }
    if (buf != NULL) {
        noxtls_free(buf);
    }
    return ret;
}

/**
 * @brief Nox session create.
 * @internal
 * @param ctx Parameter ctx.
 * @param role Parameter role.
 * @return Operation result or status value.
 */
static int nox_session_create(struct nox_tls_ctx *ctx, tls_role_t role)
{
    const struct nox_tls_options *opt = &ctx->options;
    int ret;

    if (noxtls_port_tls_config_init(&ctx->config, role) != NOXTLS_RETURN_SUCCESS) {
        return -ENOMEM;
    }
    ctx->config.version = ctx->fixed_tls13 ? TLS_VERSION_1_3 : 0U;
    ctx->config.allow_no_hostname = opt->no_hostname ? 1U : 0U;

    ret = nox_load_credentials(ctx);
    if (ret == 0 && opt->alpn_count > 0U &&
        noxtls_port_tls_config_set_alpn(&ctx->config, (const uint8_t **)opt->alpn,
                        opt->alpn_count) != NOXTLS_RETURN_SUCCESS) {
        ret = -EINVAL;
    }
    if (ret == 0 && opt->peer_verify >= 0) {
        uint8_t mode = NOXTLS_PORT_TLS_VERIFY_REQUIRED;

        if (opt->peer_verify == ZSOCK_TLS_PEER_VERIFY_OPTIONAL) {
            mode = NOXTLS_PORT_TLS_VERIFY_OPTIONAL;
        } else if (opt->peer_verify == ZSOCK_TLS_PEER_VERIFY_NONE && role == TLS_ROLE_CLIENT) {
            mode = NOXTLS_PORT_TLS_VERIFY_NONE;
        } else {
            /* A server with NONE asks for no certificate and needs no callback. */
        }
        if (noxtls_port_tls_config_set_verify_mode(&ctx->config, mode) != NOXTLS_RETURN_SUCCESS) {
            ret = -ENOTSUP;
        }
        if (role == TLS_ROLE_SERVER) {
            ctx->config.require_client_auth =
                opt->peer_verify == ZSOCK_TLS_PEER_VERIFY_REQUIRED ? 1U : 0U;
        }
    } else if (ret == 0 && role == TLS_ROLE_SERVER) {
        /* Zephyr servers do not request client certificates unless asked to. */
        ctx->config.require_client_auth = 0U;
    }
#if NOXTLS_FEATURE_TLS12_PSK
    /* The socket protocol picks the PSK flavour: see the file header. */
    if (ret == 0 && role == TLS_ROLE_CLIENT && !ctx->fixed_tls13 && ctx->config.psk_len != 0U &&
        ctx->config.has_ca == 0U && ctx->config.own_cert == NULL) {
        ctx->config.version = TLS_VERSION_1_2;
    }
#endif
    if (ret == 0 &&
        noxtls_port_tls_init(&ctx->tls, &ctx->config, nox_bio_send, nox_bio_recv, ctx) !=
            NOXTLS_RETURN_SUCCESS) {
        ret = -ENOMEM;
    }
    if (ret == 0 && role == TLS_ROLE_CLIENT && opt->hostname[0] != '\0' &&
        noxtls_port_tls_set_hostname(&ctx->tls, opt->hostname, strlen(opt->hostname)) !=
            NOXTLS_RETURN_SUCCESS) {
        noxtls_port_tls_free(&ctx->tls);
        ret = -EINVAL;
    }
#if NOX_SESSION_CACHE
    if (ret == 0 && role == TLS_ROLE_CLIENT) {
        nox_session_offer(ctx);
    }
#endif
    if (ret != 0) {
        noxtls_port_tls_config_free(&ctx->config);
        return ret;
    }
    ctx->session_ready = true;
    return 0;
}

/**
 * @brief Nox handshake.
 * @internal
 * @param ctx Parameter ctx.
 * @param role Parameter role.
 * @return Operation result or status value.
 */
static int nox_handshake(struct nox_tls_ctx *ctx, tls_role_t role)
{
    k_timepoint_t end = sys_timepoint_calc(K_MSEC(CONFIG_NOXTLS_ZEPHYR_SOCKETS_HANDSHAKE_TIMEOUT_MS));
    noxtls_return_t rc;
    int ret = nox_session_create(ctx, role);

    if (ret != 0) {
        return ret;
    }
    rc = noxtls_port_tls_handshake(&ctx->tls);
    while (rc == NOXTLS_RETURN_WANT_READ || rc == NOXTLS_RETURN_WANT_WRITE) {
        ret = nox_wait(ctx, rc, end);
        if (ret == -EBADF) {
            return ret;
        }
        if (ret != 0) {
            nox_session_release(ctx);
            return ret == -EAGAIN ? -ETIMEDOUT : ret;
        }
        rc = noxtls_port_tls_handshake(&ctx->tls);
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
        nox_session_release(ctx);
        /* NOT_INITIALIZED: a client without TLS_HOSTNAME. */
        return rc == NOXTLS_RETURN_NOT_INITIALIZED ? -EINVAL : -nox_errno_from_tls(rc);
    }
    return 0;
}

/* --------------------------------------------------------- data transfer */

/**
 * @brief Nox send.
 * @internal
 * @param ctx Parameter ctx.
 * @param buf Parameter buf.
 * @param len Parameter len.
 * @param flags Parameter flags.
 * @return Operation result or status value.
 */
static ssize_t nox_send(struct nox_tls_ctx *ctx, const void *buf, size_t len, int flags)
{
    bool nonblocking = nox_is_nonblocking(ctx, flags);
    k_timepoint_t end = sys_timepoint_calc(nonblocking ? K_NO_WAIT : ctx->options.tx_timeout);
    const uint8_t *data = buf;
    size_t done = 0;

    if (!ctx->session_ready) {
        errno = ENOTCONN;
        return -1;
    }
    while (done < len) {
        uint32_t written = 0U;
        noxtls_return_t rc = noxtls_port_tls_write(&ctx->tls, &data[done],
                               (uint32_t)MIN(len - done, INT32_MAX),
                               &written);
        int ret;

        done += written;
        if (rc == NOXTLS_RETURN_SUCCESS) {
            if (nonblocking) {
                break;
            }
            continue;
        }
        if (rc != NOXTLS_RETURN_WANT_WRITE && rc != NOXTLS_RETURN_WANT_READ) {
            errno = nox_errno_from_tls(rc);
            return -1;
        }
        ret = nonblocking ? -EAGAIN : nox_wait(ctx, rc, end);
        if (ret != 0) {
            if (done > 0) {
                break;
            }
            errno = -ret;
            return -1;
        }
    }
    /* A blocking send returns only after the last record left the TLS layer. */
    while (!nonblocking && noxtls_port_tls_flush(&ctx->tls) == NOXTLS_RETURN_WANT_WRITE) {
        int ret = nox_wait(ctx, NOXTLS_RETURN_WANT_WRITE, end);

        if (ret != 0) {
            if (ret == -EBADF) {
                errno = EBADF;
                return -1;
            }
            break;
        }
    }
    return (ssize_t)done;
}

/**
 * @brief Nox recv.
 * @internal
 * @param ctx Parameter ctx.
 * @param buf Parameter buf.
 * @param max_len Parameter max_len.
 * @param flags Parameter flags.
 * @return Operation result or status value.
 */
static ssize_t nox_recv(struct nox_tls_ctx *ctx, void *buf, size_t max_len, int flags)
{
    bool nonblocking = nox_is_nonblocking(ctx, flags);
    k_timepoint_t end = sys_timepoint_calc(nonblocking ? K_NO_WAIT : ctx->options.rx_timeout);
    uint8_t *data = buf;
    size_t done = 0;

    if (!ctx->session_ready) {
        errno = ENOTCONN;
        return -1;
    }
    if ((flags & ZSOCK_MSG_PEEK) != 0) {
        errno = EOPNOTSUPP;
        return -1;
    }
    while (done < max_len) {
        uint32_t got = 0U;
        noxtls_return_t rc;
        int ret;

        (void)noxtls_port_tls_flush(&ctx->tls);
        rc = noxtls_port_tls_read(&ctx->tls, &data[done],
                      (uint32_t)MIN(max_len - done, INT32_MAX), &got);
        if (rc == NOXTLS_RETURN_SUCCESS) {
            done += got;
            if (got == 0U || (flags & ZSOCK_MSG_WAITALL) == 0) {
                break;
            }
            continue;
        }
        if (rc != NOXTLS_RETURN_WANT_READ && rc != NOXTLS_RETURN_WANT_WRITE) {
            if (done > 0) {
                break;
            }
            errno = nox_errno_from_tls(rc);
            return -1;
        }
        ret = nonblocking ? -EAGAIN : nox_wait(ctx, rc, end);
        if (ret != 0) {
            if (done > 0) {
                break;
            }
            errno = -ret;
            return -1;
        }
    }
    return (ssize_t)done;
}

/* -------------------------------------------------------- socket options */

/**
 * @brief Nox set tls option.
 * @internal
 * @param ctx Parameter ctx.
 * @param optname Parameter optname.
 * @param optval Parameter optval.
 * @param optlen Parameter optlen.
 * @return Operation result or status value.
 */
static int nox_set_tls_option(struct nox_tls_ctx *ctx, int optname, const void *optval,
                  net_socklen_t optlen)
{
    struct nox_tls_options *opt = &ctx->options;

    /* The purge acts on the cache, not on this connection. */
    if (ctx->session_ready && optname != ZSOCK_TLS_SESSION_CACHE_PURGE) {
        return -EISCONN;
    }
    switch (optname) {
    case ZSOCK_TLS_SEC_TAG_LIST:
        if (optval == NULL || optlen % sizeof(sec_tag_t) != 0U) {
            return -EINVAL;
        }
        if (optlen / sizeof(sec_tag_t) > NOX_MAX_TAGS) {
            return -ENOMEM;
        }
        (void)memcpy(opt->tags, optval, optlen);
        opt->tag_count = optlen / sizeof(sec_tag_t);
        return 0;
    case ZSOCK_TLS_HOSTNAME: {
        size_t len;

        if (optval == NULL) {
            opt->hostname[0] = '\0';
            opt->no_hostname = true;
            return 0;
        }
        len = strnlen(optval, optlen);
        if (len == 0U || len > NOXTLS_PORT_TLS_HOSTNAME_MAX) {
            return -EINVAL;
        }
        (void)memcpy(opt->hostname, optval, len);
        opt->hostname[len] = '\0';
        opt->no_hostname = false;
        return 0;
    }
    case ZSOCK_TLS_PEER_VERIFY: {
        int value;

        if (optval == NULL || optlen != sizeof(int)) {
            return -EINVAL;
        }
        value = *(const int *)optval;
        if (value != ZSOCK_TLS_PEER_VERIFY_NONE &&
            value != ZSOCK_TLS_PEER_VERIFY_OPTIONAL &&
            value != ZSOCK_TLS_PEER_VERIFY_REQUIRED) {
            return -EINVAL;
        }
        opt->peer_verify = value;
        return 0;
    }
    case ZSOCK_TLS_ALPN_LIST:
        /* As with the native provider, the strings must outlive the socket. */
        if (optval == NULL || optlen % sizeof(const char *) != 0U) {
            return -EINVAL;
        }
        if (optlen / sizeof(const char *) > NOX_MAX_ALPN) {
            return -EINVAL;
        }
        (void)memcpy(opt->alpn, optval, optlen);
        opt->alpn_count = optlen / sizeof(const char *);
        return 0;
#if NOX_SESSION_CACHE
    case ZSOCK_TLS_SESSION_CACHE: {
        int value;

        if (optval == NULL || optlen != sizeof(int)) {
            return -EINVAL;
        }
        value = *(const int *)optval;
        if (value != ZSOCK_TLS_SESSION_CACHE_DISABLED && value != ZSOCK_TLS_SESSION_CACHE_ENABLED) {
            return -EINVAL;
        }
        opt->session_cache = value == ZSOCK_TLS_SESSION_CACHE_ENABLED;
        return 0;
    }
    case ZSOCK_TLS_SESSION_CACHE_PURGE:
        nox_session_purge();
        return 0;
#endif
    case ZSOCK_TLS_DTLS_ROLE:
        return -ENOTSUP; /* stream sockets only */
    default:
        return -ENOPROTOOPT;
    }
}

/**
 * @brief Nox setsockopt vmeth.
 * @internal
 * @param obj Parameter obj.
 * @param level Parameter level.
 * @param optname Parameter optname.
 * @param optval Parameter optval.
 * @param optlen Parameter optlen.
 * @return Operation result or status value.
 */
static int nox_setsockopt_vmeth(void *obj, int level, int optname, const void *optval,
                net_socklen_t optlen)
{
    struct nox_tls_ctx *ctx = obj;
    int ret;

    if (level == ZSOCK_SOL_TLS) {
        ret = nox_set_tls_option(ctx, optname, optval, optlen);
        if (ret != 0) {
            errno = -ret;
            return -1;
        }
        return 0;
    }
    if (level == ZSOCK_SOL_SOCKET && (optname == ZSOCK_SO_RCVTIMEO || optname == ZSOCK_SO_SNDTIMEO)) {
        const struct zsock_timeval *tv = optval;
        k_timeout_t timeout;

        if (optval == NULL || optlen != sizeof(*tv)) {
            errno = EINVAL;
            return -1;
        }
        timeout = (tv->tv_sec == 0 && tv->tv_usec == 0) ?
            K_FOREVER : K_USEC(tv->tv_sec * USEC_PER_SEC + tv->tv_usec);
        if (optname == ZSOCK_SO_RCVTIMEO) {
            ctx->options.rx_timeout = timeout;
        } else {
            ctx->options.tx_timeout = timeout;
        }
        return 0;
    }
    return zsock_setsockopt(ctx->sock, level, optname, optval, optlen);
}

/**
 * @brief Nox getsockopt vmeth.
 * @internal
 * @param obj Parameter obj.
 * @param level Parameter level.
 * @param optname Parameter optname.
 * @param optval Parameter optval.
 * @param optlen Parameter optlen.
 * @return Operation result or status value.
 */
static int nox_getsockopt_vmeth(void *obj, int level, int optname, void *optval,
                net_socklen_t *optlen)
{
    struct nox_tls_ctx *ctx = obj;

    if (level != ZSOCK_SOL_TLS) {
        return zsock_getsockopt(ctx->sock, level, optname, optval, optlen);
    }
    if (optval == NULL || optlen == NULL) {
        errno = EINVAL;
        return -1;
    }
    if (optname == ZSOCK_TLS_SEC_TAG_LIST) {
        size_t len = ctx->options.tag_count * sizeof(sec_tag_t);

        if (*optlen < len) {
            errno = EINVAL;
            return -1;
        }
        (void)memcpy(optval, ctx->options.tags, len);
        *optlen = len;
        return 0;
    }
    if (optname == ZSOCK_TLS_CIPHERSUITE_USED && *optlen == sizeof(int)) {
        if (!ctx->session_ready) {
            errno = ENOTCONN;
            return -1;
        }
        *(int *)optval = noxtls_tls_connection_get_cipher_suite(&ctx->tls.conn);
        return 0;
    }
#if defined(ZSOCK_TLS_CERT_VERIFY_RESULT)
    if (optname == ZSOCK_TLS_CERT_VERIFY_RESULT && *optlen == sizeof(uint32_t)) {
        if (!ctx->session_ready) {
            errno = ENOTCONN;
            return -1;
        }
        /* 0: verified. Otherwise the noxtls_return_t of the first failure. */
        *(uint32_t *)optval = (uint32_t)ctx->tls.verify_result;
        return 0;
    }
#endif
    errno = ENOPROTOOPT;
    return -1;
}

/* ----------------------------------------------------- socket operations */

/**
 * @brief Nox connect vmeth.
 * @internal
 * @param obj Parameter obj.
 * @param addr Parameter addr.
 * @param addrlen Parameter addrlen.
 * @return Operation result or status value.
 */
static int nox_connect_vmeth(void *obj, const struct net_sockaddr *addr, net_socklen_t addrlen)
{
    struct nox_tls_ctx *ctx = obj;
    int ret;

    if (ctx->session_ready) {
        errno = EISCONN;
        return -1;
    }
    if (zsock_connect(ctx->sock, addr, addrlen) != 0) {
        return -1;
    }
    if (addrlen <= sizeof(ctx->peer)) {
        (void)memcpy(&ctx->peer, addr, addrlen);
        ctx->peer_len = addrlen;
    }
    ret = nox_handshake(ctx, TLS_ROLE_CLIENT);
    if (ret != 0) {
        errno = -ret;
        return -1;
    }
    return 0;
}

/**
 * @brief Nox listen vmeth.
 * @internal
 * @param obj Parameter obj.
 * @param backlog Parameter backlog.
 * @return Operation result or status value.
 */
static int nox_listen_vmeth(void *obj, int backlog)
{
    struct nox_tls_ctx *ctx = obj;

    ctx->is_listening = true;
    return zsock_listen(ctx->sock, backlog);
}

/**
 * @brief Nox accept vmeth.
 * @internal
 * @param obj Parameter obj.
 * @param addr Parameter addr.
 * @param addrlen Parameter addrlen.
 * @return Operation result or status value.
 */
static int nox_accept_vmeth(void *obj, struct net_sockaddr *addr, net_socklen_t *addrlen)
{
    struct nox_tls_ctx *parent = obj;
    struct nox_tls_ctx *child;
    uint32_t generation = parent->generation;
    struct k_mutex *lock = parent->lock;
    int fd;
    int sock;
    int ret;

    if (lock != NULL) {
        (void)k_mutex_unlock(lock);
    }
    sock = zsock_accept(parent->sock, addr, addrlen);
    if (lock != NULL) {
        (void)k_mutex_lock(lock, K_FOREVER);
    }
    if (sock < 0) {
        return -1;
    }
    if (parent->generation != generation) {
        (void)zsock_close(sock);
        errno = EBADF;
        return -1;
    }
    fd = zvfs_reserve_fd();
    child = (fd >= 0) ? nox_ctx_alloc() : NULL;
    if (child == NULL) {
        if (fd >= 0) {
            zvfs_free_fd(fd);
        }
        (void)zsock_close(sock);
        errno = ENOMEM;
        return -1;
    }
    child->sock = sock;
    child->fixed_tls13 = parent->fixed_tls13;
    child->options = parent->options;

    ret = nox_handshake(child, TLS_ROLE_SERVER);
    if (ret != 0) {
        nox_ctx_free(child);
        zvfs_free_fd(fd);
        (void)zsock_close(sock);
        errno = -ret;
        return -1;
    }
    zvfs_finalize_typed_fd(fd, child, (const struct fd_op_vtable *)&nox_tls_op_vtable,
                   ZVFS_MODE_IFSOCK);
    return fd;
}

/**
 * @brief Nox sendto vmeth.
 * @internal
 * @param obj Parameter obj.
 * @param buf Parameter buf.
 * @param len Parameter len.
 * @param flags Parameter flags.
 * @param dest_addr Parameter dest_addr.
 * @param addrlen Parameter addrlen.
 * @return Operation result or status value.
 */
static ssize_t nox_sendto_vmeth(void *obj, const void *buf, size_t len, int flags,
                const struct net_sockaddr *dest_addr, net_socklen_t addrlen)
{
    ARG_UNUSED(dest_addr);
    ARG_UNUSED(addrlen);
    return nox_send(obj, buf, len, flags);
}

/**
 * @brief Nox sendmsg vmeth.
 * @internal
 * @param obj Parameter obj.
 * @param msg Parameter msg.
 * @param flags Parameter flags.
 * @return Operation result or status value.
 */
static ssize_t nox_sendmsg_vmeth(void *obj, const struct net_msghdr *msg, int flags)
{
    ssize_t total = 0;

    if (msg == NULL) {
        errno = EINVAL;
        return -1;
    }
    for (size_t i = 0; i < msg->msg_iovlen; i++) {
        const struct net_iovec *iov = &msg->msg_iov[i];
        ssize_t ret;

        if (iov->iov_len == 0U) {
            continue;
        }
        ret = nox_send(obj, iov->iov_base, iov->iov_len, flags);
        if (ret < 0) {
            return total > 0 ? total : ret;
        }
        total += ret;
        if ((size_t)ret < iov->iov_len) {
            break;
        }
    }
    return total;
}

/**
 * @brief Nox recvfrom vmeth.
 * @internal
 * @param obj Parameter obj.
 * @param buf Parameter buf.
 * @param max_len Parameter max_len.
 * @param flags Parameter flags.
 * @param src_addr Parameter src_addr.
 * @param addrlen Parameter addrlen.
 * @return Operation result or status value.
 */
static ssize_t nox_recvfrom_vmeth(void *obj, void *buf, size_t max_len, int flags,
                  struct net_sockaddr *src_addr, net_socklen_t *addrlen)
{
    ARG_UNUSED(src_addr);
    ARG_UNUSED(addrlen);
    return nox_recv(obj, buf, max_len, flags);
}

/**
 * @brief Nox read vmeth.
 * @internal
 * @param obj Parameter obj.
 * @param buf Parameter buf.
 * @param len Parameter len.
 * @return Operation result or status value.
 */
static ssize_t nox_read_vmeth(void *obj, void *buf, size_t len)
{
    return nox_recv(obj, buf, len, 0);
}

/**
 * @brief Nox write vmeth.
 * @internal
 * @param obj Parameter obj.
 * @param buf Parameter buf.
 * @param len Parameter len.
 * @return Operation result or status value.
 */
static ssize_t nox_write_vmeth(void *obj, const void *buf, size_t len)
{
    return nox_send(obj, buf, len, 0);
}

/**
 * @brief Nox shutdown vmeth.
 * @internal
 * @param obj Parameter obj.
 * @param how Parameter how.
 * @return Operation result or status value.
 */
static int nox_shutdown_vmeth(void *obj, int how)
{
    struct nox_tls_ctx *ctx = obj;

    return zsock_shutdown(ctx->sock, how);
}

/**
 * @brief Nox bind vmeth.
 * @internal
 * @param obj Parameter obj.
 * @param addr Parameter addr.
 * @param addrlen Parameter addrlen.
 * @return Operation result or status value.
 */
static int nox_bind_vmeth(void *obj, const struct net_sockaddr *addr, net_socklen_t addrlen)
{
    struct nox_tls_ctx *ctx = obj;

    return zsock_bind(ctx->sock, addr, addrlen);
}

/**
 * @brief Nox getpeername vmeth.
 * @internal
 * @param obj Parameter obj.
 * @param addr Parameter addr.
 * @param addrlen Parameter addrlen.
 * @return Operation result or status value.
 */
static int nox_getpeername_vmeth(void *obj, struct net_sockaddr *addr, net_socklen_t *addrlen)
{
    struct nox_tls_ctx *ctx = obj;

    return zsock_getpeername(ctx->sock, addr, addrlen);
}

/**
 * @brief Nox getsockname vmeth.
 * @internal
 * @param obj Parameter obj.
 * @param addr Parameter addr.
 * @param addrlen Parameter addrlen.
 * @return Operation result or status value.
 */
static int nox_getsockname_vmeth(void *obj, struct net_sockaddr *addr, net_socklen_t *addrlen)
{
    struct nox_tls_ctx *ctx = obj;

    return zsock_getsockname(ctx->sock, addr, addrlen);
}

/**
 * @brief Nox close vmeth.
 * @internal
 * @param obj Parameter obj.
 * @param fd Parameter fd.
 * @return Operation result or status value.
 */
static int nox_close_vmeth(void *obj, int fd)
{
    struct nox_tls_ctx *ctx = obj;
    int sock = ctx->sock;

    ARG_UNUSED(fd);
    if (ctx->session_ready) {
#if NOX_SESSION_CACHE
        nox_session_save(ctx);
#endif
        (void)noxtls_port_tls_close(&ctx->tls);
    }
    nox_ctx_free(ctx);
    return zsock_close(sock);
}

/**
 * @brief Nox poll forward.
 * @internal
 * @param ctx Parameter ctx.
 * @param request Parameter request.
 * @param pfd Parameter pfd.
 * @param pev Parameter pev.
 * @param pev_end Parameter pev_end.
 * @return Operation result or status value.
 */
static int nox_poll_forward(struct nox_tls_ctx *ctx, unsigned int request, struct zsock_pollfd *pfd,
                struct k_poll_event **pev, struct k_poll_event *pev_end)
{
    const struct fd_op_vtable *vtable;
    struct k_mutex *lock;
    void *obj = zvfs_get_fd_obj_and_vtable(ctx->sock, &vtable, &lock);
    int ret;

    if (obj == NULL) {
        return -EBADF;
    }
    (void)k_mutex_lock(lock, K_FOREVER);
    if (request == ZFD_IOCTL_POLL_PREPARE) {
        ret = zvfs_fdtable_call_ioctl(vtable, obj, request, pfd, pev, pev_end);
    } else {
        ret = zvfs_fdtable_call_ioctl(vtable, obj, request, pfd, pev);
    }
    (void)k_mutex_unlock(lock);
    return ret;
}

/**
 * @brief Nox ioctl vmeth.
 * @internal
 * @param obj Parameter obj.
 * @param request Parameter request.
 * @param args Parameter args.
 * @return Operation result or status value.
 */
static int nox_ioctl_vmeth(void *obj, unsigned int request, va_list args)
{
    struct nox_tls_ctx *ctx = obj;

    switch (request) {
    case ZVFS_F_GETFL:
    case ZVFS_F_SETFL: {
        const struct fd_op_vtable *vtable;
        struct k_mutex *lock;
        void *fd_obj = zvfs_get_fd_obj_and_vtable(ctx->sock, &vtable, &lock);
        int ret;

        if (fd_obj == NULL) {
            errno = EBADF;
            return -1;
        }
        (void)k_mutex_lock(lock, K_FOREVER);
        ret = vtable->ioctl(fd_obj, request, args);
        (void)k_mutex_unlock(lock);
        return ret;
    }
    case ZFD_IOCTL_SET_LOCK:
        ctx->lock = va_arg(args, struct k_mutex *);
        return 0;
    case ZFD_IOCTL_POLL_PREPARE: {
        struct zsock_pollfd *pfd = va_arg(args, struct zsock_pollfd *);
        struct k_poll_event **pev = va_arg(args, struct k_poll_event **);
        struct k_poll_event *pev_end = va_arg(args, struct k_poll_event *);
        int ret = nox_poll_forward(ctx, request, pfd, pev, pev_end);

        /* Decrypted data already buffered: do not sleep. */
        if (ret == 0 && (pfd->events & ZSOCK_POLLIN) != 0 && ctx->session_ready &&
            noxtls_port_tls_pending(&ctx->tls) > 0U) {
            return -EALREADY;
        }
        return ret;
    }
    case ZFD_IOCTL_POLL_UPDATE: {
        struct zsock_pollfd *pfd = va_arg(args, struct zsock_pollfd *);
        struct k_poll_event **pev = va_arg(args, struct k_poll_event **);
        int ret = nox_poll_forward(ctx, request, pfd, pev, NULL);

        if (ret == 0 && (pfd->events & ZSOCK_POLLIN) != 0 && ctx->session_ready &&
            noxtls_port_tls_pending(&ctx->tls) > 0U) {
            pfd->revents |= ZSOCK_POLLIN;
        }
        return ret;
    }
    default:
        errno = EOPNOTSUPP;
        return -1;
    }
}

static const struct socket_op_vtable nox_tls_op_vtable = {
    .fd_vtable = {
        .read = nox_read_vmeth,
        .write = nox_write_vmeth,
        .close2 = nox_close_vmeth,
        .ioctl = nox_ioctl_vmeth,
    },
    .shutdown = nox_shutdown_vmeth,
    .bind = nox_bind_vmeth,
    .connect = nox_connect_vmeth,
    .listen = nox_listen_vmeth,
    .accept = nox_accept_vmeth,
    .sendto = nox_sendto_vmeth,
    .sendmsg = nox_sendmsg_vmeth,
    .recvfrom = nox_recvfrom_vmeth,
    .getsockopt = nox_getsockopt_vmeth,
    .setsockopt = nox_setsockopt_vmeth,
    .getpeername = nox_getpeername_vmeth,
    .getsockname = nox_getsockname_vmeth,
};

/**
 * @brief Nox socket create.
 * @internal
 * @param family Parameter family.
 * @param type Parameter type.
 * @param proto Parameter proto.
 * @return Operation result or status value.
 */
static int nox_socket_create(int family, int type, int proto)
{
    int fd = zvfs_reserve_fd();
    struct nox_tls_ctx *ctx;

    if (fd < 0) {
        return -1;
    }
    ctx = nox_ctx_alloc();
    if (ctx == NULL) {
        zvfs_free_fd(fd);
        errno = ENOMEM;
        return -1;
    }
    ctx->sock = zsock_socket(family, type, NET_IPPROTO_TCP);
    if (ctx->sock < 0) {
        nox_ctx_free(ctx);
        zvfs_free_fd(fd);
        return -1;
    }
    ctx->fixed_tls13 = proto == NET_IPPROTO_TLS_1_3;
    zvfs_finalize_typed_fd(fd, ctx, (const struct fd_op_vtable *)&nox_tls_op_vtable,
                   ZVFS_MODE_IFSOCK);
    return fd;
}

/**
 * @brief Nox is supported.
 * @internal
 * @param family Parameter family.
 * @param type Parameter type.
 * @param proto Parameter proto.
 * @return Operation result or status value.
 */
static bool nox_is_supported(int family, int type, int proto)
{
    /* TLS 1.0, TLS 1.1 and DTLS sockets are not claimed. */
    return (family == NET_AF_INET || family == NET_AF_INET6) && type == NET_SOCK_STREAM &&
           (proto == NET_IPPROTO_TLS_1_2 || proto == NET_IPPROTO_TLS_1_3);
}

BUILD_ASSERT(CONFIG_NOXTLS_ZEPHYR_SOCKETS_PRIORITY < CONFIG_NET_SOCKETS_PRIORITY_DEFAULT,
         "NoxTLS sockets must be matched before the plain socket provider");

NET_SOCKET_REGISTER(noxtls, CONFIG_NOXTLS_ZEPHYR_SOCKETS_PRIORITY, NET_AF_UNSPEC,
            nox_is_supported, nox_socket_create);
