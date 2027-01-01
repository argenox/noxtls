/*****************************************************************************
* Copyright (c) [2019] - [2026], Argenox Technologies LLC
* All rights reserved.
* SPDX-License-Identifier: GPL-2.0-or-later OR NoxTLS-Commercial
*
*
* This file is part of the NoxTLS Library.
*
* File:    altcp_tls_noxtls.c
* Summary: lwIP altcp_tls backend on NoxTLS.
*
*****************************************************************************/

/*
 * Replaces lwIP's apps/altcp_tls/altcp_tls_mbedtls.c. All functions run in the lwIP
 * core context (tcpip thread, or the single NO_SYS loop), as altcp requires. A TLS
 * handshake runs there and needs a correspondingly large stack.
 */

#include "lwip/opt.h"

#if LWIP_ALTCP && LWIP_ALTCP_TLS

#include <string.h>

#include "lwip/altcp.h"
#include "lwip/altcp_tls.h"
#include "lwip/pbuf.h"
#include "lwip/tcp.h"
#include "lwip/priv/altcp_priv.h"

#if defined(LWIP_ALTCP_TLS_MBEDTLS) && LWIP_ALTCP_TLS_MBEDTLS
#error "Set LWIP_ALTCP_TLS_MBEDTLS to 0 when altcp_tls_noxtls.c provides the altcp_tls functions"
#endif

#include "altcp_tls_noxtls.h"
#include "noxtls_port_tls.h"
#include "common/noxtls_memory.h"
#include "common/noxtls_memory_compat.h"
#include "noxtls_ct.h"

#ifndef NOXTLS_LWIP_ALLOW_NO_HOSTNAME
/** 1 lets a client connect with a chain check only when no server name was set. */
#define NOXTLS_LWIP_ALLOW_NO_HOSTNAME 0
#endif

#ifndef NOXTLS_LWIP_RECORD_OVERHEAD
/** Upper bound of header, IV, MAC and padding added to one record. */
#define NOXTLS_LWIP_RECORD_OVERHEAD 96U
#endif

#ifndef NOXTLS_LWIP_POLL_INTERVAL
/** Default lower layer poll interval in units of 500 ms, used to retry queued output. */
#define NOXTLS_LWIP_POLL_INTERVAL 2U
#endif

#define ALTCP_NOX_HANDSHAKE_DONE 0x01U
#define ALTCP_NOX_UPPER_CALLED   0x02U
#define ALTCP_NOX_CLOSE_QUEUED   0x04U
#define ALTCP_NOX_CLOSE_PASSED   0x08U
#define ALTCP_NOX_LISTENING      0x10U
#define ALTCP_NOX_TRANSPORT_END  0x20U

struct altcp_tls_config {
  noxtls_port_tls_config_t port;
  char hostname[NOXTLS_PORT_TLS_HOSTNAME_MAX + 1U];
  u8_t has_identity;
};

typedef struct {
  noxtls_port_tls_t tls;
  struct altcp_tls_config *conf;
  struct altcp_pcb *conn;
  struct pbuf *rx;          /* ciphertext from the lower layer */
  struct pbuf *rx_app;      /* plaintext the application refused or has not seen yet */
  s32_t rx_surplus;         /* consumed ciphertext not yet covered by altcp_recved() */
  u32_t rx_unrecved;        /* plaintext passed up and not yet acknowledged */
  s32_t tx_surplus;         /* record overhead not yet acknowledged by the peer */
  u32_t tx_app;             /* plaintext not yet reported through the sent callback */
  u8_t flags;
} altcp_noxtls_state_t;

static const struct altcp_functions altcp_noxtls_functions;

static err_t altcp_noxtls_setup(struct altcp_tls_config *config, struct altcp_pcb *conn,
                                struct altcp_pcb *inner_conn);
static err_t altcp_noxtls_process(struct altcp_pcb *conn, altcp_noxtls_state_t *state);

/* lwIP's ERR_* are enumeration constants; err_t is a signed 8 bit integer. */
#define NOX_ERR_OK         ((err_t)ERR_OK)
#define NOX_ERR_MEM        ((err_t)ERR_MEM)
#define NOX_ERR_VAL        ((err_t)ERR_VAL)
#define NOX_ERR_ARG        ((err_t)ERR_ARG)
#define NOX_ERR_ABRT       ((err_t)ERR_ABRT)
#define NOX_ERR_CLSD       ((err_t)ERR_CLSD)
#define NOX_ERR_CONN       ((err_t)ERR_CONN)
#define NOX_ERR_WOULDBLOCK ((err_t)ERR_WOULDBLOCK)
#define NOX_ERR_ISCONN     ((err_t)ERR_ISCONN)

/* ---------------------------------------------------------------- transport */

/**
 * @brief Altcp noxtls bio send.
 * @internal
 * @param ctx Parameter ctx.
 * @param data Parameter data.
 * @param len Parameter len.
 * @return Operation result or status value.
 */
static int32_t altcp_noxtls_bio_send(void *ctx, const uint8_t *data, uint32_t len)
{
  altcp_noxtls_state_t *state = (altcp_noxtls_state_t *)ctx;
  struct altcp_pcb *inner;
  u16_t room;
  u16_t chunk;
  err_t err;

  if ((state == NULL) || (state->conn == NULL) || (state->conn->inner_conn == NULL)) {
    return -1;
  }
  inner = state->conn->inner_conn;
  room = altcp_sndbuf(inner);
  chunk = (u16_t)LWIP_MIN(len, (uint32_t)room);
  if (chunk == 0U) {
    return TLS_IO_WOULD_BLOCK;
  }
  err = altcp_write(inner, data, chunk, TCP_WRITE_FLAG_COPY);
  if (err == NOX_ERR_MEM) {
    return TLS_IO_WOULD_BLOCK;
  }
  if (err != NOX_ERR_OK) {
    return -1;
  }
  state->tx_surplus += (s32_t)chunk;
  return (int32_t)chunk;
}

/**
 * @brief Altcp noxtls bio recv.
 * @internal
 * @param ctx Parameter ctx.
 * @param data Parameter data.
 * @param len Parameter len.
 * @return Operation result or status value.
 */
static int32_t altcp_noxtls_bio_recv(void *ctx, uint8_t *data, uint32_t len)
{
  altcp_noxtls_state_t *state = (altcp_noxtls_state_t *)ctx;
  u16_t copied;

  if (state == NULL) {
    return -1;
  }
  if (state->rx == NULL) {
    if ((state->flags & ALTCP_NOX_CLOSE_QUEUED) == 0U) {
      return TLS_IO_WOULD_BLOCK;
    }
    state->flags |= ALTCP_NOX_TRANSPORT_END;
    return -1;
  }
  copied = pbuf_copy_partial(state->rx, data, (u16_t)LWIP_MIN(len, 0xFFFFU), 0);
  state->rx = pbuf_free_header(state->rx, copied);
  state->rx_surplus += (s32_t)copied;
  return (int32_t)copied;
}

/* Acknowledge ciphertext that will never reach the application as plaintext. */
/**
 * @brief Altcp noxtls ack overhead.
 * @internal
 * @param conn Parameter conn.
 * @param state Parameter state.
 */
static void altcp_noxtls_ack_overhead(struct altcp_pcb *conn, altcp_noxtls_state_t *state)
{
  while ((state->rx_surplus > 0) && (conn->inner_conn != NULL)) {
    u16_t part = (u16_t)LWIP_MIN(state->rx_surplus, 0xFFFF);
    altcp_recved(conn->inner_conn, part);
    state->rx_surplus -= (s32_t)part;
  }
}

/* ----------------------------------------------------------- receive side */

/* Report a fatal error to the application and drop the connection. */
/**
 * @brief Altcp noxtls fail.
 * @internal
 * @param conn Parameter conn.
 * @param reason Parameter reason.
 * @return Operation result or status value.
 */
static err_t altcp_noxtls_fail(struct altcp_pcb *conn, err_t reason)
{
  altcp_err_fn err_cb = conn->err;
  void *arg = conn->arg;

  conn->err = NULL;
  conn->recv = NULL;
  conn->sent = NULL;
  if (err_cb != NULL) {
    err_cb(arg, reason);
  }
  if (altcp_close(conn) != NOX_ERR_OK) {
    altcp_abort(conn);
    return NOX_ERR_ABRT;
  }
  return NOX_ERR_OK;
}

/*
 * Hand buffered plaintext (or the end of stream) to the application.
 * Returns NOX_ERR_OK to continue, NOX_ERR_ABRT when the pcb was aborted, NOX_ERR_CLSD when the
 * application closed the connection and NOX_ERR_WOULDBLOCK when it refused the data.
 */
/**
 * @brief Altcp noxtls pass rx.
 * @internal
 * @param conn Parameter conn.
 * @param state Parameter state.
 * @return Operation result or status value.
 */
static err_t altcp_noxtls_pass_rx(struct altcp_pcb *conn, altcp_noxtls_state_t *state)
{
  struct pbuf *buf = state->rx_app;
  err_t err = NOX_ERR_OK;

  if (buf != NULL) {
    state->rx_app = NULL;
    if (conn->recv != NULL) {
      u16_t tot_len = buf->tot_len;
      state->rx_unrecved += tot_len;
      state->flags |= ALTCP_NOX_UPPER_CALLED;
      err = conn->recv(conn->arg, conn, buf, NOX_ERR_OK);
      if (err == NOX_ERR_ABRT) {
        return NOX_ERR_ABRT;
      }
      if (conn->state != state) {
        return NOX_ERR_CLSD;
      }
      if (err != NOX_ERR_OK) {
        state->rx_app = buf;
        state->rx_unrecved -= tot_len;
        return NOX_ERR_WOULDBLOCK;
      }
    } else {
      (void)pbuf_free(buf);
    }
  }
  if ((state->rx_app == NULL) &&
      ((state->flags & (ALTCP_NOX_CLOSE_QUEUED | ALTCP_NOX_CLOSE_PASSED)) == ALTCP_NOX_CLOSE_QUEUED) &&
      (state->rx == NULL)) {
    state->flags |= ALTCP_NOX_CLOSE_PASSED;
    if (conn->recv != NULL) {
      err = conn->recv(conn->arg, conn, NULL, NOX_ERR_OK);
      if (err == NOX_ERR_ABRT) {
        return NOX_ERR_ABRT;
      }
      if (conn->state != state) {
        return NOX_ERR_CLSD;
      }
    }
  }
  return NOX_ERR_OK;
}

/**
 * @brief Altcp noxtls rx appdata.
 * @internal
 * @param conn Parameter conn.
 * @param state Parameter state.
 * @return Operation result or status value.
 */
static err_t altcp_noxtls_rx_appdata(struct altcp_pcb *conn, altcp_noxtls_state_t *state)
{
  err_t err = altcp_noxtls_pass_rx(conn, state);

  while (err == NOX_ERR_OK) {
    struct pbuf *buf;
    uint32_t got = 0;
    noxtls_return_t rc;

    if (((state->flags & ALTCP_NOX_CLOSE_PASSED) != 0U) || (state->tls.eof != 0U)) {
      break;
    }
    buf = pbuf_alloc(PBUF_RAW, (u16_t)PBUF_POOL_BUFSIZE, PBUF_POOL);
    if (buf == NULL) {
      break; /* retried from the poll callback */
    }
    rc = noxtls_port_tls_read(&state->tls, (uint8_t *)buf->payload, buf->len, &got);
    if ((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE)) {
      (void)pbuf_free(buf);
      break;
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
      (void)pbuf_free(buf);
      if ((state->flags & ALTCP_NOX_TRANSPORT_END) != 0U) {
        /* The peer closed TCP without close_notify. A bad record is not this case. */
        state->tls.eof = 1U;
        err = altcp_noxtls_pass_rx(conn, state);
        break;
      }
      return altcp_noxtls_fail(conn, NOX_ERR_ABRT);
    }
    if (got == 0U) {
      (void)pbuf_free(buf);
      state->flags |= ALTCP_NOX_CLOSE_QUEUED;
      err = altcp_noxtls_pass_rx(conn, state);
      break;
    }
    pbuf_realloc(buf, (u16_t)got);
    state->rx_surplus -= (s32_t)got;
    state->rx_app = buf;
    /* Before the callback: an application that closes there must not leave record
     * overhead unacknowledged, or lwIP would answer with a reset. */
    if (noxtls_port_tls_pending(&state->tls) == 0U) {
      altcp_noxtls_ack_overhead(conn, state);
    }
    err = altcp_noxtls_pass_rx(conn, state);
  }

  if (err == NOX_ERR_ABRT) {
    return NOX_ERR_ABRT;
  }
  if ((err != NOX_ERR_CLSD) && (conn->state == state) && (noxtls_port_tls_pending(&state->tls) == 0U)) {
    altcp_noxtls_ack_overhead(conn, state);
  }
  return NOX_ERR_OK;
}

/* Advance the handshake, then move any application data. */
/**
 * @brief Altcp noxtls process.
 * @internal
 * @param conn Parameter conn.
 * @param state Parameter state.
 * @return Operation result or status value.
 */
static err_t altcp_noxtls_process(struct altcp_pcb *conn, altcp_noxtls_state_t *state)
{
  if ((state->flags & ALTCP_NOX_HANDSHAKE_DONE) == 0U) {
    noxtls_return_t rc;

    if ((state->tls.hostname_len == 0U) && (state->conf->hostname[0] != '\0')) {
      (void)noxtls_port_tls_set_hostname(&state->tls, state->conf->hostname,
                                         (uint32_t)strlen(state->conf->hostname));
    }
    rc = noxtls_port_tls_handshake(&state->tls);
    (void)altcp_output(conn->inner_conn);
    altcp_noxtls_ack_overhead(conn, state);
    if ((rc == NOXTLS_RETURN_WANT_READ) || (rc == NOXTLS_RETURN_WANT_WRITE)) {
      if ((state->flags & ALTCP_NOX_CLOSE_QUEUED) != 0U) {
        return altcp_noxtls_fail(conn, NOX_ERR_CLSD);
      }
      return NOX_ERR_OK;
    }
    if (rc != NOXTLS_RETURN_SUCCESS) {
      LWIP_DEBUGF(LWIP_DBG_ON, ("altcp_tls_noxtls: handshake failed (%u)\n", (unsigned)rc));
      return altcp_noxtls_fail(conn, NOX_ERR_CLSD);
    }
    state->flags |= ALTCP_NOX_HANDSHAKE_DONE;
    if (conn->connected != NULL) {
      /* The receive callback has already consumed the pbuf here, so only ERR_ABRT may
       * be passed down: on any other error lwIP would keep the freed pbuf and offer it
       * again. As in lwIP's TCP, the application closes or aborts to refuse. */
      if (conn->connected(conn->arg, conn, NOX_ERR_OK) == NOX_ERR_ABRT) {
        return NOX_ERR_ABRT;
      }
      if (conn->state != state) {
        return NOX_ERR_OK;
      }
    }
  }
  return altcp_noxtls_rx_appdata(conn, state);
}

/* ------------------------------------------------------ lower layer events */

/**
 * @brief Altcp noxtls lower connected.
 * @internal
 * @param arg Parameter arg.
 * @param inner_conn Parameter inner_conn.
 * @param err Parameter err.
 * @return Operation result or status value.
 */
static err_t altcp_noxtls_lower_connected(void *arg, struct altcp_pcb *inner_conn, err_t err)
{
  struct altcp_pcb *conn = (struct altcp_pcb *)arg;

  (void)inner_conn;
  if ((conn == NULL) || (conn->state == NULL)) {
    return NOX_ERR_VAL;
  }
  if (err != NOX_ERR_OK) {
    return (conn->connected != NULL) ? conn->connected(conn->arg, conn, err) : err;
  }
  return altcp_noxtls_process(conn, (altcp_noxtls_state_t *)conn->state);
}

/**
 * @brief Altcp noxtls lower recv.
 * @internal
 * @param arg Parameter arg.
 * @param inner_conn Parameter inner_conn.
 * @param p Parameter p.
 * @param err Parameter err.
 * @return Operation result or status value.
 */
static err_t altcp_noxtls_lower_recv(void *arg, struct altcp_pcb *inner_conn, struct pbuf *p, err_t err)
{
  struct altcp_pcb *conn = (struct altcp_pcb *)arg;
  altcp_noxtls_state_t *state;

  (void)err;
  if ((conn == NULL) || (conn->state == NULL)) {
    if (p != NULL) {
      (void)pbuf_free(p);
    }
    if (altcp_close(inner_conn) != NOX_ERR_OK) {
      altcp_abort(inner_conn);
      return NOX_ERR_ABRT;
    }
    return NOX_ERR_OK;
  }
  state = (altcp_noxtls_state_t *)conn->state;

  if (p == NULL) {
    if ((state->flags & ALTCP_NOX_HANDSHAKE_DONE) == 0U) {
      return altcp_noxtls_fail(conn, NOX_ERR_ABRT);
    }
    state->flags |= ALTCP_NOX_CLOSE_QUEUED;
    return altcp_noxtls_rx_appdata(conn, state);
  }
  if (state->rx == NULL) {
    state->rx = p;
  } else {
    if (((u32_t)state->rx->tot_len + (u32_t)p->tot_len) > 0xFFFFU) {
      return NOX_ERR_MEM; /* lwIP keeps the pbuf and offers it again */
    }
    pbuf_cat(state->rx, p);
  }
  return altcp_noxtls_process(conn, state);
}

/**
 * @brief Altcp noxtls lower sent.
 * @internal
 * @param arg Parameter arg.
 * @param inner_conn Parameter inner_conn.
 * @param len Parameter len.
 * @return Operation result or status value.
 */
static err_t altcp_noxtls_lower_sent(void *arg, struct altcp_pcb *inner_conn, u16_t len)
{
  struct altcp_pcb *conn = (struct altcp_pcb *)arg;
  altcp_noxtls_state_t *state;
  s32_t overhead;
  u32_t app_len;

  (void)inner_conn;
  if ((conn == NULL) || (conn->state == NULL)) {
    return NOX_ERR_OK;
  }
  state = (altcp_noxtls_state_t *)conn->state;
  overhead = LWIP_MIN(LWIP_MAX(state->tx_surplus, 0), (s32_t)len);
  state->tx_surplus -= overhead;
  app_len = LWIP_MIN((u32_t)len - (u32_t)overhead, state->tx_app);
  state->tx_app -= app_len;

  (void)noxtls_port_tls_flush(&state->tls);
  if ((state->flags & ALTCP_NOX_HANDSHAKE_DONE) == 0U) {
    return altcp_noxtls_process(conn, state);
  }
  if ((app_len > 0U) && (conn->sent != NULL)) {
    return conn->sent(conn->arg, conn, (u16_t)app_len);
  }
  return NOX_ERR_OK;
}

/**
 * @brief Altcp noxtls lower poll.
 * @internal
 * @param arg Parameter arg.
 * @param inner_conn Parameter inner_conn.
 * @return Operation result or status value.
 */
static err_t altcp_noxtls_lower_poll(void *arg, struct altcp_pcb *inner_conn)
{
  struct altcp_pcb *conn = (struct altcp_pcb *)arg;
  altcp_noxtls_state_t *state;
  err_t err;

  (void)inner_conn;
  if ((conn == NULL) || (conn->state == NULL)) {
    return NOX_ERR_OK;
  }
  state = (altcp_noxtls_state_t *)conn->state;
  (void)noxtls_port_tls_flush(&state->tls);
  /* Nothing to drive on a connection that is not yet connected at TCP level. */
  if (state->tls.started != 0U) {
    err = altcp_noxtls_process(conn, state);
    if (err == NOX_ERR_ABRT) {
      return NOX_ERR_ABRT;
    }
    if (conn->state != state) {
      return NOX_ERR_OK;
    }
  }
  return (conn->poll != NULL) ? conn->poll(conn->arg, conn) : NOX_ERR_OK;
}

/**
 * @brief Altcp noxtls lower err.
 * @internal
 * @param arg Parameter arg.
 * @param err Parameter err.
 */
static void altcp_noxtls_lower_err(void *arg, err_t err)
{
  struct altcp_pcb *conn = (struct altcp_pcb *)arg;

  if (conn != NULL) {
    conn->inner_conn = NULL; /* already freed by the lower layer */
    if (conn->err != NULL) {
      conn->err(conn->arg, err);
    }
    altcp_free(conn);
  }
}

/**
 * @brief Altcp noxtls setup callbacks.
 * @internal
 * @param conn Parameter conn.
 * @param inner_conn Parameter inner_conn.
 */
static void altcp_noxtls_setup_callbacks(struct altcp_pcb *conn, struct altcp_pcb *inner_conn)
{
  altcp_arg(inner_conn, conn);
  altcp_recv(inner_conn, altcp_noxtls_lower_recv);
  altcp_sent(inner_conn, altcp_noxtls_lower_sent);
  altcp_err(inner_conn, altcp_noxtls_lower_err);
}

/**
 * @brief Altcp noxtls lower accept.
 * @internal
 * @param arg Parameter arg.
 * @param accepted_conn Parameter accepted_conn.
 * @param err Parameter err.
 * @return Operation result or status value.
 */
static err_t altcp_noxtls_lower_accept(void *arg, struct altcp_pcb *accepted_conn, err_t err)
{
  struct altcp_pcb *listen_conn = (struct altcp_pcb *)arg;
  struct altcp_pcb *new_conn;
  altcp_noxtls_state_t *listen_state;
  err_t setup_err;

  if ((listen_conn == NULL) || (listen_conn->state == NULL) || (listen_conn->accept == NULL)) {
    return NOX_ERR_ARG;
  }
  if ((err != NOX_ERR_OK) || (accepted_conn == NULL)) {
    return listen_conn->accept(listen_conn->arg, NULL, err);
  }
  listen_state = (altcp_noxtls_state_t *)listen_conn->state;
  new_conn = altcp_alloc();
  if (new_conn == NULL) {
    return NOX_ERR_MEM;
  }
  setup_err = altcp_noxtls_setup(listen_state->conf, new_conn, accepted_conn);
  if (setup_err != NOX_ERR_OK) {
    altcp_free(new_conn);
    return setup_err;
  }
  return listen_conn->accept(listen_conn->arg, new_conn, err);
}

/* -------------------------------------------------------- altcp functions */

/**
 * @brief Altcp noxtls set poll.
 * @internal
 * @param conn Parameter conn.
 * @param interval Parameter interval.
 */
static void altcp_noxtls_set_poll(struct altcp_pcb *conn, u8_t interval)
{
  if ((conn != NULL) && (conn->inner_conn != NULL)) {
    altcp_poll(conn->inner_conn, altcp_noxtls_lower_poll, interval);
  }
}

/**
 * @brief Altcp noxtls recved.
 * @internal
 * @param conn Parameter conn.
 * @param len Parameter len.
 */
static void altcp_noxtls_recved(struct altcp_pcb *conn, u16_t len)
{
  altcp_noxtls_state_t *state;
  u32_t remaining;

  if ((conn == NULL) || (conn->state == NULL) || (conn->inner_conn == NULL)) {
    return;
  }
  state = (altcp_noxtls_state_t *)conn->state;
  remaining = LWIP_MIN((u32_t)len, state->rx_unrecved);
  state->rx_unrecved -= remaining;
  if (state->rx_surplus < 0) {
    /* Part of this ciphertext was acknowledged early to keep the TCP window open. */
    u32_t taken = LWIP_MIN((u32_t)(-state->rx_surplus), remaining);
    state->rx_surplus += (s32_t)taken;
    remaining -= taken;
  }
  if (remaining > 0U) {
    altcp_recved(conn->inner_conn, (u16_t)remaining);
  }
}

/**
 * @brief Altcp noxtls connect.
 * @internal
 * @param conn Parameter conn.
 * @param ipaddr Parameter ipaddr.
 * @param port Parameter port.
 * @param connected Parameter connected.
 * @return Operation result or status value.
 */
static err_t altcp_noxtls_connect(struct altcp_pcb *conn, const ip_addr_t *ipaddr, u16_t port,
                                  altcp_connected_fn connected)
{
  if ((conn == NULL) || (conn->inner_conn == NULL)) {
    return NOX_ERR_VAL;
  }
  conn->connected = connected;
  return altcp_connect(conn->inner_conn, ipaddr, port, altcp_noxtls_lower_connected);
}

/**
 * @brief Altcp noxtls listen.
 * @internal
 * @param conn Parameter conn.
 * @param backlog Parameter backlog.
 * @param err Parameter err.
 * @return Operation result or status value.
 */
static struct altcp_pcb *altcp_noxtls_listen(struct altcp_pcb *conn, u8_t backlog, err_t *err)
{
  struct altcp_pcb *lpcb;

  if ((conn == NULL) || (conn->state == NULL)) {
    return NULL;
  }
  lpcb = altcp_listen_with_backlog_and_err(conn->inner_conn, backlog, err);
  if (lpcb != NULL) {
    altcp_noxtls_state_t *state = (altcp_noxtls_state_t *)conn->state;
    /* A listener keeps only the configuration. */
    noxtls_port_tls_free(&state->tls);
    state->flags |= ALTCP_NOX_LISTENING;
    conn->inner_conn = lpcb;
    altcp_accept(lpcb, altcp_noxtls_lower_accept);
    return conn;
  }
  return NULL;
}

/**
 * @brief Altcp noxtls abort.
 * @internal
 * @param conn Parameter conn.
 */
static void altcp_noxtls_abort(struct altcp_pcb *conn)
{
  if (conn != NULL) {
    if (conn->inner_conn != NULL) {
      altcp_abort(conn->inner_conn); /* calls altcp_noxtls_lower_err, which frees conn */
    } else {
      altcp_free(conn);
    }
  }
}

/**
 * @brief Altcp noxtls close.
 * @internal
 * @param conn Parameter conn.
 * @return Operation result or status value.
 */
static err_t altcp_noxtls_close(struct altcp_pcb *conn)
{
  struct altcp_pcb *inner_conn;
  altcp_noxtls_state_t *state;

  if (conn == NULL) {
    return NOX_ERR_VAL;
  }
  state = (altcp_noxtls_state_t *)conn->state;
  inner_conn = conn->inner_conn;
  if ((inner_conn != NULL) && (state != NULL) && ((state->flags & ALTCP_NOX_LISTENING) != 0U)) {
    /* lwIP asserts when data callbacks are changed on a listening pcb. */
    err_t err;

    altcp_arg(inner_conn, NULL);
    altcp_accept(inner_conn, NULL);
    err = altcp_close(inner_conn);
    if (err != NOX_ERR_OK) {
      altcp_arg(inner_conn, conn);
      altcp_accept(inner_conn, altcp_noxtls_lower_accept);
      return err;
    }
    conn->inner_conn = NULL;
  } else if (inner_conn != NULL) {
    altcp_poll_fn oldpoll = inner_conn->poll;
    u8_t oldinterval = inner_conn->pollinterval;
    err_t err;

    if ((state != NULL) && ((state->flags & ALTCP_NOX_HANDSHAKE_DONE) != 0U)) {
      altcp_noxtls_ack_overhead(conn, state);
      (void)noxtls_port_tls_close(&state->tls);
      (void)altcp_output(inner_conn);
    }
    altcp_arg(inner_conn, NULL);
    altcp_recv(inner_conn, NULL);
    altcp_sent(inner_conn, NULL);
    altcp_err(inner_conn, NULL);
    altcp_poll(inner_conn, NULL, oldinterval);
    err = altcp_close(inner_conn);
    if (err != NOX_ERR_OK) {
      altcp_noxtls_setup_callbacks(conn, inner_conn);
      altcp_poll(inner_conn, oldpoll, oldinterval);
      return err;
    }
    conn->inner_conn = NULL;
  } else {
    /* The lower layer already released its pcb. */
  }
  altcp_free(conn);
  return NOX_ERR_OK;
}

/**
 * @brief Altcp noxtls write.
 * @internal
 * @param conn Parameter conn.
 * @param dataptr Parameter dataptr.
 * @param len Parameter len.
 * @param apiflags Parameter apiflags.
 * @return Operation result or status value.
 */
static err_t altcp_noxtls_write(struct altcp_pcb *conn, const void *dataptr, u16_t len, u8_t apiflags)
{
  altcp_noxtls_state_t *state;
  uint32_t written = 0;
  noxtls_return_t rc;

  (void)apiflags;
  if ((conn == NULL) || (conn->state == NULL) || (conn->inner_conn == NULL)) {
    return NOX_ERR_VAL;
  }
  state = (altcp_noxtls_state_t *)conn->state;
  if ((state->flags & ALTCP_NOX_HANDSHAKE_DONE) == 0U) {
    return NOX_ERR_VAL;
  }
  if (len == 0U) {
    return NOX_ERR_OK;
  }
  /* altcp writes are all or nothing: accept only what fits one record. */
  if ((uint32_t)len > (uint32_t)TLS_MAX_RECORD_SIZE) {
    return NOX_ERR_MEM;
  }
  rc = noxtls_port_tls_write(&state->tls, (const uint8_t *)dataptr, len, &written);
  (void)altcp_output(conn->inner_conn);
  if (rc == NOXTLS_RETURN_SUCCESS) {
    state->tx_app += written;
    state->tx_surplus -= (s32_t)written;
    return NOX_ERR_OK;
  }
  return ((rc == NOXTLS_RETURN_WANT_WRITE) || (rc == NOXTLS_RETURN_WANT_READ)) ? NOX_ERR_MEM : NOX_ERR_CONN;
}

/**
 * @brief Altcp noxtls mss.
 * @internal
 * @param conn Parameter conn.
 * @return Operation result or status value.
 */
static u16_t altcp_noxtls_mss(struct altcp_pcb *conn)
{
  if ((conn == NULL) || (conn->inner_conn == NULL)) {
    return 0;
  }
  return altcp_mss(conn->inner_conn);
}

/**
 * @brief Altcp noxtls sndbuf.
 * @internal
 * @param conn Parameter conn.
 * @return Operation result or status value.
 */
static u16_t altcp_noxtls_sndbuf(struct altcp_pcb *conn)
{
  altcp_noxtls_state_t *state;
  u16_t room;

  if ((conn == NULL) || (conn->state == NULL) || (conn->inner_conn == NULL)) {
    return 0;
  }
  state = (altcp_noxtls_state_t *)conn->state;
  if ((state->flags & ALTCP_NOX_HANDSHAKE_DONE) == 0U) {
    return 0;
  }
  if (noxtls_port_tls_flush(&state->tls) != NOXTLS_RETURN_SUCCESS) {
    return 0;
  }
  room = altcp_sndbuf(conn->inner_conn);
  if (room <= NOXTLS_LWIP_RECORD_OVERHEAD) {
    return 0;
  }
  return (u16_t)LWIP_MIN((uint32_t)room - NOXTLS_LWIP_RECORD_OVERHEAD, (uint32_t)TLS_MAX_RECORD_SIZE);
}

/**
 * @brief Altcp noxtls dealloc.
 * @internal
 * @param conn Parameter conn.
 */
static void altcp_noxtls_dealloc(struct altcp_pcb *conn)
{
  if ((conn != NULL) && (conn->state != NULL)) {
    altcp_noxtls_state_t *state = (altcp_noxtls_state_t *)conn->state;

    conn->state = NULL;
    noxtls_port_tls_free(&state->tls);
    if (state->rx != NULL) {
      (void)pbuf_free(state->rx);
    }
    if (state->rx_app != NULL) {
      (void)pbuf_free(state->rx_app);
    }
    noxtls_free(state);
  }
}

static const struct altcp_functions altcp_noxtls_functions = {
  altcp_noxtls_set_poll,
  altcp_noxtls_recved,
  altcp_default_bind,
  altcp_noxtls_connect,
  altcp_noxtls_listen,
  altcp_noxtls_abort,
  altcp_noxtls_close,
  altcp_default_shutdown,
  altcp_noxtls_write,
  altcp_default_output,
  altcp_noxtls_mss,
  altcp_noxtls_sndbuf,
  altcp_default_sndqueuelen,
  altcp_default_nagle_disable,
  altcp_default_nagle_enable,
  altcp_default_nagle_disabled,
  altcp_default_setprio,
  altcp_noxtls_dealloc,
  altcp_default_get_tcp_addrinfo,
  altcp_default_get_ip,
  altcp_default_get_port
#if LWIP_TCP_KEEPALIVE
  , altcp_default_keepalive_disable
  , altcp_default_keepalive_enable
#endif
#ifdef LWIP_DEBUG
  , altcp_default_dbg_get_tcp_state
#endif
};

/**
 * @brief Altcp noxtls setup.
 * @internal
 * @param config Parameter config.
 * @param conn Parameter conn.
 * @param inner_conn Parameter inner_conn.
 * @return Operation result or status value.
 */
static err_t altcp_noxtls_setup(struct altcp_tls_config *config, struct altcp_pcb *conn,
                                struct altcp_pcb *inner_conn)
{
  altcp_noxtls_state_t *state;

  if (config == NULL) {
    return NOX_ERR_ARG;
  }
  state = (altcp_noxtls_state_t *)NOXTLS_CALLOC(1U, sizeof(altcp_noxtls_state_t));
  if (state == NULL) {
    return NOX_ERR_MEM;
  }
  state->conf = config;
  state->conn = conn;
  if (noxtls_port_tls_init(&state->tls, &config->port, altcp_noxtls_bio_send, altcp_noxtls_bio_recv,
                           state) != NOXTLS_RETURN_SUCCESS) {
    noxtls_free(state);
    return NOX_ERR_MEM;
  }
  altcp_noxtls_setup_callbacks(conn, inner_conn);
  altcp_poll(inner_conn, altcp_noxtls_lower_poll, NOXTLS_LWIP_POLL_INTERVAL);
  conn->inner_conn = inner_conn;
  conn->fns = &altcp_noxtls_functions;
  conn->state = state;
  return NOX_ERR_OK;
}

/* ------------------------------------------------------- altcp_tls public */

/**
 * @brief Altcp noxtls new config.
 * @internal
 * @param role Parameter role.
 * @return Operation result or status value.
 */
static struct altcp_tls_config *altcp_noxtls_new_config(tls_role_t role)
{
  struct altcp_tls_config *config;

  config = (struct altcp_tls_config *)NOXTLS_CALLOC(1U, sizeof(struct altcp_tls_config));
  if (config != NULL) {
    if (noxtls_port_tls_config_init(&config->port, role) != NOXTLS_RETURN_SUCCESS) {
      noxtls_free(config);
      return NULL;
    }
#if NOXTLS_LWIP_ALLOW_NO_HOSTNAME
    config->port.allow_no_hostname = 1U;
#endif
  }
  return config;
}

struct altcp_tls_config *altcp_tls_create_config_server(u8_t cert_count)
{
  /* The unified server API holds one identity. */
  return (cert_count == 1U) ? altcp_noxtls_new_config(TLS_ROLE_SERVER) : NULL;
}

/**
 * @brief Altcp tls config server add privkey cert.
 * @param config Parameter config.
 * @param privkey Parameter privkey.
 * @param privkey_len Parameter privkey_len.
 * @param privkey_pass Parameter privkey_pass.
 * @param privkey_pass_len Parameter privkey_pass_len.
 * @param cert Parameter cert.
 * @param cert_len Parameter cert_len.
 * @return Operation result or status value.
 */
err_t altcp_tls_config_server_add_privkey_cert(struct altcp_tls_config *config,
                                               const u8_t *privkey, size_t privkey_len,
                                               const u8_t *privkey_pass, size_t privkey_pass_len,
                                               const u8_t *cert, size_t cert_len)
{
  if ((config == NULL) || (config->port.role != TLS_ROLE_SERVER)) {
    return NOX_ERR_ARG;
  }
  if (config->has_identity != 0U) {
    return NOX_ERR_VAL;
  }
  if (noxtls_port_tls_config_set_own_cert(&config->port, cert, (uint32_t)cert_len, privkey,
                                          (uint32_t)privkey_len, privkey_pass,
                                          (uint32_t)privkey_pass_len) != NOXTLS_RETURN_SUCCESS) {
    return NOX_ERR_VAL;
  }
  config->has_identity = 1U;
  return NOX_ERR_OK;
}

struct altcp_tls_config *altcp_tls_create_config_server_privkey_cert(const u8_t *privkey, size_t privkey_len,
                                                                     const u8_t *privkey_pass, size_t privkey_pass_len,
                                                                     const u8_t *cert, size_t cert_len)
{
  struct altcp_tls_config *config = altcp_tls_create_config_server(1);

  if (config != NULL) {
    err_t err = altcp_tls_config_server_add_privkey_cert(config, privkey, privkey_len, privkey_pass,
                                                         privkey_pass_len, cert, cert_len);
    if (err != NOX_ERR_OK) {
      altcp_tls_free_config(config);
      config = NULL;
    }
  }
  return config;
}

struct altcp_tls_config *altcp_tls_create_config_client(const u8_t *cert, size_t cert_len)
{
  struct altcp_tls_config *config = altcp_noxtls_new_config(TLS_ROLE_CLIENT);

  if ((config != NULL) && (cert != NULL)) {
    noxtls_return_t rc = noxtls_port_tls_config_add_ca(&config->port, cert, (uint32_t)cert_len);
    if (rc != NOXTLS_RETURN_SUCCESS) {
      altcp_tls_free_config(config);
      config = NULL;
    }
  }
  return config;
}

struct altcp_tls_config *altcp_tls_create_config_client_2wayauth(const u8_t *ca, size_t ca_len,
                                                                 const u8_t *privkey, size_t privkey_len,
                                                                 const u8_t *privkey_pass, size_t privkey_pass_len,
                                                                 const u8_t *cert, size_t cert_len)
{
  struct altcp_tls_config *config = altcp_tls_create_config_client(ca, ca_len);

  if (config != NULL) {
    noxtls_return_t rc = noxtls_port_tls_config_set_own_cert(&config->port, cert, (uint32_t)cert_len,
                                                             privkey, (uint32_t)privkey_len,
                                                             privkey_pass, (uint32_t)privkey_pass_len);
    if (rc != NOXTLS_RETURN_SUCCESS) {
      altcp_tls_free_config(config);
      config = NULL;
    }
  }
  return config;
}

/**
 * @brief Altcp tls configure alpn protocols.
 * @param conf Parameter conf.
 * @param protos Parameter protos.
 * @return Operation result or status value.
 */
int altcp_tls_configure_alpn_protocols(struct altcp_tls_config *conf, const char **protos)
{
  uint32_t count = 0;

  if ((conf == NULL) || (protos == NULL)) {
    return -1;
  }
  while (protos[count] != NULL) {
    count++;
  }
  return (noxtls_port_tls_config_set_alpn(&conf->port, (const uint8_t **)(void *)protos, count) ==
          NOXTLS_RETURN_SUCCESS) ? 0 : -1;
}

/**
 * @brief Altcp tls free config.
 * @param conf Parameter conf.
 */
void altcp_tls_free_config(struct altcp_tls_config *conf)
{
  if (conf != NULL) {
    noxtls_port_tls_config_free(&conf->port);
    noxtls_free(conf);
  }
}

/**
 * @brief Altcp tls free entropy.
 */
void altcp_tls_free_entropy(void)
{
  /* The NoxTLS DRBG is not owned by altcp_tls. */
}

struct altcp_pcb *altcp_tls_wrap(struct altcp_tls_config *config, struct altcp_pcb *inner_pcb)
{
  struct altcp_pcb *conn;

  if (inner_pcb == NULL) {
    return NULL;
  }
  conn = altcp_alloc();
  if (conn != NULL) {
    err_t err = altcp_noxtls_setup(config, conn, inner_pcb);
    if (err != NOX_ERR_OK) {
      altcp_free(conn);
      conn = NULL;
    }
  }
  return conn;
}

/* altcp_tls_new() and altcp_tls_alloc() come from lwIP's core/altcp_alloc.c. */

/**
 * @brief Altcp tls context.
 * @param conn Parameter conn.
 * @return Operation result or status value.
 */
void *altcp_tls_context(struct altcp_pcb *conn)
{
  if ((conn != NULL) && (conn->state != NULL)) {
    return &((altcp_noxtls_state_t *)conn->state)->tls.conn;
  }
  return NULL;
}

/**
 * @brief Altcp tls noxtls config set hostname.
 * @param config Parameter config.
 * @param hostname Parameter hostname.
 * @return Operation result or status value.
 */
err_t altcp_tls_noxtls_config_set_hostname(struct altcp_tls_config *config, const char *hostname)
{
  size_t len;

  if ((config == NULL) || (hostname == NULL)) {
    return NOX_ERR_ARG;
  }
  len = strlen(hostname);
  if ((len == 0U) || (len > NOXTLS_PORT_TLS_HOSTNAME_MAX)) {
    return NOX_ERR_ARG;
  }
  (void)memcpy(config->hostname, hostname, len + 1U);
  return NOX_ERR_OK;
}

/**
 * @brief Altcp tls noxtls set hostname.
 * @param conn Parameter conn.
 * @param hostname Parameter hostname.
 * @return Operation result or status value.
 */
err_t altcp_tls_noxtls_set_hostname(struct altcp_pcb *conn, const char *hostname)
{
  altcp_noxtls_state_t *state;

  if ((conn == NULL) || (conn->state == NULL) || (hostname == NULL) ||
      (conn->fns != &altcp_noxtls_functions)) {
    return NOX_ERR_ARG;
  }
  state = (altcp_noxtls_state_t *)conn->state;
  if (state->tls.started != 0U) {
    return NOX_ERR_ISCONN;
  }
  return (noxtls_port_tls_set_hostname(&state->tls, hostname, (uint32_t)strlen(hostname)) ==
          NOXTLS_RETURN_SUCCESS) ? NOX_ERR_OK : NOX_ERR_ARG;
}

/**
 * @brief Altcp tls noxtls config set psk.
 * @param config Parameter config.
 * @param identity Parameter identity.
 * @param identity_len Parameter identity_len.
 * @param key Parameter key.
 * @param key_len Parameter key_len.
 * @return Operation result or status value.
 */
err_t altcp_tls_noxtls_config_set_psk(struct altcp_tls_config *config, const u8_t *identity, size_t identity_len,
                                      const u8_t *key, size_t key_len)
{
  noxtls_return_t rc;

  if ((config == NULL) || (identity == NULL) || (key == NULL) || (identity_len > 0xFFFFU) ||
      (key_len > 0xFFFFU)) {
    return NOX_ERR_ARG;
  }
  rc = noxtls_port_tls_config_set_psk(&config->port, identity, (uint32_t)identity_len, key, (uint32_t)key_len);
  if (rc == NOXTLS_RETURN_SUCCESS) {
    return NOX_ERR_OK;
  }
  return (rc == NOXTLS_RETURN_NOT_SUPPORTED) ? NOX_ERR_VAL : NOX_ERR_ARG;
}

/**
 * @brief Altcp tls init session.
 * @param dest Parameter dest.
 */
void altcp_tls_init_session(struct altcp_tls_session *dest)
{
  if (dest != NULL) {
    (void)memset(dest, 0, sizeof(*dest));
  }
}

/**
 * @brief Altcp tls get session.
 * @param conn Parameter conn.
 * @param dest Parameter dest.
 * @return Operation result or status value.
 */
err_t altcp_tls_get_session(struct altcp_pcb *conn, struct altcp_tls_session *dest)
{
#if NOXTLS_FEATURE_TLS13
  if ((conn != NULL) && (conn->state != NULL) && (conn->fns == &altcp_noxtls_functions) && (dest != NULL) &&
      (noxtls_port_tls_get_session(&((altcp_noxtls_state_t *)conn->state)->tls, &dest->port) ==
       NOXTLS_RETURN_SUCCESS)) {
    return NOX_ERR_OK;
  }
#else
  (void)conn;
  (void)dest;
#endif
  return NOX_ERR_VAL;
}

/**
 * @brief Altcp tls set session.
 * @param conn Parameter conn.
 * @param from Parameter from.
 * @return Operation result or status value.
 */
err_t altcp_tls_set_session(struct altcp_pcb *conn, struct altcp_tls_session *from)
{
#if NOXTLS_FEATURE_TLS13
  if ((conn != NULL) && (conn->state != NULL) && (conn->fns == &altcp_noxtls_functions) && (from != NULL) &&
      (noxtls_port_tls_set_session(&((altcp_noxtls_state_t *)conn->state)->tls, &from->port) ==
       NOXTLS_RETURN_SUCCESS)) {
    return NOX_ERR_OK;
  }
#else
  (void)conn;
  (void)from;
#endif
  return NOX_ERR_VAL;
}

/**
 * @brief Altcp tls free session.
 * @param dest Parameter dest.
 */
void altcp_tls_free_session(struct altcp_tls_session *dest)
{
  if (dest != NULL) {
    noxtls_secure_zero(dest, sizeof(*dest));
  }
}

#endif /* LWIP_ALTCP && LWIP_ALTCP_TLS */
