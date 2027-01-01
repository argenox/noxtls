/* Shared pieces of the platform port host tests: an in-memory link and checks. */
#ifndef PORT_TEST_UTIL_H_
#define PORT_TEST_UTIL_H_

#include <stdio.h>
#include <string.h>

#include "noxtls_port_tls.h"
#include "loopback_pki.h"

#define CHECK(cond) do { if(!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); return 1; } } while(0)

/* One direction of the link. capacity limits queued bytes to exercise back pressure. */
typedef struct
{
    uint8_t data[65536];
    uint32_t len;
    uint32_t capacity;
    int closed;
} pipe_t;

typedef struct
{
    pipe_t *tx;
    pipe_t *rx;
} end_t;

static int32_t pipe_send(void *ctx, const uint8_t *data, uint32_t len)
{
    pipe_t *p = ((end_t *)ctx)->tx;
    uint32_t room = (p->capacity > p->len) ? (p->capacity - p->len) : 0U;

    if(room == 0U) {
        return TLS_IO_WOULD_BLOCK;
    }
    if(len > room) {
        len = room;
    }
    memcpy(&p->data[p->len], data, len);
    p->len += len;
    return (int32_t)len;
}

static int32_t pipe_recv(void *ctx, uint8_t *data, uint32_t len)
{
    pipe_t *p = ((end_t *)ctx)->rx;

    if(p->len == 0U) {
        return (p->closed != 0) ? -1 : TLS_IO_WOULD_BLOCK;
    }
    if(len > p->len) {
        len = p->len;
    }
    memcpy(data, p->data, len);
    memmove(p->data, &p->data[len], p->len - len);
    p->len -= len;
    return (int32_t)len;
}

#endif /* PORT_TEST_UTIL_H_ */
