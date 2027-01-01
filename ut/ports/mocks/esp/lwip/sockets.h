#pragma once
/* The socket calls of the stack, routed to in-memory pipes by the test. */
#include <stddef.h>
#include <sys/types.h>
typedef struct { int unused; } mock_fd_set;
struct mock_timeval { long tv_sec; long tv_usec; };
#define fd_set mock_fd_set
#define timeval mock_timeval
#define FD_ZERO(s) ((s)->unused = 0)
#define FD_SET(f, s) ((s)->unused = (f))
ssize_t mock_send(int fd, const void *data, size_t len, int flags);
ssize_t mock_recv(int fd, void *data, size_t len, int flags);
int mock_select(int n, fd_set *r, fd_set *w, fd_set *e, struct timeval *tv);
#define send mock_send
#define recv mock_recv
#define select mock_select
