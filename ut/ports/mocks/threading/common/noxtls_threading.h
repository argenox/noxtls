/* Stand-in used only while noxtls-lib/common/noxtls_threading.h is not present. */
#ifndef NOXTLS_THREADING_H_
#define NOXTLS_THREADING_H_

#include <stdint.h>
#include "noxtls_common.h"

typedef struct noxtls_mutex { void *handle; uint32_t magic; } noxtls_mutex_t;
typedef struct noxtls_threading_ops {
    noxtls_return_t (*mutex_init)(noxtls_mutex_t *m);
    void            (*mutex_free)(noxtls_mutex_t *m);
    noxtls_return_t (*mutex_lock)(noxtls_mutex_t *m);
    noxtls_return_t (*mutex_unlock)(noxtls_mutex_t *m);
} noxtls_threading_ops_t;

noxtls_return_t noxtls_threading_set_ops(const noxtls_threading_ops_t *ops);

#endif /* NOXTLS_THREADING_H_ */
