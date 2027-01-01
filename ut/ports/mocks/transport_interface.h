/* Host test stand-in for the coreMQTT / coreHTTP transport_interface.h. */
#ifndef TRANSPORT_INTERFACE_H_
#define TRANSPORT_INTERFACE_H_

#include <stddef.h>
#include <stdint.h>

struct NetworkContext;
typedef struct NetworkContext NetworkContext_t;

typedef int32_t (*TransportRecv_t)(NetworkContext_t *pNetworkContext, void *pBuffer, size_t bytesToRecv);
typedef int32_t (*TransportSend_t)(NetworkContext_t *pNetworkContext, const void *pBuffer, size_t bytesToSend);

typedef struct TransportInterface
{
    TransportRecv_t recv;
    TransportSend_t send;
    NetworkContext_t *pNetworkContext;
} TransportInterface_t;

#endif /* TRANSPORT_INTERFACE_H_ */
