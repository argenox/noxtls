# FreeRTOS port

| File | Use |
| --- | --- |
| `noxtls_transport.c` | coreMQTT / coreHTTP `TransportInterface_t` |
| `noxtls_transport_lwip.c` | lwIP sockets backend with a connect helper |
| `noxtls_transport_plus_tcp.c` | FreeRTOS+TCP backend (you connect the socket) |
| `noxtls_freertos_threading.c` | NoxTLS mutexes and time source |

## Build

Add `noxtls_transport.c`, one backend and `ports/common/noxtls_port_tls.c`.
Include paths: `ports/freertos`, `ports/common`, the NoxTLS library paths and
the directory holding `transport_interface.h`. The threading adapter also needs
`noxtls-lib/common/noxtls_threading.h`.

## Integrate

```c
static NoxtlsTransportParams_t params;      /* large: keep off the stack */
static noxtls_port_tls_config_t config;
NetworkContext_t context = { &params };

noxtls_freertos_threading_init();
noxtls_freertos_time_set(unix_time_from_sntp);
noxtls_port_tls_config_init(&config, TLS_ROLE_CLIENT);
noxtls_port_tls_config_add_ca(&config, ca_pem, sizeof(ca_pem));
noxtls_transport_lwip_connect(&context, &config, "broker.example", 8883, 10000, 500);

transport.send = noxtls_transport_send;
transport.recv = noxtls_transport_recv;
transport.pNetworkContext = &context;
```

The application must register an entropy source with the NoxTLS DRBG first. If
it already defines `struct NetworkContext { NoxtlsTransportParams_t *pParams; };`,
define `NOXTLS_TRANSPORT_NO_NETWORK_CONTEXT`.
