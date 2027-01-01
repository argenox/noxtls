# lwIP altcp_tls backend

Implements `lwip/altcp_tls.h` with NoxTLS, in place of lwIP's
`apps/altcp_tls/altcp_tls_mbedtls.c`.

## Build

- Sources: `ports/lwip/altcp_tls_noxtls.c`, `ports/common/noxtls_port_tls.c`.
- Include paths: `ports/lwip`, `ports/common`, plus the NoxTLS library paths.
- `lwipopts.h`: `LWIP_ALTCP 1`, `LWIP_ALTCP_TLS 1`, `LWIP_ALTCP_TLS_MBEDTLS 0`.
- Keep lwIP's `core/altcp*.c`; do not build `altcp_tls_mbedtls*.c`.
- The handshake runs in the lwIP thread. Size `TCPIP_THREAD_STACKSIZE` for it.

## Integrate

Use `altcp_tls_create_config_client()` and friends as before. Certificate chains
are always verified, and a client needs the server name, otherwise the handshake
fails:

```c
struct altcp_tls_config *conf = altcp_tls_create_config_client(ca_pem, sizeof(ca_pem));
altcp_tls_noxtls_config_set_hostname(conf, "example.com");
/* HTTP client: settings.altcp_allocator = {altcp_tls_alloc, conf} */
/* MQTT client: client_info.tls_config = conf                      */
```

`altcp_tls_noxtls_set_hostname()` sets it per connection. Define
`NOXTLS_LWIP_ALLOW_NO_HOSTNAME=1` to allow chain-only verification.

## ALPN, PSK and sessions

- `altcp_tls_configure_alpn_protocols()` works for clients and servers.
- `altcp_tls_noxtls_config_set_psk()` sets a pre-shared key. It needs
  `NOXTLS_FEATURE_TLS12_PSK` or `NOXTLS_FEATURE_TLS13_PSK_CALLBACK`. A client
  offers the PSK with TLS 1.3.
- `altcp_tls_get_session()` / `altcp_tls_set_session()` save and offer TLS 1.3
  tickets of fully verified client connections. The ticket arrives after the
  handshake, so save it once data has been received. It is offered only to the
  same server name. Free it with `altcp_tls_free_session()`.

Limits: one server identity. A TCP close without close_notify is reported as a
normal end of stream, as with the Mbed TLS backend.

## Test

```
cmake -S . -B build -D BUILD_TESTS=ON -D NOXTLS_LWIP_DIR=<lwip source tree>
cmake --build build && ctest --test-dir build -R port_lwip
```
