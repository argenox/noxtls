---
sidebar_position: 5
title: Run DTLS on Embedded Devices
description: Use NoxTLS DTLS 1.2 and 1.3 on UDP for embedded and IoT systems.
keywords:
  - dtls
  - embedded
  - udp
  - iot
  - tutorial
---

# Run DTLS on Embedded Devices

DTLS secures **UDP** transports - the usual choice for sensors, industrial gateways, and real-time control where TCP is too heavy or unsuitable. NoxTLS ships **DTLS 1.2** (RFC 6347) and **DTLS 1.3** (RFC 9147) alongside TLS.

## When to use DTLS

| Use DTLS | Use TLS instead |
|----------|-----------------|
| CoAP, MQTT-SN, custom UDP protocols | HTTPS, MQTT over TCP |
| Lossy links with application-level retry | Reliable streaming APIs |
| Multicast/broadcast-adjacent designs (unicast DTLS) | Browser-grade HTTPS |

## Start with the in-process demo

The fastest way to validate your build is `dtls_psk_demo` - no sockets required:

```bash
cmake -S . -B build -D BUILD_TESTS=OFF
cmake --build build --config Release
./build/binary/dtls_psk_demo 1.3
./build/binary/dtls_psk_demo --chacha 1.3
./build/binary/dtls_psk_demo 1.2
```

*(On Windows Visual Studio builds, binaries are under `.\build\binary\Release\`.)*

- Passing `1.2` or `1.3` runs a single protocol demo non-interactively; running `dtls_psk_demo` with no arguments runs both demos with an interactive `Press Enter` pause between them.
- `--chacha` selects ChaCha20-Poly1305 preference for **DTLS 1.3** (`--aes` selects AES-GCM, the default).

See [DTLS PSK demo](../applications/app_dtls_psk_demo) for OpenSSL interop commands when you add real UDP.

## DTLS on real UDP (embedded pattern)

NoxTLS does **not** own your socket API. You:

1. Open a UDP socket (or RTOS datagram endpoint).
2. Initialize a version-specific TLS/DTLS context:
   - **DTLS 1.2:** allocate `tls12_context_t` (`noxtls_tls12.h`) and call `noxtls_dtls12_context_init(&ctx, role)`.
   - **DTLS 1.3:** allocate `tls13_context_t` (`noxtls_tls13.h`) and call `noxtls_dtls13_context_init(&ctx, role)`.
   *(Do not pass a bare `dtls_context_t` to `noxtls_dtls12_context_init` / `noxtls_dtls13_context_init` - `dtls_context_t` is the shared `ctx.base` sub-structure embedded inside `tls12_context_t` and `tls13_context_t`.)*
3. Wire transport callbacks (`noxtls_tls_set_io_callbacks(&ctx.base.base, send_cb, recv_cb, user_ctx)`) to exchange datagrams on your UDP socket.
4. Tune MTU, retransmit, and CID options on `&ctx.base` - see [DTLS API](../api/dtls) and [TLS 1.3 API](../api/tls13).

### MTU and fragmentation

Embedded links often have small MTUs (1500 down to 576 or lower). Set MTU explicitly on the embedded `dtls_context_t` base:

- `noxtls_dtls_set_mtu(&ctx.base, mtu)` - accounts for IP/UDP overhead and DTLS header variants
- Handshake fragmentation and reassembly are handled inside the stack (DTLS 1.2 flights; DTLS 1.3 unified header + ACK/retransmit)

### Loss and replay

| Mechanism | DTLS 1.2 | DTLS 1.3 |
|-----------|----------|----------|
| Retransmission | Flight timers, flight buffers | ACK ranges, RTT-aware resend |
| Replay protection | Epoch + sequence window | Per-epoch replay window |
| DoS mitigation | Cookie exchange (HelloVerifyRequest) | Cookie + anti-amplification limits |

Deep dive: [DTLS 1.3 guide](../dtls13) and [TLS component - DTLS sections](../tls).

## PSK vs certificate handshakes

| Mode | Best for | Sample |
|------|----------|--------|
| **PSK** | Closed device fleets with pre-shared keys | `dtls_psk_demo`, [DTLS PSK test](../applications/app_dtls_psk_test) |
| **Certificates** | Interop with standard PKI or cloud brokers | Same cert tooling as TLS - [Configure Certificates](./configure-certificates) |

PSK is the quickest path on constrained MCUs. Certificate-based DTLS uses the same X.509 stack as TLS once UDP I/O is wired.

## Connection ID (DTLS 1.3)

For NAT-heavy cellular networks, enable **Connection ID** negotiation so datagrams can be routed after address/port changes. The C APIs live in `noxtls_tls13.h` (see [TLS 1.3 API](../api/tls13)):

- `noxtls_dtls13_send_request_connection_id`
- `noxtls_dtls13_send_new_connection_id` / `noxtls_dtls13_send_new_connection_ids`
- `noxtls_dtls13_rotate_connection_id`

See [DTLS 1.3](../dtls13) for protocol flow and state handling.

:::caution RFC 9147 alignment
DTLS 1.3 wire format and key derivation follow RFC 9147. Peers must use compatible NoxTLS builds; older experimental DTLS 1.3 peers are not interoperable.
:::

## Embedded build tips

:::note Do not use `NOXTLS_PROFILE=minimal_tls_client` for DTLS
The `minimal_tls_client` CMake preset explicitly disables `NOXTLS_CFG_FEATURE_DTLS=OFF` to minimize TCP-only client footprint. For DTLS firmware, start from the default profile with `NOXTLS_CFG_FEATURE_DTLS=ON` (or `tls_server_pki`, which keeps DTLS enabled) and turn off unused algorithms directly:
:::

```bash
cmake -S . -B build \
  -D BUILD_APPLICATIONS=OFF \
  -D BUILD_TESTS=OFF \
  -D NOXTLS_CFG_FEATURE_DTLS=ON \
  -D NOXTLS_CFG_FEATURE_TLS10=OFF \
  -D NOXTLS_CFG_FEATURE_TLS11=OFF \
  -D NOXTLS_CFG_FEATURE_MD4=OFF \
  -D NOXTLS_CFG_FEATURE_MD5=OFF \
  -D NOXTLS_CFG_FEATURE_SHA1=OFF \
  -D NOXTLS_CFG_FEATURE_DES=OFF \
  -D NOXTLS_CFG_FEATURE_RC4=OFF \
  -D NOXTLS_CFG_FEATURE_ML_KEM=OFF \
  -D NOXTLS_CFG_FEATURE_ML_DSA=OFF
```

See [Configuration Guide](../configuration-guide) for the full list of feature gates you can disable to save flash.

On **Zephyr**, add NoxTLS with `add_subdirectory`, set `NOXTLS_OMIT_UT_SOURCES ON`, link `zephyr_interface`, and implement entropy + UDP send/recv - see [Port NoxTLS to Your Platform](./port-to-platform).

## OpenSSL interop sanity check

When your UDP path works, verify against OpenSSL 3.x using the commands in [DTLS PSK demo](../applications/app_dtls_psk_demo) (DTLS 1.2/1.3 PSK examples). Swap PSK identity and cipher suite names to match your configuration.

## Next steps

- TCP/HTTPS path: [Build Your First TLS Client](./tls-client)
- Certificates: [Configure Certificates](./configure-certificates)
- Platform port: [Port NoxTLS to Your Platform](./port-to-platform)
