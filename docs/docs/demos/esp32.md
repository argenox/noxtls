---
sidebar_position: 1
title: ESP32
description: Use NoxTLS on ESP32 chips with ESP-IDF. Add the component, enable hardware acceleration, and build the HTTPS server example.
keywords:
  - esp32
  - esp-idf
  - espressif
  - demo
  - embedded
---

# ESP32

NoxTLS runs on Espressif chips as an ESP-IDF component. The component adds the library to your project, connects the hardware random number generator as the entropy source, and can use the AES, SHA, ECC and big-number accelerators of the chip.

The component manifest lists the targets `esp32`, `esp32s2`, `esp32s3`, `esp32c2`, `esp32c3`, `esp32c5`, `esp32c6`, `esp32c61` and `esp32p4`. They are not equally tested. The [ESP-IDF port README](https://github.com/argenox/noxtls/blob/master/ports/esp-idf/README.md) has the current status of each target.

## Prerequisites

- ESP-IDF 5.0 or newer. The port is tested with 5.5 and 6.0.1.
- A board and a USB serial connection for `idf.py flash monitor`.

## Add NoxTLS to a project

1. Add the dependency. Either run:

   ```bash
   idf.py add-dependency "argenox/noxtls^0.4.0"
   ```

   or add it to the `idf_component.yml` of your main component:

   ```yaml
   dependencies:
     argenox/noxtls: "^0.4.0"
   ```

2. Enable the library in `sdkconfig.defaults` or `idf.py menuconfig`:

   ```ini
   CONFIG_NOXTLS=y
   CONFIG_NOXTLS_PROFILE_DEFAULT=y
   CONFIG_NOXTLS_USE_ESP_ENTROPY=y
   ```

3. Include the headers you use. There is no umbrella header.

   ```c
   #include "noxtls_common.h"
   #include "noxtls_esp_idf.h"
   #include "noxtls_tls_common.h"
   #include "noxtls_tls13.h"
   ```

4. Select features and buffer sizes under Component config, NoxTLS in `menuconfig`. The options mirror the macros in [`noxtls_config.h`](https://github.com/argenox/noxtls/blob/master/noxtls_config.h). The [Configuration reference](../configuration-guide.md) describes them.

With `CONFIG_NOXTLS_USE_ESP_ENTROPY=y` the component registers the entropy source before `app_main()` runs. You can also call `noxtls_esp_idf_init()` yourself.

Keep `CONFIG_NOXTLS_PROFILE_DEFAULT=y` for applications that use TLS and turn off individual features instead of selecting a narrower profile. The port README explains this limitation.

## Run the HTTPS server example

The example is in [`ports/esp-idf/examples/https_server`](https://github.com/argenox/noxtls/tree/master/ports/esp-idf/examples/https_server). It connects to Wi-Fi, listens on a TCP port, completes a TLS 1.3 handshake with each client and returns a page that shows the negotiated cipher suite. It is the example that is tested on hardware. The other examples in that directory are still in development.

1. Put a certificate and key in the `certs/` directory of the example. The files in the repository are placeholders. The [example README](https://github.com/argenox/noxtls/blob/master/ports/esp-idf/examples/https_server/README.md) has the commands. It recommends an Ed25519 key, because a software ECDSA P-256 signature can take seconds on some chips.

2. Set the target and the Wi-Fi credentials:

   ```bash
   cd ports/esp-idf/examples/https_server
   idf.py set-target esp32s3
   idf.py menuconfig
   ```

   The settings are in the menu NoxTLS HTTPS server example. The listen port is `CONFIG_NOXTLS_HTTPS_SERVER_PORT`, 8443 by default.

3. Build, flash and watch the log:

   ```bash
   idf.py build flash monitor
   ```

4. When the log shows the IP address and the listening port, connect from a computer on the same network:

   ```bash
   curl -k https://DEVICE_IP:8443/
   ```

   `-k` skips certificate verification in curl, which is acceptable for a first test with a self-signed certificate. To verify the device instead, pass its certificate with `--cacert`.

## Hardware acceleration

| Option | Effect |
|--------|--------|
| `CONFIG_NOXTLS_ESP_HW_AES` | AES block operations on the AES peripheral |
| `CONFIG_NOXTLS_ESP_HW_SHA` | SHA-224 and SHA-256 on the SHA peripheral |
| `CONFIG_NOXTLS_ESP_HW_ECC` | P-256 point multiplication on the ECC peripheral |
| `CONFIG_NOXTLS_ESP_HW_ECDSA` | ECDSA uses the ECC hardware path |
| `CONFIG_NOXTLS_ESP_HW_MPI` | P-256 modular arithmetic on the big-number accelerator. Needs `CONFIG_MBEDTLS_HARDWARE_MPI=y` in the application configuration |

Kconfig enables the AES and SHA options only on chips that have the peripheral. When a peripheral is missing, the library uses its C implementation:

- `esp32c2` and `esp32h2` have no AES hardware.
- `esp32s3` and `esp32c3` have no ECC peripheral.
- `esp32c6` has P-256 ECC offload.

Do not pin the hardware options in a shared `sdkconfig.defaults` for a project that builds for several targets. Let `idf.py set-target` apply the defaults, or use a file per target such as `sdkconfig.defaults.esp32s3`. Run `idf.py fullclean build` after you change the target.

The backends are the `noxtls_esp32_*.c` files in `ports/esp-idf/target/esp32/`.

## TLS on ESP32

The TLS code is the same as on a host. Write the send and receive callbacks on lwIP sockets and follow [Your first TLS client](../start-here/tls-client.md) or [Your first TLS server](../start-here/https-server.md). Three points are specific to a device:

- Time. Certificate validity checks use `time()`. Start SNTP or set the RTC before the first handshake that verifies a certificate.
- Trust anchors. Embed the CA certificates the device must trust and install them as the trust store.
- Stack. The example runs TLS in the main task with a 24 KB stack (`CONFIG_ESP_MAIN_TASK_STACK_SIZE=24576`) and allocates each `tls13_context_t` on the heap.

To reduce RAM, lower the record and handshake buffer sizes as shown in the port README.

## Troubleshooting

| Symptom | Cause and fix |
|---------|---------------|
| The NoxTLS component is not found | For a build inside the NoxTLS repository, check that `EXTRA_COMPONENT_DIRS` points to `ports/esp-idf`. For a standalone project, check the dependency in `idf_component.yml` and run `idf.py reconfigure`. |
| Undefined references at link time after you select a profile | Select `CONFIG_NOXTLS_PROFILE_DEFAULT=y` and turn features off one by one. |
| The handshake fails with code 1 and the client has closed the connection | The client timed out while the device computed a signature. Use an Ed25519 certificate. |
| The task watchdog fires during a handshake or a benchmark | Raise `CONFIG_ESP_TASK_WDT_TIMEOUT_S`, then run `idf.py fullclean build`. |
| Certificate verification fails on a certificate that is valid | The clock is not set. Start SNTP before the handshake. |

## Next step

Read [Port to your platform](../start-here/port-to-platform.md) for the memory, entropy and time hooks in detail.
