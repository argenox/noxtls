# NoxTLS on Zephyr RTOS

This directory contains the Zephyr RTOS port for [NoxTLS](https://github.com/argenox/noxtls). The module entry point required by Zephyr lives at the repository root in [`zephyr/module.yml`](../../zephyr/module.yml); build integration files are here under `ports/zephyr/`.

Other RTOS ports live alongside this one under `ports/` (for example [`ports/esp-idf`](../esp-idf/README.md)).

## Shared Libraries on Zephyr

Use one instance of this module for NoxThread, NetNox and application TLS.
Do not also register their bundled NoxTLS copies as Zephyr modules. The
`noxtls` interface and each component archive inherit `zephyr_interface`, so
the CPU ABI, generated configuration and feature definitions agree without
application-wide `CMAKE_C_FLAGS` overrides. The `noxtls_zephyr_config` target
exports the same configuration to consumers. `noxtls_common` publishes the
`NOXTLS_SOURCE_ROOT` and `NOXTLS_CONFIG_INCLUDE_DIR` CMake target properties
for consumers that include public NoxTLS structures.

NoxThread's shared-module integration checks the crypto features it requires;
enable its requested AES/CCM/CMAC, DRBG, SHA and P-256 features in the shared
configuration. Secure CoAP additionally requires DTLS. NetNox can use its own
socket callbacks with NoxTLS; Zephyr sockets are not required. Keep hardware
crypto accelerator access serialized when sessions run in different threads.

The port supports a native board TRNG callback by setting
`CONFIG_NOXTLS_USE_ZEPHYR_ENTROPY=n` and installing the application entropy
callback before any DRBG use. Otherwise the board must provide a working
Zephyr CSPRNG. Test entropy generators are only suitable for simulator tests.

The module selects Zephyr's full-libc requirement because the existing
utility archive uses standard file APIs; those functions do not require a
filesystem unless the application calls them. Use pristine build directories
when switching from a bundled/private NoxTLS build to the shared module or
changing profiles. Disable global ECC precomputation/shared scratch for
concurrent sessions, or serialize those operations in an application owner.

## West manifest

Add NoxTLS to your Zephyr workspace `west.yml`:

```yaml
manifest:
  projects:
    - name: noxtls
      url: https://github.com/argenox/noxtls
      revision: master
      path: modules/crypto/noxtls
```

Then update the workspace:

```sh
west update
```

## Enable in your application

In `prj.conf`:

```ini
CONFIG_NOXTLS=y
CONFIG_ENTROPY_GENERATOR=y
CONFIG_NOXTLS_USE_ZEPHYR_ENTROPY=y
CONFIG_COMMON_LIBC_MALLOC=y
```

On `native_sim` for development and Twister, also enable:

```ini
CONFIG_TEST_RANDOM_GENERATOR=y
```

Link the library from your app `CMakeLists.txt`:

```cmake
target_link_libraries(app PRIVATE noxtls)
```

Entropy is registered automatically via `SYS_INIT` in `src/noxtls_zephyr_glue.c` when `CONFIG_NOXTLS_USE_ZEPHYR_ENTROPY` is set.

## Build the sample

From your Zephyr workspace (with this module at `modules/crypto/noxtls`):

```sh
west build -b native_sim modules/crypto/noxtls/ports/zephyr/samples/tls_client
west build -t run
```

`native_sim` needs a Linux host. On Windows, build for a board, for example
`west build --no-sysbuild -b nrf52840dk/nrf52840`.

The sample prints `NoxTLS TLS sample ready` by default (TLS context init only). To attempt a live TLS 1.3 handshake, add to `prj.conf`:

```ini
CONFIG_NOXTLS_SAMPLE_TLS_CONNECT=y
CONFIG_NOXTLS_SAMPLE_TLS_HOST="example.com"
```

You must configure a trust anchor (X.509 CA) for production handshakes; see the [Porting Guide](../../docs/docs/porting-guide.md).

## Run integration tests (Twister)

```sh
twister -T modules/crypto/noxtls/ports/zephyr -p native_sim
twister -T modules/crypto/noxtls/ports/zephyr -p qemu_x86
```

## TLS sockets (SOL_TLS)

`CONFIG_NOXTLS_ZEPHYR_SOCKETS=y` provides TLS stream sockets. Supported options:
`TLS_SEC_TAG_LIST`, `TLS_HOSTNAME`, `TLS_PEER_VERIFY`, `TLS_ALPN_LIST`,
`TLS_CIPHERSUITE_USED`, `TLS_SESSION_CACHE`, `TLS_SESSION_CACHE_PURGE` and
`TLS_CERT_VERIFY_RESULT`.

- Peer verification is on by default. `TLS_PEER_VERIFY_NONE` or `OPTIONAL` on a
  client, and `OPTIONAL` on a server, need
  `CONFIG_NOXTLS_FEATURE_TLS_APP_CALLBACKS=y`; otherwise they fail with
  `ENOTSUP`. `TLS_CERT_VERIFY_RESULT` is 0 for a verified peer.
- PSK: register `TLS_CREDENTIAL_PSK` and `TLS_CREDENTIAL_PSK_ID` under one
  security tag and enable `CONFIG_NOXTLS_FEATURE_TLS12_PSK` or
  `CONFIG_NOXTLS_FEATURE_TLS13_PSK_CALLBACK`. A client with only a PSK uses TLS
  1.2 on an `IPPROTO_TLS_1_2` socket when TLS 1.2 PSK is enabled, else TLS 1.3.
- Sessions: with `TLS_SESSION_CACHE` enabled, TLS 1.3 tickets of verified
  connections are kept (`CONFIG_NOXTLS_ZEPHYR_SOCKETS_SESSION_CACHE` entries),
  keyed by peer address, security tags and server name. TLS 1.2 client
  resumption is handled inside the library.
- DTLS sockets (`IPPROTO_DTLS_1_2`, `TLS_DTLS_ROLE`) are not provided; keep the
  native provider or use the NoxTLS DTLS API.

## Windows path length

Ninja and the Arm toolchain fail on Windows once an object file path passes the
260 character limit (`CMAKE_OBJECT_PATH_MAX` warnings, then "No such file or
directory"). The module nests several directories below the build folder, so
keep both short, for example the module at `C:\nx\noxtls` and
`west build -d C:\nx\b`.

## Kconfig and `noxtls_config.h`

NoxTLS is configured in two cooperating layers:

1. **`noxtls_config.h`** — C preprocessor defaults, profile `#undef`/`#define` blocks, and compile-time checks in `noxtls_check_config.h`.
2. **Zephyr Kconfig** — `CONFIG_NOXTLS_*` symbols in `prj.conf` / `menuconfig`, generated from [`noxtls_config_catalog.xml`](../../noxtls_config_catalog.xml).

When you build for Zephyr, [`noxtls_zephyr_kconfig.cmake`](noxtls_zephyr_kconfig.cmake) (generated) maps each `CONFIG_NOXTLS_*` symbol to either:

- a **`NOXTLS_CFG_*` CMake cache variable** (controls which `.c` files are compiled), and/or
- a **`zephyr_compile_definitions()`** for header-only macros (buffer sizes, `NOXTLS_HAVE_TIME`, RSA tuning, and similar).

That mirrors standalone CMake, which uses `NOXTLS_CFG_FEATURE_*` and `add_compile_definitions(NOXTLS_FEATURE_*=…)`.

### Profile vs per-option tuning

| Profile in menuconfig | Effect |
|----------------------|--------|
| **default** | Individual Kconfig booleans/integers are applied to the build. |
| **minimal_tls_client**, **crypto_only**, etc. | Root [`CMakeLists.txt`](../../CMakeLists.txt) applies the same preset matrix as desktop builds; many per-option Kconfig values are overridden. |

Use profile **default** when you want `menuconfig` to drive every feature flag. Use a named profile for the same shortcuts as `-DNOXTLS_PROFILE=…` in CMake.

### menuconfig

Run `west build -t menuconfig` and open **Modules → NoxTLS**. Library options live under **NoxTLS library options (from noxtls_config.h)** (generated menu). Profiles and Zephyr hooks (entropy, heap) are in the parent menu.

You can also set options in `prj.conf`, for example:

```ini
CONFIG_NOXTLS_PROFILE_DEFAULT=y
CONFIG_NOXTLS_FEATURE_TLS13=y
CONFIG_NOXTLS_FEATURE_RSA=n
CONFIG_NOXTLS_TLS_MAX_RECORD_SIZE=8192
```

### Tuning RAM usage (buffer sizes)

All integer tunables from `noxtls_config.h` are grouped in **NoxTLS library options → Buffer sizes and limits (RAM tuning)**. Lower these to shrink stack/heap on constrained targets. Each option has Kconfig `range` bounds enforced by `menuconfig`/`west build`.

Example `prj.conf` snippet for a footprint-conscious TLS 1.3 client (cuts the record buffers ~4×):

```ini
CONFIG_NOXTLS=y
CONFIG_NOXTLS_PROFILE_MINIMAL_TLS_CLIENT=y

# Record/handshake buffers — both peers must agree on smaller fragments
# (e.g. RFC 6066 max_fragment_length) when below 16384.
CONFIG_NOXTLS_TLS_MAX_RECORD_SIZE=4096
CONFIG_NOXTLS_TLS_MAX_WIRE_RECORD_LENGTH=4480
CONFIG_NOXTLS_TLS_MAX_HANDSHAKE_SIZE=4096

# Certificate parsing bounds — set to your worst-case cert/chain.
CONFIG_NOXTLS_MAX_CERT_SIZE=4096
CONFIG_NOXTLS_MAX_CERT_CHAIN_DEPTH=4

# Static-buffer allocator pool (only used when NOXTLS_USE_STATIC_BUFFERS=y).
CONFIG_NOXTLS_STATIC_BUFFER_SIZE=16384

# ECC scalar-mul table: 0 = Montgomery ladder only (smallest RAM).
CONFIG_NOXTLS_ECC_POINT_MUL_WINDOW_SIZE=0
```

Each `CONFIG_NOXTLS_*` integer becomes `-DNOXTLS_*=<value>` at compile time via `zephyr_compile_definitions()` in [`noxtls_zephyr_kconfig.cmake`](noxtls_zephyr_kconfig.cmake), so the value is visible to every NoxTLS source file. Profile-overridden settings still win at build time; pick `CONFIG_NOXTLS_PROFILE_DEFAULT=y` if you want pure Kconfig control.

### Regenerating Kconfig from the catalog

After editing [`noxtls_config.h`](../../noxtls_config.h), refresh the catalog and Zephyr files:

```sh
python noxtls/tools/config_catalog/generate_config_catalog.py
python noxtls/tools/kconfig_gen/generate_kconfig.py
```

Commit the updated `noxtls_config_catalog.xml`, `ports/zephyr/Kconfig.noxtls.generated`, `ports/zephyr/noxtls_zephyr_kconfig.cmake`, `ports/esp-idf/Kconfig.noxtls.generated`, and `ports/esp-idf/noxtls_esp_idf_kconfig.cmake`.

To verify generated files are current:

```sh
python noxtls/tools/kconfig_gen/generate_kconfig.py --check
```

## Further reading

- [Porting Guide](../../docs/docs/porting-guide.md) — memory, entropy, and TLS transport
- [Configuration Guide](../../docs/docs/configuration-guide.md) — feature macros and footprint tuning
