---
title: Entropy and RNG
description: "How NoxTLS obtains entropy, how to connect a hardware TRNG with noxtls_drbg_set_entropy_callback, the callback contract, and how to test the source."
---

# Entropy and RNG

Every private key, ECDSA nonce and TLS random value in NoxTLS comes from a NIST SP 800-90A CTR-DRBG. The DRBG is only as good as its seed. This page explains where the seed comes from and how to connect your own source.

If you run on Windows, Linux, macOS, Zephyr or ESP-IDF with the default configuration, the source is already wired and you can skip to [Testing the source](#testing-the-source).

## How the DRBG gets its seed

The library calls `noxtls_drbg_get_entropy()` whenever a DRBG is instantiated or reseeded. That function reads from the source selected with `noxtls_drbg_set_entropy_source()`:

| Source | What it reads |
|---|---|
| `NOXTLS_ENTROPY_SOURCE_AUTO` (default) | The hardware entropy port if the build has one, then the platform source: the Windows CSPRNG on Windows, `getrandom()` or `/dev/urandom` on POSIX hosts. On Zephyr and in `NOXTLS_CUSTOM_ENTROPY_ONLY` builds it calls the registered callback. |
| `NOXTLS_ENTROPY_SOURCE_WINDOWS_CSPRNG` | `BCryptGenRandom`, then `CryptGenRandom` |
| `NOXTLS_ENTROPY_SOURCE_UNIX_URANDOM` | `getrandom()` or `/dev/urandom` |
| `NOXTLS_ENTROPY_SOURCE_CUSTOM` | Your callback, installed with `noxtls_drbg_set_entropy_callback()` |
| `NOXTLS_ENTROPY_SOURCE_DUMMY` | A predictable counter for unit tests. Never ship it. |

When the selected source cannot deliver, `noxtls_drbg_get_entropy()` returns `NOXTLS_RETURN_FAILED` and the operation that needed random bits fails. The library does not fall back to another source and never substitutes predictable bytes.

The amount requested is small. The DRBG asks for the security strength in bytes per reseed (16, 24 or 32 bytes for AES-128, AES-192 or AES-256) and 1.5 times that per instantiation.

## Connect a hardware TRNG

On a bare-metal or RTOS target, write one callback over your TRNG driver and register it at start-up. This file is complete and compiles against the NoxTLS headers. Replace `board_trng_read()` with your driver.

```c
#include <stdint.h>
#include <stddef.h>

#include "noxtls_common.h"
#include "noxtls_ct.h"
#include "noxtls_drbg.h"

/* Your TRNG driver. Returns 0 when it filled all len bytes with conditioned output. */
extern int board_trng_read(uint8_t *out, uint32_t len);

static noxtls_return_t board_entropy(uint8_t *out, uint32_t len)
{
    if ((out == NULL) || (len == 0U)) {
        return NOXTLS_RETURN_INVALID_PARAM;
    }
    if (board_trng_read(out, len) != 0) {
        return NOXTLS_RETURN_FAILED;   /* fail closed: never return SUCCESS with a short fill */
    }
    return NOXTLS_RETURN_SUCCESS;
}

/* Call once at start-up, before any TLS, key generation or signing call. */
noxtls_return_t board_noxtls_entropy_init(void)
{
    uint8_t a[32];
    uint8_t b[32];
    noxtls_return_t rc;

    noxtls_drbg_set_entropy_callback(board_entropy);
    noxtls_drbg_set_entropy_source(NOXTLS_ENTROPY_SOURCE_CUSTOM);

    /* Smoke test: two draws must succeed and must differ. */
    rc = noxtls_drbg_get_entropy(a, (uint32_t)sizeof(a));
    if (rc == NOXTLS_RETURN_SUCCESS) {
        rc = noxtls_drbg_get_entropy(b, (uint32_t)sizeof(b));
    }
    if ((rc == NOXTLS_RETURN_SUCCESS) && (noxtls_ct_memcmp(a, b, sizeof(a)) == 0)) {
        rc = NOXTLS_RETURN_NOT_ENOUGH_ENTROPY;
    }
    noxtls_secure_zero(a, sizeof(a));
    noxtls_secure_zero(b, sizeof(b));
    return rc;
}
```

Define `NOXTLS_CUSTOM_ENTROPY_ONLY` for the whole build on targets with no operating system. It compiles out the Windows and POSIX readers and the dummy source, so the callback is the only path and `NOXTLS_ENTROPY_SOURCE_DUMMY` returns `NOXTLS_RETURN_FAILED`.

## The callback contract

```c
typedef noxtls_return_t (*noxtls_entropy_cb_t)(uint8_t *entropy_cb_out, uint32_t entropy_cb_out_len);
```

Your callback must meet every point below. The same contract applies to `noxtls_drbg_entropy_accel_port()`.

1. Fill exactly `entropy_cb_out_len` bytes and return `NOXTLS_RETURN_SUCCESS`, or return any other code. Never return success for fewer bytes, stale bytes or repeated bytes.
2. Every byte must carry full entropy: 8 bits of min-entropy per byte. Acceptable inputs are the output of an operating system CSPRNG, an SP 800-90B validated conditioned source, or a raw TRNG that your port has conditioned or oversampled.
3. Health tests on the noise source (the SP 800-90B repetition count and adaptive proportion tests, and start-up tests) are your responsibility. The library only rejects a block in which all bytes are equal.
4. The callback can be called from any context that draws random bits: handshakes, key generation, signing and reseeds. Make it thread-safe if those run on several threads.
5. When a [DRBG lock](./threading.md) is installed, the callback runs with the lock held. It must not call back into NoxTLS public-key functions.

A raw ADC reading, a timer value, a device serial number or `rand()` does not meet point 2.

## Hardware entropy port

Some accelerator backends supply entropy directly through `noxtls_drbg_entropy_accel_port()`. When the build sets `NOXTLS_PORT_ENTROPY_ACCEL`, the `AUTO` source tries this hook first. The backends that provide it are nRF54 (`NOXTLS_CFG_FEATURE_NRF54_HW_ACCEL`), EFR32xG2x (`NOXTLS_CFG_FEATURE_EFR32XG2X_HW_ACCEL`), STM32WB (`NOXTLS_CFG_FEATURE_STM32WB_HW_ACCEL`) and the ATECC608 RNG (`NOXTLS_CFG_FEATURE_ATECC608_ENTROPY`). The ATECC608 and nRF54 entropy ports cannot be combined, because a build has one `noxtls_drbg_entropy_accel_port()`.

## What the ports wire by default

| Port | Kconfig option (default) | Wiring |
|---|---|---|
| Zephyr | `CONFIG_NOXTLS_USE_ZEPHYR_ENTROPY` (`y`) | A `SYS_INIT` hook at `POST_KERNEL` registers a callback over `sys_csrand_get()` and selects `NOXTLS_ENTROPY_SOURCE_CUSTOM`. Your application must enable a real entropy driver with `CONFIG_ENTROPY_GENERATOR=y`. `CONFIG_TEST_RANDOM_GENERATOR` is for simulator tests only. |
| ESP-IDF | `CONFIG_NOXTLS_USE_ESP_ENTROPY` (`y`) | A constructor that runs before `app_main` registers a callback over `esp_fill_random()` and selects `NOXTLS_ENTROPY_SOURCE_CUSTOM`. |

On ESP-IDF the hardware RNG is only pseudo-random until the radio is running or the SAR ADC entropy source is enabled. The port handles this: the constructor enables the SAR ADC source once, draws a 32-byte boot seed, and mixes `SHA-256(boot seed || counter)` into every `esp_fill_random()` output. Seeds drawn before Wi-Fi starts, or on products with no radio, still carry real entropy.

To use your own TRNG on either port, set the Kconfig option to `n` and register your callback before the first DRBG use.

## Testing the source

1. Call `noxtls_drbg_get_entropy()` directly, as `board_noxtls_entropy_init()` does above. It must return `NOXTLS_RETURN_SUCCESS`, and two calls must return different data.
2. Reset the device several times and compare the first bytes drawn after each boot. They must differ from boot to boot. A source that repeats after reset is the most common entropy defect on embedded targets.
3. Disconnect or disable the TRNG and confirm that the next handshake fails. A handshake that still succeeds means some other path is supplying bytes.
4. For a product that needs evidence, collect raw noise-source samples and assess them with the NIST SP 800-90B tools. The library cannot do this for you.

## Checklist before you ship

- The source is not `NOXTLS_ENTROPY_SOURCE_DUMMY`. On targets with no operating system, `NOXTLS_CUSTOM_ENTROPY_ONLY` is defined so the dummy source cannot be selected.
- The callback returns an error when the hardware reports an error or a timeout.
- The entropy source is registered before the first TLS, key generation or signing call, on every boot path including wake from deep sleep.
- A lock is installed if more than one thread draws random bits. See [Threading](./threading.md).

## Related

- [DRBG API](../api/drbg.md): `drbg_instantiate()`, `drbg_generate()`, `drbg_reseed()` and the reseed interval
- [Porting reference](../porting-guide.md)
