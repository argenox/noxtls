---
title: NoxV CCM Acceleration
description: "The optional bounded AES-CCM port for NoxV hardware: what requests it accepts, how it falls back, its interrupt behaviour, and how it is tested."
---

# NoxV CCM acceleration

`NOXTLS_CFG_FEATURE_NOXV_CCM_ACCEL` adds a hardware AES-CCM path for one fixed message shape on NoxV hardware. It is off by default and experimental. Every other CCM request uses the normal software CCM implementation.

## Build options

| CMake option | Macro | Default | Needs |
|---|---|---|---|
| `NOXTLS_CFG_FEATURE_NOXV_CCM_ACCEL` | `NOXTLS_FEATURE_NOXV_CCM_ACCEL` | `OFF` | `NOXTLS_CFG_FEATURE_NOXV_HW_ACCEL`, `NOXTLS_CFG_FEATURE_AES_128` and `NOXTLS_CFG_FEATURE_AES_CCM` |

CMake stops with an error when a dependency is missing. In a build without CMake, set `NOXTLS_FEATURE_NOXV_CCM_ACCEL=1` together with the three dependencies.

Selecting this option does not enable hardware ECB, CBC or CTR mode hooks.

## What the port accepts

| Parameter | Accepted value |
|---|---|
| Key | AES-128 |
| Nonce | 13 bytes |
| Additional authenticated data | 1 byte |
| MIC (tag) | 4 bytes |
| Plaintext | 0 to 16 bytes |

Any other valid request gets `NOXTLS_RETURN_NOT_SUPPORTED` from the port and is served by the software CCM implementation. Callers of the public CCM functions see no difference.

## Behaviour

- One interrupt-protected transaction loads the key once, computes the CBC-MAC and the CTR keystream, and erases its temporary state.
- Decryption releases plaintext only after every MIC byte has been checked.
- A hardware error is returned to the caller. The output is erased, and the request does not fall back to software.
- Admission and each block use bounded polling.
- Each START clears the previous completion flag and checks for START-while-busy, because the hardware address resolver can arbitrate independently of CPU interrupts. A denied START does not consume a stale DONE flag or stale ciphertext.

## Tests

The regression targets compile the production CCM dispatcher and the real NoxV port against injected MMIO on the host, with the feature on and off.

```bash
cmake -S . -B build-regression -DNOXTLS_BUILD_REGRESSION_TESTS=ON -DBUILD_TESTS=OFF -DBUILD_APPLICATIONS=OFF
cmake --build build-regression
ctest --test-dir build-regression --output-on-failure
```

The checked-in vectors were generated independently with the Python `cryptography` package (AESCCM and AES-ECB). They cover messages of 0, 1, 8, 15, 16, 17, 27 and 28 bytes, two keys, fallback, in-place operation, nonce and output aliasing, each bad MIC byte, output canaries, no plaintext before authentication, each block timeout, busy admission, and a denied START with a stale DONE. Regenerate them only with `python tests/regression/generate_noxv_ccm_vectors.py`.

The MMIO seam used by the regression tests exists only in the native test build. It does not enable hardware memory access in other tests.

## Measurements and status

On the original KC705 bench at 128 MHz:

- An experimental 27-byte admitted transaction masked interrupts for 180.1 microseconds. That geometry was removed before connected testing, which is why the plaintext limit is 16 bytes.
- Calls with 8-byte public vectors improved from about 229 microseconds (encrypt) and 269 to 315 microseconds (decrypt) to 144 and 152 microseconds.

These are task wall-clock times. They are not a measurement of radio interrupt turnaround. The option stays experimental and off by default. Measure the complete radio response, interrupt latency and throughput on your own target before you enable it. This work does not establish BLE PHY or RF qualification.

## Related

- [Configuration reference](./configuration-guide.md#hardware-acceleration)
- [AES-CCM API](./api/aes_ccm.md)
- [Security fixes in 0.4.0](./security-fixes-0.4.0.md#hardware-crypto-backends-and-platform-ports)
