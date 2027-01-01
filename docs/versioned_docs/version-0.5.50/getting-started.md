---
sidebar_position: 2
description: "NoxTLS documentation: getting-started."
---

# Getting Started

## Prerequisites

- CMake 3.10 or newer
- C99 compiler (GCC, Clang, or MSVC)

## Homebrew

On macOS or Linux with Homebrew:

```bash
brew tap argenox/noxtls
brew install noxtls
```

This installs the full SDK (static libraries, headers, CMake/pkg-config files, and CLIs).

## Building (standalone)

From the repository root:

```bash
cmake -S . -B build
cmake --build build --config Release
cmake --install build --prefix /usr/local   # optional SDK install
```

Built application binaries are placed in `./build/binary/` (single-config generators such as Make/Ninja) or `.\build\binary\Release\` (Windows Visual Studio).

Options:

- `-DWARNINGS_AS_ERRORS=ON` – Treat compiler warnings as errors
- `-DNOXTLS_CFG_FEATURE_ML_KEM=ON` – Enable ML-KEM
- `-DNOXTLS_CFG_FEATURE_ML_DSA=ON` – Enable ML-DSA

For platform-specific and advanced build recipes, see [`BUILDING.md`](https://github.com/argenox/noxtls/blob/main/BUILDING.md).

## Using as a library (Zephyr)

From your Zephyr application CMake:

1. Add the library: `add_subdirectory(path/to/noxtls)` (only the library subtree, not `ut`).
2. Set `NOXTLS_OMIT_UT_SOURCES ON` so unit-test-only sources are not built.
3. Link your app to the noxtls targets and `zephyr_interface` so everything uses the same ABI.

## Next steps

- [Architecture](/docs/architecture) – Library layout and design
- [Security](/docs/security) – Security considerations
- [Configuration Guide](/docs/configuration-guide) – Build/profile and feature flags
- [Crypto API](/docs/api) – C API by module
