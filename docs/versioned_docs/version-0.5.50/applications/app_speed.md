---
sidebar_position: 16
title: Speed benchmark utility
description: "NoxTLS cryptographic benchmark utility (`noxtls-speed`) comparable to `openssl speed`."
---

# Speed benchmark utility

Cryptographic performance benchmark CLI (`noxtls-speed`) measuring throughput (`MB/s`) and operation latency (`ops/s`, `us/op`) across NoxTLS symmetric, hash, classical PKC, and post-quantum primitives.

## Building

Built as part of the main project when `BUILD_APPLICATIONS=ON` (default). Output binary: `./build/binary/noxtls-speed` (Make/Ninja) or `.\build\binary\Release\noxtls-speed.exe` (Windows Visual Studio).

## Usage

```text
noxtls-speed [-seconds <n>] [-bytes <n>] [algorithm...]
```

Supported algorithm filters: `all` (default), `md5`, `sha1`, `sha256`, `sha512`, `sha3`, `aes-gcm`, `aes-cbc`, `aes-ecb`, `chacha20`, `chacha20-poly1305`, `rsa`, `ecdsa`, `ecdh`, `x25519`, `ed25519`, `ml-kem`, `ml-dsa`.

## Examples

```bash
./build/binary/noxtls-speed --help
./build/binary/noxtls-speed -seconds 1 sha256 aes-gcm chacha20-poly1305 x25519
./build/binary/noxtls-speed -seconds 2 -bytes 4096 ml-kem ml-dsa
```
