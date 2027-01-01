---
sidebar_position: 12
title: Prime utility
description: "NoxTLS arbitrary-precision primality testing and CSPRNG prime generation utility (`noxtls-prime` / `noxtls prime`)."
---

# Prime utility

Arbitrary-precision primality checking (small-prime trial division + CSPRNG Miller-Rabin) and prime / safe-prime generation (`noxtls-prime`, also embedded as `noxtls prime`).

## Building

Built as part of the main project when `BUILD_APPLICATIONS=ON` (default). Output binary: `./build/binary/noxtls-prime` (Make/Ninja) or `.\build\binary\Release\noxtls-prime.exe` (Windows Visual Studio).

## Usage

```text
noxtls-prime [-hex] [-checks <n>] <number> [number...]
noxtls-prime -generate -bits <n> [-safe] [-hex]
```

## Examples

```bash
./build/binary/noxtls-prime 104729 104730
./build/binary/noxtls-prime -hex 19919
./build/binary/noxtls-prime -generate -bits 128
./build/binary/noxtls-prime -generate -bits 64 -safe -hex
```
