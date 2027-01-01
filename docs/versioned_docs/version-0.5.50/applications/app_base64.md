---
sidebar_position: 2
title: Base64 utility
description: "NoxTLS streaming Base64 / Base64url encode and decode utility (`noxtls-base64` / `noxtls base64`)."
---

# Base64 utility

Streaming Base64 and RFC 4648 Base64url encoder/decoder (`noxtls-base64`, also embedded as `noxtls base64`).

## Building

Built as part of the main project when `BUILD_APPLICATIONS=ON` (default). Output binary: `./build/binary/noxtls-base64` (Make/Ninja) or `.\build\binary\Release\noxtls-base64.exe` (Windows Visual Studio).

## Usage

- `-e` – Encode (default)
- `-d` – Decode
- `-in <file>` / `-f <file>` – Read input from file (defaults to stdin when no positional input is given)
- `-out <file>` / `-o <file>` – Write output to file (defaults to stdout)
- `-A` – Single-line output (disable 64-character line wrapping)
- `-url` – Use RFC 4648 Base64url alphabet
- `-s <text>` / `-x <hex>` – Legacy inline string / hex encode switches
- `-h` / `--help`, `-v` / `--version`

## Examples

```bash
printf "hello" | ./build/binary/noxtls-base64 -A
printf "aGVsbG8=" | ./build/binary/noxtls-base64 -d
./build/binary/noxtls-base64 -e -in firmware.bin -out firmware.b64
./build/binary/noxtls-base64 -d -in firmware.b64 -out firmware.bin
```
