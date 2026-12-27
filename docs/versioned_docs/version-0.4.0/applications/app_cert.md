---
sidebar_position: 3
title: Cert utility
description: "NoxTLS Cert utility sample application: build, usage, and command-line options."
---

# Cert utility

X.509 certificate parsing and verification utility.

Operations: read, write, info, convert, verify, keyinfo, keywrite, debug, keydebug.
Parameters: operation name then options. Options: -i &lt;file&gt; input, -o &lt;file&gt; output,
-f der|pem format, -d debug, -v version/verbose, -h help.

Certificate parsing and verification utility using NoxTLS cert/X.509 support.

## Building

Built as part of the main project when `BUILD_APPLICATIONS` is ON. Target name: `cert`; the executable is `noxtls-cert` (`noxtls-cert.exe` on Windows).

## Usage

Run the executable with certificate file(s) or options. See the source for details.

## Examples

```sh
noxtls-cert read -i cert.der
noxtls-cert info -i cert.pem
noxtls-cert convert -i cert.der -o cert.pem -f pem
noxtls-cert verify -i cert.der
noxtls-cert keyinfo -i key.pem
noxtls-cert keywrite -i key.der -o key_out.pem -f pem
noxtls-cert -h
```


## Private key files

On POSIX systems `keywrite` creates its output with mode `0600` (owner read/write only), resets an existing file to `0600` before writing, and refuses a symbolic link at the output path.
