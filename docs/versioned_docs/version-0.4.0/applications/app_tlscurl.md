---
title: tlscurl
description: "NoxTLS tlscurl sample: an HTTPS test client with curl-style request options, TLS diagnostics, key log, record dump, CRL checking and SPKI pinning."
---

# tlscurl

`tlscurl` is an HTTPS test client. It takes request options in the style of curl and prints what the TLS layer negotiated: cipher suite, key exchange group, session ticket and 0-RTT state. Use it when a connection fails and you need to know why, or when you want a key log and record dump for Wireshark.

For a minimal client to copy from, read the [HTTPS client](./app_https_client.md) instead.

Source: [`applications/tlscurl/main.c`](https://github.com/argenox/noxtls/blob/master/applications/tlscurl/main.c).

## Build

The program builds with the library when `BUILD_APPLICATIONS` is `ON` (the default) and TLS 1.2 is enabled.

```bash
cmake -S . -B build -DBUILD_TESTS=OFF
cmake --build build --target tlscurl
```

The executable is `binary/tlscurl` in the repository root.

## Usage

```text
tlscurl <https://host[:port]/path> [options]
```

Options can be in any order.

### Request options

| Option | Description |
| --- | --- |
| `-X <verb>`, `--method <verb>` | HTTP method. The default is `GET`. |
| `-H <line>`, `--header <line>` | Add a request header in the form `Name: value`. Repeat it for more headers, up to 48. |
| `-d <string>`, `--data <string>` | Request body from the command line, for small payloads. |
| `--data-file <path>` | Request body from a file, at most 1 MiB. |
| `-o <path>`, `--output <path>` | Write the response body to a file. Use `-` for standard output. |

### TLS options

| Option | Description |
| --- | --- |
| `--ca <path>` | Trust anchors: a PEM bundle, or one PEM or DER certificate. Required unless the host is `localhost` or `127.0.0.1`. |
| `--crl <path>` | CRL in PEM or DER. Turns on revocation checking during chain validation. |
| `--pin-sha256 <pin>` | Expected SHA-256 pin of the leaf certificate public key (SPKI), as base64 or `sha256/` followed by base64. |
| `--tls12`, `--tls13`, `--auto` | Protocol version. The default is `--tls12`. `--auto` tries TLS 1.3 and then TLS 1.2. |
| `--strict-hostname` | Turn off wildcard matching. The certificate must name the host exactly. |
| `--prefer-chacha` | Put ChaCha20-Poly1305 first in the TLS 1.3 ClientHello. |
| `--keylog <path>` | Write TLS 1.3 secrets in NSS key log format. If you omit it and the `SSLKEYLOGFILE` environment variable is set, that file is used. |
| `--tlsdump <path>` | Append a hex dump of every TLS record to a file. |

There is no built-in trust store. Without `--ca`, and with a host of `localhost` or `127.0.0.1`, the client loads `server.crt` from the current working directory. For any other host it stops with `ERROR: no trust anchor`.

### Diagnostics

| Option | Description |
| --- | --- |
| `-v`, `--verbose` | Print the platform, the compile-time feature flags, the negotiated TLS parameters and the response boundaries. |
| `-vv` | The same with more TLS fields, such as handshake buffer sizes. Giving `-v` twice has the same effect. |
| `-h`, `--help` | Print the option list and exit. |

## Examples

Verbose request to a local [HTTPS server](./app_https_server.md):

```bash
tlscurl https://localhost:8443/ --ca server.crt --tls13 -v
```

POST a JSON body and print the response:

```bash
tlscurl https://api.example.com/v1/items --ca ca.pem --tls13 \
  -X POST -H "Content-Type: application/json" \
  -d '{"ok":true}' -o -
```

Capture a key log and a record dump:

```bash
tlscurl https://example.com/ --ca ca.pem --tls13 --keylog keys.log --tlsdump records.txt
```

Check revocation and pin the server key:

```bash
tlscurl https://example.com/ --ca ca.pem --crl ca.crl --pin-sha256 sha256/BASE64_PIN_HERE --auto
```

## Output

With `-v`, a successful TLS 1.3 connection prints lines like these before the response:

```text
[tlscurl] connect localhost:8443 path=/ tls_mode=1
[tlscurl] handshake complete (active=TLS1.3)
[tlscurl] TLS 1.3 negotiated: cipher_suite=0x1301 selected_kex_group=0x001D hybrid=0
[tlscurl] TLS 1.3 base: version=0x0303 state=CONNECTED
[tlscurl] TLS 1.3 0-RTT / session: ticket_stored=0 early_data_phase=0 early_data_accepted=0
[tlscurl] TLS 1.3 PSK: psk_in_use=0 psk_use_ecdhe=0 psk_selected_identity=0 ticket_cipher_suite=0x0000
```

When the handshake fails, `tlscurl` prints the phase, the return code and its name. For a certificate failure it also prints what `noxtls_cert_verify_failure_get()` recorded:

```text
[tlscurl] TLS error phase=tls13_connect rc=21 (CERT_VERIFY_CHAIN_FAILED)
[tlscurl] cert failure detail (op=tls13_connect stored_rc=21):
  subject_dn: CN=localhost
  validity: not_before=261227063437Z not_after=271227063437Z
  cert_index: 0
```

`cert_index` is the position in the chain of the certificate that failed, with 0 for the leaf. The return codes are listed in [Return codes](../api/return_codes.md).

## Exit status

| Status | Meaning |
| --- | --- |
| 0 | The handshake succeeded and the server ended the response with an authenticated `close_notify`. |
| 1 | Anything else, including a response cut short by a transport end-of-file, a record that fails authentication or a fatal alert. Output already written may be incomplete. |

## Notes

- The record dump file is one setting for the whole process, as in `noxtls_tls_set_record_dump_file()`.
- The 0-RTT and ticket fields report state. The tool does not send early data.
- To read a key log in Wireshark, set the key log file under the TLS protocol preferences.

## What the code shows

| Topic | NoxTLS calls |
| --- | --- |
| Key log and record dump | `noxtls_tls13_set_keylog_file`, `noxtls_tls_set_record_dump_file` |
| Certificate failure detail | `noxtls_cert_verify_failure_clear`, `noxtls_cert_verify_failure_get` |
| Hostname matching policy | `noxtls_x509_set_hostname_wildcard_matching` |
| Cipher preference | the `prefer_chacha20` context field, which `noxtls_tls13_set_prefer_chacha20` also sets |

See also [Certificate verification](../guides/certificate-verification.md) and [Error handling](../guides/error-handling.md).
