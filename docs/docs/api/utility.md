---
sidebar_position: 28
title: "Utility"
description: "Utility C API reference for NoxTLS: functions, parameters and return values."
---

# Utility

Base64, file I/O.

The utility module provides Base64 encoding and decoding and four host file helpers. The command-line tools and the PEM loader use it. Text and file-name parameters are `uint8_t`, not `char` (MISRA C:2025).

## Header and build flags

| Header | Contents |
|---|---|
| `base64.h` | `noxtls_base64_encode`, `noxtls_base64_encode_ex`, `noxtls_base64_decode`, `noxtls_base64_decode_ex`, `noxtls_base64_decode_char` |
| `utility.h` | `noxtls_load_file`, `noxtls_load_text_file`, `noxtls_write_file`, `noxtls_write_text_file` |

The CMake target is `noxtls_utility`. It is always built. The headers are in the `utility/` directory at the repository root.

| Setting | Kind | Default | Effect |
|---|---|---|---|
| `NOXTLS_HAVE_FILE_IO` | compile definition in `noxtls_config.h` | `1` | When `0`, the four file helpers are compiled as stubs that return -1 and no stdio is used. See [MISRA C:2025](../misra-c.md#host-stdio-is-opt-in). |

## Sizes and types

| Operation | Output size | Notes |
|---|---|---|
| Encode `len` bytes | `4 * ((len + 2) / 3)` bytes | Standard alphabet with `=` padding. No line breaks and no terminating NUL are written. |
| Decode `len` characters | at most `3 * (len / 4)` bytes | Fewer when the input contains whitespace or padding. |
| Largest encoder input | `BASE64_MAX_ENCODE_INPUT_LEN` bytes | Larger inputs return -1. |

All Base64 functions return the number of bytes written as `int32_t`, or -1 on error. An input length of 0 returns 0. Buffers are caller-allocated and not retained.

Prefer the `_ex` functions. `noxtls_base64_encode` and `noxtls_base64_decode` take no output capacity and trust the caller to have sized the buffer.

## Example

Encode a buffer and decode it again. The program links against `noxtls_utility` and `noxtls_common`.

```c
#include <stdint.h>
#include <stdio.h>

#include "base64.h"
#include "noxtls_ct.h"

int main(void)
{
    static const uint8_t msg[] = { 'N', 'o', 'x', 'T', 'L', 'S', ' ', '0', '.', '4' }; /* 10 bytes */
    uint8_t b64[((sizeof(msg) + 2U) / 3U) * 4U + 1U]; /* 4 output bytes per 3 input bytes, plus NUL */
    uint8_t out[sizeof(msg)];
    int32_t enc_len;
    int32_t dec_len;

    /* The encoder does not write a terminating NUL. Leave room and add it yourself. */
    enc_len = noxtls_base64_encode_ex(msg, (uint32_t)sizeof(msg), b64, (uint32_t)sizeof(b64) - 1U);
    if(enc_len < 0) {
        return 1;
    }
    b64[enc_len] = 0U;
    printf("%s\n", (const char *)b64);

    /* The decoder skips CR, LF, TAB and space, and rejects bad padding. */
    dec_len = noxtls_base64_decode_ex(b64, (uint32_t)enc_len, out, (uint32_t)sizeof(out));
    if(dec_len != (int32_t)sizeof(msg)) {
        return 1;
    }
    if(noxtls_ct_equal(out, msg, sizeof(msg)) != 1) {
        return 1;
    }

    printf("base64 round trip OK\n");
    return 0;
}
```

## Functions without generated text

The generated list below has no description for the following five functions, so they are documented here.

### Details for noxtls_base64_encode

```c
int32_t noxtls_base64_encode(const uint8_t * input, uint32_t len, uint8_t * output);
```

Encodes `len` bytes as Base64 without checking the output capacity. Equivalent to `noxtls_base64_encode_ex` with a capacity of `INT32_MAX`.

- `input` (in): Data to encode, `len` readable bytes. Not retained.
- `len` (in): Number of input bytes. At most `BASE64_MAX_ENCODE_INPUT_LEN`.
- `output` (out): Caller-allocated buffer of at least `4 * ((len + 2) / 3)` bytes. No terminating NUL is written. Must not overlap `input`.

**Returns:** Number of Base64 characters written. 0 when `len` is 0. -1 when `input` or `output` is `NULL` or `len` is too large.

### Details for noxtls_load_file

```c
int noxtls_load_file(const uint8_t * filename, uint8_t ** buffer);
```

Opens a file in binary mode, allocates a buffer and reads the file into it.

- `filename` (in): NUL-terminated path. Not retained.
- `buffer` (out): Receives a pointer to a buffer allocated with `noxtls_malloc`. The caller owns it and releases it with `noxtls_free`. Set to `NULL` when the read fails after allocation.

**Returns:** Number of bytes stored in `*buffer` on success. -1 when a pointer is `NULL`, the file cannot be opened or read, the file is empty, or the file is larger than `INT_MAX` bytes. 1 when the buffer cannot be allocated.

**Note:** In 0.4.0 this function reads and returns one byte less than the file size: the last byte of the file is not loaded. A return value of 1 is also ambiguous between a 2-byte file and an allocation failure, so check `*buffer` for `NULL` as well.

### Details for noxtls_load_text_file

```c
int noxtls_load_text_file(const uint8_t * filename, uint8_t ** buffer);
```

Opens a file in text mode, allocates a buffer and reads the whole file into it. No terminating NUL is appended.

- `filename` (in): NUL-terminated path. Not retained.
- `buffer` (out): Receives a pointer to a buffer allocated with `noxtls_malloc`. The caller owns it and releases it with `noxtls_free`. Set to `NULL` when the read fails after allocation.

**Returns:** Number of bytes stored in `*buffer` on success. -1 when a pointer is `NULL`, the file cannot be opened or read, or the file is larger than `INT_MAX` bytes. 1 when the buffer cannot be allocated.

**Note:** On Windows, text mode translates line endings, so the number of bytes read can be smaller than the file size and the call then returns -1. Use `noxtls_load_file` for files that may contain CR LF line endings.

### Details for noxtls_write_text_file

```c
int noxtls_write_text_file(const uint8_t * filename, const uint8_t * buffer, uint32_t len);
```

Creates or truncates a file in text mode and writes `len` bytes to it.

- `filename` (in): NUL-terminated path. Not retained.
- `buffer` (in): Data to write, `len` readable bytes. Not retained.
- `len` (in): Number of bytes to write.

**Returns:** Number of bytes written, which is smaller than `len` after a short write. -1 when a pointer is `NULL` or the file cannot be opened.

### Details for noxtls_write_file

```c
int noxtls_write_file(const uint8_t * filename, const uint8_t * buffer, uint32_t len);
```

Creates or truncates a file in binary mode and writes `len` bytes to it.

- `filename` (in): NUL-terminated path. Not retained.
- `buffer` (in): Data to write, `len` readable bytes. Not retained.
- `len` (in): Number of bytes to write.

**Returns:** Number of bytes written, which is smaller than `len` after a short write. -1 when a pointer is `NULL` or the file cannot be opened.

## Security notes

- The decoder is strict: it skips CR, LF, TAB and space, and rejects any other character outside the alphabet, misplaced or missing `=` padding, and non-zero padding bits (RFC 4648, section 3.5).
- `noxtls_base64_decode_char` returns 0 for a character outside the alphabet, which is also the value of `A`. Do not use it to validate input.
- The Base64 functions are not constant time. Do not rely on them to hide the value of secret keys from a timing observer.
- The file helpers do not clear the buffers they allocate. When a loaded file holds a private key, call `noxtls_secure_zero` on the buffer before `noxtls_free`.

## See also

- [Common](./common.md) for `noxtls_malloc`, `noxtls_free` and `noxtls_secure_zero`
- [Certificates](./certs.md) for PEM and DER parsing
- [Base64 utility](../applications/app_base64.md)

## API

### `noxtls_base64_encode_ex`

```c
int32_t noxtls_base64_encode_ex(const uint8_t * input, uint32_t len, uint8_t * output, uint32_t out_max);
```

Encodes data in Base64 into a bounded output buffer.

**Parameters:**

- `input`: Input data
- `len`: Length of the input data
- `output`: Output buffer for Base64 data
- `out_max`: Capacity of `output` in bytes

**Returns:** Number of bytes encoded, or -1 on error (NULL pointer, overflow, or insufficient `out_max`)

### `noxtls_base64_encode`

```c
int32_t noxtls_base64_encode(const uint8_t * input, uint32_t len, uint8_t * output);
```

### `noxtls_base64_decode_ex`

```c
int32_t noxtls_base64_decode_ex(const uint8_t * input, uint32_t len, uint8_t * output, uint32_t out_max);
```

Decode Base64 into a bounded buffer; skips PEM/MIME whitespace, validates '=' padding and zero pad bits.

### `noxtls_base64_decode`

```c
int32_t noxtls_base64_decode(const uint8_t * input, uint32_t len, uint8_t * output);
```

Decode Base64; skips PEM/MIME line breaks (CR, LF, TAB, space) and handles '=' padding.

### `noxtls_base64_decode_char`

```c
uint8_t noxtls_base64_decode_char(uint8_t c);
```

Decodes Base64 character to value

**Parameters:**

- `base64`: Character to decode

**Returns:** value decoded

### `noxtls_base64url_encode`

```c
int32_t noxtls_base64url_encode(const uint8_t *input, uint32_t len, uint8_t *output, uint32_t out_max);
```

Base64url (RFC 4648 section 5) without padding, as used by JOSE and ACME.

**Returns:** Characters written (no NUL), or -1 on a NULL argument or too small `out_max`.

### `noxtls_base64url_decode`

```c
int32_t noxtls_base64url_decode(const uint8_t *input, uint32_t len, uint8_t *output, uint32_t out_max);
```

Decode unpadded base64url. Padding, whitespace, the standard '+' and '/' characters, non-zero trailing bits and an impossible length are rejected.

**Returns:** Bytes written, or -1.

### `noxtls_load_file`

```c
extern int noxtls_load_file(const uint8_t * filename, uint8_t ** buffer);
```

### `noxtls_load_text_file`

```c
extern int noxtls_load_text_file(const uint8_t * filename, uint8_t ** buffer);
```

### `noxtls_write_text_file`

```c
extern int noxtls_write_text_file(const uint8_t * filename, const uint8_t * buffer, uint32_t len);
```

### `noxtls_write_file`

```c
extern int noxtls_write_file(const uint8_t * filename, const uint8_t * buffer, uint32_t len);
```

