---
sidebar_position: 2
title: Version Macros
description: "Compile-time version constants in noxtls_version.h and how to check the NoxTLS version from application code."
---

# Version Macros

`noxtls_version.h` defines the library version as preprocessor constants. NoxTLS follows Semantic Versioning (MAJOR.MINOR.PATCH). There is no runtime version function: the values are fixed when your code is compiled against the headers.

## Header and build flags

```c
#include "noxtls_version.h"
```

The header is in the repository root, has no dependencies and needs no feature flag. `noxtls_common.h` does not include it, so include it yourself where you need the version.

## Macros

Values for this release:

```c
#define NOXTLS_VERSION_MAJOR 0
#define NOXTLS_VERSION_MINOR 4
#define NOXTLS_VERSION_PATCH 0
#define NOXTLS_VERSION_STRING "0.4.0"
```

| Macro | Type | Use |
|---|---|---|
| `NOXTLS_VERSION_MAJOR` | integer constant | Incremented for incompatible API changes. |
| `NOXTLS_VERSION_MINOR` | integer constant | Incremented for new features. While the major version is 0, a minor release can also change the API. |
| `NOXTLS_VERSION_PATCH` | integer constant | Incremented for fixes. |
| `NOXTLS_VERSION_STRING` | string literal | `"MAJOR.MINOR.PATCH"`, for logs and user interfaces. |

The numeric macros are plain integers, so they work in `#if` expressions.

## Example

Print the version and refuse to build against a release older than 0.4.0.

```c
#include <stdio.h>

#include "noxtls_version.h"

/* Refuse to build against a library older than 0.4.0. */
#if (NOXTLS_VERSION_MAJOR == 0) && (NOXTLS_VERSION_MINOR < 4)
#error "This application needs NoxTLS 0.4.0 or later."
#endif

/* One comparable number: 0.4.0 becomes 400. */
#define APP_NOXTLS_VERSION_NUMBER \
    ((NOXTLS_VERSION_MAJOR * 10000) + (NOXTLS_VERSION_MINOR * 100) + NOXTLS_VERSION_PATCH)

int main(void)
{
    printf("NoxTLS %s (%d.%d.%d, number %d)\n", NOXTLS_VERSION_STRING,
           NOXTLS_VERSION_MAJOR, NOXTLS_VERSION_MINOR, NOXTLS_VERSION_PATCH,
           APP_NOXTLS_VERSION_NUMBER);
    return 0;
}
```

Output:

```text
NoxTLS 0.4.0 (0.4.0, number 400)
```

## Notes

- The macros describe the headers your application was compiled with. To detect a mismatch between those headers and the linked library, NoxTLS uses a separate ABI fingerprint that fails at link time. See [Troubleshooting](../guides/troubleshooting.md).
- Changes per release are listed in the [release notes](../release-notes.md).

## See also

- [Build configuration checks](./build_config.md)
- [Release notes](../release-notes.md)
