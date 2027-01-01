# Argenox Firmware Code Style & Doxygen Guide

This document defines the C formatting, file header, and Doxygen documentation conventions for Argenox firmware repositories. Formatting is enforced via `.clang-format`, static analysis via `.clang-tidy` / `cppcheck` / CodeNox, and documentation checks via `argenox/lunox`.

---

## 1. File Copyright Header

Every Argenox-authored `.c` and `.h` file should begin with the standard Argenox copyright block:

```c
/*****************************************************************************
 * Copyright (c) 2025 - 2026, Argenox Technologies LLC
 * All rights reserved.
 *
 * PROPRIETARY AND CONFIDENTIAL
 *
 * NOTICE: All information contained herein, source code, binaries and
 * derived works is, and remains the property of Argenox Technologies and
 * its suppliers, if any. The intellectual and technical concepts contained
 * herein are proprietary to Argenox Technologies and its suppliers and may
 * be covered by U.S. and Foreign Patents, patents in process, and are
 * protected by trade secret or copyright law. Dissemination of this
 * information or reproduction of this material is strictly forbidden unless
 * prior written permission is obtained from Argenox Technologies.
 *
 * THIS SOFTWARE IS PROVIDED BY ARGENOX "AS IS" AND ANY EXPRESS OR IMPLIED
 * WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 *
 * CONTACT: info@argenox.com
 *****************************************************************************/
```

---

## 2. Doxygen File Headers & Grouping

Every `.c` and `.h` file should include a Javadoc-style `@file` header immediately after the copyright block:

```c
/**
 * @file module_name.h
 * @brief One-line summary of the file's purpose.
 * @ingroup module_group
 */
```

- `@file` — filename only (no directory path).
- `@brief` — concise one-line description.
- `@ingroup` — lowercase_with_underscores module group defined via `@defgroup` in a central header. Pair `.h` and `.c` files in the same group.

---

## 3. Functions, Types & Macros

- Use block comments `/** ... */` with Javadoc commands (`@brief`, `@param`, `@return`, `@internal`).
- Insert a blank comment line (` *`) between `@brief` (plus `@internal` if static) and `@param`, and between `@param` and `@return`.
- Omit `@return` for `void` functions.
- Place enumerations, `#define` constants, structs, and public types in header files with `@brief` documentation.

```c
/**
 * @brief Initialize the module context.
 *
 * @param ctx Context pointer (must not be NULL).
 * @param cfg Configuration parameters (must not be NULL).
 *
 * @return 0 on success, negative error code on failure.
 */
int module_init(module_ctx_t *ctx, const module_cfg_t *cfg);
```

For `static` / file-local functions, add `@internal` immediately after `@brief`.

---

## 4. Formatting & Bracing

Formatting is defined in `.clang-format` (LLVM base, 4-space indentation, no tabs, 80-column limit):

- Control statements (`if`, `else`, `for`, `while`, `switch`): opening brace on the **same line**.
- Function definitions: opening brace on the **next line**.
- Always use braces for `if`/`else`/`for`/`while` bodies (no single-line unbraced blocks).

---

## 5. Checklist for Pull Requests

- [ ] New/modified `.c`/`.h` files pass `clang-format --dry-run --Werror`.
- [ ] New `.c`/`.h` files include the Argenox copyright header and `@file` / `@brief` Doxygen header.
- [ ] Public functions and types have `@brief`, `@param`, and `@return` Doxygen comments.
- [ ] Static analysis (`cppcheck` / `clang-tidy` / CodeNox) reports no new errors.
- [ ] No build outputs, `.tmp/`, logs, or IDE workspace files are committed.
