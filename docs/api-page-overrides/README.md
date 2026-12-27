# API page overrides

Each Markdown file in this folder is inserted into the API page of the same name when you run
`scripts/generate-api-docs-from-source.js`. The generator writes the front matter and the page title, then the
override text, then the `## API` section built from the Doxygen comments in the headers.

## Rules

- The file name is the page slug. `md4.md` goes into `docs/docs/api/md4.md`.
- Do not add front matter or a level-1 heading. Start with a paragraph that says what the module is.
- Use this layout: opening paragraph, `## Header and build flags`, `## Sizes and types`, `## Example`,
  `## Security notes`, `## See also`.
- The example must be a complete program that compiles against the headers with `-Wall -Wextra -Werror`.
- Per-function text (parameters, sizes, ownership, return codes) belongs in the header comment, not here.
  The exception is `utility.md`, which documents five functions whose headers have no comment yet.
- Write plain ASCII. In prose, put `<`, `>`, `{` and `}` inside code spans.

## Pages with an override

Every generated page has one: `common`, `certs`, `utility`, the cipher pages (`aes`, `aes_ecb`, `aes_cbc`,
`aes_ctr`, `aes_cfb`, `aes_ofb`, `aes_gcm`, `aes_ccm`, `aes_xts`, `aria`, `camellia`, `chacha20`,
`chacha20_poly1305`), the digest pages (`md4`, `md5`, `sha1`, `sha256`, `sha512`, `sha3`, `blake2`,
`ripemd160`, `hash`) and the two category pages (`encryption`, `mdigest`). `pkc.md` mirrors the hand-written
`docs/docs/api/pkc.md` index.

## Regenerate and check

```bash
node scripts/generate-api-docs-from-source.js . docs/docs/api --include-manual --skip=pkc
node scripts/generate-api-docs-from-source.js . /tmp/api-gen --check=docs/docs/api --strict
```
