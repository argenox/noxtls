#!/usr/bin/env node
/**
 * Generates API reference Markdown from the Doxygen-style comments in the C sources.
 *
 * Usage:
 *   node scripts/generate-api-docs-from-source.js [repo-root] [api-output-dir] [options]
 *
 * Options:
 *   --only=a,b         Write only the listed page slugs (for example --only=aes_gcm,sha256).
 *   --skip=a,b         Do not write the listed page slugs.
 *   --include-manual   Also write the pages listed in MANUAL_PAGES (hand-maintained pages).
 *   --applications     Also rewrite docs/docs/applications/app_*.md next to the output directory.
 *   --check=<dir>      Do not treat <dir> as output. Compare the generated pages with the pages in <dir>,
 *                      print one line per page that differs, and exit 0. Add --strict to exit 1 on drift.
 *
 * Examples:
 *   node scripts/generate-api-docs-from-source.js . docs/docs/api
 *   node scripts/generate-api-docs-from-source.js . /tmp/api-gen/api --check=docs/docs/api
 *
 * What is documented: every function with a non-static prototype in a non-internal header under
 * noxtls-lib/ or utility/. Static helpers and functions with no header prototype are left out. When a
 * function is documented in both the header and the .c file, the header comment is used.
 */

const fs = require('fs');
const path = require('path');

const positional = process.argv.slice(2).filter((a) => !a.startsWith('--'));
const flags = process.argv.slice(2).filter((a) => a.startsWith('--'));
function flagValue(name) {
  const f = flags.find((x) => x === `--${name}` || x.startsWith(`--${name}=`));
  if (!f) return null;
  const eq = f.indexOf('=');
  return eq === -1 ? '' : f.slice(eq + 1);
}
function flagList(name) {
  const v = flagValue(name);
  return v ? v.split(',').map((x) => x.trim()).filter(Boolean) : null;
}

const repoRoot = positional[0] || path.join(__dirname, '..');
const apiOutDir = positional[1] || path.join(__dirname, '..', 'docs', 'docs', 'api');
const applicationsOutDir = path.join(path.dirname(apiOutDir), 'applications');
const onlySlugs = flagList('only');
const skipSlugs = flagList('skip') || [];
const includeManual = flagValue('include-manual') !== null;
const writeApplications = flagValue('applications') !== null;
const checkDir = flagValue('check');
const strictCheck = flagValue('strict') !== null;

/**
 * Pages that are written by hand and are not replaced by generator output unless --include-manual or
 * --only names them. `pkc` is an index that links to the hand-written per-algorithm pages
 * (rsa, ecc, ed25519, ...).
 */
const MANUAL_PAGES = ['pkc'];

/** Optional per-page content inserted after the title and before "## API", e.g. docs/api-page-overrides/md4.md. */
const apiPageOverridesDir = path.join(repoRoot, 'docs', 'api-page-overrides');

// Escape <, >, { and } in prose so MDX does not treat them as JSX or expressions.
// Text inside `code spans` is left alone: it is literal in both MDX and CommonMark.
function escapeMdxProse(text) {
  if (!text || typeof text !== 'string') return '';
  return text
    .split(/(`[^`\n]*`)/)
    .map((part, idx) =>
      idx % 2 === 1
        ? part
        : part
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/\{/g, '&#123;')
            .replace(/\}/g, '&#125;')
    )
    .join('');
}

// Subgroups: slug (filename), title, and file name prefixes for separate pages
const SUBGROUPS = {
  mdigest: [
    { slug: 'md4', title: 'MD4', prefixes: ['noxtls_md4'] },
    { slug: 'md5', title: 'MD5', prefixes: ['noxtls_md5'] },
    { slug: 'sha1', title: 'SHA-1', prefixes: ['noxtls_sha1'] },
    { slug: 'sha256', title: 'SHA-256', prefixes: ['noxtls_sha256'] },
    { slug: 'sha512', title: 'SHA-512', prefixes: ['noxtls_sha512'] },
    { slug: 'sha3', title: 'SHA-3', prefixes: ['noxtls_sha3'] },
    { slug: 'blake2', title: 'BLAKE2', prefixes: ['noxtls_blake2'] },
    { slug: 'ripemd160', title: 'RIPEMD-160', prefixes: ['noxtls_ripemd160'] },
    { slug: 'hash', title: 'Common hash API', prefixes: ['noxtls_hash', 'noxtls_sha'] },
  ],
  encryption: [
    /* AES modes (order matters: more specific prefix first) */
    { slug: 'aes_ecb', title: 'AES ECB', prefixes: ['noxtls_aes_ecb'] },
    { slug: 'aes_cbc', title: 'AES CBC', prefixes: ['noxtls_aes_cbc'] },
    { slug: 'aes_ctr', title: 'AES CTR', prefixes: ['noxtls_aes_ctr'] },
    { slug: 'aes_cfb', title: 'AES CFB', prefixes: ['noxtls_aes_cfb'] },
    { slug: 'aes_ofb', title: 'AES OFB', prefixes: ['noxtls_aes_ofb'] },
    { slug: 'aes_gcm', title: 'AES GCM', prefixes: ['noxtls_aes_gcm'] },
    { slug: 'aes_ccm', title: 'AES CCM', prefixes: ['noxtls_aes_ccm'] },
    { slug: 'aes_xts', title: 'AES XTS', prefixes: ['noxtls_aes_xts'] },
    { slug: 'aes', title: 'AES', prefixes: ['noxtls_aes'] },
    { slug: 'aria', title: 'ARIA', prefixes: ['noxtls_aria'] },
    { slug: 'camellia', title: 'Camellia', prefixes: ['noxtls_camellia'] },
    /* ChaCha20: AEAD first so noxtls_chacha20_poly1305 matches before noxtls_chacha20 */
    { slug: 'chacha20_poly1305', title: 'ChaCha20-Poly1305', prefixes: ['noxtls_chacha20_poly1305'] },
    { slug: 'chacha20', title: 'ChaCha20', prefixes: ['noxtls_chacha20'] },
  ],
};

const API_GROUPS = [
  { slug: 'common', title: 'Common', brief: 'Memory, debug, and shared utilities.', dirs: ['noxtls-lib/common'] },
  { slug: 'encryption', title: 'Encryption', brief: 'Block and stream ciphers by mode: AES (ECB, CBC, CTR, CFB, OFB, GCM, CCM, XTS), ARIA, Camellia, ChaCha20, ChaCha20-Poly1305.', dirs: ['noxtls-lib/encryption'], subgroups: SUBGROUPS.encryption },
  { slug: 'mdigest', title: 'Message digest', brief: 'SHA, MD5, SHA-3, BLAKE2, etc.', dirs: ['noxtls-lib/mdigest'], subgroups: SUBGROUPS.mdigest },
  { slug: 'pkc', title: 'Public key crypto', brief: 'RSA, ECC, ECDSA, ECDH.', dirs: ['noxtls-lib/pkc'] },
  { slug: 'certs', title: 'Certificates', brief: 'X.509 and certificate handling.', dirs: ['noxtls-lib/certs'] },
  { slug: 'utility', title: 'Utility', brief: 'Base64, file I/O.', dirs: ['utility'] },
];

const INTERNAL_FILE_PATTERN = /_ut\.(c|h)$|_internal\.(c|h)$|_debug\.(c|h)$/i;

/** Directories scanned for public prototypes. A function is public when a non-static prototype for it
 *  appears in a non-internal header below one of these directories. */
const PUBLIC_HEADER_DIRS = ['noxtls-lib', 'utility'];

function collectFiles(repoRoot, dirs) {
  const files = [];
  function walk(dir) {
    if (!fs.existsSync(dir)) return;
    const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((x, y) => (x.name < y.name ? -1 : x.name > y.name ? 1 : 0));
    for (const e of entries) {
      const full = path.join(dir, e.name);
      if (e.isFile() && /\.(c|h)$/i.test(e.name) && !INTERNAL_FILE_PATTERN.test(e.name)) files.push(full);
      if (e.isDirectory() && e.name !== 'ut' && e.name !== 'vendor' && !e.name.startsWith('.')) walk(full);
    }
  }
  for (const d of dirs) walk(path.join(repoRoot, d));
  return files;
}

function cleanDocText(text) {
  return (text || '')
    .replace(/\r/g, '')
    .replace(/^[ \t]*\*+[ \t]?/gm, ' ')
    .replace(/\s+/g, ' ')
    /* Doxygen inline markup: @p name, @c word, @a name become code spans; @ref target keeps the target. */
    .replace(/[@\\](?:p|c|a)\s+([A-Za-z_][\w.>*-]*\w|\w)/g, '`$1`')
    .replace(/[@\\]ref\s+/g, '')
    .trim();
}

function parseCommentBlock(block) {
  const stop = '(?=@param|@return|@retval|@details|@note|@warning|@see|@pre|@post|@code|@par\\b|$)';
  const brief = cleanDocText(block.match(new RegExp('@brief\\s+([\\s\\S]*?)' + stop))?.[1]);
  const details = cleanDocText(block.match(new RegExp('@details\\s+([\\s\\S]*?)' + stop))?.[1]);
  const params = [];
  /* Supports "@param name desc" and "@param[in] name desc" (also [out], [in,out]). */
  const paramRe = new RegExp('@param\\s*(?:\\[([^\\]]+)\\]\\s*)?(\\S+)\\s+([\\s\\S]*?)' + stop, 'g');
  let m;
  while ((m = paramRe.exec(block)) !== null) {
    params.push({ name: m[2], dir: (m[1] || '').replace(/\s+/g, ''), desc: cleanDocText(m[3]) });
  }
  const returns = [];
  const returnRe = new RegExp('@(?:returns?|retval)\\s+([\\s\\S]*?)' + stop, 'g');
  while ((m = returnRe.exec(block)) !== null) {
    const r = cleanDocText(m[1]);
    if (r) returns.push(r);
  }
  const notes = [];
  const noteRe = new RegExp('@(note|warning)\\s+([\\s\\S]*?)' + stop, 'g');
  while ((m = noteRe.exec(block)) !== null) {
    const n = cleanDocText(m[2]);
    if (n) notes.push({ kind: m[1], text: n });
  }
  return { brief, details, params, returns, notes };
}

/**
 * Returns a copy of `src` with comments, string and character literals and preprocessor lines replaced by
 * spaces. Offsets are preserved so positions map back to the original text.
 */
function blankNonCode(src) {
  const out = src.split('');
  const n = src.length;
  const blank = (from, to) => {
    for (let k = from; k < to && k < n; k++) if (out[k] !== '\n') out[k] = ' ';
  };
  let i = 0;
  let lineStart = true;
  while (i < n) {
    const c = src[i];
    const d = src[i + 1];
    if (c === '/' && d === '*') {
      const end = src.indexOf('*/', i + 2);
      const stopAt = end === -1 ? n : end + 2;
      blank(i, stopAt);
      i = stopAt;
      continue;
    }
    if (c === '/' && d === '/') {
      let end = src.indexOf('\n', i);
      if (end === -1) end = n;
      blank(i, end);
      i = end;
      continue;
    }
    if (c === '"' || c === "'") {
      let j = i + 1;
      while (j < n && src[j] !== c && src[j] !== '\n') j += src[j] === '\\' ? 2 : 1;
      blank(i, j + 1);
      i = j + 1;
      lineStart = false;
      continue;
    }
    if (c === '#' && lineStart) {
      /* Preprocessor directive, including backslash continuations and trailing comments. */
      let j = i;
      while (j < n) {
        if (src[j] === '/' && src[j + 1] === '*') {
          const end = src.indexOf('*/', j + 2);
          j = end === -1 ? n : end + 2;
          continue;
        }
        if (src[j] === '\n') {
          let k = j - 1;
          while (k > i && (src[k] === ' ' || src[k] === '\t' || src[k] === '\r')) k--;
          if (src[k] !== '\\') break;
        }
        j++;
      }
      blank(i, j);
      i = j;
      continue;
    }
    if (c === '\n') lineStart = true;
    else if (c !== ' ' && c !== '\t' && c !== '\r') lineStart = false;
    i++;
  }
  return out.join('');
}

/** Splits a declaration head into { name, isStatic } when it is a function declarator, else null. */
function parseFunctionHead(head) {
  const text = head.replace(/\s+/g, ' ').trim();
  if (!text || text.length > 4000) return null;
  if (!text.endsWith(')')) return null;
  if (/^(typedef|struct|union|enum)\b/.test(text) && !/\)\s*$/.test(text)) return null;
  if (/^typedef\b/.test(text)) return null;
  if (text.includes('=')) return null;
  /* Find the "(" that matches the final ")". */
  let depth = 0;
  let open = -1;
  for (let k = text.length - 1; k >= 0; k--) {
    if (text[k] === ')') depth++;
    else if (text[k] === '(') {
      depth--;
      if (depth === 0) { open = k; break; }
    }
  }
  if (open <= 0) return null;
  const before = text.slice(0, open).trimEnd();
  const nameMatch = before.match(/([A-Za-z_]\w*)$/);
  if (!nameMatch) return null;
  const name = nameMatch[1];
  const prefix = before.slice(0, before.length - name.length).trim();
  /* A function needs a return type; "if (x)" or a bare macro call has none. */
  if (!prefix || /[(){};,]/.test(prefix.replace(/\b[A-Z_][A-Z0-9_]*\s*\([^()]*\)/g, ''))) return null;
  if (/^(if|for|while|switch|return|sizeof|else|do)$/.test(name)) return null;
  const isStatic = /\bstatic\b/.test(prefix) || /\binline\b/.test(prefix);
  return { name, isStatic, signature: text + ';' };
}

/**
 * Finds every file-scope function prototype and definition in a C file.
 * Returns [{ name, signature, isStatic, isDefinition, doc, file }] where `doc` is the parsed Doxygen
 * comment that immediately precedes the function, or null.
 */
function extractFunctions(content, filePath) {
  const src = content.replace(/\r\n/g, '\n');
  /* extern "C" { is not a scope for this purpose. */
  const pre = src.replace(/extern\s+"C"\s*\{/g, (s) => ' '.repeat(s.length));
  /* Warning-control macros (NOXTLS_MSVC_WARNING_PUSH, _POP, _DISABLE(n)) stand alone between
   * declarations and are not part of any prototype. */
  const code = blankNonCode(pre).replace(/\bNOXTLS_MSVC_WARNING_\w+(?:[ \t]*\([^()\n]*\))?/g, (s) => ' '.repeat(s.length));

  const docs = [];
  const docRe = /\/\*\*(?!\/)([\s\S]*?)\*\//g;
  let dm;
  while ((dm = docRe.exec(src)) !== null) docs.push({ start: dm.index, end: dm.index + dm[0].length, text: dm[1] });

  function docFor(stmtStart) {
    let best = null;
    for (const d of docs) {
      if (d.end <= stmtStart) best = d;
      else break;
    }
    if (!best) return null;
    if (code.slice(best.end, stmtStart).trim() !== '') return null;
    /* A comment that documents a macro, an include block or a file is not this function's comment. */
    if (/^[ \t]*#[ \t]*(define|include)\b/m.test(src.slice(best.end, stmtStart))) return null;
    if (/@file\b|@defgroup\b|@addtogroup\b|@name\b|@\{|@\}/.test(best.text)) return null;
    return best.text;
  }

  const found = [];
  let depth = 0;
  let stmtStart = -1;
  for (let i = 0; i < code.length; i++) {
    const c = code[i];
    if (depth === 0) {
      if (stmtStart === -1 && c !== ' ' && c !== '\t' && c !== '\n' && c !== ';' && c !== '}') stmtStart = i;
      if (c === ';' || c === '{') {
        if (stmtStart !== -1) {
          const head = parseFunctionHead(code.slice(stmtStart, i));
          if (head) {
            const docText = docFor(stmtStart);
            found.push({
              name: head.name,
              signature: head.signature,
              isStatic: head.isStatic,
              isDefinition: c === '{',
              internal: !!docText && /@internal\b|@private\b/.test(docText),
              doc: docText && /@brief\b/.test(docText) ? parseCommentBlock(docText) : null,
              file: filePath,
            });
          }
        }
        stmtStart = -1;
      }
    }
    if (c === '{') depth++;
    else if (c === '}') {
      depth = depth > 0 ? depth - 1 : 0;
      if (depth === 0) stmtStart = -1;
    }
  }
  return found;
}

/**
 * Builds the member list for one API group.
 *
 * Public set: non-static prototypes in the group's non-internal headers. A function that only has a
 * definition in a .c file (no header prototype anywhere) is not part of the public API and is left out.
 * Documentation: the header comment wins when both the header and the .c file document the function.
 * Signature: taken from the header prototype.
 */
function buildMembers(groupFiles, publicNames) {
  const byName = new Map();
  for (const f of groupFiles) {
    const isHeader = /\.h$/i.test(f);
    for (const fn of extractFunctions(fs.readFileSync(f, 'utf8'), f)) {
      if (fn.isStatic) continue;
      let e = byName.get(fn.name);
      if (!e) {
        e = { name: fn.name, internal: false };
        byName.set(fn.name, e);
      }
      if (fn.internal) e.internal = true;
      if (isHeader) {
        if (!e.signature || !e._sigFromHeader) { e.signature = fn.signature; e._sigFromHeader = true; }
        if (!e.headerFile) e.headerFile = f;
        if (fn.doc && !e.headerDoc) e.headerDoc = fn.doc;
      } else {
        if (!e.signature) e.signature = fn.signature;
        if (fn.isDefinition && !e.sourceFile) e.sourceFile = f;
        if (fn.doc && (!e.sourceDoc || fn.isDefinition)) e.sourceDoc = fn.doc;
      }
    }
  }
  const members = [];
  for (const e of byName.values()) {
    if (e.internal) continue;
    if (!publicNames.has(e.name)) continue;
    /* The prototype must live in one of this group's headers; otherwise the function belongs to another group. */
    if (!e.headerFile) continue;
    const doc = e.headerDoc || e.sourceDoc || { brief: '', details: '', params: [], returns: [], notes: [] };
    members.push({
      name: e.name,
      signature: e.signature,
      ...doc,
      undocumented: !e.headerDoc && !e.sourceDoc,
      /* Page placement follows the file that defines the function, then the header that declares it. */
      _file: e.sourceFile || e.headerFile || '',
      _header: e.headerFile || '',
    });
  }
  return members;
}

function collectPublicNames(repoRoot) {
  const names = new Set();
  for (const f of collectFiles(repoRoot, PUBLIC_HEADER_DIRS)) {
    if (!/\.h$/i.test(f)) continue;
    for (const fn of extractFunctions(fs.readFileSync(f, 'utf8'), f)) {
      if (!fn.isStatic && !fn.isDefinition && !fn.internal) names.add(fn.name);
    }
  }
  return names;
}

function getSubgroupForFile(filePath, subgroups) {
  if (!subgroups) return null;
  const base = path.basename(filePath, path.extname(filePath));
  for (const sg of subgroups) {
    if (sg.prefixes.some((p) => base === p || base.startsWith(p + '_'))) return sg;
  }
  return null;
}

/** Map encryption API function names to subgroup slugs so mode-specific APIs land on the right page when declared in a shared header. */
function getEncryptionSubgroupByName(functionName, subgroups) {
  if (!subgroups || !functionName) return null;
  const name = functionName;
  const aesModeSlugs = {
    noxtls_aes_encrypt_ecb: 'aes_ecb', noxtls_aes_decrypt_ecb: 'aes_ecb',
    noxtls_aes_encrypt_cbc: 'aes_cbc', noxtls_aes_decrypt_cbc: 'aes_cbc',
    noxtls_aes_encrypt_ctr: 'aes_ctr', noxtls_aes_decrypt_ctr: 'aes_ctr',
    noxtls_aes_encrypt_cfb: 'aes_cfb', noxtls_aes_decrypt_cfb: 'aes_cfb',
    noxtls_aes_encrypt_ofb: 'aes_ofb', noxtls_aes_decrypt_ofb: 'aes_ofb',
    noxtls_aes_gcm_encrypt: 'aes_gcm', noxtls_aes_gcm_decrypt: 'aes_gcm',
    noxtls_aes_ccm_encrypt: 'aes_ccm', noxtls_aes_ccm_decrypt: 'aes_ccm',
    noxtls_aes_encrypt_xts: 'aes_xts',
  };
  const slug = aesModeSlugs[name];
  if (slug) {
    const sg = subgroups.find((s) => s.slug === slug);
    if (sg) return sg;
  }
  return null;
}

function frontMatter(position, title, description) {
  const q = (t) => String(t).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
  return `---
sidebar_position: ${position}
title: "${q(title)}"
description: "${q(description)}"
---
`;
}

/** Text from docs/api-page-overrides/<slug>.md, followed by a blank line, or ''. */
function readOverride(slug) {
  const overridePath = path.join(apiPageOverridesDir, slug + '.md');
  if (!fs.existsSync(overridePath)) return '';
  const intro = fs.readFileSync(overridePath, 'utf8').replace(/\r\n/g, '\n').trim();
  return intro ? intro + '\n\n' : '';
}

function generateOverviewMarkdown(group, subgroups, position) {
  let md = `${frontMatter(position, group.title, `${group.title} API reference index for NoxTLS.`)}
# ${group.title}

${escapeMdxProse(group.brief)}

${readOverride(group.slug)}## Pages

`;
  for (const sg of subgroups) {
    md += `- [**${sg.title}**](/docs/api/${sg.slug}): API for ${sg.title}\n`;
  }
  return md;
}

function generateApiPageMarkdown(slug, title, brief, members, position) {
  let md = `${frontMatter(position, title, `${title} C API reference for NoxTLS: functions, parameters and return values.`)}
# ${title}

${brief ? escapeMdxProse(brief) + '\n\n' : ''}${readOverride(slug)}## API

`;
  const seen = new Set();
  for (const m of members) {
    if (seen.has(m.name)) continue;
    seen.add(m.name);
    md += emitMember(m);
  }
  return md;
}

function emitMember(m) {
  let md = `### \`${m.name}\`

\`\`\`c
${m.signature}
\`\`\`

`;
  if (m.brief) md += `${escapeMdxProse(m.brief)}\n\n`;
  if (m.details) md += `${escapeMdxProse(m.details)}\n\n`;
  if (m.params && m.params.length > 0) {
    md += `**Parameters:**

`;
    for (const p of m.params) {
      const dir = p.dir ? ` (${p.dir.replace(/,/g, ', ')})` : '';
      md += `- \`${p.name}\`${dir}: ${escapeMdxProse(p.desc || '')}\n`;
    }
    md += '\n';
  }
  if (m.returns && m.returns.length === 1) {
    md += `**Returns:** ${escapeMdxProse(m.returns[0])}\n\n`;
  } else if (m.returns && m.returns.length > 1) {
    md += '**Returns:**\n\n';
    for (const r of m.returns) md += `- ${escapeMdxProse(r)}\n`;
    md += '\n';
  }
  for (const n of m.notes || []) {
    md += `**${n.kind === 'warning' ? 'Warning' : 'Note'}:** ${escapeMdxProse(n.text)}\n\n`;
  }
  return md;
}

// --- API docs
const pages = []; /* { slug, md, count, undocumented } */
const publicNames = collectPublicNames(repoRoot);

let position = 1;
for (const group of API_GROUPS) {
  const files = collectFiles(repoRoot, group.dirs);
  const merged = buildMembers(files, publicNames);
  const subgroups = group.subgroups;

  if (subgroups && subgroups.length > 0) {
    const bySubgroup = new Map();
    for (const sg of subgroups) bySubgroup.set(sg.slug, []);
    for (const m of merged) {
      let sg = null;
      if (group.slug === 'encryption') {
        sg = getEncryptionSubgroupByName(m.name, subgroups) || getSubgroupForFile(m._file, subgroups) || getSubgroupForFile(m._header, subgroups);
      } else {
        sg = getSubgroupForFile(m._file, subgroups) || getSubgroupForFile(m._header, subgroups);
      }
      if (sg) bySubgroup.get(sg.slug).push(m);
    }
    pages.push({ slug: group.slug, md: generateOverviewMarkdown(group, subgroups, position++), count: 0, undocumented: [] });
    for (const sg of subgroups) {
      const list = bySubgroup.get(sg.slug) || [];
      pages.push({
        slug: sg.slug,
        md: generateApiPageMarkdown(sg.slug, sg.title, '', list, position++),
        count: list.length,
        undocumented: list.filter((m) => m.undocumented).map((m) => m.name),
      });
    }
  } else {
    pages.push({
      slug: group.slug,
      md: generateApiPageMarkdown(group.slug, group.title, group.brief, merged, position++),
      count: merged.length,
      undocumented: merged.filter((m) => m.undocumented).map((m) => m.name),
    });
  }
}

function pageSelected(slug) {
  if (onlySlugs) return onlySlugs.includes(slug);
  if (skipSlugs.includes(slug)) return false;
  if (MANUAL_PAGES.includes(slug) && !includeManual) return false;
  return true;
}

if (!fs.existsSync(apiOutDir)) fs.mkdirSync(apiOutDir, { recursive: true });
let drift = 0;
for (const page of pages) {
  if (!pageSelected(page.slug)) {
    console.log('Skipped', page.slug, MANUAL_PAGES.includes(page.slug) ? '(hand-maintained page)' : '');
    continue;
  }
  const outPath = path.join(apiOutDir, `${page.slug}.md`);
  fs.writeFileSync(outPath, page.md, 'utf8');
  console.log('Wrote', outPath, `(${page.count} functions${page.undocumented.length ? `, ${page.undocumented.length} without a doc comment` : ''})`);
  if (page.undocumented.length) console.log('  no doc comment:', page.undocumented.join(', '));
  if (checkDir !== null) {
    const committedPath = path.join(checkDir, `${page.slug}.md`);
    const committed = fs.existsSync(committedPath) ? fs.readFileSync(committedPath, 'utf8').replace(/\r\n/g, '\n') : null;
    if (committed === null) {
      drift++;
      console.log(`DRIFT ${page.slug}.md: not present in ${checkDir}`);
    } else if (committed !== page.md) {
      drift++;
      console.log(`DRIFT ${page.slug}.md: differs from ${committedPath}`);
    }
  }
}
if (checkDir !== null) {
  console.log(drift === 0 ? 'Check: generated pages match ' + checkDir : `Check: ${drift} page(s) differ from ${checkDir}`);
  if (drift !== 0 && strictCheck) process.exitCode = 1;
}

// --- Application docs (from applications/*/main.c or similar)
const applicationsDir = path.join(repoRoot, 'applications');
if (writeApplications && fs.existsSync(applicationsDir) && fs.existsSync(applicationsOutDir)) {
  const appDirs = fs.readdirSync(applicationsDir, { withFileTypes: true }).filter((e) => e.isDirectory());
  const appConfig = [
    { slug: 'app_aes', title: 'AES utility', dir: 'aes', mainFile: 'aes_main.c' },
    { slug: 'app_base64', title: 'Base64 utility', dir: 'base64', mainFile: 'main.c' },
    { slug: 'app_cert', title: 'Cert utility', dir: 'cert', mainFile: 'main.c' },
    { slug: 'app_certificate', title: 'Certificate application', dir: 'certificate', mainFile: 'main.c' },
    { slug: 'app_certgen', title: 'Certgen utility', dir: 'certgen', mainFile: 'main.c' },
    { slug: 'app_dtls_psk_demo', title: 'DTLS PSK demo', dir: 'dtls_psk_demo', mainFile: 'main.c' },
    { slug: 'app_dtls_psk_test', title: 'DTLS PSK test', dir: 'dtls_psk_test', mainFile: 'main.c' },
    { slug: 'app_https_client', title: 'HTTPS client', dir: 'https_client', mainFile: 'main.c' },
    { slug: 'app_https_server', title: 'HTTPS server', dir: 'https_server', mainFile: 'main.c' },
    { slug: 'app_noxtls', title: 'NoxTLS CLI', dir: 'noxtls', mainFile: 'main.c' },
    { slug: 'app_pkc', title: 'PKC utility', dir: 'pkc', mainFile: 'main.c' },
    { slug: 'app_prime', title: 'Prime utility', dir: 'prime', mainFile: 'main.c' },
    { slug: 'app_sha', title: 'SHA utility', dir: 'sha', mainFile: 'main.c' },
    { slug: 'app_tls_test', title: 'TLS test', dir: 'tls_test', mainFile: 'main.c' },
  ];
  let appPos = 1;
  for (const app of appConfig) {
    const mainPath = path.join(applicationsDir, app.dir, app.mainFile);
    if (!fs.existsSync(mainPath)) continue;
    const content = fs.readFileSync(mainPath, 'utf8');
    const briefMatch = content.match(/@brief\s+([^\n*]+)/);
    const brief = briefMatch ? briefMatch[1].replace(/\s*\*\s*/g, ' ').trim() : '';
    const defgroupMatch = content.match(/@defgroup\s+\S+\s+([^\n*]+)/);
    const defgroupDesc = defgroupMatch ? defgroupMatch[1].replace(/\s*\*\s*/g, ' ').trim() : '';
    const desc = (brief || defgroupDesc || app.title).trim();
    const detailsMatch = content.match(/@details\s+([\s\S]*?)(?=@\w+| \*\/)/);
    let details = detailsMatch ? detailsMatch[1].replace(/\s*\*\s?/g, '\n').trim() : '';
    const exampleMatch = content.match(/@example\s+([\s\S]*?)(?=@\w+| \*\/)/);
    let exampleBlock = exampleMatch ? exampleMatch[1].replace(/\s*\*\s?/g, '\n').trim() : '';
    if (details) details = escapeMdxProse(details);
    if (exampleBlock) exampleBlock = escapeMdxProse(exampleBlock);
    const appDir = path.join(applicationsDir, app.dir);
    const readmePath = path.join(appDir, 'README.md');
    let readmeBody = '';
    if (fs.existsSync(readmePath)) {
      readmeBody = fs.readFileSync(readmePath, 'utf8');
      readmeBody = readmeBody.replace(/^\s*#\s+[^\n]+\n?/, '').trim();
    }
    let body = escapeMdxProse(desc);
    if (details) body += '\n\n' + details;
    if (readmeBody) body += '\n\n' + readmeBody;
    if (exampleBlock) body += '\n\n## Examples\n\n' + exampleBlock;
    const md = `---
sidebar_position: ${appPos}
title: "${app.title.replace(/"/g, '\\"')}"
---

# ${app.title}

${body}

`;
    const outPath = path.join(applicationsOutDir, `${app.slug}.md`);
    fs.writeFileSync(outPath, md, 'utf8');
    console.log('Wrote', outPath);
    appPos++;
  }
}

console.log('Done. API docs in', apiOutDir + (writeApplications ? '; applications in ' + applicationsOutDir : ''));
