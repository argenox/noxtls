#!/usr/bin/env python3
"""Style gate for the NoxTLS documentation sources.

Usage:
    python3 scripts/check_docs_style.py [path ...]

With no arguments it checks docs/docs (the current, unversioned docs). Each path may be a Markdown file
or a directory, which is searched for *.md and *.mdx. Directories named versioned_docs and node_modules
are never entered.

Reported, as file:line:column, outside fenced code blocks:
  em-dash       U+2014, and U+2015 (horizontal bar)
  en-dash       U+2013 used as a separator (next to a space or at either end of a line); a range such as
                1(U+2013)4 is accepted
  curly-quote   U+2018, U+2019, U+201C, U+201D
  arrow         arrow glyphs (U+2190 to U+21FF, U+27F0 to U+27FF, U+2900 to U+297F, U+2794 to U+27BE)
  bare-lt       a "<" in prose that does not open a known HTML tag; MDX parses it as JSX and fails
  bare-brace    a "{" or "}" in prose; MDX parses it as an expression (a heading id such as {#name} is fine)

The last two are not checked inside `code spans`. Exit status is 1 when anything is reported, else 0.
"""

import os
import re
import sys

SKIP_DIRS = {"versioned_docs", "node_modules", ".docusaurus", "build"}

# Tags that are valid in both CommonMark and MDX when they are closed properly.
HTML_TAGS = {
    "a", "abbr", "b", "blockquote", "br", "code", "dd", "del", "details", "div", "dl", "dt", "em", "h1",
    "h2", "h3", "h4", "h5", "h6", "hr", "i", "img", "ins", "kbd", "li", "mark", "ol", "p", "pre", "s",
    "small", "span", "strong", "sub", "summary", "sup", "table", "tbody", "td", "tfoot", "th", "thead",
    "tr", "u", "ul",
}

CHAR_RULES = [
    ("em-dash", re.compile("[\u2014\u2015]"), "em dash; rewrite the sentence or use a colon or comma"),
    ("en-dash", re.compile("(?:(?<=\\s)|^)\u2013|\u2013(?=\\s|$)"), "en dash used as a separator"),
    ("curly-quote", re.compile("[\u2018\u2019\u201c\u201d]"), "curly quote; use a straight quote"),
    ("arrow", re.compile("[\u2190-\u21ff\u27f0-\u27ff\u2900-\u297f\u2794-\u27be]"),
     "arrow glyph; use words such as 'to' or 'then'"),
]

FENCE_RE = re.compile(r"^\s{0,3}(?:>\s*)*(`{3,}|~{3,})")
CODE_SPAN_RE = re.compile(r"(`+)(?:(?!\1).)+?\1(?!`)")
TAG_RE = re.compile(r"</?([A-Za-z][A-Za-z0-9]*)(?=[\s/>])")
HEADING_ID_RE = re.compile(r"\{#[A-Za-z0-9_.:-]+\}\s*$")
# MDX comment form, valid in .mdx and harmless to this check.
MDX_COMMENT_RE = re.compile(r"\{/\*.*?\*/\}")


def blank(match):
    return " " * len(match.group(0))


def check_file(path):
    findings = []
    try:
        with open(path, encoding="utf-8") as handle:
            lines = handle.read().split("\n")
    except UnicodeDecodeError as exc:
        return [(1, 1, "encoding", "file is not valid UTF-8: %s" % exc)]

    fence = None  # (character, length) of the open fence
    in_front_matter = bool(lines) and lines[0].strip() == "---"
    is_mdx = path.lower().endswith(".mdx")
    in_jsx_block = False

    for number, raw in enumerate(lines, 1):
        line = raw.rstrip("\r")

        if in_front_matter:
            if number > 1 and line.strip() == "---":
                in_front_matter = False
            else:
                for name, regex, message in CHAR_RULES:
                    for match in regex.finditer(line):
                        findings.append((number, match.start() + 1, name, message))
            continue

        fence_match = FENCE_RE.match(line)
        if fence_match:
            marker = fence_match.group(1)
            if fence is None:
                fence = (marker[0], len(marker))
                continue
            if marker[0] == fence[0] and len(marker) >= fence[1] and line.strip(" >") == marker:
                fence = None
                continue
        if fence is not None:
            continue

        if is_mdx:
            stripped = line.strip()
            if not in_jsx_block and re.match(r"^<[A-Z][A-Za-z0-9]*\b", stripped):
                if not stripped.endswith("/>") and not re.search(r"</[A-Z][A-Za-z0-9]*>\s*$", stripped):
                    in_jsx_block = True
                continue
            if in_jsx_block:
                if stripped.endswith("/>") or re.search(r"</[A-Z][A-Za-z0-9]*>\s*$", stripped):
                    in_jsx_block = False
                continue

        for name, regex, message in CHAR_RULES:
            for match in regex.finditer(line):
                findings.append((number, match.start() + 1, name, message))

        prose = CODE_SPAN_RE.sub(blank, line)

        for match in re.finditer("<", prose):
            pos = match.start()
            rest = prose[pos:]
            tag = TAG_RE.match(rest)
            if tag and (tag.group(1).lower() in HTML_TAGS or (is_mdx and tag.group(1)[0].isupper())):
                continue
            findings.append((number, pos + 1, "bare-lt",
                             "bare '<' in prose; write &lt; or put the text in a code span"))

        braces = MDX_COMMENT_RE.sub(blank, prose)
        if braces.lstrip().startswith("#"):
            braces = HEADING_ID_RE.sub(blank, braces)
        if not (is_mdx and re.match(r"^\s*(import|export)\s", braces)):
            for match in re.finditer(r"[{}]", braces):
                findings.append((number, match.start() + 1, "bare-brace",
                                 "bare '%s' in prose; write &#123; / &#125; or use a code span" % match.group(0)))

    return findings


def collect(paths):
    files = []
    for path in paths:
        if os.path.isfile(path):
            files.append(path)
            continue
        if not os.path.isdir(path):
            print("check_docs_style: no such file or directory: %s" % path, file=sys.stderr)
            sys.exit(2)
        for root, dirs, names in os.walk(path):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for name in sorted(names):
                if name.lower().endswith((".md", ".mdx")):
                    files.append(os.path.join(root, name))
    return files


def main(argv):
    if any(arg in ("-h", "--help") for arg in argv):
        print(__doc__)
        return 0
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    paths = argv or [os.path.join(repo_root, "docs", "docs")]
    files = collect(paths)

    out = sys.stdout
    if hasattr(out, "reconfigure"):
        out.reconfigure(errors="backslashreplace")

    total = 0
    bad_files = 0
    for path in files:
        findings = check_file(path)
        if findings:
            bad_files += 1
        try:
            shown = os.path.relpath(path)
        except ValueError:  # different drive on Windows
            shown = path
        if shown.startswith(".."):
            shown = path
        shown = shown.replace("\\", "/")
        for line, column, name, message in findings:
            total += 1
            print("%s:%d:%d: %s: %s" % (shown, line, column, name, message))

    if total:
        print("check_docs_style: %d problem(s) in %d of %d file(s)" % (total, bad_files, len(files)))
        return 1
    print("check_docs_style: %d file(s) clean" % len(files))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
