#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check repository links, paths and Rust references in the Markdown guides.

Write a Rust reference as [`Type::method`](../crates/name/src/file.rs).
A link may list several items. Give tests a trailing () to distinguish
them from other items. Code spans and shell examples use root-relative
source paths. Installed files and generated build output are outside Git.
"""

import re
import sys
from functools import lru_cache
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
LINK = re.compile(r'\[([^\[\]]*)\]\(([^ )\n]+)\)|<(?:img|a)\s+[^>]*?(?:src|href)="([^"]+)"')
CODE = re.compile(r'`([^`\n]+)`')
PATH = re.compile(r'(?<![\w/.-])(?:crates|tools|packaging|testdata|docs|\.github)/[\w./-]*')
ITEM = re.compile(r'^\s*(?:pub(?:\(\w+\))?\s+)?(?:(?:async|unsafe|const)\s+)?'
                  r'(?:fn|struct|trait|enum|type|mod|const|static)\s+(\w+)', re.M)
TEST = re.compile(r'#\[test\]\s*(?:#\[[^\]]+\]\s*)*fn\s+(\w+)')


@lru_cache(maxsize=None)
def anchors(path):
    # GitHub keeps hyphens and underscores, and numbers repeated headings.
    seen = set()
    for title in re.findall(r'^#{1,6} (.+)$', path.read_text(), re.M):
        base = re.sub(r'[^\w -]', '', title.lower()).replace(' ', '-')
        name = base
        n = 0
        while name in seen:
            n += 1
            name = f'{base}-{n}'
        seen.add(name)
    return seen


@lru_cache(maxsize=None)
def source_text(path):
    return path.read_text()


def item_exists(path, ref):
    source = source_text(path)
    if ref.endswith('()'):
        return ref[:-2] in TEST.findall(source)
    owner, _, name = ref.rpartition('::')
    if owner and owner[0].islower() and not path.is_relative_to(ROOT / 'crates' / owner):
        return False
    if not owner or owner[0].islower():
        return name in ITEM.findall(source)
    # An impl may be in a different file from its type.
    blocks = re.findall(r'^impl (?:crate::)?' + re.escape(owner) + r'\b[^\n{]*\{(.*?)^\}', source, re.M | re.S)
    return any(name in ITEM.findall(block) for block in blocks)


def cargo_targets():
    # The workspace uses [package] and [[bin]] names, plus src/bin/*.rs.
    for manifest in (ROOT / 'crates').glob('*/Cargo.toml'):
        for section, name in re.findall(r'^\[(package|\[bin\])\]\s+name\s*=\s*"([^"]+)"',
                                        manifest.read_text(), re.M):
            yield ('-p' if section == 'package' else '--bin', name)
        for binary in manifest.parent.glob('src/bin/*.rs'):
            yield '--bin', binary.stem


def check(doc, text):
    linked = set()
    for match in LINK.finditer(text):
        label, target, html = match.groups()
        url = urlsplit(target or html)
        if url.scheme or url.netloc:
            continue
        path = (doc.parent / unquote(url.path)).resolve() if url.path else doc
        if not path.is_relative_to(ROOT) or not path.exists():
            yield match.start(), f'missing link target {target or html}'
        elif url.fragment and path.suffix == '.md' and unquote(url.fragment) not in anchors(path):
            yield match.start(), f'missing heading {target or html}'
        elif path.suffix == '.rs' and label:
            for code in CODE.finditer(label):
                linked.add(match.start(1) + code.start())
                ref = code[1]
                if not item_exists(path, ref):
                    yield match.start(), f'{ref} missing from {target}'

    targets = set(cargo_targets())
    for match in CODE.finditer(text):
        ref = match[1]
        if ref.startswith('cargo '):
            for flag, name in re.findall(r' (-p|--bin) ([\w-]+)', ref):
                if (flag, name) not in targets:
                    yield match.start(), f'unknown Cargo target {flag} {name}'
        if match.start() not in linked and re.fullmatch(r'\w+(?:::\w+)+|[a-z][a-z0-9_]*\(\)', ref):
            yield match.start(), f'link {ref} to its Rust source'
        if ref.endswith(('.rs', '.md', '.toml', '.lock')) or ref in ('NOTICE', 'LICENSE'):
            if not (ROOT / ref).is_file():
                yield match.start(), f'missing file {ref}'

    for match in PATH.finditer(text):
        ref = match[0].rstrip('.,')
        if not (ROOT / ref).exists():
            yield match.start(), f'missing path {ref}'


def main():
    errors = 0
    docs = sorted([*ROOT.glob('*.md'), *ROOT.glob('docs/**/*.md'), *ROOT.glob('.github/**/*.md')])
    for doc in docs:
        text = doc.read_text()
        for pos, error in check(doc, text):
            line = text.count('\n', 0, pos) + 1
            print(f'{doc.relative_to(ROOT)}:{line}: {error}', file=sys.stderr)
            errors += 1
    print(f'{len(docs)} documents, {errors} errors')
    return int(errors != 0)


if __name__ == '__main__':
    sys.exit(main())
