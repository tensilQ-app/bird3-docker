#!/usr/bin/env python3
"""Preserve runtime/base notices and exact Alpine build inputs in a source companion."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import tarfile
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

APORTS = 'https://gitlab.alpinelinux.org/api/v4/projects/alpine%2Faports/repository/archive.tar.gz'
NOTICE = re.compile(r'^(?:licen[sc]e|copying|copyright|notice|authors|patents|unlicense)(?:[._-].*)?$', re.I)
SOURCE_SUFFIXES = {'.c', '.h', '.cc', '.cpp', '.hpp', '.s', '.sh', '.py', '.pl', '.awk', '.rs', '.js'}
# Package declarations observed and reviewed for this runtime. New declarations require review.
LICENSES = {'GPL-2.0-only', 'GPL-2.0-or-later', 'GPL-3.0-or-later', 'MIT', 'X11', 'Zlib',
            'Apache-2.0', 'MPL-2.0 AND MIT', 'MIT AND BSD-2-Clause AND GPL-2.0-or-later',
            'LGPL-2.1-or-later BSD-2-Clause', 'LGPL-2.1-or-later AND BSD-2-Clause'}


def digest(path, algorithm='sha256'):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, algorithm).hexdigest()


def safe_path(name):
    path = PurePosixPath(name)
    if path.is_absolute() or '..' in path.parts or not path.parts:
        raise ValueError('Unsafe source archive path: ' + name)
    return path


def write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)


def request(url):
    for attempt in range(3):
        try:
            return urlopen(Request(url, headers={'User-Agent': 'bird3-docker-license-collector'}), timeout=90)
        except HTTPError as error:
            if attempt == 2 or error.code not in {429, 500, 502, 503, 504}:
                raise
        except (URLError, TimeoutError):
            if attempt == 2:
                raise


def inventory(text):
    packages = []
    for block in text.strip().split('\n\n'):
        item = {line[0]: line[2:] for line in block.splitlines() if len(line) > 1 and line[1] == ':'}
        if not {'P', 'V', 'L', 'o', 'c'} <= item.keys():
            raise ValueError('Incomplete Alpine source identity')
        if not re.fullmatch('[0-9a-f]{40}', item['c']) or not re.fullmatch('[a-zA-Z0-9_.+-]+', item['o']):
            raise ValueError('Invalid Alpine source identity')
        if item['L'] not in LICENSES:
            raise ValueError(f"Review new Alpine license declaration: {item['P']} {item['L']}")
        packages.append(dict(zip(('name', 'version', 'license', 'origin', 'commit'), (item[k] for k in 'PVLoc'))))
    return packages


def checksums(recipe):
    match = re.search(r'^sha512sums\s*=\s*"([^"]*)"', recipe, re.M)
    if not match:
        if re.search(r'^\s*source\s*=', recipe, re.M):
            raise ValueError('Alpine sources lack literal SHA-512 checksums')
        return {}
    result = {}
    for line in match[1].strip().splitlines():
        pair = re.fullmatch(r'([0-9a-f]{128})\s+(\S+)', line.strip())
        if not pair or pair[2] in result:
            raise ValueError('Invalid Alpine source checksum list')
        safe_path(pair[2])
        result[pair[2]] = pair[1]
    return result


def unpack_recipe(raw, origin, commit, output, repository='main'):
    """Only material inside the requested pinned recipe directory is accepted."""
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as archive:
        links = []
        for member in archive:
            full = safe_path(member.name)
            if not full.parts[0].startswith('aports-' + commit + '-'):
                raise ValueError('Alpine archive revision mismatch')
            relative = PurePosixPath(*full.parts[1:])
            prefix = PurePosixPath(repository) / origin
            if relative == prefix or relative == PurePosixPath(repository) or relative == PurePosixPath('.'):
                continue
            if not relative.is_relative_to(prefix):
                raise ValueError('Unexpected file outside pinned Alpine recipe')
            path = output / relative.relative_to(prefix)
            if member.isfile():
                write(path, archive.extractfile(member).read())
                path.chmod(member.mode & 0o777)
            elif member.issym():
                links.append((path, member.linkname))
            elif not member.isdir():
                raise ValueError('Unsupported Alpine recipe archive entry')
        for path, target in links:
            resolved = (path.parent / target).resolve()
            if PurePosixPath(target).is_absolute() or not resolved.is_relative_to(output.resolve()) or not resolved.is_file():
                raise ValueError('Unsafe or incomplete Alpine recipe symlink')
            path.parent.mkdir(parents=True, exist_ok=True)
            path.symlink_to(target)
    if not (output / 'APKBUILD').is_file():
        raise ValueError('Pinned Alpine recipe is missing')


def leading_notice(data, suffix):
    """Retain complete original leading comment blocks, never a rewritten attribution."""
    rest = data
    prefix = b''
    if rest.startswith(b'#!'):
        first, _, rest = rest.partition(b'\n')
        prefix += first + b'\n'
    while rest:
        match = re.match(rb'\s*(?:/\*.*?\*/|//[^\n]*(?:\n|$))', rest, re.S)
        if match is None and suffix in {'.sh', '.py', '.pl', '.awk'}:
            match = re.match(rb'\s*\#[^\n]*(?:\n|$)', rest)
        if match is None:
            break
        prefix += match[0]
        rest = rest[match.end():]
    if b'copyright' in prefix.lower() or b'SPDX-License-Identifier:' in prefix:
        return prefix
    return b''


def copy_notices(archive_path, output):
    if not tarfile.is_tarfile(archive_path):
        return 0
    count, embedded = 0, {}
    with tarfile.open(archive_path) as archive:
        for member in archive:
            if not member.isfile():
                continue
            path = safe_path(member.name)
            # Some projects put the grant in their root README or public header (zlib).
            root_readme = len(path.parts) <= 2 and path.name.lower().startswith('readme')
            if NOTICE.fullmatch(path.name) or root_readme or path.name == 'zlib.h':
                write(output / path, archive.extractfile(member).read())
                count += 1
            elif path.suffix.lower() in SOURCE_SUFFIXES:
                header = leading_notice(archive.extractfile(member).read(), path.suffix.lower())
                if header:
                    key = hashlib.sha256(header).hexdigest()
                    write(output / 'embedded-notices' / (key + '.txt'), header)
                    embedded[str(path)] = key
    if embedded:
        write(output / 'embedded-notices.json', (json.dumps(embedded, indent=2) + '\n').encode())
    return count


def collect_origin(identity, sources, notices):
    origin, commit = identity
    destination = sources / 'alpine' / origin / commit
    recipe_dir = destination / 'aports'
    for repository in ('main', 'community'):
        url = APORTS + '?' + urlencode({'sha': commit, 'path': repository + '/' + origin})
        try:
            with request(url) as response:
                raw = response.read()
            break
        except HTTPError as error:
            if error.code != 404:
                raise
    else:
        raise ValueError(f'Official Alpine recipe not found: {origin}@{commit}')
    unpack_recipe(raw, origin, commit, recipe_dir, repository)
    notice_dir = notices / 'alpine' / origin / commit
    # Preserve all original recipe/configuration/script notices, including inline grants.
    shutil.copytree(recipe_dir, notice_dir / 'aports', symlinks=True)
    receipts = []
    for name, expected in checksums((recipe_dir / 'APKBUILD').read_text()).items():
        path = recipe_dir / name
        location = 'aports/' + name
        if not path.is_file():
            path = destination / 'distfiles' / name
            for branch in ('v3.24', 'edge'):
                location = f'https://distfiles.alpinelinux.org/distfiles/{branch}/{quote(name)}'
                try:
                    with request(location) as response:
                        path.parent.mkdir(parents=True, exist_ok=True)
                        with path.open('wb') as stream:
                            shutil.copyfileobj(response, stream)
                    break
                except HTTPError as error:
                    if error.code != 404:
                        raise
            else:
                raise ValueError('Official Alpine distfile unavailable: ' + name)
        if digest(path, 'sha512') != expected:
            raise ValueError('Alpine source checksum mismatch: ' + origin + '/' + name)
        copy_notices(path, notice_dir / 'distfiles' / name)
        # Single-file upstream sources also carry grants/copyright in their headers.
        if path.parent.name == 'distfiles' and not tarfile.is_tarfile(path):
            write(notice_dir / 'distfiles' / name, path.read_bytes())
        receipts.append({'name': name, 'sha512': expected, 'source': location})
    print(f'Collected {origin}@{commit}: {len(receipts)} checksum-verified inputs', flush=True)
    return {'origin': origin, 'commit': commit, 'recipe_url': url,
            'recipe_archive_sha256': hashlib.sha256(raw).hexdigest(), 'files': receipts}


def collect(input_dir, output, bird=None):
    sources, notices = output / 'sources', output / 'notices'
    records = {name: inventory((input_dir / name).read_text()) for name in ('base-installed', 'runtime-installed')}
    identities = sorted({(p['origin'], p['commit']) for packages in records.values() for p in packages})
    with ThreadPoolExecutor(max_workers=4) as pool:
        receipts = list(pool.map(lambda identity: collect_origin(identity, sources, notices), identities))
    if bird is not None:
        copy_notices(bird, notices / 'bird-source')
    shutil.copytree(input_dir, sources / 'inventory')
    manifest = {'schema': 1, 'packages': records, 'sources': receipts,
                'notice_policy': 'Original recipe directories, upstream license/notice files, root READMEs and zlib headers; no invented copyright attribution.'}
    write(sources / 'inventory.json', (json.dumps(manifest, indent=2) + '\n').encode())
    write(notices / 'inventory.json', (json.dumps(manifest, indent=2) + '\n').encode())
    print(f'Collected notices and exact source inputs for {len(identities)} Alpine origin revisions.')


def seal(directory):
    entries = {str(p.relative_to(directory)): digest(p) for p in sorted(directory.rglob('*')) if p.is_file() and p.name != 'SHA256SUMS.json'}
    write(directory / 'SHA256SUMS.json', (json.dumps(entries, indent=2) + '\n').encode())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=['collect', 'seal'])
    parser.add_argument('directory', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--bird', type=Path)
    args = parser.parse_args()
    if args.command == 'seal':
        seal(args.directory)
    else:
        if args.output is None:
            parser.error('collect requires --output')
        collect(args.directory, args.output, args.bird)


if __name__ == '__main__':
    main()
