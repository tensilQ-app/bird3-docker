#!/usr/bin/env python3
"""Verify the exact native runtime and its non-executable source companion."""
import argparse
import hashlib
import importlib.util
import io
import json
from pathlib import Path, PurePosixPath
import posixpath
import subprocess
import tarfile

spec = importlib.util.spec_from_file_location('legal', Path(__file__).with_name('collect-licenses.py'))
legal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(legal)


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def verify(runtime, source, arch):
    for image in (runtime, source):
        if run('docker', 'image', 'inspect', '--format', '{{.Architecture}}', image) != arch:
            raise ValueError('Legal evidence architecture mismatch')
    runtime_labels = json.loads(run('docker', 'image', 'inspect', '--format', '{{json .Config.Labels}}', runtime))
    source_labels = json.loads(run('docker', 'image', 'inspect', '--format', '{{json .Config.Labels}}', source))
    for key in ('org.opencontainers.image.version', 'org.opencontainers.image.revision'):
        if not runtime_labels.get(key) or runtime_labels[key] != source_labels.get(key):
            raise ValueError('Runtime and source companion revision mismatch')
    container = run('docker', 'create', source, '/unused')
    hashes, sha512, documents, links = {}, {}, {}, {}
    try:
        process = subprocess.Popen(['docker', 'cp', container + ':/sources', '-'], stdout=subprocess.PIPE)
        with tarfile.open(fileobj=process.stdout, mode='r|*') as archive:
            for member in archive:
                full = legal.safe_path(member.name)
                if full.parts[0] != 'sources':
                    raise ValueError('Unexpected source companion root')
                name = str(PurePosixPath(*full.parts[1:]))
                if member.isfile():
                    data = archive.extractfile(member).read()
                    hashes[name] = hashlib.sha256(data).hexdigest()
                    sha512[name] = hashlib.sha512(data).hexdigest()
                    if name in {'SHA256SUMS.json', 'inventory.json', 'inventory/runtime-installed', 'bird3-docker/source.json'}:
                        documents[name] = data
                elif member.issym():
                    target = posixpath.normpath(posixpath.join(posixpath.dirname(name), member.linkname))
                    legal.safe_path(target)
                    links[name] = target
        process.stdout.close()
        if process.wait() != 0:
            raise ValueError('Could not read source companion')
    finally:
        subprocess.run(['docker', 'rm', '-f', container], check=True, stdout=subprocess.DEVNULL)
    for name, target in links.items():
        if target not in hashes:
            raise ValueError('Unresolved source companion symlink')
        hashes[name], sha512[name] = hashes[target], sha512[target]
    expected = json.loads(documents['SHA256SUMS.json'])
    if expected != {name: value for name, value in hashes.items() if name != 'SHA256SUMS.json'}:
        raise ValueError('Source companion content/checksum mismatch')
    inventory = json.loads(documents['inventory.json'])
    actual = run('docker', 'run', '--rm', '--entrypoint', 'cat', runtime, '/lib/apk/db/installed')
    if legal.inventory(actual) != inventory['packages']['runtime-installed']:
        raise ValueError('Corresponding source inventory differs from tested runtime')
    identities = {(p['origin'], p['commit']) for items in inventory['packages'].values() for p in items}
    if identities != {(r['origin'], r['commit']) for r in inventory['sources']}:
        raise ValueError('Missing Alpine source origin revision')
    for receipt in inventory['sources']:
        prefix = f"alpine/{receipt['origin']}/{receipt['commit']}/"
        if prefix + 'aports/APKBUILD' not in hashes:
            raise ValueError('Missing Alpine build recipe')
        for item in receipt['files']:
            paths = [prefix + folder + '/' + item['name'] for folder in ('aports', 'distfiles')]
            if not any(sha512.get(path) == item['sha512'] for path in paths):
                raise ValueError('Missing or corrupted Alpine corresponding source input')
    for name in ('Dockerfile', '.dockerignore', 'LICENSE', 'licenses/GPL-3',
                 'licenses/BIRD-BINARY-NOTICE', 'scripts/collect-licenses.py'):
        if 'bird3-docker/' + name not in hashes:
            raise ValueError('Source companion lacks a packaging/build input: ' + name)
    bird = json.loads(documents['bird3-docker/source.json'])
    if hashes['bird3-docker/bird.tar.gz'] != bird['sha256']:
        raise ValueError('BIRD corresponding source checksum mismatch')
    for name in ('GPL-2', 'GPL-3', 'LGPL-2.1', 'Apache-2.0', 'MIT', 'BSD-2-Clause', 'X11', 'Zlib', 'MPL-2.0', 'BIRD-BINARY-NOTICE'):
        run('docker', 'run', '--rm', '--entrypoint', 'test', runtime, '-s', '/usr/share/licenses/common/' + name)
    run('docker', 'run', '--rm', '--entrypoint', 'test', runtime, '-s', '/usr/share/licenses/bird3-docker/LICENSE')
    runtime_notices = json.loads(run('docker', 'run', '--rm', '--entrypoint', 'cat', runtime,
                                   '/usr/share/licenses/dependencies/inventory.json'))
    if runtime_notices != inventory:
        raise ValueError('Runtime notice inventory differs from source companion')
    packed = subprocess.check_output(['docker', 'run', '--rm', '--entrypoint', 'cat', runtime,
                                      '/usr/share/licenses/dependencies/notices.tar.gz'])
    notice_hashes = {}
    with tarfile.open(fileobj=io.BytesIO(packed), mode='r:gz') as archive:
        for member in archive:
            name = str(PurePosixPath(member.name))
            if member.isfile():
                notice_hashes[name] = hashlib.sha256(archive.extractfile(member).read()).hexdigest()
            elif member.issym():
                target = posixpath.normpath(posixpath.join(posixpath.dirname(name), member.linkname))
                legal.safe_path(target)
                notice_hashes[name] = hashes['notices/' + target]
    if notice_hashes != {name.removeprefix('notices/'): value for name, value in hashes.items() if name.startswith('notices/')}:
        raise ValueError('Original runtime license notices differ from source companion')
    print(f'PASS: linux/{arch} license notices, all runtime/base Alpine sources, checksums and build recipes')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('runtime')
    parser.add_argument('source')
    parser.add_argument('arch', choices=['amd64', 'arm64'])
    args = parser.parse_args()
    verify(args.runtime, args.source, args.arch)
