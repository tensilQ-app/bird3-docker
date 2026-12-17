#!/usr/bin/env python3
"""Bind image revisions to factual release notes and same-database CVE comparisons."""
import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import urllib.error

REPO = 'tensilQ-app/bird3-docker'
IMAGE = 'ghcr.io/tensilq-app/bird3'
MARKER = '<!-- bird3-docker:managed-image-release -->'
PLATFORMS = ('amd64', 'arm64')
TRIVY = 'aquasec/trivy:0.76.1'
VERSION_LABEL = 'org.opencontainers.image.version'
BIRD_LABEL = 'cz.nic.bird.version'
REVISION_LABEL = 'org.opencontainers.image.revision'
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('state', ROOT / 'scripts/rebuild-state.py')
state = importlib.util.module_from_spec(spec)
spec.loader.exec_module(state)
spec_gate = importlib.util.spec_from_file_location('security_gate', ROOT / 'scripts/security-gate.py')
security_gate = importlib.util.module_from_spec(spec_gate)
spec_gate.loader.exec_module(security_gate)


def command(*args, capture=False):
    if capture:
        return subprocess.check_output(args, text=True).strip()
    subprocess.run(args, check=True)


def save(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def load(path):
    return json.loads(Path(path).read_text())


def runtime_manifests(index):
    result = {}
    for arch in PLATFORMS:
        matches = [m for m in index.get('manifests', [])
                   if m.get('platform', {}).get('os') == 'linux'
                   and m['platform'].get('architecture') == arch]
        if len(matches) != 1:
            raise ValueError(f'Expected exactly one linux/{arch} image')
        result[arch] = matches[0]['digest']
    return result


def baseline_tag(source):
    version = source['version']
    if version == source['latest']:
        return '3'
    if version == source['minor_latest']:
        return version.rsplit('.', 1)[0]
    return version


def read_baseline(registry, tag):
    try:
        index, digest = registry.index(tag)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise
    images = {}
    for arch, manifest_digest in runtime_manifests(index).items():
        manifest, actual = registry.get('manifests', manifest_digest)
        if 'sha256:' + actual != manifest_digest:
            raise ValueError('Baseline manifest digest mismatch')
        config, actual = registry.get('blobs', manifest['config']['digest'])
        if 'sha256:' + actual != manifest['config']['digest'] or config['architecture'] != arch:
            raise ValueError('Baseline config digest or architecture mismatch')
        images[arch] = {'digest': manifest_digest, 'labels': config['config'].get('Labels') or {}}
    return {'image': IMAGE + '@sha256:' + digest, 'alias': tag, 'platforms': images}


def prepare(source, env, registry):
    version = source['version']
    if not re.fullmatch(r'3\.\d+\.\d+', version):
        raise ValueError('Expected stable BIRD 3 version')
    number, attempt, run_id = (env[k] for k in ('GITHUB_RUN_NUMBER', 'GITHUB_RUN_ATTEMPT', 'GITHUB_RUN_ID'))
    if not all(re.fullmatch(r'[1-9]\d*', v) for v in (number, attempt, run_id)) or not re.fullmatch(r'[a-f0-9]{40}', env['GITHUB_SHA']):
        raise ValueError('Invalid build identity')
    # This is emitted by the source job once, so partial retries keep the same identity.
    return {'schema': 1, 'image_version': f'{version}-r{number}.{attempt}', 'source': source,
            'revision': env['GITHUB_SHA'], 'created': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
            'run_url': f'https://github.com/{REPO}/actions/runs/{run_id}',
            'baseline': read_baseline(registry, baseline_tag(source))}


def inspect_image(image, arch, build):
    config = json.loads(command('docker', 'image', 'inspect', image, capture=True))[0]
    labels = config['Config'].get('Labels') or {}
    expected = {VERSION_LABEL: build['image_version'], BIRD_LABEL: build['source']['version'],
                REVISION_LABEL: build['revision'], 'cz.nic.bird.source.commit': build['source']['commit'],
                'cz.nic.bird.source.sha256': build['source']['sha256']}
    if config['Architecture'] != arch or any(labels.get(k) != v for k, v in expected.items()):
        raise ValueError('Tested image release metadata mismatch')
    return labels


def summarize_report(report):
    os_info = report.get('Metadata', {}).get('OS', {})
    if os_info.get('Family') != 'alpine' or not str(os_info.get('Name', '')).startswith('3.24.'):
        raise ValueError('Expected Alpine 3.24 scan evidence')
    results = report.get('Results')
    if not isinstance(results, list):
        raise ValueError('Missing Trivy results')
    packages, findings = {}, {}
    for result in results:
        if result.get('Type') == 'alpine':
            for item in result.get('Packages') or []:
                packages[item['Name']] = item['Version']
        # A CVE still present in any other component is not globally resolved.
        for item in result.get('Vulnerabilities') or []:
            key = (item['PkgName'], item['VulnerabilityID'])
            findings[key] = {'package': key[0], 'id': key[1], 'severity': item['Severity'],
                             'installed': item['InstalledVersion'], 'fixed': item.get('FixedVersion', '')}
    if not packages:
        raise ValueError('Trivy did not inventory Alpine packages')
    return {'alpine': os_info['Name'], 'packages': packages,
            'findings': [findings[k] for k in sorted(findings)]}


def removed_globally(platforms):
    # A CVE is publicized only if absent from every new architecture, even in another component.
    current_ids = {f['id'] for report in platforms.values() for f in report['current']['findings']}
    removed = {}
    for arch, report in sorted(platforms.items()):
        if report['previous'] is None:
            continue
        for finding in report['previous']['findings']:
            if finding['id'] not in current_ids:
                key = (finding['package'], finding['id'])
                removed.setdefault(key, set()).add(arch)
    return [{'package': package, 'id': cve, 'previous_architectures': sorted(arches)}
            for (package, cve), arches in sorted(removed.items())]


def safe_comparison(platforms):
    resolved = removed_globally(platforms)
    safe = {}
    for arch, report in platforms.items():
        safe[arch] = {k: report[k] for k in ('architecture', 'image_version', 'database_sha256', 'trivy')}
        for key in ('current', 'previous'):
            value = report[key]
            safe[arch][key] = None if value is None else {k: value[k] for k in ('alpine', 'packages')}
    return {'platforms': safe, 'resolved_cves': resolved}


def database_digest():
    # The cache is owned by the scanner container; hash it there without widening permissions.
    result = command('docker', 'run', '--rm', '-v', str(Path.cwd()) + ':/work',
                     '--entrypoint', 'sha256sum', TRIVY,
                     '/work/.release-comparison/cache/db/trivy.db', capture=True).split()[0]
    if not re.fullmatch(r'[a-f0-9]{64}', result):
        raise ValueError('Invalid vulnerability database fingerprint')
    return result


def scan_comparison(build, reports):
    for arch in PLATFORMS:
        image = 'bird3-notes:' + arch
        inspect_image(image, arch, build)
        directory = reports / f'reports-{arch}'
        runtime = (directory / 'runtime-test.txt').read_text()
        if f'PASS: linux/{arch} BIRD {build["source"]["version"]} ' not in runtime:
            raise ValueError('Native runtime verification evidence is missing')
        security_gate.verify_receipt(directory / 'trivy.json', directory / 'security-gate.json', arch)
        if f'PASS: linux/{arch} license notices' not in (directory / 'legal-test.txt').read_text():
            raise ValueError('Native corresponding-source verification evidence is missing')
    cache = Path('.release-comparison')
    cache.mkdir(exist_ok=True)
    base = ['docker', 'run', '--rm', '-v', '/var/run/docker.sock:/var/run/docker.sock',
            '-v', str(Path.cwd()) + ':/work', TRIVY, 'image', '--cache-dir', '/work/.release-comparison/cache',
            '--image-src', 'docker', '--scanners', 'vuln']
    command(*base, '--download-db-only')
    before = database_digest()
    platforms, blocked = {}, []
    for arch in PLATFORMS:
        image = 'bird3-notes:' + arch
        current_file = f'candidate-{arch}.json'
        command(*base, '--skip-db-update', '--list-all-pkgs', '--format', 'json',
                '--output', '/work/.release-comparison/' + current_file, image)
        current = summarize_report(load(cache / current_file))
        previous = None
        if build['baseline']:
            ref = IMAGE + '@' + build['baseline']['platforms'][arch]['digest']
            command('docker', 'pull', '--platform', 'linux/' + arch, ref)
            previous_file = f'previous-{arch}.json'
            command(*base, '--skip-db-update', '--list-all-pkgs', '--format', 'json',
                    '--output', '/work/.release-comparison/' + previous_file, ref)
            previous = summarize_report(load(cache / previous_file))
        # Apply target-architecture fix availability to the same fresh DB comparison.
        gate_path = Path(f'notes-gate-{arch}.json')
        gate_path.write_bytes((cache / current_file).read_bytes())
        receipt = security_gate.evaluate(load(gate_path), arch)
        receipt['report_sha256'] = hashlib.sha256(gate_path.read_bytes()).hexdigest()
        save(f'notes-policy-{arch}.json', receipt)
        if receipt['status'] != 'pass':
            blocked.append(arch)
        platforms[arch] = {'architecture': arch, 'image_version': build['image_version'],
                           'database_sha256': before, 'trivy': TRIVY, 'current': current, 'previous': previous}
    after = database_digest()
    if before != after:
        raise ValueError('Trivy database changed during comparison')
    if blocked:
        for arch in blocked:
            print(f'::error::RELEASE_NOTES_SECURITY_BLOCK {arch}', flush=True)
        raise ValueError('Installable HIGH/CRITICAL fixes are absent from the comparison candidates')
    # Only sanitized metadata leaves this runner. Raw scans stay temporary and are not release assets.
    save('comparison.json', safe_comparison(platforms))


def archive_manifests(path):
    """OCI archives may wrap their native index; compare all preserved leaf manifests."""
    with tarfile.open(path, 'r:*') as archive:
        def read(name):
            member = archive.getmember(name)
            if member.size > 2 * 1024 * 1024:
                raise ValueError('Oversized OCI metadata')
            return archive.extractfile(member).read()
        leaves = set()
        def walk(index):
            for item in index['manifests']:
                digest = item['digest']
                if not re.fullmatch(r'sha256:[a-f0-9]{64}', digest):
                    raise ValueError('Unsupported OCI digest')
                raw = read('blobs/sha256/' + digest.split(':')[1])
                if 'sha256:' + hashlib.sha256(raw).hexdigest() != digest:
                    raise ValueError('OCI metadata digest mismatch')
                value = json.loads(raw)
                if 'manifests' in value:
                    walk(value)
                else:
                    leaves.add(digest)
        walk(json.loads(read('index.json')))
        return leaves


def check_revision(registry, build, images):
    try:
        index, _ = registry.index(build['image_version'])
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return
        raise
    expected = set().union(*(archive_manifests(images / f'image-{a}/image.tar') for a in PLATFORMS))
    if {m['digest'] for m in index['manifests']} != expected:
        raise ValueError('Existing immutable revision differs from the tested OCI archives')


def code(value):
    return '`' + str(value).replace('`', '').replace('|', '\\|').replace('\n', ' ') + '`'


def package_changes(before, after):
    return [(name, before.get(name, 'absent'), after.get(name, 'absent'))
            for name in sorted(before.keys() | after.keys()) if before.get(name) != after.get(name)]


def check_source_revision(registry, build, images):
    try:
        index, _ = registry.index('sources-' + build['image_version'])
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return
        raise
    expected = set().union(*(archive_manifests(images / f'image-{a}/sources.tar') for a in PLATFORMS))
    if {m['digest'] for m in index['manifests']} != expected:
        raise ValueError('Source revision already exists with different content')


def body(metadata):
    version, tag = metadata['source']['version'], metadata['image_version']
    lines = [MARKER, '', '## Image', '', f'- Image: {code(IMAGE + ":" + tag)}',
             f'- BIRD: {code(version)}', f'- Digest: {code(metadata["digest"])}',
             '- Platforms: `linux/amd64`, `linux/arm64`',
             f'- [Build and test results]({metadata["run_url"]})', '', '## Changes', '']
    baseline = metadata['baseline']
    if baseline:
        lines += [f'Compared with {code(baseline["image"])}.', '']
        old_labels = baseline['platforms']['amd64']['labels']
        old_version = old_labels.get(BIRD_LABEL, old_labels.get(VERSION_LABEL, 'unknown'))
        if old_version != version:
            lines += [f'- BIRD: {code(old_version)} → {code(version)}.']
            old_source = old_labels.get('cz.nic.bird.source.commit', '')
            if re.fullmatch(r'[a-f0-9]{40}', old_source):
                lines += [f'- [Official upstream source changes](https://github.com/CZ-NIC/bird/compare/{old_source}...{metadata["source"]["commit"]}).']
        old_revision = old_labels.get(REVISION_LABEL, '')
        if old_revision != metadata['revision']:
            if re.fullmatch(r'[a-f0-9]{40}', old_revision):
                lines += [f'- [Packaging changes](https://github.com/{REPO}/compare/{old_revision}...{metadata["revision"]}).']
            else:
                lines += [f'- [Packaging revision](https://github.com/{REPO}/commit/{metadata["revision"]}); the previous image has no packaging revision label.']
    else:
        lines += ['No previous image is available for comparison. This is the first published build for this release line.']
    changes = []
    for arch, report in sorted(metadata['platforms'].items()):
        current, previous = report['current'], report['previous']
        if previous:
            if current['alpine'] != previous['alpine']:
                lines += [f'- Alpine ({arch}): {code(previous["alpine"])} → {code(current["alpine"])}.']
            changes += [(arch, *entry) for entry in package_changes(previous['packages'], current['packages'])]
    if changes:
        lines += ['', '### Alpine runtime package versions', '', '| Architecture | Package | Previous | New |', '| --- | --- | --- | --- |']
        lines += ['| ' + ' | '.join(code(v) for v in row) + ' |' for row in changes]
    elif baseline:
        lines += ['', 'No runtime APK package version changes were detected.']
    lines += ['', '## Vulnerabilities', '', 'Previous and new images are compared using the same fresh Trivy database snapshot for each architecture.'] if baseline else ['', '## Vulnerabilities', '', 'The new image was scanned; there is no previous-image baseline, so no fixed-CVE comparison is claimed.']
    removed = metadata.get('resolved_cves', [])
    if removed:
        lines += ['', '### No longer detected on either architecture', '',
                  '| Vulnerability | Component | Previously detected on |', '| --- | --- | --- |']
        lines += [f'| {code(item["id"])} | {code(item["package"])} | {", ".join(item["previous_architectures"])} |' for item in removed]
    elif baseline:
        lines += ['', 'No fully resolved CVEs are listed for this comparison.']
    lines += ['', '## Verification', '', '- Native BIRD startup, configuration, IPv4/IPv6 routes, Unix socket, birdc and graceful shutdown passed on both platforms.',
              '- HIGH/CRITICAL findings block publication when a corrected package is available in the verified official Alpine repository for the affected architecture.',
              '- Anonymous downloads of both architectures were verified.',
              '- SPDX SBOM and BuildKit provenance are attached to the OCI index.',
              '- Release metadata includes changed package versions, database fingerprints and fully resolved CVEs. Remaining or newly detected vulnerability lists are not included in release notes or assets. A successful scan is not a guarantee of absence of vulnerabilities.']
    if metadata.get('source_companion'):
        lines += ['', '## Licenses and corresponding source', '', 'Original third-party notices are included in the runtime image. Exact Alpine source inputs, patches and build recipes, including inherited base-layer versions, are available in the non-executable source companion:', '', '`' + metadata['source_companion']['image'] + '`', '', 'See the repository README for extraction instructions.']
    return '\n'.join(lines).rstrip() + '\n'


def public_metadata(metadata):
    # Publish changed component versions only, not an inventory of unchanged components.
    public = {key: metadata[key] for key in ('schema', 'image_version', 'source', 'revision', 'created', 'run_url', 'digest', 'resolved_cves', 'source_companion') if key in metadata}
    public['previous_image'] = metadata['baseline']['image'] if metadata['baseline'] else None
    public['platforms'] = {}
    for arch, report in metadata['platforms'].items():
        previous = report['previous']
        public['platforms'][arch] = {
            'manifest': report['manifest'], 'database_sha256': report['database_sha256'], 'trivy': report['trivy'],
            'alpine': report['current']['alpine'],
            'package_changes': package_changes(previous['packages'], report['current']['packages']) if previous else [],
        }
    return public


def render(build, reports, registry, images):
    index, digest = registry.index(build['image_version'])
    manifests = runtime_manifests(index)
    expected = set().union(*(archive_manifests(images / f'image-{a}/image.tar') for a in PLATFORMS))
    if {m['digest'] for m in index['manifests']} != expected:
        raise ValueError('Published index differs from tested OCI archives')
    comparison = load('comparison.json')
    platforms = comparison['platforms']
    if set(platforms) != set(PLATFORMS):
        raise ValueError('Incomplete release comparison')
    for arch in PLATFORMS:
        report = platforms[arch]
        if report['architecture'] != arch or report['image_version'] != build['image_version']:
            raise ValueError('Architecture release evidence mismatch')
        if any('findings' in (report.get(key) or {}) for key in ('current', 'previous')):
            raise ValueError('Unredacted vulnerability findings cannot be release assets')
        report['manifest'] = manifests[arch]
    source_index, source_digest = registry.index('sources-' + build['image_version'])
    runtime_manifests(source_index)
    expected_sources = set().union(*(archive_manifests(images / f'image-{a}/sources.tar') for a in PLATFORMS))
    if {m['digest'] for m in source_index['manifests']} != expected_sources:
        raise ValueError('Published source companion differs from verified source archives')
    metadata = dict(build, digest='sha256:' + digest, platforms=platforms,
                    resolved_cves=comparison['resolved_cves'],
                    source_companion={'image': IMAGE + ':sources-' + build['image_version'], 'digest': 'sha256:' + source_digest})
    assets = Path('release-assets')
    assets.mkdir(exist_ok=True)
    save(assets / 'release.json', public_metadata(metadata))
    (assets / 'release-notes.md').write_text(body(metadata))
    return metadata


def existing_release(tag):
    result = subprocess.run(['gh', 'api', f'repos/{REPO}/releases/tags/{tag}'], capture_output=True, text=True)
    if result.returncode == 0:
        return json.loads(result.stdout)
    if '(HTTP 404)' in result.stderr:
        # Unpublished drafts may have an untagged URL and no refs/tags entry yet.
        # The authenticated release collection includes them; the tag endpoint does not.
        pages = json.loads(command('gh', 'api', '--paginate', '--slurp',
                                   f'repos/{REPO}/releases?per_page=100', capture=True))
        matches = [release for page in pages for release in page if release.get('tag_name') == tag]
        if len(matches) > 1:
            raise ValueError('Ambiguous GitHub release draft identity')
        return matches[0] if matches else None
    raise subprocess.CalledProcessError(result.returncode, result.args, output=result.stdout, stderr=result.stderr)


def publish_notes(metadata, publish=False):
    tag = metadata['image_version']
    release = existing_release(tag)
    if release:
        if (MARKER not in (release.get('body') or '') or metadata['digest'] not in release['body']
                or release.get('target_commitish') != metadata['revision']):
            raise ValueError('Existing release identity mismatch')
    elif not publish:
        command('gh', 'release', 'create', tag, '--repo', REPO, '--target', metadata['revision'],
                '--draft', '--title', 'BIRD image ' + tag, '--notes-file', 'release-assets/release-notes.md')
    else:
        raise ValueError('Release draft is missing')
    if release and not release['draft']:
        return
    if not publish:
        if release:
            command('gh', 'release', 'edit', tag, '--repo', REPO, '--notes-file', 'release-assets/release-notes.md')
        command('gh', 'release', 'upload', tag, '--repo', REPO, '--clobber',
                'release-assets/release.json', 'release-assets/release-notes.md')
    elif release['draft']:
        latest = metadata['source']['version'] == metadata['source']['latest']
        command('gh', 'release', 'edit', tag, '--repo', REPO, '--draft=false', f'--latest={str(latest).lower()}')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=['prepare', 'inspect', 'compare', 'check', 'render', 'draft', 'publish', 'revision'])
    parser.add_argument('--arch', choices=PLATFORMS)
    parser.add_argument('--image', default='')
    parser.add_argument('--build', default='build.json')
    parser.add_argument('--source', default='source.json')
    parser.add_argument('--output', default='')
    parser.add_argument('--reports', type=Path, default=Path('reports'))
    parser.add_argument('--images', type=Path, default=Path('images'))
    args = parser.parse_args()
    if args.command == 'prepare':
        build = prepare(load(args.source), os.environ, state.Registry(IMAGE))
        save(args.build, build)
        if args.output:
            with open(args.output, 'a') as out:
                print('image_version=' + build['image_version'], file=out)
                print('created=' + build['created'], file=out)
        return
    if args.command in {'draft', 'publish'}:
        if os.environ.get('GITHUB_REPOSITORY') != REPO or not os.environ.get('GH_TOKEN'):
            raise ValueError('Release publication requires the scoped repository Actions token')
        publish_notes(load('release-assets/release.json'), publish=args.command == 'publish')
        return
    build = load(args.build)
    if args.command == 'revision': print(build['image_version'])
    elif args.command == 'inspect': inspect_image(args.image, args.arch, build)
    elif args.command == 'compare': scan_comparison(build, args.reports)
    elif args.command == 'check':
        registry = state.Registry(IMAGE)
        check_revision(registry, build, args.images)
        check_source_revision(registry, build, args.images)
    elif args.command == 'render': render(build, args.reports, state.Registry(IMAGE), args.images)



if __name__ == '__main__':
    main()
