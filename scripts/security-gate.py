#!/usr/bin/env python3
"""Gate HIGH/CRITICAL findings against fixes installable on the target architecture."""
import argparse
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

ALPINE = 'alpine:3.24'
TRIVY = 'aquasec/trivy:0.76.1'
ARCHES = {'amd64': 'x86_64', 'arm64': 'aarch64'}


def run(*args):
    return subprocess.check_output(args, text=True).strip()


@lru_cache(maxsize=256)
def compare(left, right):
    if not all(re.fullmatch(r'[a-zA-Z0-9.+_~-]+', s) for s in (left, right)):
        raise ValueError('Unsupported Alpine version syntax')
    value = run('docker', 'run', '--rm', '--network', 'none', ALPINE,
                'apk', 'version', '-t', left, right)
    if value not in {'<', '=', '>'}:
        raise ValueError('Invalid APK version comparison')
    return value


def parse_indexes(text, machine):
    packages = {}
    for block in text.split('\n\n'):
        fields = dict(line.split(':', 1) for line in block.splitlines() if ':' in line)
        if fields.get('A') in {machine, 'noarch'} and 'P' in fields and 'V' in fields:
            packages.setdefault(fields['P'], set()).add(fields['V'])
    if not packages:
        raise ValueError('No target-architecture packages in verified indexes')
    return packages


def verified_indexes(arch):
    """apk verifies both official indexes with Alpine's architecture-specific keys."""
    machine = ARCHES[arch]
    with tempfile.TemporaryDirectory(prefix='bird3-apk-', dir=Path.cwd()) as tmp:
        directory = Path(tmp)
        (directory / 'repositories').write_text(''.join(
            f'https://dl-cdn.alpinelinux.org/alpine/v3.24/{repo}\n' for repo in ('main', 'community')))
        # Never use --allow-untrusted or an unsigned hand-parsed download for this decision.
        script = '''
            mkdir -p /work/indexes
            owner=$2:$3
            trap 'chown -R "$owner" /work/indexes' EXIT
            apk --arch "$1" --keys-dir "/usr/share/apk/keys/$1" \
                --repositories-file /work/repositories --cache-dir /work/indexes update >&2
            set -- /work/indexes/APKINDEX.*.tar.gz
            test "$#" -eq 2
            for index do
                tar -xzOf "$index" APKINDEX
                printf '\\n'
            done
        '''
        text = run('docker', 'run', '--rm', '-v', f'{directory}:/work', ALPINE,
                   'sh', '-ec', script, 'indexes', machine, str(os.getuid()), str(os.getgid()))
        return parse_indexes(text, machine), hashlib.sha256(text.encode()).hexdigest()


def evaluate(report, arch, packages=None, comparator=None):
    comparator = compare if comparator is None else comparator
    os_info = report.get('Metadata', {}).get('OS', {})
    if os_info.get('Family') != 'alpine' or not re.fullmatch(r'3\.24\.\d+', str(os_info.get('Name', ''))):
        raise ValueError('Missing Alpine 3.24 vulnerability scan evidence')
    results = report.get('Results')
    if not isinstance(results, list) or not any(r.get('Type') == 'alpine' for r in results):
        raise ValueError('Missing Alpine vulnerability results')
    blocked, pending = [], []
    findings = []
    for result in results:
        for finding in result.get('Vulnerabilities') or []:
            if finding.get('Severity') not in {'HIGH', 'CRITICAL'} or not finding.get('FixedVersion'):
                continue
            if result.get('Type') != 'alpine':
                raise ValueError('Fix availability requires review for a non-Alpine finding')
            if not all(isinstance(finding.get(k), str) and finding[k] for k in
                       ('PkgName', 'InstalledVersion', 'FixedVersion', 'VulnerabilityID')):
                raise ValueError('Incomplete vulnerability identity')
            if not re.fullmatch(r'[a-zA-Z0-9.+_~-]+', finding['FixedVersion']):
                raise ValueError('Unsupported fixed-version expression')
            findings.append(finding)
    evidence = None
    if findings and packages is None:
        packages, evidence = verified_indexes(arch)
    for finding in findings:
        versions = packages.get(finding['PkgName'], ())
        if not versions:
            raise ValueError('Affected package missing from verified indexes; availability is unknown')
        if comparator(finding['InstalledVersion'], finding['FixedVersion']) != '<':
            raise ValueError('Inconsistent Trivy installed/fixed versions')
        available = any(comparator(version, finding['FixedVersion']) in {'=', '>'} for version in versions)
        (blocked if available else pending).append(finding)
    return {'schema': 1, 'architecture': arch, 'status': 'blocked' if blocked else 'pass',
            'index_sha256': evidence, 'blocked': blocked, 'pending_architecture_fix': pending}


def check(report_path, arch, receipt_path):
    raw = Path(report_path).read_bytes()
    receipt = evaluate(json.loads(raw), arch)
    receipt['report_sha256'] = hashlib.sha256(raw).hexdigest()
    Path(receipt_path).write_text(json.dumps(receipt, indent=2) + '\n')
    print(f"Security gate {arch}: {len(receipt['blocked'])} installable fixes missing; "
          f"{len(receipt['pending_architecture_fix'])} findings await architecture packages.")
    if receipt['status'] != 'pass':
        raise ValueError('HIGH/CRITICAL fix is installable on this architecture but absent from the image')
    return receipt


def verify_receipt(report_path, receipt_path, arch):
    receipt = json.loads(Path(receipt_path).read_text())
    if (receipt.get('schema') != 1 or receipt.get('architecture') != arch or receipt.get('status') != 'pass'
            or receipt.get('blocked') != [] or receipt.get('report_sha256') != hashlib.sha256(Path(report_path).read_bytes()).hexdigest()):
        raise ValueError('Missing or mismatched native security gate evidence')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--arch', required=True, choices=ARCHES)
    parser.add_argument('--report', required=True)
    parser.add_argument('--receipt', required=True)
    parser.add_argument('--image')
    args = parser.parse_args()
    if args.image:
        if run('docker', 'image', 'inspect', '--format', '{{.Architecture}}', args.image) != args.arch:
            raise ValueError('Scanner image architecture mismatch')
        subprocess.run(['docker', 'run', '--rm', '-v', '/var/run/docker.sock:/var/run/docker.sock',
                        '-v', f'{Path.cwd()}:/work', TRIVY, 'image', '--image-src', 'docker',
                        '--scanners', 'vuln', '--list-all-pkgs', '--format', 'json',
                        '--output', '/work/' + args.report, args.image], check=True)
    check(args.report, args.arch, args.receipt)


if __name__ == '__main__':
    main()
