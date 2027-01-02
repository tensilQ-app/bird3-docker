#!/usr/bin/env python3
"""Hourly, bounded retries for transient failures or newly available Alpine fixes."""
import argparse
from datetime import datetime, timezone
from functools import lru_cache
import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
import urllib.request
from urllib.parse import urlsplit
import zipfile

REPO = 'tensilQ-app/bird3-docker'
MAX_ATTEMPTS = 3
DELAYS = {1: 3600, 2: 3 * 3600}
MAX_AGE_SECONDS = 24 * 3600
MAX_REPORT_BYTES = 16 * 1024 * 1024
TRANSIENT = re.compile(
    r'(?:\b(?:HTTP(?:Error)?|status)\b[^\n]{0,80}\b(?:408|429|500|502|503|504)\b'
    r'|too many requests|toomanyrequests|connection reset by peer|connection timed out'
    r'|i/o timeout|TLS handshake timeout|temporary failure (?:in name resolution|resolving)'
    r'|could not resolve host|network is unreachable|context deadline exceeded'
    r'|unexpected EOF|remote end hung up unexpectedly)', re.I)
SECURITY_ERROR = re.compile(
    r'BADSIG|ERRSIG|EXPKEYSIG|REVKEYSIG|KEYEXPIRED|invalid signature|checksum mismatch'
    r'|checksum did not match|digest mismatch|not signed by the pinned|unexpected (?:signer|release key)'
    r'|certificate verify failed|certificate verification failed|CERTIFICATE_VERIFY_FAILED|x509:'
    r'|Command[^\n]*verify-tag|computed checksum[^\n]*(?:NOT match|mismatch)'
    r'|digest (?:validation|verification) failed|failed to verify (?:checksum|signature|digest)'
    r'|Signed VERSION does not match|SECURITY_POLICY_BLOCK', re.I)
TRANSPORT_STEPS = {
    'Discover the official stable release without compiling',
    'Compare base image and resolved build and runtime APK packages',
    'Verify official release signature and archive sources',
    'Build OCI archive with SBOM and provenance',
    'Freeze the previous published image and this build identity',
    'Collect release comparison reports',
    'Load tested OCI archives for release comparison',
    'Prepare GitHub release notes and draft',
    'Publish GitHub release notes',
    'Load exact OCI image for runtime checks',
    'Trivy security gate',
    'Publish tested archives and revision manifest',
    'Verify anonymous access before moving release tags',
    'Promote verified revision to version aliases',
    'Preserve reports', 'Preserve successfully tested OCI archive',
}
ACTION_STEP = re.compile(r'(?:Post )?Run (?:actions/(?:checkout|download-artifact|upload-artifact)|docker/(?:setup-buildx-action|login-action))@')


class API:
    def raw(self, path, method='GET'):
        # Capture raw logs/ZIP archives; do not render escape sequences in the terminal.
        options = ['--allow-escape-sequences'] if re.fullmatch(r'actions/(?:jobs/[0-9]+/logs|artifacts/[0-9]+/zip)', path) else []
        return subprocess.check_output(['gh', 'api', *options, '--method', method, f'repos/{REPO}/{path}'])

    def get(self, path):
        return json.loads(self.raw(path))

    def pages(self, path, key):
        items = []
        for page in range(1, 101):
            separator = '&' if '?' in path else '?'
            data = self.get(f'{path}{separator}per_page=100&page={page}')[key]
            items.extend(data)
            if len(data) < 100:
                return items
        raise RuntimeError('Pagination limit exceeded')

    def rerun_failed(self, run_id):
        self.raw(f'actions/runs/{run_id}/rerun-failed-jobs', 'POST')

    def rerun_all(self, run_id):
        self.raw(f'actions/runs/{run_id}/rerun', 'POST')


def report_findings(archive, filename='trivy.json'):
    if len(archive) > MAX_REPORT_BYTES:
        raise ValueError('Oversized report archive')
    with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
        if filename not in bundle.namelist():
            return None
        if bundle.getinfo(filename).file_size > MAX_REPORT_BYTES:
            raise ValueError('Oversized Trivy report')
        report = json.loads(bundle.read(filename))
        receipt_name = 'security-gate.json' if filename == 'trivy.json' else filename.replace('notes-gate-', 'notes-policy-')
        receipt = json.loads(bundle.read(receipt_name)) if receipt_name in bundle.namelist() else None
        if receipt is not None:
            if (receipt.get('schema') != 1 or receipt.get('report_sha256') != hashlib.sha256(bundle.read(filename)).hexdigest()
                    or receipt.get('status') not in {'pass', 'blocked'} or not isinstance(receipt.get('blocked'), list)):
                raise ValueError('Invalid architecture-aware security receipt')
            # Pending architecture fixes do not hold up retries for other installable fixes.
            return receipt['blocked']
    if not isinstance(report, dict) or not isinstance(report.get('Results'), list):
        raise ValueError('Invalid Trivy report')
    findings = [v for result in report['Results'] for v in result.get('Vulnerabilities', [])
                if v.get('Severity') in {'HIGH', 'CRITICAL'} and v.get('FixedVersion')]
    if findings:
        os_info = report.get('Metadata', {}).get('OS', {})
        if os_info.get('Family') != 'alpine' or not os_info.get('Name', '').startswith('3.24.'):
            raise ValueError('Unsupported OS in security report')
    return findings


def security_findings(api, run_id, job, architecture=None):
    match = re.search(r'\((amd64|arm64),', job['name'])
    if architecture is None and not match:
        raise ValueError('Cannot identify the failed Trivy architecture')
    name = 'release-metadata' if architecture else f'reports-{match[1]}'
    filename = f'notes-gate-{architecture}.json' if architecture else 'trivy.json'
    artifacts = [a for a in api.pages(f'actions/runs/{run_id}/artifacts', 'artifacts') if a['name'] == name and not a['expired']]
    if not artifacts:
        # A failed DB/image download can prevent creation of trivy.json.
        return []
    if len(artifacts) != 1:
        raise ValueError('Ambiguous security report')
    artifact = artifacts[0]
    raw = api.raw(f'actions/artifacts/{artifact["id"]}/zip')
    digest = artifact.get('digest')
    if digest and digest != 'sha256:' + hashlib.sha256(raw).hexdigest():
        raise ValueError('Security artifact digest mismatch')
    return report_findings(raw, filename) or []


@lru_cache(maxsize=2)
def available_packages(arch):
    machine = {'amd64': 'x86_64', 'arm64': 'aarch64'}[arch]
    versions = {}
    for repository in ('main', 'community'):
        url = f'https://dl-cdn.alpinelinux.org/alpine/v3.24/{repository}/{machine}/APKINDEX.tar.gz'
        with urllib.request.urlopen(url, timeout=60) as response:
            resolved = urlsplit(response.url)
            if resolved.scheme != 'https' or resolved.hostname != 'dl-cdn.alpinelinux.org':
                raise ValueError('Unexpected Alpine index redirect')
            raw = response.read(MAX_REPORT_BYTES + 1)
        if len(raw) > MAX_REPORT_BYTES:
            raise ValueError('Oversized APK index archive')
        with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as index:
            member = index.getmember('APKINDEX')
            if member.size > 64 * 1024 * 1024:
                raise ValueError('Oversized APK index')
            text = index.extractfile(member).read().decode()
        for block in text.split('\n\n'):
            item = dict(line.split(':', 1) for line in block.splitlines() if ':' in line)
            if item.get('A') == machine and 'P' in item and 'V' in item:
                versions.setdefault(item['P'], []).append(item['V'])
    return versions


@lru_cache(maxsize=256)
def compare_versions(left, right):
    if not all(re.fullmatch(r'[a-zA-Z0-9.+_~-]+', value) for value in (left, right)):
        raise ValueError('Unsupported Alpine version syntax')
    # Use Alpine's own comparator; never install packages from a downloaded index.
    result = subprocess.check_output(['docker', 'run', '--rm', '--network', 'none',
                                     'alpine:3.24', 'apk', 'version', '-t', left, right], text=True).strip()
    if result not in {'<', '=', '>'}:
        raise ValueError('Unexpected APK version comparison result')
    return result


def fixes_available(findings, arch, packages=None, compare=compare_versions):
    versions = available_packages(arch) if packages is None else packages
    for finding in findings:
        name = finding['PkgName']
        installed, fixed = finding['InstalledVersion'], finding['FixedVersion']
        if not any(compare(version, fixed) in {'=', '>'} and compare(version, installed) == '>'
                   for version in versions.get(name, [])):
            return False
    return True


def classify_step(name, log):
    if name not in TRANSPORT_STEPS and not ACTION_STEP.match(name):
        return False, f'No automatic retry for step: {name}'
    # Use the final diagnostics, not recovered warnings from earlier in the build.
    tail = log[-16000:]
    if SECURITY_ERROR.search(tail):
        return False, 'Signature, checksum, digest or TLS verification failure'
    if name == 'Verify official release signature and archive sources' and re.search(r'(?:URL returned error:|HTTP Error) 403', tail):
        return True, 'Official public source transport returned HTTP 403 after bounded retries'
    if TRANSIENT.search(tail):
        return True, f'Transient transport failure in: {name}'
    return False, f'Failure is not a recognized transient transport error: {name}'


def classify_run(api, run_id, attempt):
    jobs = api.pages(f'actions/runs/{run_id}/attempts/{attempt}/jobs', 'jobs')
    failed = [job for job in jobs if job['conclusion'] == 'failure']
    if not failed:
        return False, 'No failed jobs to retry'
    reasons = []
    refresh_inputs = False
    for job in failed:
        steps = [step for step in job.get('steps', []) if step['conclusion'] == 'failure']
        if not steps:
            return False, 'Failed job has no diagnosable failed step'
        log = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', api.raw(f'actions/jobs/{job["id"]}/logs').decode('utf-8-sig'))
        for step in steps:
            comparison_blocks = set(re.findall(r'RELEASE_NOTES_SECURITY_BLOCK (amd64|arm64)', log)) if step['name'] == 'Collect release comparison reports' else set()
            if comparison_blocks:
                for arch in comparison_blocks:
                    findings = security_findings(api, run_id, job, architecture=arch)
                    if not findings:
                        return False, 'Missing security evidence for a blocked release comparison'
                    if not fixes_available(findings, arch):
                        return False, f'Corrected {arch} comparison packages are not available yet'
                refresh_inputs = True
                reasons.append('Corrected packages for the blocked comparison are available; refresh and retest both architectures')
                continue
            findings = security_findings(api, run_id, job) if step['name'] == 'Trivy security gate' else []
            if findings:
                arch = re.search(r'\((amd64|arm64),', job['name']).group(1)
                if not fixes_available(findings, arch):
                    return False, f'Fixable vulnerabilities remain blocked: corrected {arch} APK packages are not available yet'
                refresh_inputs = True
                reasons.append(f'Corrected APK packages are now available for all {arch} findings; a rebuild must pass Trivy again')
                continue
            if step['name'] == 'Trivy security gate' and re.search(r'Detected OS|Detecting vulnerabilities|Number of language-specific files', log):
                return False, 'Scanner reached analysis but has no usable findings report; do not infer a transport-only failure'
            retry, reason = classify_step(step['name'], log)
            if not retry:
                return False, reason
            reasons.append(reason)
    return ('all' if refresh_inputs else 'failed'), '; '.join(reasons)


def timestamp(value):
    return datetime.fromisoformat(value.replace('Z', '+00:00')).timestamp()


def eligible(api, run_id):
    run = api.get(f'actions/runs/{run_id}')
    workflows = {api.get(f'actions/workflows/{name}')['id']: name for name in ('release.yml', 'ci.yml')}
    filename = workflows.get(run.get('workflow_id'))
    if filename is None:
        return run, 'Not a Release or its main-branch CI gate'
    workflow = api.get(f'actions/workflows/{filename}')
    head = api.get('git/ref/heads/main')['object']['sha']
    latest = api.get(f'actions/workflows/{filename}/runs?branch=main&per_page=1')['workflow_runs']
    events = {'push', 'workflow_dispatch'} if filename == 'ci.yml' else {'schedule', 'workflow_dispatch', 'workflow_run'}
    trusted = (run.get('repository', {}).get('full_name') == REPO
               and run.get('head_repository', {}).get('full_name') == REPO
               and run.get('head_branch') == 'main'
               and run.get('workflow_id') == workflow['id']
               and workflow.get('state') == 'active'
               and run.get('event') in events
               and run.get('head_sha') == head
               and latest and latest[0]['id'] == run_id)
    if not trusted:
        return run, 'Run is stale, superseded, disabled or outside trusted main delivery workflows'
    if run.get('status') != 'completed' or run.get('conclusion') != 'failure':
        return run, 'Run is not a completed failure'
    if not 1 <= run.get('run_attempt', 0) < MAX_ATTEMPTS:
        return run, 'Automatic retry limit reached (maximum three total attempts)'
    return run, ''


def note(message):
    print(message, flush=True)
    summary = os.environ.get('GITHUB_STEP_SUMMARY')
    if summary:
        with open(summary, 'a') as out:
            print(message, file=out)


def select_run(api):
    head = api.get('git/ref/heads/main')['object']['sha']
    for filename in ('release.yml', 'ci.yml'):
        latest = api.get(f'actions/workflows/{filename}/runs?branch=main&per_page=1')['workflow_runs']
        if not latest or latest[0].get('head_sha') != head:
            continue
        run = latest[0]
        if run.get('status') != 'completed':
            note('A current delivery workflow is still running; defer this check.')
            return None
        if run.get('conclusion') == 'failure':
            return run['id']
    return None


def retry_release(api, run_id=None, now=None):
    # The hourly coordinator queues one attempt and exits; no runner sleeps for hours.
    now = datetime.now(timezone.utc).timestamp() if now is None else now
    if not run_id:
        run_id = select_run(api)
        if run_id is None:
            note('No failed current Release or blocking CI run to inspect.')
            return
    run, stop = eligible(api, run_id)
    if stop:
        note(stop)
        return
    if now - timestamp(run['created_at']) > MAX_AGE_SECONDS:
        note('Release is older than 24 hours; leave recovery to the next daily Release.')
        return
    attempt = run['run_attempt']
    due = timestamp(run['updated_at']) + DELAYS[attempt]
    if now < due:
        note(f'Attempt {attempt + 1}/{MAX_ATTEMPTS} is not due before ' +
             datetime.fromtimestamp(due, timezone.utc).isoformat() + '; the hourly coordinator will check again.')
        return
    retry, reason = classify_run(api, run_id, attempt)
    note(reason)
    if not retry:
        return
    current, stop = eligible(api, run_id)
    if stop or current['run_attempt'] != attempt:
        note(stop or 'Another actor already retried this Release')
        return
    # Re-run failed jobs and dependent jobs; all original gates still apply.
    if retry == 'all':
        api.rerun_all(run_id)
    else:
        api.rerun_failed(run_id)
    note(f'Requested delivery attempt {attempt + 1}/{MAX_ATTEMPTS}; no security gate is bypassed.')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--run-id', type=int, default=0)
    args = parser.parse_args()
    if os.environ.get('GITHUB_REPOSITORY') != REPO or not os.environ.get('GH_TOKEN'):
        raise ValueError('Use only in this repository with the scoped Actions token')
    retry_release(API(), args.run_id)


if __name__ == '__main__':
    main()
