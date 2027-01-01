"""Release identity, integrity and public-CVE-disclosure regression tests."""
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import Mock, patch
import urllib.error

spec = importlib.util.spec_from_file_location('notes', Path(__file__).with_name('release-notes.py'))
notes = importlib.util.module_from_spec(spec)
spec.loader.exec_module(notes)


def source():
    return {'version': '3.4.1', 'latest': '3.4.1', 'minor_latest': '3.4.1', 'commit': 'b' * 40, 'sha256': 'c' * 64}


def build(baseline=None):
    return {'source': source(), 'image_version': '3.4.1-r62.1', 'revision': 'd' * 40,
            'created': '2026-12-17T12:00:00Z', 'run_url': 'https://github.com/' + notes.REPO + '/actions/runs/1', 'baseline': baseline}


def labels(value):
    return {notes.VERSION_LABEL: value['image_version'], notes.BIRD_LABEL: value['source']['version'],
            notes.REVISION_LABEL: value['revision'], 'cz.nic.bird.source.commit': value['source']['commit'],
            'cz.nic.bird.source.sha256': value['source']['sha256']}


def finding(identifier, package='busybox'):
    return {'id': identifier, 'package': package, 'severity': 'HIGH', 'installed': '1-r1', 'fixed': '1-r2'}


def platform(arch, old, new):
    return {'architecture': arch, 'image_version': build()['image_version'], 'database_sha256': 'f' * 64, 'trivy': notes.TRIVY,
            'current': {'alpine': '3.24.4', 'packages': {'busybox': '1-r2'}, 'findings': new},
            'previous': {'alpine': '3.24.3', 'packages': {'busybox': '1-r1'}, 'findings': old}}


def archive(path, arch, nested=False, corrupt=False):
    blobs, manifests = {}, []
    for kind in ('runtime', 'attestation'):
        raw = json.dumps({'schemaVersion': 2, 'config': {}, 'layers': [], 'test_identity': arch + kind}).encode()
        digest = 'sha256:' + hashlib.sha256(raw).hexdigest()
        blobs['blobs/sha256/' + digest[7:]] = raw + (b'x' if corrupt else b'')
        manifests.append({'digest': digest, 'platform': {'os': 'linux' if kind == 'runtime' else 'unknown', 'architecture': arch if kind == 'runtime' else 'unknown'}})
    leaves = {m['digest'] for m in manifests}
    if nested:
        raw = json.dumps({'manifests': manifests}).encode()
        digest = 'sha256:' + hashlib.sha256(raw).hexdigest()
        blobs['blobs/sha256/' + digest[7:]] = raw
        manifests = [{'digest': digest}]
    blobs['index.json'] = json.dumps({'manifests': manifests}).encode()
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, 'w') as bundle:
        for name, raw in blobs.items():
            member = tarfile.TarInfo(name)
            member.size = len(raw)
            bundle.addfile(member, io.BytesIO(raw))
    return leaves


class IdentityTests(unittest.TestCase):
    def test_baseline_aliases(self):
        self.assertEqual(notes.baseline_tag(source()), '3')
        s = dict(source(), latest='3.5.0')
        self.assertEqual(notes.baseline_tag(s), '3.4')
        self.assertEqual(notes.baseline_tag(dict(s, minor_latest='3.4.2')), '3.4.1')

    def test_source_job_assigns_batch_version_once(self):
        registry = Mock()
        registry.index.side_effect = urllib.error.HTTPError('https://ghcr.io', 404, 'missing', {}, None)
        env = {'GITHUB_RUN_NUMBER': '62', 'GITHUB_RUN_ATTEMPT': '1', 'GITHUB_RUN_ID': '123', 'GITHUB_SHA': 'd' * 40}
        data = notes.prepare(source(), env, registry)
        self.assertEqual(data['image_version'], '3.4.1-r123.1')
        self.assertIsNone(data['baseline'])
        self.assertEqual(notes.prepare(source(), dict(env, GITHUB_RUN_ATTEMPT='2'), registry)['image_version'], '3.4.1-r123.2')

    def test_registry_failure_is_not_a_missing_baseline(self):
        registry = Mock()
        registry.index.side_effect = urllib.error.HTTPError('https://ghcr.io', 503, 'unavailable', {}, None)
        with self.assertRaises(urllib.error.HTTPError): notes.read_baseline(registry, '3')

    def test_tested_labels_must_match_frozen_identity(self):
        data = build()
        image = {'Architecture': 'amd64', 'Config': {'Labels': labels(data)}}
        with patch.object(notes, 'command', return_value=json.dumps([image])):
            self.assertEqual(notes.inspect_image('image', 'amd64', data), labels(data))
            with self.assertRaises(ValueError): notes.inspect_image('image', 'arm64', data)
            with self.assertRaises(ValueError): notes.inspect_image('image', 'amd64', dict(data, image_version='3.4.1-r62.2'))

    def test_platforms_must_be_complete_and_unique(self):
        with self.assertRaises(ValueError): notes.runtime_manifests({'manifests': []})
        entry = {'platform': {'os': 'linux', 'architecture': 'amd64'}, 'digest': 'a'}
        with self.assertRaises(ValueError): notes.runtime_manifests({'manifests': [entry, entry]})


class DisclosureTests(unittest.TestCase):
    def setUp(self):
        self.resolved = finding('CVE-2099-10000')
        self.partial = finding('CVE-2099-20000')
        self.remaining = finding('CVE-2099-30000')
        self.new = finding('CVE-2099-40000')
        old = [self.resolved, self.partial, self.remaining]
        self.platforms = {'amd64': platform('amd64', old, [self.remaining, self.new]),
                          'arm64': platform('arm64', old, [self.partial, self.remaining])}

    def test_only_globally_absent_ids_are_disclosed(self):
        data = notes.safe_comparison(self.platforms)
        self.assertEqual([item['id'] for item in data['resolved_cves']], ['CVE-2099-10000'])
        serialized = json.dumps(data)
        for secret in ('CVE-2099-20000', 'CVE-2099-30000', 'CVE-2099-40000', 'findings'):
            self.assertNotIn(secret, serialized)

    def test_same_cve_in_another_component_is_not_claimed_fixed(self):
        self.platforms['arm64']['current']['findings'].append(finding('CVE-2099-10000', 'other-component'))
        self.assertEqual(notes.safe_comparison(self.platforms)['resolved_cves'], [])

    def test_notes_do_not_list_residual_or_new_findings(self):
        baseline = {'image': notes.IMAGE + '@sha256:' + '1' * 64,
                    'platforms': {'amd64': {'labels': {notes.VERSION_LABEL: '3.4.0', notes.REVISION_LABEL: 'a' * 40}}}}
        data = dict(build(baseline), digest='sha256:' + '2' * 64, **notes.safe_comparison(self.platforms))
        text = notes.body(data)
        self.assertIn('## Resolved CVEs', text)
        self.assertIn('CVE-2099-10000', text)
        for secret in ('CVE-2099-20000', 'CVE-2099-30000', 'CVE-2099-40000', 'Newly detected'):
            self.assertNotIn(secret, text)
        self.assertIn('3.4.0', text)
        self.assertIn('3.4.1', text)
        self.assertIn('Alpine runtime package versions', text)

    def test_missing_baseline_does_not_claim_fixes(self):
        data = build()
        data.update(digest='sha256:' + '2' * 64, platforms={'amd64': platform('amd64', [], []), 'arm64': platform('arm64', [], [])}, resolved_cves=[])
        text = notes.body(data)
        self.assertNotRegex(text, r'(?i)CVE|vulnerabilit|Trivy|HIGH/CRITICAL')
        for report in data['platforms'].values():
            report['manifest'] = 'sha256:' + '3' * 64
        self.assertNotIn('resolved_cves', notes.public_metadata(data))

    def test_empty_resolved_list_omits_section_and_json_field(self):
        baseline = {'image': notes.IMAGE + '@sha256:' + '1' * 64,
                    'platforms': {'amd64': {'labels': labels(build())}}}
        old = [self.partial, self.remaining]
        platforms = {'amd64': platform('amd64', old, [self.remaining]),
                     'arm64': platform('arm64', old, old)}
        data = dict(build(baseline), digest='sha256:' + '2' * 64, **notes.safe_comparison(platforms))
        self.assertEqual(data['resolved_cves'], [])
        self.assertNotRegex(notes.body(data), r'(?i)CVE|vulnerabilit|Trivy|HIGH/CRITICAL')
        for report in data['platforms'].values():
            report['manifest'] = 'sha256:' + '3' * 64
        self.assertNotIn('resolved_cves', notes.public_metadata(data))

    def test_unchanged_release_omits_empty_sections(self):
        baseline = {'image': notes.IMAGE + '@sha256:' + '1' * 64,
                    'platforms': {'amd64': {'labels': labels(build())}}}
        platforms = {arch: platform(arch, [], []) for arch in notes.PLATFORMS}
        for report in platforms.values():
            report['previous'] = copy.deepcopy(report['current'])
        data = dict(build(baseline), digest='sha256:' + '2' * 64, **notes.safe_comparison(platforms))
        text = notes.body(data)
        self.assertIn('## Image', text)
        self.assertNotIn('## Changes', text)
        self.assertNotIn('Compared with', text)
        self.assertNotIn('No runtime', text)
        self.assertNotIn('## Verification', text)
        self.assertNotIn('## Resolved CVEs', text)

    def test_only_resolved_cves_do_not_create_empty_changes_section(self):
        baseline = {'image': notes.IMAGE + '@sha256:' + '1' * 64,
                    'platforms': {'amd64': {'labels': labels(build())}}}
        platforms = {arch: platform(arch, [self.resolved], []) for arch in notes.PLATFORMS}
        for report in platforms.values():
            report['previous']['packages'] = dict(report['current']['packages'])
            report['previous']['alpine'] = report['current']['alpine']
        data = dict(build(baseline), digest='sha256:' + '2' * 64, **notes.safe_comparison(platforms))
        text = notes.body(data)
        self.assertIn('## Resolved CVEs', text)
        self.assertIn(self.resolved['id'], text)
        self.assertNotIn('## Changes', text)
        self.assertNotIn('Trivy', text)
        self.assertNotIn('database', text)

    def test_public_json_omits_unchanged_component_inventory(self):
        data = dict(build({'image': 'previous'}), digest='sha256:' + '2' * 64, **notes.safe_comparison(self.platforms))
        for report in data['platforms'].values():
            report['manifest'] = 'sha256:' + '3' * 64
            report['current']['packages']['unchanged-sensitive-component'] = '1.0-r1'
            report['previous']['packages']['unchanged-sensitive-component'] = '1.0-r1'
        serialized = json.dumps(notes.public_metadata(data))
        self.assertNotIn('unchanged-sensitive-component', serialized)
        self.assertNotIn('CVE-2099-30000', serialized)
        self.assertIn('CVE-2099-10000', serialized)

    def test_non_alpine_components_also_prevent_false_fix_claims(self):
        report = {'Metadata': {'OS': {'Family': 'alpine', 'Name': '3.24.4'}}, 'Results': [
            {'Type': 'alpine', 'Packages': [{'Name': 'busybox', 'Version': '1-r2'}]},
            {'Type': 'other', 'Packages': [{'Name': 'other-component', 'Version': '2'}],
             'Vulnerabilities': [{'PkgName': 'other-component', 'VulnerabilityID': 'CVE-2099-10000',
                                  'InstalledVersion': '2', 'Severity': 'LOW'}]}]}
        summary = notes.summarize_report(report)
        self.assertEqual(summary['packages'], {'busybox': '1-r2'})
        self.platforms['arm64']['current'] = summary
        self.assertNotIn('CVE-2099-10000', [v['id'] for v in notes.safe_comparison(self.platforms)['resolved_cves']])

    def test_raw_report_requires_package_inventory(self):
        report = {'Metadata': {'OS': {'Family': 'alpine', 'Name': '3.24.4'}}, 'Results': [{'Type': 'alpine', 'Vulnerabilities': []}]}
        with self.assertRaises(ValueError): notes.summarize_report(report)
        report['Results'][0]['Packages'] = [{'Name': 'busybox', 'Version': '1-r2'}]
        self.assertEqual(notes.summarize_report(report)['packages'], {'busybox': '1-r2'})


class ArchiveTests(unittest.TestCase):
    def test_nested_oci_index_preserves_both_manifests(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'image.tar'
            expected = archive(path, 'amd64', nested=True)
            self.assertEqual(notes.archive_manifests(path), expected)

    def test_corrupt_oci_metadata_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'image.tar'
            archive(path, 'amd64', corrupt=True)
            with self.assertRaises(ValueError): notes.archive_manifests(path)

    def test_existing_revision_cannot_be_overwritten_with_different_images(self):
        with tempfile.TemporaryDirectory() as tmp:
            images = Path(tmp)
            expected = set()
            for arch in notes.PLATFORMS: expected |= archive(images / f'image-{arch}/image.tar', arch)
            registry = Mock()
            registry.index.return_value = ({'manifests': [{'digest': d} for d in expected]}, 'f' * 64)
            notes.check_revision(registry, build(), images)
            registry.index.return_value = ({'manifests': []}, 'f' * 64)
            with self.assertRaises(ValueError): notes.check_revision(registry, build(), images)


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old = Path.cwd()
        os.chdir(self.tmp.name)
        for arch in notes.PLATFORMS:
            directory = Path('reports') / f'reports-{arch}'
            directory.mkdir(parents=True)
            (directory / 'runtime-test.txt').write_text(f'PASS: linux/{arch} BIRD 3.4.1 (tests)')
            notes.save(directory / 'trivy.json', {'Results': [{'Vulnerabilities': []}]})
            (directory / 'legal-test.txt').write_text(f'PASS: linux/{arch} license notices')
            notes.save(directory / 'security-gate.json', {'schema': 1, 'architecture': arch, 'status': 'pass',
                       'blocked': [], 'report_sha256': hashlib.sha256((directory / 'trivy.json').read_bytes()).hexdigest()})
        self.baseline = {'image': 'previous-index', 'platforms': {a: {'digest': a + '-previous'} for a in notes.PLATFORMS}}
        self.data = build(self.baseline)
        self.mutate_db = False
        self.fail_gate = False
        self.patch_indexes = patch.object(notes.security_gate, 'verified_indexes', return_value=({'busybox': {'1-r2'}}, 'index'))
        self.patch_compare = patch.object(notes.security_gate, 'compare', side_effect=lambda a, b: '=' if a == b else ('<' if a < b else '>'))
        self.patch_indexes.start()
        self.patch_compare.start()

    def tearDown(self):
        self.patch_indexes.stop()
        self.patch_compare.stop()
        os.chdir(self.old)
        self.tmp.cleanup()

    def command(self, *args, **kwargs):
        if '--entrypoint' in args:
            with Path('.release-comparison/cache/db/trivy.db').open('rb') as stream:
                return hashlib.file_digest(stream, 'sha256').hexdigest() + '  database'
        if '--download-db-only' in args:
            db = Path('.release-comparison/cache/db/trivy.db')
            db.parent.mkdir(parents=True)
            db.write_bytes(b'one shared database')
        elif '--output' in args:
            target = Path(args[args.index('--output') + 1].removeprefix('/work/'))
            if '--exit-code' in args:
                notes.save(target, {'Results': [{'Vulnerabilities': [{'Severity': 'HIGH'}] if self.fail_gate else []}]})
                if self.fail_gate:
                    raise notes.subprocess.CalledProcessError(1, args)
                return
            previous = '-previous' in args[-1]
            findings = [{'PkgName': 'busybox', 'VulnerabilityID': 'CVE-2099-10000', 'Severity': 'HIGH', 'InstalledVersion': '1-r1', 'FixedVersion': '1-r2'}] if previous else []
            if self.fail_gate and not previous:
                findings.append({'PkgName': 'busybox', 'VulnerabilityID': 'CVE-2099-22222', 'Severity': 'HIGH', 'InstalledVersion': '1-r1', 'FixedVersion': '1-r2'})
            # An unfixed CVE remains in the new image but must never become a release asset.
            findings.append({'PkgName': 'busybox', 'VulnerabilityID': 'CVE-2099-99999', 'Severity': 'LOW', 'InstalledVersion': '1-r2'})
            report = {'Metadata': {'OS': {'Family': 'alpine', 'Name': '3.24.4'}}, 'Results': [{'Type': 'alpine', 'Packages': [{'Name': 'busybox', 'Version': '1-r1' if previous else '1-r2'}], 'Vulnerabilities': findings}]}
            notes.save(target, report)
            if self.mutate_db: Path('.release-comparison/cache/db/trivy.db').write_bytes(b'changed database')

    def test_one_shared_database_and_only_resolved_cves_persisted(self):
        with patch.object(notes, 'inspect_image'), patch.object(notes, 'command', side_effect=self.command):
            notes.scan_comparison(self.data, Path('reports'))
        serialized = Path('comparison.json').read_text()
        self.assertIn('CVE-2099-10000', serialized)
        self.assertNotIn('CVE-2099-99999', serialized)
        self.assertNotIn('findings', serialized)
        snapshots = {r['database_sha256'] for r in notes.load('comparison.json')['platforms'].values()}
        self.assertEqual(len(snapshots), 1)

    def test_changed_database_blocks_comparison(self):
        self.mutate_db = True
        with patch.object(notes, 'inspect_image'), patch.object(notes, 'command', side_effect=self.command):
            with self.assertRaises(ValueError): notes.scan_comparison(self.data, Path('reports'))
        self.assertFalse(Path('comparison.json').exists())

    def test_installable_candidate_fix_still_blocks(self):
        self.fail_gate = True
        with patch('builtins.print'), patch.object(notes, 'inspect_image'), patch.object(notes, 'command', side_effect=self.command):
            with self.assertRaises(ValueError): notes.scan_comparison(self.data, Path('reports'))
        self.assertFalse(Path('comparison.json').exists())
        self.assertTrue(Path('notes-gate-arm64.json').exists())

    def test_native_pass_marker_is_required_before_comparison(self):
        Path('reports/reports-arm64/runtime-test.txt').write_text('no passing test')
        with patch.object(notes, 'inspect_image'), patch.object(notes, 'command') as command:
            with self.assertRaises(ValueError): notes.scan_comparison(self.data, Path('reports'))
        command.assert_not_called()


class DraftLookupTests(unittest.TestCase):
    def test_draft_without_published_tag_is_found_in_authenticated_collection(self):
        missing = Mock(returncode=1, stderr='gh: Not Found (HTTP 404)', stdout='', args=['gh'])
        draft = {'tag_name': '3.4.1-r68.1', 'draft': True, 'id': 123}
        with patch.object(notes.subprocess, 'run', return_value=missing), patch.object(notes, 'command', return_value=json.dumps([[draft]])):
            self.assertEqual(notes.existing_release('3.4.1-r68.1'), draft)
            self.assertIsNone(notes.existing_release('3.4.1-r99.1'))

    def test_ambiguous_drafts_fail_closed(self):
        missing = Mock(returncode=1, stderr='gh: Not Found (HTTP 404)', stdout='', args=['gh'])
        draft = {'tag_name': '3.4.1-r68.1', 'draft': True}
        with patch.object(notes.subprocess, 'run', return_value=missing), patch.object(notes, 'command', return_value=json.dumps([[draft, draft]])):
            with self.assertRaises(ValueError): notes.existing_release('3.4.1-r68.1')


class PublishingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old = Path.cwd()
        os.chdir(self.tmp.name)
        Path('release-assets').mkdir()
        Path('release-assets/release-notes.md').write_text('safe notes')
        Path('release-assets/release.json').write_text('{}')
        Path('release-assets/unfiltered-private-report.json').write_text('CVE-2099-99999')
        self.metadata = dict(build(), digest='sha256:' + 'e' * 64)

    def tearDown(self):
        os.chdir(self.old)
        self.tmp.cleanup()

    def test_publish_cli_does_not_require_a_root_build_file(self):
        notes.save('release-assets/release.json', self.metadata)
        with patch.dict(os.environ, {'GITHUB_REPOSITORY': notes.REPO, 'GH_TOKEN': 'test-only'}), patch('sys.argv', ['release-notes.py', 'publish']), patch.object(notes, 'publish_notes') as publish:
            notes.main()
        publish.assert_called_once_with(self.metadata, publish=True)

    @patch.object(notes, 'existing_release', return_value=None)
    @patch.object(notes, 'command')
    def test_draft_before_publication_uploads_only_allowlisted_assets(self, command, release):
        notes.publish_notes(self.metadata)
        calls = [call.args for call in command.call_args_list]
        self.assertIn('--draft', calls[0])
        self.assertIn('--notes-file', calls[0])
        self.assertNotIn('unfiltered-private-report.json', json.dumps(calls))
        self.assertEqual(calls[1][-2:], ('release-assets/release.json', 'release-assets/release-notes.md'))

    @patch.object(notes, 'command')
    def test_identity_mismatch_never_modifies_existing_release(self, command):
        with patch.object(notes, 'existing_release', return_value={'body': notes.MARKER + ' wrong digest', 'target_commitish': self.metadata['revision']}):
            with self.assertRaises(ValueError): notes.publish_notes(self.metadata)
        command.assert_not_called()

    @patch.object(notes, 'command')
    def test_publish_uses_the_same_unique_version(self, command):
        existing = {'body': notes.MARKER + self.metadata['digest'], 'target_commitish': self.metadata['revision'], 'draft': True}
        with patch.object(notes, 'existing_release', return_value=existing): notes.publish_notes(self.metadata, publish=True)
        self.assertIn(self.metadata['image_version'], command.call_args.args)
        self.assertIn('--draft=false', command.call_args.args)
        self.assertIn('--latest=true', command.call_args.args)

    @patch.object(notes, 'command')
    def test_published_release_is_idempotent(self, command):
        existing = {'body': notes.MARKER + self.metadata['digest'], 'target_commitish': self.metadata['revision'], 'draft': False}
        with patch.object(notes, 'existing_release', return_value=existing):
            notes.publish_notes(self.metadata)
            notes.publish_notes(self.metadata, publish=True)
        command.assert_not_called()


if __name__ == '__main__':
    unittest.main()
