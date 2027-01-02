"""Security and scheduling regression tests for the hourly Release retry coordinator."""
import importlib.util
import hashlib
import io
import json
import shutil
import tarfile
from pathlib import Path
import unittest
from unittest.mock import Mock, patch
import zipfile

spec = importlib.util.spec_from_file_location('retry', Path(__file__).with_name('retry-release.py'))
retry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(retry)
NOW = retry.timestamp('2026-12-17T12:00:00Z')


def archive(report=None, filename='trivy.json'):
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w') as bundle:
        bundle.writestr(filename, json.dumps(report))
    return out.getvalue()


def report(findings):
    return {'Metadata': {'OS': {'Family': 'alpine', 'Name': '3.24.4'}}, 'Results': [{'Vulnerabilities': findings}]}


def finding(**extra):
    return dict({'PkgName': 'busybox', 'InstalledVersion': '1.37.0-r32', 'FixedVersion': '1.37.0-r33', 'Severity': 'HIGH'}, **extra)


def run(attempt=1, conclusion='failure', **extra):
    return dict({'id': 42, 'run_attempt': attempt, 'status': 'completed', 'conclusion': conclusion,
                 'repository': {'full_name': retry.REPO}, 'head_repository': {'full_name': retry.REPO},
                 'head_branch': 'main', 'head_sha': 'current', 'workflow_id': 7, 'event': 'schedule',
                 'created_at': '2026-12-17T05:00:00Z', 'updated_at': '2026-12-17T10:00:00Z'}, **extra)


class ClassifierTests(unittest.TestCase):
    def test_log_and_binary_artifact_download_allow_escapes_only_for_raw_data(self):
        with patch.object(retry.subprocess, 'check_output', return_value=b'\x1b[31mraw') as command:
            for path in ('actions/jobs/123/logs', 'actions/artifacts/42/zip'):
                self.assertEqual(retry.API().raw(path), b'\x1b[31mraw')
                self.assertIn('--allow-escape-sequences', command.call_args.args[0])
            retry.API().raw('actions/runs/42')
            self.assertNotIn('--allow-escape-sequences', command.call_args.args[0])

    def test_colored_log_still_blocks_signature_failure(self):
        api = Mock()
        api.pages.return_value = [{'id': 1, 'name': 'build', 'conclusion': 'failure',
                                  'steps': [{'name': 'Build OCI archive with SBOM and provenance', 'conclusion': 'failure'}]}]
        api.raw.return_value = b'HTTP 503\n\x1b[31mchecksum mismatch\x1b[0m'
        self.assertFalse(retry.classify_run(api, 42, 1)[0])

    def test_recognized_transports(self):
        for message in ('HTTP Error 503: Service unavailable', 'HTTP/2 429', 'unexpected status code 502', 'connection reset by peer', 'i/o timeout', 'TLS handshake timeout', 'Could not resolve host: ghcr.io'):
            with self.subTest(message=message):
                self.assertTrue(retry.classify_step('Build OCI archive with SBOM and provenance', message)[0])

    def test_permanent_errors_do_not_retry(self):
        for message in ('HTTP Error 401', 'HTTP Error 403', 'HTTP Error 404', 'compiler error', 'Process completed with exit code 1'):
            self.assertFalse(retry.classify_step('Build OCI archive with SBOM and provenance', message)[0])
        self.assertTrue(retry.classify_step('Verify official release signature and archive sources', 'The requested URL returned error: 403')[0])

    def test_verification_failure_overrides_transport(self):
        for message in ('BADSIG', 'checksum mismatch', 'artifact digest mismatch', 'x509: certificate signed by unknown authority', 'certificate verify failed', 'CERTIFICATE_VERIFY_FAILED', "Command ['git', 'verify-tag'] returned non-zero exit status 1", 'sha256sum: WARNING: 1 computed checksum did NOT match'):
            self.assertFalse(retry.classify_step('Build OCI archive with SBOM and provenance', 'HTTP 503\n' + message)[0])

    def test_tests_are_never_retried(self):
        for name in ('Native functional tests', 'Run python3 scripts/test-release.py', 'Run bash -n scripts/test-image.sh', 'Unknown step'):
            self.assertFalse(retry.classify_step(name, 'HTTP 503 timeout')[0])

    def test_reports_are_parsed_and_bounded(self):
        self.assertEqual(retry.report_findings(archive(report([finding()]))), [finding()])
        self.assertEqual(retry.report_findings(archive(report([]))), [])
        self.assertIsNone(retry.report_findings(archive(None, 'runtime-test.txt')))
        with self.assertRaises(ValueError):
            retry.report_findings(archive({'unexpected': 'format'}))
        with self.assertRaises(ValueError):
            retry.report_findings(archive({'Results': [{'Vulnerabilities': [finding()]}]}))

    def test_security_artifact_digest_must_match(self):
        api = Mock()
        api.pages.return_value = [{'id': 11, 'name': 'reports-arm64', 'expired': False, 'digest': 'sha256:wrong'}]
        api.raw.return_value = archive(report([]))
        with self.assertRaises(ValueError):
            retry.security_findings(api, 42, {'name': 'build (arm64, runner)'})

    def test_retry_uses_only_blocking_findings_from_bound_policy_receipt(self):
        pending = finding()
        blocked = finding(PkgName='openssl')
        raw = json.dumps(report([pending, blocked])).encode()
        receipt = {'schema': 1, 'status': 'blocked', 'report_sha256': hashlib.sha256(raw).hexdigest(),
                   'blocked': [blocked], 'pending_architecture_fix': [pending]}
        output = io.BytesIO()
        with zipfile.ZipFile(output, 'w') as bundle:
            bundle.writestr('trivy.json', raw)
            bundle.writestr('security-gate.json', json.dumps(receipt))
        self.assertEqual(retry.report_findings(output.getvalue()), [blocked])
        receipt['report_sha256'] = 'wrong'
        output = io.BytesIO()
        with zipfile.ZipFile(output, 'w') as bundle:
            bundle.writestr('trivy.json', raw)
            bundle.writestr('security-gate.json', json.dumps(receipt))
        with self.assertRaises(ValueError):
            retry.report_findings(output.getvalue())

    def test_any_terminal_failure_prevents_all_reruns(self):
        api = Mock()
        api.pages.return_value = [
            {'id': 1, 'name': 'build', 'conclusion': 'failure', 'steps': [{'name': 'Build OCI archive with SBOM and provenance', 'conclusion': 'failure'}]},
            {'id': 2, 'name': 'tests', 'conclusion': 'failure', 'steps': [{'name': 'Native functional tests', 'conclusion': 'failure'}]}]
        api.raw.return_value = b'HTTP 503'
        self.assertFalse(retry.classify_run(api, 42, 1)[0])

    def test_unknown_failed_job_is_fail_closed(self):
        api = Mock()
        api.pages.return_value = [{'conclusion': 'failure', 'steps': []}]
        self.assertFalse(retry.classify_run(api, 42, 1)[0])

    @patch.object(retry, 'security_findings', return_value=[])
    def test_missing_report_does_not_relabel_scan_failure_as_upload_failure(self, findings):
        api = Mock()
        api.pages.return_value = [{'id': 1, 'name': 'build (arm64, runner)', 'conclusion': 'failure', 'steps': [{'name': 'Trivy security gate', 'conclusion': 'failure'}]}]
        api.raw.return_value = b'Detected OS alpine\nProcess exited with code 1\nArtifact upload HTTP 503'
        self.assertFalse(retry.classify_run(api, 42, 1)[0])
        api.raw.return_value = b'FATAL failed to download vulnerability database: HTTP 503'
        self.assertEqual(retry.classify_run(api, 42, 1)[0], 'failed')

    @patch.object(retry, 'fixes_available')
    def test_publisher_comparison_block_requires_available_packages(self, available):
        for ready in (False, True):
            api = Mock()
            api.pages.side_effect = [[{'id': 1, 'name': 'publish', 'conclusion': 'failure', 'steps': [{'name': 'Collect release comparison reports', 'conclusion': 'failure'}]}], [{'id': 11, 'name': 'release-metadata', 'expired': False}]]
            api.raw.side_effect = [b'RELEASE_NOTES_SECURITY_BLOCK arm64', archive(report([finding()]), 'notes-gate-arm64.json')]
            available.return_value = ready
            self.assertEqual(retry.classify_run(api, 42, 1)[0], 'all' if ready else False)

    @patch.object(retry, 'fixes_available')
    def test_vulnerability_waits_for_packages_then_refreshes_entire_release(self, available):
        for ready in (False, True):
            api = Mock()
            api.pages.side_effect = [[{'id': 1, 'name': 'build / build (arm64, ubuntu-24.04-arm)', 'conclusion': 'failure', 'steps': [{'name': 'Trivy security gate', 'conclusion': 'failure'}]}], [{'id': 11, 'name': 'reports-arm64', 'expired': False}]]
            api.raw.side_effect = [b'HTTP 503 on first mirror\nProcess exited with code 1', archive(report([finding()]))]
            available.return_value = ready
            self.assertEqual(retry.classify_run(api, 42, 1)[0], 'all' if ready else False)


class PackageTests(unittest.TestCase):
    def compare(self, a, b):
        # Fixture versions share the BusyBox upstream version; exercise release revisions.
        av, bv = int(a.rsplit('r', 1)[1]), int(b.rsplit('r', 1)[1])
        return '<' if av < bv else '>' if av > bv else '='

    def test_arm_lag_and_fix(self):
        self.assertFalse(retry.fixes_available([finding()], 'arm64', {'busybox': ['1.37.0-r32']}, self.compare))
        self.assertTrue(retry.fixes_available([finding()], 'arm64', {'busybox': ['1.37.0-r33']}, self.compare))
        self.assertTrue(retry.fixes_available([finding()], 'arm64', {'busybox': ['1.37.0-r34']}, self.compare))
        self.assertFalse(retry.fixes_available([finding()], 'arm64', {}, self.compare))

    def test_every_finding_needs_a_fixed_package(self):
        findings = [finding(), finding(PkgName='ssl_client')]
        self.assertFalse(retry.fixes_available(findings, 'arm64', {'busybox': ['1.37.0-r34'], 'ssl_client': ['1.37.0-r32']}, self.compare))

    def test_architecture_specific_indexes_are_read_without_installing(self):
        def response(url, timeout):
            data = ('P:busybox\nV:1.37.0-r34\nA:aarch64\n\n'
                    'P:busybox\nV:9.0-r1\nA:x86_64\n\n').encode()
            out = io.BytesIO()
            with tarfile.open(fileobj=out, mode='w:gz') as bundle:
                member = tarfile.TarInfo('APKINDEX')
                member.size = len(data)
                bundle.addfile(member, io.BytesIO(data))
            result = Mock()
            result.url = url
            result.read.return_value = out.getvalue()
            result.__enter__ = Mock(return_value=result)
            result.__exit__ = Mock(return_value=False)
            return result
        retry.available_packages.cache_clear()
        with patch.object(retry.urllib.request, 'urlopen', side_effect=response) as get:
            self.assertEqual(retry.available_packages('arm64')['busybox'], ['1.37.0-r34', '1.37.0-r34'])
            self.assertTrue(all('/aarch64/' in call.args[0] for call in get.call_args_list))
        retry.available_packages.cache_clear()

    @unittest.skipUnless(shutil.which('docker'), 'Docker is required for the real APK comparator check')
    def test_real_apk_comparator(self):
        retry.compare_versions.cache_clear()
        self.assertEqual(retry.compare_versions('1.37.0-r33', '1.37.0-r32'), '>')
        self.assertEqual(retry.compare_versions('1.37.0-r32', '1.37.0-r33'), '<')
        self.assertEqual(retry.compare_versions('1.37.0-r33', '1.37.0-r33'), '=')

    def test_alpine_comparator_uses_arguments_without_shell(self):
        retry.compare_versions.cache_clear()
        with patch.object(retry.subprocess, 'check_output', return_value='>\n') as command:
            self.assertEqual(retry.compare_versions('1.37.0-r34', '1.37.0-r33'), '>')
            self.assertNotIn('shell', command.call_args.kwargs)
        with self.assertRaises(ValueError):
            retry.compare_versions('$(bad)', '1.37.0-r33')


class EligibilityTests(unittest.TestCase):
    def check(self, candidate, latest=42):
        api = Mock()
        api.get.side_effect = [candidate, {'id': 7}, {'id': 9}, {'id': candidate['workflow_id'], 'state': 'active'}, {'object': {'sha': 'current'}}, {'workflow_runs': [{'id': latest}]}]
        return retry.eligible(api, 42)[1]

    def test_only_current_trusted_release_under_budget(self):
        self.assertEqual(self.check(run()), '')
        for candidate in (run(head_sha='old'), run(head_branch='feature'), run(workflow_id=8), run(event='pull_request'), run(head_repository={'full_name': 'fork/repo'}), run(conclusion='cancelled'), run(attempt=3), run(status='in_progress')):
            self.assertTrue(self.check(candidate))
        self.assertTrue(self.check(run(), latest=43))
        self.assertEqual(self.check(run(workflow_id=9, event='push')), '')
        self.assertTrue(self.check(run(workflow_id=9, event='pull_request')))


class SelectionTests(unittest.TestCase):
    def test_failed_ci_recovers_when_release_was_skipped(self):
        api = Mock()
        api.get.side_effect = [{'object': {'sha': 'current'}},
                               {'workflow_runs': [run(conclusion='success')]},
                               {'workflow_runs': [run(workflow_id=9, event='push')]}]
        self.assertEqual(retry.select_run(api), 42)

    def test_running_release_prevents_duplicate_work(self):
        api = Mock()
        api.get.side_effect = [{'object': {'sha': 'current'}},
                               {'workflow_runs': [run(status='in_progress')]}]
        self.assertIsNone(retry.select_run(api))

    def test_old_commit_is_not_rebuilt(self):
        api = Mock()
        api.get.side_effect = [{'object': {'sha': 'current'}},
                               {'workflow_runs': [run(head_sha='old')]},
                               {'workflow_runs': []}]
        self.assertIsNone(retry.select_run(api))


class CoordinatorTests(unittest.TestCase):
    def coordinate(self, candidate, mode='failed', after=None):
        api = Mock()
        with patch.object(retry, 'eligible', side_effect=[(candidate, ''), (after or candidate, '')]), patch.object(retry, 'classify_run', return_value=(mode, 'reason')) as classifier:
            retry.retry_release(api, 42, now=NOW)
            return api, classifier

    def test_no_retry_before_one_hour(self):
        api, classify = self.coordinate(run(updated_at='2026-12-17T11:30:00Z'))
        api.rerun_failed.assert_not_called()
        classify.assert_not_called()

    def test_first_retry_after_one_hour(self):
        api, _ = self.coordinate(run(updated_at='2026-12-17T11:00:00Z'))
        api.rerun_failed.assert_called_once_with(42)
        api.rerun_all.assert_not_called()

    def test_second_retry_waits_three_hours(self):
        api, _ = self.coordinate(run(2, updated_at='2026-12-17T10:00:00Z'))
        api.rerun_failed.assert_not_called()
        api, _ = self.coordinate(run(2, updated_at='2026-12-17T09:00:00Z'))
        api.rerun_failed.assert_called_once_with(42)

    def test_security_without_available_packages_never_reruns(self):
        api, _ = self.coordinate(run(), mode=False)
        api.rerun_failed.assert_not_called()
        api.rerun_all.assert_not_called()

    def test_corrected_packages_refresh_fingerprints(self):
        api, _ = self.coordinate(run(), mode='all')
        api.rerun_all.assert_called_once_with(42)
        api.rerun_failed.assert_not_called()

    def test_old_run_never_reruns(self):
        api, classify = self.coordinate(run(created_at='2026-12-15T05:00:00Z'))
        api.rerun_failed.assert_not_called()
        classify.assert_not_called()

    def test_parallel_manual_retry_does_not_double_queue(self):
        api, _ = self.coordinate(run(), after=run(2))
        api.rerun_failed.assert_not_called()


if __name__ == '__main__':
    unittest.main()
