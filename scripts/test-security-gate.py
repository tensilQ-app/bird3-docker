"""Architecture availability must neither block unrelated fixes nor waive installable fixes."""
import copy
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('gate', Path(__file__).with_name('security-gate.py'))
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


def version(left, right):
    def key(s):
        return tuple(int(x) for x in s.replace('-r', '.').split('.'))
    return '=' if left == right else ('<' if key(left) < key(right) else '>')


class GateTests(unittest.TestCase):
    def setUp(self):
        self.finding = {'PkgName': 'busybox', 'InstalledVersion': '1.37.0-r32', 'FixedVersion': '1.37.0-r33',
                        'VulnerabilityID': 'CVE-TEST-1', 'Severity': 'HIGH'}
        self.report = {'Metadata': {'OS': {'Family': 'alpine', 'Name': '3.24.4'}},
                       'Results': [{'Type': 'alpine', 'Vulnerabilities': [self.finding]}]}

    def evaluate(self, versions):
        return gate.evaluate(self.report, 'arm64', versions, version)

    def test_fix_not_in_target_repository_does_not_block_other_updates(self):
        result = self.evaluate({'busybox': ['1.37.0-r32']})
        self.assertEqual(result['status'], 'pass')
        self.assertEqual(result['pending_architecture_fix'], [self.finding])

    def test_amd64_fix_does_not_imply_arm64_fix(self):
        self.assertEqual(self.evaluate({'busybox': ['1.37.0-r32']})['status'], 'pass')
        self.assertEqual(gate.evaluate(self.report, 'amd64', {'busybox': ['1.37.0-r34']}, version)['status'], 'blocked')

    def test_available_fix_blocks(self):
        for candidate in ('1.37.0-r33', '1.37.0-r34'):
            self.assertEqual(self.evaluate({'busybox': [candidate]})['blocked'], [self.finding])

    def test_pending_package_does_not_excuse_other_installable_fix(self):
        other = dict(self.finding, PkgName='openssl', InstalledVersion='3.5.9-r0', FixedVersion='3.5.10-r0')
        self.report['Results'][0]['Vulnerabilities'].append(other)
        result = self.evaluate({'busybox': ['1.37.0-r32'], 'openssl': ['3.5.10-r0']})
        self.assertEqual(result['blocked'], [other])
        self.assertEqual(result['pending_architecture_fix'], [self.finding])

    def test_no_fix_preserves_existing_unfixed_policy(self):
        del self.finding['FixedVersion']
        self.assertEqual(self.evaluate({})['status'], 'pass')

    def test_missing_package_is_unknown_and_fails(self):
        with self.assertRaises(ValueError):
            self.evaluate({})

    def test_non_alpine_finding_cannot_be_waived(self):
        self.report['Results'][0]['Type'] = 'other'
        with self.assertRaises(ValueError):
            self.evaluate({'busybox': ['1.37.0-r32']})

    def test_malformed_scan_fails(self):
        for report in ({}, {'Results': []}, dict(self.report, Metadata={})):
            with self.assertRaises(ValueError):
                gate.evaluate(report, 'arm64', {}, version)

    def test_ambiguous_fixed_version_fails(self):
        self.finding['FixedVersion'] = '1.37.0-r33, 1.38.0-r1'
        with self.assertRaises(ValueError):
            self.evaluate({'busybox': ['1.37.0-r32']})

    def test_inconsistent_scan_fails(self):
        self.finding['InstalledVersion'] = '1.37.0-r34'
        with self.assertRaises(ValueError):
            self.evaluate({'busybox': ['1.37.0-r34']})

    def test_index_selects_target_architecture(self):
        text = 'P:busybox\nV:1.37.0-r34\nA:x86_64\n\nP:busybox\nV:1.37.0-r32\nA:aarch64\n\n'
        self.assertEqual(gate.parse_indexes(text, 'aarch64'), {'busybox': {'1.37.0-r32'}})


if __name__ == '__main__':
    unittest.main()
