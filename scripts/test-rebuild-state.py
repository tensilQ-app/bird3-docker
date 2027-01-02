"""Regression tests for skip decisions and fail-closed public-registry reads."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import subprocess
import unittest
from unittest.mock import patch
import urllib.error

spec = importlib.util.spec_from_file_location('state', Path(__file__).with_name('rebuild-state.py'))
state = importlib.util.module_from_spec(spec)
spec.loader.exec_module(state)


class DecisionTests(unittest.TestCase):
    def setUp(self):
        self.inputs = {'schema': 1, 'version': '3.4.0', 'architecture': 'amd64', 'base': 'sha256:base', 'packages': {'build': ['gcc-1', 'musl-1'], 'runtime': ['musl-1']}, 'packaging': 'recipe'}

    def test_unchanged_skips(self):
        a = state.fingerprint(self.inputs)
        self.assertFalse(state.decision(a, a))

    def test_any_input_change_rebuilds(self):
        previous = state.fingerprint(self.inputs)
        for key, value in [('version', '3.4.1'), ('architecture', 'arm64'), ('base', 'sha256:new'), ('packaging', 'changed'), ('packages', {'build': ['gcc-2', 'musl-1'], 'runtime': ['musl-1']})]:
            with self.subTest(key=key):
                current = dict(self.inputs, **{key: value})
                self.assertTrue(state.decision(state.fingerprint(current), previous))
        current = copy.deepcopy(self.inputs)
        current['packages']['runtime'] = ['musl-2']
        self.assertTrue(state.decision(state.fingerprint(current), previous))

    def test_force_and_first_baseline(self):
        digest = state.fingerprint(self.inputs)
        self.assertTrue(state.decision(digest, digest, force=True))
        self.assertTrue(state.decision(digest, ''))

    def test_serialization_order_does_not_trigger_rebuild(self):
        self.assertEqual(state.fingerprint(self.inputs), state.fingerprint(dict(reversed(list(self.inputs.items())))))

    def test_recipe_matches_both_actual_stages(self):
        base, groups = state.recipe()
        self.assertEqual(base, 'alpine:3.24')
        self.assertIn('build-base', groups['build'])
        self.assertIn('libssh', groups['runtime'])
        self.assertIn('libssh-dev', groups['build'])

    def test_unrecognized_recipe_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'Dockerfile'
            path.write_text('FROM alpine:edge AS build\n')
            with self.assertRaises(ValueError):
                state.recipe(path)


class PackagingTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        root_patch = patch.object(state, 'ROOT', self.root)
        root_patch.start()
        self.addCleanup(root_patch.stop)
        self.git('init', '-q')
        self.git('config', 'user.name', 'Test')
        self.git('config', 'user.email', 'test@example.invalid')
        self.build_paths = ('Dockerfile', '.dockerignore', 'LICENSE', 'licenses/notice',
                            'keys/bird-release.asc', 'scripts/check-release.py',
                            'scripts/collect-licenses.py', '.github/workflows/build.yml',
                            '.github/workflows/release.yml')
        for name in (*self.build_paths, *sorted(state.NON_BUILD_PATHS)):
            self.write(name, 'original\n')
        self.git('add', '.')
        self.git('commit', '-qm', 'Published build')
        self.revision = self.git('rev-parse', 'HEAD')
        self.base_inputs = {'schema': 1, 'version': '3.4.1', 'architecture': 'amd64',
                            'base': 'sha256:base', 'base_digests': ['sha256:index'],
                            'packages': {'build': ['gcc-1'], 'runtime': ['musl-1']}}
        # Calculate the old hash independently, exactly as the former probe did.
        digest = hashlib.sha256()
        for name in sorted((*self.build_paths, *state.NON_BUILD_PATHS)):
            digest.update(name.encode() + b'\0' + (self.root / name).read_bytes() + b'\0')
        self.legacy_hash = digest.hexdigest()
        self.labels = {state.LABEL: state.fingerprint(dict(self.base_inputs, packaging=self.legacy_hash)),
                       state.REVISION_LABEL: self.revision}

    def git(self, *args):
        return subprocess.check_output(('git', '-C', str(self.root), *args), text=True).strip()

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)

    def inputs(self, **changes):
        return dict(self.base_inputs, packaging=state.packaging_hash(), **changes)

    def test_legacy_hash_matches_published_revision(self):
        self.assertEqual(state.packaging_hash(self.revision, legacy=True), self.legacy_hash)

    def test_notes_and_maintenance_changes_do_not_rebuild_legacy_image(self):
        original = state.packaging_hash()
        for name in state.NON_BUILD_PATHS:
            self.write(name, 'updated notes or tests\n')
        self.git('add', '.')
        self.git('commit', '-qm', 'Metadata-only changes')
        self.assertEqual(state.packaging_hash(), original)
        self.assertNotEqual(state.packaging_hash(legacy=True), self.legacy_hash)
        for arch in ('amd64', 'arm64'):
            with self.subTest(arch=arch):
                base = dict(self.base_inputs, architecture=arch)
                labels = dict(self.labels, **{state.LABEL: state.fingerprint(dict(base, packaging=self.legacy_hash))})
                self.assertFalse(state.needs_rebuild(dict(base, packaging=original), labels))

    def test_notes_only_skip_with_new_fingerprint_without_history_access(self):
        previous = state.fingerprint(self.inputs())
        self.write('scripts/release-notes.py', 'new notes\n')
        self.write('scripts/test-release-notes.py', 'new tests\n')
        with patch.object(state, 'ensure_revision', side_effect=AssertionError('Unexpected history access')):
            self.assertFalse(state.needs_rebuild(self.inputs(), {state.LABEL: previous}))

    def test_previous_filtered_fingerprint_skips_retry_coordinator_changes(self):
        old = state.packaging_hash(self.revision, old_filter=True)
        previous = state.fingerprint(dict(self.base_inputs, packaging=old))
        for name in state.RETRY_PATHS:
            self.write(name, 'updated retry coordination')
        self.git('add', '.')
        self.git('commit', '-qm', 'Retry coordinator only')
        labels = {state.LABEL: previous, state.REVISION_LABEL: self.revision}
        self.assertFalse(state.needs_rebuild(self.inputs(), labels))
        self.write('Dockerfile', 'actual build change')
        self.assertTrue(state.needs_rebuild(self.inputs(), labels))

    def test_real_build_file_changes_rebuild(self):
        for name in self.build_paths:
            with self.subTest(name=name):
                self.write(name, 'real build change\n')
                try:
                    self.assertTrue(state.needs_rebuild(self.inputs(), self.labels))
                finally:
                    self.write(name, 'original\n')

    def test_new_and_removed_build_files_rebuild(self):
        self.write('scripts/new-build-step.py', 'new step\n')
        self.git('add', 'scripts/new-build-step.py')
        self.assertTrue(state.needs_rebuild(self.inputs(), self.labels))
        self.git('rm', '-f', 'scripts/new-build-step.py')
        self.git('rm', 'licenses/notice')
        self.assertTrue(state.needs_rebuild(self.inputs(), self.labels))

    def test_external_input_changes_rebuild_legacy_image(self):
        for key, value in (
            ('version', '3.4.2'), ('base', 'sha256:new-base'),
            ('base_digests', ['sha256:new-index']),
            ('packages', {'build': ['gcc-2'], 'runtime': ['musl-1']}),
            ('packages', {'build': ['gcc-1'], 'runtime': ['musl-2']}),
        ):
            with self.subTest(key=key, value=value):
                self.assertTrue(state.needs_rebuild(self.inputs(**{key: value}), self.labels))

    def test_force_missing_or_unverifiable_baseline_never_skips(self):
        self.assertTrue(state.needs_rebuild(self.inputs(), self.labels, force=True))
        self.assertTrue(state.needs_rebuild(self.inputs(), {}))
        self.assertTrue(state.needs_rebuild(self.inputs(), {state.LABEL: self.labels[state.LABEL]}))
        with patch.object(state, 'ensure_revision', side_effect=subprocess.CalledProcessError(1, 'git fetch')):
            with self.assertRaises(subprocess.CalledProcessError):
                state.needs_rebuild(self.inputs(), self.labels)

    def test_shallow_checkout_fetches_published_revision(self):
        self.write('scripts/release-notes.py', 'metadata-only\n')
        self.git('commit', '-qam', 'Metadata update')
        with tempfile.TemporaryDirectory() as tmp:
            shallow = Path(tmp) / 'shallow'
            subprocess.check_output(('git', 'clone', '-q', '--depth=1', self.root.as_uri(), str(shallow)))
            with patch.object(state, 'ROOT', shallow):
                self.assertNotEqual(subprocess.run(('git', '-C', str(shallow), 'cat-file', '-e',
                                                   self.revision), capture_output=True).returncode, 0)
                self.assertFalse(state.needs_rebuild(self.inputs(), self.labels))


class RegistryTests(unittest.TestCase):
    def registry(self):
        return object.__new__(state.Registry)

    def test_only_missing_tag_is_baseline(self):
        for code in (401, 403, 429, 500):
            with self.subTest(code=code), patch.object(state.Registry, 'index', side_effect=urllib.error.HTTPError('https://ghcr.io/', code, 'error', {}, None)):
                with self.assertRaises(urllib.error.HTTPError):
                    self.registry().labels('3.4.0', 'amd64')
        with patch.object(state.Registry, 'index', side_effect=urllib.error.HTTPError('https://ghcr.io/', 404, 'missing', {}, None)):
            self.assertEqual(self.registry().labels('3.4.0', 'amd64'), {})

    def test_select_architecture_and_ignore_attestations(self):
        manifest = lambda arch, digest: {'platform': {'os': 'linux', 'architecture': arch}, 'digest': digest}
        index = {'manifests': [manifest('amd64', 'amd'), manifest('arm64', 'arm'), {'platform': {'os': 'unknown', 'architecture': 'unknown'}, 'digest': 'attestation'}]}
        with patch.object(state.Registry, 'index', return_value=(index, 'index')), patch.object(state.Registry, 'get', side_effect=[({'config': {'digest': 'config'}}, 'digest'), ({'config': {'Labels': {state.LABEL: 'expected'}}}, 'config')]) as get:
            self.assertEqual(self.registry().labels('3.4.0', 'arm64'), {state.LABEL: 'expected'})
            self.assertEqual(get.call_args_list[0].args, ('manifests', 'arm'))

    def test_missing_or_duplicate_platform_fails(self):
        for entries in ([], [{'platform': {'os': 'linux', 'architecture': 'amd64'}, 'digest': 'a'}] * 2):
            with patch.object(state.Registry, 'index', return_value=({'manifests': entries}, 'index')):
                with self.assertRaises(ValueError):
                    self.registry().labels('3.4.0', 'amd64')

    def test_missing_label_produces_one_baseline_rebuild(self):
        index = {'manifests': [{'platform': {'os': 'linux', 'architecture': 'amd64'}, 'digest': 'a'}]}
        with patch.object(state.Registry, 'index', return_value=(index, 'index')), patch.object(state.Registry, 'get', side_effect=[({'config': {'digest': 'config'}}, 'digest'), ({'config': {}}, 'config')]):
            self.assertEqual(self.registry().labels('3.4.0', 'amd64'), {})


if __name__ == '__main__':
    unittest.main()
