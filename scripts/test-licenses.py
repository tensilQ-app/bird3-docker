"""Source provenance, original notices and hostile archives must be handled safely."""
import hashlib
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('legal', Path(__file__).with_name('collect-licenses.py'))
legal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(legal)


def archive(files):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w:gz') as output:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            if isinstance(data, tuple):
                info.type = tarfile.SYMTYPE
                info.linkname = data[0]
                output.addfile(info)
            else:
                info.size = len(data)
                info.mode = 0o644
                output.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


class LicenseTests(unittest.TestCase):
    def test_exact_source_identity_and_license_required(self):
        text = 'P:busybox\nV:1.37.0-r32\nL:GPL-2.0-only\no:busybox\nc:' + 'a' * 40
        self.assertEqual(legal.inventory(text)[0]['commit'], 'a' * 40)
        for invalid in (text.replace('GPL-2.0-only', 'UNKNOWN'), text.replace('a' * 40, 'latest'), 'P:busybox'):
            with self.assertRaises(ValueError):
                legal.inventory(invalid)

    def test_checksum_list_cannot_skip_or_duplicate_inputs(self):
        checksum = hashlib.sha512(b'source').hexdigest()
        self.assertEqual(legal.checksums(f'sha512sums="{checksum}  source.tar.gz"'), {'source.tar.gz': checksum})
        for invalid in ('source="https://example.invalid/file"', 'sha512sums="SKIP file"',
                        f'sha512sums="{checksum} file\n{checksum} file"'):
            with self.assertRaises(ValueError):
                legal.checksums(invalid)

    def test_no_source_recipe_is_preserved(self):
        self.assertEqual(legal.checksums('pkgname=alpine-base\n'), {})

    def test_paths_cannot_leave_bundle(self):
        for name in ('/etc/passwd', '../file', 'a/../../file'):
            with self.assertRaises(ValueError):
                legal.safe_path(name)

    def test_pinned_recipe_preserves_local_sources_and_patches(self):
        root = 'aports-' + 'a' * 40 + '-main-busybox/main/busybox/'
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)
            legal.unpack_recipe(archive({root + 'APKBUILD': b'recipe', root + 'fix.patch': b'patch'}),
                                'busybox', 'a' * 40, output)
            self.assertEqual((output / 'fix.patch').read_bytes(), b'patch')

    def test_wrong_revision_and_external_symlinks_fail(self):
        root = 'aports-' + 'a' * 40 + '-main-busybox/main/busybox/'
        for files in ({root.replace('a' * 40, 'b' * 40) + 'APKBUILD': b'recipe'},
                      {root + 'APKBUILD': b'recipe', root + 'escape': ('../../../../etc/passwd',)}):
            with tempfile.TemporaryDirectory() as tmp, self.assertRaises(ValueError):
                legal.unpack_recipe(archive(files), 'busybox', 'a' * 40, Path(tmp))

    def test_permissive_notices_are_not_replaced_with_generic_license(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'source.tar.gz'
            path.write_bytes(archive({'musl/COPYRIGHT': b'Original musl copyright and grant',
                                      'zlib/README': b'Original zlib notice', 'zlib/zlib.h': b'Original header grant',
                                      'code/file.c': b'ordinary code'}))
            destination = Path(tmp) / 'notices'
            self.assertEqual(legal.copy_notices(path, destination), 3)
            self.assertEqual((destination / 'musl/COPYRIGHT').read_bytes(), b'Original musl copyright and grant')
            self.assertFalse((destination / 'code/file.c').exists())

    def test_bundle_manifest_covers_actual_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / 'source').write_bytes(b'source')
            legal.seal(path)
            import json
            self.assertEqual(json.loads((path / 'SHA256SUMS.json').read_text()),
                             {'source': hashlib.sha256(b'source').hexdigest()})

    def test_embedded_bsd_grant_is_preserved_completely(self):
        header = b'/* Copyright Example authors\nRedistribution permitted under these conditions.\nNO WARRANTY. */'
        self.assertEqual(legal.leading_notice(header + b'\n#include <stdio.h>\nint main() {}', '.c'), header)
        self.assertEqual(legal.leading_notice(b'int ordinary_code;\n', '.c'), b'')

    def test_corrupted_alpine_local_input_blocks_collection(self):
        root = 'aports-' + 'a' * 40 + '-main-busybox/main/busybox/'
        expected = hashlib.sha512(b'original patch').hexdigest()
        raw = archive({root + 'APKBUILD': f'sha512sums="{expected} fix.patch"'.encode(),
                       root + 'fix.patch': b'corrupted patch'})
        with tempfile.TemporaryDirectory() as tmp, patch.object(legal, 'request', return_value=io.BytesIO(raw)):
            with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
                legal.collect_origin(('busybox', 'a' * 40), Path(tmp) / 'sources', Path(tmp) / 'notices')


if __name__ == '__main__':
    unittest.main()
