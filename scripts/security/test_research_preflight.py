import base64
import copy
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
import os
import sys

from dependency_preflight import npm_inventory, npm_script_inventory, python_inventory
from change_review import sensitive

HASH = 'sha512-' + base64.b64encode(b'a' * 64).decode()
SH = 'a' * 64
MANIFEST = {'name': 'synthetic', 'version': '1.0.0', 'dependencies': {'sample': '1.0.0'}}
LOCK = {'lockfileVersion': 3, 'packages': {'': copy.deepcopy(MANIFEST), 'node_modules/sample': {'version': '1.0.0', 'resolved': 'https://registry.npmjs.org/sample/-/sample-1.0.0.tgz', 'integrity': HASH}}}

class NpmTest(unittest.TestCase):
    def setUp(self):
        self.manifest = copy.deepcopy(MANIFEST)
        self.lock = copy.deepcopy(LOCK)
        self.entry = self.lock['packages']['node_modules/sample']

    def check(self, scripts=None):
        return npm_inventory(self.manifest, self.lock, scripts or {})

    def test_valid(self):
        self.assertEqual(self.check()['packages'], 1)

    def test_bad_sources(self):
        for url in ['http://registry.npmjs.org/x.tgz', 'https://registry.npmjs.org.evil.test/x.tgz', 'https://user:pass@registry.npmjs.org/x.tgz', 'https://registry.npmjs.org/x.tgz?secret=x', 'file:../x', 'git+https://example.test/x', '', None]:
            with self.subTest(url=url):
                self.entry['resolved'] = url
                with self.assertRaises(ValueError):
                    self.check()

    def test_integrity(self):
        for value in ['', 'sha512-AAAA', 'sha1-' + 'a'*28, None]:
            self.entry['integrity'] = value
            with self.assertRaises(ValueError):
                self.check()

    def test_tarball_version_mismatch(self):
        self.entry['resolved'] = 'https://registry.npmjs.org/sample/-/sample-2.0.0.tgz'
        with self.assertRaises(ValueError):
            self.check()

    def test_manifest_mismatch(self):
        self.manifest['dependencies']['sample'] = '2.0.0'
        with self.assertRaises(ValueError):
            self.check()

    def test_direct_and_transitive_non_registry(self):
        self.entry['dependencies'] = {'bad': 'https://example.test/a.tgz'}
        with self.assertRaises(ValueError):
            self.check()
        self.entry.pop('dependencies')
        self.manifest['dependencies']['sample'] = 'file:../sample'
        self.lock['packages']['']['dependencies']['sample'] = 'file:../sample'
        with self.assertRaises(ValueError):
            self.check()

    def test_registry_alias(self):
        self.entry['dependencies'] = {'alias': 'npm:@scope/name@^1.0.0'}
        self.check()

    def test_bundle_requires_parent(self):
        entries = self.lock['packages']
        entries['node_modules/sample/node_modules/bundled'] = {'version': '1.2.3', 'inBundle': True}
        self.assertEqual(self.check()['bundled_entries'], 1)
        entries.pop('node_modules/sample')
        with self.assertRaises(ValueError):
            self.check()

    def test_new_and_changed_lifecycle_script(self):
        self.entry['hasInstallScript'] = True
        with self.assertRaises(ValueError):
            self.check()
        baseline = npm_script_inventory(self.manifest, self.lock['packages'])
        self.check(baseline)
        self.entry['version'] = '1.0.1'
        self.entry['resolved'] = 'https://registry.npmjs.org/sample/-/sample-1.0.1.tgz'
        with self.assertRaises(ValueError):
            self.check(baseline)

    def test_root_lifecycle_hook(self):
        self.manifest['scripts'] = {'preinstall': 'echo synthetic'}
        with self.assertRaises(ValueError):
            self.check()
        baseline = npm_script_inventory(self.manifest, self.lock['packages'])
        self.check(baseline)
        self.manifest['scripts']['preinstall'] = 'echo changed'
        with self.assertRaises(ValueError):
            self.check(baseline)

class PythonTest(unittest.TestCase):
    def test_hash_lock(self):
        self.assertEqual(python_inventory(f'--require-hashes\nsample==1.0 --hash=sha256:{SH}\n', True)['packages'], 1)

    def test_pins_are_not_full_lock(self):
        self.assertEqual(python_inventory('sample[extra]==1.0\n', False)['integrity'], 'UNLOCKED_TRANSITIVE_DEPENDENCIES')

    def test_reject_untrusted_directives(self):
        for line in ['--extra-index-url https://example.test', '-r other.txt', '-e .', 'sample @ https://example.test/x.whl', 'sample>=1', 'sample==1.*', 'sample==1.0; python_version>"3"', 'sample==1.0 --hash=sha256:abc']:
            with self.subTest(line=line), self.assertRaises(ValueError):
                python_inventory(line, False)

    def test_hash_required(self):
        for line in ['sample==1.0', '--require-hashes\nsample==1.0', f'sample==1.0 --hash=sha256:{SH}']:
            with self.subTest(line=line), self.assertRaises(ValueError):
                python_inventory(line, True)

    def test_duplicate_normalized_name(self):
        with self.assertRaises(ValueError):
            python_inventory('my_pkg==1\nmy-pkg==1\n', False)

class ReviewTest(unittest.TestCase):
    def test_sensitive_paths(self):
        for path in ('AGENTS.md', '.github/workflows/ci.yml', 'backend/requirements.lock', 'src/auth.ts', 'supabase/migrations/1.sql', 'Dockerfile'):
            self.assertTrue(sensitive(path), path)
        self.assertFalse(sensitive('src/UI.tsx'))

    def test_exact_diff_no_approval(self):
        script = Path(__file__).with_name('change_review.py').resolve()
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            def git(*args):
                return subprocess.check_output(['git', *args], cwd=root, stderr=subprocess.DEVNULL).decode().strip()
            git('init', '-q'); git('config', 'user.name', 'Synthetic'); git('config', 'user.email', 'synthetic@example.test')
            (root/'auth.py').write_text('before\n'); git('add', '.'); git('commit', '-qm', 'base'); base = git('rev-parse', 'HEAD')
            (root/'auth.py').write_text('after\n'); git('add', '.'); git('commit', '-qm', 'head')
            env = dict(os.environ, GITHUB_BASE_SHA=base, GITHUB_BEFORE_SHA='')
            subprocess.run([sys.executable, '-I', script], cwd=root, env=env, check=True, stdout=subprocess.DEVNULL)
            report = json.loads((root/'security-evidence/change-review.json').read_text())
            self.assertEqual(report['head'], git('rev-parse','HEAD'))
            self.assertEqual(report['review_status'], 'NOT_REVIEWED')
            self.assertEqual(report['sensitive_paths'], ['auth.py'])
            self.assertEqual(len(report['diff_sha256']), 64)

if __name__ == '__main__':
    unittest.main()
