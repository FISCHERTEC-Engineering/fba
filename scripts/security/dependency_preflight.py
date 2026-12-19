#!/usr/bin/env python3
"""Offline dependency-input checks, before package installation. Stdlib only.

Checks declaration/lock structure and configured source policy, not package safety.
Never resolves, downloads, imports or executes a dependency.
"""
import argparse
import base64
import binascii
import hashlib
import json
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit

NPM_NAME = r'(?:@[a-z0-9._-]+/)?[a-z0-9._-]+'
NPM_PATH = re.compile(r'(?:node_modules/' + NPM_NAME + r'/)*node_modules/' + NPM_NAME)
NPM_SPEC = re.compile(r'[0-9A-Za-z.\s<>=~^*|+_-]+')
LIFECYCLE = {'preinstall', 'install', 'postinstall', 'prepare', 'prepublish', 'preprepare', 'postprepare'}
VERSION = re.compile(r'[0-9][0-9A-Za-z.+_-]*')
PY_PIN = re.compile(r'([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[A-Za-z0-9_,.-]+\])?==([0-9][0-9A-Za-z.+_-]*)(?P<hashes>(?: --hash=sha256:[0-9a-f]{64})*)')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def npm_digest(value):
    if not isinstance(value, str) or not value.startswith('sha512-'):
        return False
    try:
        return len(base64.b64decode(value[7:], validate=True)) == 64
    except (ValueError, binascii.Error):
        return False


def approved_npm_url(value):
    if not isinstance(value, str) or any(c.isspace() or ord(c) < 32 or c == '\\' for c in value):
        return False
    try:
        url = urlsplit(value)
        return (url.scheme == 'https' and url.netloc == 'registry.npmjs.org'
                and url.path.startswith('/') and url.path.endswith('.tgz')
                and not url.query and not url.fragment)
    except ValueError:
        return False


def package_specs(item):
    for key in ('dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'):
        values = item.get(key, {})
        require(isinstance(values, dict), 'Invalid dependency declarations')
        for name, spec in values.items():
            require(re.fullmatch(NPM_NAME, name) is not None and isinstance(spec, str), 'Invalid dependency declaration')
            if spec.startswith('npm:'):
                alias, separator, spec = spec[4:].rpartition('@')
                require(separator and re.fullmatch(NPM_NAME, alias), 'Invalid registry alias')
            require(NPM_SPEC.fullmatch(spec), 'Non-registry dependency spec requires separate review')


def npm_script_inventory(manifest, packages):
    entries = {}
    for path, item in packages.items():
        if path and item.get('hasInstallScript'):
            parent_integrity = packages[path.rsplit('/node_modules/', 1)[0]].get('integrity') if item.get('inBundle') else None
            entries[path] = {'version': item['version'], 'integrity': item.get('integrity') or parent_integrity}
    for name in sorted(LIFECYCLE.intersection(manifest.get('scripts', {}))):
        command = manifest['scripts'][name]
        require(isinstance(command, str), 'Invalid root lifecycle hook')
        entries['root:' + name] = {'command_sha256': hashlib.sha256(command.encode()).hexdigest()}
    return entries


def npm_inventory(manifest, lock, reviewed_scripts):
    require(isinstance(manifest, dict) and isinstance(lock, dict), 'Invalid npm manifest/lock')
    require(lock.get('lockfileVersion') in (2, 3), 'Unsupported npm lockfile version')
    packages = lock.get('packages')
    require(isinstance(packages, dict) and isinstance(packages.get(''), dict), 'Missing lock package inventory')
    root = packages['']
    package_specs(manifest)
    for key in ('name', 'version', 'dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'):
        require(manifest.get(key, {} if key.endswith('Dependencies') or key == 'dependencies' else None) == root.get(key, {} if key.endswith('Dependencies') or key == 'dependencies' else None), 'Manifest/lock root mismatch: ' + key)
    require(not manifest.get('workspaces'), 'Workspace layout needs separate review')
    scripts, bundled = [], []
    require(len(packages) > 1, 'Empty resolved lockfile')
    for path, item in packages.items():
        if path == '':
            continue
        # Never print arbitrary dependency paths/URLs on failure (could contain credentials).
        require(isinstance(path, str) and NPM_PATH.fullmatch(path), 'Unsupported npm package path')
        require(isinstance(item, dict) and isinstance(item.get('version'), str) and VERSION.fullmatch(item['version']), 'Package is not exactly versioned')
        require(not item.get('link'), 'Linked dependency needs separate review')
        package_specs(item)
        if item.get('inBundle') is True:
            parent = path.rsplit('/node_modules/', 1)[0]
            require(parent != path and parent in packages and isinstance(packages[parent], dict), 'Bundled entry without parent')
            require(approved_npm_url(packages[parent].get('resolved')) and npm_digest(packages[parent].get('integrity')), 'Missing integrity-protected bundle parent')
            require(not item.get('resolved') and not item.get('integrity'), 'Unexpected bundled source metadata')
            bundled.append(path)
        else:
            require(approved_npm_url(item.get('resolved')), 'Unapproved npm tarball source')
            require(npm_digest(item.get('integrity')), 'Missing/invalid npm SHA-512 integrity')
            name = item.get('name') or path.rsplit('node_modules/', 1)[-1]
            require(isinstance(name, str) and re.fullmatch(NPM_NAME, name), 'Invalid tarball package name')
            expected = 'https://registry.npmjs.org/' + name + '/-/' + name.rsplit('/', 1)[-1] + '-' + item['version'] + '.tgz'
            require(item['resolved'] == expected, 'Tarball name/version mismatch')
        if item.get('hasInstallScript'):
            scripts.append(path)
    active = npm_script_inventory(manifest, packages)
    require(isinstance(reviewed_scripts, dict) and reviewed_scripts == active, 'New or changed lifecycle script: require independent review of exact version/integrity and catalog update')
    return {'packages': len(packages) - 1, 'bundled_entries': len(bundled), 'lifecycle_script_entries': len(active), 'integrity': 'lock metadata checked'}


def python_inventory(content, strict):
    entries, hash_mode = {}, False
    for number, line in enumerate(content.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if line == '--require-hashes' and strict and not hash_mode:
            hash_mode = True
            continue
        match = PY_PIN.fullmatch(line)
        require(match is not None, f'Unsupported requirement or source directive at line {number}')
        name = re.sub(r'[-_.]+', '-', match[1]).lower()
        require(name not in entries, f'Duplicate Python package at line {number}')
        require(bool(match['hashes']) == strict, f'Unexpected/missing SHA-256 at line {number}')
        entries[name] = match[2]
    require(entries, 'Empty Python package list')
    require(not strict or hash_mode, 'Missing --require-hashes in lockfile')
    return {'packages': len(entries), 'integrity': 'lock metadata checked' if strict else 'UNLOCKED_TRANSITIVE_DEPENDENCIES', 'transitive_completeness': 'not verified offline'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('npm', 'python-lock', 'python-pins'))
    parser.add_argument('--root', type=Path, default=Path('.'))
    parser.add_argument('--lock', type=Path, help='Python lock/requirements path override')
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    root = args.root
    try:
        paths = ([root / 'package.json', root / 'package-lock.json'] if args.mode == 'npm' else
                 [args.lock or root / 'backend' / ('requirements.lock' if args.mode == 'python-lock' else 'requirements.txt')])
        raw = [path.read_bytes() for path in paths]
        if args.mode == 'npm':
            require(not (root / '.npmrc').exists() and not (root / '.npmrc').is_symlink(), 'Project npm configuration requires explicit source-policy review')
            scripts = root / 'scripts/security/dependency-script-baseline.json'
            scripts_raw = scripts.read_bytes()
            report = npm_inventory(*(json.loads(value) for value in raw), json.loads(scripts_raw))
            report['script_baseline_sha256'] = hashlib.sha256(scripts_raw).hexdigest()
        else:
            report = python_inventory(raw[0].decode('utf-8'), args.mode == 'python-lock')
        report.update({'mode': args.mode, 'input_sha256': {path.name: hashlib.sha256(value).hexdigest() for path, value in zip(paths, raw)}, 'status': 'STRUCTURE_OK', 'package_safety': 'NOT_VERIFIED'})
    except (OSError, ValueError, UnicodeError, TypeError) as exc:
        # json errors can include untrusted fragments; never emit arbitrary file contents.
        message = str(exc) if type(exc) is ValueError else type(exc).__name__
        print('Dependency preflight failed: ' + message, file=sys.stderr)
        return 1
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
