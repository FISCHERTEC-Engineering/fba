#!/usr/bin/env python3
"""Record changed files and exact diff digest without reading issue/PR messages.
This inventory requests independent review; it does not attest approval.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

SHA = re.compile(r'[0-9a-f]{40}')


def git(*args):
    return subprocess.check_output(['git', *args], stderr=subprocess.DEVNULL)


def sensitive(path):
    lower = path.lower()
    return (lower.startswith(('.github/', 'scripts/security/', 'docs/security/', 'supabase/migrations/', 'docker/'))
            or lower.endswith(('.sql', '.lock', 'package.json', 'package-lock.json', 'dockerfile', 'agents.md', '.npmrc', 'pyproject.toml'))
            or any(word in lower for word in ('auth', 'permission', 'tenant', 'secret', 'privacy', 'credential', 'session', 'token', 'restore', 'requirements', 'entitlement', 'signature')))


def main():
    head = git('rev-parse', 'HEAD').decode().strip()
    base = os.environ.get('GITHUB_BASE_SHA') or os.environ.get('GITHUB_BEFORE_SHA', '')
    report = {'head': head, 'review_status': 'NOT_REVIEWED', 'issue_content_used': False}
    if SHA.fullmatch(base) and base != '0' * 40:
        # On a PR the checkout is the test-merge tree; compare against the supplied base.
        # For a push use the exact before/after trees, not a heuristic history scan.
        paths = git('diff', '--no-ext-diff', '--no-textconv', '--no-renames', '--name-only', '-z', base, head, '--')
        diff = git('diff', '--no-ext-diff', '--no-textconv', '--no-renames', '--binary', base, head, '--')
        names = [name.decode('utf-8', 'surrogateescape') for name in paths.split(b'\0') if name]
        report.update({'base': base, 'diff_sha256': hashlib.sha256(diff).hexdigest(),
                       'changed_count': len(names), 'sensitive_paths': [name for name in names if sensitive(name)],
                       'classification': 'heuristic; review entire diff independently'})
    else:
        report['comparison'] = 'BASE_UNAVAILABLE; independent review still required'
    out = Path('security-evidence/change-review.json')
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    print('Diff review inventory saved; no approval asserted.')


if __name__ == '__main__':
    main()
