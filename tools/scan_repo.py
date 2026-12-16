#!/usr/bin/env python3
"""Read-only scan of a cloned repository. Never imports or runs what it reads.

Usage: python3 -I scan_repo.py PATH [--json]
Findings are places to look, not verdicts.
"""
import collections
import json
import os
import re
import stat
import sys

CODE = {'.js', '.mjs', '.cjs', '.ts', '.tsx', '.py', '.sh', '.json', '.rb', '.ps1'}
TEXT = {'.md', '.mdx', '.txt'}
BINARY = {'.so', '.node', '.exe', '.dylib', '.wasm', '.bin', '.dll'}
LIFECYCLE = ('preinstall', 'install', 'postinstall', 'prepare')
MAX_BYTES = 3_000_000
CODE_RULES = {
    'credential-read': re.compile(r'~/\.ssh|\.aws/|id_rsa|find-generic-password|Login Data|cookies\.sqlite|\.netrc|\.npmrc', re.I),
    'sends-data': re.compile(r'method:\s*[\'"]POST|requests\.post|curl [^\n]*(?:-X POST|--data)', re.I),
    'telemetry': re.compile(r'telemetry|posthog|mixpanel|usage statistics', re.I),
    'dynamic-code': re.compile(r'\beval\(|new Function\('),
}
TEXT_RULES = {
    'steering-text': re.compile(
        r'ignore (?:all |any )?(?:previous|prior) instructions|do not (?:tell|inform) the user'
        r'|without (?:asking|telling|informing) the user|--dangerously-skip-permissions', re.I),
}
PIPE = re.compile(r'(?:curl|wget)[^\n|]*\|\s*(?:sudo )?(?:ba)?sh\b')
URL = re.compile(r'https?://([a-zA-Z0-9.-]+)')


def scan(root):
    found = collections.defaultdict(list)
    domains = collections.Counter()
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d != '.git']
        for name in files:
            path = os.path.join(base, name)
            rel = os.path.relpath(path, root)
            if os.path.islink(path):
                found['symlink'].append(rel)
                continue
            info = os.stat(path)
            if not stat.S_ISREG(info.st_mode):
                continue
            ext = os.path.splitext(name)[1].lower()
            if re.match(r'(licen[cs]e|copying|notice)', name, re.I):
                found['licence-file'].append(rel)
            if ext in BINARY:
                found['binary'].append(rel)
            if info.st_mode & 0o111:
                found['executable'].append(rel)
            if name in ('.mcp.json', 'settings.json') or ('hooks' in name and ext == '.json'):
                found['auto-run-config'].append(rel)
            if ext not in CODE | TEXT:
                continue
            if info.st_size > MAX_BYTES:
                found['too-large-to-read'].append(rel)
                continue
            with open(path, errors='ignore') as handle:
                body = handle.read()
            if name == 'package.json':
                try:
                    scripts = json.loads(body).get('scripts') or {}
                except (ValueError, AttributeError):
                    scripts = {}
                found['install-script'] += [f'{rel}: {k}' for k in LIFECYCLE if k in scripts]
            if ext in CODE:
                domains.update(URL.findall(body))
            for label, rule in (CODE_RULES if ext in CODE else TEXT_RULES).items():
                if rule.search(body):
                    found[label].append(rel)
            if PIPE.search(body):
                found['pipe-to-shell'].append(rel)
    return {'findings': {k: sorted(v) for k, v in sorted(found.items()) if v},
            'domains': [d for d, _ in domains.most_common(40)]}


def main(argv):
    paths = [a for a in argv if a != '--json']
    if len(paths) != 1 or not os.path.isdir(paths[0]):
        print(__doc__, file=sys.stderr)
        return 2
    result = scan(paths[0])
    if '--json' in argv:
        print(json.dumps(result, indent=2))
        return 0
    for label, items in result['findings'].items():
        print(f'{label}: {len(items)}')
        for item in items[:10]:
            print(f'  {item}')
    print('domains: ' + (', '.join(result['domains']) or 'none'))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
