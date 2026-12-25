#!/usr/bin/env python3
"""Dependency vulnerability scan for Minnow's vendored/system/runtime deps.

Checks vendored mbedTLS version, detected OpenSSL version, and pinned Python
requirements in examples/ against the OSV API (https://osv.dev). Offline mode
still reports versions and exits successfully with a SKIP for online lookup.

Usage: python3 test/dependency_scan.py [--offline]
"""
import glob
import json
import os
import re
import subprocess
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OFFLINE = '--offline' in sys.argv
PASS = 0
FAIL = 0


def ok(name, detail=''):
    global PASS
    PASS += 1
    print('DEPS-PASS ' + name + ((' ' + detail) if detail else ''), flush=True)


def bad(name, detail=''):
    global FAIL
    FAIL += 1
    print('DEPS-FAIL ' + name + ((' ' + detail) if detail else ''), flush=True)


def query_osv(ecosystem, name, version):
    body = json.dumps({'package': {'ecosystem': ecosystem, 'name': name},
                       'version': version}).encode()
    req = urllib.request.Request('https://api.osv.dev/v1/query', data=body,
                                 headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=12) as r:
        return json.load(r).get('vulns', [])


def detect_mbedtls():
    p = os.path.join(ROOT, 'third-party', 'mbedTLS', 'include', 'mbedtls',
                     'build_info.h')
    try:
        txt = open(p, encoding='utf-8').read()
    except OSError:
        return None
    m = re.search(r'MBEDTLS_VERSION_STRING\s+"([^"]+)"', txt)
    return m.group(1) if m else None


def detect_openssl():
    for prefix in (os.environ.get('OPENSSL_PREFIX'),
                   os.path.expanduser('~/.local/openssl-4.1.1'),
                   os.path.expanduser('~/.local/openssl-4.1.1-zlib')):
        if not prefix:
            continue
        exe = os.path.join(prefix, 'bin', 'openssl')
        if os.path.isfile(exe):
            env = dict(os.environ)
            env['LD_LIBRARY_PATH'] = (os.path.join(prefix, 'lib') + ':' +
                                      env.get('LD_LIBRARY_PATH', ''))
            try:
                out = subprocess.check_output([exe, 'version'], env=env,
                                              text=True, timeout=5)
                m = re.search(r'OpenSSL (\d+\.\d+\.\d+[a-z]*)', out)
                if m:
                    return m.group(1), 'prefix'
            except Exception:
                pass
    try:
        out = subprocess.check_output(['openssl', 'version'], text=True,
                                      timeout=5)
        m = re.search(r'OpenSSL (\d+\.\d+\.\d+[a-z]*)', out)
        return (m.group(1), 'system') if m else (None, None)
    except Exception:
        return None, None


def main():
    mbed = detect_mbedtls()
    if mbed:
        ok('vendored-mbedtls-version', 'mbedtls=' + mbed)
    else:
        bad('vendored-mbedtls-version', 'not found')
    ossl = detect_openssl()
    if ossl and ossl[0]:
        ok('openssl-detected', 'openssl=' + ossl[0] + ' (' + str(ossl[1]) + ')')
    else:
        print('DEPS-SKIP openssl-not-detected')
    py_reqs = []
    for reqpath in sorted(glob.glob(os.path.join(
            ROOT, 'examples', '**', 'requirements*.txt'), recursive=True)):
        for line in open(reqpath, encoding='utf-8', errors='replace'):
            line = line.split('#', 1)[0].strip()
            if not line or '==' not in line:
                continue
            name, ver = line.split('==', 1)
            ver = ver.split(';', 1)[0].strip()
            py_reqs.append((name.strip(), ver,
                            os.path.relpath(reqpath, ROOT)))
    if py_reqs:
        print('DEPS-INFO python-requirements=' +
              ','.join('%s==%s' % (n, v) for n, v, _ in py_reqs))
    else:
        print('DEPS-INFO python-requirements=none-pinned')
    if OFFLINE:
        print('DEPS-SKIP osv-online (offline requested)')
        print('dependency scan: %d passed, %d failed' % (PASS, FAIL))
        return 1 if FAIL else 0
    queries = []
    if mbed:
        queries.append(('mbedtls', 'OSS-Fuzz', 'mbedtls', mbed))
    if ossl and ossl[0]:
        queries.append(('openssl', 'OSS-Fuzz', 'openssl', ossl[0]))
    for name, ver, src in py_reqs:
        queries.append(('py:' + name, 'PyPI', name, ver))
    vulnerable = 0
    online_ok = 0
    for label, eco, name, ver in queries:
        try:
            vulns = query_osv(eco, name, ver)
            online_ok += 1
            if vulns:
                vulnerable += len(vulns)
                ids = ','.join(v.get('id', '?') for v in vulns[:5])
                bad('osv-' + label, '%s %s: %d advisory(ies) %s' %
                    (name, ver, len(vulns), ids))
            else:
                ok('osv-' + label, '%s %s: 0 known advisories' % (name, ver))
        except Exception as e:
            print('DEPS-SKIP osv-%s (%s)' % (label, str(e)[:120]))
    if online_ok == 0:
        print('DEPS-SKIP osv-online (network unavailable)')
    elif vulnerable == 0:
        ok('osv-clean', '%d queried package(s)' % online_ok)
    print('dependency scan: %d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
