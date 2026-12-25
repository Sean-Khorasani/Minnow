#!/usr/bin/env python3
"""Automated performance regression gate for Minnow.

Runs test/bench_probe.py and compares metrics against a JSON baseline.
Exits nonzero when throughput drops, latency grows, binary size or idle RSS
grows beyond the configured tolerances, or the server/QUIC handshakes fail.

Usage:
  python3 test/bench_regression.py ./webserver [--baseline FILE]
          [--update-baseline] [--count N]
"""
import argparse
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PASS = 0
FAIL = 0


def ok(name, detail=''):
    global PASS
    PASS += 1
    print('REG-PASS ' + name + ((' ' + detail) if detail else ''), flush=True)


def bad(name, detail=''):
    global FAIL
    FAIL += 1
    print('REG-FAIL ' + name + ((' ' + detail) if detail else ''), flush=True)


def parse_probe(text):
    vals = {}
    for line in text.splitlines():
        if not line.startswith('BENCH '):
            continue
        for tok in line[6:].split():
            if '=' in tok:
                k, v = tok.split('=', 1)
                vals[k] = v
    return vals


def num(vals, key):
    try:
        return float(vals.get(key, 'nan'))
    except ValueError:
        return float('nan')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('binary', nargs='?', default='./webserver')
    ap.add_argument('--baseline', default=os.path.join(ROOT, 'test',
                                                       'bench_baseline.json'))
    ap.add_argument('--update-baseline', action='store_true')
    ap.add_argument('--count', type=int, default=800)
    ap.add_argument('--max-rps-drop', type=float, default=0.35)
    ap.add_argument('--max-rss-growth', type=float, default=0.25)
    ap.add_argument('--max-size-growth', type=float, default=0.15)
    ap.add_argument('--max-quic-latency-growth', type=float, default=0.50)
    args = ap.parse_args()
    probe = os.path.join(ROOT, 'test', 'bench_probe.py')
    try:
        out = subprocess.check_output(
            [sys.executable, probe, args.binary, str(args.count)],
            text=True, timeout=120, stderr=subprocess.STDOUT)
    except subprocess.CalledProcessError as e:
        bad('bench-probe-exec', str(e)[:200])
        print('benchmark regression: %d passed, %d failed' % (PASS, FAIL))
        return 1
    cur = parse_probe(out)
    print('REG-INFO metrics ' + json.dumps(cur, sort_keys=True))
    # Sanity checks independent of baseline.
    if cur.get('server_alive') == '1':
        ok('candidate-server-alive')
    else:
        bad('candidate-server-alive')
    if cur.get('quic_handshakes_ok'):
        if cur.get('quic_handshakes_ok') == '10/10':
            ok('candidate-quic-handshakes', '10/10')
        else:
            bad('candidate-quic-handshakes', cur.get('quic_handshakes_ok', ''))
    if args.update_baseline:
        with open(args.baseline, 'w') as f:
            json.dump(cur, f, indent=2, sort_keys=True)
            f.write('\n')
        ok('baseline-updated', args.baseline)
        print('benchmark regression: %d passed, %d failed' % (PASS, FAIL))
        return 0
    if not os.path.isfile(args.baseline):
        bad('baseline-present', args.baseline)
        print('benchmark regression: %d passed, %d failed' % (PASS, FAIL))
        return 1
    base = json.load(open(args.baseline))
    # Throughput metrics: larger is better.
    for key in ('h1_keepalive_rps', 'tls13_keepalive_rps'):
        b = num(base, key)
        c = num(cur, key)
        if b <= 0 or c <= 0:
            bad('regression-' + key, 'baseline=%s current=%s' % (b, c))
            continue
        floor = b * (1.0 - args.max_rps_drop)
        if c >= floor:
            ok('regression-' + key,
               '%.0f rps vs baseline %.0f (%.1f%%)' %
               (c, b, (c / b - 1.0) * 100.0))
        else:
            bad('regression-' + key,
                '%.0f rps < floor %.0f (baseline %.0f)' % (c, floor, b))
    # Latency metric: smaller is better.
    b = num(base, 'quic_handshake_ms_avg')
    c = num(cur, 'quic_handshake_ms_avg')
    if b > 0 and c > 0:
        ceiling = b * (1.0 + args.max_quic_latency_growth)
        if c <= ceiling:
            ok('regression-quic_handshake_ms_avg',
               '%.1f ms vs baseline %.1f ms' % (c, b))
        else:
            bad('regression-quic_handshake_ms_avg',
                '%.1f ms > ceiling %.1f ms' % (c, ceiling))
    else:
        bad('regression-quic_handshake_ms_avg',
            'baseline=%s current=%s' % (b, c))
    # Resource metrics: smaller is better.
    for key, tol in (('binary_bytes', args.max_size_growth),
                     ('idle_rss_kb', args.max_rss_growth)):
        b = num(base, key)
        c = num(cur, key)
        if b <= 0 or c <= 0:
            bad('regression-' + key, 'baseline=%s current=%s' % (b, c))
            continue
        ceiling = b * (1.0 + tol)
        if c <= ceiling:
            ok('regression-' + key,
               '%.0f vs baseline %.0f (%.1f%%)' %
               (c, b, (c / b - 1.0) * 100.0))
        else:
            bad('regression-' + key,
                '%.0f > ceiling %.0f (baseline %.0f)' % (c, ceiling, b))
    print('benchmark regression: %d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
