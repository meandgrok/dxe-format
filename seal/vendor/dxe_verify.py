# Verify a .dxe folder: hash chain + signatures + text.mat. Stdlib only (uses cryptography if present).
import os, sys, glob, base64
from dxe_common import *
path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), 'example_document.dxe')
print(f'.dxe verify  ({ENGINE})  {os.path.basename(path)}')
recs = {}
for f in sorted(glob.glob(os.path.join(path, 'change.pip', '*.chg'))):
    rec, content = read_chg(f); recs[rec['version']] = (rec, content, os.path.basename(f))
keyring = {}
for l in open(os.path.join(path, 'header.meta'), encoding='utf-8'):
    if l.startswith('  ') and 'ed25519:' in l:
        n, k = l.split('#')[0].strip().split(': '); keyring[n] = k
ok, prev = True, 'GENESIS'
for ver in [l.strip()[len('HASH-LINE/v.'):] for l in open(os.path.join(path, 'version.pip')) if l.startswith('HASH-LINE/')]:
    rec, content, fn = recs[ver]
    problems = []
    if sha256(content.encode()) != rec['content_sha256']: problems.append('content does not match its fingerprint')
    if line_hash(rec) != rec['line_hash']: problems.append('hash-line does not match the record')
    if rec['parent'] != prev and rec['parent'] not in [r[0]['line_hash'] for r in recs.values()]:
        problems.append('parent hash not found (chain broken)')
    if keyring.get(rec['maker']) != rec['maker_key']: problems.append('maker key not in header keyring')
    pub = base64.b32decode(rec['maker_key'][8:].upper() + '=' * (-len(rec['maker_key'][8:]) % 8))
    sig = base64.b32decode(rec['sig'].upper() + '=' * (-len(rec['sig']) % 8))
    if not ed_verify(pub, line_hash(rec).encode(), sig): problems.append('signature INVALID')
    pv = next((v for v, r in recs.items() if r[0]['line_hash'] == rec['parent']), 'nothing (genesis)')
    tag = 'fork of ' if ver[0] != pv[0] and pv[0] != 'n' else 'after '
    if problems:
        ok = False
        print(f'  X v.{ver:<10} {fn}  BROKEN: ' + '; '.join(problems)); print('    everything after this point can no longer be trusted.'); break
    print(f'  ✓ v.{ver:<10} {word_name(rec["line_hash"]):<34} by {rec["maker"]:<15} {tag}{pv}')
    prev = rec['line_hash']
if ok:
    tm = open(os.path.join(path, 'text.mat'), encoding='utf-8').read().split('\n<---\n', 1)[1].rsplit('\n---@', 1)[0]
    if sha256(tm.encode()) != rec['content_sha256']: ok = False; print('  X text.mat does not match the newest version')
first = recs[min(recs, key=lambda v: recs[v][2])][0]
print(f'  genesis: {first["dx_name"]}')
print('RESULT: ' + ('lineage intact - every line chained and signed.' if ok else 'TAMPERED - lineage broken.'))
sys.exit(0 if ok else 1)
