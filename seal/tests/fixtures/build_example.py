# Builds tests/fixtures/example_document.dxe (a folder) and tests/fixtures/DEMO_keyring with DEMO keys. Stdlib only.
# DEMO keys are derived from public phrases on purpose so the example is reproducible. NEVER use them for real work.
import os, sys, hashlib, shutil
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))  # seal/
from dxe_common import *  # noqa
OUT = os.path.join(HERE, 'example_document.dxe')
AUTHOR = 'example-author'
def demo_seed(name): return hashlib.sha256(b'DEMO-ONLY-NOT-A-REAL-KEY:' + name.encode()).digest()
makers = {AUTHOR: demo_seed(AUTHOR), 'example-collab': demo_seed('example-collab')}
pubs = {n: ed_pub(s) for n, s in makers.items()}
os.makedirs(os.path.join(HERE, 'DEMO_keyring'), exist_ok=True)
for n, s in makers.items():
    with open(os.path.join(HERE, 'DEMO_keyring', f'{n}.DEMO-private-key.txt'), 'w', newline='\n') as f:
        f.write(f'# DEMO KEY - PUBLICLY KNOWN - NEVER USE FOR REAL WORK\nmaker: {n}\nseed_hex: {s.hex()}\npublic: {key_fp(pubs[n])}\n')

base = "# Welcome to this text file!"
sub = base + "\n## This is an example of the simple markdown file."
love = sub + "\n\nYou probably love files! I know I do!"
signed = love + f"\n\n- {AUTHOR}"
texts = [
 ('aleph0.00', AUTHOR, 1792692187, 'new dxe', base),
 ('aleph0.01', AUTHOR, 1792695787, 'add subtitle', sub),
 ('aleph0.02', AUTHOR, 1792699387, 'add love', love),
 ('aleph0.03', AUTHOR, 1792704332, 'sign off', signed),
 ('bet1.04', 'example-collab', 1792710000, 'fork: collab adds a verse', signed + "\n\n> and I loved it enough to keep writing. - example-collab"),
]
shutil.rmtree(OUT, ignore_errors=True); os.makedirs(os.path.join(OUT, 'change.pip'))
parent, lines = 'GENESIS', []
for i, (ver, maker, tps, note, content) in enumerate(texts):
    rec = dict(version=ver, parent=parent, maker=maker, maker_key=key_fp(pubs[maker]),
               tps=tps, note=note, content_sha256=sha256(content.encode()))
    h = line_hash(rec)
    rec['line_hash'] = h
    rec['dx_name'] = f'M2X2.6-{maker}-{short_id(h)}.{word_name(h)}'
    rec['sig'] = b32(ed_sign(makers[maker], h.encode()))
    write_chg(os.path.join(OUT, 'change.pip', f'r{i:02d}-{short_id(h)[:5]}.chg'), rec, content)
    lines.append((ver, rec['dx_name'], h)); parent = h
    last = (ver, rec, content)

ver, rec, content = last
dx = rec['dx_name']
hdr = lambda t: f'dx_pip: {dx}\nversion_ctrl: v.{ver}\ntype_class: {t}\n<---\n'
def w(name, text):
    with open(os.path.join(OUT, name), 'w', encoding='utf-8', newline='\n') as f: f.write(text)
w('text.mat', hdr('data file') + content + f'\n---@ {ver}\n')
w('version.pip', hdr('version-pip') + ''.join(f'HASH-LINE/v.{v}\n   -{n}\n   #{h}\n' for v, n, h in lines) + '---@\n')
g = lines[0]
w('header.meta', hdr('storage-unit') +
    f'can_edit: yes\nmaker_mark: example-collab\norigin_maker: {AUTHOR}\n'
    f'genesis: {g[1]}\ngenesis_hash: {g[2]}\n'
    f'anchor: publish genesis_hash publicly (OpenTimestamps / site log)\n'
    f'keyring:\n' + ''.join(f'  {n}: {key_fp(k)}   # DEMO\n' for n, k in pubs.items()) + '---@\n')
w('meta.xbase', hdr('xbase record') +
    f'store:\n  filename: example_document.dxe\n  maker: {AUTHOR}\n  collaborators: [example-collab]\n'
    f'  type: markdown\n  pip_count: 5\ntps:\n  last_modified: {rec["tps"]}\ncontents:\n  pips:\n'
    '    - header.meta\n    - text.mat\n    - version.pip\n    - change.pip\n    - meta.xbase\n---@\n')
print('built', OUT, 'genesis', g[1])
