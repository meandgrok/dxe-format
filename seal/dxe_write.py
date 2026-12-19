# dxe_write.py - stdlib-only writer for .dxe envelopes (v3 draft/seal/switch/tags/pack on top of v2 hashing).
# Uses the canonical v3 dxe_common/dxe_verify beside it (vendor\ keeps the original v2 files, used only to document
# what an old verifier says about a v3 file). DEMO keys only until a real keyring (Deck Host) exists.
import os, sys, re, json, time, glob, shutil, zipfile, tempfile, subprocess
HERE = os.path.dirname(os.path.abspath(__file__))
VENDOR = os.path.join(HERE, 'vendor')
sys.path.insert(0, HERE)
from dxe_common import sha256, b32, word_name, short_id, key_fp, line_hash_v3, write_chg, read_chg, ed_pub, ed_sign, ed_verify  # noqa
import dxe_verify

LETTERS = ['aleph', 'bet', 'gimel', 'dalet', 'he', 'vav', 'zayin', 'het', 'tet', 'yod', 'kaf', 'lamed', 'mem', 'nun', 'samekh', 'ayin', 'pe', 'tsadi', 'qof', 'resh', 'shin', 'tav']
TAG_KINDS = ('table', 'index', 'bin', 'relates')
PACK_ORDER = ['dxe', 'header.meta', 'text.mat', 'version.pip', 'meta.xbase']
ZIP_DATE = (1980, 1, 1, 0, 0, 0)

class NotAllowed(Exception): pass
class StaleDraft(Exception): pass

# ---------- keys ----------
def load_key(path):
    """Load a DEMO key file. Returns {name, seed, pub, fp}. Never prints the seed."""
    kv = dict(l.split(': ', 1) for l in open(path, encoding='utf-8').read().splitlines() if ': ' in l and not l.startswith('#'))
    seed = bytes.fromhex(kv['seed_hex'].strip()); pub = ed_pub(seed)
    return {'name': kv['maker'].strip(), 'seed': seed, 'pub': pub, 'fp': key_fp(pub)}

def _b32d(s): import base64; return base64.b32decode(s.upper() + '=' * (-len(s) % 8))

# ---------- reading ----------
def _body(path):
    raw = open(path, encoding='utf-8').read()
    head, rest = raw.split('\n<---\n', 1)
    return head, rest.rsplit('\n---@', 1)[0]

def parse_version(v):
    m = re.fullmatch(r'([a-z]+)(\d+)\.(\d+)', v)
    if not m: raise ValueError('bad version ' + v)
    return m.group(1), int(m.group(2)), int(m.group(3))

def read_header(env):
    _, body = _body(os.path.join(env, 'header.meta'))
    h, keyring, tags, sect = {}, {}, [], None
    for l in body.splitlines():
        if not l.startswith(' '):
            sect = None
            if ': ' in l: k, v = l.split(': ', 1); h[k] = v
            elif l.endswith(':'): sect = l[:-1]
        elif sect == 'keyring' and 'ed25519:' in l:
            n, k = l.split('#')[0].strip().split(': '); keyring[n] = k
    h['keyring'] = keyring
    return h

def load_lines(env):
    """All sealed lines in version.pip order: list of (rec, content, filename)."""
    recs = {}
    for f in sorted(glob.glob(os.path.join(env, 'change.pip', '*.chg'))):
        rec, content = read_chg(f); recs[rec['version']] = (rec, content, os.path.basename(f))
    order = [l.strip()[len('HASH-LINE/v.'):] for l in open(os.path.join(env, 'version.pip'), encoding='utf-8') if l.startswith('HASH-LINE/')]
    return [recs[v] for v in order]

def ext_of(rec):
    e = {'kind': rec.get('kind', 'text')}
    if 'rule' in rec: e['rule'] = json.loads(rec['rule'])
    if 'get_me_too' in rec: e['get_me_too'] = json.loads(rec['get_me_too'])
    return e

def _canon(o): return json.dumps(o, sort_keys=True, separators=(',', ':'), ensure_ascii=False)

def head_of(lines, letter):
    on = [l for l in lines if parse_version(l[0]['version'])[0] == letter]
    return on[-1] if on else None

def tags_at(lines, upto_rec):
    """Tags are inherited down the parent chain until a line sets get_me_too."""
    by = {l[0]['line_hash']: l[0] for l in lines}; r = upto_rec
    while r:
        if 'get_me_too' in r: return json.loads(r['get_me_too'])
        r = by.get(r['parent'])
    return []

# ---------- the floppy switch ----------
def switch_states(lines):
    """Replay the chain. Returns ({letter: state}, problems). state = {'can_edit': 'any'|[fps], 'locked_by': [..], 'locked': 'final'?}"""
    st, problems = {}, []
    for rec, _, fn in lines:
        letter = parse_version(rec['version'])[0]
        if letter not in st:
            # v3: a brand-new envelope (genesis line with kind:) and every fork start MAKER = first maker.
            # A v2 genesis (no kind:, can_edit: yes) is read as OPEN.
            legacy = rec['parent'] == 'GENESIS' and 'kind' not in rec
            st[letter] = {'can_edit': 'any'} if legacy else {'can_edit': [rec['maker_key']]}
            if rec.get('kind') == 'rule': st[letter] = json.loads(rec['rule'])
            continue
        s, fp, kind = st[letter], rec['maker_key'], rec.get('kind', 'text')
        if s.get('locked') == 'final':
            problems.append(f'{rec["version"]} ({fn}): line after locked: final on {letter}'); continue
        if kind == 'rule':
            if not may_flip(s, fp): problems.append(f'{rec["version"]} ({fn}): rule signed by a key not allowed to flip the switch')
            else: st[letter] = json.loads(rec['rule'])
        elif not may_seal(s, fp):
            problems.append(f'{rec["version"]} ({fn}): sealed by a key not allowed on {letter}')
    return st, problems

def may_seal(s, fp):
    if s.get('locked') == 'final': return False
    ce = s.get('can_edit')
    return ce == 'any' or (isinstance(ce, list) and fp in ce)

def may_flip(s, fp):
    if s.get('locked') == 'final': return False
    ce = s.get('can_edit')
    if ce == 'any': return True
    if ce: return fp in ce                       # MAKER
    return fp in s.get('locked_by', [])           # LOCKED

def make_rule(mode, fps):
    if mode == 'open': return {'can_edit': 'any'}
    if mode == 'maker':
        if not fps: raise ValueError('maker mode needs at least one fingerprint')
        return {'can_edit': list(fps)}
    if mode == 'locked': return {'can_edit': [], 'locked_by': list(fps)}
    if mode == 'final': return {'can_edit': [], 'locked_by': [], 'locked': 'final'}
    raise ValueError('mode must be open|maker|locked|final')

# ---------- tags ----------
def check_tags(tags):
    for t in tags:
        kinds = [k for k in TAG_KINDS if k in t]
        if len(kinds) != 1: raise ValueError(f'tag needs exactly one of {TAG_KINDS}: {t}')
        extra = set(t) - {kinds[0], 'key', 'target'}
        if extra or ('key' in t and kinds[0] != 'table') or ('target' in t and kinds[0] != 'relates'):
            raise ValueError(f'bad tag fields: {t}')
        if kinds[0] == 'relates' and 'target' not in t: raise ValueError('relates needs a target')
        if 'ed25519:' in _canon(t): raise ValueError('tags may not contain "ed25519:" (v2 header keyring parser would misread it)')
    return tags

def _tag_yaml(tags):
    out = []
    for t in tags:
        k = next(k for k in TAG_KINDS if k in t)
        if k == 'relates': out.append(f'  - relates: "{t["relates"]}" {t["target"]}')
        else:
            out.append(f'  - {k}: {t[k]}')
            if 'key' in t: out.append(f'    key: {t["key"]}')
    return out

# ---------- drafts ----------
def _drafts(env):
    return sorted(glob.glob(os.path.join(env, 'draft.pip', 'd*.drf')))

def read_draft(path):
    head, content = _body(path)
    rec = dict(l.split(': ', 1) for l in head.splitlines() if ': ' in l)
    return rec, content

def add_draft(env, content, maker, note, draft_of=None, tps=None):
    """Save unsigned work. draft_of = version it grows from (default: newest line in the file)."""
    lines = load_lines(env)
    base = next(l for l in lines if l[0]['version'] == draft_of)[0] if draft_of else lines[-1][0]
    tps = int(tps or time.time())
    dp = os.path.join(env, 'draft.pip'); os.makedirs(dp, exist_ok=True)
    n = len(_drafts(env)) + 1
    did = short_id(sha256(f'{base["line_hash"]}\n{maker}\n{tps}\n{content}'.encode()))[:5]
    rec = {'draft_of': base['version'], 'base_line_hash': base['line_hash'], 'maker': maker, 'tps': tps, 'note': note}
    path = os.path.join(dp, f'd{n:02d}-{did}.drf')
    write_chg(path, rec, content)
    _write_meta(env, lines[-1][0], lines)
    return path

def newest_open_draft(env):
    for p in reversed(_drafts(env)):
        rec, c = read_draft(p)
        if 'sealed_into' not in rec: return p, rec, c
    return None

def _mark_sealed(path, version):
    rec, c = read_draft(path); rec['sealed_into'] = version; write_chg(path, rec, c)

# ---------- sealing ----------
def _next_free_letter(lines):
    used = {parse_version(l[0]['version'])[0] for l in lines}
    return next(L for L in LETTERS if L not in used)

def _append_line(env, key, version, parent_rec, content, note, ext, tps=None):
    lines = load_lines(env)
    hdr = read_header(env)
    if hdr['keyring'].get(key['name'], key['fp']) != key['fp']:
        raise NotAllowed(f'keyring already maps {key["name"]} to a different key')
    if any(l[0]['version'] == version for l in lines): raise ValueError(f'{version} already exists')
    rec = dict(version=version, parent=parent_rec['line_hash'], maker=key['name'], maker_key=key['fp'],
               tps=int(tps or time.time()), note=note, content_sha256=sha256(content.encode()))
    # v3: kind/rule/get_me_too are inside line_hash, one signature per line.
    rec['kind'] = ext.get('kind', 'text')
    if 'rule' in ext: rec['rule'] = _canon(ext['rule'])
    if 'get_me_too' in ext: rec['get_me_too'] = _canon(ext['get_me_too'])
    h = line_hash_v3(rec)
    rec['line_hash'] = h
    rec['dx_name'] = f'M2X2.6-{key["name"]}-{short_id(h)}.{word_name(h)}'
    rec['sig'] = b32(ed_sign(key['seed'], h.encode()))
    n = len(glob.glob(os.path.join(env, 'change.pip', '*.chg')))
    write_chg(os.path.join(env, 'change.pip', f'r{n:02d}-{short_id(h)[:5]}.chg'), rec, content)
    lines.append((rec, content, None))
    hdr['keyring'].setdefault(key['name'], key['fp'])
    _rewrite(env, rec, content, lines, hdr)
    return rec

def _rewrite(env, rec, content, lines, hdr):
    ver, dx = rec['version'], rec['dx_name']
    top = lambda t: f'dx_pip: {dx}\ndxe: 3\nversion_ctrl: v.{ver}\ntype_class: {t}\n<---\n'
    def w(name, s): open(os.path.join(env, name), 'w', encoding='utf-8', newline='\n').write(s)
    w('text.mat', top('data file') + content + f'\n---@ {ver}\n')
    w('version.pip', top('version-pip') + ''.join(f'HASH-LINE/v.{r["version"]}\n   -{r["dx_name"]}\n   #{r["line_hash"]}\n' for r, _, _ in lines) + '---@\n')
    st, _ = switch_states(lines)
    s = st[parse_version(ver)[0]]
    ce = s['can_edit']
    sw = [f'can_edit: {ce}' if ce == 'any' else f'can_edit: [{", ".join(ce)}]']
    if 'locked_by' in s and not ce == 'any' and not ce: sw.append(f'locked_by: [{", ".join(s["locked_by"])}]')
    if s.get('locked') == 'final': sw.append('locked: final')
    tags = tags_at(lines, rec)
    body = sw + [f'maker_mark: {rec["maker"]}', f'origin_maker: {hdr["origin_maker"]}', f'genesis: {hdr["genesis"]}',
                 f'genesis_hash: {hdr["genesis_hash"]}', f'anchor: {hdr["anchor"]}', 'keyring:'] + \
           [f'  {n}: {k}' for n, k in hdr['keyring'].items()] + (['get_me_too:'] + _tag_yaml(tags) if tags else [])
    w('header.meta', top('storage-unit') + '\n'.join(body) + '\n---@\n')
    _write_meta(env, rec, lines, top)

def _write_meta(env, rec, lines, top=None):
    p = os.path.join(env, 'meta.xbase')
    old = open(p, encoding='utf-8').read()
    fn = re.search(r'filename: (.*)', old); typ = re.search(r'type: (.*)', old)
    if top is None:
        dx = re.search(r'dx_pip: (.*)', old).group(1); ver = rec['version']
        top = lambda t: f'dx_pip: {dx}\ndxe: 3\nversion_ctrl: v.{ver}\ntype_class: {t}\n<---\n'
    makers = list(dict.fromkeys(r['maker'] for r, _, _ in lines))
    pips = ['header.meta', 'text.mat', 'version.pip', 'change.pip', 'meta.xbase'] + (['draft.pip'] if os.path.isdir(os.path.join(env, 'draft.pip')) else [])
    s = (top('xbase record') + f'store:\n  filename: {fn.group(1) if fn else os.path.basename(env)}\n  maker: {makers[0]}\n'
         f'  collaborators: [{", ".join(makers[1:])}]\n  type: {typ.group(1) if typ else "markdown"}\n  pip_count: {len(pips)}\n'
         f'tps:\n  last_modified: {max(int(r["tps"]) for r, _, _ in lines)}\ncontents:\n  pips:\n' + ''.join(f'    - {x}\n' for x in pips) + '---@\n')
    open(p, 'w', encoding='utf-8', newline='\n').write(s)

def seal(env, key, note=None, as_fork=False, tags=None, tps=None):
    """Seal the newest unsealed draft into the next signed line on its letter.
    Refuses (NotAllowed) if the key may not seal on that letter, unless as_fork=True."""
    d = newest_open_draft(env)
    if not d: raise ValueError('no unsealed draft to seal')
    path, drec, content = d
    lines = load_lines(env)
    base = next((l[0] for l in lines if l[0]['line_hash'] == drec['base_line_hash']), None)
    if not base: raise StaleDraft('draft base_line_hash points at no real line')
    letter, mj, mn = parse_version(base['version'])
    st, _ = switch_states(lines)
    if as_fork: return _fork(env, key, base, content, note or drec['note'], tags, tps, draft_path=path)
    if not may_seal(st[letter], key['fp']):
        raise NotAllowed(f'{key["name"]} ({key["fp"][:20]}...) may not seal on {letter} ({_mode(st[letter])}); use Seal as fork')
    head = head_of(lines, letter)[0]
    if head['line_hash'] != base['line_hash']: raise StaleDraft(f'head of {letter} moved to {head["version"]}; rebase or fork')
    ver = f'{letter}{LETTERS.index(letter)}.{mn + 1:02d}'
    ext = {'kind': 'text'}
    if tags is not None: ext['get_me_too'] = check_tags(tags)
    rec = _append_line(env, key, ver, base, content, note or drec['note'], ext, tps)
    _mark_sealed(path, ver)
    return rec

def _fork(env, key, base, content, note, tags, tps, draft_path=None):
    lines = load_lines(env)
    letter = _next_free_letter(lines)
    ver = f'{letter}{LETTERS.index(letter)}.{parse_version(base["version"])[2] + 1:02d}'
    ext = {'kind': 'text'}
    if tags is not None: ext['get_me_too'] = check_tags(tags)
    rec = _append_line(env, key, ver, base, content, note, ext, tps)
    if draft_path: _mark_sealed(draft_path, ver)
    return rec

def fork(env, key, from_version=None, note='fork', tags=None, tps=None):
    """Start the next free Hebrew letter from from_version (default newest line), same content. Always allowed (v3)."""
    lines = load_lines(env)
    base = next(l for l in lines if l[0]['version'] == from_version) if from_version else lines[-1]
    return _fork(env, key, base[0], base[1], note, tags, tps)

def _mode(s):
    if s.get('locked') == 'final': return 'final'
    if s['can_edit'] == 'any': return 'open'
    return 'maker' if s['can_edit'] else 'locked'

def _head_for_letter(env, letter):
    lines = load_lines(env)
    if letter is None: letter = parse_version(lines[-1][0]['version'])[0]
    h = head_of(lines, letter)
    if not h: raise ValueError(f'no line on {letter}')
    return lines, letter, h

def set_edit(env, key, mode, fps=None, letter=None, note=None, tps=None):
    """Flip the switch on a letter (default: letter of newest line) as a sealed kind: rule line.
    fps default: [key fp] for maker/locked."""
    lines, letter, (head, content, _) = _head_for_letter(env, letter)
    st, _ = switch_states(lines)
    if not may_flip(st[letter], key['fp']):
        raise NotAllowed(f'{key["name"]} may not flip the switch on {letter} ({_mode(st[letter])})')
    rule = make_rule(mode, fps if fps is not None else ([] if mode in ('open', 'final') else [key['fp']]))
    _, mj, mn = parse_version(head['version'])
    note = note or {'open': 'write-protect off', 'maker': 'maker only', 'locked': 'write-protect on', 'final': 'locked: final'}[mode]
    return _append_line(env, key, f'{letter}{mj}.{mn + 1:02d}', head, content, note, {'kind': 'rule', 'rule': rule}, tps)

def set_tags(env, key, tags, letter=None, note='get me too', tps=None):
    """Seal a kind: tags line (same content) that sets get_me_too. Needs seal permission."""
    lines, letter, (head, content, _) = _head_for_letter(env, letter)
    st, _ = switch_states(lines)
    if not may_seal(st[letter], key['fp']): raise NotAllowed(f'{key["name"]} may not seal on {letter} ({_mode(st[letter])})')
    _, mj, mn = parse_version(head['version'])
    return _append_line(env, key, f'{letter}{mj}.{mn + 1:02d}', head, content, note, {'kind': 'tags', 'get_me_too': check_tags(tags)}, tps)

# ---------- verifying ----------
def run_v2_verify(env):
    """The original v2 verifier (vendor\), as a subprocess. Only used to document old-verifier behaviour."""
    r = subprocess.run([sys.executable, os.path.join(VENDOR, 'dxe_verify.py'), env], capture_output=True,
                       env=dict(os.environ, PYTHONIOENCODING='utf-8'), encoding='utf-8', errors='replace')
    return r.returncode == 0, r.stdout + r.stderr

def _why(r):
    return '; '.join([f'{i["version"]}: ' + ', '.join(i['problems']) for i in r['lines'] if i['problems']] + r['problems'])

def new_envelope(env, key, content, note='genesis', filename=None, typ='markdown', tags=None, tps=None):
    """Brand-new v3 envelope: aleph0.00, kind: text, switch MAKER with only the maker's key in the keyring."""
    if os.path.exists(env): raise FileExistsError(env)
    os.makedirs(os.path.join(env, 'change.pip'))
    rec = dict(version='aleph0.00', parent='GENESIS', maker=key['name'], maker_key=key['fp'], tps=int(tps or time.time()),
               note=note, content_sha256=sha256(content.encode()), kind='text')
    if tags is not None: rec['get_me_too'] = _canon(check_tags(tags))
    h = line_hash_v3(rec); rec['line_hash'] = h
    rec['dx_name'] = f'M2X2.6-{key["name"]}-{short_id(h)}.{word_name(h)}'
    rec['sig'] = b32(ed_sign(key['seed'], h.encode()))
    write_chg(os.path.join(env, 'change.pip', f'r00-{short_id(h)[:5]}.chg'), rec, content)
    with open(os.path.join(env, 'meta.xbase'), 'w', encoding='utf-8', newline='\n') as f:
        f.write(f'store:\n  filename: {filename or os.path.basename(env.rstrip(chr(92) + "/"))}\n  type: {typ}\n')
    hdr = {'origin_maker': key['name'], 'genesis': rec['dx_name'], 'genesis_hash': h, 'anchor': 'none (not published)',
           'keyring': {key['name']: key['fp']}}
    _rewrite(env, rec, content, [(rec, content, None)], hdr)
    return rec

def verify(env):
    """Canonical v3 verifier, in-process. Returns the dxe_verify.check dict (status intact|tampered|newer)."""
    return dxe_verify.check(env)

# ---------- packed form ----------
def _entries(env, with_drafts):
    names = [n for n in PACK_ORDER[1:] if os.path.isfile(os.path.join(env, n))]
    rest = []
    for sub in ['change.pip'] + (['draft.pip'] if with_drafts else []):
        for root, _, files in os.walk(os.path.join(env, sub)):
            for f in files: rest.append(os.path.relpath(os.path.join(root, f), env).replace(os.sep, '/'))
    return names + sorted(rest)

def pack(env, out, with_drafts=False):
    """Folder -> one stored (uncompressed) zip with fixed order and dates. Refuses if the folder doesn't verify."""
    r = verify(env)
    if r['status'] != 'intact': raise ValueError('refusing to pack: ' + r['result'] + ' ' + _why(r))
    tmp = out + '.part'
    with zipfile.ZipFile(tmp, 'w', zipfile.ZIP_STORED) as z:
        def put(name, data):
            zi = zipfile.ZipInfo(name, ZIP_DATE); zi.compress_type = zipfile.ZIP_STORED
            zi.create_system = 0; zi.external_attr = 0; z.writestr(zi, data)
        put('dxe', b'dxe/3')
        for n in _entries(env, with_drafts): put(n, open(os.path.join(env, *n.split('/')), 'rb').read())
    os.replace(tmp, out)
    return out

def unpack(packed, out_dir):
    """Packed .dxe -> folder. Verifies in a scratch folder first; writes nothing to out_dir if it fails."""
    if os.path.exists(out_dir): raise FileExistsError(out_dir)
    with zipfile.ZipFile(packed) as z:
        names = z.namelist()
        if not names or names[0] != 'dxe' or z.read('dxe') != b'dxe/3': raise ValueError('not a packed .dxe (first entry must be "dxe" = dxe/3)')
        for i in z.infolist():
            n = i.filename
            if i.compress_type != zipfile.ZIP_STORED: raise ValueError(f'{n} is compressed')
            if n.startswith('/') or '\\' in n or '..' in n.split('/') or ':' in n: raise ValueError(f'unsafe path {n}')
        scratch = tempfile.mkdtemp(prefix='dxe-unpack-')
        try:
            work = os.path.join(scratch, os.path.basename(out_dir.rstrip('\\/')))
            for n in names[1:]:
                p = os.path.join(work, *n.split('/')); os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, 'wb') as f: f.write(z.read(n))
            r = verify(work)
            if r['status'] != 'intact': raise ValueError('refusing to unpack: ' + r['result'] + ' ' + _why(r))
            shutil.move(work, out_dir)
        finally: shutil.rmtree(scratch, ignore_errors=True)
    return out_dir

# ---------- CLI ----------
def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(prog='dxe_write.py', description='.dxe writer (DEMO keys only)')
    sp = ap.add_subparsers(dest='cmd', required=True)
    a = sp.add_parser('new'); a.add_argument('env'); a.add_argument('--key', required=True); a.add_argument('--note', default='genesis')
    g = a.add_mutually_exclusive_group(required=True); g.add_argument('--text'); g.add_argument('--file')
    a = sp.add_parser('draft'); a.add_argument('env'); a.add_argument('--maker', required=True); a.add_argument('--note', required=True)
    g = a.add_mutually_exclusive_group(required=True); g.add_argument('--text'); g.add_argument('--file'); a.add_argument('--of')
    a = sp.add_parser('seal'); a.add_argument('env'); a.add_argument('--key', required=True); a.add_argument('--note')
    a.add_argument('--as-fork', action='store_true'); a.add_argument('--tags')
    a = sp.add_parser('fork'); a.add_argument('env'); a.add_argument('--key', required=True); a.add_argument('--from'); a.add_argument('--note', default='fork')
    a = sp.add_parser('edit'); a.add_argument('env'); a.add_argument('--key', required=True); a.add_argument('--mode', required=True, choices=['open', 'maker', 'locked', 'final'])
    a.add_argument('--fp', action='append'); a.add_argument('--letter')
    a = sp.add_parser('tags'); a.add_argument('env'); a.add_argument('--key', required=True); a.add_argument('--tags', required=True, help='JSON list')
    a = sp.add_parser('pack'); a.add_argument('env'); a.add_argument('out'); a.add_argument('--with-drafts', action='store_true')
    a = sp.add_parser('unpack'); a.add_argument('packed'); a.add_argument('out')
    a = sp.add_parser('check'); a.add_argument('env')
    a = ap.parse_args(argv)
    try:
        if a.cmd == 'new':
            c = a.text if a.text is not None else open(a.file, encoding='utf-8').read()
            r = new_envelope(a.env, load_key(a.key), c, a.note); print('new', r['version'], r['dx_name'])
        elif a.cmd == 'draft':
            c = a.text if a.text is not None else open(a.file, encoding='utf-8').read()
            print('draft', add_draft(a.env, c, a.maker, a.note, a.of))
        elif a.cmd == 'seal':
            r = seal(a.env, load_key(a.key), a.note, a.as_fork, json.loads(a.tags) if a.tags else None); print('sealed', r['version'], r['dx_name'])
        elif a.cmd == 'fork':
            r = fork(a.env, load_key(a.key), getattr(a, 'from'), a.note); print('forked', r['version'], r['dx_name'])
        elif a.cmd == 'edit':
            r = set_edit(a.env, load_key(a.key), a.mode, a.fp, a.letter); print('switch', a.mode, 'sealed as', r['version'])
        elif a.cmd == 'tags':
            r = set_tags(a.env, load_key(a.key), json.loads(a.tags)); print('tags sealed as', r['version'])
        elif a.cmd == 'pack': print('packed', pack(a.env, a.out, a.with_drafts))
        elif a.cmd == 'unpack': print('unpacked', unpack(a.packed, a.out))
        elif a.cmd == 'check':
            return dxe_verify.main(['dxe_verify.py', a.env])
    except (NotAllowed, StaleDraft) as e:
        print('REFUSED:', e); return 2
    return 0

if __name__ == '__main__':
    sys.exit(main())
